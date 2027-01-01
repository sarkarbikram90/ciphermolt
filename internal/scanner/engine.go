package scanner

import (
	"context"
	"crypto/x509"
	"fmt"
	"net"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/sarkarbikram90/keypath-discovery/internal/domain"
	"github.com/sarkarbikram90/keypath-discovery/internal/security"
)

// EngineOptions controls timeouts, concurrency, default Enterprise CA trust, and SSRF guardrails.
type EngineOptions struct {
	ProbeRegion        string
	ProbeRoute         string
	ProbeTimeout       time.Duration
	MaxIPsPerTarget    int
	NetworkPolicy      *security.NetworkPolicy
	DefaultCustomRoots *x509.CertPool
	DefaultCAName      string
}

// Engine orchestrates DNS resolution, SSRF/CIDR guardrail enforcement, dual-transport TCP TLS + QUIC/HTTP/3,
// STARTTLS (PostgreSQL/SMTP/LDAP/MySQL), SSH KEXINIT, X.509/chain/SCT parsing, Dual-Plane PQC, and Crypto-Agility scoring.
type Engine struct {
	opts EngineOptions
}

// NewEngine creates a configured scanner Engine.
func NewEngine(opts EngineOptions) *Engine {
	if opts.ProbeTimeout <= 0 {
		opts.ProbeTimeout = 10 * time.Second
	}
	if opts.MaxIPsPerTarget <= 0 {
		opts.MaxIPsPerTarget = 4
	}
	if opts.NetworkPolicy == nil {
		opts.NetworkPolicy = security.DefaultEnterprisePolicy()
	}
	return &Engine{opts: opts}
}

// Region and Route identify this collector for comparisons with previous runs.
func (e *Engine) Region() string { return e.opts.ProbeRegion }
func (e *Engine) Route() string  { return e.opts.ProbeRoute }

func (e *Engine) Policy() *security.NetworkPolicy {
	return e.opts.NetworkPolicy
}

// ScanTarget executes a scan using default Enterprise CA context (if configured on the engine).
func (e *Engine) ScanTarget(
	ctx context.Context,
	target domain.Target,
	triggerSource string,
	previousRun *domain.ScanRun,
) *domain.ScanRun {
	return e.ScanTargetWithContext(ctx, target, triggerSource, previousRun, ProbeContext{})
}

// ScanTargetWithContext executes a full scan with optional per-target Enterprise CA bundle and mTLS identity.
func (e *Engine) ScanTargetWithContext(
	ctx context.Context,
	target domain.Target,
	triggerSource string,
	previousRun *domain.ScanRun,
	pctx ProbeContext,
) *domain.ScanRun {
	start := time.Now().UTC()
	if target.Exposure == "" {
		target.Exposure = domain.ExposurePublic
	}
	if target.Protocol == "" {
		target.Protocol = domain.ProtocolTLS
	}
	if target.Port <= 0 {
		target.Port = defaultPortForProtocol(target.Protocol)
	}
	pctx.Exposure = target.Exposure
	if pctx.CustomRoots == nil && e.opts.DefaultCustomRoots != nil {
		pctx.CustomRoots = e.opts.DefaultCustomRoots
		pctx.CABundleName = e.opts.DefaultCAName
	}

	run := &domain.ScanRun{
		ID:              uuid.New(),
		TargetID:        target.ID,
		Hostname:        target.Hostname,
		Port:            target.Port,
		Exposure:        target.Exposure,
		Protocol:        target.Protocol,
		TriggerSource:   triggerSource,
		Status:          "completed",
		StartedAt:       start,
		ResolvedIPs:     []string{},
		ObservedIssuers: []string{},
		Probes:          []domain.TransportProbe{},
		Certificates:    []domain.CertificateRecord{},
		DriftEvents:     []domain.DriftEvent{},
	}

	if target.MTLSProfileID != nil && pctx.ClientCert == nil && pctx.ConfigError == "" {
		pctx.ConfigError = "Configured mTLS identity unavailable"
	}
	if target.CABundleID != nil && pctx.CustomRoots == nil && pctx.ConfigError == "" {
		pctx.ConfigError = "Configured CA bundle unavailable"
	}
	if pctx.ConfigError != "" {
		return e.failRun(run, target, start, pctx.ConfigError)
	}
	sni := target.EffectiveSNI()

	// 1. Resolve DNS records and enforce SSRF / Cloud Metadata / CIDR allowlist BEFORE any dial!
	rawIPs, err := e.resolveIPs(ctx, target.Hostname)
	if err != nil || len(rawIPs) == 0 {
		return e.failRun(run, target, start, fmt.Sprintf("DNS resolution failed: %v", err))
	}

	ips, rejected := e.opts.NetworkPolicy.FilterIPs(rawIPs)
	if len(ips) == 0 {
		return e.failRun(run, target, start, fmt.Sprintf("blocked by network guardrail: %s", strings.Join(rejected, "; ")))
	}
	run.ResolvedIPs = ips

	// 2. Dispatch probing strategy based on wire protocol (TLS/QUIC vs STARTTLS vs SSH).
	var probes []domain.TransportProbe
	switch target.Protocol {
	case domain.ProtocolPostgres, domain.ProtocolSMTP, domain.ProtocolLDAP, domain.ProtocolMySQL:
		probes = e.runSTARTTLSProbes(ctx, run.ID, target, ips, sni, pctx)
	case domain.ProtocolSSH:
		probes = e.runSSHProbes(ctx, run.ID, target, ips)
	default:
		probes = e.runDualTransportTLSProbes(ctx, run, target, ips, sni, pctx)
	}

	for i := range probes {
		probes[i].RequireMTLS = target.MTLSProfileID != nil || pctx.ClientCert != nil
		probes[i].Region = e.opts.ProbeRegion
		probes[i].Route = e.opts.ProbeRoute
		probes[i].ClientVersion = runtime.Version()
	}
	sort.Slice(probes, func(i, j int) bool {
		if probes[i].ProbeProfile != probes[j].ProbeProfile {
			return probes[i].ProbeProfile < probes[j].ProbeProfile
		}
		if probes[i].Transport != probes[j].Transport {
			return probes[i].Transport < probes[j].Transport
		}
		return probes[i].RemoteIP < probes[j].RemoteIP
	})

	// 3. Deduplicate observed certificates, collect issuers, check transport & CT status.
	certsBySHA := make(map[string]domain.CertificateRecord)
	issuerSet := make(map[string]struct{})

	for _, p := range probes {
		if !p.Reachable {
			continue
		}
		if p.Transport == domain.TransportQUICHTTP3 {
			run.QUICReachable = true
		} else {
			run.TCPReachable = true
		}
		for _, c := range p.Certificates {
			certsBySHA[c.CertSHA256] = c
		}
		if leaf, ok := certsBySHA[p.LeafCertSHA256]; ok {
			issuerLabel := nonEmpty(leaf.IssuerCN, leaf.IssuerOrg)
			issuerSet[issuerLabel] = struct{}{}

		}
	}

	certs := make([]domain.CertificateRecord, 0, len(certsBySHA))
	for _, c := range certsBySHA {
		certs = append(certs, c)
	}
	sort.Slice(certs, func(i, j int) bool {
		if certs[i].IsCA != certs[j].IsCA {
			return !certs[i].IsCA
		}
		return certs[i].CertSHA256 < certs[j].CertSHA256
	})

	issuers := make([]string, 0, len(issuerSet))
	for iss := range issuerSet {
		issuers = append(issuers, iss)
	}
	sort.Strings(issuers)

	completed := time.Now().UTC()
	run.Probes = probes
	run.Certificates = certs
	run.ObservedIssuers = issuers
	run.MultiIssuerDetected = len(issuers) > 1

	run.TransportDivergence, run.TransportDivergenceReasons = ComputeTransportDivergence(probes, certsBySHA)
	run.PQCAssessment = AssessDualPlanePQCWithPolicy(probes, certsBySHA, target.Exposure, target.Protocol, completed)
	run.PQCAssessment.Region, run.PQCAssessment.Route = e.opts.ProbeRegion, e.opts.ProbeRoute
	for i := range run.PQCAssessment.Coverage.Paths {
		p := &run.PQCAssessment.Coverage.Paths[i]
		p.TargetID = target.ID
		p.RunID = run.ID
	}
	run.CTCompliant = run.PQCAssessment.CTStatus == "verified"
	run.DriftEvents = DetectDriftEvents(target, run, previousRun, certsBySHA, completed)
	run.AgilityAssessment = AssessCryptoAgility(target, run, certsBySHA)
	run.CompletedAt = &completed
	run.DurationMS = int(completed.Sub(start).Milliseconds())

	return run
}

func (e *Engine) runDualTransportTLSProbes(
	ctx context.Context,
	run *domain.ScanRun,
	target domain.Target,
	ips []string,
	sni string,
	pctx ProbeContext,
) []domain.TransportProbe {
	quicPort := target.Port
	if target.EnableTCP && target.EnableQUIC {
		altSvc, advertisedPort := DiscoverAltSvc(ctx, ips[0], target.Port, sni, pctx, min(e.opts.ProbeTimeout, 5*time.Second))
		run.AltSvcHeader = altSvc
		run.AltSvcQUICPort = advertisedPort
		if advertisedPort > 0 {
			quicPort = advertisedPort
		}
	}

	samples := target.SampleCount
	if samples < 1 {
		samples = 1
	}

	var mu sync.Mutex
	var wg sync.WaitGroup
	var probes []domain.TransportProbe

	for sampleIdx := 0; sampleIdx < samples; sampleIdx++ {
		profile := "default"
		if sampleIdx > 0 {
			profile = fmt.Sprintf("sample_%d", sampleIdx+1)
		}

		for ipIdx, ip := range ips {
			if sampleIdx > 0 && ipIdx >= 2 {
				continue
			}

			if target.EnableTCP {
				wg.Add(1)
				go func(targetIP, prof string) {
					defer wg.Done()
					p := ProbeTCPTLSWithContext(ctx, run.ID, target.ID, targetIP, target.Port, sni, prof, DefaultBrowserCurvePreferences, pctx, e.opts.ProbeTimeout)
					mu.Lock()
					probes = append(probes, p)
					mu.Unlock()
				}(ip, profile)
			}

			if target.EnableQUIC {
				wg.Add(1)
				go func(targetIP, prof string) {
					defer wg.Done()
					p := ProbeQUICHTTP3WithContext(ctx, run.ID, target.ID, targetIP, quicPort, sni, prof, DefaultBrowserCurvePreferences, pctx, e.opts.ProbeTimeout)
					mu.Lock()
					probes = append(probes, p)
					mu.Unlock()
				}(ip, profile)
			}
		}
	}
	wg.Wait()

	deep := target.ProbeDepth == domain.ProbeDepthDeep
	firstTCPIdx := pickBestProbeIdx(probes, domain.TransportTCPTLS)
	firstQUICIdx := pickBestProbeIdx(probes, domain.TransportQUICHTTP3)

	var matrixWG sync.WaitGroup
	if firstTCPIdx >= 0 {
		matrixWG.Add(1)
		go func(idx int) {
			defer matrixWG.Done()
			probes[idx].SupportedGroups = ProbeTCPGroupMatrix(ctx, probes[idx].RemoteIP, probes[idx].Port, sni, pctx, e.opts.ProbeTimeout, deep)
		}(firstTCPIdx)
	}
	if firstQUICIdx >= 0 {
		matrixWG.Add(1)
		go func(idx int) {
			defer matrixWG.Done()
			probes[idx].SupportedGroups = ProbeQUICGroupMatrix(ctx, probes[idx].RemoteIP, probes[idx].Port, sni, pctx, e.opts.ProbeTimeout, deep)
		}(firstQUICIdx)
	}
	matrixWG.Wait()

	return probes
}

func (e *Engine) runSTARTTLSProbes(
	ctx context.Context,
	scanRunID uuid.UUID,
	target domain.Target,
	ips []string,
	sni string,
	pctx ProbeContext,
) []domain.TransportProbe {
	var mu sync.Mutex
	var wg sync.WaitGroup
	probes := make([]domain.TransportProbe, 0, len(ips))

	for _, ip := range ips {
		wg.Add(1)
		go func(targetIP string) {
			defer wg.Done()
			p := ProbeSTARTTLS(ctx, scanRunID, target.ID, target.Protocol, targetIP, target.Port, sni, pctx, e.opts.ProbeTimeout)
			mu.Lock()
			probes = append(probes, p)
			mu.Unlock()
		}(ip)
	}
	wg.Wait()
	return probes
}

func (e *Engine) runSSHProbes(
	ctx context.Context,
	scanRunID uuid.UUID,
	target domain.Target,
	ips []string,
) []domain.TransportProbe {
	var mu sync.Mutex
	var wg sync.WaitGroup
	probes := make([]domain.TransportProbe, 0, len(ips))

	for _, ip := range ips {
		wg.Add(1)
		go func(targetIP string) {
			defer wg.Done()
			p := ProbeSSH(ctx, scanRunID, target.ID, targetIP, target.Port, e.opts.ProbeTimeout)
			mu.Lock()
			probes = append(probes, p)
			mu.Unlock()
		}(ip)
	}
	wg.Wait()
	return probes
}

func (e *Engine) failRun(run *domain.ScanRun, target domain.Target, start time.Time, msg string) *domain.ScanRun {
	completed := time.Now().UTC()
	run.Status = "failed"
	run.CompletedAt = &completed
	run.DurationMS = int(completed.Sub(start).Milliseconds())
	run.ErrorMessage = msg
	run.PQCAssessment = AssessDualPlanePQCWithPolicy(nil, nil, target.Exposure, target.Protocol, completed)
	run.PQCAssessment.Region, run.PQCAssessment.Route = e.opts.ProbeRegion, e.opts.ProbeRoute
	var paths []domain.Path
	add := func(t domain.Transport) {
		paths = append(paths, domain.Path{ID: string(t), TargetID: target.ID, Transport: t, Profile: "default", RequireMTLS: target.MTLSProfileID != nil})
	}
	switch target.Protocol {
	case domain.ProtocolTLS:
		if target.EnableTCP {
			add(domain.TransportTCPTLS)
		}
		if target.EnableQUIC {
			add(domain.TransportQUICHTTP3)
		}
	case domain.ProtocolSSH:
		add(domain.TransportSSH)
	default:
		add(domain.Transport("starttls_" + string(target.Protocol)))
	}
	c := EvaluatePaths(paths, nil, completed, domain.EvidenceTTL)
	for i := range c.Paths {
		c.Paths[i].RunID = run.ID
		c.Paths[i].Reasons = []string{msg}
	}
	run.PQCAssessment.Coverage = c
	run.PQCAssessment.OverallSummary = msg
	run.AgilityAssessment = AssessCryptoAgility(target, run, nil)
	return run
}

func (e *Engine) resolveIPs(ctx context.Context, host string) ([]string, error) {
	if ip := net.ParseIP(host); ip != nil {
		return []string{ip.String()}, nil
	}

	resCtx, cancel := context.WithTimeout(ctx, min(e.opts.ProbeTimeout, 5*time.Second))
	defer cancel()

	addrs, err := net.DefaultResolver.LookupIPAddr(resCtx, host)
	if err != nil {
		return nil, err
	}

	var v4, v6 []string
	seen := make(map[string]struct{}, len(addrs))
	for _, a := range addrs {
		s := a.IP.String()
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		if a.IP.To4() != nil {
			v4 = append(v4, s)
		} else {
			v6 = append(v6, s)
		}
	}

	combined := append(v4, v6...)
	if len(combined) > e.opts.MaxIPsPerTarget {
		combined = combined[:e.opts.MaxIPsPerTarget]
	}
	return combined, nil
}

func pickBestProbeIdx(probes []domain.TransportProbe, transport domain.Transport) int {
	fallback := -1
	for i, p := range probes {
		if !p.Reachable || p.Transport != transport {
			continue
		}
		if ip := net.ParseIP(p.RemoteIP); ip != nil && ip.To4() != nil {
			return i
		}
		if fallback == -1 {
			fallback = i
		}
	}
	return fallback
}

func defaultPortForProtocol(proto domain.Protocol) int {
	switch proto {
	case domain.ProtocolPostgres:
		return 5432
	case domain.ProtocolSMTP:
		return 587
	case domain.ProtocolLDAP:
		return 389
	case domain.ProtocolMySQL:
		return 3306
	case domain.ProtocolSSH:
		return 22
	default:
		return 443
	}
}
