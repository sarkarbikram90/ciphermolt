package scanner

import (
	"context"
	"fmt"
	"net"
	"sort"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/sarkarbikram90/keypath-discovery/internal/domain"
)

// EngineOptions controls timeouts and concurrency of the dual-transport scanner engine.
type EngineOptions struct {
	ProbeTimeout    time.Duration
	MaxIPsPerTarget int
}

// Engine orchestrates DNS resolution, dual-transport TCP TLS + QUIC/HTTP/3 probing,
// active PQC group matrices, X.509/chain/SCT parsing, multi-issuer detection, and dual-plane PQC scoring.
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
	return &Engine{opts: opts}
}

// ScanTarget executes a complete multi-IP, dual-transport (TCP TLS + QUIC/HTTP/3) cryptographic scan.
func (e *Engine) ScanTarget(
	ctx context.Context,
	target domain.Target,
	triggerSource string,
	previousRun *domain.ScanRun,
) *domain.ScanRun {
	start := time.Now().UTC()
	run := &domain.ScanRun{
		ID:              uuid.New(),
		TargetID:        target.ID,
		Hostname:        target.Hostname,
		Port:            target.Port,
		TriggerSource:   triggerSource,
		Status:          "completed",
		StartedAt:       start,
		ResolvedIPs:     []string{},
		ObservedIssuers: []string{},
		Probes:          []domain.TransportProbe{},
		Certificates:    []domain.CertificateRecord{},
		DriftEvents:     []domain.DriftEvent{},
	}

	if target.Port <= 0 {
		target.Port = 443
		run.Port = 443
	}
	sni := target.EffectiveSNI()

	// 1. Resolve DNS records (prefer IPv4 first for broad Windows/NAT QUIC compatibility, then IPv6).
	ips, err := e.resolveIPs(ctx, target.Hostname)
	if err != nil || len(ips) == 0 {
		completed := time.Now().UTC()
		run.Status = "failed"
		run.CompletedAt = &completed
		run.DurationMS = int(completed.Sub(start).Milliseconds())
		if err != nil {
			run.ErrorMessage = fmt.Sprintf("DNS resolution failed: %v", err)
		} else {
			run.ErrorMessage = "DNS resolution returned no IP addresses"
		}
		run.PQCAssessment = AssessDualPlanePQC(nil, nil, completed)
		return run
	}
	run.ResolvedIPs = ips

	// 2. Discover HTTP/3 Alt-Svc advertisement over TCP (best-effort) to catch non-443 QUIC ports.
	quicPort := target.Port
	if target.EnableTCP && target.EnableQUIC {
		altSvc, advertisedPort := DiscoverAltSvc(ctx, ips[0], target.Port, sni, min(e.opts.ProbeTimeout, 5*time.Second))
		run.AltSvcHeader = altSvc
		run.AltSvcQUICPort = advertisedPort
		if advertisedPort > 0 {
			quicPort = advertisedPort
		}
	}

	// 3. Probe every resolved IP across TCP TLS and QUIC/HTTP/3 in parallel!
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
			// In multi-sample sweeps, only repeat additional samples on the first 2 IPs to keep latency bounded.
			if sampleIdx > 0 && ipIdx >= 2 {
				continue
			}

			if target.EnableTCP {
				wg.Add(1)
				go func(targetIP, prof string) {
					defer wg.Done()
					p := ProbeTCPTLS(ctx, run.ID, target.ID, targetIP, target.Port, sni, prof, DefaultBrowserCurvePreferences, e.opts.ProbeTimeout)
					mu.Lock()
					probes = append(probes, p)
					mu.Unlock()
				}(ip, profile)
			}

			if target.EnableQUIC {
				wg.Add(1)
				go func(targetIP, prof string) {
					defer wg.Done()
					p := ProbeQUICHTTP3(ctx, run.ID, target.ID, targetIP, quicPort, sni, prof, DefaultBrowserCurvePreferences, e.opts.ProbeTimeout)
					mu.Lock()
					probes = append(probes, p)
					mu.Unlock()
				}(ip, profile)
			}
		}
	}
	wg.Wait()

	// 4. Run active PQC group capability matrices on the best reachable TCP and QUIC probes
	// (preferring IPv4 where available to minimize CDN IPv6 connection resets).
	deep := target.ProbeDepth == domain.ProbeDepthDeep
	firstTCPIdx := pickBestProbeIdx(probes, domain.TransportTCPTLS)
	firstQUICIdx := pickBestProbeIdx(probes, domain.TransportQUICHTTP3)

	var matrixWG sync.WaitGroup
	if firstTCPIdx >= 0 {
		matrixWG.Add(1)
		go func(idx int) {
			defer matrixWG.Done()
			probes[idx].SupportedGroups = ProbeTCPGroupMatrix(ctx, probes[idx].RemoteIP, probes[idx].Port, sni, e.opts.ProbeTimeout, deep)
		}(firstTCPIdx)
	}
	if firstQUICIdx >= 0 {
		matrixWG.Add(1)
		go func(idx int) {
			defer matrixWG.Done()
			probes[idx].SupportedGroups = ProbeQUICGroupMatrix(ctx, probes[idx].RemoteIP, probes[idx].Port, sni, e.opts.ProbeTimeout, deep)
		}(firstQUICIdx)
	}
	matrixWG.Wait()

	// Sort probes deterministically: default first, TCP then QUIC, then IP.
	sort.Slice(probes, func(i, j int) bool {
		if probes[i].ProbeProfile != probes[j].ProbeProfile {
			return probes[i].ProbeProfile < probes[j].ProbeProfile
		}
		if probes[i].Transport != probes[j].Transport {
			return probes[i].Transport < probes[j].Transport
		}
		return probes[i].RemoteIP < probes[j].RemoteIP
	})

	// 5. Deduplicate observed certificates, collect issuers, check transport & CT status.
	certsBySHA := make(map[string]domain.CertificateRecord)
	issuerSet := make(map[string]struct{})
	anyCTCompliant := false

	for _, p := range probes {
		if !p.Reachable {
			continue
		}
		if p.Transport == domain.TransportTCPTLS {
			run.TCPReachable = true
		}
		if p.Transport == domain.TransportQUICHTTP3 {
			run.QUICReachable = true
		}
		for _, c := range p.Certificates {
			certsBySHA[c.CertSHA256] = c
		}
		if leaf, ok := certsBySHA[p.LeafCertSHA256]; ok {
			issuerLabel := nonEmpty(leaf.IssuerCN, leaf.IssuerOrg)
			issuerSet[issuerLabel] = struct{}{}
			if okCT, _, _ := EvaluateCTCompliance(p.SCTs, leaf.LifetimeDays); okCT {
				anyCTCompliant = true
			}
		}
	}

	certs := make([]domain.CertificateRecord, 0, len(certsBySHA))
	for _, c := range certsBySHA {
		certs = append(certs, c)
	}
	sort.Slice(certs, func(i, j int) bool {
		if certs[i].IsCA != certs[j].IsCA {
			return !certs[i].IsCA // leaves first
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
	run.CTCompliant = anyCTCompliant
	run.TransportDivergence, run.TransportDivergenceReasons = ComputeTransportDivergence(probes, certsBySHA)
	run.PQCAssessment = AssessDualPlanePQC(probes, certsBySHA, completed)
	run.DriftEvents = DetectDriftEvents(target, run, previousRun, certsBySHA, completed)
	run.CompletedAt = &completed
	run.DurationMS = int(completed.Sub(start).Milliseconds())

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
