package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/sarkarbikram90/keypath-discovery/internal/cbom"
	"github.com/sarkarbikram90/keypath-discovery/internal/domain"
	"github.com/sarkarbikram90/keypath-discovery/internal/scanner"
	"github.com/sarkarbikram90/keypath-discovery/internal/security"
)

func main() {
	if len(os.Args) < 2 || os.Args[1] == "-h" || os.Args[1] == "--help" {
		printUsage()
		os.Exit(0)
	}

	switch os.Args[1] {
	case "scan":
		runScanCmd(os.Args[2:])
	case "discover":
		runDiscoverCmd(os.Args[2:])
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", os.Args[1])
		printUsage()
		os.Exit(2)
	}
}

func printUsage() {
	fmt.Println(`Keypath Discovery CLI — Public & Internal Enterprise TLS/QUIC, STARTTLS, SSH, PQC & Crypto-Agility Scanner

Usage:
  keypath-cli scan [flags] <hostname[:port]>
  keypath-cli discover [flags] <cidr>

Scan Flags:
  --exposure string    Target exposure: public or internal (default "public")
  --protocol string    Wire protocol: tls, postgres, smtp, ldap, mysql, ssh (default "tls")
  --ca-bundle string   Path to custom Enterprise Root/Intermediate CA PEM bundle (Private PKI)
  --mtls-cert string   Zero-secret mTLS client cert source (file:/path or env:VAR)
  --mtls-key string    Zero-secret mTLS client key source (file:/path or env:VAR)
  --owner string       Owner team tag for governance & agility scoring
  --depth string       Probe depth: standard or deep (default "standard")
  --samples int        Number of probe sweeps for multi-issuer edge detection (default 1)
  --timeout duration   Per-probe timeout (default 10s)
  --no-tcp             Disable TCP TLS probing
  --no-quic            Disable QUIC/HTTP/3 UDP probing
  --ct                 Also query public CT logs (crt.sh; skipped automatically for internal targets)
  --json string        Write full JSON scan report to file
  --cbom string        Write CycloneDX 1.6 CBOM JSON to file

Discover Flags:
  --ports string       Comma-separated ports to sweep (default "443,8443,6443,5432,636,389,3306,587,22")
  --timeout duration   Per-host TCP dial timeout (default 1500ms)`)
}

func runScanCmd(args []string) {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	exposureStr := fs.String("exposure", "public", "Exposure: public or internal")
	protoStr := fs.String("protocol", "tls", "Protocol: tls, postgres, smtp, ldap, mysql, ssh")
	caBundlePath := fs.String("ca-bundle", "", "Path to custom Enterprise CA PEM bundle")
	mtlsCertSrc := fs.String("mtls-cert", "", "Zero-secret mTLS cert source (file:... or env:...)")
	mtlsKeySrc := fs.String("mtls-key", "", "Zero-secret mTLS key source (file:... or env:...)")
	ownerTeam := fs.String("owner", "", "Owner team for governance scoring")
	depth := fs.String("depth", "standard", "Probe depth: standard or deep")
	samples := fs.Int("samples", 1, "Probe sample sweeps")
	timeout := fs.Duration("timeout", 10*time.Second, "Per-probe handshake timeout")
	noTCP := fs.Bool("no-tcp", false, "Disable TCP TLS probing")
	noQUIC := fs.Bool("no-quic", false, "Disable QUIC/HTTP/3 probing")
	withCT := fs.Bool("ct", false, "Query public CT logs via crt.sh")
	jsonOut := fs.String("json", "", "Write full scan JSON to path")
	cbomOut := fs.String("cbom", "", "Write CycloneDX 1.6 CBOM JSON to path")

	reordered := reorderFlagsFirst(args, map[string]bool{
		"-exposure": true, "--exposure": true,
		"-protocol": true, "--protocol": true,
		"-ca-bundle": true, "--ca-bundle": true,
		"-mtls-cert": true, "--mtls-cert": true,
		"-mtls-key": true, "--mtls-key": true,
		"-owner": true, "--owner": true,
		"-depth": true, "--depth": true,
		"-samples": true, "--samples": true,
		"-timeout": true, "--timeout": true,
		"-json": true, "--json": true,
		"-cbom": true, "--cbom": true,
	})
	_ = fs.Parse(reordered)

	if fs.NArg() < 1 {
		fmt.Fprintln(os.Stderr, "error: hostname argument is required")
		os.Exit(2)
	}

	rawTarget := strings.TrimPrefix(strings.TrimPrefix(fs.Arg(0), "https://"), "http://")
	if idx := strings.IndexByte(rawTarget, '/'); idx >= 0 {
		rawTarget = rawTarget[:idx]
	}

	proto := domain.Protocol(strings.ToLower(strings.TrimSpace(*protoStr)))
	host := rawTarget
	port := defaultPortForCLI(proto)
	if h, p, err := net.SplitHostPort(rawTarget); err == nil {
		host = h
		if parsed, err := strconv.Atoi(p); err == nil {
			port = parsed
		}
	}

	exposure := domain.ExposurePublic
	if strings.EqualFold(*exposureStr, "internal") {
		exposure = domain.ExposureInternal
	}
	probeDepth := domain.ProbeDepthStandard
	if strings.EqualFold(*depth, "deep") {
		probeDepth = domain.ProbeDepthDeep
	}

	pctx := scanner.ProbeContext{Exposure: exposure}
	if *caBundlePath != "" {
		pool, _, count, err := scanner.LoadCABundleFromFile(*caBundlePath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "failed loading CA bundle %s: %v\n", *caBundlePath, err)
			os.Exit(1)
		}
		pctx.CustomRoots = pool
		pctx.CABundleName = *caBundlePath
		fmt.Printf("Loaded Enterprise CA Bundle (%d CA cert(s)) from %s\n", count, *caBundlePath)
	}
	if *mtlsCertSrc != "" && *mtlsKeySrc != "" {
		// Standalone CLI executes under the invoking user's local permissions.
		scanner.ConfigureMTLSPolicy(scanner.MTLSLoaderPolicy{AllowAny: true})
		pair, cn, _, _, err := scanner.LoadMTLSClientCert(*mtlsCertSrc, *mtlsKeySrc)
		if err != nil {
			fmt.Fprintf(os.Stderr, "failed loading mTLS client certificate: %v\n", err)
			os.Exit(1)
		}
		pctx.ClientCert = &pair
		pctx.MTLSProfileName = cn
		fmt.Printf("Loaded mTLS client certificate (CN=%s)\n", cn)
	}

	target := domain.Target{
		ID:          uuid.New(),
		Hostname:    host,
		Port:        port,
		Exposure:    exposure,
		Protocol:    proto,
		OwnerTeam:   *ownerTeam,
		EnableTCP:   !*noTCP,
		EnableQUIC:  !*noQUIC && proto == domain.ProtocolTLS,
		EnableCT:    *withCT && exposure == domain.ExposurePublic,
		ProbeDepth:  probeDepth,
		SampleCount: max(1, *samples),
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	engine := scanner.NewEngine(scanner.EngineOptions{
		ProbeRegion: os.Getenv("KEYPATH_PROBE_REGION"), ProbeRoute: os.Getenv("KEYPATH_PROBE_ROUTE"),
		ProbeTimeout:    *timeout,
		MaxIPsPerTarget: 4,
		NetworkPolicy:   security.DefaultEnterprisePolicy(),
	})
	run := engine.ScanTargetWithContext(ctx, target, "cli", nil, pctx)

	printReport(run)

	if *withCT && exposure != domain.ExposureInternal {
		fmt.Println("\n[Certificate Transparency Log Monitor (crt.sh)]")
		ctMon := scanner.NewCTMonitor("https://crt.sh", 15*time.Second)
		entries, err := ctMon.QueryDomain(ctx, target, 15)
		if err != nil {
			fmt.Printf("  CT query warning: %v\n", err)
		} else {
			fmt.Printf("  Recent CT entries retrieved: %d\n", len(entries))
			for i, e := range entries {
				if i >= 5 {
					break
				}
				fmt.Printf("  - #%d | CN=%s | Issuer=%s\n", e.CTEntryID, e.CommonName, e.IssuerName)
			}
		}
	}

	if *jsonOut != "" {
		b, _ := json.MarshalIndent(run, "", "  ")
		if err := os.WriteFile(*jsonOut, b, 0o600); err != nil {
			fmt.Fprintf(os.Stderr, "failed writing JSON report: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("\nSaved full JSON report -> %s\n", *jsonOut)
	}

	if *cbomOut != "" {
		doc := cbom.GenerateFromScanRuns(host, []*domain.ScanRun{run})
		b, _ := json.MarshalIndent(doc, "", "  ")
		if err := os.WriteFile(*cbomOut, b, 0o600); err != nil {
			fmt.Fprintf(os.Stderr, "failed writing CBOM: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("Saved CycloneDX 1.6 CBOM (%d components) -> %s\n", len(doc.Components), *cbomOut)
	}
}

func runDiscoverCmd(args []string) {
	fs := flag.NewFlagSet("discover", flag.ExitOnError)
	portsCSV := fs.String("ports", "443,8443,6443,5432,636,389,3306,587,22", "Comma-separated TCP ports")
	timeout := fs.Duration("timeout", 1500*time.Millisecond, "Per-port TCP dial timeout")
	reordered := reorderFlagsFirst(args, map[string]bool{"-ports": true, "--ports": true, "-timeout": true, "--timeout": true})
	_ = fs.Parse(reordered)

	if fs.NArg() < 1 {
		fmt.Fprintln(os.Stderr, "error: CIDR argument is required (e.g. 10.20.0.0/24)")
		os.Exit(2)
	}

	var ports []int
	for _, p := range strings.Split(*portsCSV, ",") {
		if n, err := strconv.Atoi(strings.TrimSpace(p)); err == nil && n > 0 && n <= 65535 {
			ports = append(ports, n)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	services, hosts, err := scanner.SweepCIDR(ctx, fs.Arg(0), ports, security.DefaultEnterprisePolicy(), *timeout)
	if err != nil {
		fmt.Fprintf(os.Stderr, "CIDR discovery failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Swept %d allowed hosts in %s — discovered %d live endpoints:\n", hosts, fs.Arg(0), len(services))
	for _, s := range services {
		fmt.Printf("  %-16s port=%-5d proto=%-9s host=%-30s (%dms)\n", s.IP, s.Port, s.Protocol, dashEmpty(s.Hostname), s.LatencyMS)
	}
}

func printReport(run *domain.ScanRun) {
	fmt.Printf("========================================================================\n")
	fmt.Printf(" KEYPATH DISCOVERY REPORT — %s:%d [%s / %s] (%dms)\n", run.Hostname, run.Port, run.Exposure, run.Protocol, run.DurationMS)
	fmt.Printf("========================================================================\n")
	fmt.Printf(" Resolved IPs        : %s\n", strings.Join(run.ResolvedIPs, ", "))
	if run.AltSvcHeader != "" {
		fmt.Printf(" HTTP Alt-Svc        : %s (QUIC port: %d)\n", run.AltSvcHeader, run.AltSvcQUICPort)
	}
	fmt.Printf(" Transports          : TCP=%t | QUIC/HTTP/3=%t | Divergence=%t\n", run.TCPReachable, run.QUICReachable, run.TransportDivergence)
	fmt.Printf(" Observed Issuers    : %s (Multi-Issuer=%t)\n", dashEmpty(strings.Join(run.ObservedIssuers, " | ")), run.MultiIssuerDetected)
	fmt.Printf(" CT evidence         : %s\n", run.PQCAssessment.CTStatus)
	cov := run.PQCAssessment.Coverage
	fmt.Printf(" Scan paths: observed %d/%d, hybrid %d/%d, pure %d, classical %d, mixed %d, unknown %d, trust failures %d\n", cov.Observed, cov.Required, cov.Hybrid, cov.Required, cov.Pure, cov.Classical, cov.Mixed, cov.Unknown, cov.Untrusted)
	for _, ev := range cov.Paths {
		fmt.Printf(" %s trust=%s evidence=%s leaf=%s %s\n", ev.ID, ev.Trust, ev.Result, strings.Join(ev.Fingerprints, ","), strings.Join(ev.Reasons, ", "))
	}
	for _, p := range run.Probes {
		fmt.Printf(" %s %s [%s] trusted=%t signature=%s (%s) at %s\n", p.Transport, p.RemoteIP, p.ProbeProfile, p.Trusted, p.ServerSigScheme, p.ServerSigSource, p.ProbedAt.UTC().Format(time.RFC3339))
	}

	pqc := run.PQCAssessment
	fmt.Printf("\n[Dual-Plane Post-Quantum Assessment]\n")
	fmt.Printf(" Overall Posture     : %s\n", pqc.OverallPosture)
	fmt.Printf(" Summary             : %s\n", pqc.OverallSummary)
	fmt.Printf(" 1. Confidentiality  : %-24s (Score: %d/100 | All scan paths PQC: %t | Parity: %s)\n",
		pqc.Confidentiality.Status, pqc.Confidentiality.Score, pqc.Confidentiality.HNDLProtected, pqc.Confidentiality.TransportParity)
	fmt.Printf("    TCP KEX=%-22s QUIC KEX=%-18s Cipher=%s\n",
		dashEmpty(pqc.Confidentiality.TCPNegotiatedGroup), dashEmpty(pqc.Confidentiality.QUICNegotiatedGroup), dashEmpty(pqc.Confidentiality.SymmetricCipher))
	fmt.Printf(" 2. Authentication   : %-24s (Score: %d/100 | Quantum Auth: %t | Trusted: %t via %s)\n",
		pqc.Authentication.Status, pqc.Authentication.Score, pqc.Authentication.QuantumResistantAuth, pqc.Authentication.ChainTrusted, dashEmpty(pqc.Authentication.TrustSource))

	ag := run.AgilityAssessment
	fmt.Printf("\n[Estimated readiness / renewal automation unverified]\n")
	fmt.Printf(" Readiness           : %d/100 (Grade %s)\n", ag.Score, ag.Grade)
	for _, d := range ag.Dimensions {
		fmt.Printf("  - %-24s %2d/%-2d [%-8s] %s\n", d.Name, d.Score, d.Max, d.Status, d.Summary)
	}

	fmt.Printf("\n[Transport Probes (%d)]\n", len(run.Probes))
	for _, p := range run.Probes {
		if !p.Reachable {
			fmt.Printf("  %-17s %-16s UNREACHABLE (%s)\n", p.Transport, p.RemoteIP, p.ErrorMessage)
			continue
		}
		fmt.Printf("  %-17s %-16s %s | KEX=%-22s (PQC=%-5t) | %s | mTLS=%-5t | %dms\n",
			p.Transport, p.RemoteIP, p.TLSVersion, p.KeyExchangeGroup, p.KeyExchangeIsPQC, p.CipherSuite, p.MTLSRequested, p.HandshakeMS)
		if p.SSHDetails != nil {
			fmt.Printf("                    SSH Banner: %s | Weak Algs: %d\n", p.SSHDetails.ServerBanner, len(p.SSHDetails.WeakAlgsOffered))
		}
	}

	if len(run.Certificates) > 0 {
		fmt.Printf("\n[Discovered Certificates (%d)]\n", len(run.Certificates))
		for _, c := range run.Certificates {
			role := "LEAF"
			if c.IsCA {
				role = "CA  "
			}
			fmt.Printf("  [%s] CN=%-26s Issuer=%-24s %s-%d (%s) Valid=%dd (%s)\n",
				role, c.SubjectCN, c.IssuerCN, c.PubKeyAlg, c.PubKeyBits, c.SigAlg, c.LifetimeDays, c.CABLifetimeStatus)
			fmt.Printf("         Cert SHA-256: %s\n", c.CertSHA256)
			fmt.Printf("         SPKI SHA-256: %s\n", c.SPKISHA256)
		}
	}
}

func defaultPortForCLI(proto domain.Protocol) int {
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

func dashEmpty(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func reorderFlagsFirst(args []string, takesValue map[string]bool) []string {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			flags = append(flags, a)
			if takesValue[a] && !strings.Contains(a, "=") && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
		} else {
			pos = append(pos, a)
		}
	}
	return append(flags, pos...)
}
