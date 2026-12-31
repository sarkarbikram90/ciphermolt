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
)

func main() {
	if len(os.Args) < 2 || os.Args[1] == "-h" || os.Args[1] == "--help" {
		printUsage()
		os.Exit(0)
	}

	switch os.Args[1] {
	case "scan":
		runScanCmd(os.Args[2:])
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", os.Args[1])
		printUsage()
		os.Exit(2)
	}
}

func printUsage() {
	fmt.Println(`Keypath Discovery CLI — Dual-Transport TLS 1.3, QUIC/HTTP/3, X.509 & PQC Scanner

Usage:
  keypath-cli scan [flags] <hostname[:port]>

Flags:
  --depth string       Probe depth: standard or deep (default "standard")
  --samples int        Number of probe sweeps for multi-issuer edge detection (default 1)
  --timeout duration   Per-probe timeout (default 10s)
  --no-tcp             Disable TCP TLS probing
  --no-quic            Disable QUIC/HTTP/3 UDP probing
  --ct                 Also query public CT logs (crt.sh) for domain issuance history
  --json string        Write full JSON scan report to file
  --cbom string        Write CycloneDX 1.6 CBOM JSON to file`)
}

func runScanCmd(args []string) {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	depth := fs.String("depth", "standard", "Probe depth: standard or deep")
	samples := fs.Int("samples", 1, "Probe sample sweeps")
	timeout := fs.Duration("timeout", 10*time.Second, "Per-probe handshake timeout")
	noTCP := fs.Bool("no-tcp", false, "Disable TCP TLS probing")
	noQUIC := fs.Bool("no-quic", false, "Disable QUIC/HTTP/3 probing")
	withCT := fs.Bool("ct", false, "Query public CT logs via crt.sh")
	jsonOut := fs.String("json", "", "Write full scan JSON to path")
	cbomOut := fs.String("cbom", "", "Write CycloneDX 1.6 CBOM JSON to path")

	// Allow flags both before and after the positional hostname argument.
	reordered := reorderFlagsFirst(args, map[string]bool{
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

	host := rawTarget
	port := 443
	if h, p, err := net.SplitHostPort(rawTarget); err == nil {
		host = h
		if parsed, err := strconv.Atoi(p); err == nil {
			port = parsed
		}
	}

	probeDepth := domain.ProbeDepthStandard
	if strings.EqualFold(*depth, "deep") {
		probeDepth = domain.ProbeDepthDeep
	}

	target := domain.Target{
		ID:          uuid.New(),
		Hostname:    host,
		Port:        port,
		EnableTCP:   !*noTCP,
		EnableQUIC:  !*noQUIC,
		EnableCT:    *withCT,
		ProbeDepth:  probeDepth,
		SampleCount: max(1, *samples),
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	engine := scanner.NewEngine(scanner.EngineOptions{
		ProbeTimeout:    *timeout,
		MaxIPsPerTarget: 4,
	})
	run := engine.ScanTarget(ctx, target, "cli", nil)

	printReport(run)

	if *withCT {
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

func printReport(run *domain.ScanRun) {
	fmt.Printf("========================================================================\n")
	fmt.Printf(" KEYPATH DISCOVERY REPORT — %s:%d (%dms)\n", run.Hostname, run.Port, run.DurationMS)
	fmt.Printf("========================================================================\n")
	fmt.Printf(" Resolved IPs        : %s\n", strings.Join(run.ResolvedIPs, ", "))
	if run.AltSvcHeader != "" {
		fmt.Printf(" HTTP Alt-Svc        : %s (QUIC port: %d)\n", run.AltSvcHeader, run.AltSvcQUICPort)
	}
	fmt.Printf(" Transports          : TCP TLS=%t | QUIC/HTTP/3=%t | Divergence=%t\n", run.TCPReachable, run.QUICReachable, run.TransportDivergence)
	fmt.Printf(" Observed Issuers    : %s (Multi-Issuer=%t)\n", strings.Join(run.ObservedIssuers, " | "), run.MultiIssuerDetected)
	fmt.Printf(" CT Compliance       : %t\n", run.CTCompliant)

	pqc := run.PQCAssessment
	fmt.Printf("\n[Dual-Plane Post-Quantum Assessment]\n")
	fmt.Printf(" Overall Posture     : %s\n", pqc.OverallPosture)
	fmt.Printf(" Summary             : %s\n", pqc.OverallSummary)
	fmt.Printf(" 1. Confidentiality  : %-24s (Score: %d/100 | HNDL Protected: %t | Parity: %s)\n",
		pqc.Confidentiality.Status, pqc.Confidentiality.Score, pqc.Confidentiality.HNDLProtected, pqc.Confidentiality.TransportParity)
	fmt.Printf("    TCP KEX=%-18s QUIC KEX=%-18s Cipher=%s\n",
		dashEmpty(pqc.Confidentiality.TCPNegotiatedGroup), dashEmpty(pqc.Confidentiality.QUICNegotiatedGroup), dashEmpty(pqc.Confidentiality.SymmetricCipher))
	fmt.Printf(" 2. Authentication   : %-24s (Score: %d/100 | Quantum Auth: %t | Trusted: %t)\n",
		pqc.Authentication.Status, pqc.Authentication.Score, pqc.Authentication.QuantumResistantAuth, pqc.Authentication.ChainTrusted)
	fmt.Printf("    Leaf=%s-%d  CertSig=%s  ServerSig=%s  Lifetime=%dd (%s)\n",
		pqc.Authentication.LeafKeyAlgorithm, pqc.Authentication.LeafKeyBits,
		pqc.Authentication.LeafSignatureAlgorithm, pqc.Authentication.ServerSignatureScheme,
		pqc.Authentication.CertLifetimeDays, pqc.Authentication.CABLifetimeStatus)

	fmt.Printf("\n[Transport Probes (%d)]\n", len(run.Probes))
	for _, p := range run.Probes {
		if !p.Reachable {
			fmt.Printf("  %-10s %-16s UNREACHABLE (%s)\n", p.Transport, p.RemoteIP, p.ErrorMessage)
			continue
		}
		fmt.Printf("  %-10s %-16s %s | ALPN=%-5s | KEX=%-16s (PQC=%-5t) | %s | HRR=%-5t | SCTs=%d | %dms\n",
			p.Transport, p.RemoteIP, p.TLSVersion, dashEmpty(p.NegotiatedALPN),
			p.KeyExchangeGroup, p.KeyExchangeIsPQC, p.CipherSuite, p.HelloRetryRequest, len(p.SCTs), p.HandshakeMS)
		if len(p.SupportedGroups) > 0 {
			var supported []string
			for _, g := range p.SupportedGroups {
				if g.Supported {
					supported = append(supported, g.GroupName)
				}
			}
			fmt.Printf("             PQC Matrix Supported: %s\n", strings.Join(supported, ", "))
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

	if len(run.DriftEvents) > 0 {
		fmt.Printf("\n[Detected Drift / Alerts (%d)]\n", len(run.DriftEvents))
		for _, ev := range run.DriftEvents {
			fmt.Printf("  [%s] %s — %s\n", strings.ToUpper(string(ev.Severity)), ev.EventType, ev.Title)
		}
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
