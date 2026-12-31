package scanner

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/sarkarbikram90/keypath-discovery/internal/domain"
)

// ProbeTCPTLS performs a TLS-over-TCP handshake to a specific remote IP and port.
func ProbeTCPTLS(
	ctx context.Context,
	scanRunID, targetID uuid.UUID,
	ip string,
	port int,
	sni string,
	profile string,
	curves []tls.CurveID,
	timeout time.Duration,
) domain.TransportProbe {
	now := time.Now().UTC()
	probe := domain.TransportProbe{
		ID:           uuid.New(),
		ScanRunID:    scanRunID,
		TargetID:     targetID,
		Transport:    domain.TransportTCPTLS,
		ProbeProfile: profile,
		RemoteIP:     ip,
		Port:         port,
		OCSPStatus:   "NONE",
		ProbedAt:     now,
	}

	if len(curves) == 0 {
		curves = DefaultBrowserCurvePreferences
	}

	addr := net.JoinHostPort(ip, strconv.Itoa(port))
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: timeout},
		Config: &tls.Config{
			ServerName:         sni,
			InsecureSkipVerify: true, // Always capture peer certs; verify explicitly in AnalyzeChain.
			MinVersion:         tls.VersionTLS10,
			NextProtos:         []string{"h2", "http/1.1"},
			CurvePreferences:   curves,
		},
	}

	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now()
	conn, err := dialer.DialContext(dialCtx, "tcp", addr)
	elapsed := time.Since(start)
	probe.HandshakeMS = int(elapsed.Milliseconds())

	if err != nil {
		probe.Reachable = false
		probe.ErrorMessage = err.Error()
		return probe
	}
	defer conn.Close()

	tlsConn := conn.(*tls.Conn)
	cs := tlsConn.ConnectionState()
	populateProbeFromTLSState(&probe, cs, sni, now)
	return probe
}

// ProbeTCPGroupMatrix actively probes individual PQC and classical key exchange groups over TCP TLS.
func ProbeTCPGroupMatrix(
	ctx context.Context,
	ip string,
	port int,
	sni string,
	timeout time.Duration,
	deep bool,
) []domain.GroupProbeResult {
	curves := PQCMatrixCurves
	if !deep {
		// Standard mode tests primary hybrid/pure PQC groups + X25519 baseline.
		curves = []tls.CurveID{
			tls.X25519MLKEM768,
			tls.SecP256r1MLKEM768,
			tls.SecP384r1MLKEM1024,
			tls.X25519,
		}
	}

	results := make([]domain.GroupProbeResult, len(curves))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 2)

	for i, curveID := range curves {
		wg.Add(1)
		go func(idx int, cid tls.CurveID) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			info := DescribeCurve(cid)
			res := domain.GroupProbeResult{
				GroupName: info.Name,
				GroupID:   uint16(cid),
				IsPQC:     info.IsPQC,
				IsHybrid:  info.IsHybrid,
			}

			addr := net.JoinHostPort(ip, strconv.Itoa(port))
			dialer := &tls.Dialer{
				NetDialer: &net.Dialer{Timeout: timeout},
				Config: &tls.Config{
					ServerName:         sni,
					InsecureSkipVerify: true,
					MinVersion:         tls.VersionTLS13,
					MaxVersion:         tls.VersionTLS13,
					NextProtos:         []string{"h2", "http/1.1"},
					CurvePreferences:   []tls.CurveID{cid},
				},
			}

			pCtx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()

			start := time.Now()
			c, err := dialer.DialContext(pCtx, "tcp", addr)
			res.HandshakeMS = int(time.Since(start).Milliseconds())
			if err != nil {
				res.Supported = false
				res.Error = err.Error()
				results[idx] = res
				return
			}
			defer c.Close()

			cs := c.(*tls.Conn).ConnectionState()
			negInfo := DescribeCurve(cs.CurveID)
			res.NegotiatedGroup = negInfo.Name
			res.HelloRetryRequest = cs.HelloRetryRequest
			res.Supported = (cs.CurveID == cid)
			results[idx] = res
		}(i, curveID)
	}

	wg.Wait()
	return results
}

// DiscoverAltSvc sends a lightweight HTTPS HEAD request to detect HTTP/3 Alt-Svc advertisements.
func DiscoverAltSvc(ctx context.Context, ip string, port int, sni string, timeout time.Duration) (altSvc string, quicPort int) {
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	addr := net.JoinHostPort(ip, strconv.Itoa(port))
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			ServerName:         sni,
			InsecureSkipVerify: true,
			CurvePreferences:   DefaultBrowserCurvePreferences,
		},
		DialContext: func(dCtx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: timeout}).DialContext(dCtx, network, addr)
		},
		ForceAttemptHTTP2: true,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	url := fmt.Sprintf("https://%s/", sni)
	if port != 443 {
		url = fmt.Sprintf("https://%s:%d/", sni, port)
	}
	req, err := http.NewRequestWithContext(reqCtx, http.MethodHead, url, nil)
	if err != nil {
		return "", 0
	}
	req.Header.Set("User-Agent", "Keypath-Discovery/1.0 (TLS/QUIC PQC Scanner)")

	resp, err := client.Do(req)
	if err != nil {
		return "", 0
	}
	defer resp.Body.Close()

	altSvc = resp.Header.Get("Alt-Svc")
	quicPort = ParseAltSvcQUICPort(altSvc)
	return altSvc, quicPort
}

// populateProbeFromTLSState extracts uniform cryptographic, X.509, chain, OCSP, and SCT telemetry
// from Go's tls.ConnectionState (shared by both TCP TLS and QUIC/HTTP/3 probes).
func populateProbeFromTLSState(probe *domain.TransportProbe, cs tls.ConnectionState, sni string, now time.Time) {
	probe.Reachable = true
	probe.TLSVersion = FormatTLSVersion(cs.Version)
	probe.CipherSuite = tls.CipherSuiteName(cs.CipherSuite)
	probe.CipherAEADBits = CipherAEADKeyBits(cs.CipherSuite)

	curveInfo := DescribeCurve(cs.CurveID)
	probe.KeyExchangeGroup = curveInfo.Name
	probe.KeyExchangeIsPQC = curveInfo.IsPQC
	probe.KeyExchangeIsHybrid = curveInfo.IsHybrid

	probe.NegotiatedALPN = cs.NegotiatedProtocol
	probe.HelloRetryRequest = cs.HelloRetryRequest
	probe.ECHAccepted = cs.ECHAccepted

	chainAnalysis, certRecords := AnalyzeChain(cs.PeerCertificates, sni, now)
	probe.ChainAnalysis = chainAnalysis
	probe.Trusted = chainAnalysis.Trusted
	probe.VerifyError = chainAnalysis.VerifyError
	probe.Certificates = certRecords

	if len(certRecords) > 0 {
		leaf := certRecords[0]
		probe.LeafCertSHA256 = leaf.CertSHA256
		chainOrder := make([]string, 0, len(certRecords))
		for _, c := range certRecords {
			chainOrder = append(chainOrder, c.CertSHA256)
		}
		probe.ChainSHA256Order = chainOrder

		sigScheme, sigIsPQC, sigSource := DeriveServerHandshakeSignature(cs.Version, &leaf)
		probe.ServerSigScheme = sigScheme
		probe.ServerSigIsPQC = sigIsPQC
		probe.ServerSigSource = sigSource

		// Parse OCSP stapling response if provided.
		if len(cs.OCSPResponse) > 0 {
			probe.OCSPStapled = true
			var issuerCert *x509.Certificate
			if len(cs.PeerCertificates) > 1 {
				issuerCert = cs.PeerCertificates[1]
			}
			probe.OCSPStatus = ParseOCSPStatus(cs.OCSPResponse, issuerCert)
		}

		// Collect SCTs from all three RFC 6962 delivery mechanisms.
		var allSCTs []domain.SCTRecord
		allSCTs = append(allSCTs, ParseEmbeddedSCTs(cs.PeerCertificates[0], leaf.CertSHA256)...)
		allSCTs = append(allSCTs, ParseTLSExtensionSCTs(cs.SignedCertificateTimestamps, leaf.CertSHA256)...)
		allSCTs = append(allSCTs, ParseOCSPStapledSCTs(cs.OCSPResponse, leaf.CertSHA256)...)
		for i := range allSCTs {
			allSCTs[i].ID = uuid.New()
			allSCTs[i].ScanRunID = probe.ScanRunID
			allSCTs[i].ProbeID = probe.ID
		}
		probe.SCTs = allSCTs
	}
}
