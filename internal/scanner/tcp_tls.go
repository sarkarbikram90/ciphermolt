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

// ProbeTCPTLS performs a TLS-over-TCP handshake using default system roots.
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
	return ProbeTCPTLSWithContext(ctx, scanRunID, targetID, ip, port, sni, profile, curves, ProbeContext{}, timeout)
}

// ProbeTCPTLSWithContext performs a TLS-over-TCP handshake with Enterprise Private PKI CA trust
// and mTLS CertificateRequest detection / optional client-certificate authentication.
func ProbeTCPTLSWithContext(
	ctx context.Context,
	scanRunID, targetID uuid.UUID,
	ip string,
	port int,
	sni string,
	profile string,
	curves []tls.CurveID,
	pctx ProbeContext,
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

	mtlsObs := newMTLSObserver(pctx)
	addr := net.JoinHostPort(ip, strconv.Itoa(port))
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: timeout},
		Config: &tls.Config{
			ServerName:           sni,
			RootCAs:              pctx.CustomRoots,
			InsecureSkipVerify:   pctx.ClientCert == nil, // Inspect untrusted peers only when no client identity is offered.
			MinVersion:           tls.VersionTLS10,
			NextProtos:           []string{"h2", "http/1.1"},
			CurvePreferences:     curves,
			GetClientCertificate: mtlsObs.GetClientCertificate,
		},
	}

	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now()
	conn, err := dialer.DialContext(dialCtx, "tcp", addr)
	elapsed := time.Since(start)
	probe.HandshakeMS = int(elapsed.Milliseconds())

	if mtlsInfo := mtlsObs.Snapshot(err); mtlsInfo != nil {
		probe.MTLSRequested = mtlsInfo.Requested
		probe.MTLSRequired = mtlsInfo.Required
		probe.MTLSAuthenticated = mtlsInfo.Authenticated
		probe.MTLSDetails = mtlsInfo
	}

	if err != nil {
		probe.Reachable = false
		probe.ErrorMessage = err.Error()
		return probe
	}
	defer conn.Close()

	tlsConn := conn.(*tls.Conn)
	cs := tlsConn.ConnectionState()
	populateProbeFromTLSStateWithContext(&probe, cs, sni, pctx, now)
	if info := probe.MTLSDetails; info != nil && info.Presented && probe.Trusted && (cs.NegotiatedProtocol == "http/1.1" || cs.NegotiatedProtocol == "h2") {
		// Use exactly the verified connection, without redirects or a second dial.
		var once sync.Once
		tr := &http.Transport{ForceAttemptHTTP2: true, DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
			var conn net.Conn
			once.Do(func() { conn = tlsConn })
			if conn == nil {
				return nil, fmt.Errorf("identity check cannot redial")
			}
			return conn, nil
		}}
		defer tr.CloseIdleConnections()
		req, reqErr := http.NewRequestWithContext(dialCtx, http.MethodHead, "https://"+net.JoinHostPort(sni, strconv.Itoa(port))+"/", nil)
		if reqErr == nil {
			resp, reqErr := tr.RoundTrip(req)
			if reqErr == nil {
				resp.Body.Close()
				info.HTTPStatus = resp.StatusCode
				info.Authenticated = resp.StatusCode/100 == 2
				probe.MTLSAuthenticated = info.Authenticated
			} else {
				probe.ErrorMessage = "Client identity check failed: " + reqErr.Error()
			}
		}
	}
	return probe
}

// ProbeTCPGroupMatrix actively probes individual PQC and classical key exchange groups over TCP TLS.
func ProbeTCPGroupMatrix(
	ctx context.Context,
	ip string,
	port int,
	sni string,
	pctx ProbeContext,
	timeout time.Duration,
	deep bool,
) []domain.GroupProbeResult {
	curves := PQCMatrixCurves
	if !deep {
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
			tlsCfg := &tls.Config{
				ServerName:         sni,
				RootCAs:            pctx.CustomRoots,
				InsecureSkipVerify: pctx.ClientCert == nil, // Inspect untrusted peers only when no client identity is offered.
				MinVersion:         tls.VersionTLS13,
				MaxVersion:         tls.VersionTLS13,
				NextProtos:         []string{"h2", "http/1.1"},
				CurvePreferences:   []tls.CurveID{cid},
			}
			if pctx.ClientCert != nil {
				tlsCfg.Certificates = []tls.Certificate{*pctx.ClientCert}
			}

			dialer := &tls.Dialer{
				NetDialer: &net.Dialer{Timeout: timeout},
				Config:    tlsCfg,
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
func DiscoverAltSvc(ctx context.Context, ip string, port int, sni string, pctx ProbeContext, timeout time.Duration) (altSvc string, quicPort int) {
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	addr := net.JoinHostPort(ip, strconv.Itoa(port))
	tlsCfg := &tls.Config{
		ServerName:         sni,
		RootCAs:            pctx.CustomRoots,
		InsecureSkipVerify: pctx.ClientCert == nil, // Inspect untrusted peers only when no client identity is offered.
		CurvePreferences:   DefaultBrowserCurvePreferences,
	}
	if pctx.ClientCert != nil {
		tlsCfg.Certificates = []tls.Certificate{*pctx.ClientCert}
	}

	transport := &http.Transport{
		TLSClientConfig: tlsCfg,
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

func populateProbeFromTLSStateWithContext(probe *domain.TransportProbe, cs tls.ConnectionState, sni string, pctx ProbeContext, now time.Time) {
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

	chainAnalysis, certRecords := AnalyzeChainWithRoots(cs.PeerCertificates, sni, pctx.CustomRoots, pctx.CABundleName, now)
	probe.ChainAnalysis = chainAnalysis
	probe.Trusted = chainAnalysis.Trusted
	probe.TrustSource = chainAnalysis.TrustSource
	probe.VerifyError = chainAnalysis.VerifyError
	probe.Certificates = certRecords

	if len(certRecords) > 0 {
		if pctx.Exposure == domain.ExposureInternal {
			certRecords[0].CABLifetimeStatus = "out_of_scope"
		}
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

		if len(cs.OCSPResponse) > 0 {
			probe.OCSPStapled = true
			var issuerCert *x509.Certificate
			if len(cs.PeerCertificates) > 1 {
				issuerCert = cs.PeerCertificates[1]
			}
			probe.OCSPStatus = ParseOCSPStatus(cs.OCSPResponse, issuerCert)
		}

		var allSCTs []domain.SCTRecord
		allSCTs = append(allSCTs, ParseEmbeddedSCTs(cs.PeerCertificates[0], leaf.CertSHA256)...)
		allSCTs = append(allSCTs, ParseTLSExtensionSCTs(cs.SignedCertificateTimestamps, leaf.CertSHA256)...)
		allSCTs = append(allSCTs, ParseOCSPStapledSCTs(cs.OCSPResponse, leaf.CertSHA256)...)
		if pctx.Exposure != domain.ExposureInternal {
			chromeLogs.verify(cs.PeerCertificates, allSCTs, now)
		}
		for i := range allSCTs {
			allSCTs[i].ID = uuid.New()
			allSCTs[i].ScanRunID = probe.ScanRunID
			allSCTs[i].ProbeID = probe.ID
		}
		probe.SCTs = allSCTs
	}
}
