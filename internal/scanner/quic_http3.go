package scanner

import (
	"context"
	"crypto/tls"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/quic-go/quic-go"
	"github.com/sarkarbikram90/keypath-discovery/internal/domain"
)

// ProbeQUICHTTP3 performs a QUIC / HTTP/3 handshake using default system roots.
func ProbeQUICHTTP3(
	ctx context.Context,
	scanRunID, targetID uuid.UUID,
	ip string,
	port int,
	sni string,
	profile string,
	curves []tls.CurveID,
	timeout time.Duration,
) domain.TransportProbe {
	return ProbeQUICHTTP3WithContext(ctx, scanRunID, targetID, ip, port, sni, profile, curves, ProbeContext{}, timeout)
}

// ProbeQUICHTTP3WithContext performs a real QUIC / HTTP/3 (TLS 1.3 over UDP) handshake
// supporting Enterprise Private PKI CA trust and mTLS client authentication.
func ProbeQUICHTTP3WithContext(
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
		Transport:    domain.TransportQUICHTTP3,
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
	tlsConf := &tls.Config{
		ServerName:           sni,
		RootCAs:              pctx.CustomRoots,
		InsecureSkipVerify:   pctx.ClientCert == nil, // Inspect untrusted peers only when no client identity is offered.
		MinVersion:           tls.VersionTLS13,
		NextProtos:           []string{"h3", "h3-29"},
		CurvePreferences:     curves,
		GetClientCertificate: mtlsObs.GetClientCertificate,
	}

	quicConf := &quic.Config{
		HandshakeIdleTimeout: timeout,
		MaxIdleTimeout:       timeout,
	}

	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now()
	conn, err := quic.DialAddr(dialCtx, addr, tlsConf, quicConf)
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
	defer func() {
		_ = conn.CloseWithError(0, "keypath-discovery probe complete")
	}()

	qState := conn.ConnectionState()
	populateProbeFromTLSStateWithContext(&probe, qState.TLS, sni, pctx, now)
	return probe
}

// ProbeQUICGroupMatrix actively tests individual PQC and classical key exchange groups over QUIC/HTTP/3.
func ProbeQUICGroupMatrix(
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
	sem := make(chan struct{}, 4)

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
			tlsConf := &tls.Config{
				ServerName:         sni,
				RootCAs:            pctx.CustomRoots,
				InsecureSkipVerify: pctx.ClientCert == nil, // Inspect untrusted peers only when no client identity is offered.
				MinVersion:         tls.VersionTLS13,
				NextProtos:         []string{"h3", "h3-29"},
				CurvePreferences:   []tls.CurveID{cid},
			}
			if pctx.ClientCert != nil {
				tlsConf.Certificates = []tls.Certificate{*pctx.ClientCert}
			}
			quicConf := &quic.Config{
				HandshakeIdleTimeout: timeout,
				MaxIdleTimeout:       timeout,
			}

			pCtx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()

			start := time.Now()
			conn, err := quic.DialAddr(pCtx, addr, tlsConf, quicConf)
			res.HandshakeMS = int(time.Since(start).Milliseconds())
			if err != nil {
				res.Supported = false
				res.Error = err.Error()
				results[idx] = res
				return
			}
			defer func() {
				_ = conn.CloseWithError(0, "matrix probe complete")
			}()

			cs := conn.ConnectionState().TLS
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
