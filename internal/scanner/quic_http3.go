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

// ProbeQUICHTTP3 performs a real QUIC / HTTP/3 (TLS 1.3 over UDP) handshake using quic-go
// with Go's native hybrid post-quantum CurvePreferences (X25519MLKEM768, etc.).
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

	addr := net.JoinHostPort(ip, strconv.Itoa(port))
	tlsConf := &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true, // Always capture peer certs; verify explicitly in AnalyzeChain.
		MinVersion:         tls.VersionTLS13,
		NextProtos:         []string{"h3", "h3-29"},
		CurvePreferences:   curves,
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

	if err != nil {
		probe.Reachable = false
		probe.ErrorMessage = err.Error()
		return probe
	}
	defer func() {
		_ = conn.CloseWithError(0, "keypath-discovery probe complete")
	}()

	qState := conn.ConnectionState()
	populateProbeFromTLSState(&probe, qState.TLS, sni, now)
	return probe
}

// ProbeQUICGroupMatrix actively tests individual PQC and classical key exchange groups over QUIC/HTTP/3.
func ProbeQUICGroupMatrix(
	ctx context.Context,
	ip string,
	port int,
	sni string,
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
				InsecureSkipVerify: true,
				MinVersion:         tls.VersionTLS13,
				NextProtos:         []string{"h3", "h3-29"},
				CurvePreferences:   []tls.CurveID{cid},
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
