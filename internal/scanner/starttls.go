package scanner

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/sarkarbikram90/keypath-discovery/internal/domain"
)

// ProbeSTARTTLS performs a real wire-protocol STARTTLS negotiation for internal enterprise
// infrastructure (PostgreSQL, SMTP, LDAP, MySQL) and then inspects the upgraded TLS session,
// hybrid PQC key exchange, X.509 chain (against Enterprise CA bundles), and mTLS request.
func ProbeSTARTTLS(
	ctx context.Context,
	scanRunID, targetID uuid.UUID,
	protocol domain.Protocol,
	ip string,
	port int,
	sni string,
	pctx ProbeContext,
	timeout time.Duration,
) domain.TransportProbe {
	now := time.Now().UTC()
	probe := domain.TransportProbe{
		ID:           uuid.New(),
		ScanRunID:    scanRunID,
		TargetID:     targetID,
		Transport:    starttlsTransportName(protocol),
		ProbeProfile: "default",
		RemoteIP:     ip,
		Port:         port,
		OCSPStatus:   "NONE",
		ProbedAt:     now,
	}

	addr := net.JoinHostPort(ip, strconv.Itoa(port))
	dialer := &net.Dialer{Timeout: timeout}
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now()
	rawConn, err := dialer.DialContext(dialCtx, "tcp", addr)
	if err != nil {
		probe.Reachable = false
		probe.HandshakeMS = int(time.Since(start).Milliseconds())
		probe.ErrorMessage = err.Error()
		return probe
	}
	defer rawConn.Close()
	_ = rawConn.SetDeadline(time.Now().Add(timeout))

	// Execute protocol-specific STARTTLS upgrade preamble.
	supported, preambleErr := executeSTARTTLSPreamble(rawConn, protocol)
	if preambleErr != nil {
		probe.Reachable = true
		probe.STARTTLSSupported = false
		probe.HandshakeMS = int(time.Since(start).Milliseconds())
		probe.ErrorMessage = preambleErr.Error()
		return probe
	}
	if !supported {
		probe.Reachable = true
		probe.STARTTLSSupported = false
		probe.HandshakeMS = int(time.Since(start).Milliseconds())
		probe.ErrorMessage = fmt.Sprintf("%s server declined STARTTLS upgrade (plaintext connection only)", protocol)
		return probe
	}

	probe.STARTTLSSupported = true

	mtlsObs := newMTLSObserver(pctx)
	tlsConf := &tls.Config{
		ServerName:           sni,
		RootCAs:              pctx.CustomRoots,
		InsecureSkipVerify:   pctx.ClientCert == nil, // Inspect untrusted peers only when no client identity is offered.
		MinVersion:           tls.VersionTLS10,
		CurvePreferences:     DefaultBrowserCurvePreferences,
		GetClientCertificate: mtlsObs.GetClientCertificate,
	}

	tlsConn := tls.Client(rawConn, tlsConf)
	hsErr := tlsConn.HandshakeContext(dialCtx)
	probe.HandshakeMS = int(time.Since(start).Milliseconds())

	if mtlsInfo := mtlsObs.Snapshot(hsErr); mtlsInfo != nil {
		probe.MTLSRequested = mtlsInfo.Requested
		probe.MTLSRequired = mtlsInfo.Required
		probe.MTLSAuthenticated = mtlsInfo.Authenticated
		probe.MTLSDetails = mtlsInfo
	}

	if hsErr != nil {
		probe.Reachable = false
		probe.ErrorMessage = fmt.Sprintf("STARTTLS handshake failed: %v", hsErr)
		return probe
	}

	cs := tlsConn.ConnectionState()
	populateProbeFromTLSStateWithContext(&probe, cs, sni, pctx, now)
	return probe
}

func starttlsTransportName(proto domain.Protocol) domain.Transport {
	switch proto {
	case domain.ProtocolPostgres:
		return domain.TransportSTARTTLSPostgres
	case domain.ProtocolSMTP:
		return domain.TransportSTARTTLSSMTP
	case domain.ProtocolLDAP:
		return domain.TransportSTARTTLSLDAP
	case domain.ProtocolMySQL:
		return domain.TransportSTARTTLSMySQL
	default:
		return domain.TransportTCPTLS
	}
}

func executeSTARTTLSPreamble(conn net.Conn, protocol domain.Protocol) (bool, error) {
	switch protocol {
	case domain.ProtocolPostgres:
		return postgresSTARTTLS(conn)
	case domain.ProtocolSMTP:
		return smtpSTARTTLS(conn)
	case domain.ProtocolLDAP:
		return ldapSTARTTLS(conn)
	case domain.ProtocolMySQL:
		return mysqlSTARTTLS(conn)
	default:
		return false, fmt.Errorf("unsupported STARTTLS protocol: %s", protocol)
	}
}

// postgresSTARTTLS implements PostgreSQL Frontend/Backend Protocol v3.0 SSLRequest:
// 4-byte length (8) + 4-byte SSLRequest code (80877103 = 0x04d2162f).
// Server replies with single byte 'S' (upgrade to TLS) or 'N' (SSL disabled).
func postgresSTARTTLS(conn net.Conn) (bool, error) {
	req := []byte{0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f}
	if _, err := conn.Write(req); err != nil {
		return false, fmt.Errorf("write PostgreSQL SSLRequest: %w", err)
	}
	reply := make([]byte, 1)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return false, fmt.Errorf("read PostgreSQL SSLRequest response: %w", err)
	}
	switch reply[0] {
	case 'S':
		return true, nil
	case 'N':
		return false, nil
	default:
		return false, fmt.Errorf("unexpected PostgreSQL SSLRequest reply byte 0x%02x", reply[0])
	}
}

// smtpSTARTTLS implements RFC 3207 SMTP STARTTLS negotiation.
func smtpSTARTTLS(conn net.Conn) (bool, error) {
	r := bufio.NewReader(conn)
	code, _, err := readSMTPResponse(r)
	if err != nil {
		return false, fmt.Errorf("read SMTP greeting: %w", err)
	}
	if code != 220 {
		return false, fmt.Errorf("unexpected SMTP greeting code %d", code)
	}

	if _, err := conn.Write([]byte("EHLO keypath-discovery.local\r\n")); err != nil {
		return false, fmt.Errorf("write SMTP EHLO: %w", err)
	}
	code, lines, err := readSMTPResponse(r)
	if err != nil || code != 250 {
		return false, fmt.Errorf("SMTP EHLO failed (code=%d err=%v)", code, err)
	}

	advertisesSTARTTLS := false
	for _, line := range lines {
		if strings.Contains(strings.ToUpper(line), "STARTTLS") {
			advertisesSTARTTLS = true
			break
		}
	}
	if !advertisesSTARTTLS {
		return false, nil
	}

	if _, err := conn.Write([]byte("STARTTLS\r\n")); err != nil {
		return false, fmt.Errorf("write SMTP STARTTLS: %w", err)
	}
	code, _, err = readSMTPResponse(r)
	if err != nil || code != 220 {
		return false, fmt.Errorf("SMTP STARTTLS rejected (code=%d err=%v)", code, err)
	}
	return true, nil
}

func readSMTPResponse(r *bufio.Reader) (int, []string, error) {
	var lines []string
	for i := 0; i < 64; i++ {
		line, err := r.ReadString('\n')
		if err != nil {
			return 0, lines, err
		}
		line = strings.TrimRight(line, "\r\n")
		lines = append(lines, line)
		if len(line) < 3 {
			return 0, lines, errors.New("malformed SMTP response line")
		}
		code, err := strconv.Atoi(line[:3])
		if err != nil {
			return 0, lines, fmt.Errorf("invalid SMTP status code: %w", err)
		}
		if len(line) == 3 || line[3] == ' ' {
			return code, lines, nil
		}
	}
	return 0, lines, errors.New("SMTP multi-line response exceeded limit")
}

// ldapSTARTTLS sends an RFC 4511 LDAPv3 ExtendedRequest for StartTLS (OID 1.3.6.1.4.1.1466.20037).
func ldapSTARTTLS(conn net.Conn) (bool, error) {
	// Pre-encoded BER LDAPMessage{messageID: 1, protocolOp: ExtendedRequest{requestName: "1.3.6.1.4.1.1466.20037"}}
	req := []byte{
		0x30, 0x1d, // SEQUENCE len 29
		0x02, 0x01, 0x01, // INTEGER messageID = 1
		0x77, 0x18, // APPLICATION 23 (ExtendedRequest) len 24
		0x80, 0x16, // CONTEXT 0 (requestName) len 22
		'1', '.', '3', '.', '6', '.', '1', '.', '4', '.', '1', '.',
		'1', '4', '6', '6', '.', '2', '0', '0', '3', '7',
	}
	if _, err := conn.Write(req); err != nil {
		return false, fmt.Errorf("write LDAP StartTLS request: %w", err)
	}

	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil {
		return false, fmt.Errorf("read LDAP StartTLS response: %w", err)
	}
	resp := buf[:n]
	// Scan for ExtendedResponse tag 0x78 followed by ENUMERATED resultCode (0x0a 0x01 <code>).
	for i := 0; i+4 < len(resp); i++ {
		if resp[i] == 0x78 {
			for j := i + 2; j+2 < len(resp); j++ {
				if resp[j] == 0x0a && resp[j+1] == 0x01 {
					return resp[j+2] == 0x00, nil
				}
			}
		}
	}
	return false, errors.New("unrecognized LDAP StartTLS ExtendedResponse")
}

// mysqlSTARTTLS negotiates MySQL Protocol v10 SSLRequest upgrade.
func mysqlSTARTTLS(conn net.Conn) (bool, error) {
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return false, fmt.Errorf("read MySQL packet header: %w", err)
	}
	pktLen := int(hdr[0]) | int(hdr[1])<<8 | int(hdr[2])<<16
	if pktLen < 20 || pktLen > 65535 {
		return false, fmt.Errorf("unexpected MySQL greeting length %d", pktLen)
	}
	payload := make([]byte, pktLen)
	if _, err := io.ReadFull(conn, payload); err != nil {
		return false, fmt.Errorf("read MySQL greeting payload: %w", err)
	}
	if payload[0] != 10 {
		return false, fmt.Errorf("unsupported MySQL protocol version %d", payload[0])
	}

	// Find NUL terminator after server version string.
	idx := 1
	for idx < len(payload) && payload[idx] != 0 {
		idx++
	}
	// After NUL: connection_id(4) + auth_plugin_data_part1(8) + filler(1) + capability_flags_lower(2)
	capOffset := idx + 1 + 4 + 8 + 1
	if capOffset+2 > len(payload) {
		return false, errors.New("truncated MySQL greeting packet")
	}
	capLower := binary.LittleEndian.Uint16(payload[capOffset : capOffset+2])
	const clientSSL uint16 = 0x0800
	if capLower&clientSSL == 0 {
		return false, nil
	}

	// Build 32-byte MySQL SSLRequest packet with sequence_id = 1.
	sslReq := make([]byte, 4+32)
	sslReq[0] = 32
	sslReq[3] = 1
	// client capability flags: CLIENT_PROTOCOL_41 (0x0200) | CLIENT_SSL (0x0800) | CLIENT_SECURE_CONNECTION (0x8000)
	binary.LittleEndian.PutUint32(sslReq[4:8], 0x00008a00)
	binary.LittleEndian.PutUint32(sslReq[8:12], 0x01000000) // max_packet_size
	sslReq[12] = 45                                         // utf8mb4
	if _, err := conn.Write(sslReq); err != nil {
		return false, fmt.Errorf("write MySQL SSLRequest: %w", err)
	}
	return true, nil
}
