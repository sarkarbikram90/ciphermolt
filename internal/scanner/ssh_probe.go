package scanner

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/sarkarbikram90/keypath-discovery/internal/domain"
)

var (
	pqcSSHKEX = map[string]bool{
		"mlkem768x25519-sha256":             true,
		"sntrup761x25519-sha512":            true,
		"sntrup761x25519-sha512@openssh.com": true,
	}

	weakSSHAlgs = map[string]bool{
		"diffie-hellman-group1-sha1":       true,
		"diffie-hellman-group14-sha1":      true,
		"diffie-hellman-group-exchange-sha1": true,
		"ssh-rsa":                          true,
		"ssh-dss":                          true,
		"3des-cbc":                         true,
		"aes128-cbc":                       true,
		"aes192-cbc":                       true,
		"aes256-cbc":                       true,
		"arcfour":                          true,
		"arcfour128":                       true,
		"arcfour256":                       true,
		"hmac-sha1":                        true,
		"hmac-md5":                         true,
		"hmac-sha1-96":                     true,
		"hmac-md5-96":                      true,
	}
)

// ProbeSSH performs an unauthenticated RFC 4253 SSH-2.0 banner + SSH_MSG_KEXINIT probe
// to inspect offered post-quantum hybrid KEX (mlkem768x25519-sha256, sntrup761x25519-sha512),
// host key algorithms, AEAD ciphers, and legacy/weak algorithm exposure without attempting login.
func ProbeSSH(
	ctx context.Context,
	scanRunID, targetID uuid.UUID,
	ip string,
	port int,
	timeout time.Duration,
) domain.TransportProbe {
	now := time.Now().UTC()
	probe := domain.TransportProbe{
		ID:           uuid.New(),
		ScanRunID:    scanRunID,
		TargetID:     targetID,
		Transport:    domain.TransportSSH,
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
	conn, err := dialer.DialContext(dialCtx, "tcp", addr)
	if err != nil {
		probe.Reachable = false
		probe.HandshakeMS = int(time.Since(start).Milliseconds())
		probe.ErrorMessage = err.Error()
		return probe
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	// 1. Exchange RFC 4253 identification strings.
	if _, err := conn.Write([]byte("SSH-2.0-KeypathDiscovery_1.0\r\n")); err != nil {
		probe.ErrorMessage = fmt.Sprintf("write SSH client banner: %v", err)
		return probe
	}

	reader := bufio.NewReader(conn)
	var serverBanner string
	for i := 0; i < 16; i++ {
		line, err := reader.ReadString('\n')
		if err != nil {
			probe.ErrorMessage = fmt.Sprintf("read SSH server banner: %v", err)
			return probe
		}
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "SSH-") {
			serverBanner = trimmed
			break
		}
	}
	if serverBanner == "" {
		probe.ErrorMessage = "no SSH-2.0 identification banner received"
		return probe
	}

	// 2. Read the server's SSH_MSG_KEXINIT (packet type 20).
	details, err := readSSHKexInit(reader, serverBanner)
	probe.HandshakeMS = int(time.Since(start).Milliseconds())
	if err != nil {
		probe.Reachable = true
		probe.TLSVersion = serverBanner
		probe.ErrorMessage = fmt.Sprintf("parse SSH KEXINIT: %v", err)
		return probe
	}

	probe.Reachable = true
	probe.TLSVersion = "SSH-2.0"
	probe.NegotiatedALPN = "ssh"
	probe.Trusted = true
	probe.TrustSource = "ssh_host_kexinit"
	probe.SSHDetails = details

	// Populate unified TransportProbe fields so dual-plane PQC & CBOM work uniformly!
	if len(details.PQCKEXOffered) > 0 {
		probe.KeyExchangeGroup = details.PQCKEXOffered[0]
		probe.KeyExchangeIsPQC = true
		probe.KeyExchangeIsHybrid = true
	} else if len(details.KEXAlgorithms) > 0 {
		probe.KeyExchangeGroup = details.KEXAlgorithms[0]
	}

	if len(details.CiphersS2C) > 0 {
		probe.CipherSuite = details.CiphersS2C[0]
		probe.CipherAEADBits = sshCipherBits(details.CiphersS2C[0])
	}
	if len(details.HostKeyAlgs) > 0 {
		probe.ServerSigScheme = details.HostKeyAlgs[0]
		probe.ServerSigSource = "ssh_kexinit"
	}

	// Populate supported group matrix from offered SSH KEX algorithms.
	for _, alg := range details.KEXAlgorithms {
		isPQC := pqcSSHKEX[alg]
		probe.SupportedGroups = append(probe.SupportedGroups, domain.GroupProbeResult{
			GroupName:       alg,
			IsPQC:           isPQC,
			IsHybrid:        isPQC,
			Supported:       true,
			NegotiatedGroup: alg,
		})
	}

	return probe
}

func readSSHKexInit(r *bufio.Reader, banner string) (*domain.SSHDetails, error) {
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return nil, err
	}
	pktLen := binary.BigEndian.Uint32(hdr[0:4])
	padLen := uint32(hdr[4])
	if pktLen < 20 || pktLen > 65536 || padLen >= pktLen {
		return nil, fmt.Errorf("invalid SSH packet length=%d padding=%d", pktLen, padLen)
	}

	body := make([]byte, pktLen-1)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	payload := body[:len(body)-int(padLen)]
	if len(payload) < 17 || payload[0] != 20 { // 20 = SSH_MSG_KEXINIT
		return nil, fmt.Errorf("expected SSH_MSG_KEXINIT (20), got %d", payload[0])
	}

	// Skip message type (1) + random cookie (16).
	cursor := 17
	readList := func() ([]string, error) {
		if cursor+4 > len(payload) {
			return nil, io.ErrUnexpectedEOF
		}
		l := int(binary.BigEndian.Uint32(payload[cursor : cursor+4]))
		cursor += 4
		if l < 0 || cursor+l > len(payload) {
			return nil, io.ErrUnexpectedEOF
		}
		raw := string(payload[cursor : cursor+l])
		cursor += l
		if raw == "" {
			return []string{}, nil
		}
		return strings.Split(raw, ","), nil
	}

	kex, err := readList()
	if err != nil {
		return nil, err
	}
	hostKeys, err := readList()
	if err != nil {
		return nil, err
	}
	ciphersC2S, err := readList()
	if err != nil {
		return nil, err
	}
	ciphersS2C, err := readList()
	if err != nil {
		return nil, err
	}
	macsC2S, err := readList()
	if err != nil {
		return nil, err
	}
	macsS2C, err := readList()
	if err != nil {
		return nil, err
	}

	var pqcList, weakList []string
	weakSeen := make(map[string]struct{})
	checkWeak := func(list []string) {
		for _, a := range list {
			if weakSSHAlgs[a] {
				if _, ok := weakSeen[a]; !ok {
					weakSeen[a] = struct{}{}
					weakList = append(weakList, a)
				}
			}
		}
	}
	for _, a := range kex {
		if pqcSSHKEX[a] {
			pqcList = append(pqcList, a)
		}
	}
	checkWeak(kex)
	checkWeak(hostKeys)
	checkWeak(ciphersC2S)
	checkWeak(ciphersS2C)
	checkWeak(macsC2S)
	checkWeak(macsS2C)

	return &domain.SSHDetails{
		ServerBanner:    banner,
		KEXAlgorithms:   kex,
		HostKeyAlgs:     hostKeys,
		CiphersC2S:      ciphersC2S,
		CiphersS2C:      ciphersS2C,
		MACsC2S:         macsC2S,
		MACsS2C:         macsS2C,
		PQCKEXOffered:   pqcList,
		WeakAlgsOffered: weakList,
	}, nil
}

func sshCipherBits(cipher string) int {
	lower := strings.ToLower(cipher)
	switch {
	case strings.Contains(lower, "256"), strings.Contains(lower, "chacha20"):
		return 256
	case strings.Contains(lower, "192"):
		return 192
	case strings.Contains(lower, "128"):
		return 128
	default:
		return 0
	}
}
