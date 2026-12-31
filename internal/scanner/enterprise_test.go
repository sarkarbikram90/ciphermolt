package scanner

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/sarkarbikram90/keypath-discovery/internal/domain"
	"github.com/sarkarbikram90/keypath-discovery/internal/security"
)

func generatePrivatePKIFixture(t *testing.T) (caPEM string, caPool *x509.CertPool, serverCert tls.Certificate, clientCert tls.Certificate) {
	t.Helper()
	now := time.Now().UTC()

	// 1. Enterprise Root CA
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ca key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Corp Internal Root CA", Organization: []string{"Acme Corp"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(3650 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create ca cert: %v", err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	caPEMBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caPool = x509.NewCertPool()
	caPool.AddCert(caCert)

	// 2. Short-lived (30-day) Internal Server Cert signed by Enterprise Root CA
	srvKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "internal-api.corp.local"},
		DNSNames:     []string{"internal-api.corp.local", "localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(30 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create server cert: %v", err)
	}
	serverCert = tls.Certificate{
		Certificate: [][]byte{srvDER},
		PrivateKey:  srvKey,
	}

	// 3. mTLS Client Cert signed by Enterprise Root CA
	cliKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cliTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "keypath-probe-client"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(30 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	cliDER, err := x509.CreateCertificate(rand.Reader, cliTmpl, caCert, &cliKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create client cert: %v", err)
	}
	clientCert = tls.Certificate{
		Certificate: [][]byte{cliDER},
		PrivateKey:  cliKey,
	}

	return string(caPEMBytes), caPool, serverCert, clientCert
}

func TestParseCABundleRejectsPrivateKeys(t *testing.T) {
	caPEM, _, _, _ := generatePrivatePKIFixture(t)
	pool, subjects, count, err := ParseCABundlePEM(caPEM)
	if err != nil || pool == nil || count != 1 || subjects[0] != "Corp Internal Root CA" {
		t.Fatalf("expected valid CA bundle parse, got count=%d subjects=%v err=%v", count, subjects, err)
	}

	malicious := caPEM + "\n-----BEGIN PRIVATE KEY-----\nZmFrZQ==\n-----END PRIVATE KEY-----\n"
	if _, _, _, err := ParseCABundlePEM(malicious); err == nil {
		t.Fatalf("expected ParseCABundlePEM to fail closed on PRIVATE KEY block")
	}
}

func TestPrivatePKIMTLSAndCryptoAgilityEndToEnd(t *testing.T) {
	_, caPool, srvCert, cliCert := generatePrivatePKIFixture(t)

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates:     []tls.Certificate{srvCert},
		ClientCAs:        caPool,
		ClientAuth:       tls.RequireAndVerifyClientCert,
		NextProtos:       []string{"http/1.1"},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
	})
	if err != nil {
		t.Fatalf("tls listen: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				if conn.(*tls.Conn).Handshake() == nil {
					_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
					buf := make([]byte, 512)
					n, _ := conn.Read(buf)
					if strings.HasPrefix(string(buf[:n]), "HEAD / ") {
						_, _ = conn.Write([]byte("HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"))
					}
				}
			}(c)
		}
	}()

	port := ln.Addr().(*net.TCPAddr).Port
	engine := NewEngine(EngineOptions{
		ProbeTimeout:  3 * time.Second,
		NetworkPolicy: security.DefaultEnterprisePolicy(),
	})

	target := domain.Target{
		ID:              uuid.New(),
		Hostname:        "127.0.0.1",
		Port:            port,
		SNI:             "internal-api.corp.local",
		Exposure:        domain.ExposureInternal,
		Protocol:        domain.ProtocolTLS,
		OwnerTeam:       "payments-core",
		Environment:     "corp-internal",
		ExpectedIssuers: []string{"Corp Internal Root CA"},
		EnableTCP:       true,
		EnableQUIC:      false,
		EnableCT:        false,
	}

	// 1. Probe WITHOUT mTLS client cert -> detects mTLS CertificateRequest & AcceptableCAs!
	runNoMTLS := engine.ScanTargetWithContext(context.Background(), target, "test", nil, ProbeContext{
		Exposure:     domain.ExposureInternal,
		CustomRoots:  caPool,
		CABundleName: "corp-root",
	})
	if len(runNoMTLS.Probes) == 0 || !runNoMTLS.Probes[0].MTLSRequested {
		t.Fatalf("expected mTLS CertificateRequest detection without client cert, got probes=%+v", runNoMTLS.Probes)
	}

	// 2. Probe WITH Enterprise Root CA bundle + mTLS client cert -> trusted, HNDL-protected, private PKI CT-exempt, high agility!
	runWithMTLS := engine.ScanTargetWithContext(context.Background(), target, "test", nil, ProbeContext{
		Exposure:        domain.ExposureInternal,
		CustomRoots:     caPool,
		CABundleName:    "corp-root",
		ClientCert:      &cliCert,
		MTLSProfileName: "probe-client",
	})
	if !runWithMTLS.TCPReachable {
		t.Fatalf("expected reachable TCP mTLS probe, err=%s", runWithMTLS.ErrorMessage)
	}
	if !runWithMTLS.PQCAssessment.Authentication.ChainTrusted {
		t.Fatalf("expected Enterprise CA bundle trust verification to succeed")
	}
	if !strings.HasPrefix(runWithMTLS.PQCAssessment.Authentication.TrustSource, "enterprise_ca_bundle") {
		t.Fatalf("expected enterprise_ca_bundle trust source, got %q", runWithMTLS.PQCAssessment.Authentication.TrustSource)
	}
	if !runWithMTLS.PQCAssessment.Authentication.CTNotApplicable {
		t.Fatalf("expected CTNotApplicable=true for internal private PKI target")
	}
	if !runWithMTLS.PQCAssessment.Confidentiality.HNDLProtected {
		t.Fatalf("expected X25519MLKEM768 hybrid PQC over loopback TLS 1.3")
	}
	if !runWithMTLS.Probes[0].MTLSAuthenticated || runWithMTLS.Probes[0].MTLSDetails.HTTPStatus != 204 {
		t.Fatalf("expected confirmed client request %+v", runWithMTLS.Probes[0].MTLSDetails)
	}
	if runWithMTLS.AgilityAssessment.Score < 85 {
		t.Fatalf("expected high agility score (>=85) for 30-day short-lived hybrid PQC internal service, got %d (%s)", runWithMTLS.AgilityAssessment.Score, runWithMTLS.AgilityAssessment.Grade)
	}
}

func TestPostgresAndSMTPSTARTTLS(t *testing.T) {
	_, caPool, srvCert, _ := generatePrivatePKIFixture(t)

	// 1. Mock PostgreSQL server supporting SSLRequest ('S') -> TLS 1.3 X25519MLKEM768
	pgLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("pg listen: %v", err)
	}
	defer pgLn.Close()
	go func() {
		for {
			c, err := pgLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 8)
				if _, err := io.ReadFull(conn, buf); err != nil {
					return
				}
				_, _ = conn.Write([]byte{'S'})
				tlsConn := tls.Server(conn, &tls.Config{
					Certificates:     []tls.Certificate{srvCert},
					MinVersion:       tls.VersionTLS13,
					CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
				})
				_ = tlsConn.Handshake()
			}(c)
		}
	}()

	pgPort := pgLn.Addr().(*net.TCPAddr).Port
	probe := ProbeSTARTTLS(context.Background(), uuid.New(), uuid.New(), domain.ProtocolPostgres, "127.0.0.1", pgPort, "internal-api.corp.local", ProbeContext{
		Exposure:     domain.ExposureInternal,
		CustomRoots:  caPool,
		CABundleName: "corp-root",
	}, 3*time.Second)

	if !probe.Reachable || !probe.STARTTLSSupported || !probe.Trusted || !probe.KeyExchangeIsPQC {
		t.Fatalf("expected trusted hybrid PQC PostgreSQL STARTTLS probe, got reachable=%t starttls=%t trusted=%t pqc=%t err=%s",
			probe.Reachable, probe.STARTTLSSupported, probe.Trusted, probe.KeyExchangeIsPQC, probe.ErrorMessage)
	}

	// 2. Mock PostgreSQL server declining SSLRequest ('N') -> STARTTLSSupported=false + AT_RISK
	pgPlainLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("pg plain listen: %v", err)
	}
	defer pgPlainLn.Close()
	go func() {
		c, err := pgPlainLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 8)
		_, _ = io.ReadFull(c, buf)
		_, _ = c.Write([]byte{'N'})
	}()

	engine := NewEngine(EngineOptions{ProbeTimeout: 3 * time.Second})
	plainRun := engine.ScanTarget(context.Background(), domain.Target{
		ID:       uuid.New(),
		Hostname: "127.0.0.1",
		Port:     pgPlainLn.Addr().(*net.TCPAddr).Port,
		Exposure: domain.ExposureInternal,
		Protocol: domain.ProtocolPostgres,
	}, "test", nil)
	if plainRun.PQCAssessment.OverallPosture != domain.OverallAtRisk {
		t.Fatalf("expected AT_RISK for plaintext PostgreSQL, got %s", plainRun.PQCAssessment.OverallPosture)
	}

	// 3. Mock SMTP server supporting STARTTLS
	smtpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("smtp listen: %v", err)
	}
	defer smtpLn.Close()
	go func() {
		c, err := smtpLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		_, _ = c.Write([]byte("220 mail.corp.local ESMTP\r\n"))
		_, _ = r.ReadString('\n') // EHLO
		_, _ = c.Write([]byte("250-mail.corp.local\r\n250 STARTTLS\r\n"))
		_, _ = r.ReadString('\n') // STARTTLS
		_, _ = c.Write([]byte("220 Ready to start TLS\r\n"))
		tlsConn := tls.Server(c, &tls.Config{
			Certificates:     []tls.Certificate{srvCert},
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		})
		_ = tlsConn.Handshake()
	}()

	smtpProbe := ProbeSTARTTLS(context.Background(), uuid.New(), uuid.New(), domain.ProtocolSMTP, "127.0.0.1", smtpLn.Addr().(*net.TCPAddr).Port, "internal-api.corp.local", ProbeContext{
		Exposure:     domain.ExposureInternal,
		CustomRoots:  caPool,
		CABundleName: "corp-root",
	}, 3*time.Second)
	if !smtpProbe.Reachable || !smtpProbe.STARTTLSSupported || !smtpProbe.Trusted {
		t.Fatalf("expected trusted SMTP STARTTLS probe, got reachable=%t starttls=%t trusted=%t err=%s",
			smtpProbe.Reachable, smtpProbe.STARTTLSSupported, smtpProbe.Trusted, smtpProbe.ErrorMessage)
	}
}

func TestSSHProbePQCKEXINIT(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ssh listen: %v", err)
	}
	defer ln.Close()

	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = c.Write([]byte("SSH-2.0-OpenSSH_9.9p1\r\n"))
		_, _ = bufio.NewReader(c).ReadString('\n')

		// Build RFC 4253 SSH_MSG_KEXINIT payload.
		var payload []byte
		payload = append(payload, 20)                  // SSH_MSG_KEXINIT
		payload = append(payload, make([]byte, 16)...) // random cookie
		appendNameList := func(s string) {
			b := make([]byte, 4)
			binary.BigEndian.PutUint32(b, uint32(len(s)))
			payload = append(payload, b...)
			payload = append(payload, []byte(s)...)
		}
		appendNameList("mlkem768x25519-sha256,curve25519-sha256")
		appendNameList("ssh-ed25519,rsa-sha2-512")
		appendNameList("aes256-gcm@openssh.com,chacha20-poly1305@openssh.com")
		appendNameList("aes256-gcm@openssh.com,chacha20-poly1305@openssh.com")
		appendNameList("hmac-sha2-256-etm@openssh.com")
		appendNameList("hmac-sha2-256-etm@openssh.com")
		appendNameList("none")
		appendNameList("none")
		appendNameList("")
		appendNameList("")
		payload = append(payload, 0, 0, 0, 0, 0) // first_kex_packet_follows + reserved

		padLen := byte(8 - ((len(payload) + 5) % 8))
		if padLen < 4 {
			padLen += 8
		}
		pktLen := uint32(1 + len(payload) + int(padLen))
		hdr := make([]byte, 5)
		binary.BigEndian.PutUint32(hdr[0:4], pktLen)
		hdr[4] = padLen
		_, _ = c.Write(hdr)
		_, _ = c.Write(payload)
		_, _ = c.Write(make([]byte, padLen))
	}()

	probe := ProbeSSH(context.Background(), uuid.New(), uuid.New(), "127.0.0.1", ln.Addr().(*net.TCPAddr).Port, 3*time.Second)
	if !probe.Reachable || !probe.KeyExchangeIsPQC || probe.KeyExchangeGroup != "mlkem768x25519-sha256" {
		t.Fatalf("expected hybrid PQC SSH KEXINIT mlkem768x25519-sha256, got reachable=%t pqc=%t kex=%q err=%s",
			probe.Reachable, probe.KeyExchangeIsPQC, probe.KeyExchangeGroup, probe.ErrorMessage)
	}
	if probe.SSHDetails == nil || len(probe.SSHDetails.WeakAlgsOffered) != 0 {
		t.Fatalf("expected zero weak SSH algorithms, got %+v", probe.SSHDetails)
	}
}

func TestCIDRDiscoverySweepAndSSRFBlock(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	port := ln.Addr().(*net.TCPAddr).Port
	pol := security.DefaultEnterprisePolicy()

	services, scanned, err := SweepCIDR(context.Background(), "127.0.0.1/32", []int{port}, pol, time.Second)
	if err != nil || scanned != 1 || len(services) != 1 || services[0].Port != port {
		t.Fatalf("expected 1 discovered service on 127.0.0.1:%d, got services=%+v scanned=%d err=%v", port, services, scanned, err)
	}

	// Cloud metadata CIDR MUST be rejected by SSRF guardrail!
	if _, _, err := SweepCIDR(context.Background(), "169.254.169.254/32", []int{80}, pol, time.Second); err == nil {
		t.Fatalf("expected cloud metadata CIDR 169.254.169.254/32 to be blocked")
	}
}

func TestMTLSPathAndEnvConfinement(t *testing.T) {
	pol := MTLSLoaderPolicy{
		AllowedDir: "/etc/keypath/mtls",
		EnvPrefix:  DefaultMTLSEnvPrefix,
	}

	// Path traversal & outside-dir files MUST fail.
	badRefs := []string{
		"file:/etc/passwd",
		"file:/etc/keypath/mtls/../../etc/shadow",
		"file:relative/client.key",
		"env:DATABASE_URL",
		"env:KEYPATH_JWT_SECRET",
		"env:KEYPATH_API_KEYS",
		"env:bad-var-name",
		"raw-private-key-data",
	}
	for _, ref := range badRefs {
		if err := ValidateMTLSSourceReferenceWithPolicy(ref, pol); err == nil {
			t.Fatalf("expected confined mTLS policy to reject %q", ref)
		}
	}

	// Confined file & prefixed env MUST pass.
	goodRefs := []string{
		"file:/etc/keypath/mtls/client.crt",
		"file:/etc/keypath/mtls/prod/client.key",
		"env:KEYPATH_MTLS_PROD_CERT",
		"env:KEYPATH_MTLS_PROD_KEY",
	}
	for _, ref := range goodRefs {
		if err := ValidateMTLSSourceReferenceWithPolicy(ref, pol); err != nil {
			t.Fatalf("expected confined mTLS policy to allow %q, got %v", ref, err)
		}
	}
}
