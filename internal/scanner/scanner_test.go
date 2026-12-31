package scanner

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"math/big"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/sarkarbikram90/keypath-discovery/internal/domain"
)

func buildTestSCTList(logIDs [][]byte, ts time.Time) []byte {
	var body []byte
	for _, id := range logIDs {
		var sct []byte
		sct = append(sct, 0) // v1
		sct = append(sct, id...)
		tsBuf := make([]byte, 8)
		binary.BigEndian.PutUint64(tsBuf, uint64(ts.UnixMilli()))
		sct = append(sct, tsBuf...)
		sct = append(sct, 0, 0)             // 0-length extensions
		sct = append(sct, 4, 3)             // SHA256 + ECDSA
		sct = append(sct, 0, 4, 1, 2, 3, 4) // 4-byte dummy signature

		lenBuf := make([]byte, 2)
		binary.BigEndian.PutUint16(lenBuf, uint16(len(sct)))
		body = append(body, lenBuf...)
		body = append(body, sct...)
	}

	totalBuf := make([]byte, 2)
	binary.BigEndian.PutUint16(totalBuf, uint16(len(body)))
	return append(totalBuf, body...)
}

func makeTestCert(t *testing.T, cn, issuerCN string, lifetimeDays int, key *ecdsa.PrivateKey, withSCTs bool) *x509.Certificate {
	t.Helper()
	if key == nil {
		var err error
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("generate key: %v", err)
		}
	}
	now := time.Now().UTC().Truncate(time.Second)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(123456),
		Subject:      pkix.Name{CommonName: cn},
		Issuer:       pkix.Name{CommonName: issuerCN},
		DNSNames:     []string{cn, "api." + cn},
		NotBefore:    now.Add(-24 * time.Hour),
		NotAfter:     now.Add(time.Duration(lifetimeDays-1) * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	if withSCTs {
		// Use 3 genuine Chrome-trusted LogIDs (Cloudflare Nimbus2027, DigiCert Wyvern2027h1, DigiCert Sphinx2027h1).
		id1, _ := base64.StdEncoding.DecodeString("TGPcmOWcHauI9h6KPd6uj6tEozd7X5uUw/uhnPzBviY=")
		id2, _ := base64.StdEncoding.DecodeString("ABpdGhwtk3W2SFV4+C9xoa5u7zl9KXyK4xV7yt7hoB4=")
		id3, _ := base64.StdEncoding.DecodeString("RqI5Z8YNtkaHxm89+ZmUdpOmphEghFfVVefj0KHZtkY=")
		sctList := buildTestSCTList([][]byte{id1, id2, id3}, now)
		octets, err := asn1.Marshal(sctList)
		if err != nil {
			t.Fatalf("marshal SCT octets: %v", err)
		}
		tmpl.ExtraExtensions = []pkix.Extension{
			{Id: oidX509SCTList, Value: octets},
		}
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	return parsed
}

func TestParseCertificateAndEmbeddedSCTs(t *testing.T) {
	now := time.Now().UTC()
	cert := makeTestCert(t, "www.example.com", "Test CA", 198, nil, true)

	rec := ParseCertificate(cert, now)
	if rec.SubjectCN != "www.example.com" {
		t.Fatalf("expected CN www.example.com, got %q", rec.SubjectCN)
	}
	if rec.PubKeyAlg != "ECDSA" || rec.PubKeyBits != 256 {
		t.Fatalf("expected ECDSA-256, got %s-%d", rec.PubKeyAlg, rec.PubKeyBits)
	}
	if rec.CABLifetimeStatus != PublicValidity(cert.NotBefore, cert.NotAfter, false) {
		t.Fatalf("expected COMPLIANT_200D for 198-day cert, got %s", rec.CABLifetimeStatus)
	}
	if rec.EmbeddedSCTCount != 3 {
		t.Fatalf("expected 3 embedded SCTs, got %d", rec.EmbeddedSCTCount)
	}
	if len(rec.CertSHA256) != 64 || len(rec.SPKISHA256) != 64 {
		t.Fatalf("expected 64-char hex fingerprints, got cert=%d spki=%d", len(rec.CertSHA256), len(rec.SPKISHA256))
	}

	scts := ParseEmbeddedSCTs(cert, rec.CertSHA256)
	compliant, distinctLogs, distinctOps := EvaluateCTCompliance(scts, rec.LifetimeDays)
	if compliant || distinctLogs != 3 || distinctOps != 2 {
		t.Fatalf("dummy signatures must stay unverified with 3 recognized logs across 2 operators (Cloudflare + DigiCert), got compliant=%t logs=%d ops=%d", compliant, distinctLogs, distinctOps)
	}

	// Fabricated / unrecognized LogIDs MUST NOT pass CT compliance!
	fakeSCTs := []domain.SCTRecord{
		{LogIDBase64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", RecognizedLog: false, Source: "x509_embedded"},
		{LogIDBase64: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=", RecognizedLog: false, Source: "x509_embedded"},
		{LogIDBase64: "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=", RecognizedLog: false, Source: "x509_embedded"},
	}
	if ok, _, _ := EvaluateCTCompliance(fakeSCTs, 90); ok {
		t.Fatalf("expected unrecognized/fabricated SCT LogIDs to fail CT compliance")
	}
}

func TestDualPlanePQCAndTransportDivergence(t *testing.T) {
	now := time.Now().UTC()
	leaf := domain.CertificateRecord{
		CertSHA256:        "aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111",
		SPKISHA256:        "bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222",
		SubjectCN:         "www.amazon.in",
		IssuerCN:          "Amazon RSA 2048 M04",
		PubKeyAlg:         "RSA",
		PubKeyBits:        2048,
		SigAlg:            "SHA256-RSA",
		LifetimeDays:      198,
		CABLifetimeStatus: "COMPLIANT_200D",
		NotAfter:          now.Add(180 * 24 * time.Hour),
	}
	certs := map[string]domain.CertificateRecord{leaf.CertSHA256: leaf}

	// Simulate QUIC negotiating hybrid PQC (X25519MLKEM768) while TCP only negotiated X25519!
	probes := []domain.TransportProbe{
		{
			ID:           uuid.New(),
			Transport:    domain.TransportTCPTLS,
			ProbeProfile: "default", ProbedAt: now,
			Reachable:           true,
			TLSVersion:          "TLS 1.3",
			CipherSuite:         "TLS_AES_128_GCM_SHA256",
			CipherAEADBits:      128,
			KeyExchangeGroup:    "X25519",
			KeyExchangeIsPQC:    false,
			KeyExchangeIsHybrid: false,
			ServerSigScheme:     "RSA-PSS (SHA-256/384)",
			Trusted:             true,
			LeafCertSHA256:      leaf.CertSHA256,
		},
		{
			ID:           uuid.New(),
			Transport:    domain.TransportQUICHTTP3,
			ProbeProfile: "default", ProbedAt: now,
			Reachable:           true,
			TLSVersion:          "TLS 1.3",
			CipherSuite:         "TLS_AES_128_GCM_SHA256",
			CipherAEADBits:      128,
			KeyExchangeGroup:    "X25519MLKEM768",
			KeyExchangeIsPQC:    true,
			KeyExchangeIsHybrid: true,
			ServerSigScheme:     "RSA-PSS (SHA-256/384)",
			Trusted:             true,
			LeafCertSHA256:      leaf.CertSHA256,
		},
	}

	diverged, reasons := ComputeTransportDivergence(probes, certs)
	if !diverged || len(reasons) == 0 {
		t.Fatalf("expected transport PQC divergence to be detected")
	}

	pqc := AssessDualPlanePQC(probes, certs, now)
	if pqc.OverallPosture != "INCOMPLETE_COVERAGE" || pqc.Confidentiality.HNDLProtected || pqc.Coverage.Hybrid != 1 || pqc.Coverage.Classical != 1 {
		t.Fatalf("expected incomplete coverage, got %s", pqc.OverallPosture)
	}
	if pqc.Confidentiality.Status != "PARTIAL_OR_UNKNOWN" {
		t.Fatalf("expected partial confidentiality, got %s", pqc.Confidentiality.Status)
	}
	if pqc.Confidentiality.TransportParity != "QUIC_AHEAD" {
		t.Fatalf("expected QUIC_AHEAD parity, got %s", pqc.Confidentiality.TransportParity)
	}
	if pqc.Authentication.Status != domain.AuthPQCClassicalModern {
		t.Fatalf("expected CLASSICAL_MODERN authentication, got %s", pqc.Authentication.Status)
	}
	if pqc.Authentication.QuantumResistantAuth {
		t.Fatalf("expected QuantumResistantAuth=false for RSA-2048")
	}
}

func TestDriftDetectionKeyReuseVsRotation(t *testing.T) {
	now := time.Now().UTC()
	target := domain.Target{ID: uuid.New(), Hostname: "api.example.com", Port: 443}

	prevCert := domain.CertificateRecord{
		CertSHA256: "1111111111111111111111111111111111111111111111111111111111111111",
		SPKISHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		IssuerCN:   "Amazon RSA 2048 M04",
		NotAfter:   now.Add(100 * 24 * time.Hour),
	}
	// Renewed cert with SAME SPKI (key reused!) and different issuer.
	currCert := domain.CertificateRecord{
		CertSHA256: "2222222222222222222222222222222222222222222222222222222222222222",
		SPKISHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		IssuerCN:   "GeoTrust TLS RSA CA G1",
		NotAfter:   now.Add(198 * 24 * time.Hour),
	}

	prevRun := &domain.ScanRun{
		ID:           uuid.New(),
		Probes:       []domain.TransportProbe{{Reachable: true, LeafCertSHA256: prevCert.CertSHA256}},
		Certificates: []domain.CertificateRecord{prevCert},
	}
	currRun := &domain.ScanRun{
		ID:              uuid.New(),
		ObservedIssuers: []string{"Amazon RSA 2048 M04", "GeoTrust TLS RSA CA G1"},
		Probes:          []domain.TransportProbe{{Reachable: true, LeafCertSHA256: currCert.CertSHA256}},
		Certificates:    []domain.CertificateRecord{currCert},
	}

	events := DetectDriftEvents(target, currRun, prevRun, map[string]domain.CertificateRecord{currCert.CertSHA256: currCert}, now)
	foundTypes := make(map[domain.DriftEventType]bool)
	for _, ev := range events {
		foundTypes[ev.EventType] = true
	}

	if !foundTypes[domain.DriftRenewalKeyReused] {
		t.Fatalf("expected RENEWAL_KEY_REUSED event")
	}
	if !foundTypes[domain.DriftIssuerChanged] {
		t.Fatalf("expected ISSUER_CHANGED event")
	}
	if !foundTypes[domain.DriftMultiIssuerDetected] {
		t.Fatalf("expected MULTI_ISSUER_DETECTED event")
	}
}

func TestParseAltSvcQUICPort(t *testing.T) {
	if got := ParseAltSvcQUICPort(`h3=":443"; ma=86400, h3-29=":443"; ma=86400`); got != 443 {
		t.Fatalf("expected 443, got %d", got)
	}
	if got := ParseAltSvcQUICPort(`h2=":443", h3=":8443"; ma=3600`); got != 8443 {
		t.Fatalf("expected 8443, got %d", got)
	}
	if got := ParseAltSvcQUICPort(`h2=":443"`); got != 0 {
		t.Fatalf("expected 0, got %d", got)
	}
}
