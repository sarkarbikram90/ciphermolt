package scanner

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	ct "github.com/google/certificate-transparency-go"
	logs "github.com/google/certificate-transparency-go/loglist3"
	"github.com/google/certificate-transparency-go/testdata"
	"github.com/google/uuid"
	"github.com/sarkarbikram90/keypath-discovery/internal/domain"
)

func TestRequiredPathsCountOnceAndNeverDiscardUnknown(t *testing.T) {
	now := time.Now().UTC()
	id := uuid.New()
	leaf := domain.CertificateRecord{CertSHA256: "leaf", PubKeyAlg: "RSA", PubKeyBits: 2048, SigAlg: "SHA256-RSA", LifetimeDays: 7}
	r := &domain.ScanRun{ID: uuid.New(), TargetID: id, Status: "completed", Exposure: domain.ExposureInternal, Certificates: []domain.CertificateRecord{leaf}}
	runs := map[uuid.UUID]*domain.ScanRun{id: r}
	var paths []domain.Path
	for i, client := range []string{"browser", "sdk", "legacy", "origin"} {
		tr := domain.TransportTCPTLS
		if i == 0 {
			tr = domain.TransportQUICHTTP3
		}
		paths = append(paths, domain.Path{ID: client, Profile: client, Transport: tr, TargetID: id, RequireMTLS: i == 3})
		p := domain.TransportProbe{ID: uuid.New(), ProbedAt: now, Transport: tr, ProbeProfile: client, RemoteIP: fmt.Sprintf("192.0.2.%d", i+1), LeafCertSHA256: "leaf", Trusted: true, Reachable: true, KeyExchangeGroup: "X25519", TLSVersion: "TLS 1.3", MTLSAuthenticated: i == 3}
		if i == 0 {
			p.KeyExchangeGroup = "X25519MLKEM768"
			p.KeyExchangeIsHybrid = true
			p.KeyExchangeIsPQC = true
		}
		r.Probes = append(r.Probes, p)
	}
	coverage := func() domain.Coverage { return EvaluatePaths(paths, runs, now, time.Hour) }
	if c := coverage(); c.Required != 4 || c.Hybrid != 1 || c.Classical != 3 || c.CompletePQC() {
		t.Fatalf("mixed %+v", c)
	}
	r.Probes = r.Probes[:3]
	if c := coverage(); c.Unknown != 1 || c.Classical != 2 || c.Hybrid != 1 || c.Required != 4 {
		t.Fatal(c)
	}
	r.Probes[1].KeyExchangeGroup = "X25519MLKEM768"
	r.Probes[1].KeyExchangeIsHybrid = true
	r.Probes[1].KeyExchangeIsPQC = true
	for i := 0; i < 9; i++ {
		p := r.Probes[0]
		p.ID = uuid.New()
		r.Probes = append(r.Probes, p)
	}
	if c := coverage(); c.Required != 4 || c.Hybrid != 2 || c.Observed != 3 || c.Unknown != 1 {
		t.Fatal(c)
	}
	r.Probes[3].KeyExchangeIsPQC = false
	r.Probes[3].KeyExchangeIsHybrid = false
	r.Probes[3].KeyExchangeGroup = "X25519"
	if c := coverage(); c.Mixed != 1 || c.Hybrid != 1 {
		t.Fatal(c)
	}
	if c := EvaluatePaths(paths, runs, now.Add(time.Hour), time.Hour); c.Unknown != 4 {
		t.Fatal("expired", c)
	}
	certs := map[string]domain.CertificateRecord{"leaf": leaf}
	r.Probes = r.Probes[:2]
	r.Probes[1].Trusted = false
	r.Probes[1].VerifyError = "wrong hostname"
	for range 2 {
		a := AssessDualPlanePQCWithPolicy(r.Probes, certs, r.Exposure, domain.ProtocolTLS, now)
		if a.Authentication.ChainTrusted || a.OverallPosture != domain.OverallAtRisk || a.Coverage.Untrusted != 1 || !strings.Contains(strings.Join(a.Authentication.Findings, " "), "wrong hostname") {
			t.Fatal(a)
		}
		r.Probes[0], r.Probes[1] = r.Probes[1], r.Probes[0]
	}
	r.AgilityAssessment = AssessCryptoAgility(domain.Target{Protocol: domain.ProtocolTLS}, r, certs)
	if r.AgilityAssessment.Automation != "unverified" || r.AgilityAssessment.Basis != "estimated" {
		t.Fatal(r.AgilityAssessment)
	}
	scheme, _, src := DeriveServerHandshakeSignature(tls.VersionTLS13, &leaf)
	if scheme != "RSA-PSS (hash unknown)" || !strings.Contains(src, "derived") {
		t.Fatal(scheme, src)
	}
}

func TestValidityByIssuanceWindow(t *testing.T) {
	day := 24 * time.Hour
	for _, tc := range []struct {
		date string
		life time.Duration
		want string
	}{
		{"2026-12-14", 198 * day, "COMPLIANT_200D"}, {"2027-04-01", 198 * day, "EXCEEDS_100D"},
		{"2027-03-14", 200 * day, "COMPLIANT_200D"}, {"2027-03-15", 100 * day, "COMPLIANT_100D"},
		{"2027-03-15", 100*day + time.Second, "EXCEEDS_100D"}, {"2029-03-15", 47*day + time.Second, "EXCEEDS_47D"},
		{"2026-03-14", 398 * day, "COMPLIANT_398D"}, {"2026-03-15", 200*day + time.Second, "EXCEEDS_200D"},
	} {
		start, _ := time.Parse("2006-01-02", tc.date)
		if got := PublicValidity(start, start.Add(tc.life), false); got != tc.want {
			t.Errorf("%s got %s", tc.date, got)
		}
	}
}

func TestSignedCTEvidence(t *testing.T) {
	if len(chromeLogs.logs) == 0 || len(readCTList(append([]byte(" "), logData...), listSig).logs) != 0 {
		t.Fatal("pinned log list signature")
	}
	key, err := ct.PublicKeyFromB64(testdata.LogPublicKeyB64)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(testdata.TestCertPEM))
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	rs := ParseTLSExtensionSCTs([][]byte{testdata.TestCertProof}, "leaf")
	if len(rs) != 1 {
		t.Fatalf("invalid fixture %v", rs)
	}
	now := rs[0].SCTTimestamp
	list := ctSnapshot{timestamp: now, logs: map[string]ctLogInfo{rs[0].LogIDBase64: {Key: key, Operator: "fixture", State: &logs.LogStates{Usable: &logs.LogState{}}}}}
	list.verify([]*x509.Certificate{leaf}, rs, now)
	if !rs[0].Verified || rs[0].LogState != "active" {
		t.Fatal(rs[0].Verification)
	}
	bad := append([]byte{}, testdata.TestCertProof...)
	bad[len(bad)-1] ^= 1
	rs = ParseTLSExtensionSCTs([][]byte{bad}, "leaf")
	list.verify([]*x509.Certificate{leaf}, rs, now)
	if rs[0].Verified || rs[0].Verification != "invalid_signature" {
		t.Fatalf("tampered SCT %v", rs[0])
	}
	list.verify([]*x509.Certificate{leaf}, rs, now.Add(71*24*time.Hour))
	if rs[0].Verification != "stale_list" {
		t.Fatal("stale log list")
	}
}

func TestPresentedClientIsNotAuthentication(t *testing.T) {
	_, _, _, client := generatePrivatePKIFixture(t)
	obs := newMTLSObserver(ProbeContext{ClientCert: &client, MTLSProfileName: "fixture"})
	_, err := obs.GetClientCertificate(&tls.CertificateRequestInfo{})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range []error{nil, errors.New("tls: bad certificate")} {
		d := obs.Snapshot(e)
		if d == nil || !d.Presented || d.Authenticated || d.ProfileUsed != "fixture" {
			t.Fatalf("identity status %+v", d)
		}
	}
}
