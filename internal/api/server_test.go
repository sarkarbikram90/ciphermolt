package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/sarkarbikram90/keypath-discovery/internal/domain"
	"github.com/sarkarbikram90/keypath-discovery/internal/scanner"
	"github.com/sarkarbikram90/keypath-discovery/internal/store"
)

func TestAPIWorkflowTargetsScansCertificatesCBOMDrift(t *testing.T) {
	repo := store.NewMemoryStore()
	engine := scanner.NewEngine(scanner.EngineOptions{ProbeTimeout: 5 * time.Second})
	ctMon := scanner.NewCTMonitor("https://crt.sh", 5*time.Second)
	srv := NewServer(repo, engine, ctMon, []string{"*"}, 1000, nil)

	// 1. Health & readiness checks.
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /healthz, got %d", rec.Code)
	}

	// 2. Create a monitored target.
	body := `{"hostname":"www.amazon.in","port":443,"expected_issuers":["Amazon RSA 2048 M04"],"enable_tcp":true,"enable_quic":true,"scan_now":false}`
	req = httptest.NewRequest(http.MethodPost, "/api/v1/targets", bytes.NewBufferString(body))
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 on create target, got %d: %s", rec.Code, rec.Body.String())
	}

	var createResp struct {
		Target domain.Target `json:"target"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &createResp); err != nil {
		t.Fatalf("unmarshal create target: %v", err)
	}

	// 3. Persist a synthetic scan run with dual-plane PQC + drift event so we test full read/export APIs deterministically.
	now := time.Now().UTC()
	certSHA := "aaaa1111bbbb2222cccc3333dddd4444eeee5555ffff66667777888899990000"
	spkiSHA := "1111222233334444555566667777888899990000aaaabbbbccccddddeeeeffff"
	driftID := uuid.New()
	scanRun := &domain.ScanRun{
		ID:                  uuid.New(),
		TargetID:            createResp.Target.ID,
		Hostname:            createResp.Target.Hostname,
		Port:                443,
		Status:              "completed",
		StartedAt:           now,
		CompletedAt:         &now,
		TCPReachable:        true,
		QUICReachable:       true,
		CTCompliant:         true,
		MultiIssuerDetected: true,
		ObservedIssuers:     []string{"Amazon RSA 2048 M04", "GeoTrust TLS RSA CA G1"},
		PQCAssessment: domain.DualPlanePQCAssessment{
			OverallPosture: domain.OverallPartiallyMigratedHNDL,
			Confidentiality: domain.ConfidentialityAssessment{
				Status:              domain.ConfPQCHybridDeployed,
				Score:               90,
				HNDLProtected:       true,
				TCPNegotiatedGroup:  "X25519MLKEM768",
				QUICNegotiatedGroup: "X25519MLKEM768",
				TransportParity:     "PARITY",
			},
			Authentication: domain.AuthenticationAssessment{
				Status:                domain.AuthPQCClassicalModern,
				Score:                 57,
				LeafKeyAlgorithm:      "RSA",
				LeafKeyBits:           2048,
				ServerSignatureScheme: "RSA-PSS (SHA-256/384)",
				ChainTrusted:          true,
				CTCompliant:           true,
			},
		},
		Certificates: []domain.CertificateRecord{
			{
				CertSHA256:        certSHA,
				SPKISHA256:        spkiSHA,
				SubjectCN:         "www.amazon.in",
				IssuerCN:          "Amazon RSA 2048 M04",
				NotBefore:         now.Add(-10 * 24 * time.Hour),
				NotAfter:          now.Add(188 * 24 * time.Hour),
				LifetimeDays:      198,
				PubKeyAlg:         "RSA",
				PubKeyBits:        2048,
				SigAlg:            "SHA256-RSA",
				CABLifetimeStatus: "COMPLIANT_200D",
			},
		},
		Probes: []domain.TransportProbe{
			{
				ID:                  uuid.New(),
				Transport:           domain.TransportQUICHTTP3,
				Reachable:           true,
				TLSVersion:          "TLS 1.3",
				CipherSuite:         "TLS_AES_128_GCM_SHA256",
				KeyExchangeGroup:    "X25519MLKEM768",
				KeyExchangeIsPQC:    true,
				KeyExchangeIsHybrid: true,
				NegotiatedALPN:      "h3",
				Trusted:             true,
				LeafCertSHA256:      certSHA,
			},
		},
		DriftEvents: []domain.DriftEvent{
			{
				ID:         driftID,
				TargetID:   createResp.Target.ID,
				Hostname:   createResp.Target.Hostname,
				EventType:  domain.DriftMultiIssuerDetected,
				Severity:   domain.SeverityMedium,
				Title:      "Multiple certificate issuers observed",
				DetectedAt: now,
			},
		},
	}
	scanRun.DriftEvents[0].ScanRunID = scanRun.ID
	if err := repo.SaveScanRun(context.Background(), scanRun); err != nil {
		t.Fatalf("save scan run: %v", err)
	}

	// 4. Dashboard overview should reflect the target, QUIC, Hybrid PQC, and multi-issuer counts.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/dashboard", nil)
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on dashboard, got %d", rec.Code)
	}
	var ov domain.DashboardOverview
	_ = json.Unmarshal(rec.Body.Bytes(), &ov)
	if ov.TotalTargets != 1 || ov.QUICEnabledTargets != 1 || ov.HybridPQCCapableTargets != 1 || ov.MultiIssuerCount != 1 {
		t.Fatalf("unexpected dashboard overview: %+v", ov)
	}

	// 5. Certificate lookup & SPKI genealogy.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/certificates/"+certSHA, nil)
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on cert detail, got %d", rec.Code)
	}

	// 6. Portfolio CycloneDX 1.6 CBOM export.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/cbom/export", nil)
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on CBOM export, got %d", rec.Code)
	}
	var cbomResp map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &cbomResp)
	if cbomResp["bomFormat"] != "CycloneDX" || cbomResp["specVersion"] != "1.6" {
		t.Fatalf("unexpected CBOM export header: %+v", cbomResp)
	}

	// 7. Acknowledge drift event.
	req = httptest.NewRequest(http.MethodPost, "/api/v1/drift/"+driftID.String()+"/ack", nil)
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on drift ack, got %d", rec.Code)
	}
}
