package api

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sarkarbikram90/keypath-discovery/internal/domain"
	"github.com/sarkarbikram90/keypath-discovery/internal/scanner"
	"github.com/sarkarbikram90/keypath-discovery/internal/security"
	"github.com/sarkarbikram90/keypath-discovery/internal/store"
)

func makeDummyCAPEM(t *testing.T) string {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Acme Corp Internal Root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestEnterpriseAPIPKIProfilesBulkBlastRadiusAndRBAC(t *testing.T) {
	scanner.ConfigureMTLSPolicy(scanner.MTLSLoaderPolicy{
		AllowedDir: "/etc/keypath/mtls",
		EnvPrefix:  scanner.DefaultMTLSEnvPrefix,
	})

	repo := store.NewMemoryStore()
	engine := scanner.NewEngine(scanner.EngineOptions{
		ProbeTimeout:  3 * time.Second,
		NetworkPolicy: security.DefaultEnterprisePolicy(),
	})
	ctMon := scanner.NewCTMonitor("https://crt.sh", 3*time.Second)
	auth, err := security.NewAuthenticator(security.AuthConfig{
		Mode:       "apikey",
		APIKeysRaw: "viewer:vk_secret_123,operator:ok_secret_123,admin:ak_secret_123",
	}, nil)
	if err != nil {
		t.Fatalf("new auth: %v", err)
	}
	srv := NewServer(repo, engine, ctMon, []string{"*"}, 1000, nil, WithAuthenticator(auth))

	// 1. Viewer cannot create Enterprise CA bundle (403) or scrape public /metrics (403).
	caPayload, _ := json.Marshal(map[string]string{
		"name":       "Corp ADCS",
		"pem_bundle": makeDummyCAPEM(t),
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/ca-bundles", bytes.NewReader(caPayload))
	req.Header.Set("X-API-Key", "vk_secret_123")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer creating CA bundle, got %d", rec.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req.Header.Set("X-API-Key", "vk_secret_123")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer accessing /metrics, got %d", rec.Code)
	}

	// 2. Admin CAN create Enterprise CA bundle (201).
	req = httptest.NewRequest(http.MethodPost, "/api/v1/ca-bundles", bytes.NewReader(caPayload))
	req.Header.Set("X-API-Key", "ak_secret_123")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 for admin creating CA bundle, got %d: %s", rec.Code, rec.Body.String())
	}

	// 3. Unconfined mTLS file/env references MUST be rejected (400).
	for _, bad := range []string{
		`{"name":"bad1","cert_source":"file:/etc/passwd","key_source":"file:/etc/shadow"}`,
		`{"name":"bad2","cert_source":"env:DATABASE_URL","key_source":"env:KEYPATH_JWT_SECRET"}`,
		`{"name":"bad3","cert_source":"file:/etc/keypath/mtls/../../etc/passwd","key_source":"file:/etc/keypath/mtls/c.key"}`,
	} {
		req = httptest.NewRequest(http.MethodPost, "/api/v1/mtls-profiles", bytes.NewBufferString(bad))
		req.Header.Set("X-API-Key", "ak_secret_123")
		rec = httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 rejecting confined-violation mTLS payload %s, got %d", bad, rec.Code)
		}
	}

	// 4. Confined Zero-secret mTLS profile succeeds AND redacts BOTH cert_source & key_source in JSON.
	mtlsBody := `{"name":"mesh-probe","cert_source":"file:/etc/keypath/mtls/c.crt","key_source":"file:/etc/keypath/mtls/c.key"}`
	req = httptest.NewRequest(http.MethodPost, "/api/v1/mtls-profiles", bytes.NewBufferString(mtlsBody))
	req.Header.Set("X-API-Key", "ak_secret_123")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 for confined mTLS profile, got %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "/etc/keypath/mtls/c.key") || strings.Contains(rec.Body.String(), "/etc/keypath/mtls/c.crt") {
		t.Fatalf("raw cert_source or key_source leaked in API response: %s", rec.Body.String())
	}

	// 5. Header-injection / malformed hostname MUST be rejected (400).
	badHostBody := `{"hostname":"evil.com\"; filename=\"pwned.sh","port":443}`
	req = httptest.NewRequest(http.MethodPost, "/api/v1/targets", bytes.NewBufferString(badHostBody))
	req.Header.Set("X-API-Key", "ok_secret_123")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting malformed/injection hostname, got %d: %s", rec.Code, rec.Body.String())
	}

	// 6. Operator bulk imports internal Postgres & SSH targets.
	bulkBody := `{
		"targets": [
			{"hostname": "payments-db.corp.local", "port": 5432, "protocol": "postgres"},
			{"hostname": "bastion-01.corp.local", "port": 22, "protocol": "ssh"}
		],
		"default_exposure": "internal",
		"default_owner_team": "payments-core",
		"default_environment": "corp-internal",
		"default_criticality": "critical",
		"enqueue_scans": false
	}`
	req = httptest.NewRequest(http.MethodPost, "/api/v1/targets/bulk", bytes.NewBufferString(bulkBody))
	req.Header.Set("X-API-Key", "ok_secret_123")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 on bulk import, got %d: %s", rec.Code, rec.Body.String())
	}

	var bulkResp struct {
		CreatedCount int             `json:"created_count"`
		Targets      []domain.Target `json:"targets"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &bulkResp)
	if bulkResp.CreatedCount != 2 {
		t.Fatalf("expected 2 bulk targets created, got %d", bulkResp.CreatedCount)
	}

	// 7. Public CT sync MUST be blocked on internal targets (400).
	req = httptest.NewRequest(http.MethodPost, "/api/v1/targets/"+bulkResp.Targets[0].ID.String()+"/ct-sync", nil)
	req.Header.Set("X-API-Key", "ok_secret_123")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 blocking public CT sync on internal target, got %d", rec.Code)
	}

	// 8. Blast Radius analytics reflects internal count, owner team, and protocols.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/analytics/blast-radius", nil)
	req.Header.Set("X-API-Key", "vk_secret_123")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on blast-radius, got %d", rec.Code)
	}
	var br domain.BlastRadiusReport
	_ = json.Unmarshal(rec.Body.Bytes(), &br)
	if br.TotalEndpoints != 2 || br.InternalCount != 2 || len(br.ByOwnerTeam) != 1 || br.ByOwnerTeam[0].Key != "payments-core" {
		t.Fatalf("unexpected blast radius report: %+v", br)
	}
}

func TestRateLimiterIgnoresSpoofedXFFFromUntrustedPeer(t *testing.T) {
	repo := store.NewMemoryStore()
	engine := scanner.NewEngine(scanner.EngineOptions{ProbeTimeout: time.Second})
	ctMon := scanner.NewCTMonitor("https://crt.sh", time.Second)
	// Rate limit = 2 requests/min, trusted proxies = 127.0.0.1/32 ONLY.
	srv := NewServer(repo, engine, ctMon, []string{"*"}, 2, nil, WithTrustedProxies([]string{"127.0.0.1/32"}))

	// Untrusted peer 203.0.113.50 sends 3 requests each spoofing a DIFFERENT X-Forwarded-For IP.
	for i, fakeIP := range []string{"1.1.1.1", "2.2.2.2", "3.3.3.3"} {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/dashboard", nil)
		req.RemoteAddr = "203.0.113.50:41234"
		req.Header.Set("X-Forwarded-For", fakeIP)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if i < 2 && rec.Code != http.StatusOK {
			t.Fatalf("request %d expected 200, got %d", i+1, rec.Code)
		}
		if i == 2 && rec.Code != http.StatusTooManyRequests {
			t.Fatalf("request 3 expected 429 (spoofed XFF must be ignored), got %d", rec.Code)
		}
	}
}
