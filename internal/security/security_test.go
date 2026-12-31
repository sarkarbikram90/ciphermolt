package security

import (
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestNetworkPolicySSRFAndCIDRGuardrails(t *testing.T) {
	pol, err := NewNetworkPolicy(PolicyConfig{
		AllowedCIDRs:       []string{"10.0.0.0/8", "172.16.0.0/12"},
		BlockedCIDRs:       []string{"10.99.0.0/16"},
		BlockCloudMetadata: true,
		AllowPrivateIPs:    true,
	})
	if err != nil {
		t.Fatalf("new policy: %v", err)
	}

	// Cloud metadata MUST be blocked.
	if err := pol.ValidateIP(net.ParseIP("169.254.169.254")); err == nil {
		t.Fatalf("expected AWS/GCP/Azure metadata IP 169.254.169.254 to be blocked")
	}
	// Explicitly denied internal subnet MUST be blocked.
	if err := pol.ValidateIP(net.ParseIP("10.99.1.5")); err == nil {
		t.Fatalf("expected blocked CIDR 10.99.1.5 to be rejected")
	}
	// Allowed internal corporate subnet MUST pass.
	if err := pol.ValidateIP(net.ParseIP("10.20.30.40")); err != nil {
		t.Fatalf("expected allowed internal IP 10.20.30.40 to pass, got %v", err)
	}
	// Public IP outside AllowedCIDRs MUST be blocked.
	if err := pol.ValidateIP(net.ParseIP("8.8.8.8")); err == nil {
		t.Fatalf("expected IP outside KEYPATH_ALLOWED_CIDRS to be blocked")
	}

	// Public SaaS mode (AllowPrivateIPs=false) must block RFC1918.
	pubPol, err := NewNetworkPolicy(PolicyConfig{
		BlockCloudMetadata: true,
		AllowPrivateIPs:    false,
	})
	if err != nil {
		t.Fatalf("pub policy: %v", err)
	}
	if err := pubPol.ValidateIP(net.ParseIP("192.168.1.10")); err == nil {
		t.Fatalf("expected RFC1918 IP to be blocked when AllowPrivateIPs=false")
	}
	if err := pubPol.ValidateIP(net.ParseIP("99.86.207.36")); err != nil {
		t.Fatalf("expected public IP to pass, got %v", err)
	}
}

func TestAuthenticatorAPIKeyAndJWTRBAC(t *testing.T) {
	// 1. API Key RBAC
	apiAuth, err := NewAuthenticator(AuthConfig{
		Mode:       "apikey",
		APIKeysRaw: "viewer:kp_v_secret,operator:kp_o_secret,admin:kp_a_secret",
	}, nil)
	if err != nil {
		t.Fatalf("new apikey auth: %v", err)
	}

	adminHandler := apiAuth.AuthenticateMiddleware(apiAuth.RequireRole(RoleAdmin)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})))

	// Missing key -> 401
	rec := httptest.NewRecorder()
	adminHandler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/ca-bundles", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}

	// Viewer key on admin endpoint -> 403
	req := httptest.NewRequest(http.MethodPost, "/api/v1/ca-bundles", nil)
	req.Header.Set("X-API-Key", "kp_v_secret")
	rec = httptest.NewRecorder()
	adminHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer on admin route, got %d", rec.Code)
	}

	// Admin key -> 200
	req = httptest.NewRequest(http.MethodPost, "/api/v1/ca-bundles", nil)
	req.Header.Set("X-API-Key", "kp_a_secret")
	rec = httptest.NewRecorder()
	adminHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for admin key, got %d", rec.Code)
	}

	// 2. HS256 JWT RBAC
	secret := "super-secret-enterprise-hmac-key-2026"
	jwtAuth, err := NewAuthenticator(AuthConfig{
		Mode:          "jwt",
		JWTHMACSecret: secret,
		JWTIssuer:     "keypath-idp",
		JWTAudience:   "keypath-api",
	}, nil)
	if err != nil {
		t.Fatalf("new jwt auth: %v", err)
	}

	opHandler := jwtAuth.AuthenticateMiddleware(jwtAuth.RequireRole(RoleOperator)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})))

	tok := SignHS256JWT(secret, "alice@corp.internal", RoleOperator, "keypath-idp", "keypath-api", time.Hour)
	req = httptest.NewRequest(http.MethodPost, "/api/v1/discovery/cidr", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec = httptest.NewRecorder()
	opHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid operator JWT, got %d: %s", rec.Code, rec.Body.String())
	}

	// 3. JWT without exp claim MUST be rejected (non-expiring token prevention).
	noExpTok := SignHS256JWT(secret, "alice@corp.internal", RoleOperator, "keypath-idp", "keypath-api", 0)
	req = httptest.NewRequest(http.MethodPost, "/api/v1/discovery/cidr", nil)
	req.Header.Set("Authorization", "Bearer "+noExpTok)
	rec = httptest.NewRecorder()
	opHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for JWT missing exp claim, got %d", rec.Code)
	}

	// 4. Query-string credentials MUST be rejected on non-SSE REST routes (log/Referer leak prevention).
	req = httptest.NewRequest(http.MethodGet, "/api/v1/targets?api_key=kp_a_secret", nil)
	rec = httptest.NewRecorder()
	adminHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 rejecting ?api_key on non-SSE route, got %d", rec.Code)
	}

	// 5. Query-string credentials ARE permitted strictly on /api/v1/events/stream (EventSource support).
	sseHandler := apiAuth.AuthenticateMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	req = httptest.NewRequest(http.MethodGet, "/api/v1/events/stream?api_key=kp_v_secret", nil)
	rec = httptest.NewRecorder()
	sseHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for ?api_key on SSE stream route, got %d", rec.Code)
	}

	// 6. Short JWT secret (<32 bytes) MUST be rejected.
	if _, err := NewAuthenticator(AuthConfig{Mode: "jwt", JWTHMACSecret: "too-short-secret"}, nil); err == nil {
		t.Fatalf("expected NewAuthenticator to reject <32-byte HS256 JWT secret")
	}
}
