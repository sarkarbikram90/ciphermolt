package security

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"
)

func TestOIDCIdentity(t *testing.T) {
	if _, err := NewAuthenticator(AuthConfig{Mode: "oidc"}, nil); err == nil {
		t.Fatal("accepted incomplete configuration")
	}
	const issuer = "https://id.invalid"
	a, err := NewAuthenticator(AuthConfig{Mode: "oidc", JWTIssuer: issuer, JWTAudience: "console", OIDCJWKSURL: issuer + "/keys"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys := &oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{key.Public()}}
	a.oidcVerifier = oidc.NewVerifier(issuer, keys, &oidc.Config{ClientID: "console", SupportedSigningAlgs: []string{"ES256"}})
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, nil)
	if err != nil {
		t.Fatal(err)
	}
	claims := map[string]any{"sub": "alice", "iss": issuer, "aud": "console", "exp": time.Now().Add(time.Minute).Unix(), "ciphermolt_role": "operator"}
	check := func(ok bool) {
		t.Helper()
		b, _ := json.Marshal(claims)
		sig, err := signer.Sign(b)
		if err != nil {
			t.Fatal(err)
		}
		tok, err := sig.CompactSerialize()
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest("GET", "/", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		principal, err := a.verifyOIDC(req)
		if (err == nil) != ok || ok && (principal.Subject != issuer+"#alice" || principal.Role != RoleOperator) {
			t.Fatal(principal, err)
		}
	}
	check(true)
	for k, v := range map[string]any{"iss": "https://other.invalid", "aud": "another", "exp": 1, "sub": "", "ciphermolt_role": "unknown"} {
		old := claims[k]
		claims[k] = v
		check(false)
		claims[k] = old
	}
}
