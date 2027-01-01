package security

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
)

type tokenVerifier interface {
	Verify(context.Context, string) (*oidc.IDToken, error)
}

// Both endpoints are administrator configuration, never supplied by a token.
func newOIDCVerifier(issuer, audience, jwks string) (tokenVerifier, error) {
	for _, v := range []string{issuer, jwks} {
		u, err := url.Parse(v)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" || audience == "" {
			return nil, errors.New("oidc requires HTTPS issuer, dedicated audience and HTTPS JWKS URL")
		}
	}
	client := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	keys := oidc.NewRemoteKeySet(oidc.ClientContext(context.Background(), client), jwks)
	return oidc.NewVerifier(issuer, keys, &oidc.Config{ClientID: audience, SupportedSigningAlgs: []string{"RS256", "ES256"}}), nil
}

func (a *Authenticator) verifyOIDC(r *http.Request) (Principal, error) {
	invalid := errors.New("invalid identity token or role")
	fields := strings.Fields(r.Header.Get("Authorization"))
	if len(fields) != 2 || !strings.EqualFold(fields[0], "Bearer") {
		return Principal{}, invalid
	}
	t, err := a.oidcVerifier.Verify(r.Context(), fields[1])
	if err != nil || t.Issuer != a.jwtIssuer || len(t.Audience) != 1 || t.Audience[0] != a.jwtAud || t.Subject == "" || strings.TrimSpace(t.Subject) != t.Subject || !t.Expiry.After(time.Now()) {
		return Principal{}, invalid
	}
	var grant struct {
		Role Role  `json:"ciphermolt_role"`
		Nbf  int64 `json:"nbf"`
	}
	if t.Claims(&grant) != nil || roleRank(grant.Role) == 0 || grant.Nbf > time.Now().Unix() {
		return Principal{}, invalid
	}
	return Principal{Subject: t.Issuer + "#" + t.Subject, Role: grant.Role, AuthMethod: "oidc"}, nil
}
