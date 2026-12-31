package security

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"
)

// Role models RBAC authorization levels for enterprise deployments.
type Role string

const (
	RoleViewer   Role = "viewer"
	RoleOperator Role = "operator"
	RoleAdmin    Role = "admin"
)

func roleRank(r Role) int {
	switch r {
	case RoleAdmin:
		return 3
	case RoleOperator:
		return 2
	case RoleViewer:
		return 1
	default:
		return 0
	}
}

// Principal represents the authenticated caller attached to request context.
type Principal struct {
	Subject    string `json:"subject"`
	Role       Role   `json:"role"`
	AuthMethod string `json:"auth_method"`
}

type ctxKey struct{}

// PrincipalFromContext extracts the authenticated Principal if present.
func PrincipalFromContext(ctx context.Context) Principal {
	if p, ok := ctx.Value(ctxKey{}).(Principal); ok {
		return p
	}
	return Principal{Subject: "anonymous", Role: RoleViewer, AuthMethod: "none"}
}

// AuthConfig configures API authentication & RBAC.
type AuthConfig struct {
	Mode          string // "none", "apikey", "jwt"
	APIKeysRaw    string // comma-separated "role:secret" pairs
	JWTHMACSecret string
	JWTIssuer     string
	JWTAudience   string
}

// Authenticator enforces API key or HS256 JWT authentication and RBAC role checks.
type Authenticator struct {
	mode      string
	apiKeys   []apiKeyEntry
	jwtSecret []byte
	jwtIssuer string
	jwtAud    string
	logger    *slog.Logger
}

type apiKeyEntry struct {
	role Role
	key  string
	name string
}

// NewAuthenticator builds an Authenticator from AuthConfig.
func NewAuthenticator(cfg AuthConfig, logger *slog.Logger) (*Authenticator, error) {
	if logger == nil {
		logger = slog.Default()
	}
	mode := strings.ToLower(strings.TrimSpace(cfg.Mode))
	if mode == "" {
		mode = "none"
	}

	a := &Authenticator{
		mode:      mode,
		jwtSecret: []byte(cfg.JWTHMACSecret),
		jwtIssuer: strings.TrimSpace(cfg.JWTIssuer),
		jwtAud:    strings.TrimSpace(cfg.JWTAudience),
		logger:    logger,
	}

	switch mode {
	case "none":
		// Caller (cmd/api) enforces fail-closed check in production mode.
	case "apikey":
		for idx, pair := range strings.Split(cfg.APIKeysRaw, ",") {
			pair = strings.TrimSpace(pair)
			if pair == "" {
				continue
			}
			parts := strings.SplitN(pair, ":", 2)
			if len(parts) != 2 || strings.TrimSpace(parts[1]) == "" {
				return nil, fmt.Errorf("invalid KEYPATH_API_KEYS entry #%d (expected role:key)", idx+1)
			}
			role := Role(strings.ToLower(strings.TrimSpace(parts[0])))
			if roleRank(role) == 0 {
				return nil, fmt.Errorf("unknown role %q in KEYPATH_API_KEYS", parts[0])
			}
			keyVal := strings.TrimSpace(parts[1])
			if len(keyVal) < 6 {
				return nil, fmt.Errorf("API key #%d is too short", idx+1)
			}
			a.apiKeys = append(a.apiKeys, apiKeyEntry{
				role: role,
				key:  keyVal,
				name: fmt.Sprintf("apikey-%s-%d", role, idx+1),
			})
		}
		if len(a.apiKeys) == 0 {
			return nil, errors.New("KEYPATH_AUTH_MODE=apikey requires at least one entry in KEYPATH_API_KEYS")
		}
	case "jwt":
		if len(a.jwtSecret) < 32 {
			return nil, errors.New("KEYPATH_AUTH_MODE=jwt requires KEYPATH_JWT_SECRET (>= 32 bytes for HS256)")
		}
	default:
		return nil, fmt.Errorf("unsupported KEYPATH_AUTH_MODE %q (expected none, apikey, or jwt)", mode)
	}

	return a, nil
}

// Mode returns the configured authentication mode.
func (a *Authenticator) Mode() string {
	if a == nil {
		return "none"
	}
	return a.mode
}

// AuthenticateMiddleware authenticates incoming API requests and stores Principal in context.
func (a *Authenticator) AuthenticateMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a == nil || a.mode == "none" {
			ctx := context.WithValue(r.Context(), ctxKey{}, Principal{
				Subject:    "local-admin",
				Role:       RoleAdmin,
				AuthMethod: "none",
			})
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}

		// Allow unauthenticated Kubernetes liveness/readiness probes.
		if r.URL.Path == "/healthz" || r.URL.Path == "/readyz" {
			next.ServeHTTP(w, r)
			return
		}

		var principal Principal
		var err error

		switch a.mode {
		case "apikey":
			principal, err = a.verifyAPIKey(r)
		case "jwt":
			principal, err = a.verifyJWT(r)
		default:
			err = fmt.Errorf("unsupported auth mode %q", a.mode)
		}

		if err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "unauthorized: " + err.Error()})
			return
		}

		ctx := context.WithValue(r.Context(), ctxKey{}, principal)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// RequireRole returns a middleware enforcing minimum RBAC role with structured audit logging.
func (a *Authenticator) RequireRole(minRole Role) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p := PrincipalFromContext(r.Context())
			if roleRank(p.Role) < roleRank(minRole) {
				if a != nil && a.logger != nil {
					a.logger.Warn("rbac access denied",
						"subject", p.Subject,
						"role", p.Role,
						"required_role", minRole,
						"method", r.Method,
						"path", r.URL.Path,
					)
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(map[string]string{
					"error": fmt.Sprintf("forbidden: requires %s role (caller has %s)", minRole, p.Role),
				})
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func (a *Authenticator) verifyAPIKey(r *http.Request) (Principal, error) {
	token := strings.TrimSpace(r.Header.Get("X-API-Key"))
	if token == "" {
		authHdr := strings.TrimSpace(r.Header.Get("Authorization"))
		if strings.HasPrefix(strings.ToLower(authHdr), "bearer ") {
			token = strings.TrimSpace(authHdr[7:])
		}
	}
	// Restrict query-string credentials strictly to the EventSource SSE endpoint
	// (browser EventSource API does not allow custom headers).
	if token == "" && r.URL.Path == "/api/v1/events/stream" {
		token = strings.TrimSpace(r.URL.Query().Get("api_key"))
	}
	if token == "" {
		return Principal{}, errors.New("missing X-API-Key or Bearer token")
	}

	tokenBytes := []byte(token)
	var matched *apiKeyEntry
	// Always scan all configured entries to avoid timing leaks on list position.
	for i := range a.apiKeys {
		if subtle.ConstantTimeCompare(tokenBytes, []byte(a.apiKeys[i].key)) == 1 {
			matched = &a.apiKeys[i]
		}
	}
	if matched != nil {
		return Principal{
			Subject:    matched.name,
			Role:       matched.role,
			AuthMethod: "apikey",
		}, nil
	}
	return Principal{}, errors.New("invalid API key")
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
}

// audienceClaim supports RFC 7519 string OR string-array "aud" claims.
type audienceClaim []string

func (ac *audienceClaim) UnmarshalJSON(data []byte) error {
	var single string
	if err := json.Unmarshal(data, &single); err == nil {
		*ac = []string{single}
		return nil
	}
	var multi []string
	if err := json.Unmarshal(data, &multi); err == nil {
		*ac = multi
		return nil
	}
	return errors.New("invalid aud claim")
}

func (ac audienceClaim) contains(target string) bool {
	for _, a := range ac {
		if a == target {
			return true
		}
	}
	return false
}

type jwtClaims struct {
	Sub  string        `json:"sub"`
	Role string        `json:"role"`
	Iss  string        `json:"iss"`
	Aud  audienceClaim `json:"aud"`
	Exp  int64         `json:"exp"`
	Nbf  int64         `json:"nbf"`
}

func (a *Authenticator) verifyJWT(r *http.Request) (Principal, error) {
	authHdr := strings.TrimSpace(r.Header.Get("Authorization"))
	token := ""
	if strings.HasPrefix(strings.ToLower(authHdr), "bearer ") {
		token = strings.TrimSpace(authHdr[7:])
	}
	// Restrict query-string JWTs strictly to the SSE stream endpoint.
	if token == "" && r.URL.Path == "/api/v1/events/stream" {
		token = strings.TrimSpace(r.URL.Query().Get("token"))
	}
	if token == "" {
		return Principal{}, errors.New("missing Bearer JWT")
	}

	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return Principal{}, errors.New("malformed JWT")
	}

	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return Principal{}, errors.New("invalid JWT header encoding")
	}
	var hdr jwtHeader
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil || hdr.Alg != "HS256" {
		return Principal{}, errors.New("unsupported JWT algorithm (expected HS256)")
	}

	mac := hmac.New(sha256.New, a.jwtSecret)
	mac.Write([]byte(parts[0] + "." + parts[1]))
	expectedSig := mac.Sum(nil)

	gotSig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || !hmac.Equal(gotSig, expectedSig) {
		return Principal{}, errors.New("invalid JWT signature")
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Principal{}, errors.New("invalid JWT payload encoding")
	}
	var claims jwtClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return Principal{}, errors.New("invalid JWT claims")
	}

	now := time.Now().Unix()
	// Strictly require exp claim — reject non-expiring JWTs.
	if claims.Exp <= 0 {
		return Principal{}, errors.New("JWT missing required exp claim")
	}
	if now > claims.Exp {
		return Principal{}, errors.New("JWT expired")
	}
	if claims.Nbf > 0 && now < claims.Nbf {
		return Principal{}, errors.New("JWT not yet valid")
	}
	if a.jwtIssuer != "" && claims.Iss != a.jwtIssuer {
		return Principal{}, errors.New("JWT issuer mismatch")
	}
	if a.jwtAud != "" && !claims.Aud.contains(a.jwtAud) {
		return Principal{}, errors.New("JWT audience mismatch")
	}

	role := Role(strings.ToLower(strings.TrimSpace(claims.Role)))
	if roleRank(role) == 0 {
		role = RoleViewer
	}
	sub := claims.Sub
	if sub == "" {
		sub = "jwt-user"
	}

	return Principal{
		Subject:    sub,
		Role:       role,
		AuthMethod: "jwt",
	}, nil
}

// SignHS256JWT is a helper for tests and local CLI token generation.
func SignHS256JWT(secret string, sub string, role Role, iss, aud string, ttl time.Duration) string {
	var audClaim audienceClaim
	if aud != "" {
		audClaim = audienceClaim{aud}
	}
	var exp int64
	if ttl > 0 {
		exp = time.Now().Add(ttl).Unix()
	}
	hdr, _ := json.Marshal(jwtHeader{Alg: "HS256", Typ: "JWT"})
	claims, _ := json.Marshal(jwtClaims{
		Sub:  sub,
		Role: string(role),
		Iss:  iss,
		Aud:  audClaim,
		Exp:  exp,
	})
	p0 := base64.RawURLEncoding.EncodeToString(hdr)
	p1 := base64.RawURLEncoding.EncodeToString(claims)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(p0 + "." + p1))
	p2 := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return p0 + "." + p1 + "." + p2
}
