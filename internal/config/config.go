package config

import (
	"os"
	"strconv"
	"strings"
	"time"
)

// Config holds 12-factor configuration for the CipherMolt API & Worker services.
type Config struct {
	// Service runtime
	Environment string
	LogLevel    string
	HTTPAddr    string
	MetricsAddr string // Dedicated internal port for Prometheus /metrics on API
	CORSOrigins []string

	// Storage
	StorageMode string // "postgres" (default) or "memory" (ephemeral dev preview)
	DatabaseURL string
	DBMaxConns  int32
	DBMinConns  int32

	// Worker & Scheduler
	WorkerID           string
	WorkerConcurrency  int
	PollInterval       time.Duration
	LeaseDuration      time.Duration
	SchedulerInterval  time.Duration
	EnableEmbeddedWork bool

	// Scanner tuning & Private PKI
	ProbeTimeout    time.Duration
	MaxIPsPerTarget int
	CTQueryTimeout  time.Duration
	CTBaseURL       string
	RateLimitPerMin int
	MaxSyncScans    int
	CustomCAFile    string // Optional default Enterprise Root CA PEM bundle path
	MTLSAllowedDir  string // Strict directory confinement for mTLS file: sources

	// Enterprise Network Guardrails (SSRF & CIDR scope enforcement)
	AllowedCIDRs       []string // If non-empty, ONLY IPs inside these CIDRs may be probed
	BlockedCIDRs       []string // Additional blocked CIDRs
	TrustedProxies     []string // CIDRs trusted to supply X-Forwarded-For / X-Real-IP
	BlockCloudMetadata bool     // Default true: blocks AWS/GCP/Azure/Alibaba metadata endpoints
	AllowPrivateIPs    bool     // Default true for internal enterprise deployments; set false for public SaaS

	// Enterprise Auth & RBAC
	AuthMode            string // "none" (dev only), "apikey", "jwt", or "oidc"
	OIDCJWKSURL         string
	AllowInsecureNoAuth bool   // Explicit opt-in required to run AuthMode=none when KEYPATH_ENV=production
	APIKeysRaw          string // Comma-separated "role:key" pairs
	JWTHMACSecret       string // HS256 shared secret
	JWTIssuer           string
	JWTAudience         string
}

// Load reads configuration from environment variables with safe production defaults.
func Load() Config {
	hostname, _ := os.Hostname()
	if hostname == "" {
		hostname = "keypath-worker"
	}

	return Config{
		Environment:         envString("KEYPATH_ENV", "production"),
		LogLevel:            envString("KEYPATH_LOG_LEVEL", "info"),
		HTTPAddr:            envString("KEYPATH_HTTP_ADDR", ":8080"),
		MetricsAddr:         envString("KEYPATH_API_METRICS_ADDR", ":9092"),
		CORSOrigins:         envCSV("KEYPATH_CORS_ORIGINS", "http://localhost:5173,http://localhost:3000"),
		StorageMode:         envString("KEYPATH_STORAGE_MODE", "postgres"),
		DatabaseURL:         envString("DATABASE_URL", "postgres://keypath:keypath@127.0.0.1:5432/keypath_discovery?sslmode=disable"),
		DBMaxConns:          int32(envInt("KEYPATH_DB_MAX_CONNS", 25)),
		DBMinConns:          int32(envInt("KEYPATH_DB_MIN_CONNS", 5)),
		WorkerID:            envString("KEYPATH_WORKER_ID", hostname),
		WorkerConcurrency:   envInt("KEYPATH_WORKER_CONCURRENCY", 8),
		PollInterval:        envDuration("KEYPATH_POLL_INTERVAL", 2*time.Second),
		LeaseDuration:       envDuration("KEYPATH_LEASE_DURATION", 2*time.Minute),
		SchedulerInterval:   envDuration("KEYPATH_SCHEDULER_INTERVAL", 30*time.Second),
		EnableEmbeddedWork:  envBool("KEYPATH_EMBEDDED_WORKER", false),
		ProbeTimeout:        envDuration("KEYPATH_PROBE_TIMEOUT", 10*time.Second),
		MaxIPsPerTarget:     envInt("KEYPATH_MAX_IPS_PER_TARGET", 4),
		CTQueryTimeout:      envDuration("KEYPATH_CT_TIMEOUT", 20*time.Second),
		CTBaseURL:           envString("KEYPATH_CT_BASE_URL", "https://crt.sh"),
		RateLimitPerMin:     envInt("KEYPATH_RATE_LIMIT_PER_MIN", 120),
		MaxSyncScans:        envInt("KEYPATH_MAX_SYNC_SCANS", 16),
		CustomCAFile:        envString("KEYPATH_CUSTOM_CA_FILE", ""),
		MTLSAllowedDir:      envString("KEYPATH_MTLS_ALLOWED_DIR", "/etc/keypath/mtls"),
		AllowedCIDRs:        envCSV("KEYPATH_ALLOWED_CIDRS", ""),
		BlockedCIDRs:        envCSV("KEYPATH_BLOCKED_CIDRS", ""),
		TrustedProxies:      envCSV("KEYPATH_TRUSTED_PROXIES", "127.0.0.1/32,::1/128"),
		BlockCloudMetadata:  envBool("KEYPATH_BLOCK_CLOUD_METADATA", true),
		AllowPrivateIPs:     envBool("KEYPATH_ALLOW_PRIVATE_IPS", true),
		AuthMode:            envString("KEYPATH_AUTH_MODE", "none"),
		AllowInsecureNoAuth: envBool("KEYPATH_ALLOW_INSECURE_NO_AUTH", false),
		APIKeysRaw:          envString("KEYPATH_API_KEYS", ""),
		JWTHMACSecret:       envString("KEYPATH_JWT_SECRET", ""),
		OIDCJWKSURL:         envString("KEYPATH_OIDC_JWKS_URL", ""),
		JWTIssuer:           envString("KEYPATH_JWT_ISSUER", ""),
		JWTAudience:         envString("KEYPATH_JWT_AUDIENCE", ""),
	}
}

func envString(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envCSV(key, fallback string) []string {
	raw := envString(key, fallback)
	if raw == "" {
		return nil
	}
	var out []string
	for _, item := range strings.Split(raw, ",") {
		if t := strings.TrimSpace(item); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func envInt(key string, fallback int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return fallback
	}
	return n
}

func envBool(key string, fallback bool) bool {
	v := strings.TrimSpace(strings.ToLower(os.Getenv(key)))
	if v == "" {
		return fallback
	}
	return v == "true" || v == "1" || v == "yes"
}

func envDuration(key string, fallback time.Duration) time.Duration {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return fallback
	}
	return d
}
