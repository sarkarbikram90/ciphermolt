package config

import (
	"os"
	"strconv"
	"strings"
	"time"
)

// Config holds 12-factor configuration for the Keypath Discovery API & Worker services.
type Config struct {
	// Service runtime
	Environment string
	LogLevel    string
	HTTPAddr    string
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

	// Scanner tuning
	ProbeTimeout     time.Duration
	MaxIPsPerTarget  int
	CTQueryTimeout   time.Duration
	CTBaseURL        string
	RateLimitPerMin  int
}

// Load reads configuration from environment variables with safe production defaults.
func Load() Config {
	hostname, _ := os.Hostname()
	if hostname == "" {
		hostname = "keypath-worker"
	}

	corsRaw := envString("KEYPATH_CORS_ORIGINS", "http://localhost:5173,http://localhost:3000,http://localhost:8080")
	var corsOrigins []string
	for _, o := range strings.Split(corsRaw, ",") {
		if trimmed := strings.TrimSpace(o); trimmed != "" {
			corsOrigins = append(corsOrigins, trimmed)
		}
	}

	return Config{
		Environment:        envString("KEYPATH_ENV", "production"),
		LogLevel:           envString("KEYPATH_LOG_LEVEL", "info"),
		HTTPAddr:           envString("KEYPATH_HTTP_ADDR", ":8080"),
		CORSOrigins:        corsOrigins,
		StorageMode:        envString("KEYPATH_STORAGE_MODE", "postgres"),
		DatabaseURL:        envString("DATABASE_URL", "postgres://keypath:keypath@localhost:5432/keypath_discovery?sslmode=disable"),
		DBMaxConns:         int32(envInt("KEYPATH_DB_MAX_CONNS", 25)),
		DBMinConns:         int32(envInt("KEYPATH_DB_MIN_CONNS", 5)),
		WorkerID:           envString("KEYPATH_WORKER_ID", hostname),
		WorkerConcurrency:  envInt("KEYPATH_WORKER_CONCURRENCY", 8),
		PollInterval:       envDuration("KEYPATH_POLL_INTERVAL", 2*time.Second),
		LeaseDuration:      envDuration("KEYPATH_LEASE_DURATION", 2*time.Minute),
		SchedulerInterval:  envDuration("KEYPATH_SCHEDULER_INTERVAL", 30*time.Second),
		EnableEmbeddedWork: envBool("KEYPATH_EMBEDDED_WORKER", false),
		ProbeTimeout:       envDuration("KEYPATH_PROBE_TIMEOUT", 10*time.Second),
		MaxIPsPerTarget:    envInt("KEYPATH_MAX_IPS_PER_TARGET", 4),
		CTQueryTimeout:     envDuration("KEYPATH_CT_TIMEOUT", 20*time.Second),
		CTBaseURL:          envString("KEYPATH_CT_BASE_URL", "https://crt.sh"),
		RateLimitPerMin:    envInt("KEYPATH_RATE_LIMIT_PER_MIN", 120),
	}
}

func envString(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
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
