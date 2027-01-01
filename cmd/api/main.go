package main

import (
	"context"
	"crypto/x509"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/sarkarbikram90/keypath-discovery/internal/api"
	"github.com/sarkarbikram90/keypath-discovery/internal/config"
	"github.com/sarkarbikram90/keypath-discovery/internal/scanner"
	"github.com/sarkarbikram90/keypath-discovery/internal/security"
	"github.com/sarkarbikram90/keypath-discovery/internal/store"
	"github.com/sarkarbikram90/keypath-discovery/internal/worker"
)

func main() {
	cfg := config.Load()
	logger := newLogger(cfg.LogLevel)

	// Fail closed in production if authentication is left disabled without explicit opt-in.
	if strings.EqualFold(cfg.Environment, "production") &&
		strings.EqualFold(cfg.AuthMode, "none") &&
		!cfg.AllowInsecureNoAuth {
		logger.Error("refusing to start in production with KEYPATH_AUTH_MODE=none; configure KEYPATH_AUTH_MODE=apikey|jwt or set KEYPATH_ALLOW_INSECURE_NO_AUTH=true for local development")
		os.Exit(1)
	}

	// Confine mTLS file:/env: secret sources strictly before serving any request.
	scanner.ConfigureMTLSPolicy(scanner.MTLSLoaderPolicy{
		AllowedDir: cfg.MTLSAllowedDir,
		EnvPrefix:  scanner.DefaultMTLSEnvPrefix,
	})

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	netPolicy, err := security.NewNetworkPolicy(security.PolicyConfig{
		AllowedCIDRs:       cfg.AllowedCIDRs,
		BlockedCIDRs:       cfg.BlockedCIDRs,
		BlockCloudMetadata: cfg.BlockCloudMetadata,
		AllowPrivateIPs:    cfg.AllowPrivateIPs,
	})
	if err != nil {
		logger.Error("invalid network guardrail policy", "err", err)
		os.Exit(1)
	}

	auth, err := security.NewAuthenticator(security.AuthConfig{
		Mode:          cfg.AuthMode,
		APIKeysRaw:    cfg.APIKeysRaw,
		JWTHMACSecret: cfg.JWTHMACSecret,
		OIDCJWKSURL:   cfg.OIDCJWKSURL,
		JWTIssuer:     cfg.JWTIssuer,
		JWTAudience:   cfg.JWTAudience,
	}, logger)
	if err != nil {
		logger.Error("invalid auth/RBAC configuration", "err", err)
		os.Exit(1)
	}

	var defaultRoots *x509.CertPool
	var defaultCAName string
	if cfg.CustomCAFile != "" {
		pool, _, count, err := scanner.LoadCABundleFromFile(cfg.CustomCAFile)
		if err != nil {
			logger.Error("failed loading KEYPATH_CUSTOM_CA_FILE", "path", cfg.CustomCAFile, "err", err)
			os.Exit(1)
		}
		defaultRoots = pool
		defaultCAName = "env-custom-ca"
		logger.Info("loaded default enterprise CA bundle", "path", cfg.CustomCAFile, "cert_count", count)
	}

	var repo store.Repository
	if strings.EqualFold(cfg.StorageMode, "memory") {
		logger.Warn("starting with ephemeral in-memory storage (dev preview mode)")
		repo = store.NewMemoryStore()
	} else {
		repo, err = store.NewPostgresStore(ctx, cfg.DatabaseURL, cfg.DBMinConns, cfg.DBMaxConns, logger)
		if err != nil {
			logger.Error("failed to initialize PostgreSQL store", "err", err)
			os.Exit(1)
		}
	}
	defer repo.Close()

	if err := repo.Migrate(ctx); err != nil {
		logger.Error("failed to apply database migrations", "err", err)
		os.Exit(1)
	}

	// Serve Prometheus /metrics on dedicated internal listener separate from public API port.
	if cfg.MetricsAddr != "" && cfg.MetricsAddr != "disabled" {
		mMux := http.NewServeMux()
		mMux.Handle("/metrics", promhttp.Handler())
		metricsSrv := &http.Server{Addr: cfg.MetricsAddr, Handler: mMux, ReadHeaderTimeout: 5 * time.Second}
		go func() {
			logger.Info("API internal metrics server listening", "addr", cfg.MetricsAddr)
			_ = metricsSrv.ListenAndServe()
		}()
		defer func() {
			sCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = metricsSrv.Shutdown(sCtx)
		}()
	}

	engine := scanner.NewEngine(scanner.EngineOptions{
		ProbeRegion: os.Getenv("KEYPATH_PROBE_REGION"), ProbeRoute: os.Getenv("KEYPATH_PROBE_ROUTE"),
		ProbeTimeout:       cfg.ProbeTimeout,
		MaxIPsPerTarget:    cfg.MaxIPsPerTarget,
		NetworkPolicy:      netPolicy,
		DefaultCustomRoots: defaultRoots,
		DefaultCAName:      defaultCAName,
	})
	ctMonitor := scanner.NewCTMonitor(cfg.CTBaseURL, cfg.CTQueryTimeout)

	if cfg.EnableEmbeddedWork {
		runner := worker.NewRunner(repo, engine, ctMonitor, worker.Options{
			WorkerID:          cfg.WorkerID + "-embedded",
			Concurrency:       cfg.WorkerConcurrency,
			PollInterval:      cfg.PollInterval,
			LeaseDuration:     cfg.LeaseDuration,
			SchedulerInterval: cfg.SchedulerInterval,
		}, logger)
		go runner.Start(ctx)
	}

	srv := api.NewServer(
		repo, engine, ctMonitor, cfg.CORSOrigins, cfg.RateLimitPerMin, logger,
		api.WithAuthenticator(auth),
		api.WithTrustedProxies(cfg.TrustedProxies),
		api.WithMaxSyncScans(cfg.MaxSyncScans),
	)
	if err := api.StartHTTPServer(ctx, cfg.HTTPAddr, srv, logger); err != nil {
		logger.Error("API server exited with error", "err", err)
		os.Exit(1)
	}
}

func newLogger(level string) *slog.Logger {
	var lvl slog.Level
	switch strings.ToLower(level) {
	case "debug":
		lvl = slog.LevelDebug
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}
	return slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: lvl}))
}
