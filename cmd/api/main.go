package main

import (
	"context"
	"crypto/x509"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"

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

	engine := scanner.NewEngine(scanner.EngineOptions{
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

	srv := api.NewServer(repo, engine, ctMonitor, cfg.CORSOrigins, cfg.RateLimitPerMin, logger, auth)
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
