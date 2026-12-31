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
	"github.com/sarkarbikram90/keypath-discovery/internal/config"
	"github.com/sarkarbikram90/keypath-discovery/internal/scanner"
	"github.com/sarkarbikram90/keypath-discovery/internal/security"
	"github.com/sarkarbikram90/keypath-discovery/internal/store"
	"github.com/sarkarbikram90/keypath-discovery/internal/worker"
)

func main() {
	cfg := config.Load()
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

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
		logger.Error("worker invalid network guardrail policy", "err", err)
		os.Exit(1)
	}

	var defaultRoots *x509.CertPool
	var defaultCAName string
	if cfg.CustomCAFile != "" {
		pool, _, count, err := scanner.LoadCABundleFromFile(cfg.CustomCAFile)
		if err != nil {
			logger.Error("worker failed loading KEYPATH_CUSTOM_CA_FILE", "path", cfg.CustomCAFile, "err", err)
			os.Exit(1)
		}
		defaultRoots = pool
		defaultCAName = "env-custom-ca"
		logger.Info("worker loaded default enterprise CA bundle", "path", cfg.CustomCAFile, "cert_count", count)
	}

	repo, err := store.NewPostgresStore(ctx, cfg.DatabaseURL, cfg.DBMinConns, cfg.DBMaxConns, logger)
	if err != nil {
		logger.Error("worker failed to connect to PostgreSQL", "err", err)
		os.Exit(1)
	}
	defer repo.Close()

	if err := repo.Migrate(ctx); err != nil {
		logger.Error("worker failed to apply migrations", "err", err)
		os.Exit(1)
	}

	metricsAddr := os.Getenv("KEYPATH_WORKER_METRICS_ADDR")
	if strings.TrimSpace(metricsAddr) == "" {
		metricsAddr = ":9090"
	}
	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.Handler())
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if err := repo.Ping(r.Context()); err != nil {
			http.Error(w, "db unreachable", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	metricsSrv := &http.Server{Addr: metricsAddr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		logger.Info("worker metrics server listening", "addr", metricsAddr)
		_ = metricsSrv.ListenAndServe()
	}()
	defer func() {
		sCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = metricsSrv.Shutdown(sCtx)
	}()

	engine := scanner.NewEngine(scanner.EngineOptions{
		ProbeRegion: os.Getenv("KEYPATH_PROBE_REGION"), ProbeRoute: os.Getenv("KEYPATH_PROBE_ROUTE"),
		ProbeTimeout:       cfg.ProbeTimeout,
		MaxIPsPerTarget:    cfg.MaxIPsPerTarget,
		NetworkPolicy:      netPolicy,
		DefaultCustomRoots: defaultRoots,
		DefaultCAName:      defaultCAName,
	})
	ctMonitor := scanner.NewCTMonitor(cfg.CTBaseURL, cfg.CTQueryTimeout)

	runner := worker.NewRunner(repo, engine, ctMonitor, worker.Options{
		WorkerID:          cfg.WorkerID,
		Concurrency:       cfg.WorkerConcurrency,
		PollInterval:      cfg.PollInterval,
		LeaseDuration:     cfg.LeaseDuration,
		SchedulerInterval: cfg.SchedulerInterval,
	}, logger)

	runner.Start(ctx)
}
