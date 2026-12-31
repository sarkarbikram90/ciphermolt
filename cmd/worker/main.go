package main

import (
	"context"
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
	"github.com/sarkarbikram90/keypath-discovery/internal/store"
	"github.com/sarkarbikram90/keypath-discovery/internal/worker"
)

func main() {
	cfg := config.Load()
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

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

	// Expose Prometheus /metrics and Kubernetes /healthz on worker health port.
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
		ProbeTimeout:    cfg.ProbeTimeout,
		MaxIPsPerTarget: cfg.MaxIPsPerTarget,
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
