package worker

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/sarkarbikram90/keypath-discovery/internal/domain"
	"github.com/sarkarbikram90/keypath-discovery/internal/governance"
	"github.com/sarkarbikram90/keypath-discovery/internal/scanner"
	"github.com/sarkarbikram90/keypath-discovery/internal/store"
	"github.com/sarkarbikram90/keypath-discovery/internal/telemetry"
)

// Options tunes worker concurrency, polling, lease duration, and scheduling.
type Options struct {
	WorkerID          string
	Concurrency       int
	PollInterval      time.Duration
	LeaseDuration     time.Duration
	SchedulerInterval time.Duration
}

// Runner executes scheduled and on-demand scan & CT monitoring jobs from the distributed queue.
type Runner struct {
	repo      store.Repository
	engine    *scanner.Engine
	ctMonitor *scanner.CTMonitor
	opts      Options
	logger    *slog.Logger
}

// NewRunner constructs a horizontally scalable worker pool.
func NewRunner(
	repo store.Repository,
	engine *scanner.Engine,
	ctMonitor *scanner.CTMonitor,
	opts Options,
	logger *slog.Logger,
) *Runner {
	if opts.Concurrency <= 0 {
		opts.Concurrency = 4
	}
	if opts.PollInterval <= 0 {
		opts.PollInterval = 2 * time.Second
	}
	if opts.LeaseDuration <= 0 {
		opts.LeaseDuration = 2 * time.Minute
	}
	if opts.SchedulerInterval <= 0 {
		opts.SchedulerInterval = 30 * time.Second
	}
	if opts.WorkerID == "" {
		opts.WorkerID = "worker-" + uuid.New().String()[:8]
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &Runner{
		repo:      repo,
		engine:    engine,
		ctMonitor: ctMonitor,
		opts:      opts,
		logger:    logger,
	}
}

// Start runs the scheduler loop and worker pool until ctx is canceled, draining active jobs cleanly.
func (r *Runner) Start(ctx context.Context) {
	r.logger.Info("starting keypath worker pool",
		"worker_id", r.opts.WorkerID,
		"concurrency", r.opts.Concurrency,
		"poll_interval", r.opts.PollInterval,
	)

	var wg sync.WaitGroup

	// Periodic due-scan enqueuer (safe across multiple worker replicas due to NOT EXISTS guard).
	wg.Add(1)
	go func() {
		defer wg.Done()
		r.schedulerLoop(ctx)
	}()

	// Worker goroutines claiming jobs via PostgreSQL FOR UPDATE SKIP LOCKED.
	for i := 0; i < r.opts.Concurrency; i++ {
		wg.Add(1)
		workerSlot := fmt.Sprintf("%s#%d", r.opts.WorkerID, i+1)
		go func(slot string) {
			defer wg.Done()
			r.workerLoop(ctx, slot)
		}(workerSlot)
	}

	wg.Wait()
	r.logger.Info("keypath worker pool drained and stopped", "worker_id", r.opts.WorkerID)
}

func (r *Runner) schedulerLoop(ctx context.Context) {
	ticker := time.NewTicker(r.opts.SchedulerInterval)
	defer ticker.Stop()

	for {
		if err := governance.Reconcile(ctx, r.repo, time.Now().UTC()); err != nil && ctx.Err() == nil {
			r.logger.Warn("service evaluation failed", "err", err)
		}
		if n, err := r.repo.EnqueueDueScans(ctx); err != nil {
			if ctx.Err() == nil {
				r.logger.Warn("failed to enqueue due scans", "err", err)
			}
		} else if n > 0 {
			r.logger.Info("enqueued scheduled endpoint scans", "count", n)
		}

		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (r *Runner) workerLoop(ctx context.Context, slot string) {
	for {
		if ctx.Err() != nil {
			return
		}

		job, err := r.repo.ClaimNextJob(ctx, slot, r.opts.LeaseDuration)
		if err != nil {
			if ctx.Err() == nil {
				r.logger.Error("claim job failed", "slot", slot, "err", err)
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(r.opts.PollInterval):
			}
			continue
		}

		if job == nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(r.opts.PollInterval):
			}
			continue
		}

		r.executeJob(ctx, slot, job)
	}
}

func (r *Runner) executeJob(ctx context.Context, slot string, job *domain.ScanJob) {
	telemetry.WorkerActiveJobs.Inc()
	defer telemetry.WorkerActiveJobs.Dec()

	// Heartbeat lease renewal for long multi-IP / deep PQC matrix scans.
	hbCtx, stopHB := context.WithCancel(ctx)
	defer stopHB()
	go func() {
		interval := r.opts.LeaseDuration / 3
		if interval < time.Millisecond {
			interval = time.Millisecond
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-hbCtx.Done():
				return
			case <-ticker.C:
				if err := r.repo.ExtendJobLease(hbCtx, *job, r.opts.LeaseDuration); err != nil {
					stopHB()
					return
				}
			}
		}
	}()

	var execErr error
	switch job.JobType {
	case domain.JobTypeEndpointScan:
		execErr = r.runEndpointScan(hbCtx, *job)
	case domain.JobTypeCTSync:
		execErr = r.runCTSync(hbCtx, *job)
	default:
		execErr = fmt.Errorf("unknown job type: %s", job.JobType)
	}

	if execErr != nil {
		telemetry.WorkerJobsProcessed.WithLabelValues(string(job.JobType), "failed").Inc()
		r.logger.Warn("worker job failed", "job_id", job.ID, "job_type", job.JobType, "target_id", job.TargetID, "err", execErr)
		_ = r.repo.FailJob(ctx, *job, execErr.Error())
		return
	}

	telemetry.WorkerJobsProcessed.WithLabelValues(string(job.JobType), "completed").Inc()

}

func (r *Runner) runEndpointScan(ctx context.Context, job domain.ScanJob) error {
	targetID := job.TargetID
	target, err := r.repo.GetTarget(ctx, targetID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil // Target deleted while job was queued.
		}
		return err
	}

	prevRun, err := r.repo.LatestAt(ctx, store.Origin{TargetID: targetID, Region: r.engine.Region(), Route: r.engine.Route()})
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		r.logger.Warn("unable to fetch previous scan run for drift comparison", "target", target.Hostname, "err", err)
	}

	pctx := r.resolveProbeContext(ctx, target)
	run := r.engine.ScanTargetWithContext(ctx, target, "worker", prevRun, pctx)

	// Record probe & posture telemetry.
	for _, p := range run.Probes {
		telemetry.ProbeDurationSeconds.WithLabelValues(string(p.Transport), fmt.Sprintf("%t", p.Reachable)).Observe(float64(p.HandshakeMS) / 1000.0)
	}
	telemetry.ScansTotal.WithLabelValues(run.Status, string(run.PQCAssessment.OverallPosture)).Inc()
	for _, ev := range run.DriftEvents {
		telemetry.DriftEventsTotal.WithLabelValues(string(ev.EventType), string(ev.Severity)).Inc()
	}

	if err := r.repo.FinishJob(ctx, job, run, nil, nil); err != nil {
		return fmt.Errorf("persist scan run: %w", err)
	}

	// Only query public CT logs for public-facing targets — NEVER leak internal hostnames to crt.sh.
	if target.Exposure != domain.ExposureInternal && target.EnableCT && (target.LastCTSyncAt == nil || time.Since(*target.LastCTSyncAt) > 12*time.Hour) {
		_, _ = r.repo.EnqueueJob(ctx, target.ID, domain.JobTypeCTSync, -1)
	}

	r.logger.Info("endpoint scan completed",
		"target", target.Hostname,
		"exposure", target.Exposure,
		"protocol", target.Protocol,
		"scan_id", run.ID,
		"tcp", run.TCPReachable,
		"quic", run.QUICReachable,
		"posture", run.PQCAssessment.OverallPosture,
		"agility_score", run.AgilityAssessment.Score,
		"conf_score", run.PQCAssessment.Confidentiality.Score,
		"auth_score", run.PQCAssessment.Authentication.Score,
		"drift_events", len(run.DriftEvents),
		"duration_ms", run.DurationMS,
	)
	return nil
}

func (r *Runner) resolveProbeContext(ctx context.Context, target domain.Target) scanner.ProbeContext {
	pctx := scanner.ProbeContext{Exposure: target.Exposure}
	if target.CABundleID != nil {
		pctx.ConfigError = "Configured CA bundle unavailable"
		if bundle, err := r.repo.GetCABundle(ctx, *target.CABundleID); err == nil {
			if pool, _, _, err := scanner.ParseCABundlePEM(bundle.PEMBundle); err == nil {
				pctx.ConfigError = ""
				pctx.CustomRoots = pool
				pctx.CABundleName = bundle.Name
			}
		}
	}
	if pctx.ConfigError != "" {
		return pctx
	}
	if target.MTLSProfileID != nil {
		pctx.ConfigError = "Configured mTLS identity unavailable"
		if prof, err := r.repo.GetMTLSProfile(ctx, *target.MTLSProfileID); err == nil {
			if cert, _, _, _, err := scanner.LoadMTLSClientCert(prof.CertSource, prof.KeySource); err == nil {
				pctx.ConfigError = ""
				pctx.ClientCert = &cert
				pctx.MTLSProfileName = prof.Name
			} else {
				r.logger.Warn("failed to load mTLS client certificate", "profile", prof.Name, "err", err)
			}
		}
	}
	return pctx
}

func (r *Runner) runCTSync(ctx context.Context, job domain.ScanJob) error {
	targetID := job.TargetID
	target, err := r.repo.GetTarget(ctx, targetID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		return err
	}
	if target.Exposure == domain.ExposureInternal {
		r.logger.Info("skipping public CT sync for internal target to prevent hostname leakage", "target", target.Hostname)
		return r.repo.FinishJob(ctx, job, nil, nil, nil)
	}

	entries, err := r.ctMonitor.QueryDomain(ctx, target, 100)
	if err != nil {
		return fmt.Errorf("CT monitor query for %s: %w", target.Hostname, err)
	}

	alerts := make(map[int64]domain.DriftEvent)
	if len(target.ExpectedIssuers) > 0 {
		latestRun, _ := r.repo.GetLatestScanRun(ctx, target.ID)
		var scanID uuid.UUID
		if latestRun != nil {
			scanID = latestRun.ID
		}

		for _, e := range entries {
			if e.UnexpectedIssuer && scanID != uuid.Nil {
				alerts[e.CTEntryID] = domain.DriftEvent{
					ID:          uuid.New(),
					TargetID:    target.ID,
					Hostname:    target.Hostname,
					ScanRunID:   scanID,
					EventType:   domain.DriftUnexpectedCAInCT,
					Severity:    domain.SeverityHigh,
					Title:       fmt.Sprintf("Unexpected CA observed in CT logs for %s", target.Hostname),
					Description: fmt.Sprintf("Certificate Transparency entry #%d for %s was issued by '%s', which is not in the expected issuer allowlist.", e.CTEntryID, e.CommonName, e.IssuerName),
					Details: map[string]any{
						"ct_entry_id": e.CTEntryID,
						"issuer_name": e.IssuerName,
						"common_name": e.CommonName,
					},
					DetectedAt: time.Now().UTC(),
				}
			}
		}
	}
	if entries == nil {
		entries = []domain.CTLogEntry{}
	}
	return r.repo.FinishJob(ctx, job, nil, entries, alerts)
}
