package worker

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/sarkarbikram90/keypath-discovery/internal/domain"
	"github.com/sarkarbikram90/keypath-discovery/internal/scanner"
	"github.com/sarkarbikram90/keypath-discovery/internal/store"
)

func TestMemoryRestart(t *testing.T) { exerciseRestart(t, store.NewMemoryStore()) }

// Use an isolated database schema, including the actual notification triggers.
func TestPostgresRestart(t *testing.T) {
	url := os.Getenv("KEYPATH_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("set KEYPATH_TEST_DATABASE_URL for PostgreSQL")
	}
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	schema := "test_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err = conn.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	defer conn.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE")
	sep := "?"
	if strings.Contains(url, "?") {
		sep = "&"
	}
	db, err := store.NewPostgresStore(ctx, url+sep+"search_path="+schema+",public", 1, 5, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for i := 0; i < 2; i++ {
		if err = db.Migrate(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = conn.Exec(ctx, "LISTEN keypath_events"); err != nil {
		t.Fatal(err)
	}
	id := exerciseRestart(t, db)
	// Drain the queue through a sentinel, counting only events for this target.
	if _, err = conn.Exec(ctx, "SELECT pg_notify('keypath_events','done')"); err != nil {
		t.Fatal(err)
	}
	deadline, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	count := 0
	for {
		n, err := conn.WaitForNotification(deadline)
		if err != nil {
			t.Fatal(err)
		}
		if n.Payload == "done" {
			break
		}
		if strings.Contains(n.Payload, id.String()) && strings.Contains(n.Payload, "drift_detected") {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("expected one drift notification, got %d", count)
	}
}
func exerciseRestart(t *testing.T, db store.Repository) uuid.UUID {
	t.Helper()
	ctx := context.Background()
	target, err := db.CreateTarget(ctx, domain.Target{Hostname: "fixture.invalid", EnableTCP: true, Exposure: domain.ExposureInternal})
	if err != nil {
		t.Fatal(err)
	}
	v := domain.Service{ID: uuid.New(), Revision: 1, ServiceSpec: domain.ServiceSpec{Name: "payments", Paths: []domain.Path{{ID: "tcp", TargetID: target.ID}}}}
	if err := db.AppendService(ctx, v); err != nil {
		t.Fatal(err)
	}
	if err := db.AppendService(ctx, v); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("duplicate revision %v", err)
	}
	v.Revision++
	v.Name = "new"
	if err := db.AppendService(ctx, v); err != nil {
		t.Fatal(err)
	}
	vs, err := db.ListServices(ctx)
	if err != nil || len(vs) != 1 || vs[0].Name != "new" || vs[0].Paths[0].TargetID != target.ID {
		t.Fatalf("lost revisions %v %v", vs, err)
	}
	stale := target
	target.OwnerTeam = "on-call"
	if _, err = db.UpdateTarget(ctx, target); err != nil {
		t.Fatal(err)
	}
	if _, err = db.UpdateTarget(ctx, stale); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("stale edit %v", err)
	}
	if _, err = db.EnqueueJob(ctx, target.ID, domain.JobTypeEndpointScan, 1); err != nil {
		t.Fatal(err)
	}
	claim := func(duration time.Duration) domain.ScanJob {
		j, err := db.ClaimNextJob(ctx, "worker-1", duration)
		if err != nil || j == nil {
			t.Fatalf("claim %v %v", j, err)
		}
		return *j
	}
	old := claim(time.Millisecond)
	time.Sleep(8 * time.Millisecond)
	newer := claim(time.Minute)
	if err = db.FailJob(ctx, old, "late"); !errors.Is(err, store.ErrLease) {
		t.Fatal("stale fail", err)
	}
	if err = db.ExtendJobLease(ctx, old, time.Minute); !errors.Is(err, store.ErrLease) {
		t.Fatal("stale extension", err)
	}
	now := time.Now().UTC()
	run := &domain.ScanRun{ID: uuid.New(), TargetID: target.ID, StartedAt: now, CompletedAt: &now, Status: "completed", Protocol: target.Protocol, Exposure: target.Exposure, AgilityAssessment: domain.CryptoAgilityAssessment{Grade: "B"}}
	// Preserve the exact recorded TLS scheme independently from the certificate signature.
	fingerprint := strings.Repeat("a", 64)
	run.Certificates = []domain.CertificateRecord{{CertSHA256: fingerprint, SPKISHA256: strings.Repeat("b", 64), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(7 * 24 * time.Hour), LifetimeDays: 7, SigAlg: "SHA256-RSA", FirstSeenAt: now, LastSeenAt: now}}
	run.Probes = []domain.TransportProbe{{ID: uuid.New(), RemoteIP: "192.0.2.1", Port: 443, TargetID: target.ID, ScanRunID: run.ID, Transport: domain.TransportTCPTLS, ProbeProfile: "default", Reachable: true, Trusted: true, LeafCertSHA256: fingerprint, ServerSigScheme: "RSA-PSS SHA-256", ServerSigSource: "observed", ClientVersion: "sdk-1", Region: "test-region", Route: "staging", KeyExchangeGroup: "X25519", ProbedAt: now.Truncate(time.Microsecond)}}
	event := domain.DriftEvent{ID: uuid.New(), TargetID: target.ID, ScanRunID: run.ID, EventType: domain.DriftRenewalKeyRotated, Severity: domain.SeverityHigh, Title: "renewal", DetectedAt: now}
	run.DriftEvents = []domain.DriftEvent{event}
	finish := func(j domain.ScanJob) error { return db.FinishJob(ctx, j, run, nil, nil) }
	if err = finish(old); !errors.Is(err, store.ErrLease) {
		t.Fatal("stale success", err)
	}
	if err = finish(newer); err != nil {
		t.Fatal(err)
	}
	stored, err := db.GetScanRun(ctx, run.ID)
	if err != nil {
		t.Fatal(err)
	}
	c := scanner.EvaluatePaths([]domain.Path{{ID: "tcp", TargetID: target.ID, Profile: "default", ClientVersion: "sdk-1", Region: "test-region", Route: "staging", Transport: domain.TransportTCPTLS}}, map[uuid.UUID]*domain.ScanRun{target.ID: stored}, now, domain.EvidenceTTL)
	if len(c.Paths[0].Signatures) != 1 || c.Paths[0].Signatures[0].Server != "RSA-PSS SHA-256" || c.Paths[0].Signatures[0].Issuer != "SHA256-RSA" || c.Paths[0].Signatures[0].Method != "observed" || !c.Paths[0].ExpiresAt.Equal(run.Probes[0].ProbedAt.Add(domain.EvidenceTTL)) {
		t.Fatalf("lost observation evidence %+v", c)
	}
	if err = db.AcknowledgeDriftEvent(ctx, event.ID); err != nil {
		t.Fatal(err)
	}
	if err = finish(newer); !errors.Is(err, store.ErrLease) {
		t.Fatal("replay", err)
	}
	if next, err := db.ClaimNextJob(ctx, "restart", time.Minute); err != nil || next != nil {
		t.Fatal("duplicate claim", next, err)
	}
	events, err := db.ListDriftEvents(ctx, &target.ID, false, 10)
	if err != nil || len(events) != 1 || !events[0].Acknowledged {
		t.Fatal("lost finding history", events, err)
	}
	// Exercise a restarted runner with a missing configured identity, without making network calls.
	runner := NewRunner(db, scanner.NewEngine(scanner.EngineOptions{}), nil, Options{}, nil)
	if _, err = db.EnqueueJob(ctx, target.ID, domain.JobTypeCTSync, 1); err != nil {
		t.Fatal(err)
	}
	fresh := claim(time.Minute)
	runner.executeJob(ctx, "worker-1", &fresh)
	if err = finish(fresh); !errors.Is(err, store.ErrLease) {
		t.Fatal("unfinished CT job", err)
	}
	profile, err := db.CreateMTLSProfile(ctx, domain.MTLSProfile{Name: "absent", CertSource: "env:KEYPATH_MTLS_TEST_MISSING_CERT", KeySource: "env:KEYPATH_MTLS_TEST_MISSING_KEY"})
	if err != nil {
		t.Fatal(err)
	}
	target, err = db.GetTarget(ctx, target.ID)
	if err != nil {
		t.Fatal(err)
	}
	target.MTLSProfileID = &profile.ID
	if _, err = db.UpdateTarget(ctx, target); err != nil {
		t.Fatal(err)
	}
	if _, err = db.EnqueueJob(ctx, target.ID, domain.JobTypeEndpointScan, 1); err != nil {
		t.Fatal(err)
	}
	fresh = claim(time.Minute)
	runner.executeJob(ctx, "worker-1", &fresh)
	persisted, err := db.GetLatestScanRun(ctx, target.ID)
	if err != nil || persisted.Status != "failed" || !strings.Contains(persisted.ErrorMessage, "mTLS") || persisted.PQCAssessment.Coverage.Unknown != 1 || len(persisted.Probes) != 0 {
		t.Fatalf("missing identity was not explicit %v %+v", err, persisted)
	}
	return target.ID
}
