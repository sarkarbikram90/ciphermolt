package api

import (
	"errors"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	d "github.com/sarkarbikram90/keypath-discovery/internal/domain"
	"github.com/sarkarbikram90/keypath-discovery/internal/governance"
	"github.com/sarkarbikram90/keypath-discovery/internal/scanner"
	"github.com/sarkarbikram90/keypath-discovery/internal/store"
	"os"
	"strings"
	"testing"
	"time"
)

func TestEvidenceHistory(t *testing.T) {
	t.Run("memory", func(t *testing.T) { checkEvidence(t, store.NewMemoryStore()) })
	t.Run("postgres", func(t *testing.T) {
		ctx := t.Context()
		url := os.Getenv("KEYPATH_TEST_DATABASE_URL")
		if url == "" {
			t.Skip("requires isolated PostgreSQL")
		}
		conn, err := pgx.Connect(ctx, url)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close(ctx)
		schema := "evidence_" + strings.ReplaceAll(uuid.NewString(), "-", "")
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
		if err = db.Migrate(ctx); err != nil {
			t.Fatal(err)
		}
		checkEvidence(t, db)
	})
}
func checkEvidence(t *testing.T, repo store.Repository) {
	ctx := t.Context()
	now := time.Now().UTC()
	s := &Server{repo: repo}
	target, err := repo.CreateTarget(ctx, d.Target{Hostname: "fixture.invalid", EnableTCP: true, Exposure: d.ExposureInternal, Protocol: d.ProtocolTLS})
	if err != nil {
		t.Fatal(err)
	}
	path := d.Path{ID: "edge", TargetID: target.ID, Transport: d.TransportTCPTLS, Profile: "default"}
	service := d.Service{ServiceSpec: d.ServiceSpec{Paths: []d.Path{path}}}
	leaf := d.CertificateRecord{CertSHA256: "testLeaf", SPKISHA256: "fixture", FirstSeenAt: now, LastSeenAt: now, PubKeyAlg: "RSA", PubKeyBits: 2048, SigAlg: "SHA256-RSA", LifetimeDays: 7, NotBefore: now.Add(-48 * time.Hour), NotAfter: now.Add(5 * 24 * time.Hour)}
	scan := func(at time.Time, region string, hybrid bool, ip string) *d.ScanRun {
		g := "X25519"
		if hybrid {
			g = "X25519MLKEM768"
		}
		p := d.TransportProbe{ID: uuid.New(), TargetID: target.ID, Transport: path.Transport, ProbeProfile: "default", ProbedAt: at, RemoteIP: ip, Region: region, Port: 443, KeyExchangeGroup: g, KeyExchangeIsHybrid: hybrid, KeyExchangeIsPQC: hybrid, TLSVersion: "TLS 1.3", Trusted: true, Reachable: true, LeafCertSHA256: leaf.CertSHA256, TrustSource: "root-A"}
		r := &d.ScanRun{ID: uuid.New(), TargetID: target.ID, Hostname: target.Hostname, AgilityAssessment: d.CryptoAgilityAssessment{Grade: "B"}, StartedAt: at, CompletedAt: &at, Status: "completed", Exposure: target.Exposure, Protocol: target.Protocol, Probes: []d.TransportProbe{p}, Certificates: []d.CertificateRecord{leaf}}
		r.PQCAssessment = scanner.AssessDualPlanePQCWithPolicy(r.Probes, map[string]d.CertificateRecord{leaf.CertSHA256: leaf}, r.Exposure, r.Protocol, at)
		r.CTCompliant = r.PQCAssessment.CTStatus == "verified"
		if err := repo.SaveScanRun(ctx, r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	read := func() d.Coverage {
		v, err := s.serviceCoverage(ctx, service, governance.Cache{})
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	old := scan(now.Add(-25*time.Hour), "east", true, "192.0.2.1")
	dashboard, err := repo.GetDashboardOverview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if read().Unknown != 1 || dashboard.HybridPQCCapableTargets != 0 || dashboard.UnknownTargets != 1 || dashboard.CTNonCompliantCount != 0 {
		t.Fatal("stale evidence counted", dashboard)
	}
	east, west := path, path
	east.ID = "east"
	east.Region = "east"
	west.ID = "west"
	west.Region = "west"
	service.Paths = []d.Path{east, west}
	scan(now.Add(-time.Hour), "east", true, "192.0.2.1")
	scan(now.Add(-time.Minute), "west", true, "192.0.2.2")
	c := read()
	if c.Observed != 2 || c.Hybrid != 2 {
		t.Fatal(c)
	}
	dashboard, err = repo.GetDashboardOverview(ctx)
	if err != nil || dashboard.HybridPQCCapableTargets != 1 || dashboard.CTNonCompliantCount != 0 {
		t.Fatal("private CT", dashboard, err)
	}
	service.ID = uuid.New()
	service.Revision = 1
	if err := repo.AppendService(ctx, service); err != nil {
		t.Fatal(err)
	}
	for _, delta := range []time.Duration{0, time.Minute, 25 * time.Hour} {
		if err := governance.Reconcile(ctx, repo, now.Add(delta)); err != nil {
			t.Fatal(err)
		}
	}
	h, err := repo.History(ctx, service.ID)
	if err != nil || len(h) != 2 || h[0].Findings[0].Result != "UNKNOWN" || h[1].Findings[0].Result != "PASS" {
		t.Fatal(h, err)
	}
	if err := repo.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	failure := &d.ScanRun{ID: uuid.New(), TargetID: target.ID, StartedAt: now.Add(-40 * time.Second), Status: "failed", Exposure: target.Exposure, Protocol: target.Protocol, PQCAssessment: d.DualPlanePQCAssessment{Region: "east"}}
	if err := repo.SaveScanRun(ctx, failure); err != nil {
		t.Fatal(err)
	}
	if latest := read(); latest.Unknown != 1 || latest.Paths[1].Result != "hybrid" {
		t.Fatal("stale success or unrelated region erased", latest)
	}
	service.Paths = []d.Path{path}
	ch := d.Change{Controls: service.EffectivePolicy(), Plan: d.Plan{Kind: "hybrid_kex", ExpectedGroup: "X25519MLKEM768", WindowStart: now.Add(-time.Hour), WindowEnd: now.Add(time.Hour), RecoverySeconds: 900, MinSamples: 100}, Status: "approved", ApprovedAt: now.Add(-time.Minute), PolicyVersion: d.RehearsalPolicy}
	failures := 0
	a := d.Attestation{Reference: "evidence", Health: map[string]d.Measurement{"edge": {Samples: 100, Failures: &failures, P95MS: 50, TransactionOK: true}}}
	for i, name := range []string{"baseline", "canary", "rollback"} {
		ts := now.Add(time.Duration(-30+10*i) * time.Second)
		ip := "192.0.2.1"
		if i == 2 {
			ip = "192.0.2.99"
			a.RecoverySeconds = 9
		}
		sr := scan(ts, "east", i == 1, ip)
		if i == 2 {
			sr.Probes[0].TrustSource = "root-B"
			sr.Probes[0].TLSVersion = "TLS 1.2"
		}
		cv := scanner.EvaluatePaths(service.Paths, map[uuid.UUID]*d.ScanRun{target.ID: sr}, ts.Add(time.Second), d.EvidenceTTL)
		if err := recordStage(&ch, name, a, cv, ts.Add(time.Second), "operator", service); err != nil {
			t.Fatal(err)
		}
	}
	if ch.Status != "recovery_failed" {
		t.Fatal(ch)
	}
	if err := repo.DeleteTarget(ctx, target.ID); !errors.Is(err, store.ErrConflict) {
		t.Fatal(err)
	}
	if _, err = repo.GetScanRun(ctx, old.ID); err != nil {
		t.Fatal(err)
	}
}
