package api

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/sarkarbikram90/keypath-discovery/internal/domain"
	"github.com/sarkarbikram90/keypath-discovery/internal/governance"
	"github.com/sarkarbikram90/keypath-discovery/internal/scanner"
	"github.com/sarkarbikram90/keypath-discovery/internal/security"
	"github.com/sarkarbikram90/keypath-discovery/internal/store"
)

func TestServiceRehearsal(t *testing.T) {
	ctx := t.Context()
	db := store.NewMemoryStore()
	auth, err := security.NewAuthenticator(security.AuthConfig{Mode: "apikey", APIKeysRaw: "viewer:fixture-read,operator:fixture-plan,admin:fixture-approve"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(db, scanner.NewEngine(scanner.EngineOptions{}), nil, nil, 1000, nil, WithAuthenticator(auth))
	target, err := db.CreateTarget(ctx, domain.Target{Hostname: "payments.invalid", Exposure: domain.ExposureInternal, Protocol: domain.ProtocolTLS, EnableTCP: true})
	if err != nil {
		t.Fatal(err)
	}
	var v domain.Service
	const base = "/api/v1/services"
	call := func(path, role string, body any, want int) {
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest("POST", base+path, bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer fixture-"+role)
		req.Header.Set("If-Match", strconv.Itoa(v.Revision))
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("%s %d %s", path, rec.Code, rec.Body.String())
		}
		if want == 201 {
			if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
				t.Fatal(err)
			}
		}
	}
	spec := domain.ServiceSpec{Name: "Payments", Owner: "gateway", BusinessOwner: "finance", Criticality: "high", DataLifetimeDays: 3650, Environment: "staging", Paths: []domain.Path{{ID: "modern", TargetID: target.ID, Transport: domain.TransportTCPTLS, Profile: "default"}}}
	call("", "read", spec, 403)
	call("", "plan", spec, 201)
	read := func() posture {
		req := httptest.NewRequest("GET", base, nil)
		req.Header.Set("Authorization", "Bearer fixture-read")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		var list []posture
		if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || len(list) != 1 {
			t.Fatal(rec.Body.String())
		}
		return list[0]
	}
	if got := read(); got.Coverage.Unknown != 1 || got.Decision != "investigate" {
		t.Fatal(got)
	}
	scan := func(hybrid bool) {
		now := time.Now().UTC()
		group := "X25519"
		if hybrid {
			group = "X25519MLKEM768"
		}
		r := domain.ScanRun{ID: uuid.New(), TargetID: target.ID, StartedAt: now, CompletedAt: &now, Status: "completed", Exposure: target.Exposure,
			Certificates: []domain.CertificateRecord{{CertSHA256: "identity"}},
			Probes:       []domain.TransportProbe{{ID: uuid.New(), Reachable: true, Trusted: true, ProbedAt: now, LeafCertSHA256: "identity", Transport: domain.TransportTCPTLS, TLSVersion: "TLS 1.3", KeyExchangeGroup: group, KeyExchangeIsPQC: hybrid, KeyExchangeIsHybrid: hybrid}}}
		if err := db.SaveScanRun(ctx, &r); err != nil {
			t.Fatal(err)
		}
	}
	for i, ok := range []bool{false, true} {
		ticket := "CHG-" + strconv.Itoa(i)
		plan := domain.Plan{Ticket: ticket, Owner: "gateway", Kind: "hybrid_kex", Config: "v2", Rollback: "v1", WindowStart: time.Now().Add(-time.Minute), WindowEnd: time.Now().Add(time.Hour), RecoverySeconds: 900, MinSamples: 1000}
		path := "/" + v.ID.String() + "/changes"
		call(path, "plan", plan, 201)
		path += "/" + v.Changes[i].ID.String() + "/"
		call(path+"approve", "plan", nil, 403)
		call(path+"approve", "approve", nil, 201)
		failures := 0
		health := domain.Measurement{Samples: 1000, Failures: &failures, P95MS: 100, TransactionOK: true}
		metrics := domain.Attestation{Reference: "load-test", Health: map[string]domain.Measurement{"modern": health}}
		scan(false)
		call(path+"baseline", "plan", metrics, 201)
		call(path+"canary", "plan", metrics, 409)
		health.TransactionOK = ok
		metrics.Health["modern"] = health
		scan(true)
		call(path+"canary", "plan", metrics, 201)
		health.TransactionOK = true
		metrics.Health["modern"] = health
		metrics.RecoverySeconds = 540
		scan(false)
		call(path+"rollback", "plan", metrics, 201)
		ch := read().Changes[i]
		if len(ch.Stages) != 3 || len(ch.Stages[2].Blockers) != 0 {
			t.Fatal(ch)
		}
		if ok && (ch.Status != "verified" || ch.ExpiresAt.IsZero()) || !ok && ch.Status != "blocked_recovered" {
			t.Fatal(ch.Status)
		}
	}
	if read().Decision != "migrate" {
		t.Fatal("Rehearsal cannot change current observed posture")
	}

	// A rehearsal is evidence of recovery only. Production needs separate
	// approval, a distinct target, a deployment reference and a new run.
	staging := v
	proof := v.Changes[1]
	target, err = db.CreateTarget(ctx, domain.Target{Hostname: "prod.invalid", Exposure: domain.ExposureInternal, Protocol: domain.ProtocolTLS, EnableTCP: true})
	if err != nil {
		t.Fatal(err)
	}
	spec.Environment = "production"
	spec.Paths[0].TargetID = target.ID
	v = domain.Service{}
	call("", "plan", spec, 201)
	path := "/" + v.ID.String() + "/changes"
	plan := proof.Plan
	plan.Ticket = "CHG-PROD"
	call(path, "plan", plan, 409)
	plan.RehearsalID = proof.ID
	call(path, "plan", plan, 201)
	path += "/" + v.Changes[0].ID.String() + "/"
	call(path+"approve", "approve", nil, 201)
	failures := 0
	metrics := domain.Attestation{Reference: "measure", Health: map[string]domain.Measurement{"modern": {Samples: 1000, Failures: &failures, TransactionOK: true, P95MS: 20}}}
	scan(false)
	call(path+"baseline", "plan", metrics, 201)
	scan(true)
	call(path+"canary", "plan", metrics, 201)
	call(path+"verify", "approve", metrics, 409)
	call(path+"deploy", "plan", map[string]string{"reference": "build-3"}, 201)
	call(path+"verify", "approve", metrics, 409)
	scan(true)
	call(path+"verify", "plan", metrics, 403)
	call(path+"verify", "approve", metrics, 201)
	check := func(want int) {
		t.Helper()
		list, err := srv.postures(ctx)
		if err != nil {
			t.Fatal(err)
		}
		report := summarize(list, time.Now())
		if report.Totals["demonstrated"] != want || report.Totals["rehearsed"] != 1 || report.Totals["production_required"] != 2 || report.Totals["median_recovery_seconds"] != 540 {
			t.Fatal(report.Totals)
		}
	}
	check(1)
	scan(false)
	check(0)
	if err := governance.Reconcile(ctx, db, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	v, err = db.Revision(ctx, v.ID, v.Revision+1)
	if err != nil || v.Changes[0].Status != "invalidated" {
		t.Fatal(err)
	}
	scan(true)
	check(0)
	scan(false)
	// Exception approvals never mask the underlying verdict.
	path = "/" + v.ID.String()
	x := domain.WaiverRequest{Rule: "group", Path: "modern", Owner: "gateway", Ticket: "EX1", Reason: "legacy client", Mitigation: "restricted route", Expires: time.Now().Add(time.Hour)}
	call(path+"/exceptions", "approve", x, 201)
	ex := path + "/exceptions/" + v.Exceptions[0].ID.String()
	call(ex+"/approve", "approve", nil, 403)
	call(ex+"/revoke", "approve", nil, 201)
	call(path+"/exceptions", "plan", x, 201)
	ex = path + "/exceptions/" + v.Exceptions[1].ID.String()
	call(ex+"/approve", "approve", nil, 201)
	task := domain.Task{Path: "modern", Rule: "group", Status: "closed", Ticket: plan.Ticket, Due: time.Now().Add(-time.Minute), Owner: "owner"}
	call(path+"/tasks", "plan", task, 400)
	task.Status = "assigned"
	call(path+"/tasks", "plan", task, 201)
	list, _ := srv.postures(ctx)
	result := summarize(list, time.Now())
	if result.Totals["exceptions"] != 1 || result.Totals["overdue"] != 1 || result.Totals["open"] < 2 {
		t.Fatal(result.Totals)
	}
	p := v.EffectivePolicy()
	p.Version++
	p.MaxAgeMinutes = 15
	call(path+"/policy", "plan", p, 403)
	call(path+"/policy", "approve", p, 201)
	list, _ = srv.postures(ctx)
	if summarize(list, time.Now()).Totals["exceptions"] != 0 {
		t.Fatal("exception survived new policy")
	}
	snap := domain.Inventory{Source: "cyclonedx", Scope: "gateway", Observed: time.Now(), Reference: "bom-1", Assets: []domain.Asset{{Kind: "library", Name: "libcrypto", Version: "v1"}}}
	call(path+"/inventory", "plan", snap, 201)
	call(path+"/inventory", "plan", snap, 409)
	list, _ = srv.postures(ctx)
	if len(summarize(list, time.Now()).Dependencies["library/libcrypto@v1"]) != 1 {
		t.Fatal("missing dependency")
	}
	call(path+"/events", "plan", domain.Event{Kind: "deployment", Reference: "chg-12"}, 201)
	stored, err := db.Revision(ctx, staging.ID, staging.Revision)
	if err != nil || stored.Changes[1].Status != "verified" {
		t.Fatal(err)
	}
}
