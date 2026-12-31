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
			Probes:       []domain.TransportProbe{{ID: uuid.New(), Reachable: true, Trusted: true, ProbedAt: now, LeafCertSHA256: "identity", Transport: domain.TransportTCPTLS, KeyExchangeGroup: group, KeyExchangeIsPQC: hybrid, KeyExchangeIsHybrid: hybrid}}}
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
}
