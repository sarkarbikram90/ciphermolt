package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/sarkarbikram90/keypath-discovery/internal/domain"
	"github.com/sarkarbikram90/keypath-discovery/internal/scanner"
	"github.com/sarkarbikram90/keypath-discovery/internal/security"
	"github.com/sarkarbikram90/keypath-discovery/internal/store"
)

func missing(values ...string) bool {
	for _, v := range values {
		if strings.TrimSpace(v) == "" || len(v) > 256 {
			return true
		}
	}
	return false
}

func (s *Server) handleCreateService(w http.ResponseWriter, r *http.Request) {
	var spec domain.ServiceSpec
	if decodeJSON(r, &spec) != nil || missing(spec.Name, spec.Owner, spec.BusinessOwner, spec.Environment) || spec.DataLifetimeDays <= 0 || len(spec.Paths) == 0 || len(spec.Paths) > 256 || !slices.Contains([]domain.Criticality{"low", "medium", "high", "critical"}, spec.Criticality) {
		writeError(w, 400, "Supply owners, environment, criticality, confidentiality days and 1–256 required paths")
		return
	}
	ids := map[string]bool{}
	for i, p := range spec.Paths {
		if p.Port < 0 || p.Port > 65535 || missing(p.ID, p.Profile) || ids[p.ID] || !slices.Contains([]domain.Transport{domain.TransportTCPTLS, domain.TransportQUICHTTP3, domain.TransportSTARTTLSLDAP, domain.TransportSTARTTLSMySQL, domain.TransportSTARTTLSPostgres, domain.TransportSTARTTLSSMTP}, p.Transport) || strings.HasPrefix(p.Profile, "sample_") {
			writeError(w, 400, "Invalid or duplicate path ID, client profile or transport")
			return
		}
		ids[p.ID] = true
		if p.RemoteIP != "" {
			ip, err := netip.ParseAddr(p.RemoteIP)
			if err != nil {
				writeError(w, 400, "Invalid route address")
				return
			}
			p.RemoteIP = ip.String()
			spec.Paths[i] = p
		}
		for _, other := range spec.Paths[:i] {
			overlap := func(a, b string) bool { return a == "" || b == "" || a == b }
			if p.TargetID == other.TargetID && p.Profile == other.Profile && p.Transport == other.Transport && overlap(p.RemoteIP, other.RemoteIP) && overlap(p.ClientVersion, other.ClientVersion) && overlap(p.Route, other.Route) && overlap(p.Region, other.Region) && (p.Port == 0 || other.Port == 0 || p.Port == other.Port) {
				writeError(w, 400, "Paths overlap. Route labels alone cannot establish distinct observations")
				return
			}
		}
		t, err := s.repo.GetTarget(r.Context(), p.TargetID)
		if err != nil {
			writeError(w, 400, "Unknown target")
			return
		}
		if t.MTLSProfileID != nil {
			spec.Paths[i].RequireMTLS = true
		}
	}
	s.appendService(w, r, domain.Service{ServiceSpec: spec, ID: uuid.New(), Changes: []domain.Change{}})
}

func (s *Server) appendService(w http.ResponseWriter, r *http.Request, v domain.Service) {
	v.Revision++
	v.RecordedBy = security.PrincipalFromContext(r.Context()).Subject
	v.RecordedAt = time.Now().UTC()
	if err := s.repo.AppendService(r.Context(), v); err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, 409, "Revision changed. Refresh before retrying")
			return
		}
		writeError(w, 500, "Cannot save service")
		return
	}
	writeJSON(w, 201, v)
}

func (s *Server) serviceCoverage(ctx context.Context, v domain.Service, cache map[uuid.UUID]*domain.ScanRun) (domain.Coverage, error) {
	for _, path := range v.Paths {
		if _, ok := cache[path.TargetID]; ok {
			continue
		}
		run, err := s.repo.GetLatestScanRun(ctx, path.TargetID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return domain.Coverage{}, err
		}
		cache[path.TargetID] = run
	}
	return scanner.EvaluatePaths(v.Paths, cache, time.Now().UTC(), domain.EvidenceTTL), nil
}

type posture struct {
	domain.Service
	Coverage domain.Coverage `json:"coverage"`
	Decision string          `json:"decision"`
	Policy   string          `json:"policy"`
	Reasons  []string        `json:"reasons"`
}

func blockers(c domain.Coverage) []string {
	out := []string{}
	for _, p := range c.Paths {
		if p.Trust != "trusted" || p.Result == "unknown" || p.Result == "mixed" || p.CT == "unverified" || (p.Lifetime != "out_of_scope" && !strings.HasPrefix(p.Lifetime, "COMPLIANT_")) {
			out = append(out, fmt.Sprintf("%s • %s, trust %s, CT %s, validity %s", p.ID, p.Result, p.Trust, p.CT, p.Lifetime))
		}
	}
	return out
}
func (s *Server) handleServices(w http.ResponseWriter, r *http.Request) {
	list, err := s.repo.ListServices(r.Context())
	if err != nil {
		writeError(w, 500, "Cannot load services")
		return
	}
	out := []posture{}
	cache := map[uuid.UUID]*domain.ScanRun{}
	for _, v := range list {
		c, err := s.serviceCoverage(r.Context(), v, cache)
		if err != nil {
			writeError(w, 500, "Cannot load service observations")
			return
		}
		item := posture{Service: v, Coverage: c, Decision: "observed", Policy: domain.RehearsalPolicy, Reasons: blockers(c)}
		hasBlockers := len(item.Reasons) > 0
		if c.Classical > 0 {
			item.Decision = "migrate"
			item.Reasons = append(item.Reasons, "Classical key establishment observed")
		}
		if c.Unknown > 0 || c.Mixed > 0 || hasBlockers {
			item.Decision = "investigate"
		}
		if c.Untrusted > 0 {
			item.Decision = "blocked"
		}
		for i, ch := range item.Changes {
			if ch.Status == "verified" && (!time.Now().Before(ch.ExpiresAt) || ch.PolicyVersion != domain.RehearsalPolicy) {
				item.Changes[i].Status = "expired"
			}
		}
		out = append(out, item)
	}
	writeJSON(w, 200, out)
}

func (s *Server) handleChange(w http.ResponseWriter, r *http.Request) {
	list, err := s.repo.ListServices(r.Context())
	if err != nil {
		writeError(w, 500, "Cannot load services")
		return
	}
	i := slices.IndexFunc(list, func(v domain.Service) bool { return v.ID.String() == chi.URLParam(r, "id") })
	if i < 0 {
		writeError(w, 404, "Unknown service")
		return
	}
	v := list[i]
	if strings.Trim(r.Header.Get("If-Match"), "\"") != strconv.Itoa(v.Revision) {
		writeError(w, 412, "Refresh the service revision")
		return
	}
	actor := security.PrincipalFromContext(r.Context()).Subject
	now := time.Now().UTC()
	id := chi.URLParam(r, "change")
	if id == "" {
		var p domain.Plan
		if decodeJSON(r, &p) != nil || missing(p.Ticket, p.Owner, p.Config, p.Rollback) || p.Config == p.Rollback || !slices.Contains([]string{"hybrid_kex", "certificate_renewal"}, p.Kind) || p.MinSamples < 1 || p.RecoverySeconds < 1 || p.WindowStart.IsZero() || !p.WindowEnd.After(now) || !p.WindowEnd.After(p.WindowStart) || p.WindowEnd.Sub(p.WindowStart) > 24*time.Hour {
			writeError(w, 400, "Supply a valid staging plan, distinct config and recovery references and a window up to 24 hours")
			return
		}
		if p.Kind == "hybrid_kex" {
			if p.ExpectedGroup == "" {
				p.ExpectedGroup = "X25519MLKEM768"
			}
			if missing(p.ExpectedGroup) {
				writeError(w, 400, "Provide a negotiated group")
				return
			}
		}
		v.Changes = append(v.Changes, domain.Change{ID: uuid.New(), Plan: p, RequestedBy: actor, PolicyVersion: domain.RehearsalPolicy, Status: "planned", Stages: []domain.Stage{}})
	} else {
		j := slices.IndexFunc(v.Changes, func(c domain.Change) bool { return c.ID.String() == id })
		if j < 0 {
			writeError(w, 404, "Unknown change")
			return
		}
		ch := &v.Changes[j]
		if strings.HasSuffix(r.URL.Path, "/approve") {
			if ch.Status != "planned" || !now.Before(ch.WindowEnd) {
				writeError(w, 409, "Approval unavailable")
				return
			}
			if actor == ch.RequestedBy {
				writeError(w, 403, "A different administrator must approve the staging plan")
				return
			}
			ch.ApprovedBy = actor
			ch.ApprovedAt = now
			ch.Status = "approved"
		} else {
			var a domain.Attestation
			if decodeJSON(r, &a) != nil || missing(a.Reference) {
				writeError(w, 400, "Supply an external measurement reference and per-path results")
				return
			}
			c, err := s.serviceCoverage(r.Context(), v, map[uuid.UUID]*domain.ScanRun{})
			if err != nil {
				writeError(w, 500, "Cannot load measurements")
				return
			}
			if err := recordStage(ch, chi.URLParam(r, "stage"), a, c, now, actor); err != nil {
				writeError(w, 409, err.Error())
				return
			}
		}
	}
	s.appendService(w, r, v)
}

// Scanner evidence is collected server-side. Operator-supplied service metrics
// are retained separately so they can be verified against the attached reference.
func recordStage(ch *domain.Change, phase string, a domain.Attestation, c domain.Coverage, now time.Time, actor string) error {
	expected := map[string]string{"approved": "baseline", "baselined": "canary", "rehearsed": "rollback", "rollback_required": "rollback"}
	if phase == "" || phase != expected[ch.Status] || ch.PolicyVersion != domain.RehearsalPolicy || ch.ApprovedAt.IsZero() {
		return errors.New("Stage out of sequence or approval missing")
	}
	if now.Before(ch.WindowStart) || (!now.Before(ch.WindowEnd) && phase != "rollback") {
		return errors.New("Outside approved window")
	}
	if len(a.Health) != c.Required || c.Required == 0 || len(c.Paths) != c.Required {
		return errors.New("Record one measurement per required path")
	}
	since := ch.ApprovedAt
	if since.Before(ch.WindowStart) {
		since = ch.WindowStart
	}
	if len(ch.Stages) > 0 {
		since = ch.Stages[len(ch.Stages)-1].At
	}
	stage := domain.Stage{Attestation: a, Actor: actor, Phase: phase, At: now, Coverage: c, Blockers: blockers(c)}
	for i, path := range c.Paths {
		m, ok := a.Health[path.ID]
		if !ok || m.Samples < 1 || m.Failures == nil || *m.Failures < 0 || *m.Failures > m.Samples || m.P95MS < 0 {
			return fmt.Errorf("Missing or invalid metrics for %s", path.ID)
		}
		fresh := path.ObservedAt.After(since) && path.ExpiresAt.After(now)
		// A new run with no observations is valid evidence of a failure.
		// It must allow the operator to record a blocked canary and proceed to recovery.
		if path.Result == "unknown" && path.ObservedAt.IsZero() {
			fresh = path.RunStartedAt.After(since) && !path.RunStartedAt.After(now)
		}
		if !fresh || path.RunID == uuid.Nil {
			return fmt.Errorf("Collect a new scan of %s after the previous stage", path.ID)
		}
		block := func(reason string) { stage.Blockers = append(stage.Blockers, path.ID+" • "+reason) }
		if m.Samples < ch.MinSamples || !m.TransactionOK || m.P95MS <= 0 || m.Samples == *m.Failures {
			block("Insufficient sample or unsuccessful health check")
		}
		if phase == "baseline" {
			continue
		}
		b := ch.Stages[0]
		old := b.Health[path.ID]
		prior := b.Coverage.Paths[i]
		if float64(*m.Failures)/float64(m.Samples) > float64(*old.Failures)/float64(old.Samples)+0.001 || m.P95MS > old.P95MS*1.10 {
			block("Handshake error rate or p95 exceeded the agreed limit")
		}
		sameCert := slices.Equal(prior.Fingerprints, path.Fingerprints)
		sameGroups := slices.Equal(prior.Groups, path.Groups)
		if prior.Policy != path.Policy {
			block("Trust policy changed during the exercise")
		}
		if phase == "rollback" && (!sameCert || !sameGroups) {
			block("Baseline identity or group was not restored")
		}
		if phase == "canary" {
			if ch.Kind == "hybrid_kex" && (!sameCert || path.Result != "hybrid" || sameGroups || len(path.Groups) != 1 || path.Groups[0] != ch.ExpectedGroup) {
				block("Expected a new hybrid group with unchanged identity")
			}
			if ch.Kind == "certificate_renewal" && (!sameGroups || len(prior.Fingerprints) != 1 || len(path.Fingerprints) != 1 || sameCert) {
				block("Expected a replacement leaf with unchanged key exchange")
			}
		}
	}
	switch phase {
	case "baseline":
		ch.Status = "baselined"
		if len(stage.Blockers) > 0 {
			ch.Status = "blocked"
		}
	case "canary":
		ch.Status = "rehearsed"
		if len(stage.Blockers) > 0 {
			ch.Status = "rollback_required"
		}
	case "rollback":
		if !now.Before(ch.WindowEnd) || a.RecoverySeconds <= 0 || a.RecoverySeconds > ch.RecoverySeconds {
			stage.Blockers = append(stage.Blockers, "Recovery time or window exceeded")
		}
		if len(stage.Blockers) > 0 {
			ch.Status = "recovery_failed"
		} else if ch.Status == "rollback_required" {
			ch.Status = "blocked_recovered"
		} else {
			ch.Status = "verified"
			ch.ExpiresAt = now.Add(90 * 24 * time.Hour)
		}
	}
	ch.Stages = append(ch.Stages, stage)
	return nil
}
