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
	"github.com/sarkarbikram90/keypath-discovery/internal/governance"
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
		if p.Port < 0 || p.Port > 65535 || missing(p.ID, p.Profile) || ids[p.ID] || !slices.Contains([]domain.Transport{domain.TransportTCPTLS, domain.TransportQUICHTTP3, domain.TransportSTARTTLSLDAP, domain.TransportSTARTTLSMySQL, domain.TransportSTARTTLSPostgres, domain.TransportSTARTTLSSMTP, domain.TransportSSH}, p.Transport) || strings.HasPrefix(p.Profile, "sample_") {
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

func (s *Server) serviceCoverage(ctx context.Context, v domain.Service, cache governance.Cache) (domain.Coverage, error) {
	return governance.Coverage(ctx, s.repo, v, cache, time.Now().UTC())
}

type posture struct {
	Evaluation domain.Evaluation `json:"evaluation"`

	domain.Service
	Coverage domain.Coverage `json:"coverage"`
	Decision string          `json:"decision"`
	Policy   string          `json:"policy"`
	Reasons  []string        `json:"reasons"`
}

func (s *Server) handleServices(w http.ResponseWriter, r *http.Request) {
	items, err := s.postures(r.Context())
	if err != nil {
		writeError(w, 500, "Cannot load service observations")
		return
	}
	writeJSON(w, 200, items)
}

func (s *Server) postures(ctx context.Context) ([]posture, error) {
	list, err := s.repo.ListServices(ctx)
	if err != nil {
		return nil, err
	}
	out := []posture{}
	cache := governance.Cache{}
	for _, v := range list {
		c, err := s.serviceCoverage(ctx, v, cache)
		if err != nil {
			return nil, err
		}
		item := posture{Service: v, Coverage: c, Decision: "observed", Evaluation: governance.Evaluate(v, c, time.Now().UTC()), Policy: v.EffectivePolicy().ID(), Reasons: governance.Blockers(c)}
		item.Controls = v.EffectivePolicy()
		hasBlockers := len(item.Reasons) > 0
		if !governance.Clean(item.Evaluation) && c.Classical == 0 {
			item.Decision = "investigate"
			item.Reasons = append(item.Reasons, "Policy evidence incomplete or outside limits")
		}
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
			if ch.Status == "verified" || ch.Status == "production_verified" {
				if !governance.Current(ch, v, c, time.Now()) || ch.Status == "production_verified" && (!governance.Clean(item.Evaluation) || !s.validLink(ctx, list, v, ch.Plan, time.Now())) {
					item.Changes[i].Status = "invalidated"
				}
				if !time.Now().Before(ch.ExpiresAt) {
					item.Changes[i].Status = "expired"
				}
			}
		}
		out = append(out, item)
	}
	return out, nil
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
	v.LastEvent = nil
	if strings.Trim(r.Header.Get("If-Match"), "\"") != strconv.Itoa(v.Revision) {
		writeError(w, 412, "Refresh the service revision")
		return
	}
	actor := security.PrincipalFromContext(r.Context()).Subject
	now := time.Now().UTC()
	id := chi.URLParam(r, "change")
	if id == "" {
		var p domain.Plan
		if decodeJSON(r, &p) != nil || missing(p.Ticket, p.Owner, p.Config, p.Rollback) || p.Config == p.Rollback || !slices.Contains(domain.ExerciseKinds, p.Kind) || p.MinSamples < 1 || p.RecoverySeconds < 1 || p.WindowStart.IsZero() || !p.WindowEnd.After(now) || !p.WindowEnd.After(p.WindowStart) || p.WindowEnd.Sub(p.WindowStart) > 24*time.Hour {
			writeError(w, 400, "Supply a valid change plan, distinct config and recovery references and a window up to 24 hours")
			return
		}
		if p.Kind == "hybrid_kex" {
			if p.ExpectedGroup == "" {
				p.ExpectedGroup = "X25519MLKEM768"
			}
			if !slices.Contains(v.EffectivePolicy().Groups, p.ExpectedGroup) || missing(p.ExpectedGroup) {
				writeError(w, 400, "Provide a negotiated group")
				return
			}
		}
		pol := v.EffectivePolicy()
		if p.MinSamples < pol.MinSamples || p.RecoverySeconds > pol.MaxRecovery ||
			(slices.Contains([]string{"signing_migration", "ca_migration", "library_upgrade", "algorithm_retirement"}, p.Kind) && missing(p.Expected)) ||
			(slices.Contains([]string{"library_upgrade", "algorithm_retirement"}, p.Kind) && (missing(p.Component) || p.Component == p.Expected)) ||
			(p.Kind == "algorithm_retirement" && !slices.Contains(pol.Groups, p.Expected)) {
			writeError(w, 400, "Check policy limits, component and expected outcome")
			return
		}
		if !s.validLink(r.Context(), list, v, p, now) {
			writeError(w, 409, "Production requires a matching current staging rehearsal on separate targets")
			return
		}
		v.Changes = append(v.Changes, domain.Change{ID: uuid.New(), Controls: pol, Plan: p, RequestedBy: actor, PolicyVersion: domain.RehearsalPolicy, Status: "planned", Stages: []domain.Stage{}})
	} else {
		j := slices.IndexFunc(v.Changes, func(c domain.Change) bool { return c.ID.String() == id })
		if j < 0 {
			writeError(w, 404, "Unknown change")
			return
		}
		ch := &v.Changes[j]
		step := chi.URLParam(r, "stage")
		if step != "rollback" && (ch.Controls.ID() != v.EffectivePolicy().ID() || !s.validLink(r.Context(), list, v, ch.Plan, now)) {
			writeError(w, 409, "Policy or rehearsal is no longer current")
			return
		}
		if strings.HasSuffix(r.URL.Path, "/deploy") {
			var ref struct {
				Reference string `json:"reference"`
			}
			if decodeJSON(r, &ref) != nil || missing(ref.Reference) || ch.RehearsalID == uuid.Nil || ch.Status != "deployment_pending" || !now.Before(ch.WindowEnd) {
				writeError(w, 409, "Need a passed production canary in the approved window and a rollout reference")
				return
			}
			ch.DeployedAt = now
			ch.DeployedBy = actor
			ch.DeploymentRef = ref.Reference
			ch.Status = "deployed"
		} else if strings.HasSuffix(r.URL.Path, "/approve") {
			if ch.Status != "planned" || !now.Before(ch.WindowEnd) {
				writeError(w, 409, "Approval unavailable")
				return
			}
			if actor == ch.RequestedBy {
				writeError(w, 403, "A different administrator must approve the change plan")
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
			c, err := s.serviceCoverage(r.Context(), v, governance.Cache{})
			if err != nil {
				writeError(w, 500, "Cannot load measurements")
				return
			}
			if step == "verify" && (actor == ch.DeployedBy || actor == ch.RequestedBy) {
				writeError(w, 403, "Verification requires an independent administrator")
				return
			}
			if err := recordStage(ch, step, a, c, now, actor, v); err != nil {
				writeError(w, 409, err.Error())
				return
			}
		}
	}
	s.appendService(w, r, v)
}

// Scanner evidence is collected server-side. Operator-supplied service metrics
// are retained separately so they can be verified against the attached reference.
func recordStage(ch *domain.Change, phase string, a domain.Attestation, c domain.Coverage, now time.Time, actor string, v domain.Service) error {
	expected := map[string]string{"approved": "baseline", "baselined": "canary", "rehearsed": "rollback", "rollback_required": "rollback", "deployed": "verify"}
	if phase == "rollback" && (ch.Status == "deployment_pending" || ch.Status == "deployed" || ch.Status == "baselined") {
		ch.Status = "rollback_required"
	}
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
	if phase == "verify" {
		since = ch.DeployedAt
	}
	stage := domain.Stage{Attestation: a, Actor: actor, Phase: phase, At: now, Coverage: c, Blockers: governance.Blockers(c)}
	if phase == "verify" && !governance.Clean(governance.Evaluate(v, c, now)) {
		stage.Blockers = append(stage.Blockers, "Production policy checks incomplete or failed")
	}
	if ch.Kind == "library_upgrade" {
		version := governance.Library(v, ch.Component, since, now)
		stage.ComponentVersion = version
		if version == "" || phase == "baseline" && version == ch.Expected || phase == "rollback" && version != ch.Stages[0].ComponentVersion || (phase == "canary" || phase == "verify") && version != ch.Expected {
			stage.Blockers = append(stage.Blockers, "Need fresh matching library version metadata")
		}
	}
	for i, path := range c.Paths {
		m, ok := a.Health[path.ID]
		if !ok || m.Samples < 1 || m.Failures == nil || *m.Failures < 0 || *m.Failures > m.Samples || m.P95MS < 0 {
			return fmt.Errorf("Missing or invalid metrics for %s", path.ID)
		}
		fresh := path.ObservedAt.After(since) && !path.ObservedAt.After(now) && path.ExpiresAt.After(now) && path.RunStartedAt.After(since)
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
		if float64(*m.Failures)/float64(m.Samples) > float64(*old.Failures)/float64(old.Samples)+float64(ch.Controls.MaxErrorBPS)/10000 || m.P95MS > old.P95MS*(1+float64(ch.Controls.MaxP95Percent)/100) {
			block("Handshake error rate or p95 exceeded the agreed limit")
		}
		if phase == "rollback" && !governance.EqualBindings(prior, path, "") {
			block("Baseline endpoint, trust, identity or negotiated settings were not restored")
		}
		if phase == "canary" && !governance.Expected(*ch, prior, path) {
			block("Expected only the approved change to the baseline")
		}
		if phase == "verify" && !governance.EqualBindings(ch.Stages[1].Coverage.Paths[i], path, "") {
			block("Production settings differ from approved canary")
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
		if ch.RehearsalID != uuid.Nil {
			ch.Status = "deployment_pending"
		}
		if len(stage.Blockers) > 0 {
			ch.Status = "rollback_required"
		}
	case "verify":
		ch.Status = "production_verified"
		ch.ExpiresAt = now.Add(90 * 24 * time.Hour)
		if len(stage.Blockers) > 0 {
			ch.Status = "rollback_required"
			ch.ExpiresAt = time.Time{}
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

// Staging and production share a logical service name, expected transition
// and client matrix. The two environments must be independently monitored.
func (s *Server) validLink(ctx context.Context, list []domain.Service, prod domain.Service, p domain.Plan, now time.Time) bool {
	if !production(prod) {
		return p.RehearsalID == uuid.Nil
	}
	for _, v := range list {
		if !strings.EqualFold(v.Environment, "staging") || v.Name != prod.Name || v.Owner != prod.Owner || len(v.Paths) != len(prod.Paths) {
			continue
		}
		for _, ch := range v.Changes {
			if ch.ID != p.RehearsalID || ch.Status != "verified" || ch.Kind != p.Kind || ch.ExpectedGroup != p.ExpectedGroup || ch.Component != p.Component || ch.Expected != p.Expected || ch.Config != p.Config || ch.Rollback != p.Rollback || ch.MinSamples < p.MinSamples || ch.RecoverySeconds > p.RecoverySeconds || ch.Controls.MaxP95Percent > prod.EffectivePolicy().MaxP95Percent || ch.Controls.MaxErrorBPS > prod.EffectivePolicy().MaxErrorBPS {
				continue
			}
			ix := slices.IndexFunc(v.Changes, func(candidate domain.Change) bool { return candidate.ID == ch.ID })
			if slices.ContainsFunc(v.Changes[ix+1:], func(candidate domain.Change) bool { return candidate.Kind == ch.Kind }) {
				return false
			}
			for _, a := range v.Paths {
				match := false
				for _, b := range prod.Paths {
					if a.TargetID == b.TargetID {
						return false
					}
					if a.ID == b.ID && a.Profile == b.Profile && a.Transport == b.Transport && a.ClientVersion == b.ClientVersion && a.RequireMTLS == b.RequireMTLS {
						match = true
					}
				}
				if !match {
					return false
				}
			}
			c, err := s.serviceCoverage(ctx, v, governance.Cache{})
			return err == nil && governance.Current(ch, v, c, now)
		}
	}
	return false
}
func production(v domain.Service) bool {
	env := strings.ToLower(strings.TrimSpace(v.Environment))
	return env == "production" || env == "prod"
}
