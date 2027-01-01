package api

import (
	"errors"
	"net/http"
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

func (s *Server) controls(api chi.Router) {
	view := s.auth.RequireRole(security.RoleViewer)
	op := s.auth.RequireRole(security.RoleOperator)
	admin := s.auth.RequireRole(security.RoleAdmin)
	api.With(view).Get("/services/{id}/history", s.history)
	api.With(view).Get("/services/{id}/revisions/{number}", s.history)
	api.With(view).Get("/portfolio", s.portfolio)
	api.With(admin).Get("/portfolio/metrics", s.portfolio)
	api.With(admin).Post("/services/{id}/policy", s.control)
	api.With(op).Post("/services/{id}/{action:tasks|exceptions|inventory|events}", s.control)
	api.With(admin).Post("/services/{id}/exceptions/{exception}/{action:approve|revoke}", s.control)
}

func (s *Server) history(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, 400, "Invalid service ID")
		return
	}
	var data any
	if n := chi.URLParam(r, "number"); n != "" {
		i, _ := strconv.Atoi(n)
		data, err = s.repo.Revision(r.Context(), id, i)
	} else {
		data, err = s.repo.History(r.Context(), id)
	}
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, 404, "Unknown revision")
		return
	}
	if err != nil {
		writeError(w, 500, "Cannot retrieve history")
		return
	}
	writeJSON(w, 200, data)
}

func subset(values, allowed []string) bool {
	if len(values) == 0 || len(values) > len(allowed) {
		return false
	}
	for i, x := range values {
		if !slices.Contains(allowed, x) || slices.Contains(values[:i], x) {
			return false
		}
	}
	return true
}

func validPolicy(p domain.Policy, v domain.Service) bool {
	return p.Version == v.EffectivePolicy().Version+1 && p.MaxAgeMinutes > 0 && p.MaxAgeMinutes <= int(v.Criticality.Freshness().Minutes()) &&
		p.MinSamples > 0 && p.MaxRecovery > 0 && p.MaxRecovery <= 86400 && p.MaxErrorBPS >= 0 && p.MaxErrorBPS <= 10000 && p.MaxP95Percent >= 0 && p.MaxP95Percent <= 100 &&
		p.LeadDays >= 0 && p.LeadDays <= 3650 && subset(p.Exercises, domain.ExerciseKinds) && subset(p.Groups, []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM1024"})
}

func badLabel(x string) bool {
	return strings.ContainsAny(x, "\r\n") || strings.Contains(strings.ToUpper(x), "PRIVATE KEY") || strings.Contains(x, "-----BEGIN")
}
func validInventory(i domain.Inventory, now time.Time) bool {
	if badLabel(i.Reference) || badLabel(i.Scope) || missing(i.Reference, i.Scope, i.Source) || i.Observed.IsZero() || i.Observed.After(now) || i.Assets == nil || len(i.Assets) > 2000 || !slices.Contains([]string{"kubernetes", "istio", "cyclonedx", "aws-kms", "gcp-kms", "azure-kv", "vault", "adcs", "keyfactor", "venafi", "digicert", "cmdb", "hsm", "ci", "source"}, i.Source) {
		return false
	}
	for _, a := range i.Assets {
		if missing(a.Kind, a.Name) || len(a.Algorithm) > 128 || len(a.Version) > 128 || !slices.Contains([]string{"ingress", "gateway", "certificate", "ca", "key", "library", "algorithm", "signer", "storage", "mesh", "hsm", "application"}, a.Kind) {
			return false
		}
		for _, x := range []string{a.Name, a.Version, a.Algorithm} {
			if badLabel(x) {
				return false
			}
		}
	}
	return true
}

func (s *Server) control(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, 400, "Invalid service")
		return
	}
	n, err := strconv.Atoi(strings.Trim(r.Header.Get("If-Match"), "\""))
	if err != nil || n <= 0 {
		writeError(w, 412, "Supply the service revision")
		return
	}
	v, err := s.repo.Revision(ctx, id, n)
	if err != nil {
		writeError(w, 412, "Refresh the service revision")
		return
	}
	v.LastEvent = nil
	actor := security.PrincipalFromContext(ctx).Subject
	now := time.Now().UTC()
	active := func(path, rule string) bool {
		c, err := s.serviceCoverage(ctx, v, governance.Cache{})
		if err != nil {
			return false
		}
		for _, f := range governance.Evaluate(v, c, now).Findings {
			if f.Rule == rule && f.Path == path && (f.Result == "UNKNOWN" || f.Result == "FAIL") {
				return true
			}
		}
		return false
	}
	action := chi.URLParam(r, "action")
	switch action {
	case "":
		var p domain.Policy
		if decodeJSON(r, &p) != nil || !validPolicy(p, v) {
			writeError(w, 400, "Use the next policy version, supported groups and exercises, and limits within the service tier")
			return
		}
		v.Controls = p
	case "inventory":
		var i domain.Inventory
		if decodeJSON(r, &i) != nil || !validInventory(i, now) {
			writeError(w, 400, "Supply dated, allowlisted inventory metadata only")
			return
		}
		j := slices.IndexFunc(v.Inventories, func(x domain.Inventory) bool { return x.Source == i.Source && x.Scope == i.Scope })
		if j >= 0 {
			if !i.Observed.After(v.Inventories[j].Observed) {
				writeError(w, 409, "Inventory snapshot is not newer")
				return
			}
			v.Inventories[j] = i
		} else {
			v.Inventories = append(v.Inventories, i)
		}
	case "events":
		var event domain.Event
		if decodeJSON(r, &event) != nil || missing(event.Reference) || !slices.Contains([]string{"deployment", "renewal", "dependency", "policy"}, event.Kind) {
			writeError(w, 400, "Supply event kind and reference")
			return
		}
		v.LastEvent = &event
	case "tasks":
		var t domain.Task
		if decodeJSON(r, &t) != nil || missing(t.Owner, t.Ticket) || t.Due.IsZero() || !slices.Contains([]string{"assigned", "planned", "blocked"}, t.Status) || !active(t.Path, t.Rule) {
			writeError(w, 400, "Supply an open finding, owner, ticket, status and deadline")
			return
		}
		if t.ChangeID != uuid.Nil && !slices.ContainsFunc(v.Changes, func(c domain.Change) bool { return c.ID == t.ChangeID && c.Ticket == t.Ticket }) {
			writeError(w, 400, "Change and ticket must match")
			return
		}
		j := slices.IndexFunc(v.Tasks, func(x domain.Task) bool { return t.Rule == x.Rule && t.Path == x.Path })
		if j >= 0 {
			v.Tasks[j] = t
		} else {
			v.Tasks = append(v.Tasks, t)
		}
	case "exceptions":
		var x domain.WaiverRequest
		if decodeJSON(r, &x) != nil || missing(x.Owner, x.Ticket, x.Reason, x.Mitigation) || !x.Expires.After(now) || x.Expires.After(now.Add(90*24*time.Hour)) || !slices.Contains([]string{"tls13", "group", "lifetime"}, x.Rule) || !active(x.Path, x.Rule) {
			writeError(w, 400, "Provide an eligible open finding, mitigation, justification, ticket, owner and expiry within 90 days")
			return
		}
		v.Exceptions = append(v.Exceptions, domain.Waiver{WaiverRequest: x, ID: uuid.New(), Policy: v.EffectivePolicy().ID(), RequestedBy: actor})
	case "approve", "revoke":
		j := slices.IndexFunc(v.Exceptions, func(x domain.Waiver) bool { return x.ID.String() == chi.URLParam(r, "exception") })
		if j < 0 {
			writeError(w, 404, "Unknown exception")
			return
		}
		x := &v.Exceptions[j]
		if x.RevokedBy != "" {
			writeError(w, 409, "Exception already revoked")
			return
		}
		if action == "revoke" {
			x.RevokedBy = actor
			break
		}
		if actor == x.RequestedBy {
			writeError(w, 403, "Separate exception approval required")
			return
		}
		if x.ApprovedBy != "" || x.Policy != v.EffectivePolicy().ID() || !now.Before(x.Expires) || !active(x.Path, x.Rule) {
			writeError(w, 409, "Exception no longer eligible")
			return
		}
		x.ApprovedBy = actor
	default:
		writeError(w, 404, "Unknown action")
		return
	}
	s.appendService(w, r, v)
}
