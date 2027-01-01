// Package governance evaluates stored evidence. It never deploys a change.
package governance

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/sarkarbikram90/keypath-discovery/internal/domain"
	"github.com/sarkarbikram90/keypath-discovery/internal/scanner"
	"github.com/sarkarbikram90/keypath-discovery/internal/store"
)

type Cache map[store.Origin]*domain.ScanRun

func Coverage(ctx context.Context, db store.Repository, v domain.Service, cache Cache, now time.Time) (domain.Coverage, error) {
	lookup := func(p domain.Path) store.Origin {
		return store.Origin{TargetID: p.TargetID, Region: p.Region, Route: p.Route}
	}
	for _, p := range v.Paths {
		o := lookup(p)
		if _, ok := cache[o]; ok {
			continue
		}
		r, err := db.LatestAt(ctx, o)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return domain.Coverage{}, err
		}
		cache[o] = r
	}
	return scanner.EvaluateScoped(v.Paths, func(p domain.Path) *domain.ScanRun { return cache[lookup(p)] }, now, v.EffectivePolicy().TTL()), nil
}

func Blockers(c domain.Coverage) []string {
	out := []string{}
	for _, p := range c.Paths {
		if p.Trust != "trusted" || p.Result == "unknown" || p.Result == "mixed" || p.CT == "unverified" || p.Lifetime != "out_of_scope" && !strings.HasPrefix(p.Lifetime, "COMPLIANT_") {
			out = append(out, p.ID+" • "+p.Result+", trust "+p.Trust+", CT "+p.CT+", validity "+p.Lifetime)
		}
	}
	return out
}

// Compare a set of tuples, ignoring repeated identical samples but preserving
// the association of each endpoint with its own identity and trust context.
func EqualBindings(a, b domain.PathEvidence, kind string) bool {
	if a.Path != b.Path || a.Policy != b.Policy || a.Exposure != b.Exposure || len(a.Bindings) == 0 || len(b.Bindings) == 0 {
		return false
	}
	set := func(p domain.PathEvidence) map[domain.Binding]bool {
		out := map[domain.Binding]bool{}
		for _, x := range p.Bindings {
			switch kind {
			case "hybrid_kex", "algorithm_retirement":
				x.Group = ""
			case "certificate_renewal", "emergency_replacement", "key_rotation":
				x.Leaf = ""
				x.SPKI = ""
			case "ca_migration":
				x.Leaf = ""
				x.Chain = ""
				x.Root = ""
				x.Issuer = ""
				x.CertificateSignature = ""
			case "signing_migration":
				x.Leaf = ""
				x.SPKI = ""
				x.KeyAlgorithm = ""
				x.ServerSignature = ""
			}
			out[x] = true
		}
		return out
	}
	left, right := set(a), set(b)
	if len(left) != len(right) {
		return false
	}
	for k := range left {
		if !right[k] {
			return false
		}
	}
	return true
}

func Expected(ch domain.Change, old, p domain.PathEvidence) bool {
	if !EqualBindings(old, p, ch.Kind) {
		return false
	}
	switch ch.Kind {
	case "library_upgrade":
		return true // the inventory transition is checked separately
	case "hybrid_kex":
		return p.Result == "hybrid" && !slices.Contains(old.Groups, ch.ExpectedGroup) && len(p.Groups) == 1 && p.Groups[0] == ch.ExpectedGroup
	case "algorithm_retirement":
		return slices.Contains(old.Groups, ch.Component) && !slices.Contains(p.Groups, ch.Component) && len(p.Groups) == 1 && p.Groups[0] == ch.Expected
	}
	if len(old.Fingerprints) != 1 || len(p.Fingerprints) != 1 || slices.Equal(old.Fingerprints, p.Fingerprints) {
		return false
	}
	if ch.Kind == "emergency_replacement" || ch.Kind == "certificate_renewal" {
		return true
	}
	prior := old.Bindings[0]
	for _, b := range p.Bindings {
		switch ch.Kind {
		case "key_rotation":
			if b.SPKI == "" || prior.SPKI == "" || prior.SPKI == b.SPKI {
				return false
			}
		case "ca_migration":
			if b.Issuer != ch.Expected || prior.Issuer == "" || prior.Issuer == b.Issuer || b.Chain == "" || b.Chain == prior.Chain {
				return false
			}
		case "signing_migration":
			if b.ServerSignature != ch.Expected || prior.ServerSignature == "" || b.ServerSignature == prior.ServerSignature {
				return false
			}
			if len(old.Signatures) == 0 || len(p.Signatures) == 0 {
				return false
			}
			for _, ev := range append(slices.Clone(old.Signatures), p.Signatures...) {
				if ev.Method != "observed" {
					return false
				}
			}
		default:
			return false
		}
	}
	return true
}

func Library(v domain.Service, name string, since, now time.Time) string {
	version := ""
	for _, i := range v.Inventories {
		if !i.Observed.After(since) || !now.Before(i.Observed.Add(v.EffectivePolicy().TTL())) {
			continue
		}
		for _, a := range i.Assets {
			if a.Name == name && a.Kind == "library" {
				if version != "" && version != a.Version {
					return ""
				}
				version = a.Version
			}
		}
	}
	return version
}

func Current(ch domain.Change, v domain.Service, c domain.Coverage, now time.Time) bool {
	if ch.PolicyVersion != domain.RehearsalPolicy || ch.Controls.ID() != v.EffectivePolicy().ID() || !now.Before(ch.ExpiresAt) || len(ch.Stages) == 0 || len(Blockers(c)) != 0 {
		return false
	}
	last := ch.Stages[len(ch.Stages)-1]
	if ch.Kind == "library_upgrade" && Library(v, ch.Component, time.Time{}, now) != last.ComponentVersion {
		return false
	}
	if len(c.Paths) != len(last.Coverage.Paths) || len(c.Paths) == 0 {
		return false
	}
	for i, p := range c.Paths {
		if !EqualBindings(last.Coverage.Paths[i], p, "") {
			return false
		}
	}
	return true
}

func Evaluate(v domain.Service, c domain.Coverage, now time.Time) domain.Evaluation {
	pol := v.EffectivePolicy()
	e := domain.Evaluation{ServiceID: v.ID, Revision: v.Revision, Policy: pol.ID(), At: now}
	add := func(p domain.PathEvidence, rule, result, reason string) {
		f := domain.Finding{Path: p.ID, Rule: rule, Result: result, Reason: reason, RunID: p.RunID, State: "clear", Owner: v.Owner}
		open := result == "FAIL" || result == "UNKNOWN"
		if open {
			f.State = "open"
		}
		for _, task := range v.Tasks {
			if task.Path != p.ID || task.Rule != rule {
				continue
			}
			f.Owner = task.Owner
			f.Ticket = task.Ticket
			if !open {
				f.State = "closed"
				if task.ChangeID != uuid.Nil {
					for _, ch := range v.Changes {
						if ch.ID == task.ChangeID && ch.Status != "production_verified" {
							f.State = "verification_pending"
						}
					}
				}
				continue
			}
			f.Overdue = !now.Before(task.Due)
			f.State = task.Status
			for _, ch := range v.Changes {
				if ch.ID != task.ChangeID {
					continue
				}
				switch ch.Status {
				case "planned":
					f.State = "approval_pending"
				case "baselined", "rehearsed":
					f.State = "testing"
				case "production_verified":
					f.State = "reopened"
				case "verified":
					f.State = "deployment_pending"
				default:
					f.State = ch.Status
				}
			}
		}
		for _, w := range v.Exceptions {
			if w.Path == p.ID && w.Rule == rule && w.Active(now, e.Policy) && open {
				f.Waiver = w.ID
				f.State = "exception_approved"
			}
		}
		e.Findings = append(e.Findings, f)
	}
	for _, p := range c.Paths {
		fresh := "PASS"
		if p.Result == "unknown" || p.Result == "mixed" {
			fresh = "UNKNOWN"
		}
		add(p, "evidence", fresh, p.Result)
		if p.Transport == domain.TransportSSH {
			for _, rule := range []string{"trust", "tls13", "group", "ct", "lifetime"} {
				add(p, rule, "OUT_OF_SCOPE", "SSH advertisement only")
			}
			continue
		}
		status := map[string]string{"failed": "FAIL", "trusted": "PASS", "unknown": "UNKNOWN"}[p.Trust]
		add(p, "trust", status, p.Trust)
		group, tls := "PASS", "PASS"
		if fresh == "UNKNOWN" || len(p.Bindings) == 0 {
			group, tls = "UNKNOWN", "UNKNOWN"
		}
		for _, x := range p.Bindings {
			if x.TLS == "" {
				if tls != "FAIL" {
					tls = "UNKNOWN"
				}
			} else if x.TLS != "TLS 1.3" {
				tls = "FAIL"
			}
			if x.Group != "" && !slices.Contains(pol.Groups, x.Group) {
				group = "FAIL"
			}
		}
		add(p, "tls13", tls, "TLS 1.3 required")
		add(p, "group", group, "Approved groups: "+strings.Join(pol.Groups, ", "))
		for _, rule := range []string{"ct", "lifetime"} {
			value := p.CT
			if rule == "lifetime" {
				value = p.Lifetime
			}
			result := "FAIL"
			switch {
			case value == "out_of_scope":
				result = "OUT_OF_SCOPE"
			case value == "unknown" || value == "unverified" || fresh == "UNKNOWN":
				result = "UNKNOWN"
			case value == "verified" || strings.HasPrefix(value, "COMPLIANT_"):
				result = "PASS"
			}
			add(p, rule, result, value)
		}
	}
	for _, inv := range v.Inventories {
		result := "PASS"
		if !inv.Observed.Add(pol.TTL()).After(now) || len(inv.Assets) == 0 {
			result = "UNKNOWN"
		}
		add(domain.PathEvidence{Path: domain.Path{ID: inv.Source + "/" + inv.Scope}}, "inventory", result, inv.Reference)
	}
	return e
}

func Clean(e domain.Evaluation) bool {
	for _, f := range e.Findings {
		if f.Result == "FAIL" || f.Result == "UNKNOWN" {
			return false
		}
	}
	return len(e.Findings) > 0
}

// Reconcile runs independently of page views. The repository coalesces
// unchanged verdicts and rejects snapshots of superseded service revisions.
func Reconcile(ctx context.Context, db store.Repository, now time.Time) error {
	list, err := db.ListServices(ctx)
	if err != nil {
		return err
	}
	cache := Cache{}
	for _, v := range list {
		c, err := Coverage(ctx, db, v, cache, now)
		if err != nil {
			return err
		}
		// Persist invalidation so a subsequent return to the old configuration
		// cannot retroactively restore a claim after a witnessed regression.
		changed := false
		for i, ch := range v.Changes {
			if ch.Status != "verified" && ch.Status != "production_verified" {
				continue
			}
			if !Current(ch, v, c, now) || ch.Status == "production_verified" && !Clean(Evaluate(v, c, now)) {
				v.Changes[i].Status = "invalidated"
				if !now.Before(ch.ExpiresAt) {
					v.Changes[i].Status = "expired"
				}
				changed = true
			}
		}
		if changed {
			v.Revision++
			v.LastEvent = nil
			v.RecordedAt = now
			v.RecordedBy = "system:reconciliation"
			if err = db.AppendService(ctx, v); errors.Is(err, store.ErrConflict) {
				continue
			} else if err != nil {
				return err
			}
		}
		if err = db.RecordEvaluation(ctx, Evaluate(v, c, now)); err != nil {
			return err
		}
	}
	return nil
}
