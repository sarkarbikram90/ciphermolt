package api

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/sarkarbikram90/keypath-discovery/internal/domain"
)

type impact struct {
	ServiceID   uuid.UUID `json:"service_id"`
	Name        string    `json:"name"`
	Owner       string    `json:"owner"`
	Environment string    `json:"environment"`
}
type priority struct {
	impact
	Score   int            `json:"score"`
	Urgent  bool           `json:"urgent"`
	Factors map[string]int `json:"factors"`
	Levels  map[string]int `json:"levels"`
}
type report struct {
	At           time.Time           `json:"at"`
	Totals       map[string]int      `json:"totals"`
	Dependencies map[string][]impact `json:"dependencies"`
	Priorities   []priority          `json:"priorities"`
	Services     []posture           `json:"services"`
}

func summarize(items []posture, now time.Time) report {
	totals := map[string]int{"services": len(items), "required": 0, "observed": 0, "unknown": 0, "hybrid": 0, "mixed": 0, "critical": 0, "critical_owned": 0, "critical_findings": 0, "exceptions": 0, "open": 0, "overdue": 0, "required_exercises": 0, "rehearsed": 0, "production_required": 0, "demonstrated": 0, "recovery_samples": 0, "urgent": 0}
	graph := map[string][]impact{}
	out := report{At: now, Totals: totals, Services: items, Dependencies: graph, Priorities: []priority{}}
	recovery := []int{}
	for _, v := range items {
		service := impact{v.ID, v.Name, v.Owner, v.Environment}
		add := func(kind, name string) {
			if name == "" {
				return
			}
			k := kind + "/" + name
			if !slices.Contains(graph[k], service) {
				graph[k] = append(graph[k], service)
			}
		}
		for _, dep := range v.Dependencies {
			add("declared", dep)
		}
		for _, i := range v.Inventories {
			if !i.Observed.Add(v.Controls.TTL()).After(now) {
				continue
			}
			for _, a := range i.Assets {
				add(a.Kind, a.Name)
				add("algorithm", a.Algorithm)
				if a.Version != "" {
					add(a.Kind, a.Name+"@"+a.Version)
				}
			}
		}
		c := v.Coverage
		totals["required"] += c.Required
		totals["observed"] += c.Observed
		totals["unknown"] += c.Unknown
		totals["hybrid"] += c.Hybrid
		totals["mixed"] += c.Mixed
		for _, p := range c.Paths {
			add("target", p.TargetID.String())
			for _, x := range p.Bindings {
				add("certificate", x.Leaf)
				add("key", x.SPKI)
				add("ca", x.Issuer)
				add("root", x.Root)
				for _, alg := range []string{x.Group, x.Cipher, x.KeyAlgorithm, x.CertificateSignature, x.ServerSignature} {
					add("algorithm", alg)
				}
			}
		}
	}
	for _, v := range items {
		service := impact{v.ID, v.Name, v.Owner, v.Environment}
		if v.Criticality == "critical" {
			totals["critical"]++
			if !missing(v.Owner, v.BusinessOwner) {
				totals["critical_owned"]++
			}
		}
		urgent := v.Coverage.Untrusted > 0 || v.Criticality == "critical" && v.Coverage.Unknown > 0
		if urgent {
			totals["urgent"]++
		}
		exposure := 0
		for _, f := range v.Evaluation.Findings {
			if f.Result != "FAIL" && f.Result != "UNKNOWN" {
				continue
			}
			totals["open"]++
			exposure = 20
			if f.Overdue {
				totals["overdue"]++
			}
			if f.Waiver != uuid.Nil {
				totals["exceptions"]++
			}
			if v.Criticality == "critical" {
				totals["critical_findings"]++
			}
		}
		ext, blast := 0, 0
		for _, path := range v.Coverage.Paths {
			if path.Exposure != domain.ExposureInternal {
				ext = 15
			}
		}
		for _, uses := range graph {
			if slices.Contains(uses, service) {
				blast = max(blast, min(10, (len(uses)-1)*2))
			}
		}
		factors := map[string]int{
			"criticality":     map[domain.Criticality]int{"critical": 25, "high": 20, "medium": 10, "low": 5}[v.Criticality],
			"confidentiality": min(20, v.DataLifetimeDays/182), "exposure": exposure, "external": ext,
			"shared_dependencies": blast, "lead_time": min(10, v.Controls.LeadDays/9),
		}
		p := priority{impact: service, Factors: factors, Urgent: urgent, Levels: map[string]int{}}
		for _, n := range factors {
			p.Score += n
		}
		for _, kind := range v.Controls.Exercises {
			totals["required_exercises"]++
			if production(v.Service) {
				totals["production_required"]++
			}
			level := 2
			if v.Coverage.Observed == 0 {
				level = 1
			}
			for j := len(v.Changes) - 1; j >= 0; j-- {
				ch := v.Changes[j]
				if ch.Kind != kind {
					continue
				}
				if ch.Controls.ID() == v.Controls.ID() && !ch.ApprovedAt.IsZero() && now.Before(ch.WindowEnd) && slices.Contains([]string{"approved", "baselined", "rehearsed", "deployment_pending", "deployed"}, ch.Status) {
					level = 3
				}
				if ch.Status == "verified" && len(ch.Stages) == 3 {
					level = 4
					totals["rehearsed"]++
					recovery = append(recovery, ch.Stages[2].RecoverySeconds)
				}
				if ch.Status == "production_verified" {
					level = 5
					totals["demonstrated"]++
				}
				break
			}
			p.Levels[kind] = level
		}
		out.Priorities = append(out.Priorities, p)
	}
	slices.SortStableFunc(out.Priorities, func(a, b priority) int {
		if a.Urgent != b.Urgent {
			if a.Urgent {
				return -1
			}
			return 1
		}
		return b.Score - a.Score
	})
	if n := len(recovery); n > 0 {
		slices.Sort(recovery)
		totals["recovery_samples"] = n
		totals["median_recovery_seconds"] = (recovery[(n-1)/2] + recovery[n/2]) / 2
	}
	return out
}

func (s *Server) portfolio(w http.ResponseWriter, r *http.Request) {
	items, err := s.postures(r.Context())
	if err != nil {
		writeError(w, 500, "Cannot evaluate portfolio")
		return
	}
	result := summarize(items, time.Now().UTC())
	w.Header().Set("Cache-Control", "no-store")
	if strings.HasSuffix(r.URL.Path, "/metrics") {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		for key, n := range result.Totals {
			fmt.Fprintf(w, "# TYPE ciphermolt_%s gauge\nciphermolt_%s %d\n", key, key, n)
		}
		return
	}
	writeJSON(w, 200, result)
}
