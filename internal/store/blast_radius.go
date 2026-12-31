package store

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/sarkarbikram90/keypath-discovery/internal/domain"
)

// ComputeBlastRadiusReport builds a deterministic CA, Owner Team, Environment, and Protocol
// dependency blast-radius report from the full list of monitored targets and their latest summaries.
func ComputeBlastRadiusReport(targets []domain.Target) domain.BlastRadiusReport {
	report := domain.BlastRadiusReport{
		GeneratedAt:    time.Now().UTC(),
		TotalEndpoints: len(targets),
		ByIssuerCA:     []domain.BlastRadiusGroup{},
		ByOwnerTeam:    []domain.BlastRadiusGroup{},
		ByEnvironment:  []domain.BlastRadiusGroup{},
		ByProtocol:     []domain.BlastRadiusGroup{},
	}

	type acc struct {
		total      int
		critical   int
		internal   int
		public     int
		agilitySum int
		confSum    int
		scored     int
		owners     map[string]struct{}
		envs       map[string]struct{}
		protos     map[string]struct{}
		hosts      []string
	}

	add := func(m map[string]*acc, key string, t domain.Target) {
		if strings.TrimSpace(key) == "" {
			key = "Unassigned"
		}
		a, ok := m[key]
		if !ok {
			a = &acc{
				owners: make(map[string]struct{}),
				envs:   make(map[string]struct{}),
				protos: make(map[string]struct{}),
			}
			m[key] = a
		}
		a.total++
		if t.Criticality == domain.CriticalityCritical || t.Criticality == domain.CriticalityHigh {
			a.critical++
		}
		if t.Exposure == domain.ExposureInternal {
			a.internal++
		} else {
			a.public++
		}
		if t.OwnerTeam != "" {
			a.owners[t.OwnerTeam] = struct{}{}
		}
		if t.Environment != "" {
			a.envs[t.Environment] = struct{}{}
		}
		proto := string(t.Protocol)
		if proto == "" {
			proto = "tls"
		}
		a.protos[proto] = struct{}{}
		if len(a.hosts) < 8 {
			a.hosts = append(a.hosts, fmt.Sprintf("%s:%d", t.Hostname, t.Port))
		}
		if t.LatestScan != nil {
			a.scored++
			a.agilitySum += t.LatestScan.AgilityScore
			a.confSum += t.LatestScan.ConfPQCScore
		}
	}

	byCA := make(map[string]*acc)
	byOwner := make(map[string]*acc)
	byEnv := make(map[string]*acc)
	byProto := make(map[string]*acc)

	for _, t := range targets {
		if t.Exposure == domain.ExposureInternal {
			report.InternalCount++
		} else {
			report.PublicCount++
		}
		if strings.TrimSpace(t.OwnerTeam) == "" {
			report.UnownedCount++
		}

		add(byOwner, t.OwnerTeam, t)
		add(byEnv, t.Environment, t)
		proto := string(t.Protocol)
		if proto == "" {
			proto = "tls"
		}
		add(byProto, proto, t)

		if t.LatestScan != nil && len(t.LatestScan.ObservedIssuers) > 0 {
			for _, iss := range t.LatestScan.ObservedIssuers {
				add(byCA, iss, t)
			}
		} else if t.Protocol == domain.ProtocolSSH {
			add(byCA, "SSH Host Keys (No X.509 CA)", t)
		} else {
			add(byCA, "Unscanned / No CA Observed", t)
		}
	}

	finalize := func(m map[string]*acc) []domain.BlastRadiusGroup {
		out := make([]domain.BlastRadiusGroup, 0, len(m))
		for k, a := range m {
			var avgAg, avgConf float64
			if a.scored > 0 {
				avgAg = float64(a.agilitySum) / float64(a.scored)
				avgConf = float64(a.confSum) / float64(a.scored)
			}
			out = append(out, domain.BlastRadiusGroup{
				Key:             k,
				TotalTargets:    a.total,
				CriticalTargets: a.critical,
				InternalTargets: a.internal,
				PublicTargets:   a.public,
				AvgAgilityScore: avgAg,
				AvgConfPQCScore: avgConf,
				OwnerTeams:      sortedKeys(a.owners),
				Environments:    sortedKeys(a.envs),
				Protocols:       sortedKeys(a.protos),
				SampleHostnames: a.hosts,
			})
		}
		sort.Slice(out, func(i, j int) bool {
			if out[i].TotalTargets != out[j].TotalTargets {
				return out[i].TotalTargets > out[j].TotalTargets
			}
			return out[i].Key < out[j].Key
		})
		return out
	}

	report.ByIssuerCA = finalize(byCA)
	report.ByOwnerTeam = finalize(byOwner)
	report.ByEnvironment = finalize(byEnv)
	report.ByProtocol = finalize(byProto)
	return report
}

func sortedKeys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
