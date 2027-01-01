package governance

import (
	"github.com/sarkarbikram90/keypath-discovery/internal/domain"
	"testing"
	"time"
)

func TestExpectedTransitions(t *testing.T) {
	baseline := domain.Binding{Endpoint: "edge", Leaf: "leaf", TLS: "TLS 1.3", Group: "group", Chain: "old chain", Issuer: "root", SPKI: "old", ServerSignature: "old"}
	evidence := func(b domain.Binding) domain.PathEvidence {
		return domain.PathEvidence{Bindings: []domain.Binding{b}, Groups: []string{b.Group}, Fingerprints: []string{b.Leaf}, Signatures: []domain.SignatureEvidence{{Method: "observed"}}, Result: "hybrid"}
	}
	before := evidence(baseline)
	for _, kind := range domain.ExerciseKinds {
		t.Run(kind, func(t *testing.T) {
			ch := domain.Change{Plan: domain.Plan{Kind: kind, ExpectedGroup: "new", Expected: "new", Component: "group"}}
			b := baseline
			switch kind {
			case "certificate_renewal", "emergency_replacement":
				b.Leaf = "new"
			case "ca_migration":
				b.Leaf = "new"
				b.Issuer = "new"
				b.Chain = "new"
			case "key_rotation":
				b.Leaf = "new"
				b.SPKI = "new"
			case "signing_migration":
				b.Leaf = "new"
				b.ServerSignature = "new"
			case "hybrid_kex", "algorithm_retirement":
				b.Group = "new"
			}
			after := evidence(b)
			if !Expected(ch, before, after) {
				t.Fatal("expected change refused")
			}
			b.Cipher = "unapproved"
			if Expected(ch, before, evidence(b)) {
				t.Fatal("unexpected change permitted")
			}
			if kind == "signing_migration" {
				after.Signatures[0].Method = "inferred"
				if Expected(ch, before, after) {
					t.Fatal("inferred signature passed")
				}
			}
		})
	}
	b := baseline
	b.Endpoint = "other"
	b.Leaf = "other"
	first := domain.PathEvidence{Bindings: []domain.Binding{baseline, b}}
	b.Leaf, baseline.Leaf = baseline.Leaf, b.Leaf
	if EqualBindings(first, domain.PathEvidence{Bindings: []domain.Binding{b, baseline}}, "") {
		t.Fatal("endpoint identity swap accepted")
	}
}
func TestLibraryEvidenceExpiry(t *testing.T) {
	now := time.Now()
	v := domain.Service{ServiceSpec: domain.ServiceSpec{Criticality: "critical"}, Inventories: []domain.Inventory{{Observed: now, Assets: []domain.Asset{{Kind: "library", Name: "example", Version: "2"}}}}}
	if Library(v, "example", now.Add(-time.Minute), now) != "2" || Library(v, "example", now, now) != "" || Library(v, "example", time.Time{}, now.Add(time.Hour)) != "" {
		t.Fatal("freshness")
	}
	if Clean(Evaluate(v, domain.Coverage{}, now.Add(time.Hour))) {
		t.Fatal("stale inventory passed")
	}
}
