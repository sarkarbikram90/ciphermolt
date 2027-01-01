package domain

import (
	"fmt"
	"github.com/google/uuid"
	"time"
)

var ExerciseKinds = []string{"hybrid_kex", "certificate_renewal", "key_rotation", "ca_migration", "emergency_replacement", "signing_migration", "algorithm_retirement", "library_upgrade"}

// Policy is the service overlay on the built-in TLS rules. Clients cannot
// relax trust, turn unknown into pass, or lengthen the tier's freshness limit.
type Policy struct {
	Version       int      `json:"version"`
	Groups        []string `json:"groups"`
	MaxAgeMinutes int      `json:"max_age_minutes"`
	Exercises     []string `json:"exercises"`
	LeadDays      int      `json:"lead_days"`
	MinSamples    int      `json:"min_samples"`
	MaxRecovery   int      `json:"max_recovery_seconds"`
	MaxErrorBPS   int      `json:"max_error_bps"`
	MaxP95Percent int      `json:"max_p95_percent"`
}

func (v Service) EffectivePolicy() Policy {
	if v.Controls.Version > 0 {
		return v.Controls
	}
	return Policy{Version: 1, Groups: []string{"X25519MLKEM768"}, MaxAgeMinutes: int(v.Criticality.Freshness().Minutes()), Exercises: []string{"hybrid_kex", "certificate_renewal"}, MinSamples: 1, MaxRecovery: 900, MaxErrorBPS: 10, MaxP95Percent: 10}
}
func (p Policy) ID() string         { return fmt.Sprintf("KP-PQC-001/v1/service-%d", p.Version) }
func (p Policy) TTL() time.Duration { return time.Duration(p.MaxAgeMinutes) * time.Minute }

type WaiverRequest struct {
	Path       string    `json:"path"`
	Rule       string    `json:"rule"`
	Ticket     string    `json:"ticket"`
	Reason     string    `json:"reason"`
	Owner      string    `json:"owner"`
	Mitigation string    `json:"mitigation"`
	Expires    time.Time `json:"expires"`
}
type Waiver struct {
	WaiverRequest
	ID          uuid.UUID `json:"id"`
	Policy      string    `json:"policy"`
	RequestedBy string    `json:"requested_by"`
	ApprovedBy  string    `json:"approved_by,omitempty"`
	RevokedBy   string    `json:"revoked_by,omitempty"`
}

func (w Waiver) Active(now time.Time, policy string) bool {
	return w.ApprovedBy != "" && w.RevokedBy == "" && w.Policy == policy && now.Before(w.Expires)
}

// An inventory is a full, timestamped replacement for one source and scope.
// Immutable earlier service revisions retain the original observations.
type Asset struct {
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Version   string `json:"version,omitempty"`
	Algorithm string `json:"algorithm,omitempty"`
}
type Inventory struct {
	Source    string    `json:"source"`
	Scope     string    `json:"scope"`
	Reference string    `json:"reference"`
	Observed  time.Time `json:"observed_at"`
	Assets    []Asset   `json:"assets"`
}
type Task struct {
	Path     string    `json:"path"`
	Rule     string    `json:"rule"`
	Ticket   string    `json:"ticket"`
	Owner    string    `json:"owner"`
	Due      time.Time `json:"due"`
	Status   string    `json:"status"`
	ChangeID uuid.UUID `json:"change_id,omitzero"`
}
type Finding struct {
	Path    string    `json:"path"`
	Rule    string    `json:"rule"`
	Result  string    `json:"result"`
	Reason  string    `json:"reason"`
	RunID   uuid.UUID `json:"run_id,omitzero"`
	Waiver  uuid.UUID `json:"exception_id,omitzero"`
	State   string    `json:"state"`
	Owner   string    `json:"owner"`
	Ticket  string    `json:"ticket,omitempty"`
	Overdue bool      `json:"overdue"`
}
type Evaluation struct {
	ServiceID uuid.UUID `json:"service_id"`
	Revision  int       `json:"revision"`
	Policy    string    `json:"policy"`
	At        time.Time `json:"at"`
	Findings  []Finding `json:"findings"`
}
