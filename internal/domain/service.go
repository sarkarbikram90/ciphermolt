package domain

import (
	"time"

	"github.com/google/uuid"
)

// ServiceSpec is the approved denominator. It is independent of successful probes.
type ServiceSpec struct {
	Name             string      `json:"name"`
	Owner            string      `json:"owner"`
	BusinessOwner    string      `json:"business_owner"`
	Environment      string      `json:"environment"`
	Criticality      Criticality `json:"criticality"`
	DataLifetimeDays int         `json:"data_lifetime_days"`
	Dependencies     []string    `json:"dependencies,omitempty"`
	Paths            []Path      `json:"paths"`
}
type Service struct {
	ServiceSpec
	ID         uuid.UUID `json:"id"`
	Revision   int       `json:"revision"`
	RecordedBy string    `json:"recorded_by"`
	RecordedAt time.Time `json:"recorded_at"`
	Changes    []Change  `json:"changes"`
}
type Plan struct {
	ExpectedGroup   string    `json:"expected_group,omitempty"`
	Ticket          string    `json:"ticket"`
	Owner           string    `json:"owner"`
	Kind            string    `json:"kind"`
	Config          string    `json:"config"`
	Rollback        string    `json:"rollback"`
	WindowStart     time.Time `json:"window_start"`
	WindowEnd       time.Time `json:"window_end"`
	MinSamples      int       `json:"min_samples"`
	RecoverySeconds int       `json:"recovery_seconds"`
}
type Change struct {
	Plan
	ID            uuid.UUID `json:"id"`
	PolicyVersion string    `json:"policy_version"`
	RequestedBy   string    `json:"requested_by"`
	ApprovedBy    string    `json:"approved_by,omitempty"`
	ApprovedAt    time.Time `json:"approved_at,omitzero"`
	Stages        []Stage   `json:"stages"`
	Status        string    `json:"status"`
	ExpiresAt     time.Time `json:"expires_at,omitzero"`
}
type Measurement struct {
	Samples       int     `json:"samples"`
	Failures      *int    `json:"failures"`
	P95MS         float64 `json:"p95_ms"`
	TransactionOK bool    `json:"transaction_ok"`
}
type Attestation struct {
	Reference       string                 `json:"reference"`
	Health          map[string]Measurement `json:"health"`
	RecoverySeconds int                    `json:"recovery_seconds,omitempty"`
}
type Stage struct {
	Attestation
	Phase    string    `json:"phase"`
	At       time.Time `json:"at"`
	Actor    string    `json:"actor"`
	Coverage Coverage  `json:"coverage"`
	Blockers []string  `json:"blockers"`
}

const RehearsalPolicy = "staging-v1"
