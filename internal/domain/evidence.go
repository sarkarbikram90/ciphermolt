package domain

import (
	"strings"
	"time"

	"github.com/google/uuid"
)

// A required path is declared before observations. Missing observations never
// remove a path. Empty IP means all endpoints for this transport and client.
type Path struct {
	ID            string    `json:"id"`
	TargetID      uuid.UUID `json:"target_id"`
	Transport     Transport `json:"transport"`
	Port          int       `json:"port,omitempty"`
	RemoteIP      string    `json:"remote_ip,omitempty"`
	Profile       string    `json:"profile"`
	Route         string    `json:"route,omitempty"`
	Region        string    `json:"region,omitempty"`
	ClientVersion string    `json:"client_version,omitempty"`
	RequireMTLS   bool      `json:"require_mtls,omitempty"`
}

// SignatureEvidence keeps the certificate issuer signature distinct from
// the server handshake. The observation identifier joins to the raw probe.
type SignatureEvidence struct {
	ProbeID uuid.UUID `json:"probe_id"`
	Source  string    `json:"source"`
	Method  string    `json:"method"`
	Server  string    `json:"server"`
	Issuer  string    `json:"issuer"`
	Leaf    string    `json:"leaf"`
	At      time.Time `json:"at"`
}

func SignatureMethod(source string) string {
	switch {
	case strings.HasPrefix(source, "protocol_derived"):
		return "inferred"
	case source == "observed" || strings.HasPrefix(source, "observed_"):
		return "observed"
	default:
		return "unknown"
	}
}

type PathEvidence struct {
	Path
	Result       string              `json:"result"`
	Trust        string              `json:"trust"`
	Reasons      []string            `json:"reasons,omitempty"`
	Signatures   []SignatureEvidence `json:"signatures,omitempty"`
	Policy       string              `json:"policy"`
	Observations []uuid.UUID         `json:"observations,omitempty"`
	Fingerprints []string            `json:"fingerprints,omitempty"`
	Groups       []string            `json:"groups,omitempty"`
	RunStartedAt time.Time           `json:"run_started_at"`
	ObservedAt   time.Time           `json:"observed_at"`
	RunID        uuid.UUID           `json:"run_id"`
	ExpiresAt    time.Time           `json:"expires_at"`
	CT           string              `json:"ct"`
	Lifetime     string              `json:"lifetime"`
}
type Coverage struct {
	Required  int            `json:"required"`
	Observed  int            `json:"observed"`
	Hybrid    int            `json:"hybrid"`
	Pure      int            `json:"pure"`
	Classical int            `json:"classical"`
	Unknown   int            `json:"unknown"`
	Mixed     int            `json:"mixed"`
	Untrusted int            `json:"untrusted"`
	Paths     []PathEvidence `json:"paths"`
}

func (c Coverage) CompletePQC() bool {
	return c.Required > 0 && c.Hybrid+c.Pure == c.Required
}

const EvidenceTTL = 24 * time.Hour
const PrivateTrustPolicy = "private-pki-v1"
const PublicValidityPolicy = "CABF-6.3.2/SC081-v1"
