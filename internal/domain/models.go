package domain

import (
	"time"

	"github.com/google/uuid"
)

// Transport identifies the network & cryptographic transport layer probed.
type Transport string

const (
	TransportTCPTLS           Transport = "tcp_tls"
	TransportQUICHTTP3        Transport = "quic_http3"
	TransportSTARTTLSPostgres Transport = "starttls_postgres"
	TransportSTARTTLSSMTP     Transport = "starttls_smtp"
	TransportSTARTTLSLDAP     Transport = "starttls_ldap"
	TransportSTARTTLSMySQL    Transport = "starttls_mysql"
	TransportSSH              Transport = "ssh"
)

// Exposure distinguishes internet-facing public PKI assets from private enterprise internal systems.
type Exposure string

const (
	ExposurePublic   Exposure = "public"
	ExposureInternal Exposure = "internal"
)

// Protocol identifies the application-layer wire protocol for a monitored target.
type Protocol string

const (
	ProtocolTLS      Protocol = "tls"
	ProtocolPostgres Protocol = "postgres"
	ProtocolSMTP     Protocol = "smtp"
	ProtocolLDAP     Protocol = "ldap"
	ProtocolMySQL    Protocol = "mysql"
	ProtocolSSH      Protocol = "ssh"
)

// Criticality indicates business impact tier for CA rotation blast-radius prioritization.
type Criticality string

const (
	CriticalityLow      Criticality = "low"
	CriticalityMedium   Criticality = "medium"
	CriticalityHigh     Criticality = "high"
	CriticalityCritical Criticality = "critical"
)

// ProbeDepth controls how thorough the active PQC/TLS matrix probing is.
type ProbeDepth string

const (
	ProbeDepthStandard ProbeDepth = "standard"
	ProbeDepthDeep     ProbeDepth = "deep"
)

// JobType identifies the type of asynchronous worker job.
type JobType string

const (
	JobTypeEndpointScan JobType = "endpoint_scan"
	JobTypeCTSync       JobType = "ct_sync"
)

// JobStatus represents the lifecycle state of a distributed queue job.
type JobStatus string

const (
	JobStatusPending   JobStatus = "pending"
	JobStatusRunning   JobStatus = "running"
	JobStatusCompleted JobStatus = "completed"
	JobStatusFailed    JobStatus = "failed"
)

// ConfidentialityPQCStatus classifies key-exchange / HNDL confidentiality posture.
type ConfidentialityPQCStatus string

const (
	ConfPQCQuantumReadyPure ConfidentialityPQCStatus = "QUANTUM_READY_PURE"
	ConfPQCHybridDeployed   ConfidentialityPQCStatus = "HYBRID_PQC_DEPLOYED"
	ConfPQCClassicalOnly    ConfidentialityPQCStatus = "CLASSICAL_ONLY"
	ConfPQCWeakOrDeprecated ConfidentialityPQCStatus = "WEAK_OR_DEPRECATED"
	ConfPQCUnknown          ConfidentialityPQCStatus = "UNKNOWN"
)

// AuthenticationPQCStatus classifies TLS/SSH server signature and X.509 certificate chain posture.
type AuthenticationPQCStatus string

const (
	AuthPQCQuantumReadyPure AuthenticationPQCStatus = "QUANTUM_READY_PURE"
	AuthPQCHybridDeployed   AuthenticationPQCStatus = "HYBRID_PQC_DEPLOYED"
	AuthPQCClassicalModern  AuthenticationPQCStatus = "CLASSICAL_MODERN"
	AuthPQCClassicalLegacy  AuthenticationPQCStatus = "CLASSICAL_LEGACY"
	AuthPQCUntrustedOrWeak  AuthenticationPQCStatus = "UNTRUSTED_OR_WEAK"
	AuthPQCUnknown          AuthenticationPQCStatus = "UNKNOWN"
)

// OverallPQCPosture synthesizes the dual-plane confidentiality + authentication assessment.
type OverallPQCPosture string

const (
	OverallFullyQuantumReady     OverallPQCPosture = "FULLY_QUANTUM_READY"
	OverallPartiallyMigratedHNDL OverallPQCPosture = "PARTIALLY_MIGRATED_HNDL_PROTECTED"
	OverallClassicalModern       OverallPQCPosture = "CLASSICAL_MODERN"
	OverallAtRisk                OverallPQCPosture = "AT_RISK"
	OverallUnreachable           OverallPQCPosture = "UNREACHABLE"
)

// DriftEventType categorizes certificate, issuer, transport, or PQC state changes.
type DriftEventType string

const (
	DriftRenewalKeyRotated       DriftEventType = "RENEWAL_KEY_ROTATED"
	DriftRenewalKeyReused        DriftEventType = "RENEWAL_KEY_REUSED"
	DriftIssuerChanged           DriftEventType = "ISSUER_CHANGED"
	DriftMultiIssuerDetected     DriftEventType = "MULTI_ISSUER_DETECTED"
	DriftTransportCertDivergence DriftEventType = "TRANSPORT_CERT_DIVERGENCE"
	DriftTransportPQCDivergence  DriftEventType = "TRANSPORT_PQC_DIVERGENCE"
	DriftPQCRegression           DriftEventType = "PQC_REGRESSION"
	DriftPQCUpgrade              DriftEventType = "PQC_UPGRADE"
	DriftUnexpectedCAInCT        DriftEventType = "UNEXPECTED_CA_IN_CT"
	DriftCertExpiringSoon        DriftEventType = "CERT_EXPIRING_SOON"
	DriftSTARTTLSDisabled        DriftEventType = "STARTTLS_DISABLED"
)

// Severity levels for drift events and findings.
type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

// CABundle stores an Enterprise Private PKI Root/Intermediate CA PEM bundle (public certs only).
type CABundle struct {
	ID          uuid.UUID `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	PEMBundle   string    `json:"pem_bundle,omitempty"`
	CertCount   int       `json:"cert_count"`
	Subjects    []string  `json:"subjects"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// MTLSProfile references a zero-secret client certificate & private key source (file: or env:)
// used when probing mTLS-protected internal enterprise services.
// Raw source paths and environment variable names are redacted in HTTP API responses.
type MTLSProfile struct {
	ID                 uuid.UUID  `json:"id"`
	Name               string     `json:"name"`
	Description        string     `json:"description"`
	CertSource         string     `json:"-"` // NEVER exposed raw over HTTP API
	CertSourceRedacted string     `json:"cert_source_redacted,omitempty"`
	KeySource          string     `json:"-"` // NEVER exposed raw over HTTP API
	KeySourceID        string     `json:"key_source_redacted,omitempty"`
	SubjectCN          string     `json:"subject_cn"`
	IssuerCN           string     `json:"issuer_cn"`
	NotAfter           *time.Time `json:"not_after,omitempty"`
	CreatedAt          time.Time  `json:"created_at"`
	UpdatedAt          time.Time  `json:"updated_at"`
}

// Target defines a public or internal enterprise endpoint monitored by CipherMolt.
type Target struct {
	ID                  uuid.UUID   `json:"id"`
	Hostname            string      `json:"hostname"`
	Port                int         `json:"port"`
	SNI                 string      `json:"sni"`
	Exposure            Exposure    `json:"exposure"`
	Protocol            Protocol    `json:"protocol"`
	CABundleID          *uuid.UUID  `json:"ca_bundle_id,omitempty"`
	MTLSProfileID       *uuid.UUID  `json:"mtls_profile_id,omitempty"`
	OwnerTeam           string      `json:"owner_team"`
	Environment         string      `json:"environment"`
	Criticality         Criticality `json:"criticality"`
	Tags                []string    `json:"tags"`
	ExpectedIssuers     []string    `json:"expected_issuers"`
	EnableTCP           bool        `json:"enable_tcp"`
	EnableQUIC          bool        `json:"enable_quic"`
	EnableCT            bool        `json:"enable_ct"`
	ProbeDepth          ProbeDepth  `json:"probe_depth"`
	SampleCount         int         `json:"sample_count"`
	ScanIntervalSeconds int         `json:"scan_interval_seconds"`
	NextScanAt          time.Time   `json:"next_scan_at"`
	LastScanAt          *time.Time  `json:"last_scan_at,omitempty"`
	LastCTSyncAt        *time.Time  `json:"last_ct_sync_at,omitempty"`
	Enabled             bool        `json:"enabled"`
	CreatedAt           time.Time   `json:"created_at"`
	UpdatedAt           time.Time   `json:"updated_at"`

	// LatestScan is optionally populated on list/detail endpoints.
	LatestScan *ScanSummary `json:"latest_scan,omitempty"`
}

// EffectiveSNI returns the explicit SNI override or falls back to Hostname.
func (t Target) EffectiveSNI() string {
	if t.SNI != "" {
		return t.SNI
	}
	return t.Hostname
}

// ScanSummary is a lightweight projection of the latest scan run for list views.
type ScanSummary struct {
	ScanRunID           uuid.UUID                `json:"scan_run_id"`
	StartedAt           time.Time                `json:"started_at"`
	CompletedAt         *time.Time               `json:"completed_at,omitempty"`
	TCPReachable        bool                     `json:"tcp_reachable"`
	QUICReachable       bool                     `json:"quic_reachable"`
	TransportDivergence bool                     `json:"transport_divergence"`
	MultiIssuerDetected bool                     `json:"multi_issuer_detected"`
	CTCompliant         bool                     `json:"ct_compliant"`
	ConfPQCStatus       ConfidentialityPQCStatus `json:"conf_pqc_status"`
	ConfPQCScore        int                      `json:"conf_pqc_score"`
	AuthPQCStatus       AuthenticationPQCStatus  `json:"auth_pqc_status"`
	AuthPQCScore        int                      `json:"auth_pqc_score"`
	AgilityScore        int                      `json:"agility_score"`
	AgilityGrade        string                   `json:"agility_grade"`
	OverallPQCPosture   OverallPQCPosture        `json:"overall_pqc_posture"`
	ObservedIssuers     []string                 `json:"observed_issuers"`
	PrimaryKEX          string                   `json:"primary_kex,omitempty"`
	LeafNotAfter        *time.Time               `json:"leaf_not_after,omitempty"`
}

// CertificateRecord represents a parsed X.509 certificate in the content-addressed inventory.
type CertificateRecord struct {
	CertSHA256        string    `json:"cert_sha256"`
	SPKISHA256        string    `json:"spki_sha256"`
	SerialNumber      string    `json:"serial_number"`
	Version           int       `json:"version"`
	SubjectCN         string    `json:"subject_cn"`
	SubjectOrg        string    `json:"subject_org"`
	SubjectOU         string    `json:"subject_ou"`
	SubjectDN         string    `json:"subject_dn"`
	IssuerCN          string    `json:"issuer_cn"`
	IssuerOrg         string    `json:"issuer_org"`
	IssuerOU          string    `json:"issuer_ou"`
	IssuerDN          string    `json:"issuer_dn"`
	NotBefore         time.Time `json:"not_before"`
	NotAfter          time.Time `json:"not_after"`
	LifetimeDays      int       `json:"lifetime_days"`
	DaysRemaining     int       `json:"days_remaining"`
	ValidationLevel   string    `json:"validation_level"` // DV, OV, EV, CA, UNKNOWN
	PubKeyAlg         string    `json:"pub_key_alg"`
	PubKeyBits        int       `json:"pub_key_bits"`
	PubKeyCurve       string    `json:"pub_key_curve,omitempty"`
	PubKeyPQC         bool      `json:"pub_key_pqc"`
	SigAlg            string    `json:"sig_alg"`
	SigPQC            bool      `json:"sig_pqc"`
	IsCA              bool      `json:"is_ca"`
	MaxPathLen        int       `json:"max_path_len"`
	SANDNS            []string  `json:"san_dns"`
	SANIPs            []string  `json:"san_ips"`
	KeyUsage          []string  `json:"key_usage"`
	ExtKeyUsage       []string  `json:"ext_key_usage"`
	AuthorityKeyID    string    `json:"authority_key_id,omitempty"`
	SubjectKeyID      string    `json:"subject_key_id,omitempty"`
	AIAIssuers        []string  `json:"aia_issuers,omitempty"`
	OCSPURLs          []string  `json:"ocsp_urls,omitempty"`
	CRLURLs           []string  `json:"crl_urls,omitempty"`
	PolicyOIDs        []string  `json:"policy_oids,omitempty"`
	CABLifetimeStatus string    `json:"cab_lifetime_status"`
	EmbeddedSCTCount  int       `json:"embedded_sct_count"`
	RawPEM            string    `json:"raw_pem,omitempty"`
	FirstSeenAt       time.Time `json:"first_seen_at"`
	LastSeenAt        time.Time `json:"last_seen_at"`
}

// SCTRecord represents a parsed RFC 6962 Signed Certificate Timestamp.
type SCTRecord struct {
	Raw            []byte    `json:"-"`
	Verified       bool      `json:"verified"`
	LogState       string    `json:"log_state,omitempty"`
	LogListVersion string    `json:"log_list_version,omitempty"`
	Verification   string    `json:"verification,omitempty"`
	ID             uuid.UUID `json:"id,omitempty"`
	ScanRunID      uuid.UUID `json:"scan_run_id,omitempty"`
	ProbeID        uuid.UUID `json:"probe_id,omitempty"`
	CertSHA256     string    `json:"cert_sha256"`
	Source         string    `json:"source"`
	Version        int       `json:"version"`
	LogIDBase64    string    `json:"log_id_base64"`
	LogName        string    `json:"log_name"`
	LogOperator    string    `json:"log_operator"`
	SCTTimestamp   time.Time `json:"sct_timestamp"`
	SignatureAlg   string    `json:"signature_alg"`
	RecognizedLog  bool      `json:"recognized_log"`
}

// ChainLink summarizes one certificate in the presented or verified chain.
type ChainLink struct {
	Position   int       `json:"position"`
	Role       string    `json:"role"` // leaf, intermediate, root
	CertSHA256 string    `json:"cert_sha256"`
	SPKISHA256 string    `json:"spki_sha256"`
	SubjectCN  string    `json:"subject_cn"`
	IssuerCN   string    `json:"issuer_cn"`
	IssuerOrg  string    `json:"issuer_org"`
	PubKeyAlg  string    `json:"pub_key_alg"`
	PubKeyBits int       `json:"pub_key_bits"`
	PubKeyPQC  bool      `json:"pub_key_pqc"`
	SigAlg     string    `json:"sig_alg"`
	SigPQC     bool      `json:"sig_pqc"`
	NotBefore  time.Time `json:"not_before"`
	NotAfter   time.Time `json:"not_after"`
	IsCA       bool      `json:"is_ca"`
	SelfSigned bool      `json:"self_signed"`
	WeakCrypto bool      `json:"weak_crypto"`
}

// ChainAnalysis holds deep trust-chain diagnostics for a single TLS/QUIC handshake.
type ChainAnalysis struct {
	Trusted               bool        `json:"trusted"`
	TrustSource           string      `json:"trust_source,omitempty"` // system_roots, enterprise_ca_bundle, untrusted
	VerifyError           string      `json:"verify_error,omitempty"`
	PresentedDepth        int         `json:"presented_depth"`
	VerifiedPathCount     int         `json:"verified_path_count"`
	RootSentOnWire        bool        `json:"root_sent_on_wire"`
	IncompleteChain       bool        `json:"incomplete_chain"`
	HasWeakSignature      bool        `json:"has_weak_signature"`
	HasWeakKey            bool        `json:"has_weak_key"`
	HasExpiredCert        bool        `json:"has_expired_cert"`
	SoonestExpiry         *time.Time  `json:"soonest_expiry,omitempty"`
	SoonestExpiryRole     string      `json:"soonest_expiry_role,omitempty"`
	RootCAName            string      `json:"root_ca_name,omitempty"`
	IntermediateCAName    string      `json:"intermediate_ca_name,omitempty"`
	Links                 []ChainLink `json:"links"`
	VerifiedChainSubjects [][]string  `json:"verified_chain_subjects,omitempty"`
	Issues                []string    `json:"issues,omitempty"`
}

// GroupProbeResult records the result of actively probing a specific key exchange group.
type GroupProbeResult struct {
	GroupName         string `json:"group_name"`
	GroupID           uint16 `json:"group_id"`
	IsPQC             bool   `json:"is_pqc"`
	IsHybrid          bool   `json:"is_hybrid"`
	Supported         bool   `json:"supported"`
	NegotiatedGroup   string `json:"negotiated_group,omitempty"`
	HelloRetryRequest bool   `json:"hello_retry_request"`
	HandshakeMS       int    `json:"handshake_ms"`
	Error             string `json:"error,omitempty"`
}

// MTLSDetails captures server CertificateRequest details observed during TLS/QUIC handshakes.
type MTLSDetails struct {
	HTTPStatus             int      `json:"http_status,omitempty"`
	Presented              bool     `json:"presented"`
	Requested              bool     `json:"requested"`
	Required               bool     `json:"required"`
	Authenticated          bool     `json:"authenticated"`
	ProfileUsed            string   `json:"profile_used,omitempty"`
	AcceptableCAs          []string `json:"acceptable_cas,omitempty"`
	ClientSignatureSchemes []string `json:"client_signature_schemes,omitempty"`
	AcceptsPQCClientSig    bool     `json:"accepts_pqc_client_sig"`
}

// SSHDetails captures unauthenticated SSH KEXINIT cryptographic posture on port 22/custom SSH ports.
type SSHDetails struct {
	ServerBanner    string   `json:"server_banner"`
	KEXAlgorithms   []string `json:"kex_algorithms"`
	HostKeyAlgs     []string `json:"host_key_algorithms"`
	CiphersC2S      []string `json:"ciphers_c2s"`
	CiphersS2C      []string `json:"ciphers_s2c"`
	MACsC2S         []string `json:"macs_c2s"`
	MACsS2C         []string `json:"macs_s2c"`
	PQCKEXOffered   []string `json:"pqc_kex_offered"`
	WeakAlgsOffered []string `json:"weak_algs_offered"`
	HostKeyType     string   `json:"host_key_type,omitempty"`
	HostKeySHA256   string   `json:"host_key_sha256,omitempty"`
}

// TransportProbe represents one TCP TLS, QUIC/HTTP/3, STARTTLS, or SSH handshake observation.
type TransportProbe struct {
	Region              string             `json:"region,omitempty"`
	Route               string             `json:"route,omitempty"`
	ClientVersion       string             `json:"client_version,omitempty"`
	RequireMTLS         bool               `json:"require_mtls,omitempty"`
	ID                  uuid.UUID          `json:"id"`
	ScanRunID           uuid.UUID          `json:"scan_run_id"`
	TargetID            uuid.UUID          `json:"target_id"`
	Transport           Transport          `json:"transport"`
	ProbeProfile        string             `json:"probe_profile"`
	RemoteIP            string             `json:"remote_ip"`
	Port                int                `json:"port"`
	Reachable           bool               `json:"reachable"`
	HandshakeMS         int                `json:"handshake_ms"`
	STARTTLSSupported   bool               `json:"starttls_supported,omitempty"`
	TLSVersion          string             `json:"tls_version"`
	CipherSuite         string             `json:"cipher_suite"`
	CipherAEADBits      int                `json:"cipher_aead_bits"`
	KeyExchangeGroup    string             `json:"key_exchange_group"`
	KeyExchangeIsPQC    bool               `json:"key_exchange_is_pqc"`
	KeyExchangeIsHybrid bool               `json:"key_exchange_is_hybrid"`
	NegotiatedALPN      string             `json:"negotiated_alpn"`
	HelloRetryRequest   bool               `json:"hello_retry_request"`
	ECHAccepted         bool               `json:"ech_accepted"`
	ServerSigScheme     string             `json:"server_sig_scheme"`
	ServerSigIsPQC      bool               `json:"server_sig_is_pqc"`
	ServerSigSource     string             `json:"server_sig_source"`
	OCSPStapled         bool               `json:"ocsp_stapled"`
	OCSPStatus          string             `json:"ocsp_status"`
	Trusted             bool               `json:"trusted"`
	TrustSource         string             `json:"trust_source,omitempty"`
	VerifyError         string             `json:"verify_error,omitempty"`
	MTLSRequested       bool               `json:"mtls_requested"`
	MTLSRequired        bool               `json:"mtls_required"`
	MTLSAuthenticated   bool               `json:"mtls_authenticated"`
	MTLSDetails         *MTLSDetails       `json:"mtls_details,omitempty"`
	SSHDetails          *SSHDetails        `json:"ssh_details,omitempty"`
	LeafCertSHA256      string             `json:"leaf_cert_sha256,omitempty"`
	ChainSHA256Order    []string           `json:"chain_sha256_order,omitempty"`
	ChainAnalysis       ChainAnalysis      `json:"chain_analysis"`
	SupportedGroups     []GroupProbeResult `json:"supported_groups,omitempty"`
	SCTs                []SCTRecord        `json:"scts,omitempty"`
	ErrorMessage        string             `json:"error_message,omitempty"`
	ProbedAt            time.Time          `json:"probed_at"`

	Certificates []CertificateRecord `json:"certificates,omitempty"`
}

// ConfidentialityAssessment evaluates Key Exchange & Traffic Encryption (HNDL plane).
type ConfidentialityAssessment struct {
	Status               ConfidentialityPQCStatus `json:"status"`
	Score                int                      `json:"score"`
	HNDLProtected        bool                     `json:"hndl_protected"`
	TCPNegotiatedGroup   string                   `json:"tcp_negotiated_group,omitempty"`
	QUICNegotiatedGroup  string                   `json:"quic_negotiated_group,omitempty"`
	SupportedPQCGroups   []string                 `json:"supported_pqc_groups"`
	SymmetricCipher      string                   `json:"symmetric_cipher,omitempty"`
	SymmetricQuantumBits int                      `json:"symmetric_quantum_bits"`
	TLS13Supported       bool                     `json:"tls13_supported"`
	QUICSupported        bool                     `json:"quic_supported"`
	TransportParity      string                   `json:"transport_parity"`
	HRRPenaltyDetected   bool                     `json:"hrr_penalty_detected"`
	Findings             []string                 `json:"findings"`
	Recommendations      []string                 `json:"recommendations"`
}

// AuthenticationAssessment evaluates Server Handshake Signature & X.509/SSH Identity plane.
type AuthenticationAssessment struct {
	ServerSignatureSource  string                  `json:"server_signature_source"`
	Status                 AuthenticationPQCStatus `json:"status"`
	Score                  int                     `json:"score"`
	QuantumResistantAuth   bool                    `json:"quantum_resistant_auth"`
	ServerSignatureScheme  string                  `json:"server_signature_scheme,omitempty"`
	LeafKeyAlgorithm       string                  `json:"leaf_key_algorithm,omitempty"`
	LeafKeyBits            int                     `json:"leaf_key_bits"`
	LeafSignatureAlgorithm string                  `json:"leaf_signature_algorithm,omitempty"`
	ChainFullyClassical    bool                    `json:"chain_fully_classical"`
	ChainTrusted           bool                    `json:"chain_trusted"`
	TrustSource            string                  `json:"trust_source,omitempty"`
	PrivatePKI             bool                    `json:"private_pki"`
	CTNotApplicable        bool                    `json:"ct_not_applicable"`
	CTCompliant            bool                    `json:"ct_compliant"`
	CTDistinctOperators    int                     `json:"ct_distinct_operators"`
	CertLifetimeDays       int                     `json:"cert_lifetime_days"`
	CABLifetimeStatus      string                  `json:"cab_lifetime_status"`
	AgilityReadyFor2027    bool                    `json:"agility_ready_for_2027"`
	MTLSDetected           bool                    `json:"mtls_detected"`
	Findings               []string                `json:"findings"`
	Recommendations        []string                `json:"recommendations"`
}

// DualPlanePQCAssessment explicitly separates Confidentiality (HNDL) and Authentication (Identity).
type DualPlanePQCAssessment struct {
	Region          string                    `json:"region,omitempty"`
	Route           string                    `json:"route,omitempty"`
	Coverage        Coverage                  `json:"coverage"`
	CTStatus        string                    `json:"ct_status"`
	PolicyVersion   string                    `json:"policy_version"`
	OverallPosture  OverallPQCPosture         `json:"overall_posture"`
	OverallSummary  string                    `json:"overall_summary"`
	Confidentiality ConfidentialityAssessment `json:"confidentiality"`
	Authentication  AuthenticationAssessment  `json:"authentication"`
	EvaluatedAt     time.Time                 `json:"evaluated_at"`
}

// AgilityDimension captures one scored pillar of enterprise crypto-agility.
type AgilityDimension struct {
	Name    string `json:"name"`
	Score   int    `json:"score"`
	Max     int    `json:"max"`
	Status  string `json:"status"` // strong, moderate, weak
	Summary string `json:"summary"`
}

// CryptoAgilityAssessment measures how rapidly and safely an endpoint can rotate keys,
// CAs, and cryptographic algorithms (including PQC migration) without outages.
type CryptoAgilityAssessment struct {
	Basis           string             `json:"basis"`
	Automation      string             `json:"renewal_automation"`
	Score           int                `json:"score"` // 0-100
	Grade           string             `json:"grade"` // A+, A, B, C, D, F
	Summary         string             `json:"summary"`
	Dimensions      []AgilityDimension `json:"dimensions"`
	Blockers        []string           `json:"blockers,omitempty"`
	Recommendations []string           `json:"recommendations,omitempty"`
}

// ScanRun aggregates all probes for one target scan execution.
type ScanRun struct {
	ID                         uuid.UUID               `json:"id"`
	TargetID                   uuid.UUID               `json:"target_id"`
	Hostname                   string                  `json:"hostname,omitempty"`
	Port                       int                     `json:"port,omitempty"`
	Exposure                   Exposure                `json:"exposure"`
	Protocol                   Protocol                `json:"protocol"`
	TriggerSource              string                  `json:"trigger_source"`
	Status                     string                  `json:"status"`
	StartedAt                  time.Time               `json:"started_at"`
	CompletedAt                *time.Time              `json:"completed_at,omitempty"`
	DurationMS                 int                     `json:"duration_ms"`
	ResolvedIPs                []string                `json:"resolved_ips"`
	AltSvcHeader               string                  `json:"alt_svc_header,omitempty"`
	AltSvcQUICPort             int                     `json:"alt_svc_quic_port,omitempty"`
	TCPReachable               bool                    `json:"tcp_reachable"`
	QUICReachable              bool                    `json:"quic_reachable"`
	TransportDivergence        bool                    `json:"transport_divergence"`
	TransportDivergenceReasons []string                `json:"transport_divergence_reasons,omitempty"`
	MultiIssuerDetected        bool                    `json:"multi_issuer_detected"`
	ObservedIssuers            []string                `json:"observed_issuers"`
	CTCompliant                bool                    `json:"ct_compliant"`
	PQCAssessment              DualPlanePQCAssessment  `json:"pqc_assessment"`
	AgilityAssessment          CryptoAgilityAssessment `json:"agility_assessment"`
	Probes                     []TransportProbe        `json:"probes"`
	Certificates               []CertificateRecord     `json:"certificates,omitempty"`
	DriftEvents                []DriftEvent            `json:"drift_events,omitempty"`
	ErrorMessage               string                  `json:"error_message,omitempty"`
}

// DriftEvent captures rotation, key reuse, multi-issuer, transport divergence, or PQC posture changes.
type DriftEvent struct {
	ID                 uuid.UUID      `json:"id"`
	TargetID           uuid.UUID      `json:"target_id"`
	Hostname           string         `json:"hostname,omitempty"`
	ScanRunID          uuid.UUID      `json:"scan_run_id"`
	EventType          DriftEventType `json:"event_type"`
	Severity           Severity       `json:"severity"`
	Title              string         `json:"title"`
	Description        string         `json:"description"`
	PreviousCertSHA256 string         `json:"previous_cert_sha256,omitempty"`
	CurrentCertSHA256  string         `json:"current_cert_sha256,omitempty"`
	PreviousSPKISHA256 string         `json:"previous_spki_sha256,omitempty"`
	CurrentSPKISHA256  string         `json:"current_spki_sha256,omitempty"`
	Details            map[string]any `json:"details,omitempty"`
	Acknowledged       bool           `json:"acknowledged"`
	DetectedAt         time.Time      `json:"detected_at"`
}

// CTLogEntry represents a public Certificate Transparency record discovered via CT monitoring.
type CTLogEntry struct {
	ID               uuid.UUID  `json:"id"`
	TargetID         uuid.UUID  `json:"target_id"`
	DomainQueried    string     `json:"domain_queried"`
	CTEntryID        int64      `json:"ct_entry_id"`
	IssuerCAID       int64      `json:"issuer_ca_id"`
	IssuerName       string     `json:"issuer_name"`
	CommonName       string     `json:"common_name"`
	NameValues       []string   `json:"name_values"`
	SerialNumber     string     `json:"serial_number"`
	NotBefore        *time.Time `json:"not_before,omitempty"`
	NotAfter         *time.Time `json:"not_after,omitempty"`
	EntryTimestamp   *time.Time `json:"entry_timestamp,omitempty"`
	UnexpectedIssuer bool       `json:"unexpected_issuer"`
	DiscoveredAt     time.Time  `json:"discovered_at"`
}

// ScanJob is a queued unit of work in the PostgreSQL SKIP LOCKED queue.
type ScanJob struct {
	ID          uuid.UUID  `json:"id"`
	TargetID    uuid.UUID  `json:"target_id"`
	JobType     JobType    `json:"job_type"`
	Status      JobStatus  `json:"status"`
	Priority    int        `json:"priority"`
	Attempts    int        `json:"attempts"`
	MaxAttempts int        `json:"max_attempts"`
	RunAfter    time.Time  `json:"run_after"`
	LockedBy    string     `json:"locked_by,omitempty"`
	LockedUntil *time.Time `json:"locked_until,omitempty"`
	LastError   string     `json:"last_error,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
}

// DiscoveredService represents a live port found during CIDR/subnet internal discovery.
type DiscoveredService struct {
	IP         string   `json:"ip"`
	Hostname   string   `json:"hostname,omitempty"`
	Port       int      `json:"port"`
	Protocol   Protocol `json:"protocol"`
	LatencyMS  int      `json:"latency_ms"`
	Registered bool     `json:"registered"`
	TargetID   string   `json:"target_id,omitempty"`
}

// BlastRadiusGroup quantifies how many endpoints, teams, and critical assets depend on one CA or owner.
type BlastRadiusGroup struct {
	Key             string   `json:"key"`
	TotalTargets    int      `json:"total_targets"`
	CriticalTargets int      `json:"critical_targets"`
	InternalTargets int      `json:"internal_targets"`
	PublicTargets   int      `json:"public_targets"`
	AvgAgilityScore float64  `json:"avg_agility_score"`
	AvgConfPQCScore float64  `json:"avg_conf_pqc_score"`
	OwnerTeams      []string `json:"owner_teams"`
	Environments    []string `json:"environments"`
	Protocols       []string `json:"protocols"`
	SampleHostnames []string `json:"sample_hostnames"`
}

// BlastRadiusReport aggregates CA, Owner Team, Environment, and Protocol dependency blast radius.
type BlastRadiusReport struct {
	GeneratedAt    time.Time          `json:"generated_at"`
	TotalEndpoints int                `json:"total_endpoints"`
	InternalCount  int                `json:"internal_count"`
	PublicCount    int                `json:"public_count"`
	UnownedCount   int                `json:"unowned_count"`
	ByIssuerCA     []BlastRadiusGroup `json:"by_issuer_ca"`
	ByOwnerTeam    []BlastRadiusGroup `json:"by_owner_team"`
	ByEnvironment  []BlastRadiusGroup `json:"by_environment"`
	ByProtocol     []BlastRadiusGroup `json:"by_protocol"`
}

// DashboardOverview summarizes fleet-wide cryptographic, agility, and PQC posture.
type DashboardOverview struct {
	UnknownTargets             int            `json:"unknown_targets"`
	TotalTargets               int            `json:"total_targets"`
	InternalTargets            int            `json:"internal_targets"`
	PublicTargets              int            `json:"public_targets"`
	TotalCertificates          int            `json:"total_certificates"`
	TotalScans24h              int            `json:"total_scans_24h"`
	UnacknowledgedDriftEvents  int            `json:"unacknowledged_drift_events"`
	ExpiringWithin30Days       int            `json:"expiring_within_30_days"`
	QUICEnabledTargets         int            `json:"quic_enabled_targets"`
	HybridPQCCapableTargets    int            `json:"hybrid_pqc_capable_targets"`
	TransportDivergenceCount   int            `json:"transport_divergence_count"`
	MultiIssuerCount           int            `json:"multi_issuer_count"`
	CTNonCompliantCount        int            `json:"ct_non_compliant_count"`
	AvgConfidentialityPQCScore float64        `json:"avg_confidentiality_pqc_score"`
	AvgAuthenticationPQCScore  float64        `json:"avg_authentication_pqc_score"`
	AvgCryptoAgilityScore      float64        `json:"avg_crypto_agility_score"`
	PostureBreakdown           map[string]int `json:"posture_breakdown"`
	ConfidentialityBreakdown   map[string]int `json:"confidentiality_breakdown"`
	AuthenticationBreakdown    map[string]int `json:"authentication_breakdown"`
	IssuerDistribution         map[string]int `json:"issuer_distribution"`
	KeyAlgorithmDistribution   map[string]int `json:"key_algorithm_distribution"`
	ProtocolDistribution       map[string]int `json:"protocol_distribution"`
	RecentDriftEvents          []DriftEvent   `json:"recent_drift_events"`
}
