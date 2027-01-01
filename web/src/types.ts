export type Transport =
  | 'tcp_tls'
  | 'quic_http3'
  | 'starttls_postgres'
  | 'starttls_smtp'
  | 'starttls_ldap'
  | 'starttls_mysql'
  | 'ssh';

export type Exposure = 'public' | 'internal';
export type Protocol = 'tls' | 'postgres' | 'smtp' | 'ldap' | 'mysql' | 'ssh';
export type Criticality = 'low' | 'medium' | 'high' | 'critical';

export interface CABundle {
  id: string;
  name: string;
  description: string;
  cert_count: number;
  subjects: string[];
  created_at: string;
  updated_at: string;
}

export interface MTLSProfile {
  id: string;
  name: string;
  description: string;
  cert_source_redacted?: string;
  key_source_redacted?: string;
  subject_cn: string;
  issuer_cn: string;
  not_after?: string;
  created_at: string;
  updated_at: string;
}

export interface SecurityPolicyInfo {
  auth_mode: string;
  principal: {
    subject: string;
    role: string;
    auth_method: string;
  };
  network_policy: {
    enabled: boolean;
    block_cloud_metadata: boolean;
    allow_private_ips: boolean;
    allowed_cidrs: string[];
    blocked_cidrs: string[];
  };
}

export interface ScanSummary {
  scan_run_id: string;
  started_at: string;
  completed_at?: string;
  tcp_reachable: boolean;
  quic_reachable: boolean;
  transport_divergence: boolean;
  multi_issuer_detected: boolean;
  ct_compliant: boolean;
  conf_pqc_status: string;
  conf_pqc_score: number;
  auth_pqc_status: string;
  auth_pqc_score: number;
  agility_score: number;
  agility_grade: string;
  overall_pqc_posture: string;
  observed_issuers: string[];
  primary_kex?: string;
  leaf_not_after?: string;
}

export interface Target {
  id: string;
  hostname: string;
  port: number;
  sni: string;
  exposure: Exposure;
  protocol: Protocol;
  ca_bundle_id?: string;
  mtls_profile_id?: string;
  owner_team: string;
  environment: string;
  criticality: Criticality;
  tags: string[];
  expected_issuers: string[];
  enable_tcp: boolean;
  enable_quic: boolean;
  enable_ct: boolean;
  probe_depth: 'standard' | 'deep';
  sample_count: number;
  scan_interval_seconds: number;
  next_scan_at: string;
  last_scan_at?: string;
  last_ct_sync_at?: string;
  enabled: boolean;
  created_at: string;
  updated_at: string;
  latest_scan?: ScanSummary;
}

export interface CertificateRecord {
  cert_sha256: string;
  spki_sha256: string;
  serial_number: string;
  version: number;
  subject_cn: string;
  subject_org: string;
  subject_ou: string;
  subject_dn: string;
  issuer_cn: string;
  issuer_org: string;
  issuer_ou: string;
  issuer_dn: string;
  not_before: string;
  not_after: string;
  lifetime_days: number;
  days_remaining: number;
  validation_level: string;
  pub_key_alg: string;
  pub_key_bits: number;
  pub_key_curve?: string;
  pub_key_pqc: boolean;
  sig_alg: string;
  sig_pqc: boolean;
  is_ca: boolean;
  max_path_len: number;
  san_dns: string[];
  san_ips: string[];
  key_usage: string[];
  ext_key_usage: string[];
  authority_key_id?: string;
  subject_key_id?: string;
  aia_issuers?: string[];
  ocsp_urls?: string[];
  crl_urls?: string[];
  policy_oids?: string[];
  cab_lifetime_status: string;
  embedded_sct_count: number;
  raw_pem?: string;
  first_seen_at: string;
  last_seen_at: string;
}

export interface SCTRecord {
  verification?: string;
  log_list_version?: string;
  id?: string;
  cert_sha256: string;
  source: string;
  version: number;
  log_id_base64: string;
  log_name: string;
  log_operator: string;
  sct_timestamp: string;
  signature_alg: string;
  recognized_log: boolean;
}

export interface ChainLink {
  position: number;
  role: 'leaf' | 'intermediate' | 'root';
  cert_sha256: string;
  spki_sha256: string;
  subject_cn: string;
  issuer_cn: string;
  issuer_org: string;
  pub_key_alg: string;
  pub_key_bits: number;
  pub_key_pqc: boolean;
  sig_alg: string;
  sig_pqc: boolean;
  not_before: string;
  not_after: string;
  is_ca: boolean;
  self_signed: boolean;
  weak_crypto: boolean;
}

export interface ChainAnalysis {
  trusted: boolean;
  trust_source?: string;
  verify_error?: string;
  presented_depth: number;
  verified_path_count: number;
  root_sent_on_wire: boolean;
  incomplete_chain: boolean;
  has_weak_signature: boolean;
  has_weak_key: boolean;
  has_expired_cert: boolean;
  soonest_expiry?: string;
  soonest_expiry_role?: string;
  root_ca_name?: string;
  intermediate_ca_name?: string;
  links: ChainLink[];
  verified_chain_subjects?: string[][];
  issues?: string[];
}

export interface GroupProbeResult {
  group_name: string;
  group_id: number;
  is_pqc: boolean;
  is_hybrid: boolean;
  supported: boolean;
  negotiated_group?: string;
  hello_retry_request: boolean;
  handshake_ms: number;
  error?: string;
}

export interface MTLSDetails {
  requested: boolean;
  required: boolean;
  authenticated: boolean;
  presented?: boolean;
  http_status?: number;
  profile_used?: string;
  acceptable_cas?: string[];
  client_signature_schemes?: string[];
  accepts_pqc_client_sig: boolean;
}

export interface SSHDetails {
  server_banner: string;
  kex_algorithms: string[];
  host_key_algorithms: string[];
  ciphers_c2s: string[];
  ciphers_s2c: string[];
  macs_c2s: string[];
  macs_s2c: string[];
  pqc_kex_offered: string[];
  weak_algs_offered: string[];
}

export interface TransportProbe {
  id: string;
  scan_run_id: string;
  target_id: string;
  transport: Transport;
  probe_profile: string;
  remote_ip: string;
  port: number;
  reachable: boolean;
  handshake_ms: number;
  starttls_supported?: boolean;
  tls_version: string;
  cipher_suite: string;
  cipher_aead_bits: number;
  key_exchange_group: string;
  key_exchange_is_pqc: boolean;
  key_exchange_is_hybrid: boolean;
  negotiated_alpn: string;
  hello_retry_request: boolean;
  ech_accepted: boolean;
  server_sig_scheme: string;
  server_sig_is_pqc: boolean;
  server_sig_source: string;
  ocsp_stapled: boolean;
  ocsp_status: string;
  trusted: boolean;
  trust_source?: string;
  verify_error?: string;
  mtls_requested: boolean;
  mtls_required: boolean;
  mtls_authenticated: boolean;
  mtls_details?: MTLSDetails;
  ssh_details?: SSHDetails;
  leaf_cert_sha256?: string;
  chain_sha256_order?: string[];
  chain_analysis: ChainAnalysis;
  supported_groups?: GroupProbeResult[];
  scts?: SCTRecord[];
  error_message?: string;
  probed_at: string;
}

export interface ConfidentialityAssessment {
  status: string;
  score: number;
  hndl_protected: boolean;
  tcp_negotiated_group?: string;
  quic_negotiated_group?: string;
  supported_pqc_groups: string[];
  symmetric_cipher?: string;
  symmetric_quantum_bits: number;
  tls13_supported: boolean;
  quic_supported: boolean;
  transport_parity: string;
  hrr_penalty_detected: boolean;
  findings: string[];
  recommendations: string[];
}

export interface AuthenticationAssessment {
  status: string;
  score: number;
  quantum_resistant_auth: boolean;
  server_signature_scheme?: string;
  server_signature_source?: string;
  leaf_key_algorithm?: string;
  leaf_key_bits: number;
  leaf_signature_algorithm?: string;
  chain_fully_classical: boolean;
  chain_trusted: boolean;
  trust_source?: string;
  private_pki: boolean;
  ct_not_applicable: boolean;
  ct_compliant: boolean;
  ct_distinct_operators: number;
  cert_lifetime_days: number;
  cab_lifetime_status: string;
  agility_ready_for_2027: boolean;
  mtls_detected: boolean;
  findings: string[];
  recommendations: string[];
}

export interface Coverage {
  required: number;
  observed: number;
  hybrid: number;
  classical: number;
  pure: number;
  unknown: number;
  mixed: number;
  untrusted: number;
  paths: {
    id: string;
    target_id: string;
    profile: string;
    transport: string;
    remote_ip?: string;
    observed_at: string;
    expires_at: string;
    result: string;
    trust: string;
    route?: string;
    region?: string;
    client_version?: string;
    signatures?: {
      probe_id: string;
      method: string;
      server: string;
      issuer: string;
      source: string;
      at: string;
    }[];
    reasons?: string[];
    fingerprints?: string[];
    ct: string;
    lifetime: string;
  }[];
}

export interface DualPlanePQCAssessment {
  coverage?: Coverage;
  ct_status?: string;
  policy_version?: string;
  overall_posture: string;
  overall_summary: string;
  confidentiality: ConfidentialityAssessment;
  authentication: AuthenticationAssessment;
  evaluated_at: string;
}

export interface AgilityDimension {
  name: string;
  score: number;
  max: number;
  status: 'strong' | 'moderate' | 'weak';
  summary: string;
}

export interface CryptoAgilityAssessment {
  renewal_automation?: string;
  score: number;
  grade: string;
  summary: string;
  dimensions: AgilityDimension[];
  blockers?: string[];
  recommendations?: string[];
}

export interface DriftEvent {
  id: string;
  target_id: string;
  hostname?: string;
  scan_run_id: string;
  event_type: string;
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
  title: string;
  description: string;
  previous_cert_sha256?: string;
  current_cert_sha256?: string;
  previous_spki_sha256?: string;
  current_spki_sha256?: string;
  details?: Record<string, unknown>;
  acknowledged: boolean;
  detected_at: string;
}

export interface ScanRun {
  id: string;
  target_id: string;
  hostname?: string;
  port?: number;
  exposure: Exposure;
  protocol: Protocol;
  trigger_source: string;
  status: string;
  started_at: string;
  completed_at?: string;
  duration_ms: number;
  resolved_ips: string[];
  alt_svc_header?: string;
  alt_svc_quic_port?: number;
  tcp_reachable: boolean;
  quic_reachable: boolean;
  transport_divergence: boolean;
  transport_divergence_reasons?: string[];
  multi_issuer_detected: boolean;
  observed_issuers: string[];
  ct_compliant: boolean;
  pqc_assessment: DualPlanePQCAssessment;
  agility_assessment?: CryptoAgilityAssessment;
  probes: TransportProbe[];
  certificates?: CertificateRecord[];
  drift_events?: DriftEvent[];
  error_message?: string;
}

export interface CTLogEntry {
  id: string;
  target_id: string;
  domain_queried: string;
  ct_entry_id: number;
  issuer_ca_id: number;
  issuer_name: string;
  common_name: string;
  name_values: string[];
  serial_number: string;
  not_before?: string;
  not_after?: string;
  entry_timestamp?: string;
  unexpected_issuer: boolean;
  discovered_at: string;
}

export interface DiscoveredService {
  ip: string;
  hostname?: string;
  port: number;
  protocol: Protocol;
  latency_ms: number;
  registered: boolean;
  target_id?: string;
}

export interface BlastRadiusGroup {
  key: string;
  total_targets: number;
  critical_targets: number;
  internal_targets: number;
  public_targets: number;
  avg_agility_score: number;
  avg_conf_pqc_score: number;
  owner_teams: string[];
  environments: string[];
  protocols: string[];
  sample_hostnames: string[];
}

export interface BlastRadiusReport {
  generated_at: string;
  total_endpoints: number;
  internal_count: number;
  public_count: number;
  unowned_count: number;
  by_issuer_ca: BlastRadiusGroup[];
  by_owner_team: BlastRadiusGroup[];
  by_environment: BlastRadiusGroup[];
  by_protocol: BlastRadiusGroup[];
}

export interface DashboardOverview {
  unknown_targets: number;
  total_targets: number;
  internal_targets: number;
  public_targets: number;
  total_certificates: number;
  total_scans_24h: number;
  unacknowledged_drift_events: number;
  expiring_within_30_days: number;
  quic_enabled_targets: number;
  hybrid_pqc_capable_targets: number;
  transport_divergence_count: number;
  multi_issuer_count: number;
  ct_non_compliant_count: number;
  avg_confidentiality_pqc_score: number;
  avg_authentication_pqc_score: number;
  avg_crypto_agility_score: number;
  posture_breakdown: Record<string, number>;
  confidentiality_breakdown: Record<string, number>;
  authentication_breakdown: Record<string, number>;
  issuer_distribution: Record<string, number>;
  key_algorithm_distribution: Record<string, number>;
  protocol_distribution: Record<string, number>;
  recent_drift_events: DriftEvent[];
}

export interface CBOMComponent {
  'bom-ref': string;
  type: string;
  name: string;
  version?: string;
  description?: string;
  hashes?: { alg: string; content: string }[];
  properties?: { name: string; value: string }[];
  cryptoProperties?: {
    assetType: string;
    oid?: string;
    algorithmProperties?: {
      primitive: string;
      parameterSetIdentifier?: string;
      classicalSecurityLevel: number;
      nistQuantumSecurityLevel: number;
    };
    certificateProperties?: {
      subjectName: string;
      issuerName: string;
      notValidBefore: string;
      notValidAfter: string;
      certificateFormat: string;
    };
    protocolProperties?: {
      type: string;
      version: string;
      cipherSuites?: { name: string; algorithms?: string[] }[];
    };
  };
}

export interface CBOMDocument {
  services?: { name: string }[];
  $schema: string;
  bomFormat: string;
  specVersion: string;
  serialNumber: string;
  version: number;
  metadata: {
    timestamp: string;
    component?: CBOMComponent;
  };
  components: CBOMComponent[];
  dependencies: { ref: string; dependsOn?: string[] }[];
}
