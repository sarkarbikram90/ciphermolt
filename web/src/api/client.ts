import type {
  BlastRadiusReport,
  CABundle,
  CBOMDocument,
  CertificateRecord,
  Criticality,
  CTLogEntry,
  DashboardOverview,
  DiscoveredService,
  DriftEvent,
  Exposure,
  MTLSProfile,
  Protocol,
  ScanRun,
  SecurityPolicyInfo,
  Target,
} from '../types';

const BASE = (import.meta.env.VITE_API_URL as string | undefined) || '';

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${BASE}${path}`, {
    headers: {
      'Content-Type': 'application/json',
      ...(init?.headers || {}),
    },
    ...init,
  });
  if (!res.ok) {
    let msg = `HTTP ${res.status}`;
    try {
      const body = (await res.json()) as { error?: string };
      if (body.error) msg = body.error;
    } catch {
      // ignore non-json error body
    }
    throw new Error(msg);
  }
  if (res.status === 204) {
    return undefined as T;
  }
  return (await res.json()) as T;
}

export const api = {
  getDashboard: () => request<DashboardOverview>('/api/v1/dashboard'),
  getSecurityPolicy: () => request<SecurityPolicyInfo>('/api/v1/security/policy'),
  getBlastRadius: () => request<BlastRadiusReport>('/api/v1/analytics/blast-radius'),

  // Enterprise Private PKI CA Bundles & Zero-Secret mTLS Profiles
  listCABundles: () =>
    request<{ ca_bundles: CABundle[] }>('/api/v1/ca-bundles').then((r) => r.ca_bundles),
  createCABundle: (payload: { name: string; description?: string; pem_bundle: string }) =>
    request<CABundle>('/api/v1/ca-bundles', { method: 'POST', body: JSON.stringify(payload) }),
  deleteCABundle: (id: string) =>
    request<void>(`/api/v1/ca-bundles/${id}`, { method: 'DELETE' }),

  listMTLSProfiles: () =>
    request<{ mtls_profiles: MTLSProfile[] }>('/api/v1/mtls-profiles').then((r) => r.mtls_profiles),
  createMTLSProfile: (payload: {
    name: string;
    description?: string;
    cert_source: string;
    key_source: string;
    verify_now?: boolean;
  }) =>
    request<MTLSProfile>('/api/v1/mtls-profiles', { method: 'POST', body: JSON.stringify(payload) }),
  deleteMTLSProfile: (id: string) =>
    request<void>(`/api/v1/mtls-profiles/${id}`, { method: 'DELETE' }),

  // Internal Discovery & Bulk Import
  discoverCIDR: (payload: {
    cidr: string;
    ports?: number[];
    exposure?: Exposure;
    owner_team?: string;
    environment?: string;
    criticality?: Criticality;
    ca_bundle_id?: string;
    mtls_profile_id?: string;
    auto_register?: boolean;
    enqueue_scans?: boolean;
  }) =>
    request<{
      cidr: string;
      hosts_scanned: number;
      services_found: number;
      registered: number;
      enqueued_scans: number;
      services: DiscoveredService[];
    }>('/api/v1/discovery/cidr', { method: 'POST', body: JSON.stringify(payload) }),

  bulkImportTargets: (payload: {
    targets: { hostname: string; port?: number; protocol?: Protocol; owner_team?: string }[];
    default_exposure?: Exposure;
    default_protocol?: Protocol;
    default_owner_team?: string;
    default_environment?: string;
    default_criticality?: Criticality;
    default_ca_bundle_id?: string;
    default_mtls_profile_id?: string;
    enqueue_scans?: boolean;
  }) =>
    request<{ created_count: number; skipped_count: number; skipped?: string[] }>('/api/v1/targets/bulk', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  // Targets & Scans
  listTargets: () => request<{ targets: Target[] }>('/api/v1/targets').then((r) => r.targets),

  createTarget: (payload: {
    hostname: string;
    port: number;
    sni?: string;
    exposure?: Exposure;
    protocol?: Protocol;
    ca_bundle_id?: string;
    mtls_profile_id?: string;
    owner_team?: string;
    environment?: string;
    criticality?: Criticality;
    tags?: string[];
    expected_issuers?: string[];
    enable_tcp?: boolean;
    enable_quic?: boolean;
    enable_ct?: boolean;
    probe_depth?: 'standard' | 'deep';
    sample_count?: number;
    scan_interval_seconds?: number;
    scan_now?: boolean;
    sync_scan?: boolean;
  }) =>
    request<{ target: Target; scan_run?: ScanRun }>('/api/v1/targets', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  deleteTarget: (id: string) =>
    request<void>(`/api/v1/targets/${id}`, { method: 'DELETE' }),

  triggerScan: (id: string, sync = true) =>
    request<ScanRun>(`/api/v1/targets/${id}/scan?sync=${sync ? 'true' : 'false'}`, {
      method: 'POST',
    }),

  triggerCTSync: (id: string, sync = true) =>
    request<{ fetched: number; new_entries: number; entries: CTLogEntry[] }>(
      `/api/v1/targets/${id}/ct-sync?sync=${sync ? 'true' : 'false'}`,
      { method: 'POST' },
    ),

  instantScan: (payload: {
    hostname: string;
    port?: number;
    exposure?: Exposure;
    protocol?: Protocol;
    ca_bundle_id?: string;
    mtls_profile_id?: string;
    owner_team?: string;
    environment?: string;
    enable_tcp?: boolean;
    enable_quic?: boolean;
    probe_depth?: 'standard' | 'deep';
    sample_count?: number;
    save_target?: boolean;
  }) =>
    request<ScanRun>('/api/v1/scans/instant', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  getScanRun: (id: string) => request<ScanRun>(`/api/v1/scans/${id}`),

  listTargetScans: (targetId: string) =>
    request<{ scans: ScanRun[] }>(`/api/v1/targets/${targetId}/scans`).then((r) => r.scans),

  listTargetCT: (targetId: string, unexpectedOnly = false) =>
    request<{ entries: CTLogEntry[] }>(
      `/api/v1/targets/${targetId}/ct?unexpected_only=${unexpectedOnly ? 'true' : 'false'}`,
    ).then((r) => r.entries),

  listCertificates: (params?: { q?: string; expiring_days?: number; pqc_only?: boolean; include_ca?: boolean }) => {
    const sp = new URLSearchParams();
    if (params?.q) sp.set('q', params.q);
    if (params?.expiring_days) sp.set('expiring_days', String(params.expiring_days));
    if (params?.pqc_only) sp.set('pqc_only', 'true');
    if (params?.include_ca) sp.set('include_ca', 'true');
    return request<{ certificates: CertificateRecord[] }>(`/api/v1/certificates?${sp.toString()}`).then(
      (r) => r.certificates,
    );
  },

  getCertificate: (sha256: string) =>
    request<{
      certificate: CertificateRecord;
      shared_spki_set: CertificateRecord[];
      key_reused: boolean;
    }>(`/api/v1/certificates/${sha256}`),

  listDrift: (unackedOnly = false) =>
    request<{ events: DriftEvent[] }>(`/api/v1/drift?unacked=${unackedOnly ? 'true' : 'false'}`).then(
      (r) => r.events,
    ),

  ackDrift: (id: string) =>
    request<{ status: string }>(`/api/v1/drift/${id}/ack`, { method: 'POST' }),

  getPortfolioCBOM: () => request<CBOMDocument>('/api/v1/cbom/export'),

  getTargetCBOM: (targetId: string) => request<CBOMDocument>(`/api/v1/targets/${targetId}/cbom`),

  portfolioCBOMDownloadURL: () => `${BASE}/api/v1/cbom/export?download=true`,

  targetCBOMDownloadURL: (targetId: string) => `${BASE}/api/v1/targets/${targetId}/cbom?download=true`,

  eventStreamURL: () => `${BASE}/api/v1/events/stream`,
};
