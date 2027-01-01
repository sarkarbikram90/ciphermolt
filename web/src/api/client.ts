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

let credential = '';
export function setCredential(value: string) {
  credential = value.trim();
}

async function authorizedFetch(path: string, init?: RequestInit) {
  const headers = new Headers(init?.headers);
  if (init?.body) headers.set('Content-Type', 'application/json');
  const sent = credential;
  if (sent) headers.set('Authorization', `Bearer ${sent}`);
  const res = await fetch(BASE + path, { ...init, headers, cache: 'no-store', redirect: 'error' });
  if (res.status === 401 && sent === credential) {
    setCredential('');
    window.dispatchEvent(new Event('keypath-signout'));
  }
  return res;
}

export async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await authorizedFetch(path, init);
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
  listCABundles: () => request<{ ca_bundles: CABundle[] }>('/api/v1/ca-bundles').then((r) => r.ca_bundles),
  createCABundle: (payload: { name: string; description?: string; pem_bundle: string }) =>
    request<CABundle>('/api/v1/ca-bundles', { method: 'POST', body: JSON.stringify(payload) }),
  deleteCABundle: (id: string) => request<void>(`/api/v1/ca-bundles/${id}`, { method: 'DELETE' }),

  listMTLSProfiles: () =>
    request<{ mtls_profiles: MTLSProfile[] }>('/api/v1/mtls-profiles').then((r) => r.mtls_profiles),
  createMTLSProfile: (payload: {
    name: string;
    description?: string;
    cert_source: string;
    key_source: string;
    verify_now?: boolean;
  }) => request<MTLSProfile>('/api/v1/mtls-profiles', { method: 'POST', body: JSON.stringify(payload) }),
  deleteMTLSProfile: (id: string) => request<void>(`/api/v1/mtls-profiles/${id}`, { method: 'DELETE' }),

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

  setScheduling: (t: Target) => request('/api/v1/targets/' + t.id, {
    method: 'PATCH', headers: { 'If-Match': t.updated_at }, body: JSON.stringify({enabled: !t.enabled}),
  }),
  deleteTarget: (id: string) => request<void>(`/api/v1/targets/${id}`, { method: 'DELETE' }),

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

  listCertificates: (params?: {
    q?: string;
    expiring_days?: number;
    pqc_only?: boolean;
    include_ca?: boolean;
  }) => {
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

  ackDrift: (id: string) => request<{ status: string }>(`/api/v1/drift/${id}/ack`, { method: 'POST' }),

  getPortfolioCBOM: () => request<CBOMDocument>('/api/v1/cbom/export'),

  getTargetCBOM: (targetId: string) => request<CBOMDocument>(`/api/v1/targets/${targetId}/cbom`),

  async downloadCBOM(id?: string) {
    const path = id ? `/api/v1/targets/${encodeURIComponent(id)}/cbom` : '/api/v1/cbom/export';
    try {
      const response = await authorizedFetch(path + '?download=true');
      if (!response.ok) throw new Error(`CBOM request failed (HTTP ${response.status})`);
      downloadBlob(await response.blob(), (id || 'portfolio') + '.cbom.json');
    } catch (err) {
      window.alert(String(err));
    }
  },
};

export function downloadBlob(blob: Blob, name: string) {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

// EventSource cannot send Authorization. Keep credentials out of URLs and logs.
export function watchUpdates(live: (up: boolean) => void, refresh: () => void) {
  const controller = new AbortController();
  const { signal } = controller;
  let timer: number | undefined;
  async function read() {
    try {
      const res = await authorizedFetch('/api/v1/events/stream', {
        signal,
        headers: { Accept: 'text/event-stream' },
      });
      if (res.status === 401 || res.status === 403) return;
      if (!res.ok || !res.body) throw new Error('Stream unavailable');
      const reader = res.body.pipeThrough(new TextDecoderStream()).getReader();
      let pending = '';
      while (!signal.aborted) {
        const chunk = await reader.read();
        if (chunk.done) break;
        const frames = (pending + chunk.value).split(/\r?\n\r?\n/);
        pending = frames.pop() || '';
        for (const frame of frames) {
          if (/^event: *connected\r?$/m.test(frame)) live(true);
          if (/^event: *update\r?$/m.test(frame)) refresh();
        }
      }
    } catch {
      // Aborts and network failures both close the stream.
    }
    if (!signal.aborted) {
      live(false);
      timer = window.setTimeout(read, 3000);
    }
  }
  void read();
  return () => {
    controller.abort();
    window.clearTimeout(timer);
  };
}
