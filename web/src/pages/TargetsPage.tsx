import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  Download,
  ExternalLink,
  Play,
  Plus,
  RefreshCw,
  Trash2,
} from 'lucide-react';
import type { CABundle, Criticality, Exposure, MTLSProfile, Protocol, ScanRun, Target } from '../types';
import { api } from '../api/client';
import {
  PostureBadge,
  TransportPill,
  formatDate,
  formatDateTime,
} from '../components/Badges';

interface Props {
  targets: Target[];
  onRefresh: () => Promise<void>;
  onOpenScan: (run: ScanRun) => void;
  onOpenScanByID: (scanID: string) => Promise<void>;
}

export const TargetsPage: React.FC<Props> = ({
  targets,
  onRefresh,
  onOpenScan,
  onOpenScanByID,
}) => {
  const [showAdd, setShowAdd] = useState(false);
  const [hostname, setHostname] = useState('');
  const [port, setPort] = useState(443);
  const [exposure, setExposure] = useState<Exposure>('public');
  const [protocol, setProtocol] = useState<Protocol>('tls');
  const [ownerTeam, setOwnerTeam] = useState('');
  const [environment, setEnvironment] = useState('production');
  const [criticality, setCriticality] = useState<Criticality>('medium');
  const [caBundleId, setCaBundleId] = useState('');
  const [mtlsProfileId, setMtlsProfileId] = useState('');
  const [expectedIssuers, setExpectedIssuers] = useState('');
  const [probeDepth, setProbeDepth] = useState<'standard' | 'deep'>('standard');
  const [sampleCount, setSampleCount] = useState(1);
  const [enableTCP, setEnableTCP] = useState(true);
  const [enableQUIC, setEnableQUIC] = useState(true);
  const [caBundles, setCaBundles] = useState<CABundle[]>([]);
  const [mtlsProfiles, setMtlsProfiles] = useState<MTLSProfile[]>([]);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    void Promise.all([api.listCABundles(), api.listMTLSProfiles()])
      .then(([b, p]) => {
        setCaBundles(b);
        setMtlsProfiles(p);
      })
      .catch(() => {});
  }, [showAdd]);

  const handleProtocolChange = (next: Protocol) => {
    setProtocol(next);
    const defaultPorts: Record<Protocol, number> = {
      tls: 443,
      postgres: 5432,
      smtp: 587,
      ldap: 389,
      mysql: 3306,
      ssh: 22,
    };
    setPort(defaultPorts[next]);
    if (next !== 'tls') {
      setEnableQUIC(false);
    }
  };

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!hostname.trim()) return;
    setCreating(true);
    setError(null);
    try {
      const issuers = expectedIssuers
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const resp = await api.createTarget({
        hostname: hostname.trim(),
        port,
        exposure,
        protocol,
        owner_team: ownerTeam.trim(),
        environment: environment.trim(),
        criticality,
        ca_bundle_id: caBundleId || undefined,
        mtls_profile_id: mtlsProfileId || undefined,
        expected_issuers: issuers,
        enable_tcp: enableTCP,
        enable_quic: enableQUIC && protocol === 'tls',
        enable_ct: exposure === 'public',
        probe_depth: probeDepth,
        sample_count: sampleCount,
        sync_scan: true,
      });
      setHostname('');
      setExpectedIssuers('');
      setShowAdd(false);
      await onRefresh();
      if (resp.scan_run) {
        onOpenScan(resp.scan_run);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create target');
    } finally {
      setCreating(false);
    }
  };

  const handleScanNow = async (t: Target) => {
    setBusyId(t.id);
    setError(null);
    try {
      const run = await api.triggerScan(t.id, true);
      await onRefresh();
      onOpenScan(run);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Scan failed');
    } finally {
      setBusyId(null);
    }
  };

  const toggleSchedule = async (t: Target) => {
    setBusyId(t.id);
    try {
      await api.setScheduling(t);
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Schedule update failed');
    } finally {
      setBusyId(null);
    }
  };

  const handleDelete = async (t: Target) => {
    setBusyId(t.id);
    try {
      await api.deleteTarget(t.id);
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Delete failed');
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-white">Monitored Public & Internal Endpoints</h2>
          <p className="text-xs text-slate-400">
            Supports TCP TLS 1.3, QUIC/HTTP/3, PostgreSQL/SMTP/LDAP/MySQL STARTTLS, SSH-2.0, Enterprise Private PKI CA bundles, and mTLS profiles
          </p>
        </div>
        <button
          onClick={() => setShowAdd((v) => !v)}
          className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 px-3.5 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400 transition"
        >
          <Plus className="h-4 w-4" />
          Add Monitored Target
        </button>
      </div>

      {error && (
        <div className="rounded-lg border border-rose-500/40 bg-rose-950/40 px-4 py-2.5 text-xs text-rose-200">
          {error}
        </div>
      )}

      {showAdd && (
        <form
          onSubmit={handleCreate}
          className="rounded-xl border border-slate-700 bg-slate-900 p-5 space-y-4"
        >
          <div className="grid grid-cols-1 gap-3 md:grid-cols-5">
            <div className="md:col-span-2">
              <label className="block text-xs font-medium text-slate-300">Hostname or Internal IP</label>
              <input
                type="text"
                required
                placeholder="payments-db.internal.corp or www.amazon.in"
                value={hostname}
                onChange={(e) => setHostname(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-white"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300">Exposure / PKI</label>
              <select
                value={exposure}
                onChange={(e) => setExposure(e.target.value as Exposure)}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-2 text-xs text-white"
              >
                <option value="public">Public (Internet PKI)</option>
                <option value="internal">Internal (Private PKI)</option>
              </select>
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300">Protocol</label>
              <select
                value={protocol}
                onChange={(e) => handleProtocolChange(e.target.value as Protocol)}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-2 text-xs text-white"
              >
                <option value="tls">TLS / QUIC (HTTPS/gRPC)</option>
                <option value="postgres">PostgreSQL STARTTLS</option>
                <option value="ldap">LDAP STARTTLS</option>
                <option value="smtp">SMTP STARTTLS</option>
                <option value="mysql">MySQL STARTTLS</option>
                <option value="ssh">SSH-2.0 (PQC KEX)</option>
              </select>
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300">Port</label>
              <input
                type="number"
                value={port}
                onChange={(e) => setPort(Number(e.target.value))}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-white"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 gap-3 md:grid-cols-5">
            <div>
              <label className="block text-xs font-medium text-slate-300">Owner Team</label>
              <input
                type="text"
                placeholder="payments-core"
                value={ownerTeam}
                onChange={(e) => setOwnerTeam(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300">Environment</label>
              <input
                type="text"
                placeholder="production / corp-internal"
                value={environment}
                onChange={(e) => setEnvironment(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300">Criticality</label>
              <select
                value={criticality}
                onChange={(e) => setCriticality(e.target.value as Criticality)}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-2 text-xs text-white"
              >
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300">Enterprise CA Bundle</label>
              <select
                value={caBundleId}
                onChange={(e) => setCaBundleId(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-2 text-xs text-white"
              >
                <option value="">OS System Roots</option>
                {caBundles.map((b) => (
                  <option key={b.id} value={b.id}>{b.name}</option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300">mTLS Client Profile</label>
              <select
                value={mtlsProfileId}
                onChange={(e) => setMtlsProfileId(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-2 text-xs text-white"
              >
                <option value="">None (Observe only)</option>
                {mtlsProfiles.map((p) => (
                  <option key={p.id} value={p.id}>{p.name}</option>
                ))}
              </select>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-3 md:grid-cols-4">
            <div className="md:col-span-2">
              <label className="block text-xs font-medium text-slate-300">Expected CA Allowlist (comma-separated)</label>
              <input
                type="text"
                placeholder="Corp Internal Issuing CA, Amazon RSA 2048 M04"
                value={expectedIssuers}
                onChange={(e) => setExpectedIssuers(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300">Probe Depth</label>
              <select
                value={probeDepth}
                onChange={(e) => setProbeDepth(e.target.value as 'standard' | 'deep')}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-2 text-xs text-white"
              >
                <option value="standard">Standard</option>
                <option value="deep">Deep Matrix</option>
              </select>
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300">Edge Samples (1-5)</label>
              <input
                type="number"
                min={1}
                max={5}
                value={sampleCount}
                onChange={(e) => setSampleCount(Number(e.target.value))}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-white"
              />
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-4 pt-1">
            <div className="flex items-center gap-5 text-xs text-slate-300">
              <label className="inline-flex items-center gap-2">
                <input type="checkbox" checked={enableTCP} onChange={(e) => setEnableTCP(e.target.checked)} />
                TCP Probe
              </label>
              {protocol === 'tls' && (
                <label className="inline-flex items-center gap-2">
                  <input type="checkbox" checked={enableQUIC} onChange={(e) => setEnableQUIC(e.target.checked)} />
                  QUIC / HTTP/3 (UDP)
                </label>
              )}
              {exposure === 'internal' && (
                <span className="text-[11px] text-cyan-300">
                  Private PKI mode: public crt.sh queries & CT penalties automatically disabled
                </span>
              )}
            </div>
            <div className="flex gap-2">
              <button
                type="button"
                onClick={() => setShowAdd(false)}
                className="rounded-lg border border-slate-700 px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={creating}
                className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 px-4 py-1.5 text-xs font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-50"
              >
                {creating ? <RefreshCw className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5" />}
                {creating ? 'Scanning…' : 'Create & Scan Now'}
              </button>
            </div>
          </div>
        </form>
      )}

      {/* Targets Table */}
      <div className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-900/70">
        <table className="w-full text-left text-sm">
          <thead className="border-b border-slate-800 bg-slate-950/60 text-xs uppercase tracking-wider text-slate-400">
            <tr>
              <th className="px-4 py-3">Endpoint & Scope</th>
              <th className="px-4 py-3">Transports / Proto</th>
              <th className="px-4 py-3">Overall PQC Posture</th>
              <th className="px-4 py-3">Est. readiness / C / A</th>
              <th className="px-4 py-3">Primary KEX</th>
              <th className="px-4 py-3">Issuers</th>
              <th className="px-4 py-3">Leaf Expiry</th>
              <th className="px-4 py-3 text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {targets.length === 0 ? (
              <tr>
                <td colSpan={8} className="px-4 py-10 text-center text-sm text-slate-500">
                  No targets configured yet. Use Instant Scan, Add Monitored Target, or Discovery & Blast Radius.
                </td>
              </tr>
            ) : (
              targets.map((t) => {
                const s = t.latest_scan;
                const isBusy = busyId === t.id;
                return (
                  <tr key={t.id} className="hover:bg-slate-800/35 transition">
                    <td className="px-4 py-3">
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-sm font-semibold text-white">
                          {t.hostname}
                          <span className="text-slate-500">:{t.port}</span>
                        </span>
                        <span
                          className={`rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase ${
                            t.exposure === 'internal'
                              ? 'bg-violet-500/20 text-violet-300 border border-violet-500/30'
                              : 'bg-slate-800 text-slate-400'
                          }`}
                        >
                          {t.exposure || 'public'}
                        </span>
                      </div>
                      <div className="text-[11px] text-slate-500">
                        {!t.enabled && <span className="text-amber-300">Paused · </span>}
                        {t.owner_team ? `${t.owner_team} · ` : ''}
                        {t.environment || 'prod'} ·{' '}
                        {t.last_scan_at ? formatDateTime(t.last_scan_at) : 'Never scanned'}
                      </div>
                    </td>
                    <td className="px-4 py-3">
                      <div className="flex flex-wrap items-center gap-1.5">
                        {t.protocol && t.protocol !== 'tls' ? (
                          <span className="rounded border border-cyan-500/30 bg-cyan-500/15 px-2 py-0.5 font-mono text-[11px] font-semibold uppercase text-cyan-300">
                            {t.protocol}
                          </span>
                        ) : s ? (
                          <>
                            <TransportPill
                              label="TCP"
                              active={s.tcp_reachable}
                              pqc={s.conf_pqc_status.includes('PQC') || s.conf_pqc_status.includes('QUANTUM')}
                            />
                            <TransportPill
                              label="QUIC/H3"
                              active={s.quic_reachable}
                              pqc={s.conf_pqc_status.includes('PQC') || s.conf_pqc_status.includes('QUANTUM')}
                            />
                            {s.transport_divergence && (
                              <span
                                title="TCP TLS and QUIC/HTTP/3 diverged!"
                                className="inline-flex items-center gap-1 rounded bg-rose-500/20 px-1.5 py-0.5 text-[10px] font-semibold text-rose-300 border border-rose-500/40"
                              >
                                <AlertTriangle className="h-3 w-3" /> DIV
                              </span>
                            )}
                          </>
                        ) : (
                          <span className="text-xs text-slate-500">Pending</span>
                        )}
                      </div>
                    </td>
                    <td className="px-4 py-3">
                      {s ? <PostureBadge posture={s.overall_pqc_posture} /> : <span className="text-xs text-slate-500">—</span>}
                    </td>
                    <td className="px-4 py-3 font-mono text-xs">
                      {s ? (
                        <div className="flex items-center gap-1.5">
                          <span
                            className="rounded bg-cyan-500/15 px-1.5 py-0.5 font-bold text-cyan-300"
                            title={`Estimated readiness: ${s.agility_score}/100`}
                          >
                            {s.agility_grade || `${s.agility_score}`}
                          </span>
                          <span className="rounded bg-emerald-500/15 px-1.5 py-0.5 text-emerald-300" title="Confidentiality PQC Score">
                            C:{s.conf_pqc_score}
                          </span>
                          <span className="rounded bg-amber-500/15 px-1.5 py-0.5 text-amber-300" title="Authentication PQC Score">
                            A:{s.auth_pqc_score}
                          </span>
                        </div>
                      ) : (
                        '—'
                      )}
                    </td>
                    <td className="px-4 py-3 font-mono text-xs text-cyan-300">
                      {s?.primary_kex || '—'}
                    </td>
                    <td className="px-4 py-3 text-xs">
                      {s?.observed_issuers?.length ? (
                        <div className="space-y-0.5">
                          <span className="text-slate-200">{s.observed_issuers[0]}</span>
                          {s.multi_issuer_detected && (
                            <div className="inline-flex items-center gap-1 rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-amber-300">
                              +{s.observed_issuers.length - 1} multi-issuer
                            </div>
                          )}
                        </div>
                      ) : (
                        <span className="text-slate-500">—</span>
                      )}
                    </td>
                    <td className="px-4 py-3 font-mono text-xs text-slate-300">
                      {s?.leaf_not_after ? formatDate(s.leaf_not_after) : '—'}
                    </td>
                    <td className="px-4 py-3 text-right">
                      <div className="inline-flex items-center gap-1.5">
                        {s && (
                          <button
                            onClick={() => void onOpenScanByID(s.scan_run_id)}
                            title="Inspect latest scan"
                            className="rounded border border-slate-700 bg-slate-800 p-1.5 text-cyan-300 hover:bg-slate-700"
                          >
                            <ExternalLink className="h-3.5 w-3.5" />
                          </button>
                        )}
                        <button
                          onClick={() => void handleScanNow(t)}
                          disabled={isBusy}
                          title="Run scan now"
                          className="rounded border border-slate-700 bg-slate-800 p-1.5 text-emerald-300 hover:bg-slate-700 disabled:opacity-50"
                        >
                          <RefreshCw className={`h-3.5 w-3.5 ${isBusy ? 'animate-spin' : ''}`} />
                        </button>
                        {s && (
                          <button
            onClick={() => void api.downloadCBOM(t.id)}
                            title="Download CycloneDX 1.6 CBOM"
                            className="rounded border border-slate-700 bg-slate-800 p-1.5 text-violet-300 hover:bg-slate-700"
                          >
                            <Download className="h-3.5 w-3.5" />
                          </button>
                        )}
                        <button
                          className="text-xs text-cyan-300"
                          title="Toggle future scheduled scans. Queued jobs may still complete."
                          onClick={() => void toggleSchedule(t)}
                          disabled={isBusy}
                        >
                          {t.enabled ? 'Pause' : 'Resume'}
                        </button>
                        <button
                          onClick={() => void handleDelete(t)}
                          disabled={isBusy}
                          title="Delete target"
                          className="rounded border border-slate-700 bg-slate-800 p-1.5 text-rose-400 hover:bg-rose-950"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
};
