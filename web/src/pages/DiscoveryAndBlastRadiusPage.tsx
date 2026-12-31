import React, { useEffect, useState } from 'react';
import {
  Flame,
  Radar,
  RefreshCw,
  Upload,
} from 'lucide-react';
import type {
  BlastRadiusGroup,
  BlastRadiusReport,
  CABundle,
  Criticality,
  DiscoveredService,
  Exposure,
  MTLSProfile,
  Protocol,
} from '../types';
import { api } from '../api/client';
import { ScoreBar } from '../components/Badges';

interface Props {
  onTargetsUpdated: () => Promise<void>;
}

export const DiscoveryAndBlastRadiusPage: React.FC<Props> = ({ onTargetsUpdated }) => {
  const [blast, setBlast] = useState<BlastRadiusReport | null>(null);
  const [blastTab, setBlastTab] = useState<'ca' | 'owner' | 'env' | 'proto'>('ca');
  const [caBundles, setCABundles] = useState<CABundle[]>([]);
  const [mtlsProfiles, setMTLSProfiles] = useState<MTLSProfile[]>([]);

  // CIDR Discovery state
  const [cidr, setCidr] = useState('10.0.0.0/28');
  const [portsRaw, setPortsRaw] = useState('443,8443,6443,5432,636,389,3306,587,22');
  const [ownerTeam, setOwnerTeam] = useState('platform-infra');
  const [environment, setEnvironment] = useState('corp-internal');
  const [caBundleId, setCaBundleId] = useState('');
  const [mtlsProfileId, setMtlsProfileId] = useState('');
  const [autoRegister, setAutoRegister] = useState(true);
  const [sweeping, setSweeping] = useState(false);
  const [discovered, setDiscovered] = useState<DiscoveredService[]>([]);
  const [sweepSummary, setSweepSummary] = useState<string | null>(null);

  // Bulk import state
  const [bulkText, setBulkText] = useState('');
  const [bulkExposure, setBulkExposure] = useState<Exposure>('internal');
  const [bulkProtocol, setBulkProtocol] = useState<Protocol>('tls');
  const [bulkCrit, setBulkCrit] = useState<Criticality>('high');
  const [importing, setImporting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    try {
      const [br, cas, mtls] = await Promise.all([
        api.getBlastRadius(),
        api.listCABundles(),
        api.listMTLSProfiles(),
      ]);
      setBlast(br);
      setCABundles(cas);
      setMTLSProfiles(mtls);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed loading analytics');
    }
  };

  useEffect(() => {
    void load();
  }, []);

  const handleSweep = async (e: React.FormEvent) => {
    e.preventDefault();
    setSweeping(true);
    setError(null);
    setSweepSummary(null);
    try {
      const ports = portsRaw
        .split(',')
        .map((s) => Number(s.trim()))
        .filter((n) => n > 0 && n <= 65535);
      const res = await api.discoverCIDR({
        cidr: cidr.trim(),
        ports,
        exposure: 'internal',
        owner_team: ownerTeam.trim(),
        environment: environment.trim(),
        criticality: 'medium',
        ca_bundle_id: caBundleId || undefined,
        mtls_profile_id: mtlsProfileId || undefined,
        auto_register: autoRegister,
        enqueue_scans: autoRegister,
      });
      setDiscovered(res.services || []);
      setSweepSummary(
        `Swept ${res.hosts_scanned} allowed host(s) in ${res.cidr}: found ${res.services_found} live endpoint(s), registered ${res.registered}, enqueued ${res.enqueued_scans} scan(s).`,
      );
      await onTargetsUpdated();
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'CIDR sweep failed');
    } finally {
      setSweeping(false);
    }
  };

  const handleBulkImport = async (e: React.FormEvent) => {
    e.preventDefault();
    const lines = bulkText
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l && !l.startsWith('#'));
    if (lines.length === 0) return;

    setImporting(true);
    setError(null);
    try {
      const targets = lines.map((line) => {
        const [hostPart, portPart] = line.split(':');
        return {
          hostname: hostPart.trim(),
          port: portPart ? Number(portPart.trim()) : undefined,
        };
      });
      const res = await api.bulkImportTargets({
        targets,
        default_exposure: bulkExposure,
        default_protocol: bulkProtocol,
        default_owner_team: ownerTeam.trim(),
        default_environment: environment.trim(),
        default_criticality: bulkCrit,
        default_ca_bundle_id: caBundleId || undefined,
        default_mtls_profile_id: mtlsProfileId || undefined,
        enqueue_scans: true,
      });
      setBulkText('');
      setSweepSummary(`Bulk imported ${res.created_count} target(s) (${res.skipped_count} skipped) and enqueued scans.`);
      await onTargetsUpdated();
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Bulk import failed');
    } finally {
      setImporting(false);
    }
  };

  const activeGroups: BlastRadiusGroup[] =
    blastTab === 'ca'
      ? blast?.by_issuer_ca || []
      : blastTab === 'owner'
      ? blast?.by_owner_team || []
      : blastTab === 'env'
      ? blast?.by_environment || []
      : blast?.by_protocol || [];

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-lg font-semibold text-white">
          Internal Asset Discovery & CA Rotation Blast Radius
        </h2>
        <p className="text-xs text-slate-400">
          Sweep internal enterprise subnets (TLS, PostgreSQL, LDAP, SMTP, MySQL, SSH), bulk-import CMDB/K8s inventories, and quantify CA/team migration blast radius.
        </p>
      </div>

      {error && (
        <div className="rounded-lg border border-rose-500/40 bg-rose-950/40 px-4 py-2.5 text-xs text-rose-200">
          {error}
        </div>
      )}
      {sweepSummary && (
        <div className="rounded-lg border border-cyan-500/40 bg-cyan-950/40 px-4 py-2.5 text-xs text-cyan-100">
          {sweepSummary}
        </div>
      )}

      {/* Discovery & Bulk Import Row */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        {/* Internal CIDR Discovery */}
        <form onSubmit={handleSweep} className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-3.5">
          <div className="flex items-center gap-2 text-sm font-semibold text-white">
            <Radar className="h-4 w-4 text-cyan-400" />
            Internal CIDR Subnet Discovery (Max /22)
          </div>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label className="block text-[11px] text-slate-400">IPv4 CIDR Range</label>
              <input
                type="text"
                required
                value={cidr}
                onChange={(e) => setCidr(e.target.value)}
                placeholder="10.20.0.0/24"
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-xs text-white"
              />
            </div>
            <div>
              <label className="block text-[11px] text-slate-400">Ports (auto-infers TLS/PG/LDAP/SMTP/SSH)</label>
              <input
                type="text"
                value={portsRaw}
                onChange={(e) => setPortsRaw(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-xs text-white"
              />
            </div>
            <div>
              <label className="block text-[11px] text-slate-400">Owner Team</label>
              <input
                type="text"
                value={ownerTeam}
                onChange={(e) => setOwnerTeam(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-white"
              />
            </div>
            <div>
              <label className="block text-[11px] text-slate-400">Environment</label>
              <input
                type="text"
                value={environment}
                onChange={(e) => setEnvironment(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-white"
              />
            </div>
            <div>
              <label className="block text-[11px] text-slate-400">Enterprise CA Bundle</label>
              <select
                value={caBundleId}
                onChange={(e) => setCaBundleId(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200"
              >
                <option value="">System Roots Only</option>
                {caBundles.map((b) => (
                  <option key={b.id} value={b.id}>{b.name}</option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-[11px] text-slate-400">mTLS Profile (Optional)</label>
              <select
                value={mtlsProfileId}
                onChange={(e) => setMtlsProfileId(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200"
              >
                <option value="">None</option>
                {mtlsProfiles.map((p) => (
                  <option key={p.id} value={p.id}>{p.name}</option>
                ))}
              </select>
            </div>
          </div>

          <div className="flex items-center justify-between pt-1">
            <label className="inline-flex items-center gap-2 text-xs text-slate-300">
              <input type="checkbox" checked={autoRegister} onChange={(e) => setAutoRegister(e.target.checked)} />
              Auto-register & enqueue scans
            </label>
            <button
              type="submit"
              disabled={sweeping}
              className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 px-3.5 py-1.5 text-xs font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-50"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${sweeping ? 'animate-spin' : ''}`} />
              {sweeping ? 'Sweeping Subnet…' : 'Sweep CIDR'}
            </button>
          </div>

          {discovered.length > 0 && (
            <div className="max-h-40 overflow-y-auto rounded-lg border border-slate-800 bg-slate-950 p-2 font-mono text-[11px] space-y-1">
              {discovered.map((s, i) => (
                <div key={i} className="flex justify-between text-slate-300">
                  <span>{s.hostname || s.ip}:{s.port} ({s.protocol})</span>
                  <span className="text-emerald-400">{s.latency_ms}ms {s.registered ? '• Saved' : ''}</span>
                </div>
              ))}
            </div>
          )}
        </form>

        {/* Bulk Target Import */}
        <form onSubmit={handleBulkImport} className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-3.5">
          <div className="flex items-center gap-2 text-sm font-semibold text-white">
            <Upload className="h-4 w-4 text-violet-400" />
            Bulk Enterprise Endpoint Import (CMDB / K8s / Terraform)
          </div>
          <div className="grid grid-cols-3 gap-2">
            <select
              value={bulkExposure}
              onChange={(e) => setBulkExposure(e.target.value as Exposure)}
              className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200"
            >
              <option value="internal">Internal (Private PKI)</option>
              <option value="public">Public (Internet)</option>
            </select>
            <select
              value={bulkProtocol}
              onChange={(e) => setBulkProtocol(e.target.value as Protocol)}
              className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200"
            >
              <option value="tls">TLS / QUIC</option>
              <option value="postgres">PostgreSQL STARTTLS</option>
              <option value="ldap">LDAP STARTTLS</option>
              <option value="smtp">SMTP STARTTLS</option>
              <option value="mysql">MySQL STARTTLS</option>
              <option value="ssh">SSH-2.0</option>
            </select>
            <select
              value={bulkCrit}
              onChange={(e) => setBulkCrit(e.target.value as Criticality)}
              className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200"
            >
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
          </div>
          <textarea
            rows={5}
            placeholder={"One host[:port] per line:\npayments-db.internal.corp:5432\nauth-gw.internal.corp:8443\nk8s-api.prod.internal:6443\nbastion-01.internal.corp:22"}
            value={bulkText}
            onChange={(e) => setBulkText(e.target.value)}
            className="w-full rounded-lg border border-slate-700 bg-slate-950 p-3 font-mono text-xs text-slate-200"
          />
          <div className="flex justify-end">
            <button
              type="submit"
              disabled={importing || !bulkText.trim()}
              className="inline-flex items-center gap-1.5 rounded-lg bg-violet-500 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-violet-400 disabled:opacity-50"
            >
              <Upload className="h-3.5 w-3.5" />
              {importing ? 'Importing…' : 'Import & Enqueue Scans'}
            </button>
          </div>
        </form>
      </div>

      {/* CA & Owner Blast Radius Report */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="flex items-center gap-2 text-sm font-semibold text-white">
              <Flame className="h-4 w-4 text-amber-400" />
              CA Rotation & PQC Migration Blast Radius
            </h3>
            {blast && (
              <p className="text-xs text-slate-400">
                {blast.total_endpoints} total endpoints ({blast.internal_count} internal, {blast.public_count} public, {blast.unowned_count} unassigned owner)
              </p>
            )}
          </div>
          <div className="flex gap-1.5">
            {([
              ['ca', 'By Issuing CA'],
              ['owner', 'By Owner Team'],
              ['env', 'By Environment'],
              ['proto', 'By Protocol'],
            ] as const).map(([id, label]) => (
              <button
                key={id}
                onClick={() => setBlastTab(id)}
                className={`rounded-md px-2.5 py-1 text-xs font-medium ${
                  blastTab === id
                    ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40'
                    : 'bg-slate-800 text-slate-400 hover:text-slate-200'
                }`}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 text-[11px] uppercase tracking-wider text-slate-400">
              <tr>
                <th className="px-3 py-2.5">Dependency Group</th>
                <th className="px-3 py-2.5">Endpoints (Int/Pub)</th>
                <th className="px-3 py-2.5">Critical/High</th>
                <th className="px-3 py-2.5">Avg estimated readiness</th>
                <th className="px-3 py-2.5">Avg Conf PQC</th>
                <th className="px-3 py-2.5">Owner Teams</th>
                <th className="px-3 py-2.5">Sample Impacted Hosts</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {activeGroups.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-3 py-8 text-center text-slate-500">
                    Add and scan endpoints to calculate CA & team blast radius.
                  </td>
                </tr>
              ) : (
                activeGroups.map((g) => (
                  <tr key={g.key} className="hover:bg-slate-800/30">
                    <td className="px-3 py-2.5 font-mono font-semibold text-white">{g.key}</td>
                    <td className="px-3 py-2.5 font-mono text-slate-200">
                      {g.total_targets}{' '}
                      <span className="text-slate-500">({g.internal_targets}i / {g.public_targets}p)</span>
                    </td>
                    <td className="px-3 py-2.5 font-mono">
                      <span className={g.critical_targets > 0 ? 'text-rose-400 font-semibold' : 'text-slate-400'}>
                        {g.critical_targets}
                      </span>
                    </td>
                    <td className="px-3 py-2.5 w-36">
                      <ScoreBar score={Math.round(g.avg_agility_score)} color="cyan" />
                    </td>
                    <td className="px-3 py-2.5 w-36">
                      <ScoreBar score={Math.round(g.avg_conf_pqc_score)} color="emerald" />
                    </td>
                    <td className="px-3 py-2.5 text-slate-300">
                      {g.owner_teams?.length ? g.owner_teams.join(', ') : <span className="text-amber-400">Unassigned</span>}
                    </td>
                    <td className="px-3 py-2.5 font-mono text-[11px] text-slate-400">
                      {g.sample_hostnames.slice(0, 3).join(', ')}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
