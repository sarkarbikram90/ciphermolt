import React from 'react';
import {
  Activity,
  AlertTriangle,
  Check,
  Clock,
  Globe,
  KeyRound,
  Lock,
  Radio,
  Shield,
  Split,
} from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import type { DashboardOverview } from '../types';
import { ScoreBar, SeverityBadge, formatDateTime } from '../components/Badges';

interface Props {
  overview: DashboardOverview | null;
  loading: boolean;
  onAckDrift: (id: string) => Promise<void>;
  onNavigate: (tab: string) => void;
  onQuickScan: (hostname: string) => void;
}

const CHART_COLORS = ['#06b6d4', '#10b981', '#8b5cf6', '#f59e0b', '#f43f5e', '#38bdf8'];

export const DashboardPage: React.FC<Props> = ({
  overview,
  loading,
  onAckDrift,
  onNavigate,
  onQuickScan,
}) => {
  if (loading && !overview) {
    return <div className="p-8 text-slate-400">Loading cryptographic telemetry…</div>;
  }

  const ov = overview || {
    total_targets: 0,
    unknown_targets: 0,
    internal_targets: 0,
    public_targets: 0,
    total_certificates: 0,
    total_scans_24h: 0,
    unacknowledged_drift_events: 0,
    expiring_within_30_days: 0,
    quic_enabled_targets: 0,
    hybrid_pqc_capable_targets: 0,
    transport_divergence_count: 0,
    multi_issuer_count: 0,
    ct_non_compliant_count: 0,
    avg_confidentiality_pqc_score: 0,
    avg_authentication_pqc_score: 0,
    avg_crypto_agility_score: 0,
    posture_breakdown: {},
    confidentiality_breakdown: {},
    authentication_breakdown: {},
    issuer_distribution: {},
    key_algorithm_distribution: {},
    protocol_distribution: {},
    recent_drift_events: [],
  };

  const issuerData = Object.entries(ov.issuer_distribution).map(([name, value]) => ({
    name: name.length > 22 ? `${name.slice(0, 22)}…` : name,
    value,
  }));

  const algData = Object.entries(ov.key_algorithm_distribution).map(([name, value]) => ({
    name,
    value,
  }));

  const postureData = Object.entries(ov.posture_breakdown).map(([name, value]) => ({
    name: name.replace(/_/g, ' '),
    value,
  }));

  return (
    <div className="space-y-6">
      {/* Empty-state starter banner */}
      {ov.total_targets === 0 && (
        <div className="rounded-xl border border-cyan-500/30 bg-gradient-to-r from-cyan-950/60 via-slate-900 to-violet-950/50 p-6">
          <div className="flex flex-col gap-4 md:flex-row md:items-center md:justify-between">
            <div>
              <h2 className="text-lg font-semibold text-white">
                Start discovering TLS 1.3, QUIC/HTTP/3 & Hybrid PQC posture
              </h2>
              <p className="mt-1 text-sm text-slate-300">
                Probe real-world endpoints across both TCP TLS and QUIC/HTTP/3 to compare hybrid ML-KEM
                confidentiality against classical X.509 authentication, inspect SCT logs, and export CycloneDX 1.6 CBOMs.
              </p>
            </div>
            <div className="flex flex-wrap gap-2">
              {['www.amazon.in', 'cloudflare.com', 'google.com', 'github.com'].map((host) => (
                <button
                  key={host}
                  onClick={() => onQuickScan(host)}
                  className="rounded-lg border border-cyan-400/30 bg-cyan-500/15 px-3 py-1.5 font-mono text-xs font-medium text-cyan-200 hover:bg-cyan-500/25 transition"
                >
                  Scan {host}
                </button>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* Top KPI Cards */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <KPICard
          icon={<Globe className="h-5 w-5 text-cyan-400" />}
          label="Monitored Endpoints"
          value={ov.total_targets}
          sub={`${ov.internal_targets} internal · ${ov.public_targets} public · ${ov.total_scans_24h} scans/24h`}
          onClick={() => onNavigate('targets')}
        />
        <KPICard
          icon={<Radio className="h-5 w-5 text-emerald-400" />}
          label="Hybrid & estimated readiness"
          value={`${ov.hybrid_pqc_capable_targets} · ${Math.round(ov.avg_crypto_agility_score)}/100`}
          sub={`${ov.quic_enabled_targets} QUIC/H3 · ${ov.unknown_targets} stale, failed or missing`}
          onClick={() => onNavigate('discovery')}
        />
        <KPICard
          icon={<KeyRound className="h-5 w-5 text-violet-400" />}
          label="Leaf Certificates"
          value={ov.total_certificates}
          sub={`${ov.expiring_within_30_days} expiring within 30 days`}
          accent={ov.expiring_within_30_days > 0 ? 'amber' : undefined}
          onClick={() => onNavigate('certificates')}
        />
        <KPICard
          icon={<AlertTriangle className="h-5 w-5 text-amber-400" />}
          label="Active Drift & Parity Alerts"
          value={ov.unacknowledged_drift_events}
          sub={`${ov.transport_divergence_count} transport div • ${ov.multi_issuer_count} multi-CA`}
          accent={ov.unacknowledged_drift_events > 0 ? 'rose' : undefined}
          onClick={() => onNavigate('drift')}
        />
      </div>

      {/* Dual-Plane PQC Average Scorecards (Explicit Separation) */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2.5">
              <div className="rounded-lg bg-emerald-500/15 p-2 text-emerald-400">
                <Lock className="h-5 w-5" />
              </div>
              <div>
                <h3 className="text-sm font-semibold text-white">
                  Plane A — Confidentiality (Key Exchange / HNDL)
                </h3>
                <p className="text-xs text-slate-400">
                  Evaluates hybrid ML-KEM negotiation across TCP TLS & QUIC/HTTP/3 + AEAD strength
                </p>
              </div>
            </div>
            <span className="font-mono text-2xl font-bold text-emerald-300">
              {Math.round(ov.avg_confidentiality_pqc_score)}
            </span>
          </div>
          <div className="mt-4">
            <ScoreBar score={Math.round(ov.avg_confidentiality_pqc_score)} color="emerald" />
          </div>
          <div className="mt-4 flex flex-wrap gap-2">
            {Object.entries(ov.confidentiality_breakdown).map(([k, v]) => (
              <span
                key={k}
                className="rounded-md border border-slate-800 bg-slate-950/70 px-2.5 py-1 text-xs text-slate-300"
              >
                {k.replace(/_/g, ' ')}: <strong className="font-mono text-white">{v}</strong>
              </span>
            ))}
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2.5">
              <div className="rounded-lg bg-amber-500/15 p-2 text-amber-400">
                <Shield className="h-5 w-5" />
              </div>
              <div>
                <h3 className="text-sm font-semibold text-white">
                  Plane B — Authentication (Signatures & X.509 Chain)
                </h3>
                <p className="text-xs text-slate-400">
                  Evaluates server handshake signature, X.509 leaf/CA crypto, CT verification & lifecycle estimates
                </p>
              </div>
            </div>
            <span className="font-mono text-2xl font-bold text-amber-300">
              {Math.round(ov.avg_authentication_pqc_score)}
            </span>
          </div>
          <div className="mt-4">
            <ScoreBar score={Math.round(ov.avg_authentication_pqc_score)} color="amber" />
          </div>
          <div className="mt-4 flex flex-wrap gap-2">
            {Object.entries(ov.authentication_breakdown).map(([k, v]) => (
              <span
                key={k}
                className="rounded-md border border-slate-800 bg-slate-950/70 px-2.5 py-1 text-xs text-slate-300"
              >
                {k.replace(/_/g, ' ')}: <strong className="font-mono text-white">{v}</strong>
              </span>
            ))}
          </div>
        </div>
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold text-white">
            <Split className="h-4 w-4 text-cyan-400" />
            Overall PQC Migration Posture
          </h3>
          {postureData.length === 0 ? (
            <EmptyChart />
          ) : (
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie data={postureData} dataKey="value" nameKey="name" innerRadius={48} outerRadius={80} paddingAngle={3}>
                    {postureData.map((_, i) => (
                      <Cell key={i} fill={CHART_COLORS[i % CHART_COLORS.length]} />
                    ))}
                  </Pie>
                  <Tooltip
                    contentStyle={{ background: '#0f172a', border: '1px solid #334155', borderRadius: 8, fontSize: 12 }}
                  />
                </PieChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold text-white">
            <Activity className="h-4 w-4 text-violet-400" />
            Issuing CA Distribution
          </h3>
          {issuerData.length === 0 ? (
            <EmptyChart />
          ) : (
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={issuerData} layout="vertical" margin={{ left: 10, right: 16 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis type="number" stroke="#64748b" fontSize={11} allowDecimals={false} />
                  <YAxis type="category" dataKey="name" stroke="#94a3b8" fontSize={11} width={120} />
                  <Tooltip
                    contentStyle={{ background: '#0f172a', border: '1px solid #334155', borderRadius: 8, fontSize: 12 }}
                  />
                  <Bar dataKey="value" fill="#8b5cf6" radius={[0, 4, 4, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold text-white">
            <KeyRound className="h-4 w-4 text-emerald-400" />
            Leaf Public Key Algorithms
          </h3>
          {algData.length === 0 ? (
            <EmptyChart />
          ) : (
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={algData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="name" stroke="#94a3b8" fontSize={11} />
                  <YAxis stroke="#64748b" fontSize={11} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{ background: '#0f172a', border: '1px solid #334155', borderRadius: 8, fontSize: 12 }}
                  />
                  <Bar dataKey="value" fill="#06b6d4" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>
      </div>

      {/* Recent Drift Events */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
        <div className="mb-4 flex items-center justify-between">
          <h3 className="flex items-center gap-2 text-sm font-semibold text-white">
            <Clock className="h-4 w-4 text-amber-400" />
            Recent Rotation, Multi-Issuer & Transport Divergence Events
          </h3>
          <button
            onClick={() => onNavigate('drift')}
            className="text-xs font-medium text-cyan-400 hover:text-cyan-300"
          >
            View all events →
          </button>
        </div>
        {ov.recent_drift_events.length === 0 ? (
          <p className="py-6 text-center text-sm text-slate-500">
            No certificate rotation, multi-issuer, or PQC drift events recorded yet.
          </p>
        ) : (
          <div className="divide-y divide-slate-800/80">
            {ov.recent_drift_events.slice(0, 6).map((ev) => (
              <div key={ev.id} className="flex items-start justify-between gap-4 py-3">
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityBadge severity={ev.severity} />
                    <span className="font-mono text-xs text-cyan-300">{ev.event_type}</span>
                    {ev.hostname && <span className="font-mono text-xs text-slate-400">{ev.hostname}</span>}
                    <span className="text-xs text-slate-500">{formatDateTime(ev.detected_at)}</span>
                  </div>
                  <p className="text-sm font-medium text-slate-200">{ev.title}</p>
                  <p className="text-xs text-slate-400">{ev.description}</p>
                </div>
                {!ev.acknowledged && (
                  <button
                    onClick={() => void onAckDrift(ev.id)}
                    className="shrink-0 inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1 text-xs text-slate-300 hover:bg-slate-700"
                  >
                    <Check className="h-3.5 w-3.5" /> Ack
                  </button>
                )}
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};

const KPICard: React.FC<{
  icon: React.ReactNode;
  label: string;
  value: string | number;
  sub: string;
  accent?: 'amber' | 'rose';
  onClick?: () => void;
}> = ({ icon, label, value, sub, accent, onClick }) => (
  <button
    onClick={onClick}
    className={`text-left rounded-xl border p-5 transition hover:border-slate-600 ${
      accent === 'rose'
        ? 'border-rose-500/30 bg-rose-950/15'
        : accent === 'amber'
        ? 'border-amber-500/30 bg-amber-950/15'
        : 'border-slate-800 bg-slate-900/70'
    }`}
  >
    <div className="flex items-center justify-between">
      <span className="text-xs font-medium uppercase tracking-wider text-slate-400">{label}</span>
      {icon}
    </div>
    <div className="mt-2 font-mono text-2xl font-bold text-white">{value}</div>
    <div className="mt-1 text-xs text-slate-400">{sub}</div>
  </button>
);

const EmptyChart: React.FC = () => (
  <div className="flex h-56 items-center justify-center text-xs text-slate-500">
    Run a scan to populate telemetry
  </div>
);
