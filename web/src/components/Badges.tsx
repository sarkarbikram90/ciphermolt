import React from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Lock,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Zap,
} from 'lucide-react';

export const PostureBadge: React.FC<{ posture: string }> = ({ posture }) => {
  const styles: Record<string, { bg: string; label: string }> = {
    FULLY_QUANTUM_READY: {
      bg: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
      label: 'Fully Quantum Ready',
    },
    PARTIALLY_MIGRATED_HNDL_PROTECTED: {
      bg: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/30',
      label: 'Partially Migrated (HNDL Protected)',
    },
    CLASSICAL_MODERN: {
      bg: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
      label: 'Classical Modern',
    },
    INCOMPLETE_COVERAGE: {
      bg: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
      label: 'Partial or unknown coverage',
    },
    AT_RISK: {
      bg: 'bg-rose-500/15 text-rose-300 border-rose-500/30',
      label: 'At Risk',
    },
    UNREACHABLE: {
      bg: 'bg-slate-700/40 text-slate-400 border-slate-600/40',
      label: 'Unreachable',
    },
  };
  const cfg = styles[posture] || {
    bg: 'bg-slate-800 text-slate-300 border-slate-700',
    label: posture || 'Unknown',
  };
  return (
    <span className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium ${cfg.bg}`}>
      {posture === 'FULLY_QUANTUM_READY' && <ShieldCheck className="h-3.5 w-3.5" />}
      {posture === 'PARTIALLY_MIGRATED_HNDL_PROTECTED' && <Zap className="h-3.5 w-3.5" />}
      {posture === 'CLASSICAL_MODERN' && <Shield className="h-3.5 w-3.5" />}
      {posture === 'AT_RISK' && <ShieldAlert className="h-3.5 w-3.5" />}
      {cfg.label}
    </span>
  );
};

export const ConfStatusBadge: React.FC<{ status: string }> = ({ status }) => {
  const map: Record<string, string> = {
    QUANTUM_READY_PURE: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
    HYBRID_PQC_DEPLOYED: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
    CLASSICAL_ONLY: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
    WEAK_OR_DEPRECATED: 'bg-rose-500/15 text-rose-300 border-rose-500/30',
  };
  return (
    <span className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 text-xs font-medium ${map[status] || 'bg-slate-800 text-slate-300 border-slate-700'}`}>
      <Lock className="h-3 w-3" />
      {status.replace(/_/g, ' ')}
    </span>
  );
};

export const AuthStatusBadge: React.FC<{ status: string }> = ({ status }) => {
  const map: Record<string, string> = {
    QUANTUM_READY_PURE: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
    HYBRID_PQC_DEPLOYED: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/30',
    CLASSICAL_MODERN: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
    CLASSICAL_LEGACY: 'bg-orange-500/15 text-orange-300 border-orange-500/30',
    UNTRUSTED_OR_WEAK: 'bg-rose-500/15 text-rose-300 border-rose-500/30',
  };
  return (
    <span className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 text-xs font-medium ${map[status] || 'bg-slate-800 text-slate-300 border-slate-700'}`}>
      <Shield className="h-3 w-3" />
      {status.replace(/_/g, ' ')}
    </span>
  );
};

export const SeverityBadge: React.FC<{ severity: string }> = ({ severity }) => {
  const map: Record<string, string> = {
    critical: 'bg-rose-600/20 text-rose-300 border-rose-500/40',
    high: 'bg-orange-500/20 text-orange-300 border-orange-500/40',
    medium: 'bg-amber-500/20 text-amber-300 border-amber-500/40',
    low: 'bg-sky-500/20 text-sky-300 border-sky-500/40',
    info: 'bg-slate-700/50 text-slate-300 border-slate-600/50',
  };
  return (
    <span className={`inline-flex items-center rounded border px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide ${map[severity] || map.info}`}>
      {severity}
    </span>
  );
};

export const CABLifetimeBadge: React.FC<{ status: string; days?: number }> = ({ status, days }) => {
  const map: Record<string, { cls: string; text: string }> = {
    COMPLIANT_47D: { cls: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30', text: 'Within limit (<=47d)' },
    COMPLIANT_100D: { cls: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/30', text: 'Within limit (<=100d)' },
    COMPLIANT_200D: { cls: 'bg-sky-500/15 text-sky-300 border-sky-500/30', text: 'Within limit (<=200d)' },
    COMPLIANT_398D: { cls: 'bg-sky-500/15 text-sky-300', text: 'Within limit (<=398d)' },
    LEGACY_398D: { cls: 'bg-amber-500/15 text-amber-300 border-amber-500/30', text: 'Legacy (>200d)' },
    EXCEEDS_398D: { cls: 'bg-rose-500/15 text-rose-300 border-rose-500/30', text: 'Non-Compliant (>398d)' },
    CA_CERT: { cls: 'bg-slate-700/40 text-slate-300 border-slate-600/40', text: 'CA Cert' },
  };
  const cfg = map[status] || { cls: 'bg-slate-800 text-slate-400 border-slate-700', text: status };
  return (
    <span className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 text-xs ${cfg.cls}`}>
      {days !== undefined && <span className="font-mono font-semibold">{days}d</span>}
      <span>{cfg.text}</span>
    </span>
  );
};

export const TransportPill: React.FC<{ label: string; active: boolean; pqc?: boolean }> = ({
  label,
  active,
  pqc,
}) => (
  <span
    className={`inline-flex items-center gap-1 rounded px-2 py-0.5 text-[11px] font-mono font-semibold border ${
      !active
        ? 'bg-slate-900 text-slate-500 border-slate-800'
        : pqc
        ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30'
        : 'bg-sky-500/15 text-sky-300 border-sky-500/30'
    }`}
  >
    {active ? <CheckCircle2 className="h-3 w-3" /> : <AlertTriangle className="h-3 w-3" />}
    {label}
  </span>
);

export const ScoreBar: React.FC<{ score: number; color?: 'cyan' | 'emerald' | 'amber' | 'violet' }> = ({
  score,
  color = 'cyan',
}) => {
  const palette = {
    cyan: 'bg-cyan-400',
    emerald: 'bg-emerald-400',
    amber: 'bg-amber-400',
    violet: 'bg-violet-400',
  };
  const barColor = score >= 80 ? palette.emerald : score >= 50 ? palette[color] : 'bg-rose-400';
  return (
    <div className="flex items-center gap-2.5">
      <div className="h-2 flex-1 overflow-hidden rounded-full bg-slate-800">
        <div
          className={`h-full rounded-full transition-all duration-500 ${barColor}`}
          style={{ width: `${Math.max(0, Math.min(100, score))}%` }}
        />
      </div>
      <span className="w-10 text-right font-mono text-xs font-semibold text-slate-200">{score}/100</span>
    </div>
  );
};

export function shortHash(sha?: string): string {
  if (!sha) return '-';
  return sha.length > 14 ? `${sha.slice(0, 14)}…` : sha;
}

export function formatDate(iso?: string): string {
  if (!iso) return '-';
  return new Date(iso).toLocaleDateString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
  });
}

export function formatDateTime(iso?: string): string {
  if (!iso) return '-';
  return new Date(iso).toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}
