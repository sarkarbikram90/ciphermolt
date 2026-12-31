import React, { useEffect, useState } from 'react';
import { Check, CheckCircle2, GitCompare } from 'lucide-react';
import type { DriftEvent } from '../types';
import { api } from '../api/client';
import { SeverityBadge, formatDateTime, shortHash } from '../components/Badges';

interface Props {
  onAckChange: () => Promise<void>;
}

export const DriftPage: React.FC<Props> = ({ onAckChange }) => {
  const [events, setEvents] = useState<DriftEvent[]>([]);
  const [unackedOnly, setUnackedOnly] = useState(false);
  const [loading, setLoading] = useState(true);

  const load = async () => {
    setLoading(true);
    try {
      const list = await api.listDrift(unackedOnly);
      setEvents(list);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
  }, [unackedOnly]);

  const ack = async (id: string) => {
    await api.ackDrift(id);
    await load();
    await onAckChange();
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-white">
            Certificate Rotation, Multi-Issuer & PQC Drift Timeline
          </h2>
          <p className="text-xs text-slate-400">
            Tracks key reuse vs. rotation (Cert SHA-256 vs SPKI SHA-256), multi-CA edge discrepancies, TCP vs QUIC divergence, and PQC regressions
          </p>
        </div>
        <label className="inline-flex items-center gap-2 rounded-lg border border-slate-800 bg-slate-900 px-3 py-1.5 text-xs text-slate-300">
          <input
            type="checkbox"
            checked={unackedOnly}
            onChange={(e) => setUnackedOnly(e.target.checked)}
          />
          Unacknowledged only
        </label>
      </div>

      {loading ? (
        <div className="p-8 text-center text-sm text-slate-500">Loading drift events…</div>
      ) : events.length === 0 ? (
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-10 text-center">
          <CheckCircle2 className="mx-auto h-8 w-8 text-emerald-400" />
          <div className="mt-2 text-sm font-medium text-slate-200">No drift alerts matching filter</div>
          <p className="mt-1 text-xs text-slate-500">
            Re-scan monitored endpoints over time to capture certificate renewals, key rotations, or edge CA changes.
          </p>
        </div>
      ) : (
        <div className="space-y-3">
          {events.map((ev) => (
            <div
              key={ev.id}
              className={`rounded-xl border p-4 transition ${
                ev.acknowledged
                  ? 'border-slate-800/70 bg-slate-900/40 opacity-75'
                  : 'border-slate-700 bg-slate-900/80'
              }`}
            >
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="space-y-1.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityBadge severity={ev.severity} />
                    <span className="inline-flex items-center gap-1 rounded bg-slate-800 px-2 py-0.5 font-mono text-[11px] text-cyan-300">
                      <GitCompare className="h-3 w-3" /> {ev.event_type}
                    </span>
                    {ev.hostname && (
                      <span className="font-mono text-xs font-semibold text-white">{ev.hostname}</span>
                    )}
                    <span className="text-xs text-slate-500">{formatDateTime(ev.detected_at)}</span>
                  </div>
                  <div className="text-sm font-semibold text-slate-100">{ev.title}</div>
                  <p className="text-xs text-slate-400">{ev.description}</p>

                  {(ev.previous_cert_sha256 || ev.current_cert_sha256) && (
                    <div className="mt-2 grid grid-cols-1 gap-2 pt-1 font-mono text-[11px] sm:grid-cols-2">
                      {ev.previous_cert_sha256 && (
                        <div className="rounded border border-slate-800 bg-slate-950/70 px-2.5 py-1.5 text-slate-400">
                          Prev Cert: <span className="text-slate-200">{shortHash(ev.previous_cert_sha256)}</span>
                          {ev.previous_spki_sha256 && (
                            <span className="ml-2 text-cyan-400/80">SPKI: {shortHash(ev.previous_spki_sha256)}</span>
                          )}
                        </div>
                      )}
                      {ev.current_cert_sha256 && (
                        <div className="rounded border border-slate-800 bg-slate-950/70 px-2.5 py-1.5 text-slate-400">
                          Curr Cert: <span className="text-slate-200">{shortHash(ev.current_cert_sha256)}</span>
                          {ev.current_spki_sha256 && (
                            <span className="ml-2 text-cyan-400/80">SPKI: {shortHash(ev.current_spki_sha256)}</span>
                          )}
                        </div>
                      )}
                    </div>
                  )}
                </div>

                <div>
                  {ev.acknowledged ? (
                    <span className="inline-flex items-center gap-1 rounded-full bg-slate-800 px-2.5 py-1 text-xs text-slate-400">
                      <Check className="h-3.5 w-3.5" /> Acknowledged
                    </span>
                  ) : (
                    <button
                      onClick={() => void ack(ev.id)}
                      className="inline-flex items-center gap-1 rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-3 py-1.5 text-xs font-medium text-cyan-200 hover:bg-cyan-500/25"
                    >
                      <Check className="h-3.5 w-3.5" /> Acknowledge
                    </button>
                  )}
                </div>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};
