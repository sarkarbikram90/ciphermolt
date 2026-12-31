import React, { useEffect, useState } from 'react';
import { AlertTriangle, Eye, RefreshCw } from 'lucide-react';
import type { CTLogEntry, Target } from '../types';
import { api } from '../api/client';
import { formatDate } from '../components/Badges';

interface Props {
  targets: Target[];
}

export const CTMonitorPage: React.FC<Props> = ({ targets }) => {
  const [selectedTargetId, setSelectedTargetId] = useState<string>('');
  const [entries, setEntries] = useState<CTLogEntry[]>([]);
  const [unexpectedOnly, setUnexpectedOnly] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!selectedTargetId && targets.length > 0) {
      setSelectedTargetId(targets[0].id);
    }
  }, [targets, selectedTargetId]);

  const loadEntries = async (tid: string) => {
    if (!tid) return;
    try {
      const list = await api.listTargetCT(tid, unexpectedOnly);
      setEntries(list);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed loading CT entries');
    }
  };

  useEffect(() => {
    if (selectedTargetId) {
      void loadEntries(selectedTargetId);
    }
  }, [selectedTargetId, unexpectedOnly]);

  const syncCT = async () => {
    if (!selectedTargetId) return;
    setSyncing(true);
    setError(null);
    try {
      await api.triggerCTSync(selectedTargetId, true);
      await loadEntries(selectedTargetId);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'CT sync failed (crt.sh may be rate-limiting)');
    } finally {
      setSyncing(false);
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-white">Certificate Transparency Log Monitor</h2>
          <p className="text-xs text-slate-400">
            Queries public CT logs (crt.sh) to discover subdomain certificates and flag issuances from unexpected CAs
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2.5">
          <select
            value={selectedTargetId}
            onChange={(e) => setSelectedTargetId(e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 font-mono text-xs text-white"
          >
            {targets.length === 0 && <option value="">No targets yet</option>}
            {targets.map((t) => (
              <option key={t.id} value={t.id}>
                {t.hostname}:{t.port}
              </option>
            ))}
          </select>
          <label className="inline-flex items-center gap-1.5 text-xs text-slate-300">
            <input
              type="checkbox"
              checked={unexpectedOnly}
              onChange={(e) => setUnexpectedOnly(e.target.checked)}
            />
            Unexpected CAs only
          </label>
          <button
            onClick={() => void syncCT()}
            disabled={!selectedTargetId || syncing}
            className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 px-3.5 py-1.5 text-xs font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${syncing ? 'animate-spin' : ''}`} />
            {syncing ? 'Querying CT Logs…' : 'Sync Public CT Logs'}
          </button>
        </div>
      </div>

      {error && (
        <div className="rounded-lg border border-amber-500/40 bg-amber-950/30 px-4 py-2.5 text-xs text-amber-200">
          {error}
        </div>
      )}

      <div className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-900/70">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-slate-800 bg-slate-950/60 text-[11px] uppercase tracking-wider text-slate-400">
            <tr>
              <th className="px-4 py-3">CT Entry ID</th>
              <th className="px-4 py-3">Common Name & SANs</th>
              <th className="px-4 py-3">Issuer CA</th>
              <th className="px-4 py-3">Validity Window</th>
              <th className="px-4 py-3">Policy Check</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {entries.length === 0 ? (
              <tr>
                <td colSpan={5} className="px-4 py-10 text-center text-slate-500">
                  <Eye className="mx-auto mb-2 h-6 w-6 text-slate-600" />
                  Select a target and click "Sync Public CT Logs" to retrieve Certificate Transparency issuances.
                </td>
              </tr>
            ) : (
              entries.map((e) => (
                <tr key={e.id} className="hover:bg-slate-800/35">
                  <td className="px-4 py-3 font-mono text-cyan-300">#{e.ct_entry_id}</td>
                  <td className="px-4 py-3">
                    <div className="font-mono font-semibold text-white">{e.common_name || '-'}</div>
                    {e.name_values?.length > 0 && (
                      <div className="mt-0.5 text-[11px] text-slate-400">
                        {e.name_values.slice(0, 3).join(', ')}
                        {e.name_values.length > 3 ? ` +${e.name_values.length - 3} more` : ''}
                      </div>
                    )}
                  </td>
                  <td className="px-4 py-3 max-w-xs truncate text-slate-300" title={e.issuer_name}>
                    {e.issuer_name}
                  </td>
                  <td className="px-4 py-3 font-mono text-slate-400">
                    {formatDate(e.not_before)} → {formatDate(e.not_after)}
                  </td>
                  <td className="px-4 py-3">
                    {e.unexpected_issuer ? (
                      <span className="inline-flex items-center gap-1 rounded border border-rose-500/40 bg-rose-500/15 px-2 py-0.5 text-[11px] font-semibold text-rose-300">
                        <AlertTriangle className="h-3 w-3" /> Unexpected CA
                      </span>
                    ) : (
                      <span className="rounded bg-emerald-500/15 px-2 py-0.5 text-[11px] text-emerald-300">
                        Allowed
                      </span>
                    )}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
};
