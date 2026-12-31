import React, { useEffect, useState } from 'react';
import { Code2, Download, FileJson, RefreshCw } from 'lucide-react';
import type { CBOMDocument } from '../types';
import { api } from '../api/client';

export const CBOMPage: React.FC = () => {
  const [doc, setDoc] = useState<CBOMDocument | null>(null);
  const [filterType, setFilterType] = useState<string>('all');
  const [showRaw, setShowRaw] = useState(false);
  const [loading, setLoading] = useState(true);

  const load = async () => {
    setLoading(true);
    try {
      const data = await api.getPortfolioCBOM();
      setDoc(data);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
  }, []);

  const components = (doc?.components || []).filter((c) => {
    if (filterType === 'all') return true;
    if (filterType === 'service') return c.type === 'service';
    return c.cryptoProperties?.assetType === filterType;
  });

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-white">
            Cryptographic Bill of Materials (CycloneDX 1.6 CBOM)
          </h2>
          <p className="text-xs text-slate-400">
            Standards-compliant portfolio inventory of TLS/QUIC protocols, algorithms with NIST quantum security levels, and X.509 certificates
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={() => void load()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} /> Refresh
          </button>
          <button
            onClick={() => setShowRaw((v) => !v)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800"
          >
            <Code2 className="h-3.5 w-3.5" /> {showRaw ? 'Table View' : 'Raw JSON'}
          </button>
          <button
            onClick={() => void api.downloadCBOM()}
            className="inline-flex items-center gap-1.5 rounded-lg bg-violet-500 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-violet-400"
          >
            <Download className="h-3.5 w-3.5" /> Download .cbom.json
          </button>
        </div>
      </div>

      {doc && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-900/70 px-4 py-3 text-xs">
          <div className="flex flex-wrap items-center gap-4 font-mono">
            <span className="inline-flex items-center gap-1.5 text-violet-300 font-semibold">
              <FileJson className="h-4 w-4" /> {doc.bomFormat} v{doc.specVersion}
            </span>
            <span className="text-slate-400">Services {doc.services?.length || 0} · Components <strong className="text-white">{doc.components.length}</strong></span>
            <span className="text-slate-400">Dependencies: <strong className="text-white">{doc.dependencies.length}</strong></span>
          </div>
          <div className="flex gap-1.5">
            {['all', 'service', 'protocol', 'algorithm', 'certificate'].map((t) => (
              <button
                key={t}
                onClick={() => setFilterType(t)}
                className={`rounded-md px-2.5 py-1 text-xs font-medium capitalize ${
                  filterType === t
                    ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40'
                    : 'bg-slate-800 text-slate-400 hover:text-slate-200'
                }`}
              >
                {t}
              </button>
            ))}
          </div>
        </div>
      )}

      {showRaw && doc ? (
        <pre className="max-h-[70vh] overflow-auto rounded-xl border border-slate-800 bg-slate-950 p-4 font-mono text-xs text-cyan-100/90">
          {JSON.stringify(doc, null, 2)}
        </pre>
      ) : (
        <div className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-900/70">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 bg-slate-950/60 text-[11px] uppercase tracking-wider text-slate-400">
              <tr>
                <th className="px-4 py-3">Asset Type</th>
                <th className="px-4 py-3">Component Name</th>
                <th className="px-4 py-3">BOM Ref / OID</th>
                <th className="px-4 py-3">Classical Security</th>
                <th className="px-4 py-3">NIST Quantum Level</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {components.length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-4 py-10 text-center text-slate-500">
                    Scan one or more endpoints to populate the CycloneDX 1.6 CBOM.
                  </td>
                </tr>
              ) : (
                components.map((c) => {
                  const assetType = c.cryptoProperties?.assetType || c.type;
                  const alg = c.cryptoProperties?.algorithmProperties;
                  return (
                    <tr key={c['bom-ref']} className="hover:bg-slate-800/35">
                      <td className="px-4 py-3">
                        <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase text-cyan-300">
                          {assetType}
                        </span>
                      </td>
                      <td className="px-4 py-3">
                        <div className="font-mono font-semibold text-white">{c.name}</div>
                        {c.description && <div className="text-[11px] text-slate-400">{c.description}</div>}
                      </td>
                      <td className="px-4 py-3 font-mono text-[11px] text-slate-400">
                        <div>{c['bom-ref']}</div>
                        {c.cryptoProperties?.oid && (
                          <div className="text-slate-500">OID: {c.cryptoProperties.oid}</div>
                        )}
                      </td>
                      <td className="px-4 py-3 font-mono text-slate-300">
                        {alg ? `${alg.classicalSecurityLevel}-bit (${alg.primitive})` : '—'}
                      </td>
                      <td className="px-4 py-3 font-mono">
                        {alg ? (
                          <span
                            className={`rounded px-2 py-0.5 text-[11px] font-semibold ${
                              alg.nistQuantumSecurityLevel >= 3
                                ? 'bg-emerald-500/20 text-emerald-300'
                                : alg.nistQuantumSecurityLevel >= 1
                                ? 'bg-sky-500/20 text-sky-300'
                                : 'bg-amber-500/15 text-amber-300'
                            }`}
                          >
                            NIST Level {alg.nistQuantumSecurityLevel}
                          </span>
                        ) : (
                          '—'
                        )}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
};
