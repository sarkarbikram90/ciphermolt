import React, { useEffect, useState } from 'react';
import { Copy, KeyRound, Search, X } from 'lucide-react';
import type { CertificateRecord } from '../types';
import { api } from '../api/client';
import { CABLifetimeBadge, formatDate, shortHash } from '../components/Badges';

export const CertificatesPage: React.FC = () => {
  const [certs, setCerts] = useState<CertificateRecord[]>([]);
  const [query, setQuery] = useState('');
  const [expiringDays, setExpiringDays] = useState<number>(0);
  const [includeCA, setIncludeCA] = useState(false);
  const [loading, setLoading] = useState(true);
  const [selected, setSelected] = useState<{
    certificate: CertificateRecord;
    shared_spki_set: CertificateRecord[];
    key_reused: boolean;
  } | null>(null);
  const [copied, setCopied] = useState(false);

  const load = async () => {
    setLoading(true);
    try {
      const data = await api.listCertificates({
        q: query || undefined,
        expiring_days: expiringDays || undefined,
        include_ca: includeCA,
      });
      setCerts(data);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    const t = setTimeout(() => void load(), 200);
    return () => clearTimeout(t);
  }, [query, expiringDays, includeCA]);

  const inspectCert = async (sha: string) => {
    const detail = await api.getCertificate(sha);
    setSelected(detail);
  };

  const copyPEM = async (pem?: string) => {
    if (!pem) return;
    await navigator.clipboard.writeText(pem);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-white">X.509 Certificate Inventory</h2>
          <p className="text-xs text-slate-400">
            Content-addressed certificates indexed by Cert SHA-256 and SPKI SHA-256 (public key reuse tracking)
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2.5">
          <div className="relative">
            <Search className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-slate-500" />
            <input
              type="text"
              placeholder="Search CN, SAN, Issuer, SHA-256…"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              className="w-64 rounded-lg border border-slate-700 bg-slate-900 py-1.5 pl-8 pr-3 text-xs text-white focus:border-cyan-500 focus:outline-none"
            />
          </div>
          <select
            value={expiringDays}
            onChange={(e) => setExpiringDays(Number(e.target.value))}
            className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-200"
          >
            <option value={0}>All Expiries</option>
            <option value={30}>Expiring &lt;= 30d</option>
            <option value={90}>Expiring &lt;= 90d</option>
            <option value={200}>Expiring &lt;= 200d</option>
          </select>
          <label className="inline-flex items-center gap-1.5 text-xs text-slate-300">
            <input
              type="checkbox"
              checked={includeCA}
              onChange={(e) => setIncludeCA(e.target.checked)}
            />
            Include CAs
          </label>
        </div>
      </div>

      <div className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-900/70">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-slate-800 bg-slate-950/60 text-[11px] uppercase tracking-wider text-slate-400">
            <tr>
              <th className="px-4 py-3">Subject CN / SANs</th>
              <th className="px-4 py-3">Issuer CA</th>
              <th className="px-4 py-3">Public Key / Sig</th>
              <th className="px-4 py-3">CA/B Lifetime</th>
              <th className="px-4 py-3">Expires</th>
              <th className="px-4 py-3">Cert / SPKI SHA-256</th>
              <th className="px-4 py-3">SCTs</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {loading ? (
              <tr>
                <td colSpan={7} className="px-4 py-8 text-center text-slate-500">
                  Loading certificate inventory…
                </td>
              </tr>
            ) : certs.length === 0 ? (
              <tr>
                <td colSpan={7} className="px-4 py-10 text-center text-slate-500">
                  No matching certificates found.
                </td>
              </tr>
            ) : (
              certs.map((c) => (
                <tr
                  key={c.cert_sha256}
                  onClick={() => void inspectCert(c.cert_sha256)}
                  className="cursor-pointer hover:bg-slate-800/40 transition"
                >
                  <td className="px-4 py-3">
                    <div className="flex items-center gap-2">
                      <span className="font-mono font-semibold text-white">
                        {c.subject_cn || c.subject_org || 'Unknown'}
                      </span>
                      <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] font-semibold text-cyan-300">
                        {c.validation_level}
                      </span>
                    </div>
                    {c.san_dns?.length > 0 && (
                      <div className="mt-0.5 text-[11px] text-slate-500">
                        {c.san_dns.length} SAN{c.san_dns.length > 1 ? 's' : ''}: {c.san_dns.slice(0, 2).join(', ')}
                        {c.san_dns.length > 2 ? ` +${c.san_dns.length - 2}` : ''}
                      </div>
                    )}
                  </td>
                  <td className="px-4 py-3 text-slate-300">{c.issuer_cn || c.issuer_org}</td>
                  <td className="px-4 py-3 font-mono">
                    <div className="text-slate-200">
                      {c.pub_key_alg}
                      {c.pub_key_bits > 0 ? `-${c.pub_key_bits}` : ''}
                    </div>
                    <div className="text-[11px] text-slate-500">{c.sig_alg}</div>
                  </td>
                  <td className="px-4 py-3">
                    <CABLifetimeBadge status={c.cab_lifetime_status} days={c.lifetime_days} />
                  </td>
                  <td className="px-4 py-3 font-mono">
                    <div className={c.days_remaining <= 14 ? 'text-rose-400 font-semibold' : 'text-slate-200'}>
                      {formatDate(c.not_after)}
                    </div>
                    <div className="text-[11px] text-slate-500">{c.days_remaining}d remaining</div>
                  </td>
                  <td className="px-4 py-3 font-mono text-[11px] text-slate-400">
                    <div>C: {shortHash(c.cert_sha256)}</div>
                    <div className="text-cyan-400/80">K: {shortHash(c.spki_sha256)}</div>
                  </td>
                  <td className="px-4 py-3 font-mono text-slate-200">{c.embedded_sct_count}</td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {/* Certificate Inspector Modal */}
      {selected && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-xs">
          <div className="max-h-[90vh] w-full max-w-3xl overflow-y-auto rounded-2xl border border-slate-700 bg-slate-900 p-6 shadow-2xl space-y-5">
            <div className="flex items-start justify-between gap-4">
              <div>
                <div className="flex items-center gap-2">
                  <KeyRound className="h-5 w-5 text-cyan-400" />
                  <h3 className="font-mono text-lg font-bold text-white">
                    {selected.certificate.subject_cn || selected.certificate.subject_dn}
                  </h3>
                </div>
                <p className="mt-0.5 text-xs text-slate-400">
                  Serial: <span className="font-mono text-slate-300">{selected.certificate.serial_number}</span>
                </p>
              </div>
              <button
                onClick={() => setSelected(null)}
                className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white"
              >
                <X className="h-5 w-5" />
              </button>
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 text-xs">
              <DetailBox label="Subject DN" value={selected.certificate.subject_dn} mono />
              <DetailBox label="Issuer DN" value={selected.certificate.issuer_dn} mono />
              <DetailBox label="Certificate SHA-256" value={selected.certificate.cert_sha256} mono />
              <DetailBox label="Public Key (SPKI) SHA-256" value={selected.certificate.spki_sha256} mono />
              <DetailBox
                label="Public Key Algorithm"
                value={`${selected.certificate.pub_key_alg}-${selected.certificate.pub_key_bits}${selected.certificate.pub_key_curve ? ` (${selected.certificate.pub_key_curve})` : ''}`}
                mono
              />
              <DetailBox label="Certificate Signature Algorithm" value={selected.certificate.sig_alg} mono />
            </div>

            {selected.certificate.san_dns?.length > 0 && (
              <div>
                <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  Subject Alternative Names ({selected.certificate.san_dns.length})
                </div>
                <div className="mt-1.5 flex flex-wrap gap-1.5">
                  {selected.certificate.san_dns.map((san) => (
                    <span
                      key={san}
                      className="rounded border border-slate-700 bg-slate-950 px-2 py-0.5 font-mono text-[11px] text-slate-200"
                    >
                      {san}
                    </span>
                  ))}
                </div>
              </div>
            )}

            {/* SPKI Key Reuse Genealogy */}
            <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-4 space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-white">SPKI Public Key Genealogy</span>
                <span
                  className={`rounded px-2 py-0.5 text-[11px] font-semibold ${
                    selected.key_reused
                      ? 'bg-amber-500/20 text-amber-300'
                      : 'bg-emerald-500/20 text-emerald-300'
                  }`}
                >
                  {selected.key_reused
                    ? `Key shared across ${selected.shared_spki_set.length} certificates`
                    : 'Unique keypair'}
                </span>
              </div>
              <div className="space-y-1 text-xs">
                {selected.shared_spki_set.map((rel) => (
                  <div key={rel.cert_sha256} className="flex justify-between font-mono text-[11px] text-slate-400">
                    <span>{rel.subject_cn} ({shortHash(rel.cert_sha256)})</span>
                    <span>{formatDate(rel.not_before)} → {formatDate(rel.not_after)}</span>
                  </div>
                ))}
              </div>
            </div>

            {selected.certificate.raw_pem && (
              <div>
                <div className="mb-1.5 flex items-center justify-between">
                  <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                    X.509 PEM Encoding
                  </span>
                  <button
                    onClick={() => void copyPEM(selected.certificate.raw_pem)}
                    className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-800 px-2 py-1 text-[11px] text-slate-200 hover:bg-slate-700"
                  >
                    <Copy className="h-3 w-3" /> {copied ? 'Copied!' : 'Copy PEM'}
                  </button>
                </div>
                <pre className="max-h-40 overflow-auto rounded-lg border border-slate-800 bg-slate-950 p-3 font-mono text-[10px] text-slate-400">
                  {selected.certificate.raw_pem}
                </pre>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
};

const DetailBox: React.FC<{ label: string; value: string; mono?: boolean }> = ({ label, value, mono }) => (
  <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-2.5">
    <div className="text-[10px] uppercase tracking-wider text-slate-500">{label}</div>
    <div className={`mt-1 break-all text-slate-200 ${mono ? 'font-mono text-[11px]' : ''}`}>
      {value || '-'}
    </div>
  </div>
);
