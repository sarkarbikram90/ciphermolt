import React, { useEffect, useState } from 'react';
import {
  Building2,
  KeyRound,
  Lock,
  Plus,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import type { CABundle, MTLSProfile, SecurityPolicyInfo } from '../types';
import { api } from '../api/client';
import { formatDate } from '../components/Badges';

export const EnterprisePKIPage: React.FC = () => {
  const [bundles, setBundles] = useState<CABundle[]>([]);
  const [profiles, setProfiles] = useState<MTLSProfile[]>([]);
  const [policy, setPolicy] = useState<SecurityPolicyInfo | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);

  // CA Bundle form
  const [caName, setCaName] = useState('');
  const [caDesc, setCaDesc] = useState('');
  const [caPEM, setCaPEM] = useState('');

  // mTLS Profile form
  const [mtlsName, setMtlsName] = useState('');
  const [mtlsDesc, setMtlsDesc] = useState('');
  const [certSrc, setCertSrc] = useState('file:/etc/keypath/mtls/client.crt');
  const [keySrc, setKeySrc] = useState('file:/etc/keypath/mtls/client.key');

  const load = async () => {
    try {
      const [b, p, pol] = await Promise.all([
        api.listCABundles(),
        api.listMTLSProfiles(),
        api.getSecurityPolicy(),
      ]);
      setBundles(b);
      setProfiles(p);
      setPolicy(pol);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed loading Enterprise PKI configuration');
    }
  };

  useEffect(() => {
    void load();
  }, []);

  const handleAddCA = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setMessage(null);
    try {
      await api.createCABundle({ name: caName, description: caDesc, pem_bundle: caPEM });
      setCaName('');
      setCaDesc('');
      setCaPEM('');
      setMessage('Enterprise CA bundle added (private keys strictly rejected).');
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create CA bundle');
    }
  };

  const handleAddMTLS = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setMessage(null);
    try {
      await api.createMTLSProfile({
        name: mtlsName,
        description: mtlsDesc,
        cert_source: certSrc,
        key_source: keySrc,
      });
      setMtlsName('');
      setMtlsDesc('');
      setMessage('Zero-secret mTLS profile registered.');
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create mTLS profile');
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-lg font-semibold text-white">
          Enterprise Private PKI, mTLS & Security Guardrails
        </h2>
        <p className="text-xs text-slate-400">
          Trust internal Root/Intermediate CAs (ADCS, Vault PKI, Venafi, cert-manager), configure zero-secret mTLS client identities, and inspect SSRF/RBAC guardrails.
        </p>
      </div>

      {error && (
        <div className="rounded-lg border border-rose-500/40 bg-rose-950/40 px-4 py-2.5 text-xs text-rose-200">
          {error}
        </div>
      )}
      {message && (
        <div className="rounded-lg border border-emerald-500/40 bg-emerald-950/40 px-4 py-2.5 text-xs text-emerald-200">
          {message}
        </div>
      )}

      {/* Active Guardrails & RBAC Card */}
      {policy && (
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-3">
          <div className="flex items-center gap-2 text-sm font-semibold text-white">
            <ShieldCheck className="h-4 w-4 text-emerald-400" />
            Active Runtime Security Guardrails & RBAC
          </div>
          <div className="grid grid-cols-1 gap-3 text-xs sm:grid-cols-2 lg:grid-cols-4">
            <PolicyStat label="Auth / RBAC Mode" value={`${policy.auth_mode.toUpperCase()} (${policy.principal.role})`} />
            <PolicyStat
              label="Cloud Metadata SSRF Shield"
              value={policy.network_policy.block_cloud_metadata ? 'ACTIVE (169.254.x blocked)' : 'DISABLED'}
              good={policy.network_policy.block_cloud_metadata}
            />
            <PolicyStat
              label="RFC1918 Private IP Scanning"
              value={policy.network_policy.allow_private_ips ? 'ALLOWED (Enterprise Mode)' : 'BLOCKED (SaaS Mode)'}
            />
            <PolicyStat
              label="Allowed CIDR Scope"
              value={
                policy.network_policy.allowed_cidrs?.length
                  ? policy.network_policy.allowed_cidrs.join(', ')
                  : 'All non-blocked subnets'
              }
            />
          </div>
        </div>
      )}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        {/* Enterprise CA Bundles */}
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-4">
          <div className="flex items-center gap-2">
            <Building2 className="h-4 w-4 text-cyan-400" />
            <h3 className="text-sm font-semibold text-white">Enterprise Root / Intermediate CA Bundles</h3>
          </div>

          <form onSubmit={handleAddCA} className="space-y-3 rounded-lg border border-slate-800 bg-slate-950/60 p-4">
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <input
                type="text"
                required
                placeholder="Bundle Name (e.g. Corp ADCS Root)"
                value={caName}
                onChange={(e) => setCaName(e.target.value)}
                className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-white"
              />
              <input
                type="text"
                placeholder="Description (optional)"
                value={caDesc}
                onChange={(e) => setCaDesc(e.target.value)}
                className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-white"
              />
            </div>
            <textarea
              required
              rows={4}
              placeholder="-----BEGIN CERTIFICATE-----&#10;Paste public Root/Intermediate CA PEM certificates here (private keys are rejected)&#10;-----END CERTIFICATE-----"
              value={caPEM}
              onChange={(e) => setCaPEM(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slate-900 p-2.5 font-mono text-[11px] text-slate-200"
            />
            <button
              type="submit"
              className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-cyan-400"
            >
              <Plus className="h-3.5 w-3.5" /> Add CA Bundle
            </button>
          </form>

          <div className="space-y-2">
            {bundles.length === 0 ? (
              <p className="py-4 text-center text-xs text-slate-500">No Enterprise CA bundles uploaded yet.</p>
            ) : (
              bundles.map((b) => (
                <div key={b.id} className="flex items-start justify-between gap-3 rounded-lg border border-slate-800 bg-slate-950/60 p-3 text-xs">
                  <div className="space-y-1">
                    <div className="font-semibold text-white">
                      {b.name} <span className="font-mono text-cyan-400">({b.cert_count} CA cert{b.cert_count > 1 ? 's' : ''})</span>
                    </div>
                    {b.description && <div className="text-slate-400">{b.description}</div>}
                    <div className="flex flex-wrap gap-1">
                      {b.subjects.map((sub, i) => (
                        <span key={i} className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                          {sub}
                        </span>
                      ))}
                    </div>
                  </div>
                  <button
                    onClick={() => void api.deleteCABundle(b.id).then(load)}
                    className="rounded p-1.5 text-rose-400 hover:bg-rose-950"
                    title="Delete CA bundle"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </div>
              ))
            )}
          </div>
        </div>

        {/* Zero-Secret mTLS Client Certificate Profiles */}
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-4">
          <div className="flex items-center gap-2">
            <KeyRound className="h-4 w-4 text-violet-400" />
            <h3 className="text-sm font-semibold text-white">Zero-Secret mTLS Client Profiles</h3>
          </div>

          <form onSubmit={handleAddMTLS} className="space-y-3 rounded-lg border border-slate-800 bg-slate-950/60 p-4">
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <input
                type="text"
                required
                placeholder="Profile Name (e.g. ServiceMesh Probe)"
                value={mtlsName}
                onChange={(e) => setMtlsName(e.target.value)}
                className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-white"
              />
              <input
                type="text"
                placeholder="Description (optional)"
                value={mtlsDesc}
                onChange={(e) => setMtlsDesc(e.target.value)}
                className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-white"
              />
            </div>
            <div className="space-y-2">
              <input
                type="text"
                required
                placeholder="cert_source: file:/etc/keypath/mtls/client.crt or env:KEYPATH_MTLS_CERT"
                value={certSrc}
                onChange={(e) => setCertSrc(e.target.value)}
                className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 font-mono text-xs text-slate-200"
              />
              <input
                type="text"
                required
                placeholder="key_source: file:/etc/keypath/mtls/client.key or env:KEYPATH_MTLS_KEY"
                value={keySrc}
                onChange={(e) => setKeySrc(e.target.value)}
                className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 font-mono text-xs text-slate-200"
              />
            </div>
            <p className="text-[11px] text-slate-500">
              Zero-secret confinement: <code>file:</code> paths must stay inside <code>KEYPATH_MTLS_ALLOWED_DIR</code> (default <code>/etc/keypath/mtls</code>) and <code>env:</code> vars must use the <code>KEYPATH_MTLS_</code> prefix. Raw paths and keys are redacted in API responses.
            </p>
            <button
              type="submit"
              className="inline-flex items-center gap-1.5 rounded-lg bg-violet-500 px-3 py-1.5 text-xs font-semibold text-white hover:bg-violet-400"
            >
              <Lock className="h-3.5 w-3.5" /> Register mTLS Profile
            </button>
          </form>

          <div className="space-y-2">
            {profiles.length === 0 ? (
              <p className="py-4 text-center text-xs text-slate-500">No mTLS profiles configured yet.</p>
            ) : (
              profiles.map((p) => (
                <div key={p.id} className="flex items-start justify-between gap-3 rounded-lg border border-slate-800 bg-slate-950/60 p-3 text-xs">
                  <div className="space-y-1">
                    <div className="font-semibold text-white">{p.name}</div>
                    <div className="font-mono text-[11px] text-slate-400">
                      Cert: {p.cert_source_redacted || 'file:***'} • Key: {p.key_source_redacted || 'file:***'}
                    </div>
                    {p.subject_cn && (
                      <div className="text-[11px] text-emerald-300">
                        CN={p.subject_cn} {p.not_after && `• Expires ${formatDate(p.not_after)}`}
                      </div>
                    )}
                  </div>
                  <button
                    onClick={() => void api.deleteMTLSProfile(p.id).then(load)}
                    className="rounded p-1.5 text-rose-400 hover:bg-rose-950"
                    title="Delete mTLS profile"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
};

const PolicyStat: React.FC<{ label: string; value: string; good?: boolean }> = ({ label, value, good }) => (
  <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
    <div className="text-[10px] uppercase tracking-wider text-slate-500">{label}</div>
    <div className={`mt-1 font-mono font-semibold ${good ? 'text-emerald-300' : 'text-slate-200'}`}>
      {value}
    </div>
  </div>
);
