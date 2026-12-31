import React from 'react';
import {
  AlertTriangle,
  ArrowDown,
  ArrowLeft,
  CheckCircle2,
  Download,
  FileCheck2,
  Lock,
  Network,
  Shield,
  ShieldAlert,
  XCircle,
} from 'lucide-react';
import { PathTable } from "../components/PathTable";
import type { ScanRun } from '../types';
import { api } from '../api/client';
import {
  AuthStatusBadge,
  CABLifetimeBadge,
  ConfStatusBadge,
  PostureBadge,
  ScoreBar,
  SeverityBadge,
  formatDate,
  formatDateTime,
  shortHash,
} from '../components/Badges';

interface Props {
  run: ScanRun;
  onBack: () => void;
}

export const ScanDetailPage: React.FC<Props> = ({ run, onBack }) => {
  const { confidentiality: conf, authentication: auth } = run.pqc_assessment;
  const primaryProbe = run.probes.find((p) => p.reachable && !p.trusted) || run.probes.find((p) => p.reachable);
  const allSCTs = run.probes.flatMap(p => p.scts || []);

  return (
    <div className="space-y-6">
      {/* Header Bar */}
      <div className="flex flex-wrap items-start justify-between gap-4 rounded-xl border border-slate-800 bg-slate-900/80 p-5">
        <div className="space-y-2">
          <button
            onClick={onBack}
            className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-400 hover:text-cyan-300"
          >
            <ArrowLeft className="h-3.5 w-3.5" /> Back to Endpoints
          </button>
          <div className="flex flex-wrap items-center gap-3">
            <h2 className="font-mono text-xl font-bold text-white">
              {run.hostname}:{run.port || 443}
            </h2>
            <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-xs uppercase text-cyan-300">
              {run.exposure || 'public'} · {run.protocol || 'tls'}
            </span>
            <PostureBadge posture={run.pqc_assessment.overall_posture} />
            {run.agility_assessment?.grade && (
              <span className="rounded-full border border-violet-500/40 bg-violet-500/15 px-2.5 py-0.5 font-mono text-xs font-bold text-violet-200">
                Estimated readiness {run.agility_assessment.grade} ({run.agility_assessment.score}/100)
              </span>
            )}
          </div>
          <p className="max-w-3xl text-sm text-slate-300">{run.pqc_assessment.overall_summary}</p>
          <div className="flex flex-wrap items-center gap-3 text-xs text-slate-400">
            <span>Duration: <strong className="font-mono text-slate-200">{run.duration_ms}ms</strong></span>
            <span>IPs: <strong className="font-mono text-slate-200">{run.resolved_ips.join(', ') || 'none'}</strong></span>
            {run.alt_svc_header && (
              <span>Alt-Svc: <code className="rounded bg-slate-800 px-1.5 py-0.5 text-cyan-300">{run.alt_svc_header}</code></span>
            )}
          </div>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={() => void api.downloadCBOM(run.target_id)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-violet-500/40 bg-violet-500/15 px-3.5 py-2 text-xs font-semibold text-violet-200 hover:bg-violet-500/25"
          >
            <Download className="h-3.5 w-3.5" /> Export CycloneDX 1.6 CBOM
          </button>
        </div>
      </div>

      {/* Transport Divergence / Multi-Issuer Callouts */}
      {(run.transport_divergence || run.multi_issuer_detected) && (
        <div className="space-y-2">
          {run.transport_divergence && (
            <div className="flex items-start gap-3 rounded-xl border border-rose-500/40 bg-rose-950/30 p-4 text-sm text-rose-200">
              <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-rose-400" />
              <div>
                <div className="font-semibold">TCP TLS vs. QUIC/HTTP/3 Divergence Detected</div>
                <ul className="mt-1 list-disc pl-4 text-xs text-rose-200/90 space-y-0.5">
                  {(run.transport_divergence_reasons || []).map((r, i) => (
                    <li key={i}>{r}</li>
                  ))}
                </ul>
              </div>
            </div>
          )}
          {run.multi_issuer_detected && (
            <div className="flex items-start gap-3 rounded-xl border border-amber-500/40 bg-amber-950/30 p-4 text-sm text-amber-200">
              <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-amber-400" />
              <div>
                <div className="font-semibold">Multiple Issuing CAs Observed Across Edge Nodes</div>
                <p className="mt-1 text-xs text-amber-200/90">
                  Issuers detected: <span className="font-mono font-semibold">{run.observed_issuers.join('  |  ')}</span>
                </p>
              </div>
            </div>
          )}
        </div>
      )}

      {run.pqc_assessment.coverage && <section className="space-y-3 rounded-xl border border-slate-800 bg-slate-900 p-5">
        <h3 className="text-sm font-semibold">Scan paths at {formatDateTime(run.pqc_assessment.evaluated_at)}</h3>
        <PathTable coverage={run.pqc_assessment.coverage} />
        <p className="text-xs text-slate-400">Public validity uses NotBefore as an issuance estimate · {run.pqc_assessment.policy_version}. Renewal automation {run.agility_assessment?.renewal_automation || 'unverified'}.</p>
      </section>}
      {/* 5-Dimension Enterprise Crypto-Agility Scorecard */}
      {run.agility_assessment && run.agility_assessment.dimensions?.length > 0 && (
        <div className="rounded-xl border border-violet-500/30 bg-slate-900/80 p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="text-sm font-semibold text-white">
                Estimated readiness · Grade {run.agility_assessment.grade} ({run.agility_assessment.score}/100)
              </h3>
              <p className="text-xs text-slate-400">{run.agility_assessment.summary}</p>
            </div>
          </div>
          <div className="grid grid-cols-1 gap-3 md:grid-cols-5">
            {run.agility_assessment.dimensions.map((d) => (
              <div key={d.name} className="rounded-lg border border-slate-800 bg-slate-950/70 p-3 space-y-1.5">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-medium text-slate-200">{d.name}</span>
                  <span className="font-mono font-bold text-cyan-300">
                    {d.score}/{d.max}
                  </span>
                </div>
                <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                  <div
                    className={`h-full rounded-full ${
                      d.status === 'strong'
                        ? 'bg-emerald-400'
                        : d.status === 'moderate'
                        ? 'bg-amber-400'
                        : 'bg-rose-400'
                    }`}
                    style={{ width: `${Math.round((d.score / Math.max(1, d.max)) * 100)}%` }}
                  />
                </div>
                <p className="text-[11px] text-slate-400">{d.summary}</p>
              </div>
            ))}
          </div>
          {(run.agility_assessment.blockers || []).length > 0 && (
            <div className="rounded-lg border border-rose-500/30 bg-rose-950/20 px-3 py-2 text-xs text-rose-200">
              <strong>Migration Blockers:</strong> {run.agility_assessment.blockers?.join(' • ')}
            </div>
          )}
        </div>
      )}

      {/* mTLS & SSH Enterprise Protocol Insights */}
      {run.probes.some((p) => p.mtls_details || p.ssh_details) && (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          {run.probes
            .filter((p) => p.mtls_details)
            .slice(0, 1)
            .map((p) => (
              <div key={p.id} className="rounded-xl border border-cyan-500/30 bg-slate-900/70 p-4 text-xs space-y-2">
                <div className="font-semibold text-cyan-300">Mutual TLS (mTLS) CertificateRequest Detected</div>
                <div className="flex flex-wrap gap-3 text-slate-300">
                  <span>Required: <strong>{p.mtls_details?.required ? 'YES' : 'Optional'}</strong></span>
                  <span>Presented {p.mtls_details?.presented ? "yes" : "no"} · Request <strong>{p.mtls_details?.authenticated ? "confirmed" : "unconfirmed"} {p.mtls_details?.http_status}</strong></span>
                  <span>Accepts ML-DSA Client Certs: <strong>{p.mtls_details?.accepts_pqc_client_sig ? 'YES' : 'No'}</strong></span>
                </div>
                {(p.mtls_details?.acceptable_cas || []).length > 0 && (
                  <div className="font-mono text-[11px] text-slate-400">
                    Acceptable CAs: {p.mtls_details?.acceptable_cas?.join(' | ')}
                  </div>
                )}
              </div>
            ))}
          {run.probes
            .filter((p) => p.ssh_details)
            .slice(0, 1)
            .map((p) => (
              <div key={p.id} className="rounded-xl border border-violet-500/30 bg-slate-900/70 p-4 text-xs space-y-2">
                <div className="font-semibold text-violet-300">SSH-2.0 KEXINIT Inspection — {p.ssh_details?.server_banner}</div>
                <div className="text-slate-300">
                  PQC KEX Offered:{' '}
                  <span className="font-mono text-emerald-300">
                    {p.ssh_details?.pqc_kex_offered?.length ? p.ssh_details.pqc_kex_offered.join(', ') : 'None (Classical Only)'}
                  </span>
                </div>
                {(p.ssh_details?.weak_algs_offered || []).length > 0 && (
                  <div className="text-rose-300 font-mono text-[11px]">
                    Weak Algorithms Advertised: {p.ssh_details?.weak_algs_offered?.join(', ')}
                  </div>
                )}
              </div>
            ))}
        </div>
      )}

      {/* Dual-Plane PQC Assessment (Explicitly Split!) */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        {/* Plane A: Confidentiality */}
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-4">
          <div className="flex items-start justify-between gap-2">
            <div className="flex items-center gap-2.5">
              <div className="rounded-lg bg-emerald-500/15 p-2 text-emerald-400">
                <Lock className="h-5 w-5" />
              </div>
              <div>
                <h3 className="text-sm font-semibold text-white">Confidentiality Plane (Key Exchange)</h3>
                <p className="text-xs text-slate-400">Harvest-Now-Decrypt-Later (HNDL) protection</p>
              </div>
            </div>
            <ConfStatusBadge status={conf.status} />
          </div>

          <ScoreBar score={conf.score} color="emerald" />

          <div className="grid grid-cols-2 gap-3 text-xs">
            <MetaBox label="TCP TLS Key Exchange" value={conf.tcp_negotiated_group || 'Unreachable'} mono />
            <MetaBox label="QUIC/H3 Key Exchange" value={conf.quic_negotiated_group || 'Unreachable'} mono />
            <MetaBox label="Transport Parity" value={conf.transport_parity} mono />
            <MetaBox
              label="Symmetric Cipher (Post-Grover)"
              value={conf.symmetric_cipher ? `${conf.symmetric_cipher} (~${conf.symmetric_quantum_bits}b)` : '-'}
              mono
            />
          </div>

          {conf.supported_pqc_groups?.length > 0 && (
            <div>
              <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                Verified PQC Groups Supported
              </div>
              <div className="mt-1.5 flex flex-wrap gap-1.5">
                {conf.supported_pqc_groups.map((g) => (
                  <span key={g} className="rounded border border-emerald-500/30 bg-emerald-500/15 px-2 py-0.5 font-mono text-xs text-emerald-300">
                    {g}
                  </span>
                ))}
              </div>
            </div>
          )}

          <FindingsList findings={conf.findings} recommendations={conf.recommendations} />
        </div>

        {/* Plane B: Authentication */}
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-4">
          <div className="flex items-start justify-between gap-2">
            <div className="flex items-center gap-2.5">
              <div className="rounded-lg bg-amber-500/15 p-2 text-amber-400">
                <Shield className="h-5 w-5" />
              </div>
              <div>
                <h3 className="text-sm font-semibold text-white">Authentication Plane (Identity & Chain)</h3>
                <p className="text-xs text-slate-400">TLS handshake signature & X.509 PKI hierarchy</p>
              </div>
            </div>
            <AuthStatusBadge status={auth.status} />
          </div>

          <ScoreBar score={auth.score} color="amber" />

          <div className="grid grid-cols-2 gap-3 text-xs">
            <MetaBox
              label="Leaf Public Key"
              value={auth.leaf_key_algorithm ? `${auth.leaf_key_algorithm}-${auth.leaf_key_bits}` : '-'}
              mono
            />
            <MetaBox label="Cert CA Signature" value={auth.leaf_signature_algorithm || '-'} mono />
            <MetaBox label={`TLS signature · ${auth.server_signature_source || "unknown"}`} value={auth.server_signature_scheme || '-'} mono />
            <MetaBox
              label="CT & Trust"
              value={`${auth.chain_trusted ? `Trusted (${auth.trust_source || 'roots'})` : 'Untrusted'} • ${
                auth.ct_not_applicable
                  ? 'Private PKI (CT N/A)'
                  : run.pqc_assessment.ct_status === "verified"
                  ? `CT OK (${auth.ct_distinct_operators} ops)`
                  : 'CT unverified'
              }`}
            />
          </div>

          <div className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2 text-xs">
            <span className="text-slate-400">Certificate validity · selected leaf</span>
            <CABLifetimeBadge status={auth.cab_lifetime_status} days={auth.cert_lifetime_days} />
          </div>

          <FindingsList findings={auth.findings} recommendations={auth.recommendations} />
        </div>
      </div>

      {/* Dual-Transport Probe Matrix: TCP TLS vs QUIC/HTTP/3 */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-4">
        <div className="flex items-center justify-between">
          <h3 className="flex items-center gap-2 text-sm font-semibold text-white">
            <Network className="h-4 w-4 text-cyan-400" />
            Dual-Transport Probe Comparison (TCP TLS vs. QUIC / HTTP/3)
          </h3>
          <span className="text-xs text-slate-400">{run.probes.length} probe(s) executed</span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 text-[11px] uppercase tracking-wider text-slate-400">
              <tr>
                <th className="px-3 py-2.5">Transport</th>
                <th className="px-3 py-2.5">Remote IP</th>
                <th className="px-3 py-2.5">TLS / ALPN</th>
                <th className="px-3 py-2.5">Key Exchange Group</th>
                <th className="px-3 py-2.5">Cipher Suite</th>
                <th className="px-3 py-2.5">HRR</th>
                <th className="px-3 py-2.5">OCSP</th>
                <th className="px-3 py-2.5">SCTs</th>
                <th className="px-3 py-2.5">Latency</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 font-mono">
              {run.probes.map((p) => (
                <tr key={p.id} className="hover:bg-slate-800/30">
                  <td className="px-3 py-2.5">
                    <span
                      className={`inline-flex items-center rounded px-2 py-0.5 text-[11px] font-semibold ${
                        p.transport === 'quic_http3'
                          ? 'bg-violet-500/15 text-violet-300 border border-violet-500/30'
                          : p.transport === 'ssh'
                          ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/30'
                          : p.transport.startsWith('starttls_')
                          ? 'bg-amber-500/15 text-amber-300 border border-amber-500/30'
                          : 'bg-sky-500/15 text-sky-300 border border-sky-500/30'
                      }`}
                    >
                      {p.transport === 'quic_http3'
                        ? 'QUIC/H3'
                        : p.transport === 'tcp_tls'
                        ? 'TCP TLS'
                        : p.transport.toUpperCase()}
                    </span>
                  </td>
                  <td className="px-3 py-2.5 text-slate-300">{p.remote_ip} · {p.probe_profile || 'default'}
                    <div className="text-[11px] text-slate-400">{p.server_sig_scheme || 'unknown'} · {p.server_sig_source || 'unknown'}</div>
                    <div className="text-[11px] text-slate-400">{formatDateTime(p.probed_at)}</div>
                  </td>
                  {!p.reachable ? (
                    <td colSpan={7} className="px-3 py-2.5 text-rose-400 font-sans">
                      Unreachable: {p.error_message}
                    </td>
                  ) : (
                    <>
                      <td className="px-3 py-2.5 text-slate-200">
                        {p.tls_version} {p.negotiated_alpn && <span className="text-cyan-300">({p.negotiated_alpn})</span>}
                      </td>
                      <td className="px-3 py-2.5">
                        <span
                          className={`rounded px-1.5 py-0.5 ${
                            p.key_exchange_is_pqc
                              ? 'bg-emerald-500/15 text-emerald-300'
                              : 'bg-amber-500/15 text-amber-300'
                          }`}
                        >
                          {p.key_exchange_group}
                        </span>
                      </td>
                      <td className="px-3 py-2.5 text-slate-300">{p.cipher_suite}</td>
                      <td className="px-3 py-2.5">{p.hello_retry_request ? <span className="text-amber-300">YES</span> : 'No'}</td>
                      <td className="px-3 py-2.5 text-slate-300">{p.ocsp_status}</td>
                      <td className="px-3 py-2.5 text-slate-200">{p.scts?.length || 0}</td>
                      <td className="px-3 py-2.5 text-slate-400">{p.handshake_ms}ms</td>
                    </>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        {/* Active PQC Group Capability Matrix */}
        {run.probes.some((p) => (p.supported_groups || []).length > 0) && (
          <div className="pt-2 space-y-3">
            <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Active Key Exchange Capability Matrix
            </h4>
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
              {run.probes
                .filter((p) => (p.supported_groups || []).length > 0)
                .map((p) => (
                  <div key={p.id} className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
                    <div className="mb-2 flex items-center justify-between text-xs">
                      <span className="font-semibold text-white">
                        {p.transport === 'quic_http3' ? 'QUIC / HTTP/3' : 'TCP TLS'} ({p.remote_ip})
                      </span>
                    </div>
                    <div className="grid grid-cols-2 gap-1.5 text-xs">
                      {(p.supported_groups || []).map((g) => (
                        <div
                          key={g.group_name}
                          className={`flex items-center justify-between rounded border px-2 py-1 font-mono ${
                            g.supported
                              ? g.is_pqc
                                ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
                                : 'border-sky-500/30 bg-sky-500/10 text-sky-300'
                              : 'border-slate-800 bg-slate-900/60 text-slate-500'
                          }`}
                        >
                          <span>{g.group_name}</span>
                          {g.supported ? <CheckCircle2 className="h-3.5 w-3.5" /> : <XCircle className="h-3.5 w-3.5" />}
                        </div>
                      ))}
                    </div>
                  </div>
                ))}
            </div>
          </div>
        )}
      </div>

      {/* Certificate Chain Hierarchy + SCT Transparency Row */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        {/* Chain Hierarchy */}
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="flex items-center gap-2 text-sm font-semibold text-white">
              <FileCheck2 className="h-4 w-4 text-violet-400" />
              Certificate Chain Hierarchy
            </h3>
            {primaryProbe && (
              <span
                className={`rounded-full px-2.5 py-0.5 text-xs font-medium ${
                  primaryProbe.trusted
                    ? 'bg-emerald-500/15 text-emerald-300'
                    : 'bg-rose-500/15 text-rose-300'
                }`}
              >
                {primaryProbe.trusted
                  ? `Verified (${primaryProbe.chain_analysis.verified_path_count} path)`
                  : 'Untrusted'}
              </span>
            )}
          </div>

          {primaryProbe?.chain_analysis?.links?.length ? (
            <div className="space-y-2">
              {[...primaryProbe.chain_analysis.links].reverse().map((link, idx, arr) => (
                <React.Fragment key={link.cert_sha256}>
                  <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
                    <div className="flex items-center justify-between gap-2">
                      <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase text-cyan-300">
                        {link.role}
                      </span>
                      <span className="font-mono text-[11px] text-slate-400">
                        {link.pub_key_alg}-{link.pub_key_bits} • {link.sig_alg}
                      </span>
                    </div>
                    <div className="mt-1.5 font-mono text-sm font-semibold text-white">{link.subject_cn}</div>
                    <div className="mt-0.5 text-xs text-slate-400">
                      Issued by {link.issuer_cn} • Expires {formatDate(link.not_after)}
                    </div>
                    <div className="mt-1.5 flex flex-wrap gap-3 font-mono text-[11px] text-slate-500">
                      <span>Cert: {shortHash(link.cert_sha256)}</span>
                      <span>SPKI: {shortHash(link.spki_sha256)}</span>
                    </div>
                  </div>
                  {idx < arr.length - 1 && (
                    <div className="flex justify-center text-slate-600">
                      <ArrowDown className="h-4 w-4" />
                    </div>
                  )}
                </React.Fragment>
              ))}
            </div>
          ) : (
            <p className="text-xs text-slate-500">No certificate chain observed.</p>
          )}

          {(primaryProbe?.chain_analysis?.issues || []).length > 0 && (
            <div className="rounded-lg border border-amber-500/30 bg-amber-950/20 p-3 text-xs text-amber-200 space-y-1">
              <div className="font-semibold">Chain Diagnostics</div>
              {primaryProbe?.chain_analysis.issues?.map((iss, i) => (
                <div key={i}>• {iss}</div>
              ))}
            </div>
          )}
        </div>

        {/* Certificate Transparency SCTs */}
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-white">
              Signed Certificate Timestamps (RFC 6962 SCTs)
            </h3>
            <span
              className={`rounded-full px-2.5 py-0.5 text-xs font-medium ${
                run.pqc_assessment.ct_status === "verified"
                  ? 'bg-emerald-500/15 text-emerald-300'
                  : 'bg-rose-500/15 text-rose-300'
              }`}
            >
              {run.pqc_assessment.ct_status || 'unverified'}
            </span>
          </div>

          {allSCTs.length === 0 ? (
            <p className="text-xs text-slate-500">No SCTs observed via X.509 extension, TLS extension, or OCSP stapling.</p>
          ) : (
            <div className="space-y-2.5">
              {allSCTs.map((s, i) => (
                <div key={i} className="rounded-lg border border-slate-800 bg-slate-950/70 p-3 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-slate-100">{s.log_name}</span>
                    <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[10px] text-cyan-300">
                      {s.source} · {s.verification || "unverified"} · list {s.log_list_version || "unknown"}
                    </span>
                  </div>
                  <div className="mt-1 flex flex-wrap gap-3 text-slate-400">
                    <span>Operator: <strong className="text-slate-200">{s.log_operator}</strong></span>
                    <span>Alg: <code className="text-slate-200">{s.signature_alg}</code></span>
                    <span>Timestamp: {formatDateTime(s.sct_timestamp)}</span>
                  </div>
                  <div className="mt-1 font-mono text-[10px] text-slate-500 truncate">
                    Leaf {s.cert_sha256} · Log {s.log_id_base64}
                  </div>
                </div>
              ))}
            </div>
          )}

          {/* Drift events triggered on this scan */}
          {(run.drift_events || []).length > 0 && (
            <div className="pt-2 space-y-2">
              <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                Drift & Rotation Signals on This Run
              </h4>
              {run.drift_events?.map((ev) => (
                <div key={ev.id} className="rounded-lg border border-slate-800 bg-slate-950/60 p-3 text-xs space-y-1">
                  <div className="flex items-center gap-2">
                    <SeverityBadge severity={ev.severity} />
                    <span className="font-mono text-cyan-300">{ev.event_type}</span>
                  </div>
                  <div className="font-medium text-slate-200">{ev.title}</div>
                  <div className="text-slate-400">{ev.description}</div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};

const MetaBox: React.FC<{ label: string; value: string; mono?: boolean }> = ({ label, value, mono }) => (
  <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-2.5">
    <div className="text-[10px] uppercase tracking-wider text-slate-500">{label}</div>
    <div className={`mt-1 truncate text-slate-100 ${mono ? 'font-mono font-semibold' : 'font-medium'}`}>
      {value}
    </div>
  </div>
);

const FindingsList: React.FC<{ findings: string[]; recommendations: string[] }> = ({
  findings,
  recommendations,
}) => (
  <div className="space-y-2.5 pt-1 text-xs">
    {findings?.length > 0 && (
      <div>
        <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">Observations</div>
        <ul className="mt-1 space-y-1 text-slate-300">
          {findings.map((f, i) => (
            <li key={i} className="flex gap-1.5">
              <span className="text-cyan-400">•</span>
              <span>{f}</span>
            </li>
          ))}
        </ul>
      </div>
    )}
    {recommendations?.length > 0 && (
      <div>
        <div className="text-[11px] font-semibold uppercase tracking-wider text-amber-400/90">
          Recommendations
        </div>
        <ul className="mt-1 space-y-1 text-slate-300">
          {recommendations.map((r, i) => (
            <li key={i} className="flex gap-1.5">
              <span className="text-amber-400">→</span>
              <span>{r}</span>
            </li>
          ))}
        </ul>
      </div>
    )}
  </div>
);
