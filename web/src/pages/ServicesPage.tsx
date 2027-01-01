import { useCallback, useEffect, useState } from 'react';
import type { FormEvent } from 'react';
import { downloadBlob, request } from '../api/client';
import { PathTable } from '../components/PathTable';
import type { Coverage, Target } from '../types';

type Stage = {
  phase: string;
  actor: string;
  at: string;
  blockers: string[];
  reference: string;
  recovery_seconds?: number;
};
type Change = {
  id: string;
  controls: { max_error_bps: number; max_p95_percent: number };
  ticket: string;
  kind: string;
  expected_group?: string;
  owner: string;
  status: string;
  config: string;
  rollback: string;
  stages: Stage[];
  approved_by?: string;
  expires_at?: string;
  min_samples: number;
  recovery_seconds: number;
  window_start: string;
  window_end: string;
};
type Service = {
  id: string;
  name: string;
  revision: number;
  owner: string;
  environment: string;
  decision: string;
  policy: string;
  reasons: string[];
  coverage: Coverage;
  changes: Change[];
  criticality: string;
};
const url = '/api/v1/services';
const input =
  'block min-w-0 w-full mt-1 rounded-md bg-slate-950 border border-slate-700 px-3 py-2 text-sm text-slate-100';
const button =
  'rounded-md bg-cyan-300 px-3 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-200 disabled:opacity-50';
const panel = 'rounded-xl border border-slate-800 bg-slate-900 p-5 space-y-4';
const next: Record<string, string> = {
  deployment_pending: 'deploy',
  deployed: 'verify',
  planned: 'approve',
  approved: 'baseline',
  baselined: 'canary',
  rehearsed: 'rollback',
  rollback_required: 'rollback',
};
function Field({
  name,
  label,
  number = false,
  initial,
  optional = false,
}: {
  name: string;
  label: string;
  number?: boolean;
  initial?: number | string;
  optional?: boolean;
}) {
  return (
    <label className="text-xs text-slate-300">
      {label}
      <input
        className={input}
        type={number ? 'number' : 'text'}
        min={number ? 0 : undefined}
        step={number ? 'any' : undefined}
        name={name}
        defaultValue={initial}
        required={!optional}
      />
    </label>
  );
}

export function ServicesPage({ targets }: { targets: Target[] }) {
  const [items, setItems] = useState<Service[]>([]);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const reload = useCallback(async () => {
    try {
      setItems(await request<Service[]>(url));
      setError('');
    } catch (e) {
      setError(String(e));
    }
  }, []);
  useEffect(() => {
    void reload();
    const timer = setInterval(reload, 60000);
    return () => clearInterval(timer);
  }, [reload]);
  async function submit(e: FormEvent<HTMLFormElement>, service?: Service, change?: Change) {
    e.preventDefault();
    const form = e.currentTarget;
    const fd = new FormData(form);
    const num = (key: string) => Number(fd.get(key));
    let path = url;
    let payload: object = {};
    if (!service) {
      const paths = fd.getAll('paths').map((value, i) => {
        const [target_id, transport] = String(value).split('/');
        return { id: 'path-' + (i + 1), target_id, transport, profile: 'default' };
      });
      const { name, owner, business_owner, criticality, environment } = Object.fromEntries(fd);
      payload = {
        name,
        owner,
        business_owner,
        criticality,
        environment,
        paths,
        data_lifetime_days: num('days'),
      };
    } else if (!change) {
      path += '/' + service.id + '/changes';
      const { owner, ticket, kind, config, rollback } = Object.fromEntries(fd);
      payload = {
        owner,
        ticket,
        kind,
        config,
        rollback,
        component: fd.get('component') || undefined,
        expected: fd.get('expected') || undefined,
        rehearsal_id: fd.get('rehearsal') || undefined,
        expected_group: kind === 'hybrid_kex' ? fd.get('expected_group') : undefined,
        min_samples: num('samples'),
        recovery_seconds: num('limit'),
        window_start: new Date(String(fd.get('start'))).toISOString(),
        window_end: new Date(String(fd.get('end'))).toISOString(),
      };
    } else {
      const step = next[change.status];
      path += '/' + service.id + '/changes/' + change.id + '/' + step;
      if (step === 'deploy') payload = { reference: fd.get('deployment') };
      else if (step !== 'approve') {
        const health = Object.fromEntries(
          service.coverage.paths.map((p, i) => [
            p.id,
            {
              samples: num('n' + i),
              failures: num('f' + i),
              p95_ms: num('p' + i),
              transaction_ok: fd.has('ok' + i),
            },
          ]),
        );
        payload = { reference: fd.get('reference'), health, recovery_seconds: num('recovery') };
      }
    }
    setBusy(true);
    setError('');
    try {
      await request(path, {
        method: 'POST',
        headers: service ? { 'If-Match': String(service.revision) } : {},
        body: JSON.stringify(payload),
      });
      form.reset();
      await reload();
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="space-y-5">
      <div className="flex items-center justify-between">
        <h1 className="text-xl font-semibold">Services &amp; rehearsals</h1>
        <button className="text-sm text-cyan-300" onClick={reload}>
          Refresh evidence
        </button>
      </div>
      <p className="text-sm text-slate-400">
        A service tracks its required paths even when observations are missing. Deployments and recovery are
        performed by your operator. CipherMolt records the results.
      </p>
      {error && (
        <div role="alert" className="sticky top-20 z-10 rounded bg-rose-950 p-3 text-rose-200">
          {error}
        </div>
      )}
      <details className={panel} open={items.length === 0}>
        <summary className="cursor-pointer font-semibold">Register a service</summary>
        <form onSubmit={(e) => void submit(e)} className="space-y-4">
          <div className="grid gap-3 sm:grid-cols-3">
            <Field name="name" label="Service name" />
            <Field name="owner" label="Technical owner" />
            <Field name="business_owner" label="Business owner" />
            <Field name="environment" label="Environment" initial="staging" />
            <Field name="days" label="Confidentiality period in days" number />
            <label className="text-xs">
              Criticality
              <select className={input} name="criticality">
                {['critical', 'high', 'medium', 'low'].map((x) => (
                  <option key={x}>{x}</option>
                ))}
              </select>
            </label>
          </div>
          <fieldset className="grid gap-2 text-sm">
            <legend className="mb-2 text-slate-400">Required endpoint paths · default scanner client</legend>
            {!targets.length && <p>Add an endpoint first.</p>}
            {targets.map((t) => {
              const transports =
                t.protocol === 'tls'
                  ? [...(t.enable_tcp ? ['tcp_tls'] : []), ...(t.enable_quic ? ['quic_http3'] : [])]
                  : t.protocol === 'ssh'
                    ? ['ssh']
                    : ['starttls_' + t.protocol];
              return transports.map((tr) => (
                <label key={t.id + tr}>
                  <input type="checkbox" name="paths" value={t.id + '/' + tr} /> {t.hostname}:{t.port} · {tr}{' '}
                  {t.mtls_profile_id ? '· mTLS' : ''}
                </label>
              ));
            })}
          </fieldset>
          <button disabled={busy || !targets.length} className={button}>
            Save service
          </button>
        </form>
      </details>
      {items.map((s) => (
        <section className={panel} key={s.id}>
          <div className="flex flex-wrap justify-between gap-3">
            <div>
              <h2 className="text-lg font-semibold">
                {s.name} · {s.decision}
              </h2>
              <p className="text-xs text-slate-400">
                {s.owner} · {s.environment} · {s.criticality} · {s.policy} · revision {s.revision}
              </p>
            </div>
            <button
              className="text-sm text-cyan-300"
              onClick={() =>
                downloadBlob(
                  new Blob([JSON.stringify(s, null, 2)], { type: 'application/json' }),
                  s.id + '.json',
                )
              }
            >
              Export service evidence
            </button>
          </div>
          <PathTable coverage={s.coverage} />
          {s.reasons.map((reason) => (
            <p key={reason} className="text-sm text-amber-300">
              {reason}
            </p>
          ))}
          <details>
            <summary className="cursor-pointer text-sm text-cyan-300">
              {/^(prod|production)$/i.test(s.environment.trim())
                ? 'Plan a production change'
                : 'Plan a staging rehearsal'}
            </summary>
            <form className="mt-3 grid gap-3 sm:grid-cols-3" onSubmit={(e) => void submit(e, s)}>
              <Field name="ticket" label="Change ticket" />
              <Field name="owner" label="Change owner" initial={s.owner} />
              <label className="text-xs">
                Change type
                <select className={input} name="kind">
                  <option value="hybrid_kex">Hybrid key exchange</option>
                  <option value="certificate_renewal">Certificate renewal</option>
                  <option value="key_rotation">Key rotation</option>
                  <option value="emergency_replacement">Emergency replacement</option>
                  <option value="ca_migration">CA migration</option>
                  <option value="signing_migration">Handshake signature change</option>
                  <option value="algorithm_retirement">Retire a negotiated group</option>
                  <option value="library_upgrade">Library upgrade</option>
                </select>
              </label>
              <Field name="expected_group" label="Approved hybrid group" initial="X25519MLKEM768" optional />
              <Field name="component" label="Library name or retiring group" optional />
              <Field name="expected" label="New issuer, signature, group or library version" optional />
              {/^(prod|production)$/i.test(s.environment.trim()) && (
                <Field name="rehearsal" label="Verified staging change ID" />
              )}
              <Field name="config" label="Canary configuration reference" />
              <Field name="rollback" label="Recovery configuration reference" />
              <Field name="samples" label="Minimum samples per path" number initial={1000} />
              {['start', 'end'].map((key) => (
                <label key={key} className="text-xs">
                  Window {key} (local time)
                  <input type="datetime-local" className={input} name={key} required />
                </label>
              ))}
              <Field name="limit" label="Recovery limit in seconds" number initial={900} />
              <button className={button} disabled={busy}>
                Submit for approval
              </button>
            </form>
          </details>
          {s.changes.map((ch) => {
            const step = next[ch.status];
            return (
              <article className="space-y-3 border-t border-slate-700 pt-4 text-sm" key={ch.id}>
                <h3 className="font-semibold">
                  {ch.ticket} · {ch.kind} {ch.expected_group} · {ch.status.replaceAll('_', ' ')}
                </h3>
                <p>
                  {ch.owner} · Canary {ch.config} · Restore {ch.rollback} · {ch.min_samples} samples per path
                  · Recover in {ch.recovery_seconds}s
                </p>
                <p className="text-xs text-slate-400">
                  {new Date(ch.window_start).toLocaleString()} – {new Date(ch.window_end).toLocaleString()} ·{' '}
                  {ch.approved_by || 'Separate admin approval required'}{' '}
                  {ch.expires_at && ' · Evidence expires ' + new Date(ch.expires_at).toLocaleString()}
                </p>
                <p className="break-all text-xs text-slate-400">Change ID {ch.id}</p>
                {ch.stages.map((st) => (
                  <div key={st.phase}>
                    <p>
                      {st.phase} · {st.actor} · {st.reference} · {st.blockers.length ? 'Failed' : 'Passed'}{' '}
                      {st.recovery_seconds ? '· ' + st.recovery_seconds + 's' : ''}
                    </p>
                    {st.blockers.map((reason, i) => (
                      <p key={i} className="text-rose-300">
                        {reason}
                      </p>
                    ))}
                  </div>
                ))}
                {step && (
                  <form key={step} className="space-y-3" onSubmit={(e) => void submit(e, s, ch)}>
                    {step === 'deploy' && (
                      <Field name="deployment" label="Completed production deployment reference" />
                    )}
                    {step !== 'approve' && step !== 'deploy' && (
                      <>
                        <p className="text-xs text-slate-300">
                          Run fresh scans for every path after the last stage. Attach operator measurements.
                          Limits are +{ch.controls?.max_error_bps / 100} percentage points for handshake
                          failures and +{ch.controls?.max_p95_percent}% for p95.
                        </p>
                        <Field name="reference" label="Measurement report reference" />
                        {s.coverage.paths.map((p, i) => (
                          <fieldset className="grid items-end gap-3 sm:grid-cols-4" key={p.id}>
                            <legend className="mb-2">
                              {p.id} · {p.transport}
                            </legend>
                            <Field name={'n' + i} label="Samples" number />
                            <Field name={'f' + i} label="Handshake failures" number />
                            <Field name={'p' + i} label="p95 in ms" number />
                            <label>
                              <input type="checkbox" name={'ok' + i} /> Transaction passed
                            </label>
                          </fieldset>
                        ))}
                        {step === 'rollback' && (
                          <Field name="recovery" label="Seconds to restored service" number />
                        )}
                      </>
                    )}
                    <button disabled={busy} className={button}>
                      {step === 'approve'
                        ? 'Approve plan and recovery'
                        : step === 'deploy'
                          ? 'Record completed rollout'
                          : step === 'verify'
                            ? 'Verify production evidence'
                            : 'Record ' + step}
                    </button>
                  </form>
                )}
              </article>
            );
          })}
        </section>
      ))}
    </div>
  );
}
