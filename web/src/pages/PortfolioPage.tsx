import { useCallback, useEffect, useState } from 'react';
import type { FormEvent } from 'react';
import { request, downloadBlob } from '../api/client';

type Finding = {
  path: string;
  rule: string;
  result: string;
  state: string;
  owner: string;
  ticket?: string;
  overdue: boolean;
  reason: string;
};
type Service = {
  id: string;
  revision: number;
  name: string;
  environment: string;
  policy: string;
  owner: string;
  controls: {
    version: number;
    groups: string[];
    exercises: string[];
    max_age_minutes: number;
    max_error_bps: number;
    max_p95_percent: number;
    max_recovery_seconds: number;
    min_samples: number;
    lead_days: number;
  };
  evaluation: { findings: Finding[] };
  exceptions?: {
    id: string;
    ticket: string;
    rule: string;
    path: string;
    owner: string;
    reason: string;
    mitigation: string;
    approved_by?: string;
    revoked_by?: string;
    expires: string;
    policy: string;
  }[];
  changes: { id: string; ticket: string; kind: string }[];
};
type Impact = { service_id: string; name: string; environment: string; owner: string };
type Portfolio = {
  at: string;
  totals: Record<string, number>;
  services: Service[];
  dependencies: Record<string, Impact[]>;
  priorities: (Impact & {
    score: number;
    urgent: boolean;
    levels: Record<string, number>;
    factors: Record<string, number>;
  })[];
};
const card = 'space-y-4 rounded-xl border border-slate-800 bg-slate-900 p-5';
const field =
  'block mt-1 w-full rounded-md bg-slate-950 border border-slate-700 px-3 py-2 text-sm text-slate-100';
const button =
  'rounded-md bg-cyan-300 px-3 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-200 disabled:opacity-50';
const link = 'cursor-pointer text-sm text-cyan-300 hover:underline';
const levels = ['', 'Discovered', 'Governed', 'Prepared', 'Rehearsed', 'Demonstrated'];
const limits = {
  max_age_minutes: 'Evidence age in minutes',
  min_samples: 'Minimum samples',
  max_error_bps: 'Error increase in basis points',
  max_p95_percent: 'p95 increase in %',
  max_recovery_seconds: 'Recovery limit in seconds',
  lead_days: 'Migration lead time in days',
};
function save(name: string, obj: unknown) {
  downloadBlob(new Blob([JSON.stringify(obj, null, 2)], { type: 'application/json' }), name + '.json');
}

export function PortfolioPage() {
  const [data, setData] = useState<Portfolio>();
  const [selected, setSelected] = useState('');
  const [error, setError] = useState('');
  const [filter, setFilter] = useState('');
  const [busy, setBusy] = useState(false);
  const load = useCallback(async () => {
    try {
      const d = await request<Portfolio>('/api/v1/portfolio');
      setData(d);
      setError('');
    } catch (err) {
      setError(String(err));
    }
  }, []);
  useEffect(() => {
    void load();
  }, [load]);
  const s =
    data?.services.find((x) => x.id === selected) ??
    data?.services.find((x) => x.id === data.priorities[0]?.service_id);
  const path = '/api/v1/services/' + s?.id + '/';
  async function submit(action: string, payload?: unknown) {
    if (!s) return;
    setBusy(true);
    setError('');
    try {
      if (action === 'history') {
        save(s.name + '-decisions', await request(path + action));
        return;
      }
      await request(path + action, {
        method: 'POST',
        headers: { 'If-Match': String(s.revision) },
        body: JSON.stringify(payload),
      });
      await load();
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  }
  function govern(e: FormEvent<HTMLFormElement>, f: Finding) {
    e.preventDefault();
    const { action, ticket, owner, deadline, reason, mitigation, change_id } = Object.fromEntries(
      new FormData(e.currentTarget),
    );
    const common = { ticket, owner, path: f.path, rule: f.rule };
    const time = new Date(String(deadline)).toISOString();
    if (action === 'exception') void submit('exceptions', { ...common, expires: time, reason, mitigation });
    else void submit('tasks', { ...common, due: time, status: action, change_id: change_id || undefined });
  }
  function policy(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!s) return;
    const fd = new FormData(e.currentTarget);
    const list = (key: string) =>
      String(fd.get(key))
        .split(',')
        .map((x) => x.trim())
        .filter(Boolean);
    void submit('policy', {
      version: s.controls.version + 1,
      groups: list('groups'),
      exercises: list('exercises'),
      ...Object.fromEntries(Object.keys(limits).map((k) => [k, Number(fd.get(k))])),
    });
  }
  const t = data?.totals;
  return (
    <div className="space-y-5">
      <header className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold">Migration governance</h1>
          <p className="text-xs text-slate-400">
            {data ? 'Snapshot · ' + new Date(data.at).toLocaleString() : 'Loading snapshot'}
          </p>
        </div>
        <div className="flex gap-4">
          <button className={link} onClick={load}>
            Refresh
          </button>
          <button
            className={button}
            disabled={!data || !!error}
            onClick={() => save('CipherMolt-portfolio', data)}
          >
            Export portfolio
          </button>
        </div>
      </header>
      {error && (
        <p role="alert" className="sticky top-16 z-10 rounded bg-rose-950 p-3 text-rose-200">
          {error}
        </p>
      )}
      {t && (
        <section className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
          {[
            [
              'Observed paths',
              t.observed + ' / ' + t.required,
              t.unknown + ' unknown · ' + t.mixed + ' mixed',
            ],
            [
              'Hybrid paths',
              t.hybrid + ' / ' + t.required,
              t.critical_owned + ' of ' + t.critical + ' critical services owned',
            ],
            ['Open findings', t.open, t.overdue + ' overdue · ' + t.exceptions + ' excepted'],
            [
              'Verified production',
              t.demonstrated + ' / ' + t.production_required,
              t.recovery_samples
                ? 'Median staging recovery ' + t.median_recovery_seconds + 's'
                : 'No current recovery sample',
            ],
          ].map(([label, value, detail]) => (
            <div className={card} key={label}>
              <p className="text-xs uppercase tracking-wide text-slate-400">{label}</p>
              <p className="text-2xl font-semibold">{value}</p>
              <p className="text-xs text-slate-400">{detail}</p>
            </div>
          ))}
        </section>
      )}
      {!s && data && <p>Register a service in Services &amp; rehearsals to begin measuring coverage.</p>}
      {s && data && (
        <>
          <section className={card}>
            <h2 className="font-semibold">Service priorities</h2>
            <p className="text-xs text-slate-400">
              Trust failures and missing critical evidence take priority. Select a service to review its
              rules. Levels apply to each exercise separately.
            </p>
            {data.priorities.map((p) => (
              <button
                type="button"
                key={p.service_id}
                onClick={() => setSelected(p.service_id)}
                aria-pressed={p.service_id === s.id}
                className={
                  'block w-full rounded-lg border p-3 text-left text-sm ' +
                  (p.service_id === s.id ? 'border-cyan-600 bg-cyan-950/40' : 'border-slate-800')
                }
              >
                <div className="flex justify-between gap-4">
                  <strong>
                    {p.name} · {p.environment}
                  </strong>
                  <span className={p.urgent ? 'text-rose-300' : 'text-cyan-300'}>
                    {p.urgent ? 'Urgent · ' : ''}
                    {p.score}/100
                  </span>
                </div>
                <div className="my-2 flex flex-wrap gap-2">
                  {Object.entries(p.levels).map(([k, l]) => (
                    <span key={k} className="rounded bg-slate-800 px-2 py-1 text-xs">
                      {k.replaceAll('_', ' ')} · L{l} {levels[l]}
                    </span>
                  ))}
                </div>
                <span className="text-xs text-slate-400">
                  {Object.entries(p.factors)
                    .map(([k, n]) => k.replaceAll('_', ' ') + ' ' + n)
                    .join(' · ')}
                </span>
              </button>
            ))}
          </section>
          <section key={s.id + s.revision} className={card}>
            <div className="flex flex-wrap justify-between gap-3">
              <div>
                <h2 className="font-semibold">
                  {s.name} · {s.environment}
                </h2>
                <p className="text-xs text-slate-400">
                  {s.policy} · revision {s.revision} · {s.controls.max_age_minutes} min freshness
                </p>
              </div>
              <button className={link} onClick={() => submit('history')}>
                Export decision history
              </button>
            </div>
            {s.evaluation.findings.map((f) => (
              <details key={f.path + '/' + f.rule} className="border-t border-slate-800 pt-3 text-sm">
                <summary className="cursor-pointer">
                  <span
                    className={
                      f.result === 'FAIL'
                        ? 'text-rose-300'
                        : f.result === 'UNKNOWN'
                          ? 'text-amber-300'
                          : 'text-slate-300'
                    }
                  >
                    {f.result}
                  </span>{' '}
                  · {f.path} · {f.rule} · {f.state.replaceAll('_', ' ')} {f.ticket}{' '}
                  {f.overdue ? '· overdue' : ''}
                </summary>
                <p className="my-3 text-xs text-slate-400">
                  {f.reason} · {f.owner}
                </p>
                {['FAIL', 'UNKNOWN'].includes(f.result) && (
                  <form className="grid gap-3 text-xs sm:grid-cols-3" onSubmit={(e) => govern(e, f)}>
                    <label>
                      Action
                      <select name="action" className={field}>
                        <option value="assigned">Assign</option>
                        <option value="planned">Plan</option>
                        <option value="blocked">Block</option>
                        {['tls13', 'group', 'lifetime'].includes(f.rule) && (
                          <option value="exception">Request exception</option>
                        )}
                      </select>
                    </label>
                    <label>
                      Owner
                      <input name="owner" className={field} required defaultValue={f.owner} />
                    </label>
                    <label>
                      Ticket
                      <input name="ticket" className={field} required defaultValue={f.ticket} />
                    </label>
                    <label>
                      Due or expiry (local)
                      <input className={field} type="datetime-local" name="deadline" required />
                    </label>
                    <label>
                      Exception reason
                      <input name="reason" className={field} />
                    </label>
                    <label>
                      Compensating control
                      <input name="mitigation" className={field} />
                    </label>
                    <label>
                      Link change
                      <select name="change_id" className={field}>
                        <option value="">None</option>
                        {s.changes.map((c) => (
                          <option key={c.id} value={c.id}>
                            {c.ticket} · {c.kind}
                          </option>
                        ))}
                      </select>
                    </label>
                    <button className={button} disabled={busy}>
                      Save decision
                    </button>
                  </form>
                )}
              </details>
            ))}
            {s.exceptions?.map((x) => (
              <div className="space-y-2 border-t border-slate-700 pt-3 text-sm" key={x.id}>
                <p>
                  {x.ticket} · {x.rule} · {x.path} · {x.owner} ·{' '}
                  {x.revoked_by
                    ? 'Revoked'
                    : x.policy !== s.policy
                      ? 'Superseded'
                      : Date.parse(x.expires) <= Date.now()
                        ? 'Expired'
                        : x.approved_by
                          ? 'Approved'
                          : 'Pending'}{' '}
                  · {new Date(x.expires).toLocaleString()}
                </p>
                <p className="text-slate-400">
                  {x.reason} · {x.mitigation}
                </p>
                {!x.revoked_by && x.policy === s.policy && Date.parse(x.expires) > Date.now() && (
                  <div className="flex gap-4">
                    {!x.approved_by && (
                      <button
                        className={link}
                        disabled={busy}
                        onClick={() => submit('exceptions/' + x.id + '/approve')}
                      >
                        Approve exception
                      </button>
                    )}
                    <button
                      className={link}
                      disabled={busy}
                      onClick={() => submit('exceptions/' + x.id + '/revoke')}
                    >
                      Revoke
                    </button>
                  </div>
                )}
              </div>
            ))}
            <details>
              <summary className={link}>Edit service policy</summary>
              <p className="my-3 text-xs text-amber-300">
                A new version supersedes existing approvals and exceptions. Only administrators can publish.
              </p>
              <form className="grid gap-3 text-xs sm:grid-cols-2" onSubmit={policy}>
                <label>
                  Approved groups, comma separated
                  <input
                    className={field}
                    name="groups"
                    defaultValue={s.controls.groups.join(', ')}
                    required
                  />
                </label>
                <label>
                  Required exercise IDs, comma separated
                  <input
                    className={field}
                    name="exercises"
                    defaultValue={s.controls.exercises.join(', ')}
                    required
                  />
                </label>
                {Object.entries(limits).map(([k, label]) => (
                  <label key={k}>
                    {label}
                    <input
                      type="number"
                      className={field}
                      min={0}
                      name={k}
                      defaultValue={s.controls[k as keyof typeof limits]}
                      required
                    />
                  </label>
                ))}
                <button className={button} disabled={busy}>
                  Publish version {s.controls.version + 1}
                </button>
              </form>
            </details>
          </section>
          <section className={card}>
            <h2 className="font-semibold">Dependency impact</h2>
            <input
              className={field}
              aria-label="Filter dependencies"
              placeholder="Filter by issuer, algorithm, library or target"
              value={filter}
              onChange={(e) => setFilter(e.target.value)}
            />
            {Object.entries(data.dependencies)
              .filter(([k]) => k.toLowerCase().includes(filter.toLowerCase()))
              .sort((a, b) => b[1].length - a[1].length)
              .slice(0, 50)
              .map(([k, uses]) => (
                <details key={k} className="break-all text-sm">
                  <summary className="cursor-pointer">
                    {k} · {uses.length} affected
                  </summary>
                  {uses.map((u) => (
                    <p key={u.service_id} className="ml-4 text-slate-400">
                      {u.name} · {u.environment} · {u.owner}
                    </p>
                  ))}
                </details>
              ))}
            <p className="text-xs text-slate-400">
              Showing up to 50 matches. Export for the full dependency list.
            </p>
          </section>
        </>
      )}
    </div>
  );
}
