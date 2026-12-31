import type { Coverage } from '../types';

export function PathTable({ coverage: c }: { coverage: Coverage }) {
  return (
    <>
      <div className="flex flex-wrap gap-x-5 gap-y-2 text-sm tabular-nums text-slate-300">
        <strong className="text-white">
          Observed {c.observed}/{c.required}
        </strong>
        <strong className="text-cyan-300">
          Hybrid {c.hybrid}/{c.required}
        </strong>
        <span>Pure PQ {c.pure}</span>
        <span>Classical {c.classical}</span>
        <span>Mixed {c.mixed}</span>
        <span>Unknown {c.unknown}</span>
        <span className={c.untrusted ? 'text-rose-300' : ''}>Trust failures {c.untrusted}</span>
      </div>
      <div className="overflow-x-auto">
        <table className="w-full text-left text-xs text-slate-300">
          <thead className="text-slate-400">
            <tr>
              {['Path / client', 'Key exchange', 'Trust', 'CT / validity', 'Evidence expires'].map((h) => (
                <th className="py-2 pr-4" key={h}>
                  {h}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {(c.paths || []).map((p) => (
              <tr key={p.id} className="border-t border-slate-800">
                <td className="py-3 pr-3">
                  <strong>{p.id}</strong> · {p.profile} {p.client_version} · {p.transport} {p.remote_ip}{' '}
                  {p.route} {p.region}
                  {p.fingerprints?.map((fp) => (
                    <div key={fp} title={fp} className="font-mono text-slate-400">
                      {fp.slice(0, 16)}…
                    </div>
                  ))}
                  {p.signatures?.map((sig) => (
                    <div key={sig.probe_id} className="mt-1 text-slate-400">
                      TLS {sig.server || 'unknown'} · {sig.method} ({sig.source}) · CA{' '}
                      {sig.issuer || 'unknown'} · {new Date(sig.at).toLocaleString()}
                    </div>
                  ))}
                  {p.reasons?.map((why, i) => (
                    <div className="text-amber-300" key={i}>
                      {why}
                    </div>
                  ))}
                </td>
                <td>{p.result}</td>
                <td className={p.trust === 'failed' ? 'text-rose-300' : ''}>{p.trust}</td>
                <td>
                  {p.ct} · {p.lifetime}
                </td>
                <td>
                  {!p.expires_at || p.expires_at.startsWith('0001')
                    ? 'No evidence'
                    : new Date(p.expires_at).toLocaleString()}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  );
}
