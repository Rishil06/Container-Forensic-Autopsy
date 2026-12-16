import React from 'react'
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { api } from '../services/api'
import { fmtClock, useAsync } from '../services/hooks'
import { Badge, Empty, ErrorNote, Loading, PageHead } from '../components/ui'

function Stat({ label, value, tone }) {
  return (
    <div className="px-5 py-4 border-r border-rule last:border-r-0">
      <div className={`text-3xl font-normal tracking-tight tabular-nums ${tone || ''}`}>{value}</div>
      <div className="text-xs text-muted mt-1">{label}</div>
    </div>
  )
}

export default function Overview({ go, openCase }) {
  const { data, error, loading, reload } = useAsync(api.overview, [], { interval: 5000 })
  if (loading) return <Loading what="overview" />
  if (error) return <ErrorNote message={error} onRetry={reload} />
  const chart = Object.entries(data.evidence_by_type).map(([type, count]) => ({ type, count }))
  const ig = data.integrity
  return (
    <>
      <PageHead title="Overview" sub="Live counts from the evidence database. Nothing on this page is hard-coded.">
        <button onClick={reload} className="text-sm underline text-steel">Refresh</button>
      </PageHead>
      <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 bg-panel border border-rule rounded-lg mb-6">
        <Stat label="Containers monitored" value={data.containers_total} />
        <Stat label="Active containers" value={data.containers_active} />
        <Stat label="Terminated containers" value={data.containers_terminated} />
        <Stat label="Forensic cases" value={data.cases_total} />
        <Stat label="Evidence records" value={data.evidence_total} />
        <Stat label="Suspicious events" value={data.suspicious_events} tone={data.suspicious_events ? 'text-bad' : ''} />
      </div>
      {data.evidence_total === 0 ? (
        <Empty title="No evidence has been collected yet">
          Start Falco, the backend and the agent, then run <span className="mono">simulations/run_attack.sh</span>.
          Evidence will appear here as it is captured.
        </Empty>
      ) : (
        <div className="grid lg:grid-cols-3 gap-6">
          <section className="lg:col-span-2 bg-panel border border-rule rounded-lg p-5">
            <h2 className="font-semibold mb-3">Evidence by artifact type</h2>
            <div className="h-64">
              <ResponsiveContainer>
                <BarChart data={chart}>
                  <CartesianGrid stroke="#E8E8E6" vertical={false} />
                  <XAxis dataKey="type" tick={{ fontSize: 12 }} />
                  <YAxis allowDecimals={false} tick={{ fontSize: 12 }} />
                  <Tooltip />
                  <Bar dataKey="count" fill="#3556B5" />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </section>
          <section className="bg-panel border border-rule rounded-lg p-5">
            <h2 className="font-semibold mb-3">Integrity status</h2>
            <ul className="text-sm space-y-1.5">
              {['VERIFIED', 'UNVERIFIED', 'TAMPERED', 'MISSING'].map((k) => (
                <li key={k} className="flex justify-between"><span>{k.charAt(0) + k.slice(1).toLowerCase()}</span><span className="tabular-nums">{ig[k] || 0}</span></li>
              ))}
            </ul>
            <p className="text-xs text-muted mt-3">Forensic gaps recorded: {data.forensic_gaps}. Open a case and press “Verify integrity” to re-hash its evidence.</p>
          </section>
          <section className="lg:col-span-3 bg-panel border border-rule rounded-lg">
            <h2 className="font-semibold p-4 pb-2">Latest suspicious events</h2>
            {data.recent_suspicious.length === 0 ? <p className="text-sm text-muted px-4 pb-4">None flagged.</p> : (
              <table className="w-full"><thead><tr><th>Time (UTC)</th><th>Type</th><th>Event</th><th>Case</th></tr></thead><tbody>
                {data.recent_suspicious.map((e) => (
                  <tr key={e.evidence_id}><td className="mono whitespace-nowrap">{fmtClock(e.event_time)}</td><td><Badge tone="steel">{e.artifact_type}</Badge></td>
                    <td>{e.summary}</td><td><button className="underline text-steel mono whitespace-nowrap" onClick={() => openCase(e.case_id)}>{e.case_id}</button></td></tr>
                ))}
              </tbody></table>
            )}
          </section>
        </div>
      )}
    </>
  )
}
