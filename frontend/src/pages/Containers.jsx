import React, { useState } from 'react'
import { api } from '../services/api'
import { fmtTime, shortId, useAsync } from '../services/hooks'
import { Badge, Empty, ErrorNote, Loading, PageHead } from '../components/ui'

const FILTERS = [['', 'All'], ['active', 'Active'], ['terminated', 'Terminated']]

export default function Containers({ openCase }) {
  const [f, setF] = useState('')
  const [q, setQ] = useState('')
  const { data, error, loading, reload } = useAsync(() => api.containers(f), [f], { interval: 5000 })
  const needle = q.trim().toLowerCase()
  const rows = (data || [])
    .filter((c) => !needle || [c.name, c.container_id, c.case_id, c.image_ref, c.status, c.created_at, c.deleted_at ? 'deleted' : '']
      .join(' ').toLowerCase().includes(needle))
    .sort((a, b) => (b.created_at || '').localeCompare(a.created_at || ''))
  return (
    <>
      <PageHead title="Container monitoring" sub="Every container the agent has seen. Metadata is kept after the container is deleted.">
        <div className="flex border border-rule rounded-lg overflow-hidden" role="group" aria-label="Filter containers">
          {FILTERS.map(([v, l]) => (
            <button key={l} onClick={() => setF(v)} aria-pressed={f === v}
              className={`text-sm px-3 py-1.5 ${f === v ? 'bg-ink text-white' : 'bg-panel'}`}>{l}</button>
          ))}
        </div>
      </PageHead>
      <div className="flex flex-wrap items-center gap-3 mb-4">
        <input value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search cases"
          placeholder="Search by case ID, container ID, name, image, status or date (e.g. 2026-11-22)"
          className="flex-1 min-w-[260px] px-3 py-2 text-sm bg-panel border border-rule rounded-lg placeholder:text-muted/70 focus:border-ink outline-none" />
        <span className="text-xs text-muted whitespace-nowrap">
          {data ? `Showing ${rows.length} of ${data.length}` : ''} · live, updates every 5 s
        </span>
      </div>
      {loading ? <Loading what="containers" /> : error ? <ErrorNote message={error} onRetry={reload} /> :
        data.length === 0 ? <Empty title="No containers recorded">Start the agent, then launch a container. It appears here within a second.</Empty> :
        rows.length === 0 ? <Empty title="No case matches your search">Try part of a case ID, a date such as 2026-11-22, or clear the search box.</Empty> : (
          <div className="bg-panel border border-rule rounded-lg overflow-auto">
            <table className="w-full min-w-[980px]">
              <thead><tr><th>Container</th><th>Image</th><th>Status</th><th>Created (UTC)</th><th>Runtime activity</th><th>Investigation</th></tr></thead>
              <tbody>
                {rows.map((c) => (
                  <tr key={c.container_id} className="hover:bg-ink/5 cursor-pointer" onClick={() => openCase(c.case_id)}>
                    <td><div className="font-semibold">{c.name}</div><div className="mono text-muted">{shortId(c.container_id)}</div></td>
                    <td className="mono">{c.image_ref}</td>
                    <td>{c.deleted_at ? <Badge tone="bad" title={`Deleted ${c.deleted_at}`}>Deleted</Badge> :
                      <Badge tone={c.status === 'running' ? 'ok' : 'muted'}>{c.status}</Badge>}</td>
                    <td className="mono whitespace-nowrap">{fmtTime(c.created_at)}</td>
                    <td className="text-sm">{c.process_events} processes, {c.network_events} network, {c.file_events} files
                      {c.suspicious_events > 0 && <div className="text-bad text-xs">{c.suspicious_events} suspicious</div>}</td>
                    <td><div className="mono">{c.case_id}</div>
                      <div className="text-xs text-muted">{c.last_reconstructed_at ? 'Reconstructed' : 'Not reconstructed yet'} · {c.evidence_count} records</div></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
    </>
  )
}
