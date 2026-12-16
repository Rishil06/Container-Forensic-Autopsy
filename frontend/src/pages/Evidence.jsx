import React, { useState } from 'react'
import { api } from '../services/api'
import { fmtTime, shortId, useAsync } from '../services/hooks'
import { Badge, Btn, Empty, ErrorNote, Hash, IntegrityBadge, Loading, PageHead } from '../components/ui'

const TYPES = ['', 'LIFECYCLE', 'CONFIG', 'PROCESS', 'NETWORK', 'FILE', 'FILE_CONTENT', 'GAP']

export default function Evidence({ caseId }) {
  const [type, setType] = useState('')
  const [onlyCase, setOnlyCase] = useState(!!caseId)
  const [susp, setSusp] = useState(false)
  const [report, setReport] = useState(null)
  const [busy, setBusy] = useState(false)
  const [rowMsg, setRowMsg] = useState({})
  const params = { case_id: onlyCase ? caseId : '', type, suspicious: susp ? 'true' : '', limit: 300 }
  const { data, error, loading, reload } = useAsync(() => api.evidence(params), [type, onlyCase, susp, caseId])

  const verifyCase = async () => {
    setBusy(true)
    try { setReport(await api.verifyCase(caseId)); reload() } catch (e) { setReport({ error: e.message }) } finally { setBusy(false) }
  }
  const verifyOne = async (id) => {
    try {
      const r = await api.verifyRecord(id)
      setRowMsg((m) => ({ ...m, [id]: r.status === 'VERIFIED' ? 'Hash matches' : r.reasons.join('; ') }))
      reload()
    } catch (e) { setRowMsg((m) => ({ ...m, [id]: e.message })) }
  }

  return (
    <>
      <PageHead title="Evidence repository" sub="Each record is stored outside the container with its SHA-256 hash. Verify re-reads the stored object and compares hashes.">
        {caseId && <Btn tone="primary" onClick={verifyCase} disabled={busy}>{busy ? 'Verifying…' : 'Verify integrity of this case'}</Btn>}
      </PageHead>
      {report && (report.error ? <ErrorNote message={report.error} /> : (
        <div className={`border p-3 mb-4 rounded-lg text-sm ${report.result === 'PASS' ? 'border-ok/40 bg-ok/5' : 'border-bad/40 bg-bad/5'}`} role="status">
          <p className="font-semibold">{report.result === 'PASS' ? 'Integrity check passed' : 'Integrity check failed'}</p>
          <p>{report.counts.VERIFIED} verified, {report.counts.TAMPERED} tampered, {report.counts.MISSING} missing. Hash chain {report.chain_ok ? 'intact' : 'BROKEN'}; chain head {report.head_ok ? 'matches' : 'DOES NOT match'} the case record.</p>
          {report.problems.map((p, i) => <p key={i} className="text-bad">• {p}</p>)}
        </div>
      ))}
      <div className="flex flex-wrap items-center gap-4 mb-3 text-sm">
        <label className="flex items-center gap-2">Artifact
          <select value={type} onChange={(e) => setType(e.target.value)} className="border border-rule bg-panel px-2 py-1 rounded-lg">
            {TYPES.map((t) => <option key={t} value={t}>{t || 'All types'}</option>)}
          </select>
        </label>
        <label className="flex items-center gap-2"><input type="checkbox" checked={susp} onChange={(e) => setSusp(e.target.checked)} /> Suspicious only</label>
        {caseId && <label className="flex items-center gap-2"><input type="checkbox" checked={onlyCase} onChange={(e) => setOnlyCase(e.target.checked)} /> Only case {caseId}</label>}
        {data && <span className="text-muted">{data.items.length} shown of {data.total}</span>}
      </div>
      {loading ? <Loading what="evidence" /> : error ? <ErrorNote message={error} onRetry={reload} /> :
        data.items.length === 0 ? <Empty title="No evidence matches">Change the filters, or start collecting evidence.</Empty> : (
          <div className="bg-panel border border-rule rounded-lg overflow-auto max-h-[70vh]">
            <table className="w-full min-w-[1100px]">
              <thead><tr><th>Evidence ID</th><th>Container</th><th>Category</th><th>Event time (UTC)</th><th>Source</th><th>SHA-256</th><th>Integrity</th><th></th></tr></thead>
              <tbody>
                {data.items.map((e) => (
                  <tr key={e.evidence_id}>
                    <td className="mono" title={e.evidence_id}>{shortId(e.evidence_id, 8)}</td>
                    <td className="mono">{shortId(e.container_id)}</td>
                    <td><Badge tone={e.suspicious ? 'bad' : 'steel'}>{e.artifact_type}</Badge><div className="text-xs text-muted mt-1 max-w-md truncate" title={e.summary}>{e.summary}</div></td>
                    <td className="mono whitespace-nowrap">{fmtTime(e.event_time)}</td>
                    <td>{e.source}</td>
                    <td><Hash value={e.sha256} /></td>
                    <td><IntegrityBadge status={e.integrity_status} />{rowMsg[e.evidence_id] && <div className="text-xs text-muted mt-1">{rowMsg[e.evidence_id]}</div>}</td>
                    <td><button className="text-steel underline text-xs" onClick={() => verifyOne(e.evidence_id)}>Verify</button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
    </>
  )
}
