import React, { useState } from 'react'
import { api } from '../services/api'
import { fmtClock, fmtTime, shortId, useAsync } from '../services/hooks'
import { Badge, ErrorNote, IntegrityBadge, Loading, NeedCase, PageHead, sevTone } from '../components/ui'

const CAT = { process: '#3556B5', network: '#6B5BC4', file: '#A8741A', lifecycle: '#71717A', config: '#71717A', gap: '#C0453A', infra: '#71717A' }
const CATS = ['all', 'process', 'network', 'file', 'lifecycle', 'config', 'gap']

function Row({ t, hot }) {
  const [open, setOpen] = useState(false)
  const [full, setFull] = useState(null)
  const toggle = async () => {
    setOpen(!open)
    if (!full) try { setFull(await api.evidenceOne(t.evidence_id)) } catch (e) { setFull({ error: e.message }) }
  }
  return (
    <li className={`relative pl-28 pr-3 py-2 ${hot ? 'bg-tag/15' : ''}`}>
      <span className="absolute left-0 top-2.5 w-24 text-right mono text-muted">{fmtClock(t.time)}</span>
      <span className="absolute left-[104px] top-0 bottom-0 w-px bg-rule" aria-hidden />
      <span className="absolute left-[100px] top-3.5 w-2.5 h-2.5 rounded-full border-2 border-panel" style={{ background: CAT[t.category] }} aria-hidden />
      <div className="flex items-start gap-3">
        <button onClick={toggle} className="text-left flex-1 min-w-0" aria-expanded={open}>
          <div className="flex flex-wrap items-center gap-2">
            <Badge tone={t.suspicious ? 'bad' : 'muted'}>{t.type}</Badge>
            {t.tags.filter((x) => !['TMP_WRITE'].includes(x)).map((x) => <Badge key={x} tone="warn">{x.toLowerCase().replace(/_/g, ' ')}</Badge>)}
            {t.integrity !== 'VERIFIED' && <IntegrityBadge status={t.integrity} />}
          </div>
          <p className="text-sm mt-1 break-words">{t.summary}</p>
        </button>
        <div className="text-right shrink-0 text-xs text-muted">
          <div>{t.source}</div>
          <div className="mono" title={`SHA-256 ${t.sha256}`}>#{t.seq} {t.sha256.slice(0, 8)}</div>
        </div>
      </div>
      {open && (
        <pre className="mono bg-ink text-white/90 p-3 mt-2 rounded-lg overflow-auto max-h-72">
          {!full ? 'Loading…' : full.error ? full.error : JSON.stringify({ evidence_id: full.evidence_id, event_time: full.event_time, acquired_at: full.acquired_at, source: full.source, location: full.location, sha256: full.sha256, payload: full.payload }, null, 2)}
        </pre>
      )}
    </li>
  )
}

export default function Timeline({ caseId, go }) {
  const [cat, setCat] = useState('all')
  const [onlySusp, setOnlySusp] = useState(false)
  const [hot, setHot] = useState(new Set())
  const { data, error, loading, reload } = useAsync(() => (caseId ? api.reconstruction(caseId) : Promise.resolve(null)), [caseId])
  if (!caseId) return <><PageHead title="Attack timeline" /><NeedCase go={go} /></>
  if (loading) return <Loading what="reconstruction" />
  if (error) return <ErrorNote message={error} onRetry={reload} />
  const rows = data.timeline.filter((t) => (cat === 'all' || t.category === cat) && (!onlySusp || t.suspicious))
  return (
    <>
      <PageHead title="Attack timeline" sub={`Case ${data.case.case_id} · container ${data.container.name} (${shortId(data.container.container_id)})`}>
        {data.container_deleted ? <Badge tone="bad">Container deleted {fmtTime(data.container.deleted_at)}</Badge> : <Badge tone="ok">Container not deleted</Badge>}
      </PageHead>
      <p className="text-sm bg-panel border border-rule rounded-lg px-3 py-2 mb-5">
        Source of this reconstruction: <b>{data.data_source}</b>. {data.note}
      </p>

      <section className="mb-6">
        <h2 className="font-semibold mb-2">Findings ({data.findings.length})</h2>
        {data.findings.length === 0 ? <p className="text-sm text-muted">No findings.</p> : (
          <ul className="border border-rule rounded-lg bg-panel divide-y divide-rule">
            {data.findings.map((f) => (
              <li key={f.finding_id}>
                <button className="w-full text-left px-3 py-2 hover:bg-ink/5" onClick={() => setHot(new Set(f.supporting_evidence))}>
                  <div className="flex flex-wrap gap-2 items-center">
                    <Badge tone={sevTone[f.severity]}>{f.severity}</Badge>
                    <Badge tone={f.kind === 'OBSERVED' ? 'ok' : 'warn'} title={f.kind === 'OBSERVED' ? 'Present in preserved evidence' : 'Analytical conclusion: verify'}>{f.kind === 'OBSERVED' ? 'Observed fact' : 'Inferred'}</Badge>
                    <span className="font-semibold text-sm">{f.title}</span>
                    {f.technique && <span className="text-xs text-muted">{f.technique}</span>}
                  </div>
                  <p className="text-sm mt-1">{f.description}</p>
                  <p className="text-xs text-muted mt-1">{f.supporting_evidence.length} supporting record(s) — select to highlight them in the timeline below</p>
                </button>
              </li>
            ))}
          </ul>
        )}
      </section>

      <div className="flex flex-wrap items-center gap-3 mb-2">
        <h2 className="font-semibold mr-2">Chronology ({rows.length} of {data.timeline.length})</h2>
        <div className="flex border border-rule rounded-lg overflow-hidden" role="group" aria-label="Filter by category">
          {CATS.map((c) => <button key={c} aria-pressed={cat === c} onClick={() => setCat(c)} className={`text-xs px-2.5 py-1.5 ${cat === c ? 'bg-ink text-white' : 'bg-panel'}`}>{c}</button>)}
        </div>
        <label className="text-sm flex gap-1.5 items-center"><input type="checkbox" checked={onlySusp} onChange={(e) => setOnlySusp(e.target.checked)} />Suspicious only</label>
        {hot.size > 0 && <button className="text-sm underline text-steel" onClick={() => setHot(new Set())}>Clear highlight</button>}
      </div>
      <ul className="bg-panel border border-rule rounded-lg divide-y divide-rule/60">
        {rows.map((t) => <Row key={t.evidence_id} t={t} hot={hot.has(t.evidence_id)} />)}
      </ul>

      <section className="mt-6">
        <h2 className="font-semibold mb-2">Missing evidence and collection gaps ({data.missing_evidence.length})</h2>
        {data.missing_evidence.length === 0 ? <p className="text-sm text-muted">None recorded or inferred.</p> : (
          <ul className="text-sm space-y-1.5">
            {data.missing_evidence.map((m, i) => (
              <li key={i} className="border-l-2 border-tag pl-3"><Badge tone={m.source === 'recorded' ? 'bad' : 'muted'}>{m.source === 'recorded' ? 'Recorded gap' : 'Inferred gap'}</Badge> <b>{m.artifact_type}</b> — {m.description}</li>
            ))}
          </ul>
        )}
      </section>
    </>
  )
}
