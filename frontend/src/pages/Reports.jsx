import React, { useState } from 'react'
import { api } from '../services/api'
import { fmtTime, shortId, useAsync } from '../services/hooks'
import { Badge, Btn, Empty, ErrorNote, Loading, NeedCase, PageHead, sevTone } from '../components/ui'

export default function Reports({ caseId, go }) {
  const { data, error, loading, reload } = useAsync(() => (caseId ? api.reconstruction(caseId) : Promise.resolve(null)), [caseId])
  const [ver, setVer] = useState(null)
  const [busy, setBusy] = useState(false)
  if (!caseId) return <><PageHead title="Investigation reports" /><NeedCase go={go} /></>
  if (loading) return <Loading what="report" />
  if (error) return <ErrorNote message={error} onRetry={reload} />
  const { container: c, image: img, stats, findings } = data
  const verify = async () => { setBusy(true); try { setVer(await api.verifyCase(caseId)) } catch (e) { setVer({ error: e.message }) } finally { setBusy(false) } }
  const rows = [['Container ID', c.container_id], ['Name', c.name], ['Status', c.deleted_at ? `deleted ${fmtTime(c.deleted_at)}` : c.status],
    ['Created / started', `${fmtTime(c.created_at)} / ${fmtTime(c.started_at)}`], ['Privileged', String(!!c.privileged)],
    ['Image', img?.name_tag || c.image_ref], ['Image ID', img?.image_id || 'unavailable'],
    ['Image digest', (img?.repo_digests || []).join(', ') || 'unavailable (not pulled from a registry)'], ['Registry', img?.registry || 'unavailable']]
  return (
    <>
      <PageHead title="Investigation report" sub={`Case ${caseId}`}>
        <Btn onClick={verify} disabled={busy}>{busy ? 'Verifying…' : 'Verify integrity'}</Btn>
        <Btn tone="primary" href={api.reportUrl(caseId)}>Download PDF report</Btn>
      </PageHead>
      <div className="grid lg:grid-cols-2 gap-6">
        <section className="bg-panel border border-rule rounded-lg p-5">
          <h2 className="font-semibold mb-2">Summary</h2>
          <p className="text-sm">{stats.evidence_total} evidence records preserved, {stats.suspicious_events} flagged suspicious, {findings.length} findings ({findings.filter((f) => f.severity === 'high').length} high severity).
            {data.container_deleted ? ' The container has been deleted; this report is built from preserved evidence only.' : ' The container has not been observed as deleted.'}</p>
          <div className="mt-3 flex flex-wrap gap-2">{Object.entries(stats.by_type).map(([k, v]) => <Badge key={k} tone="steel">{k} {v}</Badge>)}</div>
        </section>
        <section className="bg-panel border border-rule rounded-lg p-5" aria-live="polite">
          <h2 className="font-semibold mb-2">Evidence integrity</h2>
          {!ver ? <p className="text-sm text-muted">Not verified in this session. The PDF always runs a fresh verification.</p> : ver.error ? <ErrorNote message={ver.error} /> : (
            <>
              <p className={`font-semibold ${ver.result === 'PASS' ? 'text-ok' : 'text-bad'}`}>{ver.result === 'PASS' ? 'All evidence verified' : 'Integrity problems found'}</p>
              <p className="text-sm">{ver.counts.VERIFIED} verified · {ver.counts.TAMPERED} tampered · {ver.counts.MISSING} missing · chain {ver.chain_ok ? 'intact' : 'broken'}</p>
              {ver.problems.map((p, i) => <p key={i} className="text-sm text-bad">• {p}</p>)}
              <details className="mt-2 text-sm"><summary className="cursor-pointer text-steel">SHA-256 details ({ver.records.length} records)</summary>
                <div className="max-h-56 overflow-auto mt-2"><table className="w-full"><tbody>{ver.records.map((r) => (
                  <tr key={r.evidence_id}><td className="mono">{r.seq}</td><td>{r.artifact_type}</td><td className="mono break-all">{r.sha256}</td><td>{r.status}</td></tr>))}</tbody></table></div></details>
            </>
          )}
        </section>
        <section className="bg-panel border border-rule rounded-lg p-5">
          <h2 className="font-semibold mb-2">Container and image</h2>
          <table className="w-full"><tbody>{rows.map(([k, v]) => <tr key={k}><td className="text-muted w-40">{k}</td><td className="mono break-all">{v}</td></tr>)}</tbody></table>
        </section>
        <section className="bg-panel border border-rule rounded-lg p-5">
          <h2 className="font-semibold mb-2">Findings</h2>
          {findings.length === 0 ? <Empty title="No findings" /> : (
            <ul className="space-y-2 text-sm">{findings.map((f) => (
              <li key={f.finding_id}><Badge tone={sevTone[f.severity]}>{f.severity}</Badge> <Badge tone={f.kind === 'OBSERVED' ? 'ok' : 'warn'}>{f.kind.toLowerCase()}</Badge> {f.title}</li>))}</ul>
          )}
        </section>
      </div>
      <p className="text-xs text-muted mt-4">Container <span className="mono">{shortId(c.container_id)}</span> · generated {fmtTime(data.generated_at)} UTC</p>
    </>
  )
}
