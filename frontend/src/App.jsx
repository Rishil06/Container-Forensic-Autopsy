import React, { useState } from 'react'
import { api } from './services/api'
import Overview from './pages/Overview'
import Containers from './pages/Containers'
import Evidence from './pages/Evidence'
import Timeline from './pages/Timeline'
import Lineage from './pages/Lineage'
import Reports from './pages/Reports'

const NAV = [['overview', 'Overview'], ['containers', 'Containers'], ['evidence', 'Evidence'], ['timeline', 'Attack timeline'], ['lineage', 'Lineage'], ['reports', 'Reports']]

export default function App() {
  const [page, setPage] = useState('overview')
  const [caseId, setCaseId] = useState('')
  const [q, setQ] = useState('')
  const [msg, setMsg] = useState('')

  const openCase = (id, to = 'timeline') => { setCaseId(id); setPage(to) }
  const search = async (e) => {
    e.preventDefault()
    setMsg('')
    try { const r = await api.lookup(q.trim()); openCase(r.case_id) } catch (err) { setMsg(err.message) }
  }
  const view = {
    overview: <Overview go={setPage} openCase={openCase} />,
    containers: <Containers openCase={openCase} />,
    evidence: <Evidence caseId={caseId} />,
    timeline: <Timeline caseId={caseId} go={setPage} />,
    lineage: <Lineage caseId={caseId} go={setPage} />,
    reports: <Reports caseId={caseId} go={setPage} />,
  }[page]

  return (
    <div className="min-h-full flex flex-col md:flex-row">
      <aside className="md:w-64 shrink-0 bg-panel border-b md:border-b-0 md:border-r border-rule p-6 md:min-h-screen">
        <p className="font-semibold text-lg leading-tight tracking-tight">Container<br />forensic autopsy</p>
        <form onSubmit={search} className="mt-5">
          <label htmlFor="q" className="text-xs text-muted">Investigate a container</label>
          <input id="q" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Container ID, name or case number"
            className="mt-1.5 w-full px-3 py-2 text-sm text-ink bg-ground border border-rule rounded-lg placeholder:text-muted/70 focus:border-ink outline-none" />
          <button className="mt-2 w-full text-sm bg-ink text-white font-medium py-2 rounded-lg hover:bg-steel">Open investigation</button>
          {msg && <p className="text-xs text-bad mt-2" role="alert">{msg}</p>}
        </form>
        {caseId && <p className="mt-5 text-xs text-muted">Current case<br /><span className="mono text-ink break-all">{caseId}</span></p>}
        <nav className="mt-8" aria-label="Sections">
          <ul className="space-y-0.5">
            {NAV.map(([k, l]) => (
              <li key={k}><button onClick={() => setPage(k)} aria-current={page === k ? 'page' : undefined}
                className={`w-full text-left text-sm px-3 py-2 rounded-lg ${page === k ? 'bg-ink/5 text-ink font-semibold' : 'text-muted hover:text-ink hover:bg-ink/[0.03]'}`}>{l}</button></li>
            ))}
          </ul>
        </nav>
      </aside>
      <main className="flex-1 p-5 md:p-10 min-w-0">{view}</main>
    </div>
  )
}
