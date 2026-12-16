import React, { useMemo, useState } from 'react'
import { api } from '../services/api'
import { useAsync } from '../services/hooks'
import { Badge, ErrorNote, Loading, NeedCase, PageHead, sevTone } from '../components/ui'

const COLW = 220, NW = 196, NH = 58, GAP = 14, TOP = 34

export default function Lineage({ caseId, go }) {
  const { data, error, loading, reload } = useAsync(() => (caseId ? api.reconstruction(caseId) : Promise.resolve(null)), [caseId])
  const [sel, setSel] = useState(null)
  const layout = useMemo(() => {
    if (!data) return null
    const g = data.lineage, pos = {}, counts = {}
    g.nodes.forEach((n) => { const r = counts[n.layer] = (counts[n.layer] ?? -1) + 1; pos[n.id] = { x: n.layer * COLW + 8, y: TOP + r * (NH + GAP) } })
    const rows = Math.max(...Object.values(counts)) + 1
    return { g, pos, h: TOP + rows * (NH + GAP) + 6, w: g.layers.length * COLW }
  }, [data])
  if (!caseId) return <><PageHead title="Container lineage" /><NeedCase go={go} /></>
  if (loading) return <Loading what="lineage" />
  if (error) return <ErrorNote message={error} onRetry={reload} />
  const { g, pos, h, w } = layout
  const colour = (n) => (n.type === 'attack' ? (n.severity === 'high' ? '#C0453A' : '#A8741A') : n.type === 'process' ? '#3556B5' : n.type === 'network' ? '#6B5BC4' : '#18181B')
  const picked = g.nodes.find((n) => n.id === sel)
  return (
    <>
      <PageHead title="Container lineage" sub="Registry → image → container → process → network → attack, built only from preserved evidence. Missing provenance is shown as unavailable, never guessed." />
      <div className="bg-panel border border-rule rounded-lg overflow-auto">
        <svg width={w} height={h} role="img" aria-label="Lineage graph" className="block">
          {g.layers.map((l, i) => <text key={l} x={i * COLW + 10} y={18} fontSize="13" fontWeight="600" fill="#71717A">{l}</text>)}
          {g.layers.map((l, i) => i > 0 && <line key={'c' + l} x1={i * COLW} x2={i * COLW} y1={6} y2={h} stroke="#E8E8E6" strokeDasharray="2 4" />)}
          {g.edges.map((e, i) => {
            const a = pos[e.from], b = pos[e.to]
            if (!a || !b) return null
            const x1 = a.x + NW, y1 = a.y + NH / 2, x2 = b.x, y2 = b.y + NH / 2, mx = (x1 + x2) / 2
            const on = sel && (e.from === sel || e.to === sel)
            return <path key={i} d={`M${x1},${y1} C${mx},${y1} ${mx},${y2} ${x2},${y2}`} fill="none" stroke={on ? '#18181B' : '#A1A1AA'} strokeWidth={on ? 2 : 1.2} />
          })}
          {g.nodes.map((n) => {
            const p = pos[n.id]
            const dashed = n.type === 'registry' && !n.available
            return (
              <g key={n.id} transform={`translate(${p.x},${p.y})`} onClick={() => setSel(n.id)} className="cursor-pointer" tabIndex={0}
                onKeyDown={(ev) => ev.key === 'Enter' && setSel(n.id)} role="button" aria-label={`${n.type}: ${n.label}`}>
                <rect width={NW} height={NH} rx="2" fill={sel === n.id ? '#FBF5E1' : '#fff'} stroke={colour(n)} strokeWidth={sel === n.id ? 2.2 : 1.3} strokeDasharray={dashed ? '4 3' : undefined} />
                <rect width="4" height={NH} fill={colour(n)} />
                <text x="12" y="22" fontSize="12.5" fontWeight="600" fill="#18181B">{n.label.length > 26 ? n.label.slice(0, 25) + '…' : n.label}</text>
                <text x="12" y="41" fontSize="10.5" fill="#71717A">{(n.sub || '').length > 32 ? n.sub.slice(0, 31) + '…' : n.sub}</text>
              </g>
            )
          })}
        </svg>
      </div>
      <div className="mt-4 bg-panel border border-rule rounded-lg p-5 text-sm min-h-[5rem]" aria-live="polite">
        {!picked ? <p className="text-muted">Select a node to see its details.</p> : (
          <>
            <div className="flex gap-2 items-center mb-1"><Badge tone="steel">{picked.type}</Badge>{picked.severity && <Badge tone={sevTone[picked.severity]}>{picked.severity}</Badge>}{picked.kind && <Badge tone={picked.kind === 'OBSERVED' ? 'ok' : 'warn'}>{picked.kind}</Badge>}</div>
            <p className="font-semibold">{picked.label}</p><p className="text-muted break-all">{picked.sub}</p>
            {picked.tags?.length > 0 && <p className="mt-1">Tags: {picked.tags.join(', ')}</p>}
            {picked.evidence_id && <p className="mono mt-1">Evidence {picked.evidence_id}</p>}
          </>
        )}
      </div>
      <p className="text-xs text-muted mt-2">Showing processes that are part of a finding (plus their ancestors). The full process tree is in the API response (<span className="mono">process_tree</span>).</p>
    </>
  )
}
