import React from 'react'

const TONES = {
  ok: 'bg-ok/10 text-ok border-ok/30', bad: 'bg-bad/10 text-bad border-bad/30', warn: 'bg-warn/10 text-warn border-warn/30',
  steel: 'bg-steel/10 text-steel border-steel/30', muted: 'bg-ink/5 text-muted border-rule', net: 'bg-net/10 text-net border-net/30',
}

export function Badge({ tone = 'muted', children, title }) {
  return <span title={title} className={`inline-block text-xs px-2 py-0.5 border rounded-full ${TONES[tone]}`}>{children}</span>
}

export const integrityTone = { VERIFIED: 'ok', TAMPERED: 'bad', MISSING: 'bad', UNVERIFIED: 'muted' }
export const sevTone = { high: 'bad', medium: 'warn', low: 'steel', info: 'muted' }

export function IntegrityBadge({ status }) {
  return <Badge tone={integrityTone[status] || 'muted'}>{status === 'UNVERIFIED' ? 'Not yet verified' : status.charAt(0) + status.slice(1).toLowerCase()}</Badge>
}

export function Hash({ value, n = 16 }) {
  if (!value) return <span className="text-muted">-</span>
  return <span className="mono" title={value}>{value.slice(0, n)}…</span>
}

export function PageHead({ title, sub, children }) {
  return (
    <div className="flex items-end justify-between gap-4 mb-7">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">{title}</h1>
        {sub && <p className="text-sm text-muted mt-0.5 max-w-2xl">{sub}</p>}
      </div>
      <div className="flex gap-2 items-center">{children}</div>
    </div>
  )
}

export function Btn({ children, onClick, disabled, tone = 'default', href, ...rest }) {
  const cls = `text-sm px-3.5 py-1.5 border rounded-lg transition-colors disabled:opacity-50 ${
    tone === 'primary' ? 'bg-ink text-white border-ink hover:bg-steel' : 'bg-panel border-rule hover:border-ink'}`
  if (href) return <a href={href} className={cls + ' inline-block'} {...rest}>{children}</a>
  return <button onClick={onClick} disabled={disabled} className={cls} {...rest}>{children}</button>
}

export function Loading({ what = 'data' }) {
  return <p className="text-sm text-muted py-8" role="status">Loading {what}…</p>
}

export function ErrorNote({ message, onRetry }) {
  return (
    <div className="border border-bad/40 bg-bad/5 text-sm p-3 rounded-lg" role="alert">
      <p className="font-semibold text-bad">Could not load this view</p>
      <p className="mt-1">{message}. Check that the backend is running on port 8000 (scripts/start_backend.sh).</p>
      {onRetry && <button onClick={onRetry} className="underline mt-2">Try again</button>}
    </div>
  )
}

export function Empty({ title, children }) {
  return (
    <div className="border border-dashed border-rule bg-panel p-8 text-center rounded-lg">
      <p className="font-semibold">{title}</p>
      <div className="text-sm text-muted mt-1 max-w-xl mx-auto">{children}</div>
    </div>
  )
}

export function NeedCase({ go }) {
  return (
    <Empty title="Choose a case to investigate">
      Enter a container ID, container name or case number in the search box on the left, or pick a container in{' '}
      <button className="underline text-steel" onClick={() => go('containers')}>Containers</button>.
      Deleted containers work too: their evidence is already preserved.
    </Empty>
  )
}
