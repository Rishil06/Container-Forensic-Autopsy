const BASE = import.meta.env.VITE_API_URL || ''

async function req(path, opts = {}) {
  const res = await fetch(BASE + path, opts)
  if (!res.ok) {
    let detail = res.statusText
    try { detail = (await res.json()).detail || detail } catch { /* not json */ }
    throw new Error(detail)
  }
  return res.json()
}
const qs = (o) => {
  const p = new URLSearchParams(Object.entries(o).filter(([, v]) => v !== '' && v != null && v !== false))
  return p.toString() ? '?' + p : ''
}

export const api = {
  overview: () => req('/api/overview'),
  containers: (status) => req('/api/containers' + qs({ status })),
  cases: () => req('/api/cases'),
  lookup: (q) => req('/api/lookup' + qs({ q })),
  evidence: (params) => req('/api/evidence' + qs(params)),
  evidenceOne: (id) => req(`/api/evidence/${id}`),
  verifyRecord: (id) => req(`/api/evidence/${id}/verify`, { method: 'POST' }),
  verifyCase: (id) => req(`/api/cases/${id}/verify`, { method: 'POST' }),
  reconstruction: (id) => req(`/api/cases/${id}/reconstruction`),
  reconstruct: (id) => req(`/api/cases/${id}/reconstruct`, { method: 'POST' }),
  reportUrl: (id) => `${BASE}/api/cases/${id}/report.pdf`,
}
