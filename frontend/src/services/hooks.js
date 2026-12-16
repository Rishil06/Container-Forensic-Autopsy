import { useCallback, useEffect, useState } from 'react'

export function useAsync(fn, deps = [], { interval = 0 } = {}) {
  const [state, set] = useState({ data: null, error: null, loading: true })
  const run = useCallback((silent = false) => {
    if (!silent) set((s) => ({ ...s, loading: true, error: null }))
    return fn().then(
      (data) => set({ data, error: null, loading: false }),
      (error) => { if (!silent) set({ data: null, error: error.message, loading: false }) },
    )
  }, deps) // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => { run() }, [run])
  // optional live refresh: silent (no "Loading" flash), paused while the browser tab is hidden
  useEffect(() => {
    if (!interval) return undefined
    const t = setInterval(() => { if (!document.hidden) run(true) }, interval)
    return () => clearInterval(t)
  }, [run, interval])
  return { ...state, reload: () => run() }
}

export const shortId = (s, n = 12) => (s ? s.slice(0, n) : '-')
export const fmtTime = (t) => (t ? t.replace('T', ' ').replace('Z', '') : '-')
export const fmtClock = (t) => (t ? t.slice(11, 23) : '-')
