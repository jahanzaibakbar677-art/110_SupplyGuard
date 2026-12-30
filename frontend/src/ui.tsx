import { type FormEvent, type ReactNode, useCallback, useEffect, useState } from 'react'
import { type Meta, request } from './api'

export function useFetch<T = any>(path: string | null, refreshMs = 0) {
  const [state, setState] = useState<{ data?: T; meta?: Meta; error?: string; loading: boolean }>({ loading: true })
  const [version, setVersion] = useState(0)
  const reload = useCallback(() => setVersion((v) => v + 1), [])
  useEffect(() => { setState({ loading: true }) }, [path])
  useEffect(() => {
    if (!path) return
    let live = true
    request<T>(path).then(
      (r) => live && setState({ data: r.data, meta: r.meta, loading: false }),
      (e: Error) => live && setState({ error: e.message, loading: false }),
    )
    return () => { live = false }
  }, [path, version])
  useEffect(() => {
    if (!refreshMs) return
    const timer = setInterval(reload, refreshMs)
    return () => clearInterval(timer)
  }, [refreshMs, reload])
  return { ...state, reload }
}

export function State({ loading, error, empty, emptyText, children }:
  { loading: boolean; error?: string; empty?: boolean; emptyText?: string; children: ReactNode }) {
  if (loading) return <p className="muted" role="status">Loading…</p>
  if (error) return <p className="alert" role="alert">{error}</p>
  if (empty) return <p className="empty">{emptyText ?? 'Nothing here yet.'}</p>
  return <>{children}</>
}

const TONES: Record<string, string> = {
  PASS: 'good', succeeded: 'good', verified: 'good', resolved: 'good',
  FAIL: 'bad', failed: 'bad', CRITICAL: 'bad', HIGH: 'high',
  REVIEW_REQUIRED: 'warn', MEDIUM: 'warn', not_run: 'warn', unverified: 'warn', accepted: 'warn',
}

export function Badge({ value }: { value: string | null | undefined }) {
  const text = value ?? 'NOT_EVALUATED'
  return <span className={`badge ${TONES[text] ?? 'neutral'}`}>{text.replace(/_/g, ' ')}</span>
}

export function Table({ head, children, label }: { head: string[]; children: ReactNode; label: string }) {
  return (
    <div className="scroll" tabIndex={0} role="region" aria-label={label}>
      <table>
        <thead><tr>{head.map((h) => <th key={h} scope="col">{h}</th>)}</tr></thead>
        <tbody>{children}</tbody>
      </table>
    </div>
  )
}

export function Pager({ meta, onPage }: { meta?: Meta; onPage: (page: number) => void }) {
  if (!meta || meta.total <= meta.page_size) return null
  const pages = Math.ceil(meta.total / meta.page_size)
  return (
    <nav className="pager" aria-label="Pagination">
      <button disabled={meta.page <= 1} onClick={() => onPage(meta.page - 1)}>Previous</button>
      <span>Page {meta.page} of {pages} ({meta.total})</span>
      <button disabled={meta.page >= pages} onClick={() => onPage(meta.page + 1)}>Next</button>
    </nav>
  )
}

/** Runs an action, showing its error and disabling controls while it is in flight. */
export function useAction(after?: () => void) {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const run = async (action: () => Promise<unknown>) => {
    setBusy(true); setError('')
    try { await action(); after?.(); return true } catch (e) { setError((e as Error).message); return false }
    finally { setBusy(false) }
  }
  return { busy, error, run, alert: error ? <p className="alert" role="alert">{error}</p> : null }
}

export function values(event: FormEvent<HTMLFormElement>): Record<string, string> {
  event.preventDefault()
  return Object.fromEntries(new FormData(event.currentTarget)) as Record<string, string>
}

export function Field({ label, children }: { label: string; children: ReactNode }) {
  return <label className="field"><span>{label}</span>{children}</label>
}

export function Select({ label, value, options, onChange }:
  { label: string; value: string; options: string[]; onChange: (v: string) => void }) {
  return (
    <Field label={label}>
      <select value={value} onChange={(e) => onChange(e.target.value)}>
        <option value="">All</option>
        {options.map((o) => <option key={o} value={o}>{o}</option>)}
      </select>
    </Field>
  )
}

export const when = (value?: string | null) => (value ? new Date(value).toLocaleString() : '—')
