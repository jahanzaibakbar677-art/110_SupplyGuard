export type Meta = { page: number; page_size: number; total: number }
export type Row = Record<string, any>
export type Session = { token: string; username: string; role: string }

// Session storage keeps the token for this tab only.
const KEY = 'supplyguard.session'
export const session = {
  read(): Session | null {
    try { return JSON.parse(sessionStorage.getItem(KEY) ?? 'null') } catch { return null }
  },
  write(value: Session | null) {
    try {
      if (value) sessionStorage.setItem(KEY, JSON.stringify(value))
      else sessionStorage.removeItem(KEY)
    } catch { /* storage unavailable: the session lasts until reload */ }
  },
}

export class ApiError extends Error {
  constructor(public status: number, message: string) { super(message) }
}

export async function request<T = any>(path: string, method = 'GET', body?: unknown): Promise<{ data: T; meta?: Meta }> {
  const token = session.read()?.token
  const response = await fetch(`/api${path}`, {
    method,
    headers: {
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(method === 'GET' ? {} : { 'Content-Type': 'application/json' }),
    },
    body: method === 'GET' ? undefined : JSON.stringify(body ?? {}),
  })
  const payload = await response.json().catch(() => null)
  if (!response.ok) {
    if (response.status === 401 && token) { session.write(null); location.reload() }
    const details = payload?.error?.details?.map((d: Row) => `${d.field}: ${d.message}`).join('; ')
    throw new ApiError(response.status, details || payload?.error?.message || `Request failed (${response.status})`)
  }
  return payload
}

export async function download(path: string, filename: string) {
  const response = await fetch(`/api${path}`, { headers: { Authorization: `Bearer ${session.read()?.token}` } })
  if (!response.ok) throw new ApiError(response.status, 'Download failed')
  const link = document.createElement('a')
  link.href = URL.createObjectURL(await response.blob())
  link.download = filename
  link.click()
  URL.revokeObjectURL(link.href)
}
