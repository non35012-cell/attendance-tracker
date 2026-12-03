import type { Language } from './i18n'

export type User = { id: string; username: string; full_name: string; role: 'student' | 'admin'; group_name: string }
export type Session = { id: string; full_name?: string; username?: string; group_name?: string; check_in_at: string; check_out_at: string | null; duration_seconds: number; incomplete: boolean }

const apiBase = import.meta.env.VITE_API_BASE ?? '/api/v1'

function csrfToken() {
  return document.cookie.split('; ').find((cookie) => cookie.startsWith('attendance_csrf='))?.split('=').slice(1).join('=') ?? ''
}

export async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  const headers = new Headers(options.headers)
  if (options.body && !headers.has('Content-Type')) headers.set('Content-Type', 'application/json')
  if (options.method && !['GET', 'HEAD', 'OPTIONS'].includes(options.method.toUpperCase())) headers.set('X-CSRF-Token', decodeURIComponent(csrfToken()))
  const response = await fetch(`${apiBase}${path}`, { ...options, headers, credentials: 'include' })
  if (!response.ok) {
    const body = await response.json().catch(() => ({})) as { error?: string }
    throw new Error(body.error ?? `Request failed (${response.status})`)
  }
  if (response.status === 204) return undefined as T
  return response.json() as Promise<T>
}

export async function downloadCSV(path: string, filename: string): Promise<void> {
  const response = await fetch(`${apiBase}${path}`, { credentials: 'include' })
  if (!response.ok) {
    const body = await response.json().catch(() => ({})) as { error?: string }
    throw new Error(body.error ?? `Download failed (${response.status})`)
  }
  const url = URL.createObjectURL(await response.blob())
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  document.body.append(link)
  link.click()
  link.remove()
  window.setTimeout(() => URL.revokeObjectURL(url), 1000)
}

export const fmtTime = (value?: string | null, locale = 'en-US') => value ? new Intl.DateTimeFormat(locale, { timeZone: 'Asia/Almaty', hour: '2-digit', minute: '2-digit' }).format(new Date(value)) : '—'
export const fmtDate = (value?: string | null, locale = 'en-US') => value ? new Intl.DateTimeFormat(locale, { timeZone: 'Asia/Almaty', dateStyle: 'medium' }).format(new Date(value)) : '—'
export const fmtDuration = (seconds: number, language: Language = 'en') => {
  const hours = Math.floor(seconds / 3600)
  const minutes = Math.floor((seconds % 3600) / 60)
  if (language === 'ru') return `${hours} ч ${minutes} мин`
  if (language === 'kk') return `${hours} сағ ${minutes} мин`
  return `${hours}h ${minutes}m`
}
