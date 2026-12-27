import type { Severity } from '../types'
import { FP_KEYS, SEVERITY_KEYS, SOURCE_KEYS, locale, t } from '../i18n'

export const SEVERITY_ORDER: Severity[] = ['critical', 'high', 'medium', 'low', 'info']

export const SEVERITY_CLASS: Record<Severity, string> = {
  critical: 'bg-rose-500/15 text-rose-300 border-rose-500/40',
  high: 'bg-orange-500/15 text-orange-300 border-orange-500/40',
  medium: 'bg-amber-500/15 text-amber-200 border-amber-500/40',
  low: 'bg-sky-500/15 text-sky-300 border-sky-500/40',
  info: 'bg-slate-500/15 text-slate-300 border-slate-500/40',
}

export function severityLabel(severity: string): string {
  return t(SEVERITY_KEYS[severity] ?? severity)
}

export function sourceLabel(name: string): string {
  return t(SOURCE_KEYS[name] ?? name)
}

export function sourceEntries(): [string, string][] {
  return Object.keys(SOURCE_KEYS).map((k) => [k, sourceLabel(k)])
}

export function fpLabel(fp: string): string {
  return t(FP_KEYS[fp] ?? fp)
}

export const SOURCE_ICON: Record<string, string> = {
  falco: '🛡️',
  suricata: '🌐',
  crowdsec: '🚫',
  opensnitch: '🔌',
  osquery: '🔎',
  yara: '🧬',
  aide: '📁',
  updates: '⬆️',
}

export function fmtTime(iso?: string | null): string {
  if (!iso) return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return d.toLocaleString(locale(), { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' })
}

export function fmtRelative(iso?: string | null): string {
  if (!iso) return '—'
  const d = new Date(iso).getTime()
  if (Number.isNaN(d)) return iso
  const diff = Math.round((Date.now() - d) / 1000)
  if (diff < 60) return t('قبل {n} ثانية', { n: Math.max(diff, 0) })
  if (diff < 3600) return t('قبل {n} دقيقة', { n: Math.round(diff / 60) })
  if (diff < 86400) return t('قبل {n} ساعة', { n: Math.round(diff / 3600) })
  return t('قبل {n} يوم', { n: Math.round(diff / 86400) })
}

export function fmtDuration(seconds?: number | null): string {
  if (seconds === null || seconds === undefined || Number.isNaN(seconds)) return '—'
  const s = Math.max(0, Math.round(seconds))
  if (s < 60) return t('{n} ثانية', { n: s })
  if (s < 3600) return t('{n} دقيقة', { n: Math.floor(s / 60) })
  if (s < 86400) return t('{n} ساعة', { n: Math.floor(s / 3600) })
  return t('{n} يوم', { n: Math.floor(s / 86400) })
}

export function fmtBytes(bytes?: number | null): string {
  if (bytes === null || bytes === undefined || Number.isNaN(bytes)) return '—'
  const units = ['B', 'KB', 'MB', 'GB']
  let v = Math.max(0, bytes)
  let i = 0
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024
    i += 1
  }
  return `${v.toFixed(i === 0 ? 0 : 1)} ${units[i]}`
}

export function prettyJson(v: unknown): string {
  try {
    return JSON.stringify(v, null, 2)
  } catch {
    return String(v)
  }
}
