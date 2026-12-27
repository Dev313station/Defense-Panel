import type { Severity } from '../types'

export const SEVERITY_LABEL: Record<Severity, string> = {
  critical: 'حرج',
  high: 'عالي',
  medium: 'متوسط',
  low: 'منخفض',
  info: 'معلومات',
}

export const SEVERITY_ORDER: Severity[] = ['critical', 'high', 'medium', 'low', 'info']

export const SEVERITY_CLASS: Record<Severity, string> = {
  critical: 'bg-rose-500/15 text-rose-300 border-rose-500/40',
  high: 'bg-orange-500/15 text-orange-300 border-orange-500/40',
  medium: 'bg-amber-500/15 text-amber-200 border-amber-500/40',
  low: 'bg-sky-500/15 text-sky-300 border-sky-500/40',
  info: 'bg-slate-500/15 text-slate-300 border-slate-500/40',
}

export const SOURCE_LABEL: Record<string, string> = {
  falco: 'Falco',
  suricata: 'Suricata',
  crowdsec: 'CrowdSec',
  opensnitch: 'OpenSnitch',
  osquery: 'osquery',
  yara: 'YARA-X',
  aide: 'AIDE',
  updates: 'التحديثات',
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

export const FP_LABEL: Record<string, string> = {
  low: 'منخفض',
  medium: 'متوسط',
  high: 'مرتفع',
}

export function fmtTime(iso?: string | null): string {
  if (!iso) return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return d.toLocaleString('ar', { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' })
}

export function fmtRelative(iso?: string | null): string {
  if (!iso) return '—'
  const d = new Date(iso).getTime()
  if (Number.isNaN(d)) return iso
  const diff = Math.round((Date.now() - d) / 1000)
  if (diff < 60) return `قبل ${Math.max(diff, 0)} ثانية`
  if (diff < 3600) return `قبل ${Math.round(diff / 60)} دقيقة`
  if (diff < 86400) return `قبل ${Math.round(diff / 3600)} ساعة`
  return `قبل ${Math.round(diff / 86400)} يوم`
}

export function fmtDuration(seconds?: number | null): string {
  if (seconds === null || seconds === undefined || Number.isNaN(seconds)) return '—'
  const s = Math.max(0, Math.round(seconds))
  if (s < 60) return `${s} ثانية`
  if (s < 3600) return `${Math.floor(s / 60)} دقيقة`
  if (s < 86400) return `${Math.floor(s / 3600)} ساعة`
  return `${Math.floor(s / 86400)} يوم`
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
