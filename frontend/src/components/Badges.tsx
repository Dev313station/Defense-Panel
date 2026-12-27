import type { Severity } from '../types'
import { SEVERITY_CLASS, SEVERITY_LABEL } from '../lib/format'

export function SeverityBadge({ severity, className = '' }: { severity: Severity; className?: string }) {
  return (
    <span className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-xs font-semibold ${SEVERITY_CLASS[severity] ?? SEVERITY_CLASS.info} ${className}`}>
      {SEVERITY_LABEL[severity] ?? severity}
    </span>
  )
}

export function StateBadge({ state }: { state: 'ok' | 'degraded' | 'down' }) {
  const map = {
    ok: { c: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40', t: 'يعمل' },
    degraded: { c: 'bg-amber-500/15 text-amber-200 border-amber-500/40', t: 'متدهور' },
    down: { c: 'bg-rose-500/15 text-rose-300 border-rose-500/40', t: 'متوقف' },
  } as const
  const s = map[state] ?? map.down
  return <span className={`inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-xs font-semibold ${s.c}`}>● {s.t}</span>
}

export function CheckBadge({ status }: { status: 'ok' | 'warn' | 'fail' }) {
  const map = {
    ok: { c: 'text-emerald-300 border-emerald-500/40 bg-emerald-500/10', t: 'سليم' },
    warn: { c: 'text-amber-200 border-amber-500/40 bg-amber-500/10', t: 'تحذير' },
    fail: { c: 'text-rose-300 border-rose-500/40 bg-rose-500/10', t: 'فشل' },
  } as const
  const s = map[status]
  return <span className={`inline-flex items-center rounded-full border px-2 py-0.5 text-xs font-semibold ${s.c}`}>{s.t}</span>
}
