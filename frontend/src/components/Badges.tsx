import type { Severity } from '../types'
import { SEVERITY_CLASS, severityLabel } from '../lib/format'
import { useT } from '../i18n'

export function SeverityBadge({ severity, className = '' }: { severity: Severity; className?: string }) {
  useT()
  return (
    <span className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-xs font-semibold ${SEVERITY_CLASS[severity] ?? SEVERITY_CLASS.info} ${className}`}>
      {severityLabel(severity) ?? severity}
    </span>
  )
}

export function StateBadge({ state }: { state: 'ok' | 'degraded' | 'down' }) {
  const { t } = useT()
  const map = {
    ok: { c: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40', k: 'يعمل' },
    degraded: { c: 'bg-amber-500/15 text-amber-200 border-amber-500/40', k: 'متدهور' },
    down: { c: 'bg-rose-500/15 text-rose-300 border-rose-500/40', k: 'متوقف' },
  } as const
  const s = map[state] ?? map.down
  return <span className={`inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-xs font-semibold ${s.c}`}>● {t(s.k)}</span>
}

export function CheckBadge({ status }: { status: 'ok' | 'warn' | 'fail' }) {
  const { t } = useT()
  const map = {
    ok: { c: 'text-emerald-300 border-emerald-500/40 bg-emerald-500/10', k: 'سليم' },
    warn: { c: 'text-amber-200 border-amber-500/40 bg-amber-500/10', k: 'تحذير' },
    fail: { c: 'text-rose-300 border-rose-500/40 bg-rose-500/10', k: 'فشل' },
  } as const
  const s = map[status]
  return <span className={`inline-flex items-center rounded-full border px-2 py-0.5 text-xs font-semibold ${s.c}`}>{t(s.k)}</span>
}
