import { useState, type ReactNode } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Play, RotateCw, Server, Square, TriangleAlert } from 'lucide-react'
import { api } from '../api'
import type { ServiceInfo, ServiceState, ServicesPayload } from '../types'
import { ErrorBox, Hint, Panel, Spinner } from '../components/Cards'
import { fmtDuration, fmtBytes, fmtRelative } from '../lib/format'
import { useT } from '../i18n'

const STATE_UI: Record<ServiceState, { c: string; k: string }> = {
  running: { c: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40', k: 'يعمل' },
  stopped: { c: 'bg-slate-500/15 text-slate-300 border-slate-500/40', k: 'متوقف' },
  failed: { c: 'bg-rose-500/15 text-rose-300 border-rose-500/40', k: 'فشل' },
  'not-installed': { c: 'bg-slate-500/15 text-slate-400 border-slate-600/50', k: 'غير مثبّت' },
  unknown: { c: 'bg-amber-500/15 text-amber-200 border-amber-500/40', k: 'غير معروف' },
}

const STATE_ORDER: Record<ServiceState, number> = { failed: 0, running: 1, stopped: 2, unknown: 3, 'not-installed': 4 }

export function ServicesPage() {
  const { t, lang } = useT()
  const qc = useQueryClient()
  const [pending, setPending] = useState<string | null>(null)
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null)

  const actionLabel = (a: string): string => (a === 'start' ? t('تشغيل') : a === 'stop' ? t('إيقاف') : t('إعادة تشغيل'))

  const q = useQuery({
    queryKey: ['services', lang],
    queryFn: () => api<ServicesPayload>('/api/services'),
    refetchInterval: 5000,
  })

  const act = useMutation({
    mutationFn: async ({ id, action }: { id: string; action: 'start' | 'stop' | 'restart' }) => {
      setPending(`${id}:${action}`)
      return api<{ ok: boolean; detail: string }>(`/api/services/${id}/${action}`, { method: 'POST' })
    },
    onSuccess: (_res, vars) => {
      setMsg({ ok: true, text: t('تم تنفيذ «{action}» على {label}', { action: actionLabel(vars.action), label: labelOf(q.data, vars.id) }) })
      qc.invalidateQueries({ queryKey: ['services'] })
      qc.invalidateQueries({ queryKey: ['overview'] })
    },
    onError: (err, vars) => {
      setMsg({ ok: false, text: t('فشل «{action}» على {label}: {err}', { action: actionLabel(vars.action), label: labelOf(q.data, vars.id), err: err instanceof Error ? err.message : t('خطأ') }) })
    },
    onSettled: () => setPending(null),
  })

  const run = (svc: ServiceInfo, action: 'start' | 'stop' | 'restart') => {
    if (action === 'stop' && svc.id === 'defense-panel-api') {
      const ok = window.confirm(t('إيقاف واجهة اللوحة سيقطع هذه الصفحة فوراً، ولن تستطيع إعادة تشغيلها من هنا. هل أنت متأكد؟'))
      if (!ok) return
    } else if (action === 'stop') {
      const ok = window.confirm(t('إيقاف {label}؟ ستفقد رصد {purpose} حتى تعيد تشغيله.', { label: svc.label, purpose: svc.purpose }))
      if (!ok) return
    } else if (action === 'restart') {
      const ok = window.confirm(t('إعادة تشغيل {label}؟', { label: svc.label }))
      if (!ok) return
    }
    act.mutate({ id: svc.id, action })
  }

  if (q.isLoading) return <Spinner />
  if (q.error || !q.data) return <ErrorBox message={q.error instanceof Error ? q.error.message : t('تعذّر جلب الخدمات')} />

  const services = [...q.data.services].sort((a, b) => STATE_ORDER[a.state] - STATE_ORDER[b.state])
  const running = q.data.services.filter((s) => s.state === 'running').length
  const broken = q.data.services.filter((s) => s.state === 'failed' || s.state === 'not-installed')

  return (
    <div className="space-y-4">
      <Panel
        title={t('خدمات أدوات الرصد')}
        hint={t('الحالة الحقيقية من systemd مع أزرار التشغيل/الإيقاف/إعادة التشغيل — تُستعلم كل 5 ثوانٍ')}
        action={
          <span className="rounded-full border border-slate-800 bg-slate-900/60 px-2.5 py-1 text-[11px] text-slate-400">
            {t('آخر تحديث: {rel}', { rel: fmtRelative(q.dataUpdatedAt ? new Date(q.dataUpdatedAt).toISOString() : null) })}
          </span>
        }
      >
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <span className="rounded-full border border-emerald-500/30 bg-emerald-500/10 px-3 py-1 text-emerald-200">{t('تعمل: {n}/{total}', { n: running, total: q.data.services.length })}</span>
          {broken.length > 0 && (
            <span className="flex items-center gap-1.5 rounded-full border border-rose-500/30 bg-rose-500/10 px-3 py-1 text-rose-200">
              <TriangleAlert className="h-3.5 w-3.5" /> {t('تحتاج تدخّلاً: {n}', { n: broken.length })}
            </span>
          )}
        </div>
        {msg && (
          <p className={`mt-3 rounded-xl border p-2.5 text-xs ${msg.ok ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-200' : 'border-rose-500/30 bg-rose-500/10 text-rose-200'}`}>
            {msg.text}
          </p>
        )}
      </Panel>

      <div className="grid gap-3 lg:grid-cols-2">
        {services.map((s) => {
          const ui = STATE_UI[s.state] ?? STATE_UI.unknown
          const busy = pending?.startsWith(`${s.id}:`) ?? false
          return (
            <article key={s.id} className={`rounded-2xl border p-4 ${
              s.state === 'failed' ? 'border-rose-500/35 bg-rose-500/[0.04]'
                : s.state === 'running' ? 'border-slate-800/80 bg-slate-900/40'
                  : 'border-amber-500/25 bg-amber-500/[0.03]'
            }`}>
              <div className="flex items-start justify-between gap-3">
                <div className="flex min-w-0 items-start gap-2.5">
                  <div className="mt-0.5 rounded-xl bg-slate-800/60 p-2 text-lime-300"><Server className="h-4 w-4" /></div>
                  <div className="min-w-0">
                    <h3 className="text-sm font-bold text-slate-100">{s.label}</h3>
                    <p dir="ltr" className="truncate text-left font-mono text-[10px] text-slate-500">{s.unit}</p>
                  </div>
                </div>
                <span className={`inline-flex shrink-0 items-center rounded-full border px-2 py-0.5 text-xs font-semibold ${ui.c}`}>● {t(ui.k)}</span>
              </div>

              <p className="mt-2 text-xs leading-6 text-slate-400">{s.purpose}</p>

              <dl className="mt-3 grid grid-cols-2 gap-x-3 gap-y-1 text-[11px] sm:grid-cols-4">
                <Meta label="PID" value={s.pid ? String(s.pid) : '—'} />
                <Meta label={t('المدّة')} value={fmtDuration(s.uptime_seconds)} />
                <Meta label={t('الذاكرة')} value={fmtBytes(s.memory_bytes)} />
                <Meta label={t('يبدأ تلقائياً')} value={s.enabled ? t('نعم') : t('لا')} />
              </dl>

              {s.error && <p dir="ltr" className="mt-2 rounded-lg bg-rose-500/10 p-2 text-left text-[11px] text-rose-200">{s.error}</p>}

              <div className="mt-3 flex flex-wrap items-center gap-2">
                <ActionBtn label={t('تشغيل')} icon={<Play className="h-3.5 w-3.5" />} onClick={() => run(s, 'start')} disabled={busy || s.state === 'not-installed' || s.state === 'running'} tone="emerald" />
                <ActionBtn label={t('إيقاف')} icon={<Square className="h-3.5 w-3.5" />} onClick={() => run(s, 'stop')} disabled={busy || s.state === 'not-installed' || s.state === 'stopped'} tone="amber" />
                <ActionBtn label={t('إعادة تشغيل')} icon={<RotateCw className={`h-3.5 w-3.5 ${busy ? 'animate-spin' : ''}`} />} onClick={() => run(s, 'restart')} disabled={busy || s.state === 'not-installed'} tone="lime" />
                {s.restarts > 0 && <span className="text-[10px] text-slate-500">{t('أعيد تشغيله تلقائياً {n} مرة', { n: s.restarts })}</span>}
              </div>
            </article>
          )
        })}
      </div>

      <Hint>
        {t('الأزرار تنفّذ')} <code dir="ltr" className="rounded bg-slate-800 px-1 text-lime-200">systemctl start|stop|restart</code> {t('على قائمة بيضاء ثابتة من وحدات اللوحة فقط. إن أوقفت')} <b>{t('مجمّع الأحداث')}</b> {t('أو')} <b>Suricata</b> {t('ستفقد الرصد حتى تعيد تشغيله؛ وإن أوقفت')} <b>{t('واجهة اللوحة')}</b> {t('ستنقطع الصفحة (أعدها من الطرفية:')} <code dir="ltr" className="rounded bg-slate-800 px-1 text-lime-200">sudo systemctl start defense-panel-api</code>{t(').')}
      </Hint>
    </div>
  )
}

function Meta({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex flex-col">
      <dt className="text-slate-600">{label}</dt>
      <dd className="tabular-nums text-slate-300">{value}</dd>
    </div>
  )
}

function ActionBtn({ label, icon, onClick, disabled, tone }: {
  label: string; icon: ReactNode; onClick: () => void; disabled: boolean; tone: 'emerald' | 'amber' | 'lime'
}) {
  const tones = {
    emerald: 'border-emerald-500/30 text-emerald-200 hover:bg-emerald-500/15',
    amber: 'border-amber-500/30 text-amber-200 hover:bg-amber-500/15',
    lime: 'border-lime-500/30 text-lime-200 hover:bg-lime-500/15',
  }
  return (
    <button onClick={onClick} disabled={disabled}
      className={`flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-semibold transition disabled:cursor-not-allowed disabled:opacity-40 ${tones[tone]}`}>
      {icon}{label}
    </button>
  )
}

function labelOf(data: ServicesPayload | undefined, id: string): string {
  return data?.services.find((s) => s.id === id)?.label ?? id
}
