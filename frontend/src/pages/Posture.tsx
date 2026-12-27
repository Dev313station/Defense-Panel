import { useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { useSearchParams } from 'react-router-dom'
import { ShieldAlert, ShieldCheck } from 'lucide-react'
import { api } from '../api'
import type { CheckStatus, PosturePayload } from '../types'
import { CheckBadge } from '../components/Badges'
import { ErrorBox, Hint, Panel, Spinner } from '../components/Cards'
import { fmtTime } from '../lib/format'
import { useT } from '../i18n'

const STATUS_ORDER: Record<CheckStatus, number> = { fail: 0, warn: 1, ok: 2 }

export function PosturePage() {
  const { t, lang } = useT()
  const [params] = useSearchParams()
  const urlFilter = params.get('filter')
  const [filter, setFilter] = useState<'' | CheckStatus>(
    urlFilter === 'fail' || urlFilter === 'warn' || urlFilter === 'ok' ? urlFilter : '',
  )
  const q = useQuery({
    queryKey: ['posture', lang],
    queryFn: () => api<PosturePayload>('/api/posture'),
    refetchInterval: 60_000,
  })

  const checks = useMemo(() => {
    const list = q.data?.checks ?? []
    const filtered = filter ? list.filter((c) => c.status === filter) : list
    return [...filtered].sort((a, b) => STATUS_ORDER[a.status] - STATUS_ORDER[b.status])
  }, [q.data, filter])

  if (q.isLoading) return <Spinner />
  if (q.error || !q.data) return <ErrorBox message={q.error instanceof Error ? q.error.message : t('تعذّر جلب فحوصات التحصين')} />

  const d = q.data
  const s = d.summary
  const scoreColor = d.score >= 85 ? 'text-emerald-300' : d.score >= 60 ? 'text-amber-300' : 'text-rose-300'

  return (
    <div className="space-y-4">
      <Panel>
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-4">
            <div className={`flex h-14 w-14 items-center justify-center rounded-2xl bg-slate-800/60 ${scoreColor}`}>
              {d.score >= 60 ? <ShieldCheck className="h-7 w-7" /> : <ShieldAlert className="h-7 w-7" />}
            </div>
            <div>
              <p className="text-xs text-slate-500">{t('درجة التحصين')}</p>
              <p className={`text-4xl font-black tabular-nums ${scoreColor}`}>{d.score}%</p>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <button onClick={() => setFilter('')} className={`rounded-full border px-3 py-1.5 ${filter === '' ? 'border-lime-500/50 bg-lime-500/10 text-lime-200' : 'border-slate-700 text-slate-400'}`}>{t('الكل')} {(s.ok + s.warn + s.fail)}</button>
            <button onClick={() => setFilter('fail')} className={`rounded-full border px-3 py-1.5 ${filter === 'fail' ? 'border-rose-500/50 bg-rose-500/10 text-rose-200' : 'border-slate-700 text-slate-400'}`}>{t('فشل')} {s.fail}</button>
            <button onClick={() => setFilter('warn')} className={`rounded-full border px-3 py-1.5 ${filter === 'warn' ? 'border-amber-500/50 bg-amber-500/10 text-amber-200' : 'border-slate-700 text-slate-400'}`}>{t('تحذير')} {s.warn}</button>
            <button onClick={() => setFilter('ok')} className={`rounded-full border px-3 py-1.5 ${filter === 'ok' ? 'border-emerald-500/50 bg-emerald-500/10 text-emerald-200' : 'border-slate-700 text-slate-400'}`}>{t('سليم')} {s.ok}</button>
          </div>
        </div>
        <p className="mt-3 text-[11px] text-slate-500">
          {t('آخر فحص: {time} — الدرجة = نسبة الفحوصات السليمة. الفحوصات «فشل» أولوية أولى للإصلاح.', { time: fmtTime(d.checked_at ?? d.updated_at) })}
        </p>
      </Panel>

      <div className="grid gap-3">
        {checks.map((c) => (
          <article key={c.id} className={`rounded-2xl border p-4 ${
            c.status === 'fail' ? 'border-rose-500/30 bg-rose-500/[0.04]'
              : c.status === 'warn' ? 'border-amber-500/25 bg-amber-500/[0.03]'
                : 'border-slate-800/80 bg-slate-900/40'
          }`}>
            <div className="flex items-start justify-between gap-3">
              <h3 className="text-sm font-bold text-slate-100">{c.label}</h3>
              <CheckBadge status={c.status} />
            </div>
            <p className="mt-2 text-xs leading-6 text-slate-300">{c.detail}</p>
            {c.status !== 'ok' && (
              <p className="mt-2 flex gap-1.5 rounded-lg bg-emerald-500/5 p-2.5 text-xs leading-6 text-emerald-100/90">
                <span className="shrink-0">🛠️</span>
                <span>{c.hint}</span>
              </p>
            )}
            <p dir="ltr" className="mt-2 text-left font-mono text-[10px] text-slate-600">{c.id}</p>
          </article>
        ))}
        {!checks.length && <p className="py-8 text-center text-sm text-slate-500">{t('لا فحوصات مطابقة للفلتر.')}</p>}
      </div>

      <Hint>
        {t('اللوحة')} <b>{t('لا تُصلح')}</b> {t('شيئاً تلقائياً عمداً: كل فحص يعرض ما وجده وماذا تفعل. بعد الإصلاح أعد تشغيل خدمة المجمّع (')}
        <code dir="ltr" className="rounded bg-slate-800 px-1 text-lime-200">sudo systemctl restart defense-panel-collector</code>
        {t(') ليتحدّث الملخّص.')}
      </Hint>
    </div>
  )
}
