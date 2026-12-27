import { useQuery } from '@tanstack/react-query'
import { RefreshCw } from 'lucide-react'
import { api } from '../api'
import type { SourceStatus } from '../types'
import { ErrorBox, Hint, Panel, Spinner } from '../components/Cards'
import { StateBadge } from '../components/Badges'
import { SOURCE_ICON, fmtRelative, fmtTime, sourceLabel } from '../lib/format'
import { useT } from '../i18n'

export function SourcesPage() {
  const { t, lang } = useT()
  const q = useQuery({
    queryKey: ['sources', lang],
    queryFn: () => api<{ sources: SourceStatus[] }>('/api/sources'),
    refetchInterval: 15_000,
  })

  if (q.isLoading) return <Spinner />
  if (q.error || !q.data) return <ErrorBox message={q.error instanceof Error ? q.error.message : t('تعذّر جلب حالة المصادر')} />

  const list = q.data.sources
  const okCount = list.filter((s) => s.state === 'ok').length

  return (
    <div className="space-y-4">
      <Panel
        title={t('حالة الأدوات ({ok}/{total} تعمل)', { ok: okCount, total: list.length })}
        hint={t('كل مصدر يراقب زاوية مختلفة. «متدهور» يعني الملف موجود لكن لم تصل أحداث جديدة من مدة، و«متوقف» يعني الخدمة أو ملفها غائب.')}
        action={
          <button onClick={() => q.refetch()} className="flex items-center gap-1.5 rounded-lg border border-slate-700 px-2.5 py-1.5 text-xs text-slate-300 hover:border-lime-500/50 hover:text-lime-200">
            <RefreshCw className={`h-3.5 w-3.5 ${q.isFetching ? 'animate-spin' : ''}`} /> {t('تحديث')}
          </button>
        }
      >
        <div className="grid gap-3 md:grid-cols-2">
          {list.map((s) => (
            <article key={s.name} className="rounded-2xl border border-slate-800/80 bg-slate-950/40 p-4">
              <div className="flex items-start justify-between gap-3">
                <div className="flex items-center gap-2.5">
                  <span className="text-xl">{SOURCE_ICON[s.name] ?? '🛰️'}</span>
                  <div>
                    <h3 className="text-sm font-bold text-slate-100">{s.label ?? sourceLabel(s.name)}</h3>
                    <p className="text-[11px] text-slate-500">{s.purpose ?? ''}</p>
                  </div>
                </div>
                <StateBadge state={s.state} />
              </div>
              <p className="mt-3 rounded-lg bg-slate-900/60 p-2 text-xs leading-6 text-slate-300">{s.detail || '—'}</p>
              <dl className="mt-3 grid grid-cols-2 gap-2 text-[11px] text-slate-500">
                <div>
                  <dt>{t('آخر استطلاع')}</dt>
                  <dd className="text-slate-300" title={fmtTime(s.last_poll)}>{fmtRelative(s.last_poll)}</dd>
                </div>
                <div>
                  <dt>{t('آخر حدث')}</dt>
                  <dd className="text-slate-300" title={fmtTime(s.last_event_ts)}>{fmtRelative(s.last_event_ts)}</dd>
                </div>
              </dl>
              {s.feed && (
                <p dir="ltr" className="mt-3 truncate text-left font-mono text-[10px] text-slate-600" title={s.feed}>{s.feed}</p>
              )}
            </article>
          ))}
        </div>
      </Panel>

      <Hint>
        {t('إن كان مصدر')} <b>{t('متوقفاً')}</b>{t(': تحقّق من خدمته على الجهاز (')}
        <code dir="ltr" className="rounded bg-slate-800 px-1 text-lime-200">systemctl status falco suricata crowdsec opensnitchd</code>
        {t(') ثم شاهد سجلّ المجمّع (')}
        <code dir="ltr" className="rounded bg-slate-800 px-1 text-lime-200">journalctl -u defense-panel-collector -n 50</code>
        {t('). غياب التنبيهات من مصدر متوقف لا يعني الأمان — يعني فقدان الرؤية.')}
      </Hint>
    </div>
  )
}
