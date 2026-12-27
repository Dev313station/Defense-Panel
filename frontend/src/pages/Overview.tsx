import { useMemo, type ReactNode } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { Activity, AlertTriangle, Ban, Radar, ShieldCheck, Sparkles, TriangleAlert, Upload } from 'lucide-react'
import type { EChartsOption } from 'echarts'
import { api } from '../api'
import type { Overview as OverviewData, UpdatesPayload } from '../types'
import { Chart } from '../components/Chart'
import { Panel, Hint, ErrorBox, Spinner } from '../components/Cards'
import { SeverityBadge, StateBadge } from '../components/Badges'
import { SOURCE_ICON, fmtRelative, sourceLabel } from '../lib/format'
import { locale, useT } from '../i18n'

export function OverviewPage() {
  const { t, lang } = useT()
  const q = useQuery({
    queryKey: ['overview', lang],
    queryFn: () => api<OverviewData>('/api/overview'),
    refetchInterval: 10_000,
  })
  const upd = useQuery({
    queryKey: ['updates', lang],
    queryFn: () => api<UpdatesPayload>('/api/updates'),
    refetchInterval: 60_000,
  })

  const option = useMemo<EChartsOption>(() => {
    const h = q.data?.histogram ?? []
    const allLabel = t('كل التنبيهات')
    const highLabel = t('خطير/حرج')
    return {
      backgroundColor: 'transparent',
      tooltip: { trigger: 'axis', backgroundColor: '#0c0d0a', borderColor: '#2a2d22', textStyle: { color: '#e5e7d8', fontFamily: 'inherit' } },
      legend: { data: [allLabel, highLabel], textStyle: { color: '#8b8f7d', fontFamily: 'monospace' }, top: 0, right: 0 },
      grid: { left: 10, right: 10, top: 34, bottom: 4, containLabel: true },
      xAxis: {
        type: 'category',
        data: h.map((b) => new Date(b.t).toLocaleTimeString(locale(), { hour: '2-digit', minute: '2-digit' })),
        axisLabel: { color: '#7c806f', fontSize: 10, fontFamily: 'monospace' },
        axisLine: { lineStyle: { color: '#2a2d22' } },
      },
      yAxis: { type: 'value', minInterval: 1, axisLabel: { color: '#7c806f', fontFamily: 'monospace' }, splitLine: { lineStyle: { color: '#2a2d2266' } } },
      series: [
        {
          name: allLabel, type: 'line', smooth: 0.35, symbol: 'none',
          data: h.map((b) => b.n), lineStyle: { color: '#c8f31d', width: 2 },
          areaStyle: { color: { type: 'linear', x: 0, y: 0, x2: 0, y2: 1, colorStops: [{ offset: 0, color: '#c8f31d44' }, { offset: 1, color: '#c8f31d00' }] } },
        },
        {
          name: highLabel, type: 'bar', barWidth: 6,
          data: h.map((b) => b.high), itemStyle: { color: '#fb7185', borderRadius: [3, 3, 0, 0] },
        },
      ],
    }
  }, [q.data, lang])

  if (q.isLoading) return <Spinner />
  if (q.error || !q.data) return <ErrorBox message={q.error instanceof Error ? q.error.message : t('تعذّر جلب البيانات')} />
  const d = q.data
  const bandClass = d.score.band === 'good' ? 'text-emerald-300' : d.score.band === 'warn' ? 'text-amber-300' : 'text-rose-300'
  const total7d = Object.values(d.severities).reduce((a, b) => a + b, 0)
  const open7d = d.open_severities ?? {}
  const high7d = (open7d.critical ?? 0) + (open7d.high ?? 0)
  const okSources = d.statuses.filter((s) => s.state === 'ok').length
  const blocked = d.statuses.find((s) => s.name === 'crowdsec')?.detail ?? '—'
  const installedTools = (upd.data?.tools ?? []).filter((x) => x.installed).length
  const pendingUpdates = (upd.data?.tools ?? []).filter((x) => x.update_available).length

  return (
    <div className="space-y-5">
      <div className="grid gap-4 lg:grid-cols-3">
        <Panel className="lg:col-span-1">
          <div className="flex items-start justify-between">
            <div>
              <p className="text-xs text-slate-500">{t('درجة الوضع الأمني')}</p>
              <p className={`mt-1 text-5xl font-black tabular-nums ${bandClass}`}>{d.score.score}</p>
              <p className={`text-sm font-bold ${bandClass}`}>{d.score.label}</p>
            </div>
            <div className="rounded-2xl bg-slate-800/60 p-3 text-lime-300"><ShieldCheck className="h-6 w-6" /></div>
          </div>
          <div className="mt-3 h-2 overflow-hidden rounded-full bg-slate-800">
            <div className={`h-full rounded-full ${d.score.score >= 85 ? 'bg-emerald-400' : d.score.score >= 60 ? 'bg-amber-400' : 'bg-rose-400'}`} style={{ width: `${Math.min(100, d.score.score)}%` }} />
          </div>
          <p className="mt-3 text-[11px] leading-5 text-slate-500">
            {d.score.formula} — {t('تحصين الأدوات: {posture}، خصم: {penalty}، تنبيهات خطيرة غير معالجة (24س): {open}', { posture: d.score.posture_score, penalty: d.score.penalty, open: d.score.open_high_24h })}
          </p>
        </Panel>

        <Panel className="lg:col-span-2">
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            <Stat icon={<Activity className="h-4 w-4" />} label={t('تنبيهات 7 أيام')} value={total7d} hint={t('كل الأحداث المطابقة')} />
            <Stat icon={<AlertTriangle className="h-4 w-4 text-orange-300" />} label={t('خطير + حرج (غير مُعالج)')} value={high7d} hint={t('اضغط لعرضها')} accent={high7d > 0 ? 'text-orange-300' : ''} to="/events?min_severity=high&ack=0" />
            <Stat icon={<Ban className="h-4 w-4 text-rose-300" />} label={t('حماية CrowdSec')} value={blocked} small hint={t('قرارات الحظر الحالية')} />
            <Stat icon={<Radar className="h-4 w-4 text-lime-300" />} label={t('مصادر تعمل')} value={`${okSources}/${d.statuses.length || 7}`} hint={t('من كل المصادر')} />
          </div>
          <div className="mt-3 min-w-0 border-t border-slate-800 pt-3">
            <div className="mb-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-slate-500">
              <span className="flex items-center gap-1.5"><Sparkles className="h-3.5 w-3.5 text-lime-300" /> {t('آخر تحديث: {rel}', { rel: fmtRelative(d.time) })}</span>
              <Link to="/updates" className="flex items-center gap-1.5 rounded-full border border-slate-800 bg-slate-950/50 px-2 py-0.5 text-slate-300 transition hover:border-lime-500/40 hover:text-lime-200">
                <Upload className="h-3 w-3" />
                {upd.data
                  ? <>{t('حزم الأدوات: {installed}/{total} مثبّت', { installed: installedTools, total: upd.data.tools.length })} · {pendingUpdates > 0 ? t('{n} تحديث متاح', { n: pendingUpdates }) : t('لا تحديثات متاحة')}</>
                  : t('حالة الحزم والتحديثات')}
              </Link>
            </div>
            <Hint>
              {t('الأرقام أعلاه هي عدّاد تنبيهات الأدوات.')} <b>{t('مرتفع')}</b> {t('لا يعني مخترقاً بالضرورة — افتح «التنبيهات» وستجد لكل تنبيه بطاقة شرح: ما حدث، لماذا يهم، وماذا تفعل.')}
            </Hint>
          </div>
        </Panel>
      </div>

      {(d.score.band !== 'good' || (d.posture.summary?.fail ?? 0) > 0) && (
        <div className={`rounded-2xl border p-4 ${d.score.band === 'bad' ? 'border-rose-500/40 bg-rose-500/[0.07]' : 'border-amber-500/35 bg-amber-500/[0.05]'}`}>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex min-w-0 flex-1 items-start gap-3">
              <TriangleAlert className={`mt-0.5 h-5 w-5 shrink-0 ${d.score.band === 'bad' ? 'text-rose-300' : 'text-amber-300'}`} />
              <div className="min-w-0">
                <p className={`text-sm font-bold ${d.score.band === 'bad' ? 'text-rose-200' : 'text-amber-200'}`}>
                  {d.score.band === 'bad' ? t('وضع خطر — ابدأ من هنا') : t('يحتاج انتباهاً — ابدأ من هنا')}
                </p>
                <p className="mt-0.5 text-xs leading-6 text-slate-300">
                  {t('الدرجة {score} ({label}) · تنبيهات خطيرة/حرجة غير مُعالجة (24س): {open}', { score: d.score.score, label: d.score.label, open: d.score.open_high_24h })}
                  {(d.posture.summary?.fail ?? 0) > 0 && <>{t(' · فحوصات تحصين فاشلة: {n}', { n: d.posture.summary?.fail })}</>}
                </p>
              </div>
            </div>
            <div className="flex shrink-0 flex-wrap gap-2 text-xs">
              <Link to="/events?min_severity=high&ack=0" className="whitespace-nowrap rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-1.5 font-semibold text-rose-200 hover:bg-rose-500/20">
                {t('التنبيهات الخطيرة غير المُعالجة ←')}
              </Link>
              {(d.posture.summary?.fail ?? 0) > 0 && (
                <Link to="/posture?filter=fail" className="whitespace-nowrap rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-1.5 font-semibold text-amber-200 hover:bg-amber-500/20">
                  {t('فحوصات فاشلة ←')}
                </Link>
              )}
              <Link to="/updates" className="whitespace-nowrap rounded-lg border border-lime-500/35 bg-lime-500/10 px-3 py-1.5 font-semibold text-lime-200 hover:bg-lime-500/20">
                {t('حالة الحزم ←')}
              </Link>
              <Link to="/services" className="whitespace-nowrap rounded-lg border border-slate-700 px-3 py-1.5 font-semibold text-slate-300 hover:bg-slate-800/60">
                {t('حالة الخدمات ←')}
              </Link>
            </div>
          </div>
        </div>
      )}

      <Panel title={t('النشاط خلال 24 ساعة')} hint={t('كل ساعة: الخط الليموني = كل التنبيهات، الأعمدة الوردية = الحرجة/الخطيرة')}>
        <Chart option={option} height={250} />
      </Panel>

      <div className="grid gap-5 lg:grid-cols-2">
        <Panel title={t('حالة المصادر')} hint={t('كل أداة تراقب جانباً مختلفاً؛ إن توقف مصدر فستفقد رؤيته')} action={<Link to="/sources" className="text-xs text-lime-300 hover:underline">{t('التفاصيل ←')}</Link>}>
          <ul className="space-y-2">
            {(d.statuses.length ? d.statuses : []).map((s) => (
              <li key={s.name} className="flex items-center justify-between gap-3 rounded-xl border border-slate-800/70 bg-slate-950/40 px-3 py-2.5">
                <div className="flex min-w-0 items-center gap-2.5">
                  <span className="text-lg">{SOURCE_ICON[s.name] ?? '🛰️'}</span>
                  <div className="min-w-0">
                    <p className="text-sm font-semibold text-slate-200">{sourceLabel(s.name)}</p>
                    <p className="truncate text-[11px] text-slate-500">{s.detail || '—'}</p>
                  </div>
                </div>
                <StateBadge state={s.state} />
              </li>
            ))}
            {!d.statuses.length && <li className="text-sm text-slate-500">{t('لم تُستطلع المصادر بعد — شغّل خدمة التجميع (defense-panel-collector).')}</li>}
          </ul>
        </Panel>

        <Panel title={t('آخر التنبيهات')} hint={t('أحدث 8 أحداث موحّدة من كل الأدوات')} action={<Link to="/events" className="text-xs text-lime-300 hover:underline">{t('كل التنبيهات ←')}</Link>}>
          <ul className="divide-y divide-slate-800/70">
            {d.recent.map((e) => (
              <li key={e.id}>
                <Link to={`/events?id=${e.id}`} className="flex items-start gap-3 py-2.5 transition hover:bg-slate-800/30">
                  <span className="mt-0.5 text-base">{SOURCE_ICON[e.source] ?? '•'}</span>
                  <div className="min-w-0 flex-1">
                    <p className="truncate text-sm font-semibold text-slate-200">{e.title}</p>
                    <p className="truncate text-[11px] text-slate-500">{e.summary}</p>
                  </div>
                  <div className="flex shrink-0 flex-col items-end gap-1">
                    <SeverityBadge severity={e.severity} />
                    <span className="text-[10px] text-slate-500">{fmtRelative(e.ts)}</span>
                  </div>
                </Link>
              </li>
            ))}
            {!d.recent.length && (
              <li className="py-6 text-center text-sm text-slate-500">
                {t('لا تنبيهات بعد. إن كانت الأدوات تعمل فهذا هدوء، وإن توقّف مصدر فسترى ذلك في «المصادر».')}
              </li>
            )}
          </ul>
        </Panel>
      </div>

      <Panel title={t('كيف تقرأ هذه الصفحة؟')} hint={t('ثلاث قواعد سريعة تحوّل الأرقام إلى قرار')}>
        <div className="grid gap-3 text-xs leading-6 text-slate-400 md:grid-cols-3">
          <div className="rounded-xl border border-slate-800 bg-slate-950/40 p-3"><b className="text-slate-200">{t('1) درجة الوضع')}</b><br />{t('تبدأ من تحصين الأدوات (الخدمات التي تعمل كنسبة) وتُخصم 4 لكل تنبيه خطير/حرج غير مُعالج خلال 24 ساعة. عالج التنبيهات لترتفع الدرجة.')}</div>
          <div className="rounded-xl border border-slate-800 bg-slate-950/40 p-3"><b className="text-slate-200">{t('2) الألوان')}</b><br />{t('حرج (أحمر داكن) = تصرّف فوراً. عالي = تحقيق سريع. متوسط = راجع. منخفض/معلومات = سياق.')}</div>
          <div className="rounded-xl border border-slate-800 bg-slate-950/40 p-3"><b className="text-slate-200">{t('3) الشرح')}</b><br />{t('لكل تنبيه بطاقة «ما حدث / لماذا يهم / ماذا تفعل» مع احتمال الإنذار الكاذب. اقرأها قبل التصرّف.')}</div>
        </div>
      </Panel>
    </div>
  )
}

function Stat({ icon, label, value, hint, small = false, accent = 'text-slate-100', to }: {
  icon: ReactNode; label: string; value: number | string; hint: string; small?: boolean; accent?: string; to?: string
}) {
  const body = (
    <>
      <span className="flex items-center gap-1.5 text-[11px] text-slate-500">{icon}{label}</span>
      <span className={`mt-1 tabular-nums ${small ? 'truncate text-sm font-semibold' : 'text-2xl font-black'} ${accent}`} title={typeof value === 'string' ? value : undefined}>{value}</span>
      <span className="text-[10px] text-slate-600">{hint}</span>
    </>
  )
  if (to) {
    return (
      <Link to={to} className="flex flex-col justify-between rounded-xl border border-slate-800/70 bg-slate-950/40 p-3 transition hover:border-lime-500/40 hover:bg-slate-900/60">
        {body}
      </Link>
    )
  }
  return <div className="flex flex-col justify-between rounded-xl border border-slate-800/70 bg-slate-950/40 p-3">{body}</div>
}
