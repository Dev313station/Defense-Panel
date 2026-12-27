import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { Check, CheckCheck, ChevronLeft, Download, Filter, ScanSearch, Search, X } from 'lucide-react'
import { api, downloadFile } from '../api'
import type { EventItem, EventsPage } from '../types'
import { ErrorBox, Panel, Spinner, Hint } from '../components/Cards'
import { SeverityBadge } from '../components/Badges'
import { InsightCard } from '../components/InsightCard'
import { SOURCE_ICON, SEVERITY_ORDER, fmtTime, fmtRelative, prettyJson, severityLabel, sourceEntries, sourceLabel } from '../lib/format'
import { useT } from '../i18n'

const LIMIT = 25

export function EventsPage() {
  const { t, lang } = useT()
  const qc = useQueryClient()
  const nav = useNavigate()
  const [params, setParams] = useSearchParams()
  const [source, setSource] = useState(params.get('source') ?? '')
  const [severity, setSeverity] = useState(params.get('severity') ?? '')
  const [minSeverity, setMinSeverity] = useState(params.get('min_severity') ?? '')
  const [ack, setAck] = useState(params.get('ack') ?? '')
  const [qInput, setQInput] = useState('')
  const [q, setQ] = useState('')
  const [offset, setOffset] = useState(0)
  const [actionMsg, setActionMsg] = useState('')
  const [actionErr, setActionErr] = useState('')
  const selectedId = params.get('id') ? Number(params.get('id')) : null

  useEffect(() => setOffset(0), [source, severity, minSeverity, ack, q])

  const qs = new URLSearchParams()
  if (source) qs.set('source', source)
  if (severity) qs.set('severity', severity)
  if (minSeverity) qs.set('min_severity', minSeverity)
  if (ack) qs.set('ack', ack)
  if (q) qs.set('q', q)
  qs.set('limit', String(LIMIT))
  qs.set('offset', String(offset))

  const list = useQuery({
    queryKey: ['events', source, severity, minSeverity, ack, q, offset, lang],
    queryFn: () => api<EventsPage>(`/api/events?${qs.toString()}`),
    refetchInterval: 8000,
  })

  const detail = useQuery({
    queryKey: ['event', selectedId, lang],
    queryFn: () => api<EventItem>(`/api/events/${selectedId}`),
    enabled: !!selectedId,
  })

  const ackMut = useMutation({
    mutationFn: (id: number) => api(`/api/events/${id}/ack`, { method: 'POST', body: JSON.stringify({ ack: true }) }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['events'] })
      qc.invalidateQueries({ queryKey: ['event', selectedId] })
      qc.invalidateQueries({ queryKey: ['overview'] })
    },
  })

  const filterQs = new URLSearchParams()
  if (source) filterQs.set('source', source)
  if (severity) filterQs.set('severity', severity)
  if (minSeverity) filterQs.set('min_severity', minSeverity)
  if (ack) filterQs.set('ack', ack)
  if (q) filterQs.set('q', q)

  const ackAllMut = useMutation({
    mutationFn: () => api<{ ok: boolean; updated: number }>('/api/events/ack-all', {
      method: 'POST',
      body: JSON.stringify({
        ...(source && { source }),
        ...(severity && { severity }),
        ...(minSeverity && { min_severity: minSeverity }),
        ...(q && { q }),
      }),
    }),
    onSuccess: (res) => {
      setActionErr('')
      setActionMsg(t('تم تعليم {n} تنبيه كمُعالج', { n: res.updated }))
      qc.invalidateQueries({ queryKey: ['events'] })
      qc.invalidateQueries({ queryKey: ['event', selectedId] })
      qc.invalidateQueries({ queryKey: ['overview'] })
    },
    onError: (e) => {
      setActionMsg('')
      setActionErr(e instanceof Error ? e.message : t('تعذّر تحديث التنبيهات'))
    },
  })

  const doExport = async (fmt: 'json' | 'csv') => {
    setActionErr('')
    setActionMsg('')
    const p = new URLSearchParams(filterQs)
    p.set('format', fmt)
    try {
      await downloadFile(`/api/events/export?${p.toString()}`, `defense-panel-events.${fmt}`)
    } catch (e) {
      setActionErr(e instanceof Error ? e.message : t('تعذّر التصدير'))
    }
  }

  const doAckAll = () => {
    setActionErr('')
    setActionMsg('')
    if (window.confirm(t('سيتم تعليم كل التنبيهات المفتوحة التي تطابق الفلاتر الحالية كمُعالجة. هل تريد المتابعة؟'))) {
      ackAllMut.mutate()
    }
  }

  const baseParams = {
    ...(source && { source }),
    ...(severity && { severity }),
    ...(minSeverity && { min_severity: minSeverity }),
    ...(ack && { ack }),
  }
  const open = (id: number) => setParams({ ...baseParams, id: String(id) })
  const close = () => setParams({ ...baseParams })

  const criticalOpen = (list.data?.items ?? []).filter((e) => !e.ack && (e.severity === 'high' || e.severity === 'critical')).length
  const minSeverityLabel = minSeverity === 'high' ? t('خطير + حرج') : minSeverity === 'medium' ? t('متوسط فأعلى') : minSeverity

  return (
    <div className="space-y-4">
      <Panel>
        <div className="flex flex-wrap items-center gap-2.5">
          <span className="flex items-center gap-1.5 rounded-lg bg-slate-800/70 px-2.5 py-2 text-xs text-slate-400"><Filter className="h-3.5 w-3.5" /> {t('تصفية')}</span>
          <select value={source} onChange={(e) => setSource(e.target.value)} className="rounded-lg border border-slate-700 bg-slate-950/70 px-2.5 py-2 text-xs text-slate-200 outline-none focus:border-lime-500/60">
            <option value="">{t('كل المصادر')}</option>
            {sourceEntries().map(([k, v]) => <option key={k} value={k}>{v}</option>)}
          </select>
          <select value={severity} onChange={(e) => { setSeverity(e.target.value); if (e.target.value) setMinSeverity('') }} className="rounded-lg border border-slate-700 bg-slate-950/70 px-2.5 py-2 text-xs text-slate-200 outline-none focus:border-lime-500/60">
            <option value="">{t('كل الدرجات')}</option>
            {SEVERITY_ORDER.map((s) => <option key={s} value={s}>{severityLabel(s)}</option>)}
          </select>
          <select value={minSeverity} onChange={(e) => { setMinSeverity(e.target.value); if (e.target.value) setSeverity('') }} className="rounded-lg border border-slate-700 bg-slate-950/70 px-2.5 py-2 text-xs text-slate-200 outline-none focus:border-lime-500/60">
            <option value="">{t('كل الخطورة')}</option>
            <option value="high">{t('خطير + حرج فقط')}</option>
            <option value="medium">{t('متوسط فأعلى')}</option>
          </select>
          <select value={ack} onChange={(e) => setAck(e.target.value)} className="rounded-lg border border-slate-700 bg-slate-950/70 px-2.5 py-2 text-xs text-slate-200 outline-none focus:border-lime-500/60">
            <option value="">{t('الكل')}</option>
            <option value="0">{t('غير مُعالجة')}</option>
            <option value="1">{t('مُعالجة')}</option>
          </select>
          <form className="flex flex-1 items-center gap-1.5" onSubmit={(e) => { e.preventDefault(); setQ(qInput.trim()) }}>
            <div className="relative flex-1">
              <Search className="pointer-events-none absolute start-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
              <input value={qInput} onChange={(e) => setQInput(e.target.value)} placeholder={t('بحث: عنوان، عملية، عنوان IP، ملف…')}
                className="w-full rounded-lg border border-slate-700 bg-slate-950/70 py-2 ps-8 pe-2.5 text-xs text-slate-200 outline-none focus:border-lime-500/60" />
            </div>
            <button type="submit" className="rounded-lg bg-lime-500/90 px-3 py-2 text-xs font-bold text-slate-950 hover:bg-lime-400">{t('بحث')}</button>
          </form>
        </div>
        <div className="mt-3 flex flex-wrap items-center gap-2 border-t border-slate-800 pt-3">
          <button type="button" onClick={() => doExport('json')}
            className="flex items-center gap-1.5 rounded-lg border border-slate-700 px-2.5 py-1.5 text-xs text-slate-300 hover:border-lime-500/50 hover:text-lime-200">
            <Download className="h-3.5 w-3.5" /> {t('تصدير JSON')}
          </button>
          <button type="button" onClick={() => doExport('csv')}
            className="flex items-center gap-1.5 rounded-lg border border-slate-700 px-2.5 py-1.5 text-xs text-slate-300 hover:border-lime-500/50 hover:text-lime-200">
            <Download className="h-3.5 w-3.5" /> {t('تصدير CSV')}
          </button>
          <button type="button" onClick={doAckAll} disabled={ackAllMut.isPending}
            className="flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-2.5 py-1.5 text-xs font-semibold text-emerald-200 hover:bg-emerald-500/20 disabled:opacity-50">
            <CheckCheck className="h-3.5 w-3.5" /> {ackAllMut.isPending ? '…' : t('تأكيد الكل')}
          </button>
          {actionMsg && <span className="text-[11px] text-emerald-300">{actionMsg}</span>}
          {actionErr && <span className="text-[11px] text-rose-300">{actionErr}</span>}
        </div>
        <p className="mt-2.5 flex flex-wrap items-center gap-2 text-[11px] text-slate-500">
          {list.data ? <>{t('إجمالي')} <b className="text-slate-300">{list.data.total}</b> {t('تنبيه')}</> : '…'}
          {criticalOpen > 0 && <span className="rounded-full bg-orange-500/15 px-2 py-0.5 text-orange-300">{t('في هذه الصفحة: {n} خطير/حرج غير مُعالج', { n: criticalOpen })}</span>}
          {minSeverity && (
            <button onClick={() => setMinSeverity('')} className="flex items-center gap-1 rounded-full border border-orange-500/40 bg-orange-500/10 px-2 py-0.5 text-orange-200 hover:bg-orange-500/20">
              {t('الخطورة: {label}', { label: minSeverityLabel })} <X className="h-3 w-3" /> {t('إزالة')}
            </button>
          )}
          {ack === '0' && (
            <button onClick={() => setAck('')} className="flex items-center gap-1 rounded-full border border-lime-500/40 bg-lime-500/10 px-2 py-0.5 text-lime-200 hover:bg-lime-500/20">
              {t('غير مُعالجة فقط')} <X className="h-3 w-3" /> {t('إزالة')}
            </button>
          )}
        </p>
      </Panel>

      <Panel>
        {list.isLoading && <Spinner />}
        {list.error && <ErrorBox message={list.error instanceof Error ? list.error.message : t('خطأ')} />}
        {list.data && (
          <>
            <div className="overflow-x-auto">
              <table className="w-full text-start text-sm">
                <thead className="text-[11px] text-slate-500">
                  <tr className="border-b border-slate-800">
                    <th className="py-2 ps-2 font-medium">{t('الوقت')}</th>
                    <th className="px-2 font-medium">{t('الخطورة')}</th>
                    <th className="px-2 font-medium">{t('المصدر')}</th>
                    <th className="px-2 font-medium">{t('التنبيه')}</th>
                    <th className="px-2 font-medium">{t('الكيان')}</th>
                    <th className="pe-2 font-medium">{t('الحالة')}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {list.data.items.map((e) => (
                    <tr key={e.id} onClick={() => open(e.id)} className="cursor-pointer transition hover:bg-slate-800/30">
                      <td className="whitespace-nowrap py-2.5 ps-2 text-xs text-slate-400" title={fmtTime(e.ts)}>{fmtRelative(e.ts)}</td>
                      <td className="px-2"><SeverityBadge severity={e.severity} /></td>
                      <td className="whitespace-nowrap px-2 text-xs text-slate-400">{SOURCE_ICON[e.source]} {sourceLabel(e.source)}</td>
                      <td className="max-w-md px-2">
                        <p className="truncate font-medium text-slate-200">{e.title}</p>
                        <p className="truncate text-[11px] text-slate-500">{e.summary}</p>
                      </td>
                      <td dir="ltr" className="max-w-[180px] truncate px-2 text-left text-xs text-slate-400">{e.entity || '—'}</td>
                      <td className="pe-2 text-xs">{e.ack ? <span className="text-emerald-300">{t('✓ معالَج')}</span> : <span className="text-slate-500">{t('مفتوح')}</span>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {!list.data.items.length && <p className="py-10 text-center text-sm text-slate-500">{t('لا تنبيهات مطابقة. جرّب إزالة الفلاتر أو انتظر وصول الأحداث.')}</p>}
            {list.data.total > LIMIT && (
              <div className="mt-3 flex items-center justify-between text-xs text-slate-500">
                <button disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - LIMIT))} className="flex items-center gap-1 rounded-lg border border-slate-700 px-2.5 py-1.5 disabled:opacity-40"><ChevronLeft className="h-3.5 w-3.5 rtl:rotate-180" /> {t('السابق')}</button>
                <span>{t('{from}–{to} من {total}', { from: offset + 1, to: Math.min(offset + LIMIT, list.data.total), total: list.data.total })}</span>
                <button disabled={offset + LIMIT >= list.data.total} onClick={() => setOffset(offset + LIMIT)} className="flex items-center gap-1 rounded-lg border border-slate-700 px-2.5 py-1.5 disabled:opacity-40">{t('التالي')} <ChevronLeft className="h-3.5 w-3.5 ltr:rotate-180" /></button>
              </div>
            )}
          </>
        )}
      </Panel>

      <Hint>
        {t('اضغط أي سطر لفتح بطاقة الشرح الكاملة:')} <b>{t('ما حدث')}</b>{t('، ')}<b>{t('لماذا يهم')}</b>{t('، ')}<b>{t('احتمال الإنذار الكاذب')}</b>{t('، و')}<b>{t('ماذا تفعل')}</b>{t('. بعد التحقق اضغط «تمّت المعالجة» لترتفع درجة وضعك.')}
      </Hint>

      {selectedId && (
        <div className="fixed inset-0 z-40 flex" onClick={close}>
          <div className="flex-1 bg-black/50 backdrop-blur-sm" />
          <aside onClick={(e) => e.stopPropagation()} className="h-full w-full max-w-xl overflow-y-auto border-s border-neutral-800 bg-[#080907] p-5 shadow-2xl">
            {detail.isLoading && <Spinner />}
            {detail.error && <ErrorBox message={detail.error instanceof Error ? detail.error.message : t('خطأ')} />}
            {detail.data && (
              <div className="space-y-4">
                <div className="flex items-start justify-between gap-3">
                  <div>
                    <div className="mb-1.5 flex flex-wrap items-center gap-2">
                      <SeverityBadge severity={detail.data.severity} />
                      <span className="text-xs text-slate-400">{SOURCE_ICON[detail.data.source]} {sourceLabel(detail.data.source)}</span>
                      <span className="text-[11px] text-slate-500">{fmtTime(detail.data.ts)}</span>
                    </div>
                    <h2 className="text-lg font-bold text-slate-100">{detail.data.title}</h2>
                    <p dir="ltr" className="mt-0.5 text-end font-mono text-[11px] text-slate-500">{detail.data.rule_id}</p>
                  </div>
                  <button onClick={close} className="rounded-lg border border-slate-800 p-1.5 text-slate-400 hover:text-slate-100"><X className="h-4 w-4" /></button>
                </div>

                <InsightCard insight={detail.data.insight} />

                <button
                  type="button"
                  onClick={() => nav(`/analyzer?event=${detail.data!.id}`)}
                  className="flex w-full items-center justify-center gap-2 rounded-xl border border-lime-500/40 bg-lime-500/10 px-3 py-2.5 text-xs font-bold text-lime-200 transition hover:bg-lime-500/20"
                >
                  <ScanSearch className="h-4 w-4" /> {t('افتح المحلّل مع هذا الحدث (الصق نتائج الفحص واحصل على توصية)')}
                </button>

                <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-3">
                  <p className="mb-1 text-[11px] font-semibold text-slate-400">{t('الملخّص')}</p>
                  <p className="text-sm leading-7 text-slate-200">{detail.data.summary}</p>
                  {detail.data.entity && <p dir="ltr" className="mt-1.5 break-all text-left text-xs text-lime-200">{detail.data.entity}</p>}
                </div>

                <Fields raw={detail.data.raw_parsed} />

                <details className="rounded-xl border border-slate-800 bg-slate-900/50 p-3">
                  <summary className="cursor-pointer text-xs font-semibold text-slate-400">{t('الحدث الخام (JSON)')}</summary>
                  <pre dir="ltr" className="mt-2 max-h-72 overflow-auto rounded-lg bg-black/50 p-3 text-left text-[11px] leading-5 text-slate-300">{prettyJson(detail.data.raw_parsed ?? detail.data.raw)}</pre>
                </details>

                <div className="flex items-center justify-between gap-3 border-t border-slate-800 pt-3">
                  <span className="text-[11px] text-slate-500">{t('أُضيف الفهرس: {time}', { time: fmtTime(detail.data.ingested_at) })}</span>
                  {detail.data.ack ? (
                    <span className="flex items-center gap-1.5 text-sm font-semibold text-emerald-300"><Check className="h-4 w-4" /> {t('تمّت المعالجة')}</span>
                  ) : (
                    <button onClick={() => ackMut.mutate(detail.data!.id)} disabled={ackMut.isPending}
                      className="rounded-xl bg-emerald-500 px-4 py-2 text-sm font-bold text-slate-950 hover:bg-emerald-400 disabled:opacity-50">
                      {ackMut.isPending ? '…' : t('تمّت المعالجة')}
                    </button>
                  )}
                </div>
              </div>
            )}
          </aside>
        </div>
      )}
    </div>
  )
}

function Fields({ raw }: { raw: unknown }) {
  const { t } = useT()
  if (!raw || typeof raw !== 'object') return null
  const obj = raw as Record<string, unknown>
  const fields = (obj.output_fields && typeof obj.output_fields === 'object' ? obj.output_fields : obj.alert && typeof obj.alert === 'object' ? obj.alert : null) as Record<string, unknown> | null
  if (!fields) return null
  const entries = Object.entries(fields).filter(([, v]) => v !== '' && v !== null && v !== undefined).slice(0, 14)
  if (!entries.length) return null
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-3">
      <p className="mb-2 text-[11px] font-semibold text-slate-400">{t('الحقول المهمّة')}</p>
      <dl className="grid grid-cols-1 gap-x-4 gap-y-1.5 text-xs sm:grid-cols-2">
        {entries.map(([k, v]) => (
          <div key={k} className="flex min-w-0 gap-1.5">
            <dt dir="ltr" className="shrink-0 font-mono text-slate-500">{k}:</dt>
            <dd dir="ltr" className="truncate text-slate-300" title={String(v)}>{typeof v === 'object' ? JSON.stringify(v) : String(v)}</dd>
          </div>
        ))}
      </dl>
    </div>
  )
}
