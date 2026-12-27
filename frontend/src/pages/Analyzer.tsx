import { useEffect, useRef, useState } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import { useSearchParams } from 'react-router-dom'
import { Eraser, ScanSearch, ShieldAlert, ShieldCheck, ShieldX } from 'lucide-react'
import { api } from '../api'
import type { AnalyzeResult, EventItem } from '../types'
import { ErrorBox, Hint, Panel, Spinner } from '../components/Cards'
import { SeverityBadge } from '../components/Badges'
import { CommandList } from '../components/Commands'
import { prettyJson, sourceLabel } from '../lib/format'
import { locale, useT } from '../i18n'

const MAX_CHARS = 20000

const VERDICT_UI: Record<AnalyzeResult['verdict'], { box: string; icon: typeof ShieldCheck; k: string }> = {
  malicious: { box: 'border-rose-500/40 bg-rose-500/[0.07] text-rose-200', icon: ShieldX, k: 'خطر' },
  suspicious: { box: 'border-orange-500/40 bg-orange-500/[0.07] text-orange-200', icon: ShieldAlert, k: 'مشبوه' },
  review: { box: 'border-amber-500/35 bg-amber-500/[0.06] text-amber-200', icon: ShieldAlert, k: 'يحتاج مراجعة' },
  clean: { box: 'border-emerald-500/35 bg-emerald-500/[0.06] text-emerald-200', icon: ShieldCheck, k: 'لا مؤشرات واضحة' },
}

export function AnalyzerPage() {
  const { t, lang } = useT()
  const [params] = useSearchParams()
  const eventId = params.get('event') ? Number(params.get('event')) : null
  const [text, setText] = useState('')
  const [result, setResult] = useState<AnalyzeResult | null>(null)
  const prefilled = useRef<number | null>(null)

  const ev = useQuery({
    queryKey: ['event', eventId, lang],
    queryFn: () => api<EventItem>(`/api/events/${eventId}`),
    enabled: !!eventId,
  })

  useEffect(() => {
    if (!ev.data || prefilled.current === ev.data.id) return
    prefilled.current = ev.data.id
    const parts = [
      `# ${ev.data.source} — ${ev.data.title}`,
      `rule: ${ev.data.rule_id}`,
      `summary: ${ev.data.summary}`,
      ev.data.entity ? `entity: ${ev.data.entity}` : '',
      prettyJson(ev.data.raw_parsed ?? ev.data.raw),
    ].filter(Boolean)
    setText(parts.join('\n').slice(0, MAX_CHARS))
  }, [ev.data])

  const run = useMutation({
    mutationFn: (body: string) => api<AnalyzeResult>('/api/analyze', { method: 'POST', body: JSON.stringify({ text: body }) }),
    onSuccess: (r) => setResult(r),
  })

  const tooLong = text.length > MAX_CHARS
  const submit = () => {
    if (!text.trim() || tooLong) return
    run.mutate(text)
  }

  return (
    <div className="space-y-4">
      <Panel
        title={t('محلّل نتائج الفحص')}
        hint={t('الصق أي مخرجات (osquery، ss، ps، nmap، تقرير AIDE، سجل Falco…) واحصل على حكم وتوصيات وأوامر جاهزة للنسخ — قواعد حتمية محلية بلا نموذج ولا إرسال خارج الجهاز')}
        action={
          eventId && ev.data ? (
            <span className="rounded-full border border-slate-800 bg-slate-900/60 px-2.5 py-1 text-[11px] text-slate-400">
              {t('سياق الحدث: {src}', { src: sourceLabel(ev.data.source) })}
            </span>
          ) : undefined
        }
      >
        {eventId && ev.isLoading && <Spinner label={t('جارٍ تحميل سياق الحدث…')} />}
        {eventId && ev.error && <ErrorBox message={ev.error instanceof Error ? ev.error.message : t('تعذّر تحميل الحدث')} />}
        <textarea
          value={text}
          onChange={(e) => setText(e.target.value)}
          dir="ltr"
          spellCheck={false}
          placeholder={t('الصق هنا مخرجات الفحص…')}
          className="h-56 w-full resize-y rounded-xl border border-slate-800 bg-black/60 p-3 text-left font-mono text-[12px] leading-6 text-slate-200 outline-none focus:border-lime-500/50"
        />
        <div className="mt-2 flex flex-wrap items-center justify-between gap-3">
          <span className={`text-[11px] ${tooLong ? 'text-rose-300' : 'text-slate-500'}`}>
            {t('{n} / {max} حرف', { n: text.length.toLocaleString(locale()), max: MAX_CHARS.toLocaleString(locale()) })}
            {tooLong && t(' — اقتصر على المخرجات المهمة')}
          </span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => { setText(''); setResult(null) }}
              className="flex items-center gap-1.5 rounded-lg border border-slate-700 px-3 py-2 text-xs font-semibold text-slate-300 hover:bg-slate-800/60"
            >
              <Eraser className="h-3.5 w-3.5" /> {t('تفريغ')}
            </button>
            <button
              type="button"
              onClick={submit}
              disabled={!text.trim() || tooLong || run.isPending}
              className="flex items-center gap-1.5 rounded-lg bg-lime-400 px-4 py-2 text-xs font-bold text-black hover:bg-lime-300 disabled:cursor-not-allowed disabled:opacity-40"
            >
              <ScanSearch className="h-3.5 w-3.5" /> {run.isPending ? t('جارٍ التحليل…') : t('حلّل النتائج')}
            </button>
          </div>
        </div>
        {run.error && <div className="mt-3"><ErrorBox message={run.error instanceof Error ? run.error.message : t('فشل التحليل')} /></div>}
      </Panel>

      {result && <ResultCard result={result} />}

      <Hint>
        {t('المحلّل يطابق أنماطاً معروفة فقط (صدفة عكسية، تنفيذ مُبهم، استمرارية، منافذ عامة…) ويقرأ بطاقات osquery JSON فيستخرج منها حقول العملية (المستخدم/uid، الأب، المجلد، سطر الأمر) بدل التخمين من النص.')} <b>{t('نتيجة «نظيفة» لا تعني السلامة الكاملة')}</b>{t('، والأوامر تُنسخ وتُنفّذ بيدك — لا ينفّذ اللوحة شيء منها.')}
      </Hint>
    </div>
  )
}

function ResultCard({ result }: { result: AnalyzeResult }) {
  const { t } = useT()
  const ui = VERDICT_UI[result.verdict] ?? VERDICT_UI.review
  const Icon = ui.icon
  return (
    <div className="space-y-4">
      <div className={`rounded-2xl border p-4 ${ui.box}`}>
        <div className="flex flex-wrap items-start gap-3">
          <Icon className="mt-0.5 h-6 w-6 shrink-0" />
          <div className="min-w-0 flex-1">
            <p className="text-sm font-bold">{t(ui.k)} — {result.verdict_label}</p>
            <p className="mt-1 text-xs leading-6 text-slate-200">{result.summary}</p>
          </div>
          <SeverityBadge severity={result.risk} />
        </div>
      </div>

      {result.findings.length > 0 && (
        <Panel title={t('المؤشرات ({n})', { n: result.findings.length })} hint={t('مرتبة من الأخطر إلى الأقل')}>
          <ul className="space-y-3">
            {result.findings.map((f) => (
              <li key={f.id} className="rounded-xl border border-slate-800 bg-slate-950/40 p-3">
                <div className="flex flex-wrap items-center gap-2">
                  <SeverityBadge severity={f.severity} />
                  <h3 className="text-sm font-bold text-slate-100">{f.title}</h3>
                </div>
                {f.evidence.length > 0 && (
                  <ul dir="ltr" className="mt-2 space-y-1 text-left">
                    {f.evidence.map((line, i) => (
                      <li key={i} className="overflow-x-auto whitespace-pre-wrap break-all rounded bg-black/60 px-2 py-1 font-mono text-[11px] leading-5 text-lime-200/90">{line}</li>
                    ))}
                  </ul>
                )}
                <p className="mt-2 text-xs leading-6 text-slate-300"><b className="text-slate-200">{t('لماذا يهم:')} </b>{f.why}</p>
                <p className="mt-1 text-xs leading-6 text-emerald-100/90"><b>{t('ماذا تفعل:')} </b>{f.action}</p>
              </li>
            ))}
          </ul>
        </Panel>
      )}

      {result.commands.length > 0 && (
        <Panel title={t('أوامر الفحص/الإنهاء')} hint={t('زر نسخ فقط — نفّذها في طرفيتك وتحقّق قبل أي أمر خطِر')}>
          <CommandList commands={result.commands} title={t('أوامر مقترحة')} />
        </Panel>
      )}

      <Panel title={t('الخطوات التالية')}>
        <ul className="list-inside list-disc space-y-1.5 text-xs leading-6 text-slate-300">
          {result.next_steps.map((s, i) => <li key={i}>{s}</li>)}
        </ul>
      </Panel>
    </div>
  )
}
