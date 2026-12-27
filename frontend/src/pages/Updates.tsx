import { useQuery } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { ArrowUpCircle, Clock, ExternalLink, Github, PackageCheck, TriangleAlert } from 'lucide-react'
import { api } from '../api'
import type { ToolRow, UpdatesPayload } from '../types'
import { ErrorBox, Hint, Panel, Spinner } from '../components/Cards'
import { StateBadge } from '../components/Badges'
import { CopyButton } from '../components/Commands'
import { fmtRelative } from '../lib/format'
import { REPO_URL } from '../lib/links'
import { useT } from '../i18n'

export function UpdatesPage() {
  const { t, lang } = useT()
  const q = useQuery({
    queryKey: ['updates', lang],
    queryFn: () => api<UpdatesPayload>('/api/updates'),
    refetchInterval: 30_000,
  })

  if (q.isLoading) return <Spinner />
  if (q.error || !q.data) return <ErrorBox message={q.error instanceof Error ? q.error.message : t('تعذّر جلب حالة التحديثات')} />

  const d = q.data
  const pending = d.tools.filter((x) => x.update_available).length
  const installed = d.tools.filter((x) => x.installed).length
  const stateLabel = d.state === 'never' ? 'down' : d.state === 'ok' ? 'ok' : 'degraded'

  return (
    <div className="space-y-4">
      <Panel
        title={t('حالة الحزم والتحديثات')}
        hint={t('آخر نتيجة من فحص التحديث اليومي (09:00) — تنبيه فقط: لا ترقية تلقائية ولا apt-mark hold')}
        action={
          <span className="rounded-full border border-slate-800 bg-slate-900/60 px-2.5 py-1 text-[11px] text-slate-400">
            {t('آخر فحص: {rel}', { rel: fmtRelative(d.checked_at) })}
          </span>
        }
      >
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <StateBadge state={stateLabel} />
          <span className="rounded-full border border-slate-800 bg-slate-900/60 px-3 py-1 text-slate-300">
            {t('مثبّت: {installed}/{total}', { installed, total: d.tools.length })}
          </span>
          {pending > 0 ? (
            <span className="flex items-center gap-1.5 rounded-full border border-amber-500/35 bg-amber-500/10 px-3 py-1 text-amber-200">
              <ArrowUpCircle className="h-3.5 w-3.5" /> {t('تحديثات متاحة: {n}', { n: pending })}
            </span>
          ) : (
            <span className="flex items-center gap-1.5 rounded-full border border-emerald-500/35 bg-emerald-500/10 px-3 py-1 text-emerald-200">
              <PackageCheck className="h-3.5 w-3.5" /> {t('لا تحديثات متاحة لأدوات اللوحة')}
            </span>
          )}
          {d.open_events > 0 && (
            <Link to="/events?source=updates&ack=0" className="rounded-full border border-orange-500/40 bg-orange-500/10 px-3 py-1 font-semibold text-orange-200 hover:bg-orange-500/20">
              {t('تنبيهات تحديثات مفتوحة: {n} ←', { n: d.open_events })}
            </Link>
          )}
        </div>
        <p className="mt-3 text-xs leading-6 text-slate-300">{d.detail || '—'}</p>
        {d.available && !d.yara_checked && (
          <p className="mt-2 flex items-start gap-2 rounded-lg border border-amber-500/25 bg-amber-500/[0.05] p-2 text-[11px] leading-5 text-amber-200">
            <TriangleAlert className="mt-0.5 h-3.5 w-3.5 shrink-0" /> {t('تعذّر فحص آخر إصدار YARA-X من GitHub في آخر فحص (شبكة؟).')}
          </p>
        )}
        <div className="mt-3 flex flex-wrap items-center gap-2 rounded-xl border border-slate-800 bg-black/40 p-2.5 text-xs">
          <span className="flex items-center gap-1.5 text-slate-400"><Clock className="h-3.5 w-3.5" /> {t('لتشغيل الفحص الآن يدوياً:')}</span>
          <code dir="ltr" className="rounded bg-black/70 px-2 py-1 font-mono text-[11px] text-lime-200">{d.check_command}</code>
          <CopyButton text={d.check_command} />
        </div>
      </Panel>

      <Panel
        title={t('إصدار لوحة الرصد والدفاع')}
        hint={t('فحص قراءة فقط لآخر إصدار منشور في مستودع GitHub — لا تنزيل ولا ترقية تلقائية')}
        action={
          <a href={REPO_URL} target="_blank" rel="noopener noreferrer"
            className="flex items-center gap-1.5 rounded-full border border-slate-800 bg-slate-900/60 px-2.5 py-1 text-[11px] text-slate-300 hover:border-lime-500/50 hover:text-lime-200">
            <Github className="h-3.5 w-3.5" /> {t('المستودع')}
          </a>
        }
      >
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <span className="rounded-full border border-slate-800 bg-slate-900/60 px-3 py-1 text-slate-300">
            {t('المثبّت:')} <b dir="ltr" className="font-mono text-lime-200">v{d.panel.current}</b>
          </span>
          {d.panel.update_available ? (
            <span className="flex items-center gap-1.5 rounded-full border border-orange-500/40 bg-orange-500/10 px-3 py-1 font-semibold text-orange-200">
              <ArrowUpCircle className="h-3.5 w-3.5" /> {t('إصدار أحدث متاح:')} <span dir="ltr">v{d.panel.latest}</span>
            </span>
          ) : d.panel.checked ? (
            <span className="flex items-center gap-1.5 rounded-full border border-emerald-500/35 bg-emerald-500/10 px-3 py-1 text-emerald-200">
              <PackageCheck className="h-3.5 w-3.5" /> {t('هذه أحدث نسخة منشورة')}
            </span>
          ) : (
            <span className="rounded-full border border-slate-800 bg-slate-900/60 px-3 py-1 text-slate-400">
              {t('لم يُفحص المستودع في آخر فحص (شبكة؟)')}
            </span>
          )}
          <a href={d.panel.url} target="_blank" rel="noopener noreferrer"
            className="flex items-center gap-1.5 rounded-full border border-slate-800 px-3 py-1 text-[11px] text-slate-300 hover:border-lime-500/50 hover:text-lime-200">
            {t('صفحة الإصدار على GitHub')} <ExternalLink className="h-3 w-3" />
          </a>
        </div>
        {d.panel.update_available && (
          <div className="mt-3 rounded-xl border border-orange-500/30 bg-orange-500/[0.05] p-3 text-xs leading-6 text-orange-100">
            <p className="font-semibold">{t('لتحديث اللوحة يدوياً:')}</p>
            <ol className="mt-1 list-inside list-decimal space-y-1 text-[11px] text-slate-300">
              <li>{t('اقرأ ملاحظات الإصدار في صفحة الإصدار أعلاه.')}</li>
              <li>{t('اسحب آخر نسخة من المستودع داخل مجلد اللوحة:')} <code dir="ltr" className="rounded bg-black/60 px-1 text-lime-200">git pull</code></li>
              <li>{t('أعد المراحل:')} <code dir="ltr" className="rounded bg-black/60 px-1 text-lime-200">sudo bash install/install.sh --phase 70</code> {t('ثم')} <code dir="ltr" className="rounded bg-black/60 px-1 text-lime-200">--phase 80</code> {t('ثم')} <code dir="ltr" className="rounded bg-black/60 px-1 text-lime-200">--phase 90</code>.</li>
            </ol>
          </div>
        )}
      </Panel>

      <Panel title={t('أدوات اللوحة وحزمها')} hint={t('الإصدار المثبّت مقابل المتاح في المستودعات + إصدار YARA-X من GitHub')}>
        <div className="overflow-x-auto">
          <table className="w-full text-start text-sm">
            <thead className="text-[11px] text-slate-500">
              <tr className="border-b border-slate-800">
                <th className="py-2 ps-2 font-medium">{t('الأداة')}</th>
                <th className="px-2 font-medium">{t('الحزمة')}</th>
                <th className="px-2 font-medium">{t('المثبّت')}</th>
                <th className="px-2 font-medium">{t('المتاح')}</th>
                <th className="pe-2 font-medium">{t('الحالة')}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {d.tools.map((x) => <ToolLine key={x.package} t={x} />)}
            </tbody>
          </table>
        </div>
      </Panel>

      {d.changes.length > 0 && (
        <Panel title={t('تغيّرات الإصدارات منذ آخر فحص')} hint={t('أداة تغيّر إصدارها غالباً تحتاج إعادة تطبيق الترقيع (70 ثم 80 ثم 90)')}>
          <ul className="space-y-2">
            {d.changes.map((c) => (
              <li key={c.package} className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-amber-500/25 bg-amber-500/[0.04] px-3 py-2 text-xs">
                <span className="font-semibold text-slate-100">{c.label} <span dir="ltr" className="font-mono text-[11px] text-slate-500">({c.package})</span></span>
                <span dir="ltr" className="font-mono text-[11px] text-amber-200">{c.from} → {c.to}</span>
              </li>
            ))}
          </ul>
          <p className="mt-3 text-[11px] leading-5 text-slate-500">
            {t('بعد أي ترقية أعد تطبيق المراحل:')} <code dir="ltr" className="rounded bg-slate-800 px-1 text-lime-200">sudo bash install/install.sh --phase 70</code> {t('ثم')} <code dir="ltr" className="rounded bg-slate-800 px-1 text-lime-200">--phase 80</code> {t('ثم')} <code dir="ltr" className="rounded bg-slate-800 px-1 text-lime-200">--phase 90</code>.
          </p>
        </Panel>
      )}

      <Panel title={t('كيف ترقّي بأمان؟')} hint={t('أداة واحدة في كل مرة ثم تحقّق')}>
        <ol className="list-inside list-decimal space-y-1.5 text-xs leading-6 text-slate-300">
          <li>{t('اقرأ دليل «التحديثات الآمنة» في تبويب الدليل (أو')} <code dir="ltr" className="rounded bg-slate-800 px-1 text-lime-200">backend/guides/08-updates.md</code>{t(').')}</li>
          <li>{t('رقِّ أداة واحدة فقط:')} <code dir="ltr" className="rounded bg-slate-800 px-1 text-lime-200">sudo apt install --only-upgrade &lt;package&gt;</code>{t(' ثم أعد تشغيل خدمتها من صفحة «الخدمات».')}</li>
          <li>{t('أعد تطبيق المراحل 70 و80 ثم شغّل المرحلة 90 للتحقق الشامل — وإن انكسر شيء فارجع بالإصدار السابق من apt.')}</li>
        </ol>
      </Panel>

      <Hint>
        {t('هذه الصفحة تعرض')} <code dir="ltr" className="rounded bg-slate-800 px-1 text-lime-200">/var/lib/defense-panel/updates.json</code>{t(' فقط (قراءة) دون تشغيل أي أمر. الفحص اليومي يكتب الملف ويضيف تنبيهاً عند توفّر تحديث أو تغيّر إصدار أو فشل الفحص.')}
      </Hint>
    </div>
  )
}

function ToolLine({ t: row }: { t: ToolRow }) {
  const { t } = useT()
  return (
    <tr>
      <td className="py-2.5 ps-2 font-semibold text-slate-100">{row.label}</td>
      <td dir="ltr" className="px-2 text-left font-mono text-[11px] text-slate-500">{row.package}</td>
      <td dir="ltr" className="px-2 text-left font-mono text-[11px] text-slate-300">{row.installed ?? '—'}</td>
      <td dir="ltr" className="px-2 text-left font-mono text-[11px] text-slate-300">{row.candidate ?? '—'}</td>
      <td className="pe-2">
        {row.update_available ? (
          <span className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[11px] font-semibold ${row.security ? 'border-amber-500/40 bg-amber-500/15 text-amber-200' : 'border-lime-500/40 bg-lime-500/10 text-lime-200'}`}>
            {row.security ? t('تحديث أمني متاح') : t('تحديث متاح')}
          </span>
        ) : row.installed ? (
          <span className="text-[11px] text-emerald-300">{t('محدّث')}</span>
        ) : (
          <span className="text-[11px] text-slate-500">{t('غير مثبّت')}</span>
        )}
      </td>
    </tr>
  )
}
