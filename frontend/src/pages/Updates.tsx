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

export function UpdatesPage() {
  const q = useQuery({
    queryKey: ['updates'],
    queryFn: () => api<UpdatesPayload>('/api/updates'),
    refetchInterval: 30_000,
  })

  if (q.isLoading) return <Spinner />
  if (q.error || !q.data) return <ErrorBox message={q.error instanceof Error ? q.error.message : 'تعذّر جلب حالة التحديثات'} />

  const d = q.data
  const pending = d.tools.filter((t) => t.update_available).length
  const installed = d.tools.filter((t) => t.installed).length
  const stateLabel = d.state === 'never' ? 'down' : d.state === 'ok' ? 'ok' : 'degraded'

  return (
    <div className="space-y-4">
      <Panel
        title="حالة الحزم والتحديثات"
        hint="آخر نتيجة من فحص التحديث اليومي (09:00) — تنبيه فقط: لا ترقية تلقائية ولا apt-mark hold"
        action={
          <span className="rounded-full border border-slate-800 bg-slate-900/60 px-2.5 py-1 text-[11px] text-slate-400">
            آخر فحص: {fmtRelative(d.checked_at)}
          </span>
        }
      >
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <StateBadge state={stateLabel} />
          <span className="rounded-full border border-slate-800 bg-slate-900/60 px-3 py-1 text-slate-300">
            مثبّت: {installed}/{d.tools.length}
          </span>
          {pending > 0 ? (
            <span className="flex items-center gap-1.5 rounded-full border border-amber-500/35 bg-amber-500/10 px-3 py-1 text-amber-200">
              <ArrowUpCircle className="h-3.5 w-3.5" /> تحديثات متاحة: {pending}
            </span>
          ) : (
            <span className="flex items-center gap-1.5 rounded-full border border-emerald-500/35 bg-emerald-500/10 px-3 py-1 text-emerald-200">
              <PackageCheck className="h-3.5 w-3.5" /> لا تحديثات متاحة لأدوات اللوحة
            </span>
          )}
          {d.open_events > 0 && (
            <Link to="/events?source=updates&ack=0" className="rounded-full border border-orange-500/40 bg-orange-500/10 px-3 py-1 font-semibold text-orange-200 hover:bg-orange-500/20">
              تنبيهات تحديثات مفتوحة: {d.open_events} ←
            </Link>
          )}
        </div>
        <p className="mt-3 text-xs leading-6 text-slate-300">{d.detail || '—'}</p>
        {d.available && !d.yara_checked && (
          <p className="mt-2 flex items-start gap-2 rounded-lg border border-amber-500/25 bg-amber-500/[0.05] p-2 text-[11px] leading-5 text-amber-200">
            <TriangleAlert className="mt-0.5 h-3.5 w-3.5 shrink-0" /> تعذّر فحص آخر إصدار YARA-X من GitHub في آخر فحص (شبكة؟).
          </p>
        )}
        <div className="mt-3 flex flex-wrap items-center gap-2 rounded-xl border border-slate-800 bg-black/40 p-2.5 text-xs">
          <span className="flex items-center gap-1.5 text-slate-400"><Clock className="h-3.5 w-3.5" /> لتشغيل الفحص الآن يدوياً:</span>
          <code dir="ltr" className="rounded bg-black/70 px-2 py-1 font-mono text-[11px] text-lime-200">{d.check_command}</code>
          <CopyButton text={d.check_command} />
        </div>
      </Panel>

      <Panel
        title="إصدار لوحة الرصد والدفاع"
        hint="فحص قراءة فقط لآخر إصدار منشور في مستودع GitHub — لا تنزيل ولا ترقية تلقائية"
        action={
          <a href={REPO_URL} target="_blank" rel="noopener noreferrer"
            className="flex items-center gap-1.5 rounded-full border border-slate-800 bg-slate-900/60 px-2.5 py-1 text-[11px] text-slate-300 hover:border-lime-500/50 hover:text-lime-200">
            <Github className="h-3.5 w-3.5" /> المستودع
          </a>
        }
      >
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <span className="rounded-full border border-slate-800 bg-slate-900/60 px-3 py-1 text-slate-300">
            المثبّت: <b dir="ltr" className="font-mono text-lime-200">v{d.panel.current}</b>
          </span>
          {d.panel.update_available ? (
            <span className="flex items-center gap-1.5 rounded-full border border-orange-500/40 bg-orange-500/10 px-3 py-1 font-semibold text-orange-200">
              <ArrowUpCircle className="h-3.5 w-3.5" /> إصدار أحدث متاح: <span dir="ltr">v{d.panel.latest}</span>
            </span>
          ) : d.panel.checked ? (
            <span className="flex items-center gap-1.5 rounded-full border border-emerald-500/35 bg-emerald-500/10 px-3 py-1 text-emerald-200">
              <PackageCheck className="h-3.5 w-3.5" /> هذه أحدث نسخة منشورة
            </span>
          ) : (
            <span className="rounded-full border border-slate-800 bg-slate-900/60 px-3 py-1 text-slate-400">
              لم يُفحص المستودع في آخر فحص (شبكة؟)
            </span>
          )}
          <a href={d.panel.url} target="_blank" rel="noopener noreferrer"
            className="flex items-center gap-1.5 rounded-full border border-slate-800 px-3 py-1 text-[11px] text-slate-300 hover:border-lime-500/50 hover:text-lime-200">
            صفحة الإصدار على GitHub <ExternalLink className="h-3 w-3" />
          </a>
        </div>
        {d.panel.update_available && (
          <div className="mt-3 rounded-xl border border-orange-500/30 bg-orange-500/[0.05] p-3 text-xs leading-6 text-orange-100">
            <p className="font-semibold">لتحديث اللوحة يدوياً:</p>
            <ol className="mt-1 list-inside list-decimal space-y-1 text-[11px] text-slate-300">
              <li>اقرأ ملاحظات الإصدار في صفحة الإصدار أعلاه.</li>
              <li>اسحب آخر نسخة من المستودع داخل مجلد اللوحة: <code dir="ltr" className="rounded bg-black/60 px-1 text-lime-200">git pull</code></li>
              <li>أعد المراحل: <code dir="ltr" className="rounded bg-black/60 px-1 text-lime-200">sudo bash install/install.sh --phase 70</code> ثم <code dir="ltr" className="rounded bg-black/60 px-1 text-lime-200">--phase 80</code> ثم <code dir="ltr" className="rounded bg-black/60 px-1 text-lime-200">--phase 90</code>.</li>
            </ol>
          </div>
        )}
      </Panel>

      <Panel title="أدوات اللوحة وحزمها" hint="الإصدار المثبّت مقابل المتاح في المستودعات + إصدار YARA-X من GitHub">
        <div className="overflow-x-auto">
          <table className="w-full text-right text-sm">
            <thead className="text-[11px] text-slate-500">
              <tr className="border-b border-slate-800">
                <th className="py-2 pl-2 font-medium">الأداة</th>
                <th className="px-2 font-medium">الحزمة</th>
                <th className="px-2 font-medium">المثبّت</th>
                <th className="px-2 font-medium">المتاح</th>
                <th className="pr-2 font-medium">الحالة</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {d.tools.map((t) => <ToolLine key={t.package} t={t} />)}
            </tbody>
          </table>
        </div>
      </Panel>

      {d.changes.length > 0 && (
        <Panel title="تغيّرات الإصدارات منذ آخر فحص" hint="أداة تغيّر إصدارها غالباً تحتاج إعادة تطبيق الترقيع (70 ثم 80 ثم 90)">
          <ul className="space-y-2">
            {d.changes.map((c) => (
              <li key={c.package} className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-amber-500/25 bg-amber-500/[0.04] px-3 py-2 text-xs">
                <span className="font-semibold text-slate-100">{c.label} <span dir="ltr" className="font-mono text-[11px] text-slate-500">({c.package})</span></span>
                <span dir="ltr" className="font-mono text-[11px] text-amber-200">{c.from} → {c.to}</span>
              </li>
            ))}
          </ul>
          <p className="mt-3 text-[11px] leading-5 text-slate-500">
            بعد أي ترقية أعد تطبيق المراحل: <code dir="ltr" className="rounded bg-slate-800 px-1 text-lime-200">sudo bash install/install.sh --phase 70</code> ثم <code dir="ltr" className="rounded bg-slate-800 px-1 text-lime-200">--phase 80</code> ثم <code dir="ltr" className="rounded bg-slate-800 px-1 text-lime-200">--phase 90</code>.
          </p>
        </Panel>
      )}

      <Panel title="كيف ترقّي بأمان؟" hint="أداة واحدة في كل مرة ثم تحقّق">
        <ol className="list-inside list-decimal space-y-1.5 text-xs leading-6 text-slate-300">
          <li>اقرأ دليل «التحديثات الآمنة» في تبويب الدليل (أو <code dir="ltr" className="rounded bg-slate-800 px-1 text-lime-200">backend/guides/08-updates.md</code>).</li>
          <li>رقِّ أداة واحدة فقط: <code dir="ltr" className="rounded bg-slate-800 px-1 text-lime-200">sudo apt install --only-upgrade &lt;package&gt;</code> ثم أعد تشغيل خدمتها من صفحة «الخدمات».</li>
          <li>أعد تطبيق المراحل 70 و80 ثم شغّل المرحلة 90 للتحقق الشامل — وإن انكسر شيء فارجع بالإصدار السابق من apt.</li>
        </ol>
      </Panel>

      <Hint>
        هذه الصفحة تعرض <code dir="ltr" className="rounded bg-slate-800 px-1 text-lime-200">/var/lib/defense-panel/updates.json</code> فقط (قراءة) دون تشغيل أي أمر.
        الفحص اليومي يكتب الملف ويضيف تنبيهاً عند توفّر تحديث أو تغيّر إصدار أو فشل الفحص.
      </Hint>
    </div>
  )
}

function ToolLine({ t }: { t: ToolRow }) {
  return (
    <tr>
      <td className="py-2.5 pl-2 font-semibold text-slate-100">{t.label}</td>
      <td dir="ltr" className="px-2 text-left font-mono text-[11px] text-slate-500">{t.package}</td>
      <td dir="ltr" className="px-2 text-left font-mono text-[11px] text-slate-300">{t.installed ?? '—'}</td>
      <td dir="ltr" className="px-2 text-left font-mono text-[11px] text-slate-300">{t.candidate ?? '—'}</td>
      <td className="pr-2">
        {t.update_available ? (
          <span className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[11px] font-semibold ${t.security ? 'border-amber-500/40 bg-amber-500/15 text-amber-200' : 'border-lime-500/40 bg-lime-500/10 text-lime-200'}`}>
            {t.security ? 'تحديث أمني متاح' : 'تحديث متاح'}
          </span>
        ) : t.installed ? (
          <span className="text-[11px] text-emerald-300">محدّث</span>
        ) : (
          <span className="text-[11px] text-slate-500">غير مثبّت</span>
        )}
      </td>
    </tr>
  )
}
