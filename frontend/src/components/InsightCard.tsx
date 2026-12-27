import { AlertTriangle, CheckCircle2, HelpCircle, Lightbulb } from 'lucide-react'
import type { Insight } from '../types'
import { FP_LABEL } from '../lib/format'
import { CommandList } from './Commands'

const COMMANDS_NOTE =
  'بُنيت هذه الأوامر لحظة رصد الحدث: اتصال قصير العمر قد لا يظهر في ss لاحقاً (grep الفارغ طبيعي ولا يعني خطأً). ' +
  'أمر journalctl يعرض آخر 200 سطر من سجل خدمة Falco ويصفّيها برقم الـpid (كل ما سجّلته Falco عن هذه العملية بصيغة JSON كاملة؛ إن كان الحدث من osquery فقط فسيكون فارغاً — سجل Falco يخص تنبيهات Falco)، ' +
  'وأمر osqueryi يجلب بطاقة العملية الدقيقة (المستخدم/uid، الأب، المجلد، سطر الأمر الكامل). ' +
  'انسخ مخرجات أي أمر وألصقها في صفحة «المحلّل» للحصول على حكم أدق.'

export function InsightCard({ insight, compact = false }: { insight?: Insight | null; compact?: boolean }) {
  if (!insight) {
    return (
      <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-3 text-sm text-slate-400">
        <HelpCircle className="mb-1 inline h-4 w-4" /> لا يوجد شرح مضبوط لهذا التنبيه بعد.
      </div>
    )
  }
  const fpColor =
    insight.false_positive === 'high'
      ? 'text-amber-300 bg-amber-500/10 border-amber-500/30'
      : insight.false_positive === 'medium'
        ? 'text-sky-300 bg-sky-500/10 border-sky-500/30'
        : 'text-emerald-300 bg-emerald-500/10 border-emerald-500/30'

  return (
    <div className="rounded-xl border border-lime-500/20 bg-gradient-to-br from-slate-900/90 to-slate-900/50 p-4 text-sm leading-7">
      <div className="mb-2 flex flex-wrap items-center gap-2">
        <Lightbulb className="h-4 w-4 text-lime-300" />
        <span className="font-bold text-lime-200">{insight.name}</span>
        <span className={`rounded-full border px-2 py-0.5 text-[11px] ${fpColor}`}>
          احتمال إنذار كاذب: {FP_LABEL[insight.false_positive] ?? insight.false_positive}
        </span>
      </div>
      <div className="space-y-2 text-slate-300">
        <p><span className="font-semibold text-slate-200">ما حدث: </span>{insight.what}</p>
        {!compact && (
          <p><span className="font-semibold text-slate-200">لماذا يهم: </span>{insight.why}</p>
        )}
        <p className="flex gap-1.5 rounded-lg bg-emerald-500/5 p-2 text-emerald-100/90">
          <CheckCircle2 className="mt-1 h-4 w-4 shrink-0 text-emerald-300" />
          <span><span className="font-semibold">ماذا تفعل: </span>{insight.action}</span>
        </p>
        {!compact && <CommandList commands={insight.commands} note={COMMANDS_NOTE} />}
        {insight.false_positive === 'high' && !compact && (
          <p className="flex gap-1.5 text-amber-200/90">
            <AlertTriangle className="mt-1 h-4 w-4 shrink-0" />
            <span>احتمال كونه نشاطاً طبيعياً مرتفع: لا تتجاهل التنبيه دون التحقق من العملية والوقت.</span>
          </p>
        )}
      </div>
    </div>
  )
}
