import { useState } from 'react'
import { useMutation } from '@tanstack/react-query'
import { FileSearch, Search, ShieldAlert, ShieldCheck } from 'lucide-react'
import { api } from '../api'
import type { ScanResult } from '../types'
import { ErrorBox, Hint, Panel } from '../components/Cards'
import { useT } from '../i18n'

export function ScanPage() {
  const { t } = useT()
  const [path, setPath] = useState('')
  const mut = useMutation({
    mutationFn: (p: string) => api<ScanResult>('/api/scan', { method: 'POST', body: JSON.stringify({ path: p }) }),
  })

  const submit = () => {
    const p = path.trim()
    if (p) mut.mutate(p)
  }

  const r = mut.data

  return (
    <div className="space-y-4">
      <Panel title={t('فحص ملفات أو مجلد بقواعد YARA-X')} hint={t('يبحث عن أنماط برمجيات خبيثة معروفة (EICAR وغيرها) بالبصمات لا بالاسم')}>
        <div className="flex gap-2">
          <div className="relative flex-1">
            <FileSearch className="pointer-events-none absolute start-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
            <input
              dir="ltr"
              value={path}
              onChange={(e) => setPath(e.target.value)}
              onKeyDown={(e) => e.key === 'Enter' && submit()}
              placeholder="~/Downloads"
              className="w-full rounded-xl border border-slate-700 bg-slate-950/70 py-2.5 ps-10 pe-3 text-left font-mono text-sm text-lime-100 outline-none focus:border-lime-500/60"
            />
          </div>
          <button
            onClick={submit}
            disabled={mut.isPending || !path.trim()}
            className="flex items-center gap-2 rounded-xl bg-lime-500 px-5 py-2.5 text-sm font-bold text-slate-950 hover:bg-lime-400 disabled:opacity-50"
          >
            <Search className="h-4 w-4" /> {mut.isPending ? t('جارٍ الفحص…') : t('افحص')}
          </button>
        </div>
        <div className="mt-3 flex flex-wrap gap-2 text-[11px] text-slate-400">
          {['/tmp', '~/Downloads', '/media'].map((p) => (
            <button key={p} onClick={() => setPath(p)} className="rounded-full border border-slate-700 px-2.5 py-1 font-mono hover:border-lime-500/50 hover:text-lime-200">{p}</button>
          ))}
        </div>
      </Panel>

      {mut.error && <ErrorBox message={mut.error instanceof Error ? mut.error.message : t('فشل الفحص')} />}

      {r && !r.ok && <ErrorBox message={r.error ?? t('فشل الفحص')} />}

      {r && r.ok && (
        <Panel
          title={r.hits.length ? t('نتيجة الفحص: {n} تطابق', { n: r.hits.length }) : t('نتيجة الفحص: لا تطابقات')}
          hint={r.target ? t('الهدف: {target}', { target: r.target }) : undefined}
        >
          {!r.hits.length ? (
            <div className="flex items-center gap-3 rounded-xl border border-emerald-500/25 bg-emerald-500/[0.05] p-4 text-sm text-emerald-200">
              <ShieldCheck className="h-5 w-5 shrink-0" />
              <div>
                {t('لم تُطابق القواعد الحالية أي ملف في هذا المسار.')}
                <p className="mt-1 text-[11px] leading-5 text-emerald-200/70">{t('«لا تطابق» لا يعني «آمن». الفحص يغطي القواعد المعروفة فقط؛ البرمجيات الجديدة أو المُعدّلة قد تمر دون كشف.')}</p>
              </div>
            </div>
          ) : (
            <>
              <ul className="space-y-2">
                {r.hits.map((h, i) => (
                  <li key={i} className="flex items-start gap-2.5 rounded-xl border border-orange-500/25 bg-orange-500/[0.05] p-3">
                    <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-orange-300" />
                    <div className="min-w-0">
                      <p dir="ltr" className="break-all text-left text-xs font-semibold text-orange-200">{h.path}</p>
                      <p dir="ltr" className="mt-0.5 text-left font-mono text-[11px] text-slate-400">rule: {h.rule}</p>
                    </div>
                  </li>
                ))}
              </ul>
              <p className="mt-3 text-xs text-slate-400">
                {(r.inserted_events ?? 0) > 0
                  ? t('أُضيف {n} تنبيه جديد إلى سجلّ التنبيهات.', { n: r.inserted_events })
                  : t('كل التطابقات كانت مسجّلة مسبقاً في سجلّ التنبيهات.')}
              </p>
            </>
          )}
          {r.rules_path && <p dir="ltr" className="mt-3 text-left font-mono text-[10px] text-slate-600">rules: {r.rules_path}</p>}
        </Panel>
      )}

      <Hint>
        {t('عند ظهور تطابق:')} <b>{t('لا تشغّل الملف')}</b>{t('. انقله لمجلد معزول، ارفع بصمته إلى VirusTotal، وافحص كيف وصل إلى جهازك. فحص مجلد ضخم قد يستغرق وقتاً؛ ابدأ بملف أو مجلد صغير.')}
      </Hint>
    </div>
  )
}
