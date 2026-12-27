import { useState } from 'react'
import { KeyRound, Languages, ShieldHalf } from 'lucide-react'
import { setToken, verifyToken } from '../api'
import { LANG_TOGGLE, useT } from '../i18n'

export function Login({ onDone }: { onDone: () => void }) {
  const { t, lang, setLang } = useT()
  const [value, setValue] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  const submit = async () => {
    const tk = value.trim()
    if (!tk) {
      setError(t('أدخل التوكن'))
      return
    }
    setBusy(true)
    setError('')
    try {
      const ok = await verifyToken(tk)
      if (!ok) {
        setError(t('التوكن غير صحيح. اقرأه على الجهاز: sudo cat /etc/defense-panel/token'))
        return
      }
      setToken(tk)
      onDone()
    } catch {
      setError(t('تعذّر الاتصال بالخدمة المحلية (هل defense-panel-api يعمل؟)'))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="flex min-h-screen items-center justify-center p-4">
      <div className="w-full max-w-md rounded-2xl border border-neutral-800 bg-[#0b0d08]/90 p-7 shadow-2xl backdrop-blur-sm">
        <div className="mb-5 flex items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="flex h-11 w-11 items-center justify-center rounded-2xl bg-lime-500/15 text-lime-300 ring-1 ring-lime-500/30">
              <ShieldHalf className="h-6 w-6" />
            </div>
            <div>
              <h1 className="text-lg font-bold">{t('لوحة الرصد والدفاع')}</h1>
              <p className="text-xs text-slate-500">{t('الوصول محلي ومحمي بتوكن')}</p>
            </div>
          </div>
          <button
            type="button"
            onClick={() => setLang(lang === 'ar' ? 'en' : 'ar')}
            title={t('تبديل اللغة')}
            className="flex shrink-0 items-center gap-1.5 rounded-full border border-slate-800 bg-slate-900/60 px-2.5 py-1 text-[11px] text-slate-300 hover:border-lime-500/40 hover:text-lime-200"
          >
            <Languages className="h-3.5 w-3.5" /> {LANG_TOGGLE[lang]}
          </button>
        </div>
        <label className="mb-1.5 block text-xs text-slate-400">{t('توكن الوصول')}</label>
        <div className="flex gap-2">
          <div className="relative flex-1">
            <KeyRound className="pointer-events-none absolute start-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
            <input
              dir="ltr"
              type="password"
              autoFocus
              value={value}
              onChange={(e) => setValue(e.target.value)}
              onKeyDown={(e) => e.key === 'Enter' && submit()}
              placeholder="dp-…"
              className="w-full rounded-xl border border-slate-700 bg-slate-950/70 py-2.5 ps-10 pe-3 text-left font-mono text-sm text-lime-100 outline-none focus:border-lime-500/60"
            />
          </div>
          <button
            onClick={submit}
            disabled={busy}
            className="rounded-xl bg-lime-500 px-5 py-2.5 text-sm font-bold text-slate-950 transition hover:bg-lime-400 disabled:opacity-50"
          >
            {busy ? '…' : t('دخول')}
          </button>
        </div>
        {error && <p className="mt-3 text-xs leading-6 text-rose-300">{error}</p>}
        <p className="mt-4 rounded-xl border border-slate-800 bg-slate-950/50 p-3 text-[11px] leading-6 text-slate-500">
          {t('تجد التوكن في')} <code dir="ltr" className="rounded bg-slate-800 px-1 text-lime-200">/etc/defense-panel/token</code>.
          {t('اطلبه بأمر:')} <code dir="ltr" className="rounded bg-slate-800 px-1 text-lime-200">sudo cat /etc/defense-panel/token</code>
        </p>
      </div>
    </div>
  )
}
