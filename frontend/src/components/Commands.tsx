import { useState } from 'react'
import { Check, Copy, TriangleAlert } from 'lucide-react'
import type { InsightCommand } from '../types'

export async function copyText(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text)
      return true
    }
  } catch {
    /* fall through to the legacy path */
  }
  const ta = document.createElement('textarea')
  try {
    ta.value = text
    ta.style.position = 'fixed'
    ta.style.opacity = '0'
    document.body.appendChild(ta)
    ta.select()
    return document.execCommand('copy')
  } catch {
    return false
  } finally {
    ta.remove()
  }
}

export function CopyButton({ text, label = 'نسخ', className = '' }: { text: string; label?: string; className?: string }) {
  const [copied, setCopied] = useState(false)
  return (
    <button
      type="button"
      onClick={async () => {
        const ok = await copyText(text)
        if (ok) {
          setCopied(true)
          window.setTimeout(() => setCopied(false), 1600)
        }
      }}
      className={`inline-flex shrink-0 items-center gap-1 rounded-md border border-slate-700 bg-slate-900/70 px-2 py-1 text-[11px] font-semibold text-slate-300 transition hover:border-lime-500/50 hover:text-lime-200 ${className}`}
      title={copied ? 'نُسخ إلى الحافظة' : 'نسخ الأمر'}
    >
      {copied ? <Check className="h-3 w-3 text-emerald-300" /> : <Copy className="h-3 w-3" />}
      {copied ? 'نُسخ' : label}
    </button>
  )
}

export function CommandList({ commands, title = 'أوامر جاهزة', note }: { commands?: InsightCommand[] | null; title?: string; note?: string }) {
  if (!commands?.length) return null
  return (
    <div className="mt-2 space-y-2 rounded-xl border border-slate-800 bg-black/40 p-3">
      <p className="text-[11px] font-semibold text-slate-400">{title} <span className="font-normal text-slate-500">— انسخ ونفّذ في طرفيتك بنفسك</span></p>
      {note && <p className="rounded-lg border border-lime-500/20 bg-lime-500/[0.04] p-2 text-[11px] leading-5 text-slate-300">{note}</p>}
      <ul className="space-y-2">
        {commands.map((c, i) => (
          <li key={`${c.cmd}-${i}`} className={`rounded-lg border p-2 ${c.danger ? 'border-rose-500/30 bg-rose-500/[0.05]' : 'border-slate-800 bg-slate-950/50'}`}>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="flex items-center gap-1.5 text-[11px] font-semibold text-slate-300">
                {c.danger && <TriangleAlert className="h-3.5 w-3.5 text-rose-300" />}
                {c.label}
                {c.danger && <span className="rounded-full border border-rose-500/40 bg-rose-500/10 px-1.5 py-0.5 text-[10px] text-rose-200">خطِر — نفّذها بنفسك</span>}
              </span>
              <CopyButton text={c.cmd} />
            </div>
            <p dir="ltr" className="mt-1.5 overflow-x-auto whitespace-pre-wrap break-all rounded bg-black/60 px-2 py-1.5 text-left font-mono text-[11px] leading-5 text-lime-200/90">{c.cmd}</p>
          </li>
        ))}
      </ul>
    </div>
  )
}
