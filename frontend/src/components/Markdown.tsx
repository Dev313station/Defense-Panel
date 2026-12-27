import type { ReactNode } from 'react'

/** Minimal, safe Markdown renderer for the bundled Arabic guides (no raw HTML). */
export function Markdown({ text }: { text: string }) {
  const lines = text.split('\n')
  const blocks: ReactNode[] = []
  let code: string[] | null = null
  let list: string[] = []
  let key = 0

  const flushList = () => {
    if (!list.length) return
    const items = list
    list = []
    blocks.push(
      <ul key={`ul-${key++}`} className="my-2 space-y-1.5 pe-4">
        {items.map((li, i) => (
          <li key={i} className="relative pe-3 text-slate-300 before:absolute before:start-0 before:top-2.5 before:h-1.5 before:w-1.5 before:rounded-full before:bg-lime-400/70">
            <Inline text={li} />
          </li>
        ))}
      </ul>,
    )
  }
  const flushCode = () => {
    if (!code) return
    const body = code.join('\n')
    code = null
    blocks.push(
      <pre key={`pre-${key++}`} dir="ltr" className="my-2 overflow-x-auto rounded-xl border border-slate-800 bg-black/50 p-3 text-left text-xs leading-6 text-lime-100">
        <code>{body}</code>
      </pre>,
    )
  }

  for (const raw of lines) {
    const line = raw.replace(/\s+$/, '')
    if (line.startsWith('```')) {
      if (code) flushCode()
      else {
        flushList()
        code = []
      }
      continue
    }
    if (code) {
      code.push(raw)
      continue
    }
    if (/^\s*[-*]\s+/.test(line)) {
      list.push(line.replace(/^\s*[-*]\s+/, ''))
      continue
    }
    flushList()
    if (line.startsWith('### ')) blocks.push(<h4 key={key++} className="mt-4 mb-1 font-bold text-slate-100">{line.slice(4)}</h4>)
    else if (line.startsWith('## ')) blocks.push(<h3 key={key++} className="mt-4 mb-1 text-lg font-bold text-lime-200">{line.slice(3)}</h3>)
    else if (line.trim() !== '') blocks.push(<p key={key++} className="my-2 leading-7 text-slate-300"><Inline text={line} /></p>)
  }
  flushList()
  flushCode()
  return <div className="text-sm">{blocks}</div>
}

function Inline({ text }: { text: string }) {
  const parts = text.split(/(`[^`]+`|\*\*[^*]+\*\*)/g)
  return (
    <>
      {parts.map((p, i) => {
        if (p.startsWith('`') && p.endsWith('`') && p.length > 1) {
          return (
            <code key={i} dir="ltr" className="mx-0.5 inline-block rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[11px] text-lime-200">
              {p.slice(1, -1)}
            </code>
          )
        }
        if (p.startsWith('**') && p.endsWith('**') && p.length > 4) {
          return <strong key={i} className="font-semibold text-slate-100">{p.slice(2, -2)}</strong>
        }
        return <span key={i}>{p}</span>
      })}
    </>
  )
}
