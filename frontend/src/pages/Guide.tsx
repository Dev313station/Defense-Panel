import { useEffect, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { BookOpen } from 'lucide-react'
import { api } from '../api'
import type { Guide } from '../types'
import { ErrorBox, Panel, Spinner } from '../components/Cards'
import { Markdown } from '../components/Markdown'
import { useT } from '../i18n'

export function GuidePage() {
  const { t, lang } = useT()
  const q = useQuery({
    queryKey: ['guides', lang],
    queryFn: () => api<{ guides: Guide[] }>('/api/guides'),
    staleTime: 5 * 60_000,
  })
  const [slug, setSlug] = useState<string>('')

  useEffect(() => {
    if (!slug && q.data?.guides.length) setSlug(q.data.guides[0].slug)
  }, [q.data, slug])

  if (q.isLoading) return <Spinner />
  if (q.error || !q.data) return <ErrorBox message={q.error instanceof Error ? q.error.message : t('تعذّر جلب الدليل')} />

  const guides = q.data.guides
  const active = guides.find((g) => g.slug === slug) ?? guides[0]

  return (
    <div className="grid gap-4 lg:grid-cols-[260px_1fr]">
      <Panel title={t('فصول الدليل')} hint={t('شرح عربي مبسّط لكل أداة وكيف تقرأ تنبيهاتها')}>
        <nav className="space-y-1">
          {guides.map((g) => (
            <button
              key={g.slug}
              onClick={() => setSlug(g.slug)}
              className={`flex w-full items-start gap-2 rounded-xl px-3 py-2.5 text-start text-sm transition ${
                active?.slug === g.slug
                  ? 'bg-lime-500/10 font-semibold text-lime-200 ring-1 ring-lime-500/30'
                  : 'text-slate-400 hover:bg-slate-800/50 hover:text-slate-200'
              }`}
            >
              <BookOpen className="mt-0.5 h-4 w-4 shrink-0" />
              <span>
                {g.title}
                <span className="mt-0.5 block text-[11px] font-normal leading-5 text-slate-500">{g.summary}</span>
              </span>
            </button>
          ))}
          {!guides.length && <p className="text-sm text-slate-500">{t('لا ملفات دليل في backend/guides.')}</p>}
        </nav>
      </Panel>

      <Panel>
        {active ? (
          <article>
            <h2 className="mb-1 text-xl font-black text-slate-100">{active.title}</h2>
            <p className="mb-4 border-b border-slate-800 pb-4 text-xs leading-6 text-slate-500">{active.summary}</p>
            <Markdown text={active.body} />
          </article>
        ) : (
          <p className="py-10 text-center text-sm text-slate-500">{t('لا يوجد محتوى.')}</p>
        )}
      </Panel>
    </div>
  )
}
