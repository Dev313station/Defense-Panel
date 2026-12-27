import { Link, NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import {
  ArrowUpCircle, BellRing, BookOpen, FileSearch, Github, Languages, LayoutDashboard, LogOut, Radar, ScanSearch, Server, ShieldCheck, ShieldHalf,
} from 'lucide-react'
import { api, clearToken } from '../api'
import type { UpdatesPayload } from '../types'
import { AUTHOR, REPO_URL } from '../lib/links'
import { LANG_TOGGLE, useT } from '../i18n'

const NAV = [
  { to: '/', label: 'نظرة عامة', icon: LayoutDashboard, end: true, hint: 'درجة الوضع وآخر الأحداث' },
  { to: '/events', label: 'التنبيهات', icon: BellRing, end: false, hint: 'كل التنبيهات الموحّدة مع الشرح' },
  { to: '/sources', label: 'المصادر', icon: Radar, end: false, hint: 'حالة الأدوات الست' },
  { to: '/posture', label: 'التحصين', icon: ShieldCheck, end: false, hint: 'فحوصات الجهاز والخدمات' },
  { to: '/services', label: 'الخدمات', icon: Server, end: false, hint: 'حالة الخدمات الحقيقية والتحكم بها' },
  { to: '/updates', label: 'التحديثات', icon: ArrowUpCircle, end: false, hint: 'حالة حزم أدوات اللوحة والتحديثات المتاحة' },
  { to: '/analyzer', label: 'المحلّل', icon: ScanSearch, end: false, hint: 'الصق نتائج فحص واحصل على حكم وتوصية وأوامر' },
  { to: '/scan', label: 'فحص الملفات', icon: FileSearch, end: false, hint: 'YARA-X على أي مسار' },
  { to: '/guide', label: 'الدليل', icon: BookOpen, end: false, hint: 'شرح كامل لكل تنبيه وأداة' },
]

export function Layout() {
  const { t, lang, setLang } = useT()
  const loc = useLocation()
  const nav = useNavigate()
  const current = NAV.find((n) => (n.end ? loc.pathname === n.to : loc.pathname.startsWith(n.to))) ?? NAV[0]

  const health = useQuery({
    queryKey: ['health', lang],
    queryFn: () => api<{ ok: boolean; version?: string }>('/api/health'),
    refetchInterval: 60_000,
    retry: false,
  })
  const updates = useQuery({
    queryKey: ['updates', lang],
    queryFn: () => api<UpdatesPayload>('/api/updates'),
    refetchInterval: 60_000,
    retry: false,
  })
  const panelUpdate = updates.data?.panel?.update_available ? updates.data.panel : null

  const toggleLang = () => setLang(lang === 'ar' ? 'en' : 'ar')

  return (
    <div className="flex min-h-screen">
      <aside className="sticky top-0 hidden h-screen w-64 shrink-0 flex-col overflow-y-auto border-e border-neutral-800/80 bg-black/55 px-4 py-5 backdrop-blur lg:flex">
        <div className="mb-6 flex items-center gap-3 px-2">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-lime-500/15 text-lime-300 ring-1 ring-lime-500/30">
            <ShieldHalf className="h-5 w-5" />
          </div>
          <div>
            <div className="text-sm font-bold text-slate-100">{t('لوحة الرصد والدفاع')}</div>
            <div className="text-[11px] text-slate-500">{t('تطوير ونشر')} · <span dir="ltr">{AUTHOR}</span></div>
          </div>
        </div>
        <nav className="space-y-1">
          {NAV.map((n) => (
            <NavLink
              key={n.to}
              to={n.to}
              end={n.end}
              title={t(n.hint)}
              className={({ isActive }) =>
                `group flex items-center gap-3 rounded-xl px-3 py-2.5 text-sm transition ${
                  isActive
                    ? 'bg-lime-500/10 font-semibold text-lime-200 ring-1 ring-lime-500/30'
                    : 'text-slate-400 hover:bg-slate-800/60 hover:text-slate-200'
                }`
              }
            >
              <n.icon className="h-[18px] w-[18px]" />
              {t(n.label)}
            </NavLink>
          ))}
        </nav>
        <div className="mt-auto space-y-3 px-2">
          <button
            type="button"
            onClick={toggleLang}
            title={t('تبديل اللغة')}
            className="flex w-full items-center justify-between gap-2 rounded-xl border border-slate-800 px-3 py-2 text-xs text-slate-300 transition hover:border-lime-500/40 hover:text-lime-200"
          >
            <span className="flex items-center gap-2"><Languages className="h-4 w-4" /> {LANG_TOGGLE[lang]}</span>
            <span dir="ltr" className="font-mono text-[10px] text-slate-500">{lang === 'ar' ? 'AR' : 'EN'}</span>
          </button>
          <a
            href={REPO_URL}
            target="_blank"
            rel="noopener noreferrer"
            className="flex items-center justify-between gap-2 rounded-xl border border-slate-800 px-3 py-2 text-xs text-slate-400 transition hover:border-lime-500/40 hover:text-lime-200"
          >
            <span className="flex items-center gap-2"><Github className="h-4 w-4" /> {t('المستودع على GitHub')}</span>
            {health.data?.version && <span dir="ltr" className="font-mono text-[10px] text-slate-500">v{health.data.version}</span>}
          </a>
          {panelUpdate && (
            <Link
              to="/updates"
              className="flex items-center gap-2 rounded-xl border border-orange-500/40 bg-orange-500/10 px-3 py-2 text-[11px] font-semibold text-orange-200 hover:bg-orange-500/20"
            >
              <ArrowUpCircle className="h-4 w-4 shrink-0" /> {t('تحديث اللوحة متاح: v{latest}', { latest: panelUpdate.latest })}
            </Link>
          )}
          <div className="rounded-xl border border-neutral-800 bg-black/40 p-3 text-[11px] leading-5 text-slate-400">
            <span className="mb-1 flex items-center gap-1.5 font-semibold text-emerald-300">
              <span className="live-dot inline-block h-2 w-2 rounded-full bg-emerald-400" /> {t('يعمل محلياً فقط')}
            </span>
            {t('لا يخرج أي شيء من جهازك. العنوان 127.0.0.1:8787.')}
          </div>
          <button
            onClick={() => {
              clearToken()
              nav('/')
              window.location.reload()
            }}
            className="flex w-full items-center justify-center gap-2 rounded-xl border border-slate-800 px-3 py-2 text-xs text-slate-400 hover:border-rose-500/40 hover:text-rose-300"
          >
            <LogOut className="h-4 w-4" /> {t('خروج وإزالة التوكن المحلي')}
          </button>
        </div>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-20 border-b border-neutral-800/70 bg-[#050604]/85 px-5 py-3.5 backdrop-blur">
          <div className="flex items-center justify-between gap-4">
            <div>
              <h1 className="text-lg font-bold text-slate-100">{t(current.label)}</h1>
              <p className="text-xs text-slate-500">{t(current.hint)}</p>
            </div>
            <div className="flex items-center gap-2">
              {panelUpdate && (
                <Link
                  to="/updates"
                  className="flex items-center gap-1.5 rounded-full border border-orange-500/40 bg-orange-500/10 px-3 py-1.5 text-[11px] font-semibold text-orange-200 hover:bg-orange-500/20"
                >
                  <ArrowUpCircle className="h-3.5 w-3.5" /> {t('تحديث اللوحة: v{latest}', { latest: panelUpdate.latest })}
                </Link>
              )}
              <button
                type="button"
                onClick={toggleLang}
                title={t('تبديل اللغة')}
                className="flex items-center gap-1.5 rounded-full border border-slate-800 bg-slate-900/60 px-3 py-1.5 text-[11px] text-slate-300 hover:border-lime-500/40 hover:text-lime-200"
              >
                <Languages className="h-3.5 w-3.5" /> {LANG_TOGGLE[lang]}
              </button>
              <span className="hidden items-center gap-2 rounded-full border border-slate-800 bg-slate-900/60 px-3 py-1.5 text-[11px] text-slate-400 sm:flex">
                <span className="live-dot inline-block h-1.5 w-1.5 rounded-full bg-lime-400" /> {t('تحديث تلقائي')}
              </span>
            </div>
          </div>
          <nav className="mt-3 flex gap-1.5 overflow-x-auto lg:hidden">
            {NAV.map((n) => (
              <NavLink key={n.to} to={n.to} end={n.end}
                className={({ isActive }) => `whitespace-nowrap rounded-lg px-2.5 py-1 text-xs ${isActive ? 'bg-lime-500/15 text-lime-200' : 'text-slate-400'}`}>
                {t(n.label)}
              </NavLink>
            ))}
          </nav>
        </header>
        <main className="mx-auto w-full max-w-7xl flex-1 px-4 py-5 sm:px-6">
          <Outlet />
        </main>
      </div>
    </div>
  )
}
