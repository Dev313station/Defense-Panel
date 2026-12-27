import { useEffect, useState } from 'react'
import { Navigate, Route, Routes } from 'react-router-dom'
import { clearToken, getToken, verifyToken } from './api'
import { Layout } from './components/Layout'
import { Spinner } from './components/Cards'
import { Login } from './pages/Login'
import { OverviewPage } from './pages/Overview'
import { EventsPage } from './pages/Events'
import { SourcesPage } from './pages/Sources'
import { PosturePage } from './pages/Posture'
import { ServicesPage } from './pages/Services'
import { UpdatesPage } from './pages/Updates'
import { AnalyzerPage } from './pages/Analyzer'
import { ScanPage } from './pages/Scan'
import { GuidePage } from './pages/Guide'
import { useT } from './i18n'

export function App() {
  const { t } = useT()
  const [checking, setChecking] = useState(() => Boolean(getToken()))
  const [authed, setAuthed] = useState(false)

  useEffect(() => {
    const tk = getToken()
    if (!tk) return
    let alive = true
    verifyToken(tk)
      .then((ok) => {
        if (!alive) return
        if (!ok) clearToken()
        setAuthed(ok)
      })
      .catch(() => alive && setAuthed(false))
      .finally(() => alive && setChecking(false))
    return () => {
      alive = false
    }
  }, [])

  if (checking) return <Spinner label={t('جارٍ التحقق من الجلسة…')} />
  if (!authed) return <Login onDone={() => setAuthed(true)} />

  return (
    <Routes>
      <Route element={<Layout />}>
        <Route index element={<OverviewPage />} />
        <Route path="events" element={<EventsPage />} />
        <Route path="sources" element={<SourcesPage />} />
        <Route path="posture" element={<PosturePage />} />
        <Route path="services" element={<ServicesPage />} />
        <Route path="updates" element={<UpdatesPage />} />
        <Route path="analyzer" element={<AnalyzerPage />} />
        <Route path="scan" element={<ScanPage />} />
        <Route path="guide" element={<GuidePage />} />
      </Route>
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  )
}
