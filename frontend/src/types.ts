export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info'
export type CheckStatus = 'ok' | 'warn' | 'fail'

export interface InsightCommand {
  label: string
  cmd: string
  danger: boolean
}

export interface Insight {
  key: string
  name: string
  what: string
  why: string
  false_positive: 'low' | 'medium' | 'high'
  action: string
  risk?: Severity
  source?: string[]
  commands?: InsightCommand[]
}

export interface EventItem {
  id: number
  ts: string
  ingested_at: string
  source: string
  severity: Severity
  rule_id: string
  title: string
  summary: string
  entity?: string | null
  insight_key?: string | null
  insight?: Insight | null
  raw: string
  raw_parsed?: unknown
  ack: boolean
}

export interface SourceStatus {
  name: string
  label?: string
  purpose?: string
  feed?: string
  state: 'ok' | 'degraded' | 'down'
  detail: string
  last_poll?: string | null
  last_event_ts?: string | null
}

export type ServiceState = 'running' | 'stopped' | 'failed' | 'not-installed' | 'unknown'

export interface ServiceInfo {
  id: string
  unit: string
  label: string
  purpose: string
  state: ServiceState
  active: string
  sub_state: string
  load_state: string
  enabled: boolean
  unit_file_state: string
  pid: number | null
  uptime_seconds: number | null
  memory_bytes: number | null
  restarts: number
  error: string | null
}

export interface ServicesPayload {
  services: ServiceInfo[]
  actions: string[]
}

export interface ScoreInfo {
  score: number
  posture_score: number
  penalty: number
  open_high_24h: number
  band: 'good' | 'warn' | 'bad'
  label: string
  formula: string
}

export interface Check {
  id: string
  label: string
  status: CheckStatus
  detail: string
  hint: string
}

export interface PosturePayload {
  updated_at: string
  checked_at?: string
  score: number
  summary: { ok: number; warn: number; fail: number }
  checks: Check[]
}

export interface HistogramBucket {
  t: string
  n: number
  high: number
}

export interface Overview {
  time: string
  score: ScoreInfo
  severities: Record<string, number>
  open_severities: Record<string, number>
  sources: Record<string, number>
  histogram: HistogramBucket[]
  recent: EventItem[]
  statuses: SourceStatus[]
  posture: { summary?: { ok: number; warn: number; fail: number }; checks: Check[] }
}

export interface EventsPage {
  total: number
  limit: number
  offset: number
  items: EventItem[]
}

export interface Guide {
  slug: string
  title: string
  summary: string
  body: string
}

export interface UpdateInfo {
  tool: string
  label: string
  package: string
  installed: string
  candidate: string
  security: boolean
}

export interface UpdateChange {
  tool: string
  label: string
  package: string
  from: string
  to: string
}

export interface ToolRow {
  tool: string
  label: string
  package: string
  installed: string | null
  candidate: string | null
  update_available: boolean
  security: boolean
}

export interface PanelUpdate {
  current: string
  latest: string | null
  url: string
  update_available: boolean
  checked: boolean
}

export interface UpdatesPayload {
  available: boolean
  checked_at: string | null
  state: 'ok' | 'degraded' | 'never' | string
  detail: string
  updates: UpdateInfo[]
  changes: UpdateChange[]
  versions: Record<string, string>
  yara_checked: boolean
  panel: PanelUpdate
  tools: ToolRow[]
  check_command: string
  open_events: number
}

export interface AnalyzeFinding {
  id: string
  title: string
  severity: Severity
  evidence: string[]
  why: string
  action: string
}

export interface AnalyzeCommand {
  label: string
  cmd: string
  danger: boolean
}

export interface AnalyzeProcessFact {
  pid: string
  parent: string
  name: string
  path: string
  cmdline: string
  user: string
  uid: string
  euid: string
  cwd: string
  is_root: boolean
}

export interface AnalyzeResult {
  verdict: 'malicious' | 'suspicious' | 'review' | 'clean'
  verdict_label: string
  risk: Severity
  summary: string
  findings: AnalyzeFinding[]
  process_facts: AnalyzeProcessFact[]
  commands: AnalyzeCommand[]
  next_steps: string[]
  chars: number
}

export interface ScanResult {
  ok: boolean
  error?: string
  hits: { path: string; rule: string }[]
  inserted_events?: number
  target?: string
  rules_path?: string
}
