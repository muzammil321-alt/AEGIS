// AEGIS services layer — talks to the real FastAPI backend.
// Every type below mirrors the actual JSON returned by backend/main.py.
// If the backend is unreachable the App switches to DEMO data (shaped
// identically) and shows a "BACKEND OFFLINE - DEMO DATA" banner.

export interface SystemStatus {
  system: string
  status: string
  demo_mode: boolean
  llm_provider: string
  llm_key_present: boolean
  incidents_stored: number
  phase: string
}

export interface AgentInfo {
  name: string
  role: string
}

export interface SecurityEvent {
  event_id: string
  timestamp: string
  user: string
  source_ip: string
  category: string
  ground_truth?: string
  origin?: string
  detail?: string
  event_type: string
  failed_logins: number
  requests_per_min: number
  bytes_out_mb: number
  hour: number
  distinct_ports: number
  resource: string
  new_location: boolean
  sensitive_resource: boolean
}

export interface Finding {
  agent: string
  finding: string
  evidence: string[]
  confidence: number
  reasoning: string
  next_step: string
  verdict?: string
  [key: string]: unknown
}

export interface DefenseAction {
  action: string
  executed: boolean
  simulated: boolean
  requires_approval?: boolean
  requires_human_approval?: boolean
  execution?: ExecutionResult
  [key: string]: unknown
}

export interface Consensus {
  decision: string
  threat_weight: number
  benign_weight: number
  disagreement: boolean
  agreement_rate: number
  agreeing_agents: string[]
  weights: Record<string, number>
  explanation: string
}

export interface Decision {
  final_decision: string
  consensus: Consensus
  findings: Record<string, Finding>
  decision_history: string[]
  severity: string
  requires_human_approval: boolean
  investigation_seconds: number
}

export interface Incident {
  id: number | null
  fingerprint: string
  event: SecurityEvent
  status: string
  severity: string | null
  decision: Decision | null
  created_at?: string
  updated_at?: string
  duplicate?: boolean
  findings?: Record<string, Finding>
  decision_history?: string[]
  agent_messages?: AgentMessage[]
}

export interface AgentMessage {
  id?: number
  incident_id?: number | null
  agent: string
  message: Finding
  created_at?: string
}

export interface ArmMetrics {
  precision: number
  recall: number
  f1_score: number
  false_positive_rate: number
  avg_investigation_seconds: number
  agent_agreement_rate: number
  tp: number
  fp: number
  tn: number
  fn: number
}

export interface Comparison {
  dataset_size: number
  seed: number
  single_agent: ArmMetrics
  multi_agent: ArmMetrics
  note: string
}

// --- v2 REAL edition types (mirror backend/engine/real_sources.py etc.) ---

export interface RealSourceStatus {
  source: string
  available: boolean
  reason: string
}

export interface RealSourcesResponse {
  platform: string
  sources: RealSourceStatus[]
  watch_dir: string
}

export interface RealScanSource {
  source: string
  available: boolean
  events: number
  error: string | null
  note?: string
  baseline?: boolean
  snapshot?: Record<string, unknown>
  stats?: Record<string, number | boolean>
}

export interface RealScanIncident {
  id: number | null
  duplicate: boolean
  severity: string
  decision: string
  event: SecurityEvent
}

export interface RealScanResponse {
  sources: RealScanSource[]
  events_collected: number
  incidents_created: number
  incidents: RealScanIncident[]
}

export interface LogUploadResponse {
  lines_total: number
  lines_parsed: number
  lines_unparseable: number
  formats: Record<string, number>
  events_created: number
  incidents_created: number
  incidents: RealScanIncident[]
}

export interface ExecutionResult {
  action: string
  action_type: string | null
  target_ip: string
  executed: boolean
  error: string | null
  detail: string
  executed_at?: string
  platform?: string
}

export interface ApproveResponse {
  incident_id: number
  action_index: number
  action: string
  execution: ExecutionResult
}

async function fetchJson<T>(url: string, init?: RequestInit, timeoutMs = 6000): Promise<T> {
  const ctrl = new AbortController()
  const timer = setTimeout(() => ctrl.abort(), timeoutMs)
  try {
    const res = await fetch(url, { ...init, signal: ctrl.signal })
    if (!res.ok) throw new Error(`${url} -> HTTP ${res.status}`)
    return (await res.json()) as T
  } finally {
    clearTimeout(timer)
  }
}

export const api = {
  getStatus: () => fetchJson<SystemStatus>('/api/status'),
  getAgents: () => fetchJson<{ agents: AgentInfo[] }>('/api/agents').then((r) => r.agents),
  getIncidents: () =>
    fetchJson<{ incidents: Incident[] }>('/api/incidents').then((r) => r.incidents),
  getIncident: (id: number) => fetchJson<Incident>(`/api/incidents/${id}`),
  investigate: (event?: Partial<SecurityEvent>) =>
    fetchJson<Incident>('/api/investigate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(event ?? {}),
    }, 30000),
  getComparison: (n = 60, seed = 42) =>
    fetchJson<Comparison>(`/api/research/comparison?n=${n}&seed=${seed}`, undefined, 60000),
  // v2 REAL edition
  getRealSources: () => fetchJson<RealSourcesResponse>('/api/real/sources', undefined, 15000),
  realScan: () =>
    fetchJson<RealScanResponse>('/api/real/scan', { method: 'POST' }, 120000),
  uploadLog: (text: string) =>
    fetchJson<LogUploadResponse>('/api/events/upload', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text }),
    }, 120000),
  approveAction: (incidentId: number, actionIndex: number, confirm: boolean) =>
    fetchJson<ApproveResponse>(`/api/incidents/${incidentId}/approve-action`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action_index: actionIndex, confirm }),
    }, 60000),
}

/** Open the live WebSocket feed. Returns a close function. */
export function connectFeed(onMessage: (msg: Record<string, unknown>) => void): () => void {
  let ws: WebSocket | null = null
  try {
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
    ws = new WebSocket(`${proto}//${window.location.host}/ws`)
    ws.onmessage = (ev) => {
      try {
        onMessage(JSON.parse(ev.data as string) as Record<string, unknown>)
      } catch {
        /* ignore malformed frames */
      }
    }
    ws.onopen = () => ws?.send('ping')
  } catch {
    ws = null
  }
  return () => {
    try {
      ws?.close()
    } catch {
      /* already closed */
    }
  }
}

// ---------------------------------------------------------------------------
// DEMO DATA — used ONLY when the backend is unreachable, and always labelled.
// Shaped exactly like the real API responses above.
// ---------------------------------------------------------------------------

function demoFinding(agent: string, finding: string, evidence: string[], confidence: number,
                     reasoning: string, nextStep: string, verdict: string,
                     extra: Record<string, unknown> = {}): Finding {
  return { agent, finding, evidence, confidence, reasoning, next_step: nextStep, verdict, ...extra }
}

function demoIncident(id: number, event: SecurityEvent, severity: string,
                      decisionText: string, threat: boolean): Incident {
  const findings: Record<string, Finding> = {
    detection: demoFinding('detection',
      threat ? 'Anomalous pattern detected' : 'Event within normal behaviour',
      threat ? ['failed_logins=18 above baseline', 'requests_per_min spike'] : ['all features within baseline ranges'],
      threat ? 0.92 : 0.9, 'DEMO finding — start the backend for live agent reasoning.',
      threat ? 'Escalate to investigation' : 'No action; keep monitoring', threat ? 'threat' : 'benign',
      { anomaly_score: threat ? 0.87 : 0.04, is_anomaly: threat }),
    investigation: demoFinding('investigation',
      threat ? 'Corroborating events found' : 'No corroboration for a threat',
      [`timeline events: ${event.event_id}`], threat ? 0.8 : 0.4,
      'DEMO finding — start the backend for live agent reasoning.',
      threat ? 'Confirm with threat intelligence' : 'Close as likely benign', threat ? 'threat' : 'benign',
      { timeline: [event.event_id] }),
    intelligence: demoFinding('intelligence',
      threat ? 'Pattern matches brute-force behaviour class' : 'No known threat pattern matched',
      ['classification derived from observable event features only; no attribution made'],
      threat ? 0.78 : 0.7, 'DEMO finding — no external threat feed is connected.',
      'Pass classification to risk assessment', threat ? 'threat' : 'benign',
      { threat_category: threat ? 'credential_attack_pattern' : 'none' }),
    risk: demoFinding('risk', `Risk score ${threat ? 82 : 9}/100 (${severity})`,
      [`score computed by the transparent weighted formula (DEMO values)`],
      0.75, 'DEMO finding — start the backend for the real calculation.',
      threat ? 'Recommend containment simulation' : 'Monitor only', threat ? 'threat' : 'benign',
      { risk_score: threat ? 82 : 9, severity }),
    defense: demoFinding('defense',
      threat ? 'Simulated containment recommended' : 'No defensive action needed',
      threat ? ['simulated: isolate_host'] : ['simulated: continue_monitoring'],
      0.8, 'Actions are recommendations evaluated in simulation only.',
      'Await human approval for consequential actions', threat ? 'threat' : 'benign',
      {
        recommended_actions: threat
          ? [
              { action: 'isolate_host', executed: false, simulated: true, requires_approval: true },
              { action: 'force_password_reset', executed: false, simulated: true, requires_approval: true },
              { action: 'continue_monitoring', executed: false, simulated: true, requires_approval: false },
            ]
          : [{ action: 'continue_monitoring', executed: false, simulated: true, requires_approval: false }],
        requires_human_approval: threat,
      }),
  }
  const consensus: Consensus = {
    decision: decisionText,
    threat_weight: threat ? 2.41 : 0,
    benign_weight: threat ? 0.32 : 2.3,
    disagreement: false,
    agreement_rate: threat ? 0.86 : 1.0,
    agreeing_agents: Object.keys(findings),
    weights: { detection: 0.55, investigation: 0.4, intelligence: 0.47, risk: 0.38, defense: 0.48 },
    explanation: 'DEMO consensus — start the backend for a real EBMAC decision.',
  }
  const boss = demoFinding('boss', `Final decision: ${decisionText}`,
    ['EBMAC weighted vote over 5 agent findings'], 0.88,
    'DEMO finding.', 'Record decision and monitor', threat ? 'threat' : 'benign', { consensus })
  findings.boss = boss
  return {
    id,
    fingerprint: `demo-fingerprint-${id}`,
    event,
    status: 'open',
    severity,
    decision: {
      final_decision: decisionText,
      consensus,
      findings,
      decision_history: [`demo incident ${id}: EBMAC decision ${decisionText}`],
      severity,
      requires_human_approval: threat,
      investigation_seconds: 0.0012,
    },
    findings,
    decision_history: [`demo incident ${id}: EBMAC decision ${decisionText}`],
    created_at: event.timestamp,
    updated_at: event.timestamp,
  }
}

const demoEvent = (over: Partial<SecurityEvent>): SecurityEvent => ({
  event_id: 'evt-demo', timestamp: '2026-01-01T00:00:00+00:00', user: 'demo_user',
  source_ip: '10.0.0.9', category: 'normal', ground_truth: 'benign', event_type: 'login_and_browse',
  failed_logins: 0, requests_per_min: 30, bytes_out_mb: 3.1, hour: 10, distinct_ports: 1,
  resource: 'hr_portal', new_location: false, sensitive_resource: false, ...over,
})

export const DEMO_STATUS: SystemStatus = {
  system: 'AEGIS', status: 'demo', demo_mode: true, llm_provider: 'none (demo)',
  llm_key_present: false, incidents_stored: 3, phase: 'demo data — backend offline',
}

export const DEMO_AGENTS: AgentInfo[] = [
  { name: 'boss', role: 'Central Command — coordination and EBMAC decisions' },
  { name: 'detection', role: 'Rule + statistical anomaly detection' },
  { name: 'investigation', role: 'Timeline and evidence correlation' },
  { name: 'intelligence', role: 'Threat classification (no invented attribution)' },
  { name: 'risk', role: 'Transparent risk scoring' },
  { name: 'defense', role: 'Simulated defensive recommendations (human approval for consequential actions)' },
]

export const DEMO_INCIDENTS: Incident[] = [
  demoIncident(3, demoEvent({
    event_id: 'evt-demo-003', user: 'alice', source_ip: '172.16.0.5', category: 'brute_force_pattern',
    ground_truth: 'anomalous', event_type: 'login', failed_logins: 18, hour: 2, new_location: true,
    timestamp: '2026-01-01T02:14:00+00:00',
  }), 'critical', 'confirmed_threat', true),
  demoIncident(2, demoEvent({
    event_id: 'evt-demo-002', user: 'erin', source_ip: '10.0.0.11', category: 'unusual_traffic',
    ground_truth: 'anomalous', event_type: 'network_flow', requests_per_min: 940, bytes_out_mb: 210.4,
    distinct_ports: 14, timestamp: '2026-01-01T00:07:00+00:00',
  }), 'high', 'confirmed_threat', true),
  demoIncident(1, demoEvent({ event_id: 'evt-demo-001' }), 'low', 'benign', false),
]

export const DEMO_COMPARISON: Comparison = {
  dataset_size: 60,
  seed: 42,
  single_agent: {
    precision: 1.0, recall: 1.0, f1_score: 1.0, false_positive_rate: 0.0,
    avg_investigation_seconds: 0.00002, agent_agreement_rate: 1.0, tp: 48, fp: 0, tn: 12, fn: 0,
  },
  multi_agent: {
    precision: 1.0, recall: 1.0, f1_score: 1.0, false_positive_rate: 0.0,
    avg_investigation_seconds: 0.0011, agent_agreement_rate: 0.84, tp: 48, fp: 0, tn: 12, fn: 0,
  },
  note: 'DEMO values shown only because the backend is offline. Start the backend and press Run Comparison for real computed metrics.',
}
