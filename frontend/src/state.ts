import type { AgentInfo, Comparison, Incident, SystemStatus } from './services/api'

export type PageKey = 'command' | 'neural' | 'threats' | 'investigation' | 'response' | 'research'

export interface FeedEntry {
  id: number
  time: string
  agent: string | null
  text: string
}

export interface ApprovalRecord {
  id: number
  time: string
  incidentId: number | null
  action: string
  decision: 'approved' | 'rejected'
  note?: string
}

export interface ComparisonRun {
  time: string
  n: number
  seed: number
  result: Comparison
}

export interface AegisState {
  online: boolean
  status: SystemStatus
  agents: AgentInfo[]
  incidents: Incident[]
  latest: Incident | null
  feed: FeedEntry[]
  activeAgent: string | null
  pulseKey: number
  threat: boolean
  investigating: boolean
  comparing: boolean
  comparison: Comparison | null
  comparisonHistory: ComparisonRun[]
  approvals: ApprovalRecord[]
  refresh: () => Promise<void>
  runInvestigation: () => Promise<void>
  selectIncident: (inc: Incident) => void
  runComparison: (n: number, seed: number) => Promise<void>
  recordApproval: (incidentId: number | null, action: string, decision: 'approved' | 'rejected', note?: string) => void
}
