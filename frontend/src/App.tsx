import { useCallback, useEffect, useRef, useState } from 'react'
import { AnimatePresence, motion } from 'framer-motion'
import {
  api, connectFeed, DEMO_AGENTS, DEMO_COMPARISON, DEMO_INCIDENTS, DEMO_STATUS,
  type Comparison, type Incident,
} from './services/api'
import type { AegisState, ApprovalRecord, ComparisonRun, FeedEntry, PageKey } from './state'
import { AGENT_ORDER } from './components/ui'
import CommandCenter from './pages/CommandCenter'
import NeuralNetwork from './pages/NeuralNetwork'
import ThreatIntelligence from './pages/ThreatIntelligence'
import InvestigationRoom from './pages/InvestigationRoom'
import IncidentResponse from './pages/IncidentResponse'
import ResearchLab from './pages/ResearchLab'

const PAGES: { key: PageKey; label: string }[] = [
  { key: 'command', label: 'Command Center' },
  { key: 'neural', label: 'Neural Network' },
  { key: 'threats', label: 'Threat Intelligence' },
  { key: 'investigation', label: 'Investigation Room' },
  { key: 'response', label: 'Incident Response' },
  { key: 'research', label: 'Research Lab' },
]

const now = () => new Date().toTimeString().slice(0, 8)
const delay = (ms: number) => new Promise((r) => setTimeout(r, ms))

let feedSeq = 0
let approvalSeq = 0

export default function App() {
  const [page, setPage] = useState<PageKey>('command')
  const [online, setOnline] = useState(false)
  const [status, setStatus] = useState(DEMO_STATUS)
  const [agents, setAgents] = useState(DEMO_AGENTS)
  const [incidents, setIncidents] = useState<Incident[]>([])
  const [latest, setLatest] = useState<Incident | null>(null)
  const [feed, setFeed] = useState<FeedEntry[]>([])
  const [activeAgent, setActiveAgent] = useState<string | null>(null)
  const [pulseKey, setPulseKey] = useState(0)
  const [threat, setThreat] = useState(false)
  const [investigating, setInvestigating] = useState(false)
  const [comparing, setComparing] = useState(false)
  const [comparison, setComparison] = useState<Comparison | null>(null)
  const [comparisonHistory, setComparisonHistory] = useState<ComparisonRun[]>([])
  const [approvals, setApprovals] = useState<ApprovalRecord[]>([])
  const demoIdx = useRef(0)
  const onlineRef = useRef(false)

  const pushFeed = useCallback((agent: string | null, text: string) => {
    feedSeq += 1
    const entry: FeedEntry = { id: feedSeq, time: now(), agent, text }
    setFeed((prev) => [entry, ...prev].slice(0, 80))
  }, [])

  const load = useCallback(async () => {
    try {
      const [st, ag, inc] = await Promise.all([api.getStatus(), api.getAgents(), api.getIncidents()])
      onlineRef.current = true
      setOnline(true)
      setStatus(st)
      setAgents(ag)
      setIncidents(inc)
      setLatest((prev) => prev ?? inc[0] ?? null)
      if (inc[0]) setThreat(inc[0].decision?.final_decision === 'confirmed_threat')
      pushFeed(null, `Backend connected — ${st.incidents_stored} incident(s) stored, demo_mode=${st.demo_mode}`)
    } catch {
      onlineRef.current = false
      setOnline(false)
      setStatus(DEMO_STATUS)
      setAgents(DEMO_AGENTS)
      setIncidents(DEMO_INCIDENTS)
      setLatest((prev) => prev ?? DEMO_INCIDENTS[0])
      setThreat(true)
      pushFeed(null, 'Backend unreachable — showing labelled demo data')
    }
  }, [pushFeed])

  useEffect(() => {
    void load()
  }, [load])

  // Live WebSocket feed (Phase 5 wiring) — only meaningful when backend is up.
  useEffect(() => {
    if (!online) return
    const close = connectFeed((msg) => {
      pushFeed(null, `WS ${String(msg.type ?? 'message')}: ${String(msg.status ?? '')}`)
    })
    return close
  }, [online, pushFeed])

  /** Animate the agent conversation for an investigation result: each agent
   *  "transmits" to the Boss in pipeline order, driving the 3D particle. */
  const animateInvestigation = useCallback(async (inc: Incident) => {
    const findings = inc.decision?.findings ?? inc.findings ?? {}
    setThreat(inc.decision?.final_decision === 'confirmed_threat')
    for (const name of AGENT_ORDER) {
      const f = findings[name]
      if (!f) continue
      setActiveAgent(name)
      setPulseKey((k) => k + 1)
      pushFeed(name, f.finding)
      await delay(name === 'boss' ? 500 : 750)
    }
    setActiveAgent(null)
    pushFeed('boss', `EBMAC decision: ${inc.decision?.final_decision ?? 'recorded'} (severity ${inc.severity ?? 'unknown'})`)
  }, [pushFeed])

  const runInvestigation = useCallback(async () => {
    if (investigating) return
    setInvestigating(true)
    try {
      let inc: Incident
      if (onlineRef.current) {
        pushFeed(null, 'RUN INVESTIGATION uses a DEMO synthetic event — for real data use SCAN THIS SYSTEM NOW in the Real System Monitor panel')
        inc = await api.investigate()
        setIncidents((prev) => {
          const rest = prev.filter((p) => p.id !== inc.id)
          return [inc, ...rest]
        })
        try {
          setStatus(await api.getStatus())
        } catch { /* status refresh is best-effort */ }
      } else {
        inc = DEMO_INCIDENTS[demoIdx.current % DEMO_INCIDENTS.length]
        demoIdx.current += 1
        pushFeed(null, 'DEMO investigation — backend offline, cycling labelled demo incidents')
      }
      setLatest(inc)
      await animateInvestigation(inc)
    } catch {
      pushFeed(null, 'Investigation request failed — check the backend and refresh')
    } finally {
      setInvestigating(false)
    }
  }, [investigating, animateInvestigation, pushFeed])

  const selectIncident = useCallback((inc: Incident) => {
    setLatest(inc)
    setThreat(inc.decision?.final_decision === 'confirmed_threat')
    setActiveAgent(null)
    pushFeed(null, `Opened incident #${inc.id ?? 'demo'} (${inc.event.event_id})`)
  }, [pushFeed])

  const runComparison = useCallback(async (n: number, seed: number) => {
    if (comparing) return
    setComparing(true)
    try {
      const result = onlineRef.current ? await api.getComparison(n, seed) : DEMO_COMPARISON
      setComparison(result)
      setComparisonHistory((prev) => [{ time: now(), n, seed, result }, ...prev].slice(0, 12))
      pushFeed(null, onlineRef.current
        ? `Research comparison computed (n=${n}, seed=${seed})`
        : 'Demo comparison values shown — backend offline')
    } catch {
      pushFeed(null, 'Research comparison failed — backend error')
    } finally {
      setComparing(false)
    }
  }, [comparing, pushFeed])

  const recordApproval = useCallback((incidentId: number | null, action: string, decision: 'approved' | 'rejected', note?: string) => {
    approvalSeq += 1
    setApprovals((prev) => [{ id: approvalSeq, time: now(), incidentId, action, decision, note }, ...prev])
    pushFeed('defense', note ?? `Human ${decision} simulated action "${action}" (nothing executed)`)
  }, [pushFeed])

  const state: AegisState = {
    online, status, agents, incidents, latest, feed, activeAgent, pulseKey, threat,
    investigating, comparing, comparison, comparisonHistory, approvals,
    refresh: load, runInvestigation, selectIncident, runComparison, recordApproval,
  }

  const go = (p: string) => setPage(p as PageKey)

  return (
    <div className="mx-auto flex min-h-full w-full max-w-[1600px] flex-col px-4 pb-8">
      <header className="flex flex-wrap items-center gap-x-5 gap-y-3 py-4">
        <div className="flex items-center gap-3">
          <svg width="38" height="38" viewBox="0 0 24 24" fill="none" aria-hidden>
            <path d="M12 2l8 3v6c0 5-3.4 9.4-8 11-4.6-1.6-8-6-8-11V5l8-3z" stroke="#38bdf8" strokeWidth="1.4" />
            <path d="M9.5 12l2 2 3.5-4" stroke="#a78bfa" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />
          </svg>
          <div>
            <h1 className="glow-text text-xl font-bold tracking-[0.28em] text-sky-100">AEGIS</h1>
            <p className="text-xs uppercase tracking-[0.18em] text-slate-400">
              Autonomous Multi-Agent Cyber Defense Intelligence
            </p>
          </div>
        </div>
        <div className="ml-auto flex flex-wrap items-center gap-2">
          <span className={`rounded-full border px-3 py-1 text-[13px] font-semibold ${online ? 'border-emerald-400/40 text-emerald-300' : 'border-rose-400/40 text-rose-300'}`}>
            {online ? 'BACKEND CONNECTED' : 'BACKEND OFFLINE'}
          </span>
          <span className="rounded-full border border-violet-400/30 px-3 py-1 text-[13px] text-violet-200">
            {status.demo_mode ? 'RULE+ML ENGINE (no LLM key)' : `LLM: ${status.llm_provider}`}
          </span>
          <button onClick={() => void runInvestigation()} disabled={investigating}
            className="rounded-lg border border-sky-400/40 bg-sky-400/15 px-4 py-2 text-xs font-bold tracking-wider text-sky-100 transition hover:bg-sky-400/25 disabled:opacity-50">
            {investigating ? 'INVESTIGATING...' : 'RUN INVESTIGATION'}
          </button>
        </div>
      </header>

      {!online && (
        <div className="mb-4 rounded-lg border border-amber-400/40 bg-amber-400/10 px-4 py-2.5 text-center text-xs font-bold tracking-[0.18em] text-amber-200">
          BACKEND OFFLINE — DEMO DATA (start the AEGIS backend on port 8000 for live data)
        </div>
      )}

      <nav className="mb-5 flex flex-wrap gap-1.5">
        {PAGES.map((p) => (
          <button key={p.key} onClick={() => setPage(p.key)}
            className={`rounded-lg px-3.5 py-2 text-xs font-semibold tracking-wide transition ${
              page === p.key
                ? 'border border-sky-400/50 bg-sky-400/15 text-sky-100 shadow-[0_0_18px_rgba(56,189,248,0.25)]'
                : 'border border-white/5 bg-white/[0.02] text-slate-400 hover:text-slate-200'
            }`}>
            {p.label}
          </button>
        ))}
      </nav>

      <AnimatePresence mode="wait">
        <motion.main key={page} initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }}
          exit={{ opacity: 0, y: -6 }} transition={{ duration: 0.22 }}>
          {page === 'command' && <CommandCenter state={state} go={go} />}
          {page === 'neural' && <NeuralNetwork state={state} />}
          {page === 'threats' && <ThreatIntelligence state={state} go={go} />}
          {page === 'investigation' && <InvestigationRoom state={state} />}
          {page === 'response' && <IncidentResponse state={state} />}
          {page === 'research' && <ResearchLab state={state} />}
        </motion.main>
      </AnimatePresence>

      <footer className="mt-8 flex flex-wrap justify-between gap-2 border-t border-white/5 pt-3 text-xs uppercase tracking-[0.18em] text-slate-400">
        <span>AEGIS — Evidence-Based Multi-Agent Consensus (EBMAC)</span>
        <span>{threat ? 'Threat under investigation' : 'AI Secure Defense Active'} · Real monitoring of this machine · Defense executes only block/monitor IP, only after human approval</span>
      </footer>
    </div>
  )
}
