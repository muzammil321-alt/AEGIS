import { motion } from 'framer-motion'
import type { AegisState } from '../state'
import { AGENT_META, Badge, Bar, Panel, Stat, agentColor, severityColor } from '../components/ui'
import NeuralScene from '../three/NeuralScene'
import RealMonitor from '../components/RealMonitor'

const SEVERITIES = ['critical', 'high', 'medium', 'low'] as const

export default function CommandCenter({ state, go }: { state: AegisState; go: (p: string) => void }) {
  const { status, incidents, agents, feed } = state
  const sevCount = (s: string) => incidents.filter((i) => (i.severity ?? '').toLowerCase() === s).length
  const maxSev = Math.max(1, ...SEVERITIES.map(sevCount))
  const threats = incidents.filter((i) => i.decision?.final_decision === 'confirmed_threat').length
  const categories = new Map<string, number>()
  incidents.forEach((i) => categories.set(i.event.category, (categories.get(i.event.category) ?? 0) + 1))
  const maxCat = Math.max(1, ...categories.values())

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <Stat label="System Status" value={state.online ? status.status.toUpperCase() : 'DEMO'} accent="#34d399" />
        <Stat label="Mode" value={status.demo_mode ? 'DEMO / RULE+ML' : 'LIVE'} accent="#a78bfa" />
        <Stat label="Incidents Stored" value={status.incidents_stored} accent="#38bdf8" />
        <Stat label="Confirmed Threats" value={threats} accent={threats ? '#f43f5e' : '#38bdf8'} />
      </div>

      <div className="grid gap-4 xl:grid-cols-[300px_1fr_300px]">
        {/* Left column — mirrors the reference wall: activity, permissions, ownership */}
        <div className="space-y-4">
          <Panel title="Event Activity">
            {categories.size === 0 && <p className="text-xs text-slate-400">No events yet. Run an investigation.</p>}
            {[...categories.entries()].map(([cat, count]) => (
              <div key={cat} className="mb-2.5">
                <div className="mb-1 flex justify-between text-[13px]">
                  <span className="text-slate-300">{cat.replaceAll('_', ' ')}</span>
                  <span className="font-mono text-sky-300">{count}</span>
                </div>
                <Bar value={count / maxCat} color="#38bdf8" />
              </div>
            ))}
          </Panel>
          <Panel title="Agent Permissions">
            {agents.map((a) => (
              <div key={a.name} className="mb-2 flex items-center justify-between gap-2">
                <span className="text-xs" style={{ color: agentColor(a.name) }}>
                  {AGENT_META[a.name]?.label ?? a.name}
                </span>
                <span className="text-right text-xs leading-tight text-slate-400">
                  {a.name === 'defense' ? 'simulate only — approval required' : a.name === 'boss' ? 'coordinate + decide' : 'analyze + report'}
                </span>
              </div>
            ))}
          </Panel>
          <Panel title="Ownership Links">
            <p className="text-xs leading-relaxed text-slate-400">
              Central Command owns every incident end-to-end. Detection, Investigation, Intelligence and Risk
              report evidence to the Boss; Defense acts only through simulated, approved recommendations.
            </p>
            <button onClick={() => go('investigation')}
              className="mt-3 w-full rounded-lg border border-sky-400/30 bg-sky-400/10 px-3 py-2 text-xs font-semibold text-sky-200 transition hover:bg-sky-400/20">
              Open Investigation Room
            </button>
          </Panel>
        </div>

        {/* Centre — 3D neural network */}
        <motion.div initial={{ opacity: 0, scale: 0.98 }} animate={{ opacity: 1, scale: 1 }}
          className="glass relative min-h-[430px] overflow-hidden rounded-xl">
          <div className="absolute left-4 top-3 z-10">
            <div className="text-[13px] font-semibold uppercase tracking-[0.22em] text-sky-300/80">Neural Network — Live</div>
            <div className="text-xs text-slate-400">
              {state.activeAgent ? `${AGENT_META[state.activeAgent]?.label ?? state.activeAgent} communicating with Central Command` : 'Agents idle — run an investigation to see live traffic'}
            </div>
          </div>
          <div className="absolute inset-0">
            <NeuralScene activeAgent={state.activeAgent} pulseKey={state.pulseKey} threat={state.threat} />
          </div>
        </motion.div>

        {/* Right column — risk rankings, shadow alerts, integrations */}
        <div className="space-y-4">
          <Panel title="Risk Rankings">
            {SEVERITIES.map((s) => (
              <div key={s} className="mb-2.5">
                <div className="mb-1 flex justify-between text-[13px]">
                  <span className="capitalize text-slate-300">{s}</span>
                  <span className="font-mono" style={{ color: severityColor(s) }}>{sevCount(s)}</span>
                </div>
                <Bar value={sevCount(s) / maxSev} color={severityColor(s)} />
              </div>
            ))}
          </Panel>
          <Panel title="Shadow AI Alerts">
            {threats === 0
              ? <p className="text-xs text-slate-400">No confirmed threats in the current incident set.</p>
              : incidents.filter((i) => i.decision?.final_decision === 'confirmed_threat').slice(0, 4).map((i) => (
                <div key={String(i.id)} className="mb-2 rounded-lg border border-rose-500/25 bg-rose-500/5 px-3 py-2">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-semibold text-rose-300">Incident #{i.id ?? 'demo'}</span>
                    <Badge text={i.severity ?? 'unknown'} color={severityColor(i.severity)} />
                  </div>
                  <div className="mt-0.5 text-[13px] text-slate-400">
                    {i.event.category.replaceAll('_', ' ')} — {i.event.user} from {i.event.source_ip}
                  </div>
                </div>
              ))}
          </Panel>
          <Panel title="Integrations">
            <div className="space-y-2 text-xs text-slate-300">
              <div className="flex justify-between"><span>FastAPI Backend</span>
                <Badge text={state.online ? 'connected' : 'offline'} color={state.online ? '#34d399' : '#f43f5e'} /></div>
              <div className="flex justify-between"><span>WebSocket Feed</span>
                <Badge text={state.online ? 'streaming' : 'unavailable'} color={state.online ? '#34d399' : '#f43f5e'} /></div>
              <div className="flex justify-between"><span>LLM Provider</span>
                <span className="font-mono text-[13px] text-slate-400">{status.llm_provider}</span></div>
              <div className="flex justify-between"><span>External Threat Feed</span>
                <Badge text="not connected" color="#94a3b8" /></div>
            </div>
            <p className="mt-2 text-xs leading-relaxed text-slate-400">
              No external feed is connected, so the Intelligence agent never invents attribution.
            </p>
          </Panel>
        </div>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Panel title="Active Agents">
          <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
            {agents.map((a) => (
              <div key={a.name} className="rounded-lg border border-white/5 bg-white/[0.02] px-3 py-2.5">
                <div className="flex items-center gap-2">
                  <span className="h-2 w-2 rounded-full" style={{
                    background: agentColor(a.name),
                    boxShadow: state.activeAgent === a.name ? `0 0 10px ${agentColor(a.name)}` : 'none',
                  }} />
                  <span className="text-xs font-semibold" style={{ color: agentColor(a.name) }}>
                    {AGENT_META[a.name]?.label ?? a.name}
                  </span>
                </div>
                <div className="mt-1 text-xs leading-snug text-slate-400">{a.role}</div>
                <div className="mt-1 text-xs font-semibold uppercase tracking-wider text-slate-400">
                  {state.activeAgent === a.name ? 'communicating' : 'standby'}
                </div>
              </div>
            ))}
          </div>
        </Panel>
        <Panel title="Live Event Stream" right={
          <button onClick={() => void state.refresh()}
            className="rounded border border-sky-400/30 px-2 py-1 text-xs font-semibold text-sky-200 hover:bg-sky-400/10">
            REFRESH
          </button>}>
          <div className="max-h-56 space-y-1.5 overflow-y-auto pr-1 font-mono text-[13px]">
            {feed.length === 0 && <p className="text-slate-400">No live events yet.</p>}
            {feed.slice(0, 30).map((f) => (
              <div key={f.id} className="flex gap-2">
                <span className="shrink-0 text-slate-400">{f.time}</span>
                {f.agent && <span className="shrink-0 font-semibold" style={{ color: agentColor(f.agent) }}>
                  {(AGENT_META[f.agent]?.label ?? f.agent).toUpperCase()}</span>}
                <span className="text-slate-300">{f.text}</span>
              </div>
            ))}
          </div>
        </Panel>
      </div>

      <RealMonitor state={state} />
    </div>
  )
}
