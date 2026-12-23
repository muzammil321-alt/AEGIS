import type { AegisState } from '../state'
import { AGENT_META, Panel, agentColor } from '../components/ui'
import NeuralScene from '../three/NeuralScene'

export default function NeuralNetwork({ state }: { state: AegisState }) {
  const findings = state.latest?.decision?.findings ?? state.latest?.findings ?? {}
  return (
    <div className="grid gap-4 xl:grid-cols-[1fr_330px]">
      <div className="glass relative min-h-[560px] overflow-hidden rounded-xl">
        <div className="absolute left-4 top-3 z-10">
          <div className="glow-text text-sm font-bold tracking-[0.3em] text-sky-200">AEGIS NEURAL NETWORK</div>
          <div className="mt-0.5 text-[13px] text-slate-400">
            Drag to orbit. A particle travels to Central Command each time an agent reports.
          </div>
        </div>
        <div className="absolute bottom-3 left-4 z-10 flex items-center gap-2">
          <span className={`h-2 w-2 rounded-full ${state.threat ? 'bg-rose-500' : 'bg-emerald-400'}`} />
          <span className="text-[13px] font-semibold tracking-widest text-slate-300">
            {state.threat ? 'THREAT UNDER INVESTIGATION' : 'AI SECURE DEFENSE ACTIVE'}
          </span>
        </div>
        <div className="absolute inset-0">
          <NeuralScene activeAgent={state.activeAgent} pulseKey={state.pulseKey} threat={state.threat} />
        </div>
      </div>

      <div className="space-y-4">
        <Panel title="Agent Activity">
          <div className="space-y-2.5">
            {Object.keys(AGENT_META).map((name) => {
              const f = findings[name]
              const active = state.activeAgent === name
              return (
                <div key={name} className="rounded-lg border px-3 py-2 transition"
                  style={{ borderColor: active ? `${agentColor(name)}88` : 'rgba(255,255,255,0.05)', background: active ? `${agentColor(name)}0d` : 'transparent' }}>
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-semibold" style={{ color: agentColor(name) }}>
                      {AGENT_META[name].label}
                    </span>
                    <span className="text-xs uppercase tracking-wider text-slate-400">
                      {active ? 'transmitting' : f ? 'reported' : 'standby'}
                    </span>
                  </div>
                  {f && (
                    <div className="mt-1 text-[13px] leading-snug text-slate-400">
                      {f.finding} <span className="text-slate-400">— confidence {(f.confidence * 100).toFixed(0)}%</span>
                    </div>
                  )}
                </div>
              )
            })}
          </div>
        </Panel>
        <Panel title="Live Communication">
          <div className="max-h-72 space-y-1.5 overflow-y-auto pr-1 font-mono text-[13px]">
            {state.feed.length === 0 && (
              <p className="text-slate-400">No agent traffic yet. Run an investigation from the Command Center.</p>
            )}
            {state.feed.slice(0, 40).map((f) => (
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
    </div>
  )
}
