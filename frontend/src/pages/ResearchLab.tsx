import { useState } from 'react'
import type { AegisState } from '../state'
import type { ArmMetrics } from '../services/api'
import { Bar, EmptyNote, Panel } from '../components/ui'

const METRICS: { key: keyof ArmMetrics; label: string; pct: boolean }[] = [
  { key: 'precision', label: 'Precision', pct: true },
  { key: 'recall', label: 'Recall', pct: true },
  { key: 'f1_score', label: 'F1 Score', pct: true },
  { key: 'false_positive_rate', label: 'False Positive Rate', pct: true },
  { key: 'agent_agreement_rate', label: 'Agent Agreement', pct: true },
]

function fmt(v: number, pct: boolean): string {
  return pct ? `${(v * 100).toFixed(1)}%` : v.toFixed(6)
}

export default function ResearchLab({ state }: { state: AegisState }) {
  const [n, setN] = useState(60)
  const [seed, setSeed] = useState(42)
  const c = state.comparison

  return (
    <div className="space-y-4">
      <Panel title="Experiment — Single-Agent vs Multi-Agent (EBMAC)">
        <div className="flex flex-wrap items-end gap-3">
          <label className="text-xs text-slate-400">
            Dataset size (synthetic events)
            <input type="number" min={10} max={300} value={n}
              onChange={(e) => setN(Math.max(10, Math.min(300, Number(e.target.value) || 60)))}
              className="mt-1 block w-36 rounded-lg border border-white/10 bg-black/40 px-3 py-2 font-mono text-sm text-slate-100 outline-none focus:border-sky-400/50" />
          </label>
          <label className="text-xs text-slate-400">
            Seed
            <input type="number" value={seed}
              onChange={(e) => setSeed(Number(e.target.value) || 42)}
              className="mt-1 block w-28 rounded-lg border border-white/10 bg-black/40 px-3 py-2 font-mono text-sm text-slate-100 outline-none focus:border-sky-400/50" />
          </label>
          <button onClick={() => void state.runComparison(n, seed)} disabled={state.comparing}
            className="rounded-lg border border-violet-400/40 bg-violet-400/15 px-4 py-2 text-sm font-semibold text-violet-100 transition hover:bg-violet-400/25 disabled:opacity-50">
            {state.comparing ? 'Running experiment...' : 'Run Comparison'}
          </button>
          <p className="max-w-xl text-[13px] leading-relaxed text-slate-400">
            Both arms run live on the same seeded synthetic dataset — the single-agent arm is the detector alone,
            the multi-agent arm is the full EBMAC pipeline. Every number is computed from those runs; nothing is fabricated.
            {state.online ? '' : ' Backend is offline: the values below are labelled demo values, not measured results.'}
          </p>
        </div>
      </Panel>

      {!c ? (
        <Panel title="Results"><EmptyNote text="No experiment run yet. Press Run Comparison." /></Panel>
      ) : (
        <>
          <div className="grid gap-4 lg:grid-cols-2">
            {METRICS.map((m) => (
              <Panel key={m.key} title={m.label}>
                <div className="space-y-2.5">
                  <div>
                    <div className="mb-1 flex justify-between text-xs">
                      <span className="text-slate-300">Single agent</span>
                      <span className="font-mono text-slate-200">{fmt(c.single_agent[m.key], m.pct)}</span>
                    </div>
                    <Bar value={c.single_agent[m.key]} color="#64748b" />
                  </div>
                  <div>
                    <div className="mb-1 flex justify-between text-xs">
                      <span className="text-violet-200">Multi-agent (EBMAC)</span>
                      <span className="font-mono text-violet-100">{fmt(c.multi_agent[m.key], m.pct)}</span>
                    </div>
                    <Bar value={c.multi_agent[m.key]} color="#a78bfa" />
                  </div>
                </div>
              </Panel>
            ))}
            <Panel title="Confusion Counts + Investigation Time">
              <table className="aegis-table w-full">
                <thead><tr><th>Arm</th><th>TP</th><th>FP</th><th>TN</th><th>FN</th><th>Avg Time</th></tr></thead>
                <tbody>
                  {([['Single agent', c.single_agent], ['Multi-agent', c.multi_agent]] as const).map(([label, arm]) => (
                    <tr key={label}>
                      <td>{label}</td><td className="font-mono">{arm.tp}</td><td className="font-mono">{arm.fp}</td>
                      <td className="font-mono">{arm.tn}</td><td className="font-mono">{arm.fn}</td>
                      <td className="font-mono">{arm.avg_investigation_seconds.toFixed(6)}s</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              <p className="mt-3 text-[13px] leading-relaxed text-slate-400">{c.note}</p>
              <p className="mt-1 text-[13px] leading-relaxed text-slate-400">
                Dataset: {c.dataset_size} seeded synthetic events (seed {c.seed}). Synthetic categories are cleanly
                separable, so perfect scores here describe this dataset — not real-world performance.
              </p>
            </Panel>
          </div>

          <Panel title="Experiment History (this session)">
            {state.comparisonHistory.length === 0
              ? <EmptyNote text="Runs you start in this session will be listed here." />
              : (
                <ol className="space-y-1.5 font-mono text-[11.5px] text-slate-300">
                  {state.comparisonHistory.map((h, i) => (
                    <li key={i} className="flex flex-wrap gap-x-4 gap-y-0.5 border-b border-white/5 pb-1.5">
                      <span className="text-slate-400">{h.time}</span>
                      <span>n={h.n} seed={h.seed}</span>
                      <span>single F1 {h.result.single_agent.f1_score.toFixed(3)}</span>
                      <span className="text-violet-200">multi F1 {h.result.multi_agent.f1_score.toFixed(3)}</span>
                      <span>agreement {(h.result.multi_agent.agent_agreement_rate * 100).toFixed(0)}%</span>
                    </li>
                  ))}
                </ol>
              )}
          </Panel>
        </>
      )}
    </div>
  )
}
