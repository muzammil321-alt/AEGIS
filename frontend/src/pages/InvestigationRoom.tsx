import type { AegisState } from '../state'
import { AGENT_ORDER, Badge, Bar, EmptyNote, Panel, agentColor, severityColor } from '../components/ui'

export default function InvestigationRoom({ state }: { state: AegisState }) {
  const inc = state.latest
  if (!inc) {
    return (
      <Panel title="Investigation Room">
        <EmptyNote text="No incident selected. Run an investigation from the Command Center, or pick an event in Threat Intelligence." />
      </Panel>
    )
  }
  const findings = inc.decision?.findings ?? inc.findings ?? {}
  const consensus = inc.decision?.consensus
  const investigation = findings.investigation
  const timeline: string[] = Array.isArray(investigation?.timeline) ? (investigation.timeline as string[]) : []
  const history = inc.decision?.decision_history ?? inc.decision_history ?? []

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-3">
        <h2 className="text-lg font-semibold text-slate-100">
          Incident #{inc.id ?? 'demo'} — {inc.event.event_id}
        </h2>
        <Badge text={inc.severity ?? 'unknown'} color={severityColor(inc.severity)} />
        <Badge text={inc.decision?.final_decision ?? 'pending'}
          color={inc.decision?.final_decision === 'confirmed_threat' ? '#f43f5e' : '#34d399'} />
        {inc.duplicate && <Badge text="duplicate — not reprocessed" color="#94a3b8" />}
        {inc.event.origin
          ? <Badge text={`REAL · ${inc.event.origin.replace('real:', '')}`} color="#34d399" />
          : <Badge text="DEMO · synthetic" color="#94a3b8" />}
        <span className="text-xs text-slate-400">
          {inc.event.category.replaceAll('_', ' ')} · {inc.event.user} · {inc.event.source_ip} · {inc.event.timestamp?.slice(0, 19).replace('T', ' ')}
          {inc.event.detail && <> · {inc.event.detail}</>}
        </span>
      </div>

      <div className="grid gap-4 xl:grid-cols-[1fr_360px]">
        <Panel title="Agent Conversation — Evidence-Based Findings (EBMAC)">
          <div className="space-y-3">
            {AGENT_ORDER.filter((a) => findings[a]).map((name) => {
              const f = findings[name]
              return (
                <article key={name} className="rounded-lg border border-white/5 bg-white/[0.02] px-4 py-3">
                  <header className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-xs font-bold uppercase tracking-widest" style={{ color: agentColor(name) }}>
                      {name}
                    </span>
                    <span className="font-mono text-[13px] text-slate-400">
                      confidence {(f.confidence * 100).toFixed(0)}% · verdict {f.verdict ?? '—'}
                    </span>
                  </header>
                  <p className="mt-1.5 text-sm font-medium text-slate-100">{f.finding}</p>
                  <p className="mt-1 text-xs leading-relaxed text-slate-400">{f.reasoning}</p>
                  <div className="mt-2">
                    <div className="text-xs uppercase tracking-widest text-slate-400">Evidence</div>
                    <ul className="mt-0.5 list-inside list-disc text-xs text-slate-300">
                      {f.evidence.map((e, i) => <li key={i}>{e}</li>)}
                    </ul>
                  </div>
                  <p className="mt-2 text-xs text-sky-300/90">Next step: {f.next_step}</p>
                </article>
              )
            })}
            {Object.keys(findings).length === 0 && <EmptyNote text="This incident has no stored agent findings." />}
          </div>
        </Panel>

        <div className="space-y-4">
          <Panel title="Consensus Decision (EBMAC)">
            {consensus ? (
              <div className="space-y-3 text-xs leading-relaxed text-slate-300">
                <div className="flex items-center justify-between">
                  <span className="text-slate-400">Decision</span>
                  <Badge text={consensus.decision} color={consensus.decision === 'confirmed_threat' ? '#f43f5e' : '#34d399'} />
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-slate-400">Agreement rate</span>
                  <span className="font-mono">{(consensus.agreement_rate * 100).toFixed(0)}%</span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-slate-400">Disagreement</span>
                  <span className="font-mono">{consensus.disagreement ? 'yes — resolved by evidence weight' : 'no'}</span>
                </div>
                <div>
                  <div className="mb-1 flex justify-between"><span className="text-slate-400">Threat weight</span>
                    <span className="font-mono text-rose-300">{consensus.threat_weight.toFixed(2)}</span></div>
                  <Bar value={consensus.threat_weight / Math.max(0.01, consensus.threat_weight + consensus.benign_weight)} color="#f43f5e" />
                  <div className="mb-1 mt-2 flex justify-between"><span className="text-slate-400">Benign weight</span>
                    <span className="font-mono text-emerald-300">{consensus.benign_weight.toFixed(2)}</span></div>
                  <Bar value={consensus.benign_weight / Math.max(0.01, consensus.threat_weight + consensus.benign_weight)} color="#34d399" />
                </div>
                <div>
                  <div className="mb-1 text-slate-400">Agent weights (confidence x evidence quality)</div>
                  {Object.entries(consensus.weights).map(([a, w]) => (
                    <div key={a} className="mb-1 flex items-center gap-2">
                      <span className="w-24 shrink-0" style={{ color: agentColor(a) }}>{a}</span>
                      <div className="flex-1"><Bar value={w} color={agentColor(a)} height="h-1.5" /></div>
                      <span className="font-mono text-xs">{w.toFixed(2)}</span>
                    </div>
                  ))}
                </div>
                <p className="rounded-lg bg-white/[0.03] px-3 py-2 text-slate-300">{consensus.explanation}</p>
              </div>
            ) : <EmptyNote text="No consensus recorded for this incident." />}
          </Panel>

          <Panel title="Investigation Timeline">
            {timeline.length === 0 && history.length === 0
              ? <EmptyNote text="No timeline entries stored." />
              : (
                <ol className="space-y-2">
                  {timeline.map((t, i) => (
                    <li key={i} className="flex gap-2 text-xs text-slate-300">
                      <span className="mt-0.5 h-2 w-2 shrink-0 rounded-full bg-sky-400" />
                      <span>Related event <span className="font-mono">{t}</span></span>
                    </li>
                  ))}
                  {history.map((h, i) => (
                    <li key={`h${i}`} className="flex gap-2 text-xs text-slate-300">
                      <span className="mt-0.5 h-2 w-2 shrink-0 rounded-full bg-violet-400" />
                      <span>{h}</span>
                    </li>
                  ))}
                </ol>
              )}
          </Panel>

          <Panel title="Event Evidence">
            <dl className="grid grid-cols-2 gap-x-3 gap-y-1.5 font-mono text-[13px]">
              {Object.entries(inc.event).map(([k, v]) => (
                <div key={k} className="flex justify-between gap-2 border-b border-white/5 pb-1">
                  <dt className="text-slate-400">{k}</dt>
                  <dd className="text-right text-slate-200">{String(v)}</dd>
                </div>
              ))}
            </dl>
          </Panel>
        </div>
      </div>
    </div>
  )
}
