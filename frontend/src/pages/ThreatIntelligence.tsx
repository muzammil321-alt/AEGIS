import type { AegisState } from '../state'
import { Badge, EmptyNote, Panel, severityColor } from '../components/ui'

export default function ThreatIntelligence({ state, go }: { state: AegisState; go: (p: string) => void }) {
  const rows = state.incidents
  const categories = new Map<string, number>()
  rows.forEach((i) => categories.set(i.event.category, (categories.get(i.event.category) ?? 0) + 1))

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap gap-2">
        {[...categories.entries()].map(([cat, n]) => (
          <span key={cat} className="glass rounded-full px-3 py-1.5 text-xs text-slate-200">
            {cat.replaceAll('_', ' ')} <span className="ml-1 font-mono text-sky-300">{n}</span>
          </span>
        ))}
        {categories.size === 0 && <span className="text-sm text-slate-400">No threat categories yet.</span>}
      </div>

      <Panel title="Security Events">
        {rows.length === 0 ? (
          <EmptyNote text="No incidents stored yet. Run an investigation from the Command Center and real events will appear here." />
        ) : (
          <div className="overflow-x-auto">
            <table className="aegis-table w-full min-w-[880px]">
              <thead>
                <tr>
                  <th>Event</th><th>Category</th><th>Severity</th><th>Confidence</th>
                  <th>Decision</th><th>Evidence (Detection)</th><th>Source</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((inc) => {
                  const findings = inc.decision?.findings ?? inc.findings ?? {}
                  const intel = findings.intelligence
                  const det = findings.detection
                  return (
                    <tr key={String(inc.id)} className="cursor-pointer" onClick={() => { state.selectIncident(inc); go('investigation') }}>
                      <td className="font-mono text-[13px] text-slate-300">
                        {inc.event.event_id}<br />
                        <span className="text-slate-400">{inc.event.timestamp?.slice(0, 19).replace('T', ' ')}</span><br />
                        {inc.event.origin
                          ? <Badge text={`REAL · ${inc.event.origin.replace('real:', '')}`} color="#34d399" />
                          : <Badge text="DEMO · synthetic" color="#94a3b8" />}
                      </td>
                      <td>{inc.event.category.replaceAll('_', ' ')}<br />
                        <span className="text-[13px] text-slate-400">{String(intel?.threat_category ?? 'unclassified')}</span></td>
                      <td><Badge text={inc.severity ?? 'unknown'} color={severityColor(inc.severity)} /></td>
                      <td className="font-mono">{intel ? `${(intel.confidence * 100).toFixed(0)}%` : '—'}</td>
                      <td>
                        <Badge text={inc.decision?.final_decision ?? 'pending'}
                          color={inc.decision?.final_decision === 'confirmed_threat' ? '#f43f5e' : '#34d399'} />
                      </td>
                      <td className="max-w-[260px] text-[11.5px] text-slate-400">
                        {(det?.evidence ?? []).slice(0, 2).join('; ') || '—'}
                      </td>
                      <td className="font-mono text-[13px] text-slate-300">{inc.event.user}<br />{inc.event.source_ip}</td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
        <p className="mt-3 text-[13px] text-slate-400">
          Select any row to open it in the Investigation Room. Classification uses observable event features only — no invented attribution.
        </p>
      </Panel>
    </div>
  )
}
