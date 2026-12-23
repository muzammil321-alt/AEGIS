import { useState } from 'react'
import type { AegisState } from '../state'
import { api, type DefenseAction, type ExecutionResult } from '../services/api'
import { Badge, EmptyNote, Panel } from '../components/ui'

/** Mirrors backend/engine/executor.py classify_action — the only two action
 *  types that can ever really execute, and only after human approval. */
function executableType(action: string): 'block_ip' | 'monitor_ip' | null {
  const n = action.toLowerCase()
  if (n === 'block_ip' || (n.includes('block') && n.includes('ip'))) return 'block_ip'
  if (n === 'monitor_ip' || n.includes('monitor')) return 'monitor_ip'
  return null
}

export default function IncidentResponse({ state }: { state: AegisState }) {
  const inc = state.latest
  const findings = inc?.decision?.findings ?? inc?.findings ?? {}
  const defense = findings.defense
  const actions: DefenseAction[] = Array.isArray(defense?.recommended_actions)
    ? (defense.recommended_actions as DefenseAction[])
    : []
  const [localDecisions, setLocalDecisions] = useState<Record<string, 'approved' | 'rejected'>>({})
  const [executions, setExecutions] = useState<Record<string, ExecutionResult>>({})
  const [busy, setBusy] = useState<string | null>(null)
  const realIncident = state.online && inc != null && inc.id != null

  const reject = (action: string) => {
    setLocalDecisions((prev) => ({ ...prev, [action]: 'rejected' }))
    state.recordApproval(inc?.id ?? null, action, 'rejected',
      `Human rejected action "${action}" — nothing executed`)
  }

  const approve = async (action: DefenseAction, index: number) => {
    if (!realIncident || inc?.id == null) {
      // Backend offline / demo incident: record the decision only (v1 behaviour).
      setLocalDecisions((prev) => ({ ...prev, [action.action]: 'approved' }))
      state.recordApproval(inc?.id ?? null, action.action, 'approved')
      return
    }
    setBusy(action.action)
    try {
      const r = await api.approveAction(inc.id, index, true)
      setExecutions((prev) => ({ ...prev, [action.action]: r.execution }))
      setLocalDecisions((prev) => ({ ...prev, [action.action]: 'approved' }))
      state.recordApproval(inc.id, action.action, 'approved',
        r.execution.executed
          ? `REAL execution: "${action.action}" executed — ${r.execution.detail}`
          : `Approval sent for "${action.action}" but NOT executed: ${r.execution.error ?? 'unknown error'}`)
      await state.refresh()
    } catch {
      setExecutions((prev) => ({
        ...prev,
        [action.action]: {
          action: action.action, action_type: executableType(action.action),
          target_ip: inc.event.source_ip, executed: false,
          error: 'approval request failed — backend unreachable or returned an error', detail: '',
        },
      }))
    } finally {
      setBusy(null)
    }
  }

  return (
    <div className="space-y-4">
      <div className="glass rounded-xl px-4 py-3 text-xs leading-relaxed text-slate-300">
        The Defense agent <span className="font-semibold text-sky-200">recommends</span> actions; a human decides.
        {realIncident ? (
          <> This is a <span className="font-semibold text-emerald-300">real stored incident</span>: approving an
            executable action sends it to the backend executor. Only{' '}
            <span className="font-mono text-slate-100">block_ip</span> (OS firewall rule) and{' '}
            <span className="font-mono text-slate-100">monitor_ip</span> (AEGIS watchlist) can ever execute —
            every other action is refused by design, and the real outcome (including failures such as
            &quot;requires Administrator&quot;) is shown exactly as the OS reported it.</>
        ) : (
          <> Backend offline or a demo incident is selected — approvals here only record the decision
            in the response history and execute nothing.</>
        )}
      </div>

      <div className="grid gap-4 xl:grid-cols-[1fr_360px]">
        <Panel title={inc ? `Recommended Actions — Incident #${inc.id ?? 'demo'} (${inc.event.event_id})` : 'Recommended Actions'}>
          {!inc || actions.length === 0 ? (
            <EmptyNote text="No incident selected. Run an investigation or a real scan first — the Defense agent's recommendations will appear here." />
          ) : (
            <div className="space-y-3">
              {defense && (
                <p className="text-sm text-slate-200">
                  <span className="font-semibold text-emerald-300">Defense Agent:</span> {defense.finding}
                  <span className="ml-2 font-mono text-[13px] text-slate-400">confidence {(defense.confidence * 100).toFixed(0)}%</span>
                </p>
              )}
              {actions.map((a, idx) => {
                const needsApproval = Boolean(a.requires_human_approval ?? a.requires_approval)
                const decided = localDecisions[a.action]
                const exec = executions[a.action] ?? a.execution
                const execType = executableType(a.action)
                return (
                  <div key={a.action} className="rounded-lg border border-white/5 bg-white/[0.02] px-4 py-3">
                    <div className="flex flex-wrap items-center justify-between gap-3">
                      <div>
                        <div className="font-mono text-sm text-slate-100">{a.action}</div>
                        <div className="mt-1 flex flex-wrap gap-2">
                          {exec?.executed
                            ? <Badge text="EXECUTED — REAL" color="#34d399" />
                            : <Badge text="not executed" color="#94a3b8" />}
                          {execType
                            ? <Badge text={`executable: ${execType}`} color="#38bdf8" />
                            : <Badge text="simulate-only by design" color="#a78bfa" />}
                          {needsApproval && <Badge text="human approval required" color="#f43f5e" />}
                          {inc.event.origin && <Badge text={`REAL · ${inc.event.origin.replace('real:', '')}`} color="#34d399" />}
                        </div>
                      </div>
                      {needsApproval ? (
                        decided ? (
                          <Badge text={decided === 'approved' ? 'approved by human' : 'rejected'}
                            color={decided === 'approved' ? '#34d399' : '#f43f5e'} />
                        ) : (
                          <div className="flex gap-2">
                            <button onClick={() => void approve(a, idx)} disabled={busy === a.action}
                              className="rounded-lg border border-emerald-400/40 bg-emerald-400/10 px-3 py-1.5 text-xs font-semibold text-emerald-200 transition hover:bg-emerald-400/20 disabled:opacity-50">
                              {busy === a.action ? 'Sending...' : realIncident && execType ? 'Approve & Execute (real)' : 'Approve (simulated)'}
                            </button>
                            <button onClick={() => reject(a.action)}
                              className="rounded-lg border border-rose-400/40 bg-rose-400/10 px-3 py-1.5 text-xs font-semibold text-rose-200 transition hover:bg-rose-400/20">
                              Reject
                            </button>
                          </div>
                        )
                      ) : (
                        <span className="text-[13px] text-slate-400">
                          Low-impact recommendation — no approval required, nothing auto-executes
                        </span>
                      )}
                    </div>
                    {exec && (
                      <div className={`mt-2 rounded-lg border px-3 py-2 text-[13px] leading-relaxed ${
                        exec.executed ? 'border-emerald-400/30 bg-emerald-400/5 text-emerald-200'
                                      : 'border-rose-400/30 bg-rose-400/5 text-rose-200'}`}>
                        {exec.executed
                          ? <>Executed on {exec.platform ?? 'this machine'}: {exec.detail}</>
                          : <>Not executed: {exec.error ?? 'unknown error'}</>}
                      </div>
                    )}
                  </div>
                )
              })}
              {Boolean(inc.decision?.requires_human_approval ?? defense?.requires_human_approval) && (
                <p className="text-xs text-rose-300/90">
                  This incident is flagged: at least one recommended action is consequential and requires human approval.
                </p>
              )}
            </div>
          )}
        </Panel>

        <Panel title="Response History">
          {state.approvals.length === 0 ? (
            <EmptyNote text="No approval decisions recorded in this session yet." />
          ) : (
            <ol className="space-y-2">
              {state.approvals.map((r) => (
                <li key={r.id} className="rounded-lg border border-white/5 bg-white/[0.02] px-3 py-2 text-xs">
                  <div className="flex items-center justify-between">
                    <span className="font-mono text-slate-100">{r.action}</span>
                    <Badge text={r.decision} color={r.decision === 'approved' ? '#34d399' : '#f43f5e'} />
                  </div>
                  <div className="mt-0.5 text-slate-400">
                    incident #{r.incidentId ?? 'demo'} · {r.time} · {r.note ?? 'simulated only, nothing executed'}
                  </div>
                </li>
              ))}
            </ol>
          )}
        </Panel>
      </div>
    </div>
  )
}
