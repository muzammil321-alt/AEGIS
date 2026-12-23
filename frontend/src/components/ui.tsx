import type { ReactNode } from 'react'

export const AGENT_META: Record<string, { label: string; color: string }> = {
  boss: { label: 'Central Command', color: '#c4b5fd' },
  detection: { label: 'Detection', color: '#38bdf8' },
  investigation: { label: 'Investigation', color: '#a78bfa' },
  intelligence: { label: 'Intelligence', color: '#818cf8' },
  risk: { label: 'Risk', color: '#e879f9' },
  defense: { label: 'Defense', color: '#34d399' },
}

export const AGENT_ORDER = ['detection', 'investigation', 'intelligence', 'risk', 'defense', 'boss']

export function agentColor(name: string): string {
  return AGENT_META[name]?.color ?? '#94a3b8'
}

export function severityColor(sev: string | null | undefined): string {
  switch ((sev ?? '').toLowerCase()) {
    case 'critical': return '#f43f5e'
    case 'high': return '#fb7185'
    case 'medium': return '#fbbf24'
    case 'low': return '#38bdf8'
    default: return '#94a3b8'
  }
}

export function Panel({ title, right, children, className = '' }: {
  title?: string
  right?: ReactNode
  children: ReactNode
  className?: string
}) {
  return (
    <section className={`glass rounded-xl p-5 ${className}`}>
      {title && (
        <header className="mb-4 flex items-center justify-between">
          <h3 className="text-sm font-semibold uppercase tracking-[0.18em] text-sky-300">{title}</h3>
          {right}
        </header>
      )}
      {children}
    </section>
  )
}

export function Bar({ value, color, height = 'h-2' }: { value: number; color: string; height?: string }) {
  const pct = Math.max(0, Math.min(100, value * 100))
  return (
    <div className={`w-full overflow-hidden rounded bg-white/5 ${height}`}>
      <div className="h-full rounded transition-all duration-500" style={{ width: `${pct}%`, background: color }} />
    </div>
  )
}

export function Stat({ label, value, accent = '#38bdf8' }: { label: string; value: ReactNode; accent?: string }) {
  return (
    <div className="glass rounded-xl px-5 py-4">
      <div className="text-xs font-semibold uppercase tracking-[0.16em] text-slate-300">{label}</div>
      <div className="mt-1 text-2xl font-semibold" style={{ color: accent }}>{value}</div>
    </div>
  )
}

export function Badge({ text, color }: { text: string; color: string }) {
  return (
    <span className="inline-block rounded-full px-2 py-0.5 text-xs font-semibold uppercase tracking-wider"
      style={{ color, border: `1px solid ${color}66`, background: `${color}14` }}>
      {text}
    </span>
  )
}

export function EmptyNote({ text }: { text: string }) {
  return <p className="py-6 text-center text-sm text-slate-400">{text}</p>
}
