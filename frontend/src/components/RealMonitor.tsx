import { useCallback, useEffect, useState } from 'react'
import type { AegisState } from '../state'
import {
  api, type LogUploadResponse, type RealScanResponse, type RealSourceStatus,
} from '../services/api'
import { Badge, Panel } from './ui'

/**
 * REAL SYSTEM MONITOR (v2.2 — super simple) — monitors the machine the AEGIS
 * backend runs on. The big numbers come from the `stats` of /api/real/scan;
 * plain "Working / Not working" lines say whether each check could run.
 * Nothing here uses demo data; when the backend is offline the panel says so.
 */

function BigCard({ label, value, sub, danger = false }: {
  label: string
  value: string
  sub: string
  danger?: boolean
}) {
  return (
    <div className="glass rounded-xl px-5 py-4 text-center">
      <div className="text-xs font-semibold uppercase tracking-[0.16em] text-slate-300">{label}</div>
      <div className={`mt-1 text-4xl font-bold leading-tight ${danger ? 'text-rose-400' : 'text-slate-100'}`}>
        {value}
      </div>
      <div className="mt-1 text-xs leading-snug text-slate-400">{sub}</div>
    </div>
  )
}

const SOURCE_LABELS: Record<string, string> = {
  logins: 'Logins',
  network: 'Network',
  processes: 'Processes',
  file_integrity: 'File Integrity',
}

export default function RealMonitor({ state }: { state: AegisState }) {
  const [sources, setSources] = useState<RealSourceStatus[]>([])
  const [platform, setPlatform] = useState('')
  const [sourcesError, setSourcesError] = useState<string | null>(null)
  const [scanning, setScanning] = useState(false)
  const [scan, setScan] = useState<RealScanResponse | null>(null)
  const [scanError, setScanError] = useState<string | null>(null)
  const [logText, setLogText] = useState('')
  const [analyzing, setAnalyzing] = useState(false)
  const [upload, setUpload] = useState<LogUploadResponse | null>(null)
  const [uploadError, setUploadError] = useState<string | null>(null)

  const loadSources = useCallback(async () => {
    try {
      const r = await api.getRealSources()
      setSources(r.sources)
      setPlatform(r.platform)
      setSourcesError(null)
    } catch {
      setSourcesError('Could not read the source list — is the backend running?')
    }
  }, [])

  useEffect(() => {
    if (state.online) void loadSources()
  }, [state.online, loadSources])

  const runScan = async () => {
    if (scanning) return
    setScanning(true)
    setScanError(null)
    try {
      const r = await api.realScan()
      setScan(r)
      await state.refresh()
      await loadSources()
    } catch {
      setScanError('The scan failed — check the backend window for the error.')
    } finally {
      setScanning(false)
    }
  }

  const analyzeLog = async () => {
    if (analyzing || !logText.trim()) return
    setAnalyzing(true)
    setUploadError(null)
    try {
      const r = await api.uploadLog(logText)
      setUpload(r)
      await state.refresh()
    } catch {
      setUploadError('Log analysis failed — check the backend window for the error.')
    } finally {
      setAnalyzing(false)
    }
  }

  const stat = (source: string, key: string): number | null => {
    const s = scan?.sources.find((x) => x.source === source)
    const v = s?.stats?.[key]
    return typeof v === 'number' ? v : null
  }
  const failed = stat('logins', 'failed_logins')
  const successful = stat('logins', 'successful_logins')
  const remoteIps = stat('network', 'unique_remote_ips')
  const totalConns = stat('network', 'total_connections')
  const filesTracked = stat('file_integrity', 'files_tracked')
  const fimSource = scan?.sources.find((x) => x.source === 'file_integrity')
  const baselineCreated = fimSource?.stats?.['baseline_created'] === true || fimSource?.baseline === true
  const filesChanged = scan
    ? (stat('file_integrity', 'files_changed') ?? 0)
      + (stat('file_integrity', 'files_new') ?? 0)
      + (stat('file_integrity', 'files_deleted') ?? 0)
    : null
  const dash = '—'

  return (
    <Panel title="Real System Monitor — This Machine"
      right={<Badge text="REAL" color="#34d399" />}>
      {!state.online ? (
        <p className="text-sm leading-relaxed text-slate-300">
          The backend is offline, so this computer cannot be checked right now.
          Start AEGIS on this machine and this panel will show real numbers.
        </p>
      ) : (
        <div className="space-y-5">
          <button onClick={() => void runScan()} disabled={scanning}
            className="w-full rounded-lg border border-emerald-400/40 bg-emerald-400/15 px-4 py-3.5 text-base font-bold tracking-wide text-emerald-100 transition hover:bg-emerald-400/25 disabled:opacity-50">
            {scanning ? 'SCANNING THIS COMPUTER...' : 'SCAN THIS SYSTEM NOW'}
          </button>
          {scanError && <p className="text-sm text-rose-300">{scanError}</p>}
          {!scan && (
            <p className="text-sm text-slate-300">Press SCAN to check this computer now.</p>
          )}

          <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
            <BigCard label="Failed Logins"
              value={failed === null ? dash : String(failed)}
              danger={(failed ?? 0) > 0}
              sub="times a wrong password was tried" />
            <BigCard label="Successful Logins"
              value={successful === null ? dash : String(successful)}
              sub="times a correct login happened" />
            <BigCard label="Remote IPs"
              value={remoteIps === null ? dash : String(remoteIps)}
              sub={totalConns === null ? 'computers connected to this machine'
                : `${totalConns} live connection(s) right now`} />
            <BigCard label="Files Changed"
              value={filesChanged === null ? dash : String(filesChanged)}
              danger={(filesChanged ?? 0) > 0}
              sub={!scan ? 'files added, changed or deleted'
                : baselineCreated
                  ? 'first scan — starting point saved, changes show next time'
                  : `out of ${filesTracked ?? 0} files being watched`} />
          </div>

          {scan && (
            <p className="text-sm text-slate-200">
              Scan done: <strong className="text-emerald-300">{scan.events_collected} thing(s) found</strong>
              {' · '}
              <strong className="text-sky-300">{scan.incidents_created} new incident(s)</strong> created.
              Incidents are in Threat Intelligence, marked with where they came from.
              The same thing is never counted twice.
            </p>
          )}

          <div>
            <div className="mb-2 flex items-center justify-between">
              <span className="text-sm font-semibold text-slate-200">
                Checks {platform && <span className="font-normal text-slate-400">({platform})</span>}
              </span>
              <button onClick={() => void loadSources()}
                className="rounded border border-sky-400/30 px-2.5 py-1 text-xs font-semibold text-sky-200 hover:bg-sky-400/10">
                REFRESH
              </button>
            </div>
            {sourcesError && <p className="text-sm text-rose-300">{sourcesError}</p>}
            <div className="space-y-2">
              {(scan ? scan.sources : sources).map((s) => (
                <div key={s.source}
                  className="flex items-center justify-between gap-3 rounded-lg border border-white/5 bg-white/[0.02] px-4 py-2.5">
                  <span className="text-sm font-semibold text-slate-100">
                    {SOURCE_LABELS[s.source] ?? s.source.replaceAll('_', ' ')}
                  </span>
                  {s.available
                    ? <span className="text-sm font-semibold text-emerald-300">Working</span>
                    : <span className="text-sm font-semibold text-rose-300">Not working</span>}
                </div>
              ))}
              {sources.length === 0 && !scan && !sourcesError && (
                <p className="text-sm text-slate-400">Reading the list of checks...</p>
              )}
            </div>
            {(scan ? scan.sources : sources).some((s) => !s.available) && (
              <div className="mt-2 space-y-1">
                {(scan ? scan.sources : sources)
                  .filter((s) => !s.available)
                  .map((s) => (
                    <p key={s.source} className="text-xs leading-relaxed text-rose-300">
                      {SOURCE_LABELS[s.source] ?? s.source}: {'error' in s && s.error ? s.error
                        : 'reason' in s ? (s as RealSourceStatus).reason : 'unavailable'}
                    </p>
                  ))}
              </div>
            )}
          </div>

          {scan && scan.sources.some((s) => s.note) && (
            <div>
              <div className="mb-1 text-xs font-semibold uppercase tracking-[0.16em] text-slate-400">Details</div>
              {scan.sources.filter((s) => s.note).map((s) => (
                <p key={s.source} className="text-xs leading-relaxed text-slate-400">
                  <span className="font-semibold text-slate-300">
                    {SOURCE_LABELS[s.source] ?? s.source}:
                  </span>{' '}
                  {s.note}
                </p>
              ))}
            </div>
          )}

          <div>
            <div className="mb-2 text-sm font-semibold text-slate-200">
              Check a log — paste log lines here
            </div>
            <textarea value={logText} onChange={(e) => setLogText(e.target.value)} rows={5}
              placeholder={'Paste log lines here — login logs, Windows Security events (4625/4624), web server logs, or system logs...'}
              className="w-full rounded-lg border border-white/10 bg-black/40 px-3 py-2.5 font-mono text-sm text-slate-200 placeholder:text-slate-400 focus:border-sky-400/40 focus:outline-none" />
            <button onClick={() => void analyzeLog()} disabled={analyzing || !logText.trim()}
              className="mt-2 w-full rounded-lg border border-sky-400/40 bg-sky-400/15 px-4 py-2.5 text-sm font-bold tracking-wide text-sky-100 transition hover:bg-sky-400/25 disabled:opacity-50">
              {analyzing ? 'ANALYZING...' : 'ANALYZE LOG'}
            </button>
            {uploadError && <p className="mt-2 text-sm text-rose-300">{uploadError}</p>}
            {upload && (
              <div className="mt-3 space-y-1 text-sm text-slate-200">
                <p>Lines read: <strong>{upload.lines_parsed} of {upload.lines_total}</strong>
                  {' '}({upload.lines_unparseable} could not be read — counted, not hidden)</p>
                <p>Found: <strong className="text-sky-300">{upload.events_created} thing(s)</strong>
                  {' · '}<strong className="text-sky-300">{upload.incidents_created} new incident(s)</strong></p>
              </div>
            )}
          </div>
        </div>
      )}
    </Panel>
  )
}
