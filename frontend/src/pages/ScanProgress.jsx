import { useEffect, useRef, useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { api } from '../api.js'
import { CountChips, fmtTime } from '../components/Severity.jsx'
import LiveRadar from '../components/LiveRadar.jsx'

const ICON = { pending: '', done: '✓', failed: '✕', skipped: '–' }

function fmtSecs(secs) {
  secs = Math.max(0, Math.round(secs))
  if (secs >= 3600) return `${Math.floor(secs / 3600)}h ${Math.floor((secs % 3600) / 60)}m`
  return secs >= 60 ? `${Math.floor(secs / 60)}m ${String(secs % 60).padStart(2, '0')}s` : `${secs}s`
}

function duration(s, now) {
  if (!s.started_at) return ''
  const end = s.finished_at ? new Date(s.finished_at).getTime() : now
  return fmtSecs((end - new Date(s.started_at).getTime()) / 1000)
}

// Live header: radar, current step, step n of m, elapsed time and a segmented progress bar.
function LivePanel({ scan, now }) {
  const steps = scan.steps || []
  const queued = scan.status === 'queued'
  const idx = steps.findIndex(s => s.status === 'running')
  const current = idx >= 0 ? steps[idx] : null
  const finished = steps.filter(s => ['done', 'failed', 'skipped'].includes(s.status)).length
  const startedAt = scan.started_at || steps.find(s => s.started_at)?.started_at
  return (
    <div className={`live-panel${queued ? ' queued' : ''}`} role="status" aria-live="polite">
      <LiveRadar size={56} idle={queued} />
      <div className="lp-body">
        <div className="lp-title">
          {queued ? 'Waiting in the queue' : 'Scanning'}
          {!queued && <span className="lp-dots" aria-hidden><i /><i /><i /></span>}
        </div>
        <div className="lp-sub">
          {queued
            ? 'The scan starts as soon as the worker is free.'
            : current ? <>Step {idx + 1} of {steps.length} · <b>{current.label}</b></> : 'Finishing…'}
        </div>
        <div className="lp-bar" aria-label={`${finished} of ${steps.length} steps finished`}>
          {steps.map(s => <span key={s.key} className={`seg seg-${s.status}`} />)}
        </div>
      </div>
      {!queued && startedAt && (
        <div className="lp-time">
          <span className="lp-time-label">Elapsed</span>
          <span className="lp-time-value">{fmtSecs((now - new Date(startedAt).getTime()) / 1000)}</span>
        </div>
      )}
    </div>
  )
}

export default function ScanProgress() {
  const { id } = useParams()
  const [scan, setScan] = useState(null)
  const [error, setError] = useState('')
  const [now, setNow] = useState(Date.now())
  const timer = useRef(null)

  useEffect(() => {
    let alive = true
    async function poll() {
      try {
        const s = await api(`/api/scans/${id}`)
        if (!alive) return
        setScan(s)
        if (s.status === 'queued' || s.status === 'running') timer.current = setTimeout(poll, 1500)
      } catch (e) {
        if (alive) setError(e.message)
      }
    }
    poll()
    return () => { alive = false; clearTimeout(timer.current) }
  }, [id])

  const active = scan && (scan.status === 'queued' || scan.status === 'running')
  useEffect(() => {
    if (!active) return
    const t = setInterval(() => setNow(Date.now()), 1000)  // live timers between polls
    return () => clearInterval(t)
  }, [active])

  if (error) return <div className="error">{error}</div>
  if (!scan) return <div className="muted">Loading…</div>

  return (
    <>
      <div className="page-head">
        <div>
          <h1>{scan.project.name}</h1>
          <div className="mono muted" style={{ wordBreak: 'break-all' }}>{scan.project.source}</div>
        </div>
        <span className={`status status-${scan.status}`}>
          {active && <span className="live-dot" aria-hidden />}{scan.status}
        </span>
      </div>

      <div className="card">
        <h2>Scan progress</h2>
        {active && <LivePanel scan={scan} now={now} />}
        <ol className="steps">
          {scan.steps.map(s => (
            <li key={s.key} className={`step step-${s.status}`}>
              {s.status === 'running'
                ? <LiveRadar size={26} className="step-radar" />
                : <span className="step-icon" aria-hidden>{ICON[s.status]}</span>}
              <div className="step-body">
                <div className="step-label">{s.label}</div>
                {s.detail && <div className="step-detail">{s.detail}</div>}
              </div>
              <span className="step-time">
                {s.status === 'running' && <span className="live-dot" aria-hidden />}
                {s.status === 'running' ? duration(s, now) || 'starting' : duration(s, now)}
              </span>
            </li>
          ))}
        </ol>
        {scan.notes?.length > 0 && (
          <div className="info" style={{ marginTop: 14, marginBottom: 0 }}>
            {scan.notes.map((n, i) => <div key={i}>{n}</div>)}
          </div>
        )}
      </div>

      {scan.status === 'failed' && (
        <div className="card">
          <div className="error" style={{ marginBottom: 12 }}>Scan failed: {scan.error}</div>
          <Link className="btn secondary" to="/scans/new">Start another scan</Link>
        </div>
      )}

      {scan.status === 'completed' && (
        <div className="card done-card">
          <div>
            <div className="small muted">Finished {fmtTime(scan.finished_at)}</div>
            <div style={{ marginTop: 6 }}><CountChips counts={scan.counts} /></div>
          </div>
          <Link className="btn" to={`/scans/${scan.id}/report`}>View report</Link>
        </div>
      )}
      {active && <p className="muted small">This page updates automatically. You can leave it; the scan keeps running.</p>}
    </>
  )
}
