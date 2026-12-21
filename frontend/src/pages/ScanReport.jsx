import { useEffect, useMemo, useState } from 'react'
import { Link, useNavigate, useOutletContext, useParams } from 'react-router-dom'
import { api } from '../api.js'
import { can } from '../components/Layout.jsx'
import LoginFields, { EMPTY_LOGIN, loginPayload } from '../components/LoginFields.jsx'
import { CountChips, SEVERITIES, SevBadge, SeverityBar, fmtTime } from '../components/Severity.jsx'
import SonarCard from '../components/SonarCard.jsx'
import { rescanLabel, rescanProject } from '../components/rescan.js'

const CHECK_LABELS = {
  code: 'Code flaws',
  deps: 'Dependencies',
  secrets: 'Secrets',
  iac: 'Docker / Terraform',
  web: 'Web checks',
  nuclei: 'Nuclei',
  authz: 'Access control',
  zap: 'OWASP ZAP',
  tls: 'TLS',
  ports: 'Open ports',
  image: 'Container image',
  sonar: 'SonarQube',
}

const FENCE = '```'

// Text with ``` fenced code blocks (from the fix suggestions) -> paragraphs and copyable code.
function splitBlocks(text) {
  const out = []
  let rest = text || ''
  for (;;) {
    const start = rest.indexOf(FENCE)
    const end = start >= 0 ? rest.indexOf('\n' + FENCE, start + 3) : -1
    if (start < 0 || end < 0) {
      if (rest.trim()) out.push(['text', rest.replace(/^\n+|\n+$/g, '')])
      return out
    }
    if (rest.slice(0, start).trim()) out.push(['text', rest.slice(0, start).replace(/^\n+|\n+$/g, '')])
    const body = rest.slice(start + 3, end)
    const nl = body.indexOf('\n')
    out.push(['code', nl >= 0 ? body.slice(nl + 1) : ''])
    rest = rest.slice(end + 1 + FENCE.length)
  }
}

function CopyCode({ text }) {
  const [done, setDone] = useState(false)
  if (!navigator.clipboard) return null
  return (
    <button type="button" className="btn secondary small-btn code-copy"
            onClick={() => navigator.clipboard.writeText(text).then(() => { setDone(true); setTimeout(() => setDone(false), 1500) })}>
      {done ? 'Copied' : 'Copy'}
    </button>
  )
}

function RichText({ text }) {
  return splitBlocks(text).map(([kind, part], i) => kind === 'code'
    ? <div key={i} className="code-wrap"><CopyCode text={part} /><pre className="snippet">{part}</pre></div>
    : <p key={i} className="pre-wrap">{part}</p>)
}

const STATUS_LABELS = {
  open: 'Open',
  false_positive: 'False positive',
  accepted_risk: 'Accepted risk',
  fixed: 'Fixed',
}
const SUPPRESSED = ['false_positive', 'accepted_risk', 'fixed']
const VIEWS = [
  { key: 'open', label: 'Open' },
  { key: 'new', label: 'New' },
  { key: 'suppressed', label: 'Triaged' },
  { key: 'all', label: 'All' },
]

async function download(path, fallbackName) {
  const res = await api(path, { raw: true })
  const blob = await res.blob()
  const cd = res.headers.get('Content-Disposition') || ''
  const name = (cd.match(/filename="([^"]+)"/) || [])[1] || fallbackName
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url; a.download = name
  document.body.appendChild(a); a.click(); a.remove()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}

function StatusEditor({ f, onSaved }) {
  const [status, setStatus] = useState(f.status || 'open')
  const [note, setNote] = useState(f.status_note || '')
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')
  const dirty = status !== (f.status || 'open') || note !== (f.status_note || '')

  async function save() {
    setBusy(true); setErr('')
    try {
      const res = await api(`/api/findings/${f.id}`, { method: 'PATCH', body: { status, note } })
      onSaved(res)
    } catch (e) {
      setErr(e.message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <section className="triage">
      <h3>Triage</h3>
      <div className="triage-row">
        <select value={status} onChange={e => setStatus(e.target.value)} aria-label="Finding status">
          {Object.entries(STATUS_LABELS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
        </select>
        <input type="text" placeholder="Reason / note (optional)" maxLength={2000}
               value={note} onChange={e => setNote(e.target.value)} />
        <button type="button" className="btn small-btn" onClick={save} disabled={busy || !dirty}>
          {busy ? 'Saving…' : 'Save'}
        </button>
      </div>
      {err && <div className="error small" style={{ marginTop: 8 }}>{err}</div>}
      <div className="small muted" style={{ marginTop: 6 }}>
        False positive and Accepted risk carry over to future scans of this project.
        {f.status_updated_at && <> Last changed {fmtTime(f.status_updated_at)}.</>}
      </div>
    </section>
  )
}

const PROVIDER_LABEL = { jira: 'Jira issue', github: 'GitHub issue' }

function TicketButton({ f, provider, canEdit, onSaved }) {
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')
  if (f.ticket_url) {
    return <a className="ticket-link" href={f.ticket_url} target="_blank" rel="noopener noreferrer">↗ {f.ticket_key}</a>
  }
  if (!canEdit || !provider || provider === 'none') return null
  async function create() {
    setBusy(true); setErr('')
    try { onSaved(await api(`/api/findings/${f.id}/ticket`, { method: 'POST' })) }
    catch (e) { setErr(e.message) } finally { setBusy(false) }
  }
  return (
    <span>
      <button type="button" className="btn secondary small-btn" onClick={create} disabled={busy}>
        {busy ? 'Creating…' : `Create ${PROVIDER_LABEL[provider]}`}
      </button>
      {err && <span className="error small inline-error">{err}</span>}
    </span>
  )
}

function Finding({ f, open, onToggle, onSaved, canEdit, provider }) {
  const triaged = f.status && f.status !== 'open'
  return (
    <div className={`finding${open ? ' open' : ''}${triaged ? ' triaged' : ''}`}>
      <button type="button" className="finding-head" onClick={onToggle} aria-expanded={open}>
        <SevBadge level={f.severity} />
        {f.cvss_score != null && (
          <span className={`cvss${f.cvss_source === 'estimated' ? ' est' : ''}`}
                title={f.cvss_source === 'estimated' ? 'Estimated from severity' : (f.cvss_vector || 'CVSS v3')}>
            {f.cvss_score.toFixed(1)}
          </span>
        )}
        <span className="finding-title">
          {f.title}
          {f.is_new && <span className="badge-new">New</span>}
          {triaged && <span className={`badge-status st-${f.status}`}>{STATUS_LABELS[f.status]}</span>}
        </span>
        <span className="finding-loc mono">
          {f.file_path}{f.line ? `:${f.line}` : ''}
          {f.locations?.length > 1 && <span className="muted"> +{f.locations.length - 1} more</span>}
        </span>
      </button>
      {open && (
        <div className="finding-body">
          <div className="finding-meta small">
            <span className="tag">{CHECK_LABELS[f.check] || f.check}</span>
            {f.scanners?.map(s => <span key={s} className="tag">{s}</span>)}
            {f.cwe && <span className="tag">{f.cwe}</span>}
            {f.owasp && <span className="tag">{f.owasp}</span>}
            {f.cvss_score != null && (
              <span className="tag">
                CVSS {f.cvss_score.toFixed(1)}{f.cvss_source === 'estimated' ? ' (estimated)' : ''}
              </span>
            )}
          </div>
          {f.cvss_vector && <div className="small muted mono" style={{ marginTop: 6 }}>{f.cvss_vector}</div>}
          {f.locations?.length > 1 && (
            <section>
              <h3>Locations ({f.locations.length})</h3>
              <ul className="locations mono small">
                {f.locations.map((l, i) => <li key={i}>{l.file}{l.line ? `:${l.line}` : ''}</li>)}
              </ul>
            </section>
          )}
          {f.snippet && <pre className="snippet">{f.snippet}</pre>}
          {f.description && (
            <section>
              <h3>What is wrong</h3>
              <RichText text={f.description} />
            </section>
          )}
          {f.exploitation && (
            <section>
              <h3>How it could be exploited</h3>
              <RichText text={f.exploitation} />
            </section>
          )}
          {f.recommendation && (
            <section>
              <h3>Recommended fix</h3>
              <RichText text={f.recommendation} />
            </section>
          )}
          {f.rule_id && <div className="small muted mono" style={{ marginTop: 10 }}>Rule: {f.rule_id}</div>}
          <div style={{ marginTop: 10 }}>
            <TicketButton f={f} provider={provider} canEdit={canEdit} onSaved={onSaved} />
          </div>
          {canEdit
            ? <StatusEditor key={`${f.id}-${f.status}-${f.status_note}`} f={f} onSaved={onSaved} />
            : f.status_note && <section><h3>Triage note</h3><p className="pre-wrap">{f.status_note}</p></section>}
        </div>
      )}
    </div>
  )
}

function ScheduleCard({ project, canEdit, onSaved }) {
  const [schedule, setSchedule] = useState(project.schedule || 'none')
  const [hour, setHour] = useState(project.schedule_hour ?? 2)
  const [showCreds, setShowCreds] = useState(false)
  const [credMode, setCredMode] = useState('login')
  const [login, setLogin] = useState(EMPTY_LOGIN)
  const [creds, setCreds] = useState({ git_token: '', auth_a: '', auth_b: '', registry_user: '', registry_password: '' })
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')
  const [msg, setMsg] = useState('')
  const credsEntered = Object.values(creds).some(v => v.trim()) || Object.keys(loginPayload(login)).length > 0
  const dirty = schedule !== (project.schedule || 'none') || Number(hour) !== (project.schedule_hour ?? 2) || credsEntered

  if (project.source_type === 'zip') return null
  const type = project.source_type
  const setC = (k, v) => setCreds({ ...creds, [k]: v })

  async function save(extra = {}) {
    setBusy(true); setErr(''); setMsg('')
    try {
      const p = await api(`/api/projects/${project.id}/schedule`, {
        method: 'PUT',
        body: { schedule, hour_utc: Number(hour), ...creds,
                ...(type === 'url' && credMode === 'login' ? loginPayload(login) : {}),
                ...(type === 'url' && credMode === 'login' ? { auth_a: '', auth_b: '' } : {}), ...extra },
      })
      onSaved({ ...project, ...p })
      setCreds({ git_token: '', auth_a: '', auth_b: '', registry_user: '', registry_password: '' })
      setLogin(EMPTY_LOGIN)
      setShowCreds(false)
      setMsg('Schedule saved.')
    } catch (e) { setErr(e.message) } finally { setBusy(false) }
  }

  const credLabel = { git: 'access token', url: 'login', image: 'registry login' }[type]

  return (
    <div className="card schedule-card">
      <div className="schedule-row">
        <strong>Scheduled re-scan</strong>
        {canEdit ? (
          <>
            <select value={schedule} onChange={e => setSchedule(e.target.value)} aria-label="Schedule">
              <option value="none">Off</option>
              <option value="daily">Daily</option>
              <option value="weekly">Weekly</option>
            </select>
            {schedule !== 'none' && (
              <label className="small">at{' '}
                <select value={hour} onChange={e => setHour(e.target.value)} aria-label="Hour (UTC)">
                  {Array.from({ length: 24 }, (_, h) => <option key={h} value={h}>{String(h).padStart(2, '0')}:00</option>)}
                </select>{' '}UTC
              </label>
            )}
            <button type="button" className="btn small-btn" onClick={() => save()} disabled={busy || !dirty}>
              {busy ? 'Saving…' : 'Save'}
            </button>
          </>
        ) : (
          <span>{project.schedule === 'none' ? 'Off' : `${project.schedule} at ${String(project.schedule_hour).padStart(2, '0')}:00 UTC`}</span>
        )}
        {project.next_run_at && project.schedule !== 'none' && (
          <span className="small muted">Next run: {fmtTime(project.next_run_at)}</span>
        )}
        {project.schedule !== 'none' && (
          <span className={`pill ${project.schedule_has_credentials ? 'ok' : ''}`}>
            {project.schedule_has_credentials ? `${credLabel} saved` : `no ${credLabel}`}
          </span>
        )}
      </div>
      {err && <div className="error small" style={{ marginTop: 8 }}>{err}</div>}
      {msg && <div className="small" style={{ marginTop: 8, color: 'var(--ok)' }}>{msg}</div>}

      {canEdit && schedule !== 'none' && (
        <div style={{ marginTop: 10 }}>
          <button type="button" className="linkbtn auth-toggle" onClick={() => setShowCreds(s => !s)}>
            {showCreds ? '▾' : '▸'} {project.schedule_has_credentials ? `Replace or remove the saved ${credLabel}` : `Save ${credLabel} for scheduled runs (optional)`}
          </button>
          {showCreds && (
            <div className="creds-box">
              {type === 'git' && (
                <div className="field"><label htmlFor="sgt">Read-only access token</label>
                  <input id="sgt" type="password" autoComplete="off" value={creds.git_token} onChange={e => setC('git_token', e.target.value)} /></div>
              )}
              {type === 'url' && (
                <div className="segmented" style={{ margin: '0 0 8px' }}>
                  <button type="button" className={credMode === 'login' ? 'on' : ''} onClick={() => setCredMode('login')}>Username &amp; password</button>
                  <button type="button" className={credMode === 'headers' ? 'on' : ''} onClick={() => setCredMode('headers')}>Session headers</button>
                </div>
              )}
              {type === 'url' && credMode === 'login' && <LoginFields value={login} onChange={setLogin} idPrefix="sl" />}
              {type === 'url' && credMode === 'headers' && (
                <div className="grid2">
                  <div className="field"><label htmlFor="sa">User A headers</label>
                    <textarea id="sa" className="mono" rows={2} spellCheck={false} placeholder="Authorization: Bearer …"
                              value={creds.auth_a} onChange={e => setC('auth_a', e.target.value)} /></div>
                  <div className="field"><label htmlFor="sb">User B headers <span className="muted small">(optional)</span></label>
                    <textarea id="sb" className="mono" rows={2} spellCheck={false} placeholder="Authorization: Bearer …"
                              value={creds.auth_b} onChange={e => setC('auth_b', e.target.value)} /></div>
                </div>
              )}
              {type === 'image' && (
                <div className="grid2">
                  <div className="field"><label htmlFor="sru">Registry username</label>
                    <input id="sru" autoComplete="off" value={creds.registry_user} onChange={e => setC('registry_user', e.target.value)} /></div>
                  <div className="field"><label htmlFor="srp">Registry password / token</label>
                    <input id="srp" type="password" autoComplete="off" value={creds.registry_password} onChange={e => setC('registry_password', e.target.value)} /></div>
                </div>
              )}
              <p className="small muted" style={{ margin: '4px 0 0' }}>
                Stored encrypted and used only by scheduled runs; never shown again. Use read-only test credentials that you can rotate.
                {project.schedule_has_credentials && (
                  <> <button type="button" className="linkbtn danger" disabled={busy}
                             onClick={() => save({ clear_credentials: true })}>Remove saved {credLabel}</button></>
                )}
              </p>
            </div>
          )}
        </div>
      )}
      {!project.schedule_has_credentials && project.schedule !== 'none' && (
        <div className="small muted" style={{ marginTop: 6 }}>
          Scheduled runs repeat this project's latest scan settings without credentials unless you save them here.
        </div>
      )}
    </div>
  )
}

function ChangeList({ items }) {
  return (
    <ul className="fixed-list">
      {items.map((it, i) => (
        <li key={i}>
          <SevBadge level={it.severity} /> <span>{it.title}</span>
          <span className="mono muted small"> {it.file_path}{it.line ? `:${it.line}` : ''}</span>
        </li>
      ))}
    </ul>
  )
}

function DiffCard({ diff }) {
  const [showFixed, setShowFixed] = useState(false)
  const [showNew, setShowNew] = useState(false)
  if (!diff?.previous_scan_id) {
    return <div className="card small muted">First completed scan of this project: every finding is marked New.</div>
  }
  return (
    <div className="card diff-card">
      <div className="diff-head">
        <span>Since <Link to={`/scans/${diff.previous_scan_id}/report`}>scan #{diff.previous_scan_id}</Link>:</span>
        <span className="diff-num new">{diff.new} new</span>
        <span className="diff-num fixed">{diff.fixed} fixed</span>
        <span className="diff-num">{diff.recurring} still present</span>
        {diff.new_items?.length > 0 && (
          <button type="button" className="linkbtn" onClick={() => setShowNew(s => !s)}>
            {showNew ? 'Hide new' : 'Show new'}
          </button>
        )}
        {diff.fixed > 0 && (
          <button type="button" className="linkbtn" onClick={() => setShowFixed(s => !s)}>
            {showFixed ? 'Hide fixed' : 'Show fixed'}
          </button>
        )}
      </div>
      {showNew && <ChangeList items={diff.new_items} />}
      {showFixed && <ChangeList items={diff.fixed_items} />}
      {diff.cve_changes?.length > 0 && (
        <ul className="fixed-list small">
          {diff.cve_changes.map((c, i) => (
            <li key={i}>
              <span className="mono">{c.package}</span>:
              {c.new?.length > 0 && <> new {c.new.join(', ')}</>}
              {c.new?.length > 0 && c.fixed?.length > 0 && ';'}
              {c.fixed?.length > 0 && <> fixed {c.fixed.join(', ')}</>}
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}

function TopActions({ actions }) {
  if (!actions?.length) return null
  return (
    <div className="card">
      <h2 className="card-title">Top actions</h2>
      <ol className="top-actions">
        {actions.map((a, i) => <li key={i}><SevBadge level={a.severity} /> <span>{a.text}</span></li>)}
      </ol>
    </div>
  )
}

function MetaCard({ meta }) {
  const [open, setOpen] = useState(false)
  if (!meta || !Object.keys(meta).length) return null
  const t = meta.tools || {}
  const f = meta.files || {}
  const versions = [['Semgrep', t.semgrep], ['Trivy', t.trivy], ['Gitleaks', t.gitleaks]]
    .filter(([, v]) => v).map(([k, v]) => `${k} ${v}`).join(', ')
  const warnings = meta.warnings || []
  return (
    <div className="card">
      <div className="diff-head">
        <span>Scan metadata</span>
        {warnings.length > 0 && <span className="diff-num new">{warnings.length} warning(s)</span>}
        <button type="button" className="linkbtn" onClick={() => setOpen(o => !o)}>{open ? 'Hide' : 'Show'}</button>
      </div>
      {open && (
        <table className="meta-table small"><tbody>
          {versions && <tr><th>Scanner versions</th><td>{versions}</td></tr>}
          {meta.rulesets?.length > 0 && <tr><th>Rules and databases</th><td>{meta.rulesets.map((r, i) => <div key={i}>{r}</div>)}</td></tr>}
          {t.trivy_db_updated && <tr><th>Trivy DB updated</th><td>{fmtTime(t.trivy_db_updated)}</td></tr>}
          {(f.extracted != null || f.code_scanned != null) && (
            <tr><th>Files</th><td>
              {f.extracted != null && <div>{f.extracted} extracted from the archive{f.skipped_symlinks ? `, ${f.skipped_symlinks} symlink(s) skipped` : ''}</div>}
              {f.code_scanned != null && <div>{f.code_scanned} analysed by Semgrep{f.code_skipped ? `, ${f.code_skipped} skipped` : ''}</div>}
            </td></tr>
          )}
          {meta.archive_sha256 && <tr><th>Archive SHA-256</th><td className="mono" style={{ wordBreak: 'break-all' }}>{meta.archive_sha256}</td></tr>}
          <tr><th>Errors and warnings</th><td>{warnings.length ? warnings.map((w, i) => <div key={i}>{w}</div>) : 'None'}</td></tr>
        </tbody></table>
      )}
    </div>
  )
}

function naFor(type) {
  return type === 'zip' ? 'N/A (zip upload)' : type === 'url' ? 'N/A (live URL scan)' : type === 'host' ? 'N/A (server scan)' : '—'
}

export default function ScanReport() {
  const { id } = useParams()
  const { user } = useOutletContext() || {}
  const navigate = useNavigate()
  const [scan, setScan] = useState(null)
  const [findings, setFindings] = useState(null)
  const [error, setError] = useState('')
  const [sev, setSev] = useState('all')
  const [check, setCheck] = useState('all')
  const [view, setView] = useState('open')
  const [open, setOpen] = useState({})
  const [history, setHistory] = useState([])
  const [project, setProject] = useState(null)
  const [busy, setBusy] = useState('')
  const [dlError, setDlError] = useState('')
  const [provider, setProvider] = useState('none')
  const [bulkMsg, setBulkMsg] = useState('')
  useEffect(() => { api('/api/meta').then(m => setProvider(m.ticketing || 'none')).catch(() => {}) }, [])

  useEffect(() => {
    setScan(null); setFindings(null); setOpen({}); setSev('all'); setCheck('all'); setView('open')
    Promise.all([api(`/api/scans/${id}`), api(`/api/scans/${id}/findings`)])
      .then(([s, f]) => {
        setScan(s); setFindings(f)
        return api(`/api/projects/${s.project.id}`).then(p => { setHistory(p.scans || []); setProject(p) })
      })
      .catch(e => setError(e.message))
  }, [id])

  async function exportAs(kind) {
    setBusy(kind); setDlError('')
    try {
      const path = kind === 'pdf' ? `/api/scans/${id}/report.pdf`
        : kind === 'sonar' ? `/api/scans/${id}/sonar-report.zip` : `/api/scans/${id}/export.${kind}`
      await download(path, kind === 'sonar' ? `sonarqube-report-scan${id}.zip` : `vapt-scan${id}.${kind}`)
    } catch (e) {
      setDlError(e.message)
    } finally {
      setBusy('')
    }
  }

  async function rescan() {
    setDlError('')
    try {
      setBusy('rescan')
      await rescanProject({ ...scan.project, id: scan.project.id }, navigate)
    } catch (e) {
      setDlError(e.message)
    } finally {
      setBusy('')
    }
  }

  async function deleteScan(h) {
    if (!window.confirm(`Delete scan #${h.id} and its findings? This cannot be undone.`)) return
    try {
      await api(`/api/scans/${h.id}`, { method: 'DELETE' })
      if (h.id === scan.id) {
        const rest = history.filter(x => x.id !== h.id && x.status === 'completed')
        navigate(rest.length ? `/scans/${rest[0].id}/report` : '/projects')
      } else {
        setHistory(hs => hs.filter(x => x.id !== h.id))
      }
    } catch (e) { setDlError(e.message) }
  }

  async function bulkTickets() {
    setBusy('tickets'); setBulkMsg(''); setDlError('')
    try {
      const r = await api(`/api/scans/${id}/tickets`, { method: 'POST', body: { min_severity: 'High' } })
      setFindings(await api(`/api/scans/${id}/findings`))
      setBulkMsg(r.errors.length ? `Created ${r.created.length} ticket(s); stopped: ${r.errors[0]}`
        : r.created.length ? `Created ${r.created.length} ticket(s): ${r.created.join(', ')}` : 'Every open Critical/High finding already has a ticket.')
    } catch (e) { setDlError(e.message) } finally { setBusy('') }
  }

  function onSaved(updated) {
    setFindings(fs => fs.map(x => (x.id === updated.id ? { ...x, ...updated } : x)))
    if (updated.scan_counts) setScan(s => ({ ...s, counts: updated.scan_counts }))
  }

  const inView = useMemo(() => (findings || []).filter(f => {
    const st = f.status || 'open'
    if (view === 'open') return !SUPPRESSED.includes(st)
    if (view === 'new') return f.is_new && !SUPPRESSED.includes(st)
    if (view === 'suppressed') return SUPPRESSED.includes(st)
    return true
  }), [findings, view])

  const viewCounts = useMemo(() => {
    const c = {}
    inView.forEach(f => { c[f.severity] = (c[f.severity] || 0) + 1 })
    return c
  }, [inView])

  const checksPresent = useMemo(() => [...new Set((findings || []).map(f => f.check))], [findings])
  const shown = useMemo(
    () => inView.filter(f => (sev === 'all' || f.severity === sev) && (check === 'all' || f.check === check)),
    [inView, sev, check]
  )

  if (error) return <div className="error">{error}</div>
  if (!scan || !findings) return <div className="muted">Loading…</div>

  const allOpen = shown.length > 0 && shown.every(f => open[f.id])
  function toggleAll() {
    const next = { ...open }
    shown.forEach(f => { next[f.id] = !allOpen })
    setOpen(next)
  }
  const triagedCount = findings.filter(f => SUPPRESSED.includes(f.status)).length
  const newCount = findings.filter(f => f.is_new && !SUPPRESSED.includes(f.status)).length
  const viewTotals = { open: findings.length - triagedCount, new: newCount, suppressed: triagedCount, all: findings.length }

  return (
    <>
      <div className="page-head">
        <div>
          <h1>{scan.project.name}</h1>
          <div className="mono muted" style={{ wordBreak: 'break-all' }}>{scan.project.source}</div>
          <div className="small muted" style={{ marginTop: 4 }}>
            Scan #{scan.id} · finished {fmtTime(scan.finished_at)}
            {scan.branch && <> · {scan.branch}</>}
            {scan.commit_sha && <> @ <span className="mono">{scan.commit_sha.slice(0, 12)}</span></>}
          </div>
        </div>
        <div className="head-actions">
          <Link className="btn secondary" to={`/scans/${scan.id}`}>Scan details</Link>
          {can(user, 'analyst') && (
            <button type="button" className="btn secondary rescan-btn" onClick={rescan} disabled={!!busy}
                    title={scan.project.source_type === 'zip' ? 'Zip uploads are not kept: upload the new zip'
                      : 'Run this scan again now with the same settings'}>
              <span aria-hidden="true">⟳</span> {busy === 'rescan' ? 'Starting…' : rescanLabel(scan.project)}
            </button>
          )}
          {scan.status === 'completed' && (
            <>
              <button type="button" className="btn secondary" onClick={() => exportAs('csv')} disabled={!!busy}>
                {busy === 'csv' ? 'Exporting…' : 'CSV'}
              </button>
              <button type="button" className="btn secondary" onClick={() => exportAs('sarif')} disabled={!!busy}
                      title="SARIF 2.1.0 for GitHub code scanning, Azure DevOps, IDEs">
                {busy === 'sarif' ? 'Exporting…' : 'SARIF'}
              </button>
              {scan.meta?.sonar?.report_zip && (
                <button type="button" className="btn secondary" onClick={() => exportAs('sonar')} disabled={!!busy}
                        title="SonarQube report made with CNES Report: Word report, Excel and CSV issue lists, Markdown">
                  {busy === 'sonar' ? 'Preparing…' : 'SonarQube report'}
                </button>
              )}
              <button type="button" className="btn" onClick={() => exportAs('pdf')} disabled={!!busy}>
                {busy === 'pdf' ? 'Preparing PDF…' : 'Download PDF'}
              </button>
              {can(user, 'analyst') && provider !== 'none' && (
                <button type="button" className="btn secondary" onClick={bulkTickets} disabled={!!busy}
                        title="Create a ticket for every open Critical and High finding that has none yet">
                  {busy === 'tickets' ? 'Creating tickets…' : 'Tickets for Critical/High'}
                </button>
              )}
            </>
          )}
        </div>
      </div>
      {dlError && <div className="error">Download failed: {dlError}</div>}
      {bulkMsg && <div className="info">{bulkMsg}</div>}
      {scan.status !== 'completed' && (
        <div className="info">This scan is {scan.status}. <Link to={`/scans/${scan.id}`}>See progress</Link>.</div>
      )}

      <div className="card">
        <SeverityBar counts={scan.counts || {}} />
        {scan.meta?.raw_count != null && (
          <div className="small muted" style={{ marginTop: 6 }}>
            {scan.meta.raw_count} raw scanner findings → {scan.meta.unique_count} unique issues
            (duplicates merged and grouped by credential, package and issue).
          </div>
        )}
        {triagedCount > 0 && (
          <div className="small muted" style={{ marginTop: 6 }}>
            Counts exclude {triagedCount} triaged finding(s) (false positive, accepted risk or fixed).
          </div>
        )}
      </div>

      <TopActions actions={scan.meta?.top_actions} />
      <DiffCard diff={scan.diff} />
      {project && <ScheduleCard project={project} canEdit={can(user, 'analyst')} onSaved={setProject} />}

      <div className="card report-summary">
        <div>
          <div className="small muted">Overall risk</div>
          <SevBadge level={scan.risk || 'None'} />
        </div>
        <div>
          <div className="small muted">Scan time</div>
          <div>{fmtTime(scan.started_at || scan.created_at)}</div>
        </div>
        <div>
          <div className="small muted">Branch / commit</div>
          <div>
            {scan.branch || naFor(scan.project.source_type)}
            {scan.commit_sha && <> @ <span className="mono">{scan.commit_sha.slice(0, 12)}</span></>}
          </div>
        </div>
        {scan.checks?.secrets && ['zip', 'git'].includes(scan.project.source_type) && (
          <div>
            <div className="small muted">Git history</div>
            <div>{scan.project.source_type === 'git' ? 'Scanned' : 'Not scanned (zip upload)'}</div>
          </div>
        )}
        {scan.languages?.length > 0 && (
          <div>
            <div className="small muted">Languages</div>
            <div>{scan.languages.map(l => l.name).join(', ')}</div>
          </div>
        )}
        {scan.frameworks?.length > 0 && (
          <div>
            <div className="small muted">{scan.project.source_type === 'url' ? 'Technologies' : 'Frameworks'}</div>
            <div>{scan.frameworks.join(', ')}</div>
          </div>
        )}
      </div>

      {scan.notes?.length > 0 && (
        <div className="info">{scan.notes.map((n, i) => <div key={i}>{n}</div>)}</div>
      )}
      {scan.scope?.length > 0 && (
        <div className="card scope-card">
          <h2>Scan scope and limitations</h2>
          <ul>{scan.scope.map((s, i) => <li key={i}>{s}</li>)}</ul>
        </div>
      )}
      <MetaCard meta={scan.meta} />
      <SonarCard sonar={scan.meta?.sonar} busy={busy === 'sonar'} onDownload={() => exportAs('sonar')} />

      <div className="card">
        <div className="report-filters">
          <div className="segmented">
            {VIEWS.map(v => (
              <button key={v.key} type="button" className={view === v.key ? 'on' : ''}
                      onClick={() => { setView(v.key); setSev('all') }}>
                {v.label} ({viewTotals[v.key]})
              </button>
            ))}
          </div>
        </div>
        <div className="report-filters">
          <div className="segmented">
            {['all', ...SEVERITIES, ...(viewCounts.Info ? ['Info'] : [])].map(s => (
              <button key={s} type="button" className={sev === s ? 'on' : ''} onClick={() => setSev(s)}
                      title={s === 'Info' ? 'Informational: shown for completeness, not counted in totals' : undefined}>
                {s === 'all' ? 'All severities' : `${s} (${viewCounts[s] || 0})`}
              </button>
            ))}
          </div>
          {checksPresent.length > 1 && (
            <select value={check} onChange={e => setCheck(e.target.value)} aria-label="Filter by check">
              <option value="all">All checks</option>
              {checksPresent.map(c => <option key={c} value={c}>{CHECK_LABELS[c] || c}</option>)}
            </select>
          )}
        </div>
        {shown.length > 0 && (
          <div className="list-actions">
            <button type="button" className={`btn secondary expand-btn${allOpen ? ' is-open' : ''}`} onClick={toggleAll}
                    aria-expanded={allOpen}>
              <svg viewBox="0 0 24 24" width="16" height="16" aria-hidden="true" fill="none" stroke="currentColor"
                   strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round"><path d="M9 6l6 6-6 6" /></svg>
              {allOpen ? 'Collapse all' : `Expand all ${shown.length} finding${shown.length === 1 ? '' : 's'}`}
            </button>
            <span className="small muted">{allOpen ? 'Showing full details.' : 'Or click any finding to see its details and fix.'}</span>
          </div>
        )}

        {findings.length === 0 && <div className="empty">No findings. 🎉</div>}
        {findings.length > 0 && shown.length === 0 && <div className="empty">No findings match this filter.</div>}
        {shown.map(f => (
          <Finding key={f.id} f={f} open={!!open[f.id]} onSaved={onSaved} canEdit={can(user, 'analyst')} provider={provider}
                   onToggle={() => setOpen(o => ({ ...o, [f.id]: !o[f.id] }))} />
        ))}
      </div>

      {history.length > 0 && (
        <div className="card" style={{ padding: 8 }}>
          <h2 style={{ padding: '8px 8px 0' }}>Scan history</h2>
          <table className="list responsive">
            <thead>
              <tr><th>Scan</th><th>Date</th><th>Branch</th><th>Status</th><th>Open findings</th>{can(user, 'admin') && <th aria-label="Actions" />}</tr>
            </thead>
            <tbody>
              {history.map(h => {
                const to = h.status === 'completed' ? `/scans/${h.id}/report` : `/scans/${h.id}`
                return (
                  <tr key={h.id} className={h.id === scan.id ? 'current' : ''}>
                    <td data-label="Scan">
                      {h.id === scan.id ? <strong>#{h.id} (this report)</strong> : <Link to={to}>#{h.id}</Link>}
                    </td>
                    <td data-label="Date">{fmtTime(h.created_at)}</td>
                    <td data-label="Branch">
                      {h.branch || '—'}
                      {h.commit_sha && <span className="mono muted"> @{h.commit_sha.slice(0, 7)}</span>}
                    </td>
                    <td data-label="Status">{h.status}</td>
                    <td data-label="Open findings">
                      {h.status === 'completed' ? <CountChips counts={h.counts} /> : <span className="muted">—</span>}
                    </td>
                    {can(user, 'admin') && (
                      <td data-label="">
                        {h.status !== 'running' && (
                          <button type="button" className="linkbtn danger" onClick={() => deleteScan(h)}>Delete</button>
                        )}
                      </td>
                    )}
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      )}
    </>
  )
}
