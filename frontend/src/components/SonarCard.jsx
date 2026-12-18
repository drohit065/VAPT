import { Fragment, useMemo, useState } from 'react'
import { SevBadge } from './Severity.jsx'

// SonarQube severities (new and legacy models) -> the report's severity badges.
const SEV = { BLOCKER: 'Critical', CRITICAL: 'High', HIGH: 'High', MAJOR: 'Medium', MEDIUM: 'Medium',
  MINOR: 'Low', LOW: 'Low', INFO: 'Info' }
const SEV_TEXT = { BLOCKER: 'Blocker', CRITICAL: 'Critical', HIGH: 'High', MAJOR: 'Major', MEDIUM: 'Medium',
  MINOR: 'Minor', LOW: 'Low', INFO: 'Info' }
const TYPES = [['', 'All'], ['BUG', 'Bugs'], ['VULNERABILITY', 'Vulnerabilities'], ['CODE_SMELL', 'Code smells']]
const TYPE_LABEL = { BUG: 'Bug', VULNERABILITY: 'Vulnerability', CODE_SMELL: 'Code smell' }
const RATING = { '1.0': 'A', '2.0': 'B', '3.0': 'C', '4.0': 'D', '5.0': 'E' }
const PAGE = 15

function Rating({ value }) {
  const r = RATING[value]
  if (!r) return null
  return <span className={`sq-rating r-${r}`} title="SonarQube rating: A best, E worst">{r}</span>
}

function Tile({ label, value, rating, sub }) {
  return (
    <div className="sq-tile">
      <div className="stat-label">{label}</div>
      <div className="sq-value">{value ?? '—'} {rating && <Rating value={rating} />}</div>
      {sub && <div className="stat-sub">{sub}</div>}
    </div>
  )
}

function fmt(n) {
  return n == null ? null : Number(n).toLocaleString()
}

export default function SonarCard({ sonar, onDownload, busy }) {
  const [type, setType] = useState('')
  const [all, setAll] = useState(false)
  const [open, setOpen] = useState({})
  const rules = useMemo(() => (sonar?.rules || []).filter(g => !type || g.type === type), [sonar, type])
  if (!sonar) return null
  const m = sonar.measures || {}
  const c = sonar.counts || {}
  const shown = all ? rules : rules.slice(0, PAGE)
  const debtH = m.sqale_index != null ? Math.round(Number(m.sqale_index) / 60) : null
  return (
    <div className="card">
      <div className="chart-head sq-head">
        <div>
          <h2>Code quality (SonarQube)</h2>
          <div className="small muted">
            {sonar.profile} rule set · SonarQube {sonar.server_version}. Code quality is reported here, apart from
            the security findings; SonarQube vulnerabilities not already found by other checks are added to the
            findings below.
          </div>
        </div>
        {sonar.report_zip && onDownload && (
          <button type="button" className="btn secondary sq-download" onClick={onDownload} disabled={busy}
                  title="Made with CNES Report: Word report, Excel and CSV issue lists, Markdown">
            {busy ? 'Preparing…' : 'Download SonarQube report (zip)'}
          </button>
        )}
      </div>
      {sonar.report_zip && (
        <div className="small muted" style={{ marginBottom: 4 }}>
          The zip holds SonarQube's standard report files (CNES Report): {sonar.report_zip.files
            .filter(f => !f.startsWith('conf')).map(f => f.split('.').pop().toUpperCase()).join(', ')}
          {' '}plus the rule-set configuration.
        </div>
      )}
      <div className="sq-tiles">
        <Tile label="Bugs" value={fmt(c.BUG ?? m.bugs ?? 0)} rating={m.reliability_rating} />
        <Tile label="Vulnerabilities" value={fmt(c.VULNERABILITY ?? m.vulnerabilities ?? 0)} rating={m.security_rating} />
        <Tile label="Code smells" value={fmt(c.CODE_SMELL ?? m.code_smells ?? 0)} rating={m.sqale_rating}
              sub={debtH != null ? `about ${fmt(debtH)} h to fix` : null} />
        <Tile label="Security hotspots" value={fmt(sonar.hotspots?.total ?? 0)} sub="to review" />
        <Tile label="Duplicated lines" value={m.duplicated_lines_density != null ? `${m.duplicated_lines_density}%` : null} />
        <Tile label="Lines of code" value={fmt(m.ncloc)} />
      </div>
      {sonar.truncated && (
        <div className="small muted" style={{ marginBottom: 8 }}>
          SonarQube returns at most 10,000 issues: the rule list below covers the first 10,000 of {fmt(sonar.total)}.
        </div>
      )}

      <div className="report-filters">
        <div className="segmented" role="tablist">
          {TYPES.map(([k, label]) => (
            <button key={k || 'all'} type="button" className={type === k ? 'on' : ''}
                    onClick={() => { setType(k); setAll(false) }}>
              {label}{k ? ` (${fmt(c[k] || 0)})` : ''}
            </button>
          ))}
        </div>
      </div>

      {rules.length === 0 ? <div className="empty">No issues of this type.</div> : (
        <table className="list responsive sq-table">
          <thead><tr><th>Severity</th><th>Rule</th><th>Type</th><th style={{ textAlign: 'right' }}>Issues</th></tr></thead>
          <tbody>
            {shown.map(g => (
              <Fragment key={g.rule}>
                <tr className="clickable" onClick={() => setOpen(o => ({ ...o, [g.rule]: !o[g.rule] }))}>
                  <td data-label="Severity"><span title={SEV_TEXT[g.severity] || g.severity}><SevBadge level={SEV[g.severity] || 'Info'} /></span></td>
                  <td className="cell-main">
                    <div className="sq-rule-name">{open[g.rule] ? '▾' : '▸'} {g.name}</div>
                    <div className="small muted mono">{g.rule}{g.lang ? ` · ${g.lang}` : ''}</div>
                  </td>
                  <td data-label="Type">{TYPE_LABEL[g.type] || g.type}</td>
                  <td data-label="Issues" className="sq-count">{fmt(g.count)}</td>
                </tr>
                {open[g.rule] && (
                  <tr className="sq-detail"><td colSpan={4}>
                    {g.message && <div className="small" style={{ marginBottom: 6 }}>Example: {g.message}</div>}
                    <ul className="sq-locs mono small">
                      {g.locations.map((l, i) => <li key={i}>{l}</li>)}
                    </ul>
                    {g.count > g.locations.length && (
                      <div className="small muted">and {fmt(g.count - g.locations.length)} more place(s)</div>
                    )}
                  </td></tr>
                )}
              </Fragment>
            ))}
          </tbody>
        </table>
      )}
      {rules.length > PAGE && (
        <button type="button" className="linkbtn" onClick={() => setAll(a => !a)}>
          {all ? 'Show fewer rules' : `Show all ${rules.length} rules`}
        </button>
      )}

      {sonar.hotspots?.groups?.length > 0 && (
        <>
          <h3 className="card-title" style={{ marginTop: 16 }}>Security hotspots to review</h3>
          <ul className="sq-hotspots small">
            {sonar.hotspots.groups.map(h => (
              <li key={h.rule}>
                <SevBadge level={{ HIGH: 'High', MEDIUM: 'Medium', LOW: 'Low' }[h.probability] || 'Low'} />{' '}
                <b>{h.count}×</b> {h.message} <span className="muted mono">({h.locations[0]}{h.count > 1 ? ' …' : ''})</span>
              </li>
            ))}
          </ul>
        </>
      )}
    </div>
  )
}
