import { useEffect, useState } from 'react'
import { api } from '../../api.js'

export default function ServerScans() {
  const [cfg, setCfg] = useState(null)
  const [text, setText] = useState('')
  const [msg, setMsg] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    api('/api/settings/host-scan')
      .then(c => { setCfg(c); setText(c.private_ranges.join('\n')) })
      .catch(e => setError(e.message))
  }, [])
  if (!cfg) return error ? <div className="error">{error}</div> : <div className="muted">Loading…</div>

  async function save(e) {
    e.preventDefault()
    setBusy(true); setMsg(''); setError('')
    try {
      const private_ranges = text.split(/[\s,]+/).map(s => s.trim()).filter(Boolean)
      const saved = await api('/api/settings/host-scan', { method: 'PUT', body: { private_ranges } })
      setCfg(saved); setText(saved.private_ranges.join('\n'))
      setMsg(saved.private_ranges.length ? 'Allowed private ranges saved.' : 'Saved: only public addresses can be scanned.')
    } catch (err) { setError(err.message) } finally { setBusy(false) }
  }

  return (
    <form onSubmit={save}>
      {error && <div className="error">{error}</div>}
      {msg && <div className="info">{msg}</div>}
      <div className="card">
        <h2>Server / IP scans</h2>
        <p className="small muted" style={{ marginTop: -6 }}>
          Public IP addresses and host names can always be scanned. Private / internal addresses (for example
          servers inside your AWS VPC) can only be scanned when their range is listed here. Loopback, link-local
          (incl. the cloud metadata address) and the scanner&apos;s own Docker networks are never scanned.
        </p>
        <div className="field">
          <label htmlFor="ranges">Allowed private ranges <span className="muted small">(CIDR, one per line, e.g. 10.0.1.0/24 or 172.31.0.0/16)</span></label>
          <textarea id="ranges" className="mono" rows={5} spellCheck={false} value={text}
                    placeholder={'10.0.1.0/24\n172.31.0.0/16'} onChange={e => setText(e.target.value)} />
        </div>
        {cfg.scanner_networks?.length > 0 && (
          <p className="small muted" style={{ margin: 0 }}>
            Scanner&apos;s own networks (always blocked): <span className="mono">{cfg.scanner_networks.join(', ')}</span>
          </p>
        )}
      </div>
      <div className="form-actions">
        <button className="btn" disabled={busy}>{busy ? 'Saving…' : 'Save settings'}</button>
      </div>
    </form>
  )
}
