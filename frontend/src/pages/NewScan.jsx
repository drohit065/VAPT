import { useEffect, useState } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { api } from '../api.js'
import LoginFields, { EMPTY_LOGIN, loginPayload } from '../components/LoginFields.jsx'

export default function NewScan() {
  const [meta, setMeta] = useState(null)
  const [params] = useSearchParams()
  const [mode, setMode] = useState(() => (['git', 'zip', 'url', 'image', 'host'].includes(params.get('mode')) ? params.get('mode') : 'git'))
  const [url, setUrl] = useState('')
  const [branch, setBranch] = useState('')
  const [token, setToken] = useState('')
  const [httpTokenOk, setHttpTokenOk] = useState(false)
  const [file, setFile] = useState(null)
  const [targets, setTargets] = useState('')
  const [hosts, setHosts] = useState('')
  const [fullPorts, setFullPorts] = useState(false)
  const [authorized, setAuthorized] = useState(false)
  const [authA, setAuthA] = useState('')
  const [authB, setAuthB] = useState('')
  const [endpoints, setEndpoints] = useState('')
  const [specUrl, setSpecUrl] = useState('')
  const [imageRef, setImageRef] = useState('')
  const [regUser, setRegUser] = useState('')
  const [regPass, setRegPass] = useState('')
  const [showAuth, setShowAuth] = useState(false)
  const [authMode, setAuthMode] = useState('login')
  const [login, setLogin] = useState(EMPTY_LOGIN)
  const [checks, setChecks] = useState({})
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const navigate = useNavigate()

  useEffect(() => {
    api('/api/meta').then(m => {
      setMeta(m)
      setChecks(Object.fromEntries(m.checks.map(c => [c.key, c.default])))
    }).catch(e => setError(e.message))
  }, [])

  const isHttpGit = /^http:\/\//i.test(url.trim())

  async function submit(e) {
    e.preventDefault()
    setError('')
    if (mode === 'git' && !/^https?:\/\//i.test(url.trim())) {
      setError('Enter an https:// or http:// Git repository URL.'); return
    }
    if (mode === 'git' && isHttpGit && token.trim() && !httpTokenOk) {
      setError('Confirm that the token may be sent over http://, or use the https:// URL.'); return
    }
    if (mode === 'zip' && !file) { setError('Choose a .zip file.'); return }
    if (mode === 'image' && !imageRef.trim()) { setError('Enter an image reference, e.g. nginx:1.27.'); return }
    if (mode === 'image' && !!regUser.trim() !== !!regPass.trim()) {
      setError('Enter both the registry username and password/token, or neither.'); return
    }
    if (mode === 'url') {
      const list = targets.split(/[\n,]/).map(t => t.trim()).filter(Boolean)
      if (!list.length) { setError('Enter at least one URL.'); return }
      if (list.some(t => !/^https?:\/\//i.test(t))) { setError('Every URL must start with http:// or https://'); return }
      if (!authorized) { setError('Confirm that you are authorised to test these targets.'); return }
      if (authMode === 'login' && (login.login_url.trim() || login.login_user_a.trim())) {
        if (!login.login_url.trim()) { setError('Enter the login URL.'); return }
        if (!login.login_user_a.trim() || !login.login_pass_a) { setError("Enter user A's username and password."); return }
        if (!!login.login_user_b.trim() !== !!login.login_pass_b) { setError("Enter both user B's username and password, or neither."); return }
      }
    }
    if (mode === 'host') {
      if (!hosts.trim()) { setError('Enter at least one IP address, range or host name.'); return }
      if (/:\/\//.test(hosts)) { setError('Enter IP addresses or host names without http:// (use Website / API for URLs).'); return }
      if (!authorized) { setError('Confirm that you are authorised to test these servers.'); return }
    }
    if (mode === 'zip' && meta && file.size > meta.max_upload_mb * 1024 * 1024) {
      setError(`The zip is larger than ${meta.max_upload_mb} MB.`); return
    }
    const form = new FormData()
    form.append('source_type', mode)
    const unavailable = k => (k === 'ai' && !meta.ai_available) || (k === 'sonar' && !meta.sonar_available)
      || (k === 'openvas' && !meta.openvas_available)
    form.append('checks', JSON.stringify(Object.fromEntries(
      Object.entries(checks).filter(([k]) => visibleKeys.includes(k)).map(([k, v]) => [k, v && !unavailable(k)]))))
    if (mode === 'git') {
      form.append('repo_url', url.trim())
      if (branch.trim()) form.append('branch', branch.trim())
      if (token.trim()) form.append('token', token.trim())
      if (token.trim() && isHttpGit && httpTokenOk) form.append('http_token_ok', 'true')
    } else if (mode === 'image') {
      form.append('image_ref', imageRef.trim())
      if (regUser.trim()) form.append('registry_user', regUser.trim())
      if (regPass.trim()) form.append('registry_password', regPass.trim())
    } else if (mode === 'host') {
      form.append('target_hosts', hosts)
      if (fullPorts) form.append('full_ports', 'true')
      form.append('authorized', authorized ? 'true' : 'false')
    } else if (mode === 'url') {
      form.append('target_urls', targets)
      form.append('authorized', authorized ? 'true' : 'false')
      if (authMode === 'headers') {
        if (authA.trim()) form.append('auth_a', authA.trim())
        if (authB.trim()) form.append('auth_b', authB.trim())
      } else {
        for (const [k, v] of Object.entries(loginPayload(login))) form.append(k, v)
      }
      if (endpoints.trim()) form.append('endpoints', endpoints.trim())
      if (specUrl.trim()) form.append('spec_url', specUrl.trim())
    } else {
      form.append('file', file)
    }
    setBusy(true)
    try {
      const res = await api('/api/scans', { method: 'POST', form })
      setToken(''); setHttpTokenOk(false); setAuthA(''); setAuthB(''); setRegPass(''); setLogin(EMPTY_LOGIN)
      navigate(`/scans/${res.id}`)
    } catch (err) {
      setError(err.message)
      setBusy(false)
    }
  }

  const visible = (meta?.checks || []).filter(c => !c.sources || c.sources.includes(mode))
  const visibleKeys = visible.map(c => c.key)

  return (
    <>
      <div className="page-head">
        <div>
          <h1>New scan</h1>
          <div className="muted">
            {mode === 'url'
              ? 'Live targets receive ordinary HTTP requests from the scanner. Nothing is changed on the target.'
              : mode === 'host'
              ? 'Servers are scanned over the network for open ports, weak TLS and known vulnerabilities. Nothing is changed on them.'
              : 'Code is cloned or unzipped into a temporary folder, read by the scanners, then deleted. It is never built, run or changed.'}
          </div>
        </div>
      </div>
      {error && <div className="error">{error}</div>}
      <form onSubmit={submit} className="newscan">
        <div className="card">
          <h2>Source</h2>
          <div className="segmented" role="tablist">
            <button type="button" role="tab" aria-selected={mode === 'git'} className={mode === 'git' ? 'on' : ''} onClick={() => setMode('git')}>Git repository</button>
            <button type="button" role="tab" aria-selected={mode === 'zip'} className={mode === 'zip' ? 'on' : ''} onClick={() => setMode('zip')}>Zip upload</button>
            <button type="button" role="tab" aria-selected={mode === 'url'} className={mode === 'url' ? 'on' : ''} onClick={() => setMode('url')}>Website / API</button>
            <button type="button" role="tab" aria-selected={mode === 'image'} className={mode === 'image' ? 'on' : ''} onClick={() => setMode('image')}>Container image</button>
            <button type="button" role="tab" aria-selected={mode === 'host'} className={mode === 'host' ? 'on' : ''} onClick={() => setMode('host')}>Server / IP</button>
          </div>

          {mode === 'git' ? (
            <>
              <div className="field">
                <label htmlFor="url">Repository URL</label>
                <input id="url" type="url" className="mono" placeholder="https://github.com/org/repo  (http:// also works)"
                       value={url} onChange={e => setUrl(e.target.value)} required />
              </div>
              <div className="grid2">
                <div className="field">
                  <label htmlFor="branch">Branch <span className="muted small">(optional, default branch if empty)</span></label>
                  <input id="branch" type="text" className="mono" placeholder="main"
                         value={branch} onChange={e => setBranch(e.target.value)} />
                </div>
                <div className="field">
                  <label htmlFor="token">Access token <span className="muted small">(private repos only)</span></label>
                  <input id="token" type="password" autoComplete="off" placeholder="Read-only token"
                         value={token} onChange={e => setToken(e.target.value)} />
                </div>
              </div>
              <p className="muted small" style={{ margin: 0 }}>
                The token is encrypted while the scan waits in the queue, used once to clone, then deleted. It is never shown again or written to logs.
              </p>
              {isHttpGit && token.trim() && (
                <label className="http-token-ok">
                  <input type="checkbox" checked={httpTokenOk} onChange={e => setHttpTokenOk(e.target.checked)} />
                  <span>This server only supports http://. Send the token over http:// anyway (it is not encrypted in transit; use a read-only token).</span>
                </label>
              )}
            </>
          ) : mode === 'host' ? (
            <>
              <div className="field">
                <label htmlFor="hosts">
                  Servers <span className="muted small">(IP addresses, ranges up to /24 or host names; one per line, up to {meta?.host_max_addresses ?? 64} addresses)</span>
                </label>
                <textarea id="hosts" className="mono" rows={4} spellCheck={false}
                          placeholder={'203.0.113.10\nserver.example.com\n10.0.1.0/28'}
                          value={hosts} onChange={e => setHosts(e.target.value)} />
              </div>
              <label className="full-ports">
                <input type="checkbox" checked={fullPorts} onChange={e => setFullPorts(e.target.checked)} />
                <span>
                  <strong>Full port scan</strong> — check all 65,535 TCP ports instead of the ~1,300 common ones.
                  <span className="muted"> Slower: about 5–15 minutes per server (up to ~30 behind strict firewalls).</span>
                </span>
              </label>
              <label className="consent">
                <input type="checkbox" checked={authorized} onChange={e => setAuthorized(e.target.checked)} />
                <span>I own these servers or have written permission to security-test them.</span>
              </label>
              <p className="muted small" style={{ margin: '8px 0 0' }}>
                Public addresses can always be scanned.{' '}
                {meta?.host_private_ranges?.length
                  ? <>Private addresses are allowed only in: <span className="mono">{meta.host_private_ranges.join(', ')}</span>.</>
                  : <>Private / internal addresses are blocked until an admin allows their range in Settings → Server scans.</>}
                {' '}Brute-force and denial-of-service tests are excluded. A full OpenVAS scan can take 30–90 minutes per server.
              </p>
            </>
          ) : mode === 'image' ? (
            <>
              <div className="field">
                <label htmlFor="img">Image reference</label>
                <input id="img" type="text" className="mono" spellCheck={false}
                       placeholder="nginx:1.27   ghcr.io/org/app:1.4.2   123456789012.dkr.ecr.ap-south-1.amazonaws.com/app:prod"
                       value={imageRef} onChange={e => setImageRef(e.target.value)} />
              </div>
              <div className="grid2">
                <div className="field">
                  <label htmlFor="ru">Registry username <span className="muted small">(private images only)</span></label>
                  <input id="ru" type="text" autoComplete="off" value={regUser} onChange={e => setRegUser(e.target.value)}
                         placeholder="e.g. AWS for ECR, your GitHub user for GHCR" />
                </div>
                <div className="field">
                  <label htmlFor="rp">Registry password / token</label>
                  <input id="rp" type="password" autoComplete="off" value={regPass} onChange={e => setRegPass(e.target.value)}
                         placeholder="Read-only token" />
                </div>
              </div>
              <p className="muted small" style={{ margin: 0 }}>
                The image is pulled directly from the registry and analysed layer by layer. It is never run.
                Registry credentials are encrypted while queued and deleted after the scan.
              </p>
            </>
          ) : mode === 'url' ? (
            <>
              <div className="field">
                <label htmlFor="targets">Target URLs <span className="muted small">(one per line, up to 5: e.g. frontend and backend API)</span></label>
                <textarea id="targets" className="mono" rows={4}
                          placeholder={'https://app.example.com\nhttps://api.example.com/health'}
                          value={targets} onChange={e => setTargets(e.target.value)} />
              </div>
              <div className="field">
                <label htmlFor="spec">
                  OpenAPI / Swagger spec URL <span className="muted small">(optional: found automatically next to a swagger-ui
                  URL, e.g. …/v3/api-docs)</span>
                </label>
                <input id="spec" type="url" className="mono" placeholder="https://api.example.com/v3/api-docs"
                       value={specUrl} onChange={e => setSpecUrl(e.target.value)} />
              </div>
              <label className="consent">
                <input type="checkbox" checked={authorized} onChange={e => setAuthorized(e.target.checked)} />
                <span>I own these targets or have written permission to security-test them.</span>
              </label>
              <p className="muted small" style={{ margin: '8px 0 0' }}>
                Sends a few thousand requests per target (rate-limited to 30/s). Destructive, brute-force and fuzzing
                tests are excluded. Private and internal addresses are blocked. Run against staging first if you can.
              </p>

              <div className="auth-box">
                <button type="button" className="linkbtn auth-toggle" onClick={() => setShowAuth(s => !s)}
                        aria-expanded={showAuth}>
                  {showAuth ? '▾' : '▸'} Authenticated scan and access control (optional)
                </button>
                {showAuth && (
                  <>
                    <div className="segmented" role="tablist" style={{ margin: '10px 0 4px' }}>
                      <button type="button" className={authMode === 'login' ? 'on' : ''} aria-selected={authMode === 'login'}
                              onClick={() => setAuthMode('login')}>Username &amp; password</button>
                      <button type="button" className={authMode === 'headers' ? 'on' : ''} aria-selected={authMode === 'headers'}
                              onClick={() => setAuthMode('headers')}>Paste session headers</button>
                    </div>
                    {authMode === 'login' ? (
                      <LoginFields value={login} onChange={setLogin} idPrefix="nl" />
                    ) : (<>
                    <p className="muted small" style={{ marginTop: 6 }}>
                      Paste request headers of a logged-in session, one per line, e.g.
                      <span className="mono"> Authorization: Bearer eyJ…</span> or
                      <span className="mono"> Cookie: session=…</span>. Use test accounts. Values are encrypted
                      while queued, used only during the scan, then deleted; they are never shown again.
                    </p>
                    <div className="grid2">
                      <div className="field">
                        <label htmlFor="authA">User A headers</label>
                        <textarea id="authA" className="mono" rows={3} spellCheck={false} autoComplete="off"
                                  placeholder="Authorization: Bearer …"
                                  value={authA} onChange={e => setAuthA(e.target.value)} />
                      </div>
                      <div className="field">
                        <label htmlFor="authB">User B headers <span className="muted small">(a different user, optional)</span></label>
                        <textarea id="authB" className="mono" rows={3} spellCheck={false} autoComplete="off"
                                  placeholder="Authorization: Bearer …"
                                  value={authB} onChange={e => setAuthB(e.target.value)} />
                      </div>
                    </div>
                    </>)}
                    <div className="field">
                      <label htmlFor="endpoints">
                        Protected endpoints to compare <span className="muted small">(one per line, paths or full URLs on the
                        targets above, ideally ones returning user A's own data, e.g. /api/users/123, /api/orders/45)</span>
                      </label>
                      <textarea id="endpoints" className="mono" rows={4} spellCheck={false}
                                placeholder={'/api/me\n/api/orders/1001'}
                                value={endpoints} onChange={e => setEndpoints(e.target.value)} />
                    </div>
                    <p className="muted small" style={{ margin: 0 }}>
                      The access control check sends GET requests only: each endpoint as user A, without credentials,
                      and as user B, and flags identical responses.
                    </p>
                  </>
                )}
              </div>
            </>
          ) : (
            <div className="field">
              <label htmlFor="zip">Zip archive</label>
              <input id="zip" type="file" accept=".zip,application/zip" onChange={e => setFile(e.target.files[0] || null)} />
              <p className="muted small">Up to {meta?.max_upload_mb ?? '…'} MB. Zip uploads have no Git history, so secrets are checked in current files only.</p>
            </div>
          )}
        </div>

        <div className="card">
          <h2>Checks</h2>
          {!meta && <div className="muted">Loading…</div>}
          {visible.map(c => {
            const disabled = (c.key === 'ai' && !meta.ai_available) || (c.key === 'sonar' && !meta.sonar_available)
              || (c.key === 'openvas' && !meta.openvas_available)
            return (
              <label key={c.key} className={`switch-row${disabled ? ' disabled' : ''}${c.key === 'zap_active' ? ' risky' : ''}`}>
                <span>
                  <span className="switch-label">{c.label}</span>
                  {disabled && <span className="small muted switch-help">Unavailable: {c.key === 'sonar' ? meta.sonar_unavailable_reason
                    : c.key === 'openvas' ? meta.openvas_unavailable_reason : meta.ai_unavailable_reason}</span>}
                  {c.key === 'ai' && meta.ai_available && (
                    <span className="small muted switch-help">Sends findings and related code to the Claude API ({meta.ai_model}).</span>
                  )}
                </span>
                <input type="checkbox" className="switch" disabled={disabled}
                       checked={!!checks[c.key] && !disabled}
                       onChange={e => setChecks({ ...checks, [c.key]: e.target.checked })} />
              </label>
            )
          })}
        </div>

        <button className="btn" disabled={busy || !meta}>{busy ? 'Starting…' : 'Start scan'}</button>
      </form>
    </>
  )
}
