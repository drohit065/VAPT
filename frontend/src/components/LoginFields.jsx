import { useState } from 'react'

export const EMPTY_LOGIN = {
  login_url: '', login_type: 'auto', login_user_a: '', login_pass_a: '', login_user_b: '', login_pass_b: '',
  login_user_field: '', login_pass_field: '', login_check_url: '',
}

/** The login fields that hold a value (trimmed), for a FormData or JSON request. */
export function loginPayload(v) {
  const out = {}
  for (const [k, val] of Object.entries(v)) {
    const s = k.startsWith('login_pass') ? val : String(val).trim()
    if (s && !(k === 'login_type' && !v.login_url.trim())) out[k] = s
  }
  return out
}

/** Username/password login for a website scan: the scanner logs in itself and stays logged in. */
export default function LoginFields({ value, onChange, idPrefix = 'lg' }) {
  const [advanced, setAdvanced] = useState(false)
  const set = (k, val) => onChange({ ...value, [k]: val })
  const id = k => `${idPrefix}-${k}`
  return (
    <div className="login-fields">
      <div className="grid2">
        <div className="field">
          <label htmlFor={id('url')}>Login URL</label>
          <input id={id('url')} className="mono" spellCheck={false} autoComplete="off"
                 placeholder="/api/auth/login or https://app.example.com/login"
                 value={value.login_url} onChange={e => set('login_url', e.target.value)} />
        </div>
        <div className="field">
          <label htmlFor={id('type')}>Login type</label>
          <select id={id('type')} value={value.login_type} onChange={e => set('login_type', e.target.value)}>
            <option value="auto">Detect automatically</option>
            <option value="api">API login (JSON, returns a token or cookie)</option>
            <option value="form">HTML login form (classic web page)</option>
          </select>
        </div>
      </div>
      <div className="grid2">
        <div className="field">
          <label htmlFor={id('ua')}>User A username</label>
          <input id={id('ua')} autoComplete="off" value={value.login_user_a}
                 onChange={e => set('login_user_a', e.target.value)} />
        </div>
        <div className="field">
          <label htmlFor={id('pa')}>User A password</label>
          <input id={id('pa')} type="password" autoComplete="new-password" value={value.login_pass_a}
                 onChange={e => set('login_pass_a', e.target.value)} />
        </div>
        <div className="field">
          <label htmlFor={id('ub')}>User B username <span className="muted small">(a different user, optional)</span></label>
          <input id={id('ub')} autoComplete="off" value={value.login_user_b}
                 onChange={e => set('login_user_b', e.target.value)} />
        </div>
        <div className="field">
          <label htmlFor={id('pb')}>User B password</label>
          <input id={id('pb')} type="password" autoComplete="new-password" value={value.login_pass_b}
                 onChange={e => set('login_pass_b', e.target.value)} />
        </div>
      </div>
      <button type="button" className="linkbtn auth-toggle" onClick={() => setAdvanced(a => !a)} aria-expanded={advanced}>
        {advanced ? '▾' : '▸'} Advanced login settings
      </button>
      {advanced && (
        <div className="grid2" style={{ marginTop: 8 }}>
          <div className="field">
            <label htmlFor={id('uf')}>Username field name <span className="muted small">(default: found automatically)</span></label>
            <input id={id('uf')} className="mono" spellCheck={false} placeholder="username / email"
                   value={value.login_user_field} onChange={e => set('login_user_field', e.target.value)} />
          </div>
          <div className="field">
            <label htmlFor={id('pf')}>Password field name</label>
            <input id={id('pf')} className="mono" spellCheck={false} placeholder="password"
                   value={value.login_pass_field} onChange={e => set('login_pass_field', e.target.value)} />
          </div>
          <div className="field" style={{ gridColumn: '1 / -1' }}>
            <label htmlFor={id('cu')}>Logged-in check URL <span className="muted small">(optional: a page or API that only works when logged in, e.g. /api/me)</span></label>
            <input id={id('cu')} className="mono" spellCheck={false} placeholder="/api/me"
                   value={value.login_check_url} onChange={e => set('login_check_url', e.target.value)} />
          </div>
        </div>
      )}
      <p className="muted small" style={{ margin: '8px 0 0' }}>
        The scanner logs in before the scan and again every 10 minutes, and never follows logout links or attacks
        the login URL. For a React/Angular app use its API login URL. Logins with MFA, OTP, CAPTCHA or SSO
        (Google, Microsoft, Okta) cannot be automated: paste session headers instead. Use test accounts.
      </p>
    </div>
  )
}
