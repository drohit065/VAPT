import { useEffect, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { api, setToken } from '../api.js'
import { BrandName, ShieldMark } from '../components/Logo.jsx'
import { ACCENTS, getAccent, setAccent } from '../theme.js'

export default function Login() {
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const navigate = useNavigate()

  async function submit(e) {
    e.preventDefault()
    setBusy(true)
    setError('')
    try {
      const data = await api('/api/auth/login', { method: 'POST', body: { username, password } })
      setToken(data.access_token)
      navigate('/', { replace: true })
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }

  const [show, setShow] = useState(false)
  const [accent, setAccentState] = useState(getAccent)
  function pickAccent(id) { setAccent(id); setAccentState(id) }

  const logo = (
    <div className="login-logo">
      <ShieldMark size={40} />
      <BrandName />
    </div>
  )

  const form = (
    <form className="login-card" onSubmit={submit}>
      <h2>Sign in</h2>
      <p className="muted small">Use the account your administrator gave you.</p>
      {error && <div className="error" role="alert">{error}</div>}
      <div className="field">
        <label htmlFor="u">Username</label>
        <input id="u" type="text" autoComplete="username" value={username} autoFocus
               onChange={e => setUsername(e.target.value)} required />
      </div>
      <div className="field">
        <label htmlFor="p">Password</label>
        <div className="pw-wrap">
          <input id="p" type={show ? 'text' : 'password'} autoComplete="current-password" value={password}
                 onChange={e => setPassword(e.target.value)} required />
          <button type="button" className="pw-toggle" onClick={() => setShow(v => !v)}
                  aria-label={show ? 'Hide password' : 'Show password'} aria-pressed={show}>
            {show ? 'Hide' : 'Show'}
          </button>
        </div>
      </div>
      <button className="btn login-btn" disabled={busy}>
        {busy ? 'Signing in…' : 'Sign in'}
      </button>
    </form>
  )

  return (
    <div className="login-wrap live">
      <NetworkCanvas key={accent} />
      <div className="login-colours" role="group" aria-label="Colour theme">
        {ACCENTS.map(a => (
          <button key={a.id} type="button" className={accent === a.id ? 'on' : ''} style={{ background: a.swatch }}
                  onClick={() => pickAccent(a.id)} aria-label={a.label} aria-pressed={accent === a.id} title={a.label} />
        ))}
      </div>
      <div className="lf-sweep" aria-hidden="true" />
      <section className="login-hero" aria-label="About PrismX Shield">
        {logo}
        <h1 className="login-title">Find security issues before attackers do.</h1>
        <p className="login-lead">One place to scan your code, dependencies and running websites, and hand clear reports to your developers.</p>
        <ul className="login-points">
          <li><b>Code &amp; secrets</b><span>Source code, dependencies, leaked keys, Docker and Terraform</span></li>
          <li><b>Websites</b><span>Live web and API scans, including behind a login</span></li>
          <li><b>Code quality</b><span>SonarQube analysis with the CNES report</span></li>
          <li><b>Reports</b><span>PDF, CSV and SARIF, ready to share</span></li>
        </ul>
      </section>

      <main className="login-side">
        {form}
        <p className="login-foot">Authorised use only. Activity is logged.</p>
      </main>
    </div>
  )
}

const reduceMotion = () => window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches

function NetworkCanvas() {
  const ref = useRef(null)
  useEffect(() => {
    const c = ref.current
    const ctx = c.getContext('2d')
    let w, h, raf, pts = []
    const dpr = Math.min(window.devicePixelRatio || 1, 2)
    function size() {
      w = c.clientWidth; h = c.clientHeight
      c.width = w * dpr; c.height = h * dpr
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0)
      const n = Math.round(Math.min(90, (w * h) / 16000))
      pts = Array.from({ length: n }, () => ({
        x: Math.random() * w, y: Math.random() * h,
        vx: (Math.random() - 0.5) * 0.35, vy: (Math.random() - 0.5) * 0.35,
        alert: Math.random() < 0.06,
      }))
    }
    let accent = '127,211,217', alert = '245,120,90'
    function readColors() {
      const cs = getComputedStyle(c)
      accent = cs.getPropertyValue('--lv-accent-rgb').trim() || accent
      alert = cs.getPropertyValue('--lv-alert-rgb').trim() || alert
    }
    function frame(t) {
      ctx.clearRect(0, 0, w, h)
      for (const p of pts) {
        p.x += p.vx; p.y += p.vy
        if (p.x < 0 || p.x > w) p.vx *= -1
        if (p.y < 0 || p.y > h) p.vy *= -1
      }
      for (let i = 0; i < pts.length; i++) {
        for (let j = i + 1; j < pts.length; j++) {
          const a = pts[i], b = pts[j]
          const d = Math.hypot(a.x - b.x, a.y - b.y)
          if (d < 140) {
            ctx.strokeStyle = `rgba(${accent},${0.22 * (1 - d / 140)})`
            ctx.lineWidth = 1
            ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(b.x, b.y); ctx.stroke()
          }
        }
      }
      for (const p of pts) {
        const pulse = p.alert ? 2.5 + Math.sin(t / 300) * 1.5 : 1.8
        ctx.fillStyle = p.alert ? `rgba(${alert},.9)` : `rgba(${accent},.8)`
        ctx.beginPath(); ctx.arc(p.x, p.y, pulse, 0, Math.PI * 2); ctx.fill()
      }
      if (!reduceMotion()) raf = requestAnimationFrame(frame)
    }
    size()
    readColors()
    raf = requestAnimationFrame(frame)
    window.addEventListener('resize', size)
    return () => { cancelAnimationFrame(raf); window.removeEventListener('resize', size) }
  }, [])
  return <canvas ref={ref} className="lf-canvas" aria-hidden="true" />
}
