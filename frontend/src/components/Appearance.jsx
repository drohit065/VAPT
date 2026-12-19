import { useEffect, useRef, useState } from 'react'
import { ACCENTS, getAccent, getTheme, setAccent, setTheme } from '../theme.js'

// One sidebar option for the look of the app: light/dark mode and the colour theme.
export default function Appearance() {
  const [open, setOpen] = useState(false)
  const [mode, setMode] = useState(getTheme)
  const [accent, setAccentState] = useState(getAccent)
  const box = useRef(null)

  useEffect(() => {
    if (!open) return
    const onDown = e => { if (box.current && !box.current.contains(e.target)) setOpen(false) }
    const onKey = e => { if (e.key === 'Escape') setOpen(false) }
    document.addEventListener('pointerdown', onDown)
    document.addEventListener('keydown', onKey)
    return () => { document.removeEventListener('pointerdown', onDown); document.removeEventListener('keydown', onKey) }
  }, [open])

  function pickMode(m) { setTheme(m); setMode(m) }
  function pickAccent(id) { setAccent(id); setAccentState(id) }
  const current = ACCENTS.find(a => a.id === accent)

  return (
    <div className="appearance" ref={box}>
      <button type="button" className="linkbtn signout appearance-btn" onClick={() => setOpen(o => !o)}
              aria-expanded={open} aria-haspopup="dialog">
        <svg viewBox="0 0 24 24" width="16" height="16" aria-hidden="true" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
          <path d="M12 3a9 9 0 1 0 0 18c1.1 0 1.7-.9 1.4-1.9-.3-1 .3-2.1 1.4-2.1H17a4 4 0 0 0 4-4c0-5.5-4-10-9-10Z" />
          <circle cx="7.5" cy="11" r="1" fill="currentColor" /><circle cx="10.5" cy="7.5" r="1" fill="currentColor" /><circle cx="15" cy="8" r="1" fill="currentColor" />
        </svg>
        <span className="appearance-label">Appearance</span>
        <span className="appearance-now" aria-hidden="true">
          <i style={{ background: current?.swatch }} />{mode === 'dark' ? 'Dark' : 'Light'}
        </span>
      </button>
      {open && (
        <div className="appearance-panel" role="dialog" aria-label="Appearance">
          <div className="ap-title">Mode</div>
          <div className="ap-modes" role="group" aria-label="Mode">
            {['light', 'dark'].map(m => (
              <button key={m} type="button" className={mode === m ? 'on' : ''} aria-pressed={mode === m} onClick={() => pickMode(m)}>
                {m === 'light' ? 'Light' : 'Dark'}
              </button>
            ))}
          </div>
          <div className="ap-title">Colour</div>
          <div className="ap-colours" role="group" aria-label="Colour theme">
            {ACCENTS.map(a => (
              <button key={a.id} type="button" className={'ap-colour' + (accent === a.id ? ' on' : '')}
                      onClick={() => pickAccent(a.id)} aria-pressed={accent === a.id}>
                <i style={{ background: a.swatch }} />{a.label}
              </button>
            ))}
          </div>
        </div>
      )}
    </div>
  )
}
