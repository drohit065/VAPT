// Light/dark theme for the signed-in app. Saved per browser; first visit follows the system setting.
const KEY = 'ui-theme'

export function getTheme() {
  try {
    const saved = localStorage.getItem(KEY)
    if (saved === 'light' || saved === 'dark') return saved
  } catch { /* storage blocked */ }
  return window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'
}

export function applyTheme(theme) {
  document.documentElement.dataset.ui = theme
  document.documentElement.style.colorScheme = theme
}

export function setTheme(theme) {
  try { localStorage.setItem(KEY, theme) } catch { /* storage blocked */ }
  applyTheme(theme)
}

// Colour theme (accent) for the whole app, login included.
export const ACCENTS = [
  { id: 'teal', label: 'Teal', swatch: '#0B5F66' },
  { id: 'violet', label: 'Violet', swatch: '#6a46d6' },
  { id: 'emerald', label: 'Emerald', swatch: '#0d8659' },
  { id: 'crimson', label: 'Crimson', swatch: '#b3243d' },
  { id: 'azure', label: 'Azure', swatch: '#1c5ed0' },
]
const AKEY = 'ui-accent'

export function getAccent() {
  try {
    const saved = localStorage.getItem(AKEY)
    if (ACCENTS.some(a => a.id === saved)) return saved
  } catch { /* storage blocked */ }
  return 'teal'
}

export function applyAccent(accent) {
  document.documentElement.dataset.accent = accent
}

export function setAccent(accent) {
  if (!ACCENTS.some(a => a.id === accent)) return
  try { localStorage.setItem(AKEY, accent) } catch { /* storage blocked */ }
  applyAccent(accent)
}
