import React from 'react'
import ReactDOM from 'react-dom/client'
import { BrowserRouter } from 'react-router-dom'
import '@fontsource/ibm-plex-sans/400.css'
import '@fontsource/ibm-plex-sans/500.css'
import '@fontsource/ibm-plex-sans/600.css'
import '@fontsource/ibm-plex-sans/700.css'
import '@fontsource/ibm-plex-mono/400.css'
import './styles.css'
import App from './App.jsx'
import { applyAccent, applyTheme, getAccent, getTheme, setAccent } from './theme.js'

applyTheme(getTheme())
const themeParam = new URLSearchParams(window.location.search).get('theme')
if (themeParam) setAccent(themeParam)  // e.g. /login?theme=crimson picks and saves the colour theme
applyAccent(getAccent())

ReactDOM.createRoot(document.getElementById('root')).render(
  <React.StrictMode>
    <BrowserRouter>
      <App />
    </BrowserRouter>
  </React.StrictMode>
)
