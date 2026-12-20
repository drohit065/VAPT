import { api } from '../api.js'

const OWN = { url: 'websites / APIs', host: 'servers' }

// "Re-scan now": repeat the project's last scan with the same settings.
// Zip uploads are not kept after a scan, so they go to the New scan page to upload the new zip.
export async function rescanProject(project, navigate) {
  if (project.source_type === 'zip') {
    navigate('/scans/new?mode=zip')
    return null
  }
  const what = OWN[project.source_type]
  const question = `Re-scan "${project.name}" now with the same settings as its last scan?`
    + (what ? `\n\nBy continuing you confirm that you own these ${what} or have written permission to security-test them.` : '')
  if (!window.confirm(question)) return null
  const r = await api(`/api/projects/${project.id}/rescan`, { method: 'POST', body: { authorized: !!what } })
  navigate(`/scans/${r.id}`)
  return r
}

export const rescanLabel = p => (p.source_type === 'zip' ? 'Upload new zip' : 'Re-scan')
