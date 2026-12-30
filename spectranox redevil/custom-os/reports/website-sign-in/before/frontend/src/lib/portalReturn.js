import { useEffect, useState } from 'react'

const API_BASE = import.meta.env.VITE_API_BASE || '/api'

/* Where to go after signing in again. Only addresses on this list are ever
   followed, so nothing planted in storage can send a person elsewhere. */
const ALLOWED = /^\/portal(\/[\w-]{1,60}){0,5}(\?[\w=&-]{1,80})?$/
const LICENCE = /^\/portal\/security-os(\/buy\/[a-z]{1,40}(\?offer=[a-z0-9-]{1,32})?)?$/
const KEY = 'portal_return'

export function rememberReturn(path) {
  try { sessionStorage.setItem(KEY, path) } catch { /* private mode: lands on the dashboard */ }
}

/* True while somebody is registering or signing in to get a licence. */
export const isLicenceVisit = () => { try { return LICENCE.test(sessionStorage.getItem(KEY) || '') } catch { return false } }

export function takeReturn() {
  let p = ''
  try { p = sessionStorage.getItem(KEY) || ''; sessionStorage.removeItem(KEY) } catch { /* same */ }
  return ALLOWED.test(p) ? p : '/portal'
}

export async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text)
    return true
  } catch { /* http address or permission refused: the old way */ }
  try {
    const t = document.createElement('textarea')
    t.value = text
    t.style.cssText = 'position:fixed;opacity:0'
    document.body.appendChild(t)
    t.select()
    const ok = document.execCommand('copy')
    t.remove()
    return ok
  } catch { return false }
}

/* Is the licence service set up on this server? Asked once per page load;
   until it says yes the menu does not offer the page. */
let asked = null
export function useSecurityOsEnabled(want) {
  const [on, setOn] = useState(false)
  useEffect(() => {
    if (!want) return undefined
    let live = true
    asked = asked || fetch(`${API_BASE}/security-os.php`).then((r) => r.json()).then((d) => !!d.enabled).catch(() => { asked = null; return false })
    asked.then((v) => { if (live) setOn(v) })
    return () => { live = false }
  }, [want])
  return on
}
