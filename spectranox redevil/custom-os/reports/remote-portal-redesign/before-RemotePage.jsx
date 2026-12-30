import { useCallback, useEffect, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import { useNavigate, useOutletContext } from 'react-router-dom'
import { Header, ErrorNote, Skeleton } from './kit.jsx'
import logoFile from '../../assets/spectranox-technologies-logo-wordmark.webp'
import markFile from '/icons/icon-192.png?url'
import fontFile from '@fontsource-variable/dm-sans/files/dm-sans-latin-wght-normal.woff2?url'
import { call, SignInAgain } from './SecurityOsPage.jsx'

/* =========================================================================
   REMOTE CONTROL of the person's own Security OS laptops

   src/remote/remote-control.html is the page, in the owner's design. It keeps
   the contract of the OS project (REMOTE-CONTROL.md, security/remote-web): it
   takes everything from window.SPX_REMOTE, which is set here before it runs.

   It runs in a sandboxed frame with an origin of its own. The Firebase
   scripts it loads from Google cannot reach this site's sign-in, and its
   own sign-in lives in memory only: leaving the page ends it. The policy below
   lets it talk to Firebase and to nothing else.
   ========================================================================= */

const BACK = '/portal/security-os'

/* Runs in the frame, right after the page has started Firebase. */
const DIRECT = '(()=>{const start=firebase.initializeApp;firebase.initializeApp=(...a)=>{const app=start.apply(firebase,a);firebase.database().INTERNAL.forceWebSockets();return app}})()'

/** A file as a data: address: the sealed frame may load nothing from this site. */
async function inline(url) {
  try {
    const blob = await (await fetch(url)).blob()
    return await new Promise((done) => { const f = new FileReader(); f.onload = () => done(f.result); f.onerror = () => done(''); f.readAsDataURL(blob) })
  } catch { return '' }
}

function framed(html, remote, font) {
  const json = JSON.stringify(remote).replace(/</g, '\\u003c').replace(/\u2028/g, '\\u2028').replace(/\u2029/g, '\\u2029')
  // Locked (free plan) shows the upgrade lead screen only; it never connects to the database.
  let live = ''
  if (!remote.locked && remote.db) {
    const db = new URL(remote.db)
    live = db.protocol === 'https:' ? 'https://*.firebaseio.com wss://*.firebaseio.com' : `${db.origin} ws://${db.host}` // http only in the local trial
  }
  const policy = `default-src 'none'; script-src 'unsafe-inline' https://www.gstatic.com/firebasejs/; style-src 'unsafe-inline'; img-src data:; font-src data:; connect-src https://identitytoolkit.googleapis.com https://securetoken.googleapis.com ${live}; form-action 'none'; base-uri 'none'`
  /* Without storage the database library first tries its old connection method,
     which needs a readable inner frame and never connects in a sealed one. */
  const library = /<script src="[^"]+firebase-database-compat\.js"><\/script>/
  if (!library.test(html)) throw new Error('remote-control.html has changed: check how it loads the database library')
  return html.replace(library, (tag) => `${tag}<script>${DIRECT}</script>`).replace('<head>', () => `<head><meta http-equiv="Content-Security-Policy" content="${policy}">${font ? `<style>@font-face{font-family:"DM Sans Variable";font-weight:100 1000;src:url(${font}) format("woff2")}</style>` : ''}<script>window.SPX_REMOTE=${json}</script>`)
}

export default function RemotePage() {
  const navigate = useNavigate()
  const { user } = useOutletContext() || {}
  const person = useRef('')
  person.current = user?.name || ''
  const frame = useRef(null)
  const [doc, setDoc] = useState('')
  const [state, setState] = useState({ now: 'loading' })

  const load = useCallback(async () => {
    setState({ now: 'loading' })
    const r = await call({ action: 'remote' })
    if (!r.ok && r.code === 'sign_in_again') return setState({ now: 'stale', message: r.message })
    const paid = r.ok && r.remote
    // Free / not yet entitled: still open the chat page, but locked with the upgrade lead screen.
    const free = (r.ok && !r.remote) || (!r.ok && ['no_licence', 'no_account', 'off', 'soon'].includes(r.code))
    if (!paid && !free) return setState({ now: 'problem', message: r.message })
    try {
      const [{ default: html }, logo, mark, font] = await Promise.all([import('../../remote/remote-control.html?raw'), inline(logoFile), inline(markFile), inline(fontFile)])
      const upgrade = `${window.location.origin}/portal/security-os`
      const cfg = paid
        ? { ...r.remote, person: person.current, logo, mark }
        : { locked: true, upgradeUrl: upgrade, account: upgrade, person: person.current, logo, mark }
      setDoc(framed(html, cfg, font))
      return setState({ now: 'open' })
    } catch {
      return setState({ now: 'problem', message: 'The page could not be loaded. Please try again.' })
    }
  }, [])
  useEffect(() => { load() }, [load])

  /* The sealed frame has no origin to name; the page goes to this one window. */
  const handed = useRef('')
  const hand = () => { if (doc && handed.current !== doc) { handed.current = doc; frame.current?.contentWindow.postMessage({ page: doc }, '*') } }

  useEffect(() => {
    if (state.now !== 'open') return undefined
    const was = document.body.style.overflow
    document.body.style.overflow = 'hidden'
    const back = (e) => {
      if (e.source !== frame.current?.contentWindow) return
      if (e.data === 'spectranox-remote:back') navigate(BACK)
      else if (e.data === 'spectranox-remote:upgrade') navigate('/portal/security-os')
    }
    window.addEventListener('message', back)
    return () => { document.body.style.overflow = was; window.removeEventListener('message', back) }
  }, [state.now, navigate])

  if (state.now === 'open') {
    return createPortal(
      <div style={{ position: 'fixed', inset: 0, zIndex: 2000, background: '#0b0f16', colorScheme: 'dark' }}>
        <iframe ref={frame} title="Remote control" src="/remote-frame.html" onLoad={hand} sandbox="allow-scripts" style={{ display: 'block', width: '100%', height: '100%', border: 0 }} />
      </div>, document.body)
  }

  return (
    <>
      <Header title="Remote control" sub="Talk to Spectranox AI on your laptop from any browser." />
      {state.now === 'loading' && <Skeleton rows={1} className="h-44" />}
      {state.now === 'stale' && <SignInAgain message={state.message} back="/portal/security-os/remote" />}
      {state.now === 'problem' && <ErrorNote onRetry={load}>{state.message}</ErrorNote>}
    </>
  )
}
