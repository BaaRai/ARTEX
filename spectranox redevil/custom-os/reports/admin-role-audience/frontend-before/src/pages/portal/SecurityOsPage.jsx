import { useCallback, useEffect, useRef, useState } from 'react'
import { Link, useOutletContext } from 'react-router-dom'
import {
  ArrowUp, Check, Coins, Copy, Eye, MessagesSquare, EyeOff, Gift, KeyRound, Laptop, LifeBuoy, MonitorCheck, Phone, ShieldCheck, Target, CalendarDays, Ban,
} from 'lucide-react'
import { API_BASE, api, authHeaders, Header, Panel, ErrorNote, Skeleton, btnPrimary, btnGhost, fmtDate, timeAgo } from './kit.jsx'
import { copyText } from '../../lib/portalReturn.js'
import { buyPath, tokensLeft } from '../../lib/securityOsEditions.js'
import { fetchCurrentUser, setCurrentUser } from '../../auth/currentUser.js'
import { sharePicture } from '../../lib/profilePicture.js'
import ContactGate from './ContactGate.jsx'
import { ConfirmBar } from './ConfirmYou.jsx'
import { useConfirmIdentity } from './ConfirmIdentity.jsx'
import MyWebsites from './MyWebsites.jsx'
import { EditionRail, OrderCard, OrderHistory, orderPaidForm } from './EditionShop.jsx'

/* =========================================================================
   SECURITY OS LICENCES

   What the signed-in person owns, as the Admin Center answers for them.
   A full key is asked for only when "Show key" is pressed, lives in this
   component's memory, and is dropped when the page closes or after two
   minutes. It never goes into storage, a URL or a log.
   ========================================================================= */

const HIDE_AFTER_MS = 120000

/* Colours of the two highlighted panels (.sos-*). */
const CSS = `
#portal-root .sos .sos-w { color: #fff !important; }
#portal-root .sos .sos-s { color: #B9C8DF !important; }
#portal-root .sos .sos-dim { color: rgba(255,255,255,.5) !important; }
#portal-root .sos .sos-i { background: rgba(255,255,255,.1) !important; color: #A9D4FF !important; }
#portal-root .sos .sos-ghost { color: #fff !important; box-shadow: inset 0 0 0 1px rgba(255,255,255,.28); }
#portal-root .sos .sos-ghost:hover { background: rgba(255,255,255,.1); }
#portal-root .sos .sos-ok { color: #A7F3D0 !important; background: rgba(16,185,129,.2); box-shadow: inset 0 0 0 1px rgba(110,231,183,.35); }
#portal-root .sos .sos-warn { color: #FDE68A !important; background: rgba(245,158,11,.18); box-shadow: inset 0 0 0 1px rgba(252,211,77,.35); }
#portal-root .sos .sos-bad { color: #FECDD3 !important; background: rgba(244,63,94,.2); box-shadow: inset 0 0 0 1px rgba(253,164,175,.35); }
#portal-root .sos .sos-info { color: #BAE6FD !important; background: rgba(56,189,248,.18); box-shadow: inset 0 0 0 1px rgba(125,211,252,.35); }
`

export async function call(body) {
  let res
  try {
    res = await fetch(`${API_BASE}/security-os.php`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...authHeaders() },
      body: JSON.stringify(body),
    })
  } catch {
    return { ok: false, code: 'offline', message: 'Could not reach the server. Please try again.' }
  }
  const d = await res.json().catch(() => ({}))
  return { ...d, ok: res.ok && !!d.success, code: d.code || '', message: d.message || 'Something went wrong. Please try again.' }
}

const STATES = {
  active: ['Active', 'sos-ok'],
  suspended: ['Paused', 'sos-warn'],
  expired: ['Expired', 'sos-warn'],
  cancelled: ['Cancelled', 'sos-bad'],
  revoked: ['Withdrawn', 'sos-bad'],
  unpublished: ['Being prepared', 'sos-info'],
}

function CopyButton({ text, label = 'Copy', dark = false }) {
  const [done, setDone] = useState('')
  const copy = async () => {
    setDone((await copyText(text)) ? 'Copied' : 'Press Ctrl+C')
    setTimeout(() => setDone(''), 1800)
  }
  return (
    <button type="button" onClick={copy} aria-live="polite"
      className={`inline-flex min-h-[44px] items-center justify-center gap-2 rounded-xl px-4 text-[13px] font-bold transition ${dark ? 'sos-ghost' : 'border border-slate-200 bg-white text-slate-800 hover:bg-slate-50'}`}>
      {done === 'Copied' ? <Check className="h-4 w-4" /> : <Copy className="h-4 w-4" />}{done || label}
    </button>
  )
}

/* The page itself needs a recent sign-in. Pressing it asks for the password right here. */
export function ConfirmFirst({ why, onDone, confirm = false }) {
  const [confirmYou, dialog] = useConfirmIdentity()
  if (confirm) return <ConfirmBar>This needs the normal sign-in. You come straight back here.</ConfirmBar>
  return (
    <div role="status" className="mb-6 flex flex-wrap items-center gap-4 rounded-2xl bg-blue-50 px-5 py-4">
      <ShieldCheck aria-hidden className="h-6 w-6 shrink-0 text-blue-600" />
      <p className="min-w-0 flex-1 basis-56 text-[15px] font-bold text-slate-900">Confirm it&apos;s you<span className="mt-0.5 block text-[13.5px] font-normal text-slate-600">{why}, enter your password again.</span></p>
      <button type="button" className={`${btnPrimary} min-h-[44px]`} onClick={async () => { if (await confirmYou(why)) onDone() }}>Confirm</button>
      {dialog}
    </div>
  )
}

function Fact({ icon: I, value, name }) {
  return (
    <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:gap-3">
      <span className="sos-i grid h-10 w-10 shrink-0 place-items-center rounded-xl"><I className="h-[18px] w-[18px]" /></span>
      <div className="min-w-0">
        <p className="sos-w text-[14px] font-bold leading-tight sm:text-[15px]">{value}</p>
        <p className="sos-s mt-0.5 text-[12px] leading-tight">{name}</p>
      </div>
    </div>
  )
}

function Device({ d, n, hash, recovery, onStale }) {
  const [busy, setBusy] = useState(false)
  const [out, setOut] = useState(null)
  const getCode = async () => {
    setBusy(true)
    const r = await call({ action: 'recovery', hash, machine: d.machine })
    setBusy(false)
    if (r.code === 'sign_in_again') { if (await onStale()) await getCode(); return }
    setOut(r.ok ? { code: r.recovery_code, minutes: r.valid_minutes } : { error: r.message })
  }
  return (
    <li className="px-5 py-4">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-3">
        <span className={`grid h-11 w-11 shrink-0 place-items-center rounded-xl ${d.blocked ? 'bg-rose-50 text-rose-600' : 'bg-blue-50 text-blue-600'}`}>
          {d.blocked ? <Ban className="h-5 w-5" /> : <Laptop className="h-5 w-5" />}
        </span>
        <div className="min-w-0 flex-1 basis-44">
          <p className="break-words text-[14px] font-bold text-slate-900">{d.name || `Computer ${n}`}</p>
          <p className="text-[12.5px] text-slate-500">
            {d.blocked ? 'Blocked' : d.last_seen ? `Last used ${timeAgo(d.last_seen)}` : `Added ${fmtDate(d.activated)}`}{d.version ? ` · version ${d.version}` : ''}
          </p>
        </div>
        {recovery && !d.blocked && !out?.code && (
          <button type="button" className={btnGhost} onClick={getCode} disabled={busy}>
            <LifeBuoy className="h-4 w-4" />{busy ? 'Getting code…' : 'Forgot password'}
          </button>
        )}
      </div>
      {out?.error && <p role="alert" className="mt-3 text-[13px] font-semibold text-rose-700">{out.error}</p>}
      {out?.code && (
        <div role="status" className="mt-4 flex flex-wrap items-center gap-4 rounded-xl bg-slate-50 px-4 py-4">
          <span className="font-mono text-[22px] font-bold tracking-[0.12em] text-slate-900">{out.code}</span>
          <p className="min-w-0 flex-1 basis-52 text-[13px] leading-relaxed text-slate-600">
            On that computer choose “Forgot password” and type this code. It works once, for {out.minutes} minutes.
          </p>
          <CopyButton text={out.code} />
        </div>
      )}
    </li>
  )
}

/* The editions are further down this page; the title is focused so the keyboard goes along. */
function showPlans() {
  const h = document.getElementById('sos-editions')
  if (!h) return
  const calm = window.matchMedia('(prefers-reduced-motion: reduce)').matches
  h.style.scrollMarginTop = '110px'
  h.tabIndex = -1
  h.style.outline = 'none'
  h.focus({ preventScroll: true })
  h.scrollIntoView({ block: 'start', behavior: calm ? 'auto' : 'smooth' })
}

function Licence({ l, shownKey, busy, onShow, onHide, recovery, onStale, next }) {
  const [stateName, stateCls] = STATES[l.state] || [l.state, STATES.suspended[1]]
  const used = l.devices.filter((d) => !d.blocked).length
  const usable = l.state === 'active'
  return (
    <article className="mb-7">
      <div className="relative overflow-hidden sos rounded-3xl bg-[#081631] px-5 pb-6 pt-5 shadow-[0_24px_60px_-28px_rgba(8,22,49,0.8)] sm:px-8 sm:pb-8 sm:pt-7">
        <ShieldCheck aria-hidden className="pointer-events-none absolute -right-10 -top-10 h-56 w-56 text-blue-500/10" strokeWidth={1} />
        <div aria-hidden className="pointer-events-none absolute inset-x-0 top-0 h-[3px] bg-gradient-to-r from-sky-400 via-blue-500 to-indigo-500" />
        <div className="relative flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-start gap-3">
            <span className="grid h-11 w-11 shrink-0 place-items-center rounded-xl bg-gradient-to-br from-sky-400 to-blue-600"><ShieldCheck className="sos-w h-5 w-5" /></span>
            <div>
              <h2 className="sos-w text-[19px] font-bold leading-tight">{l.edition_label}</h2>
              <p className="sos-s mt-0.5 text-[13px]">Spectranox Security OS</p>
              <span className={`mt-2 inline-block rounded-full px-3 py-1 text-[12px] font-bold ${stateCls}`}>{stateName}</span>
            </div>
          </div>
          <div className="flex w-full gap-2.5 sm:w-auto">
            <button type="button" onClick={showPlans} className="sos-ghost inline-flex min-h-[44px] flex-1 items-center justify-center whitespace-nowrap rounded-xl px-4 text-[13px] font-bold transition sm:flex-none">View plans</button>
            {next && <Link to={buyPath(next)} className="btn-on-solid inline-flex min-h-[44px] flex-1 items-center justify-center gap-2 whitespace-nowrap rounded-xl bg-blue-600 px-4 text-[13px] font-bold transition hover:bg-blue-500 sm:flex-none"><ArrowUp className="h-4 w-4" />Upgrade</Link>}
          </div>
        </div>

        <div className="relative mt-6 rounded-2xl bg-black/30 px-4 py-5 ring-1 ring-white/10 sm:px-6">
          <p className="sos-s mb-2 flex items-center gap-2 text-[12px]"><KeyRound className="h-3.5 w-3.5" />Licence key</p>
          <div className="flex flex-wrap items-center justify-between gap-4">
            <p className="sos-w whitespace-nowrap font-mono text-[clamp(12.5px,3.7vw,15px)] font-semibold tracking-[0.04em] sm:font-bold sm:text-[clamp(17px,1.9vw,23px)] sm:tracking-[0.05em]"
              aria-label={shownKey ? `Licence key ${shownKey}` : `Licence key hidden, ends ${l.key_hint.slice(-5)}`}>
              {(shownKey || `•••••-•••••-•••••-•••••-${l.key_hint.slice(-5)}`).split('-').map((g, i, all) => (
                <span key={i} className={!shownKey && i < 4 ? 'sos-dim' : ''}>{g}{i < all.length - 1 ? <span className="sos-dim sm:mx-1.5">-</span> : null}</span>
              ))}
            </p>
            {usable && (
              <div className="flex gap-2">
                <button type="button" onClick={shownKey ? onHide : onShow} disabled={busy}
                  className="btn-on-solid inline-flex min-h-[44px] items-center justify-center gap-2 rounded-xl bg-blue-600 px-4 text-[13px] font-bold transition hover:bg-blue-500 disabled:opacity-60">
                  {shownKey ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}{busy ? 'Opening…' : shownKey ? 'Hide' : 'Show key'}
                </button>
                {shownKey && <CopyButton text={shownKey} dark />}
              </div>
            )}
          </div>
          {!usable && l.state_reason && <p className="sos-s mt-3 text-[13px]">{l.state_reason}</p>}
        </div>

        <div className="relative mt-6 grid grid-cols-3 gap-4 sm:gap-5">
          <Fact icon={MonitorCheck} value={`${used} of ${l.max_devices}`} name={l.max_devices === 1 ? 'computer in use' : 'computers in use'} />
          <Fact icon={Coins} value={tokensLeft(l)[0]} name={tokensLeft(l)[1]} />
          <Fact icon={CalendarDays} value={l.expires ? fmtDate(l.expires) : 'No end date'} name={l.expires ? 'valid until' : 'validity'} />
        </div>
      </div>

      {l.devices.length > 0 && (
        <Panel title="Your computers" className="mt-4">
          <ul className="divide-y divide-slate-100">
            {l.devices.map((d, i) => <Device key={d.machine} d={d} n={i + 1} hash={l.hash} recovery={recovery && usable} onStale={onStale} />)}
          </ul>
        </Panel>
      )}
      {usable && l.devices.length === 0 && (
        <ol className="mt-5 grid gap-4 sm:grid-cols-3">
          {[[Eye, 'Show your key', 'and copy it'], [Laptop, 'Type it in Security OS', 'on its activation screen'], [Check, 'That computer appears here', 'ready to use']].map(([I, t, s], i) => (
            <li key={t} className="flex items-center gap-3">
              <span className="relative grid h-11 w-11 shrink-0 place-items-center rounded-full bg-blue-50 text-blue-600"><I className="h-5 w-5" />
                <span className="absolute -right-1 -top-1 btn-on-solid grid h-5 w-5 place-items-center rounded-full bg-slate-900 text-[11px] font-bold">{i + 1}</span></span>
              <p className="text-[13.5px] font-bold leading-snug text-slate-900">{t}<span className="block text-[12.5px] font-normal text-slate-500">{s}</span></p>
            </li>
          ))}
        </ol>
      )}
    </article>
  )
}

export default function SecurityOsPage() {
  const [data, setData] = useState(null)
  const [problem, setProblem] = useState(null)
  const [stale, setStale] = useState('')
  const [keys, setKeys] = useState({})
  const [busy, setBusy] = useState('')
  const [error, setError] = useState('')
  const [verify, setVerify] = useState(false)
  const { user, setUser } = useOutletContext() || {}

  const load = useCallback(async () => {
    setProblem(null)
    const r = await call({ action: 'overview' })
    if (r.ok) setData(r)
    else setProblem(r)
  }, [])

  /* A profile picture the Security OS account has not got yet. */
  const pictureWaits = Boolean(data?.picture_pending)
  const pictureSent = useRef(false)
  useEffect(() => {
    if (!pictureWaits || pictureSent.current || !user) return
    pictureSent.current = true
    sharePicture(user).then((fresh) => { if (fresh) { setUser?.(fresh); setCurrentUser(fresh) } })
  }, [pictureWaits, user, setUser])
  useEffect(() => { load() }, [load])

  /* Two minutes after the last key was opened, all are covered again. */
  useEffect(() => {
    if (!Object.keys(keys).length) return undefined
    const t = setTimeout(() => setKeys({}), HIDE_AFTER_MS)
    return () => clearTimeout(t)
  }, [keys])

  const [confirmYou, confirmDialog] = useConfirmIdentity()
  /* A step that needs a recent sign-in: ask here, then do it. */
  const sure = async (body, why) => {
    const r = await call(body)
    return r.code === 'sign_in_again' && await confirmYou(why) ? call(body) : r
  }

  const failed = (r) => {
    if (r.code === 'sign_in_again') return // cancelled: the page stays as it is
    if (r.code === 'confirm_needed') { setStale(r.message); window.scrollTo?.({ top: 0, behavior: 'smooth' }) }
    else setError(r.message)
  }

  const show = async (hash) => {
    setBusy(hash); setError('')
    const r = await sure({ action: 'reveal' }, 'To show your licence key')
    setBusy('')
    if (!r.ok) return failed(r)
    if (r.keys?.[hash]) setKeys((k) => ({ ...k, [hash]: r.keys[hash] }))
    else setError('This key cannot be shown right now. Please ask support.')
    return undefined
  }

  const getFree = async () => {
    setBusy('free'); setError('')
    const r = await sure({ action: 'free' }, 'To get your licence key')
    if (!r.ok) { setBusy(''); return failed(r) }
    if (r.key) setKeys((k) => ({ ...k, [r.licence.hash]: r.key }))
    await load()
    setBusy('')
    return undefined
  }

  /* Order steps answer with the fresh list; a refusal comes back as text. */
  const step = async (body, form) => {
    const r = form ? await api('security-os.php', { method: 'POST', form }) : await call(body)
    if (r.ok) { setData((d) => ({ ...d, orders: r.orders, pay: r.pay })); return '' }
    if (r.code === 'phone_required' && !data.laptop) { setVerify(true); return '' }
    if (r.code === 'sign_in_again' || r.code === 'confirm_needed') { failed(r); return '' }
    return r.message
  }

  const head = <><style>{CSS}</style><Header title="Security OS" /></>
  const gate = verify && <ContactGate user={user} onClose={() => setVerify(false)} onDone={() => { setVerify(false); fetchCurrentUser({ force: true }); load() }} />

  if (problem) {
    if (problem.code === 'sign_in_again') return <>{head}<ConfirmFirst why="To open your licences" onDone={load} /></>
    if (problem.code === 'phone_required') {
      return (
        <>
          {head}{gate}
          <div className="flex flex-col items-start gap-4 py-8">
            <span className="grid h-14 w-14 place-items-center rounded-full bg-blue-50 text-blue-600"><Phone className="h-6 w-6" /></span>
            <h2 className="text-[20px] font-bold text-slate-900">Verify your phone number first</h2>
            <p className="max-w-md text-[14px] text-slate-600">Your licence belongs to your number, so we send it a code once.</p>
            <button type="button" className={btnPrimary} onClick={() => setVerify(true)}>Verify my number</button>
          </div>
        </>
      )
    }
    return <>{head}<ErrorNote onRetry={problem.code === 'not_set_up' ? undefined : load}>{problem.message}</ErrorNote></>
  }
  if (!data) return <>{head}<Skeleton rows={2} className="h-44" /></>

  /* Opened from a connected laptop: its own edition is known, the rest of the account is not. */
  const owned = new Set([...data.licences.filter((l) => l.state === 'active').map((l) => l.edition), ...(data.laptop_edition ? [data.laptop_edition] : [])])
  const topRank = Math.max(0, ...data.editions.filter((e) => owned.has(e.id)).map((e) => e.rank))
  const inUse = data.editions.find((e) => owned.has(e.id) && e.rank === topRank)
  /* The nearest better edition on sale; an open order for it continues there. */
  const next = data.editions.filter((e) => e.rank > topRank && e.for_sale).sort((a, b) => a.rank - b.rank)[0]?.id
  const targets = inUse?.plan?.scan === 'listed' ? inUse.plan.targets : []
  const openOrders = data.orders.filter((o) => !['issued', 'cancelled'].includes(o.status))

  return (
    <>
      {head}{gate}{confirmDialog}
      {stale && !data.laptop && <ConfirmBar>{stale}</ConfirmBar>}
      {data.laptop && <ConfirmBar>Your keys, computers and websites open after you sign in once.</ConfirmBar>}
      {error && <div className="mb-6"><ErrorNote>{error}</ErrorNote></div>}

      {openOrders.length > 0 && (
        <section className="mb-8" aria-label="Open orders">
          {openOrders.map((o) => <OrderCard key={`${o.id}-${o.status}`} o={o} pay={data.pay} onPaid={(id, file, reference) => step(null, orderPaidForm(id, file, reference))} onCancel={(id) => step({ action: 'order_cancel', id })} />)}
        </section>
      )}

      {data.remote && inUse && !inUse.free && (
        <Link to="/portal/security-os/remote" className="mb-7 flex items-center gap-4 rounded-2xl bg-blue-50 px-5 py-4 transition hover:bg-blue-100">
          <MessagesSquare aria-hidden className="h-6 w-6 shrink-0 text-blue-600" />
          <span className="min-w-0 flex-1 text-[15px] font-bold text-slate-900">Remote control<span className="block text-[13px] font-normal text-slate-600">Talk to Spectranox AI on your laptop from here.</span></span>
        </Link>
      )}

      {data.licences.map((l) => (
        <Licence key={l.hash} l={l} next={l.edition === inUse?.id || !inUse ? next : undefined} shownKey={keys[l.hash]} busy={busy === l.hash} recovery={data.recovery} onStale={() => confirmYou('To get a new code')}
          onShow={() => show(l.hash)} onHide={() => setKeys((k) => { const n = { ...k }; delete n[l.hash]; return n })} />
      ))}

      {data.licences.filter((l) => l.state === 'active' && data.sites?.[l.hash]).map((l) => <MyWebsites key={l.hash} hash={l.hash} list={data.sites[l.hash]} onChange={(sites) => setData((d) => ({ ...d, sites }))} />)}

      {data.free.available && topRank < 2 && (
        <section className="relative mb-7 overflow-hidden rounded-3xl bg-gradient-to-br sos from-blue-600 to-indigo-700 px-6 py-8 sm:px-9">
          <Gift aria-hidden className="pointer-events-none absolute -bottom-10 -right-6 h-48 w-48 opacity-20 sos-w" strokeWidth={1} />
          <h2 className="sos-w relative text-[24px] font-bold leading-tight">Start with the {data.free.edition_label}</h2>
          <p className="relative sos-w mt-2 max-w-md text-[14px] leading-relaxed">
            One licence for your verified number. No payment.
          </p>
          <button type="button" onClick={getFree} disabled={busy === 'free'}
            className="relative mt-5 inline-flex min-h-[46px] items-center gap-2 rounded-xl bg-white px-5 text-[14px] font-bold text-blue-700 transition hover:bg-blue-50 disabled:opacity-70">
            <KeyRound className="h-4 w-4" />{busy === 'free' ? 'Creating your key…' : 'Get my free key'}
          </button>
        </section>
      )}

      <EditionRail editions={data.editions} owned={owned} topRank={topRank} orders={data.orders} onFree={getFree} freeAvailable={data.free.available} freeNote={['soon', 'off', 'used'].includes(data.free.reason) ? data.free.message : ''} busy={busy === 'free'} />
      <OrderHistory orders={data.orders.filter((o) => ['issued', 'cancelled'].includes(o.status))} />
      {targets.length > 0 && (
        <Panel title="Practice targets" sub="The websites your edition may scan." className="mb-7"><ul className="grid gap-x-8 px-5 py-4 sm:grid-cols-2">{targets.map((t) => <li key={t} className="flex min-h-[40px] items-center gap-3 break-all text-[14px] font-semibold text-slate-900"><Target className="h-4 w-4 shrink-0 text-blue-600" />{t}</li>)}</ul></Panel>
      )}
    </>
  )
}
