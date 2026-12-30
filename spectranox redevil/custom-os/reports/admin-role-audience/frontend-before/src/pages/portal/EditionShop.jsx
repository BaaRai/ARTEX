import { useEffect, useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import qrcode from 'qrcode-generator'
import { copyText } from '../../lib/portalReturn.js'
import { BadgePercent, Check, Clock3, Copy, Crown, ExternalLink, Gift, ImageUp, KeyRound, MessageSquare, QrCode, SearchCheck, ShieldCheck } from 'lucide-react'
import desktopShot from '../../assets/securityos/spectranox-technologies-security-os-desktop.webp'
import { btnPrimary, btnGhost, field, label, fmtDate, fmtDateTime, fileUrl } from './kit.jsx'
import { LINE_ICON, buyPath, offerOf, offerUntil, perText, priceText, rupees } from '../../lib/securityOsEditions.js'

/* =========================================================================
   EDITIONS AND ORDERS on the Security OS page of an account.
   One rail from the free edition to the largest; the one in use is marked.
   ========================================================================= */

const ICON = [Gift, ShieldCheck, Crown]
export const editionIcon = (i) => ICON[Math.min(i, ICON.length - 1)]

export function EditionRail({ editions, owned, topRank, orders, onFree, freeAvailable, freeNote, busy }) {
  const open = new Set(orders.filter((o) => !['issued', 'cancelled'].includes(o.status)).map((o) => o.edition))
  return (
    <section className="mb-9" aria-labelledby="sos-editions">
      <h2 id="sos-editions" className="text-[18px] font-bold text-slate-900">{topRank > 0 ? 'Your edition' : 'Choose your edition'}</h2>
      <ol className="mt-6 grid gap-9 md:auto-cols-fr md:grid-flow-col md:gap-0">
        {editions.map((e, i) => {
          const I = editionIcon(i)
          const mine = owned.has(e.id)
          const top = mine && e.rank === topRank
          const passed = e.rank < topRank
          const offer = mine || passed ? null : offerOf(e) // a lower price for some days
          return (
            <li key={e.id} className="relative flex gap-5 md:block md:pr-6">
              {i < editions.length - 1 && <span aria-hidden className={`absolute left-[27px] top-14 h-[calc(100%-20px)] w-0.5 md:left-14 md:top-[27px] md:h-0.5 md:w-[calc(100%-56px)] ${e.rank < topRank ? 'bg-blue-600' : 'bg-slate-200'}`} />}
              <span className={`relative grid h-14 w-14 shrink-0 place-items-center rounded-full ${top ? 'btn-on-solid bg-blue-600 text-white shadow-[0_0_0_6px_rgba(37,99,235,.14)]' : passed ? 'bg-blue-50 text-blue-600' : 'border-2 border-slate-200 bg-white text-slate-700'}`}><I className="h-6 w-6" /></span>
              <div className="min-w-0 md:mt-5">
                <h3 className="text-[16px] font-bold leading-snug text-slate-900">{e.label}</h3>
                <p className="mt-1 text-[20px] font-bold tracking-tight text-slate-900">{offer ? <><span className="sr-only">Normal price </span><s className="text-[15px] font-semibold tracking-normal text-slate-500">{priceText(e)}</s><span className="sr-only"> Offer price</span> {rupees(offer.price_paise)}</> : priceText(e)}{perText(e) && <span className="text-[14px] font-semibold tracking-normal text-slate-600"> {perText(e)}</span>}</p>
                {offer && <p className="mt-1.5 inline-flex max-w-full flex-wrap items-center gap-x-1.5 rounded-lg bg-emerald-50 px-2.5 py-1 text-[12.5px] font-bold text-emerald-800"><BadgePercent className="h-4 w-4 shrink-0" />{offer.label}{offerUntil(offer) && <span className="font-semibold">{offerUntil(offer)}</span>}</p>}
                <ul className="mt-3 space-y-1.5 text-[13.5px] text-slate-600">
                  {e.lines.map((l) => { const L = LINE_ICON[l.kind] || LINE_ICON.more; return <li key={l.text} className="flex items-start gap-2.5"><L className="mt-0.5 h-4 w-4 shrink-0 text-blue-600" />{l.text}</li> })}
                </ul>
                <div className="mt-4">
                  {top ? <span className="inline-flex min-h-[40px] items-center gap-2 text-[13.5px] font-bold text-emerald-700"><Check className="h-4 w-4" />You have this</span>
                    : passed ? null
                      : e.free ? (freeAvailable ? <button type="button" className={btnGhost} disabled={busy} onClick={onFree}><KeyRound className="h-4 w-4" />Get free key</button> : freeNote && <span className="block text-[13px] leading-5 text-slate-600">{freeNote}</span>)
                        : open.has(e.id) ? <Link to={buyPath(e.id)} className={btnGhost}>Open order</Link>
                          : e.for_sale ? <Link to={buyPath(e.id, offer?.id)} className={btnPrimary}>{topRank > 1 ? 'Upgrade' : 'Buy licence'}</Link>
                            : <span className="inline-flex min-h-[40px] items-center text-[13px] text-slate-500">Not on sale now</span>}
                </div>
              </div>
            </li>
          )
        })}
      </ol>
    </section>
  )
}

const STEPS = ['Ordered', 'Pay', 'Approval', 'Licence key']
const AT = { requested: 1, awaiting_payment: 1, payment_reported: 2, paid: 3, issued: 4 }
/* What is happening now, said as the title of the order. */
const NOW = {
  requested: { icon: Clock3, title: 'Your order is saved', text: 'The payment details are not ready yet. They appear on this page as soon as we add them.' },
  awaiting_payment: { icon: QrCode, title: 'Pay for your licence', text: 'Scan, pay and upload the screenshot.' },
  payment_reported: { icon: SearchCheck, title: 'We are checking your payment', text: 'Your licence key appears on this page once it is approved. You can close this page and come back.' },
  paid: { icon: KeyRound, title: 'Payment approved', text: 'We are issuing your licence. The key appears on this page.' },
}
const monthsText = (n) => (n === 12 ? '1 year' : n === 1 ? '1 month' : n ? `${n} months` : '')

/* The UPI payment as a QR code any UPI app reads, and as a link for phones. */
const upiLink = (pay, o) => `upi://pay?pa=${pay.upi_id}&pn=${encodeURIComponent(pay.payee)}&am=${(o.price_paise / 100).toFixed(2)}&cu=INR&tn=${encodeURIComponent(o.ref)}`

function Qr({ text }) {
  const path = useMemo(() => {
    const q = qrcode(0, 'M'); q.addData(text); q.make()
    const n = q.getModuleCount(); let d = ''
    for (let y = 0; y < n; y += 1) for (let x = 0; x < n; x += 1) if (q.isDark(y, x)) d += `M${x} ${y}h1v1h-1z`
    return { d, n }
  }, [text])
  return <svg viewBox={`-4 -4 ${path.n + 8} ${path.n + 8}`} role="img" aria-label="QR code for this UPI payment" shapeRendering="crispEdges" className="h-44 w-44 shrink-0 rounded-2xl bg-[#fff]"><path d={path.d} fill="#0b1220" /></svg>
}

function CopyLine({ name, value }) {
  const [done, setDone] = useState(false)
  return (
    <div className="flex items-center justify-between gap-3 border-t border-slate-200 py-1.5">
      <dt className="text-[12.5px] text-slate-500">{name}</dt>
      <dd className="flex min-w-0 items-center gap-1 text-[13.5px] font-semibold text-slate-900"><span className="min-w-0 break-all text-right">{value}</span>
        <button type="button" onClick={async () => { setDone(await copyText(value)); setTimeout(() => setDone(false), 1500) }} aria-label={`Copy ${name}`} className="grid h-10 w-10 shrink-0 place-items-center rounded-full text-blue-600 hover:bg-blue-50">{done ? <Check className="h-4 w-4" /> : <Copy className="h-4 w-4" />}</button></dd>
    </div>
  )
}

/* The team's own QR code, exactly as they saved it. */
function QrPicture({ pay }) {
  return <a href={fileUrl(pay.qr_url)} target="_blank" rel="noopener noreferrer" className="block w-52 max-w-full shrink-0 self-start overflow-hidden rounded-2xl bg-[#fff]"><img src={fileUrl(pay.qr_url)} alt={`QR code to pay ${pay.payee || 'Spectranox'}`} className="block h-auto w-full" /></a>
}

const PROOF_MAX = 8 * 1024 * 1024
function ProofForm({ o, busy, onSend }) {
  const [file, setFile] = useState(null)
  const [src, setSrc] = useState('')
  const [reference, setReference] = useState('')
  const [bad, setBad] = useState('')
  useEffect(() => {
    if (!file) { setSrc(''); return undefined }
    const u = URL.createObjectURL(file)
    setSrc(u)
    return () => URL.revokeObjectURL(u)
  }, [file])
  const pick = (f) => {
    if (!f) return
    const m = !/\.(png|jpe?g|webp)$/i.test(f.name) ? 'Choose a PNG or JPG picture.' : f.size > PROOF_MAX ? 'This picture is over 8 MB.' : ''
    setBad(m); setFile(m ? null : f)
  }
  return (
    <form onSubmit={(ev) => { ev.preventDefault(); if (file) onSend(file, reference.trim()) }} className="min-w-0">
      <p className="text-[20px] font-bold tracking-tight text-slate-900">Upload the screenshot</p>
      {o.team_note && <p role="status" className="mt-3 rounded-xl bg-amber-50 px-4 py-3 text-[13.5px] text-amber-900">{o.team_note}</p>}
      <label onDragOver={(ev) => ev.preventDefault()} onDrop={(ev) => { ev.preventDefault(); pick(ev.dataTransfer.files[0]) }}
        className="mt-4 flex min-h-[132px] cursor-pointer items-center justify-center gap-4 rounded-2xl border-2 border-dashed border-slate-300 bg-slate-50 p-4 text-[14px] font-semibold text-slate-800 transition focus-within:border-blue-600 hover:border-blue-600 hover:bg-blue-50">
        <input type="file" name="proof" accept="image/png,image/jpeg,image/webp" className="sr-only" onChange={(ev) => { pick(ev.target.files[0]); ev.target.value = '' }} />
        {src ? <><img src={src} alt="Your screenshot" className="h-28 w-auto max-w-[45%] rounded-lg object-contain" /><span className="min-w-0"><span className="block break-all">{file.name}</span><span className="mt-1 block text-[13px] text-blue-700">Change</span></span></>
          : <><ImageUp className="h-6 w-6 shrink-0 text-blue-600" />Choose your payment screenshot</>}
      </label>
      {bad && <p role="alert" className="mt-2 text-[13px] font-semibold text-rose-700">{bad}</p>}
      <label className="mt-4 block"><span className={label}>Transaction number (optional)</span>
        <input className={field} value={reference} onChange={(ev) => setReference(ev.target.value)} maxLength={120} placeholder="UTR or reference" /></label>
      <button type="submit" disabled={busy || !file} className={`${btnPrimary} mt-4 min-h-[46px] w-full sm:w-auto`}>{busy ? 'Sending…' : 'Send for approval'}</button>
    </form>
  )
}

function PayBox({ o, pay }) {
  const upi = pay.upi_id && o.price_paise ? upiLink(pay, o) : ''
  return (
    <div className="mt-4 space-y-6">
      {(pay.upi_id || pay.qr_url) && (
        <div className="flex flex-col gap-5 sm:flex-row">
          {pay.qr_url ? <QrPicture pay={pay} /> : upi && <Qr text={upi} />}
          <div className="min-w-0 flex-1">
            <p className="text-[14px] font-bold text-slate-900">UPI</p>
            <p className="mt-1 text-[13px] text-slate-600">{pay.qr_url ? `Scan with any UPI app and pay ${priceText(o)}.` : upi ? 'Scan with any UPI app.' : 'Pay to this UPI ID.'}</p>
            <dl className="mt-3">{pay.upi_id && <CopyLine name="UPI ID" value={pay.upi_id} />}<CopyLine name="Note" value={o.ref} /></dl>
            {upi && <a href={upi} className={`${btnPrimary} mt-2 lg:hidden`}>Open UPI app</a>}
          </div>
        </div>
      )}
      {pay.account_no && (
        <div>
          <p className="text-[14px] font-bold text-slate-900">Bank transfer</p>
          <dl className="mt-3"><CopyLine name="Name" value={pay.payee} />{pay.bank_name && <CopyLine name="Bank" value={pay.bank_name} />}<CopyLine name="Account" value={pay.account_no} /><CopyLine name="IFSC" value={pay.ifsc} />{!pay.upi_id && !pay.qr_url && <CopyLine name="Note" value={o.ref} />}</dl>
        </div>
      )}
    </div>
  )
}

/* What the server expects with a payment screenshot. */
export function orderPaidForm(id, file, reference) {
  const form = new FormData()
  form.append('action', 'order_paid'); form.append('id', id); form.append('reference', reference); form.append('proof', file)
  return form
}

/* Four equal parts, so the first starts and the last ends with the page. */
function Progress({ at }) {
  return (
    <ol className="grid grid-cols-4 gap-2 sm:gap-3" aria-label="Order progress">
      {STEPS.map((s, i) => (
        <li key={s} aria-current={i === at ? 'step' : undefined}>
          <span aria-hidden className={`block h-1.5 overflow-hidden rounded-full ${i < at ? 'bg-blue-600' : 'bg-slate-200'}`}>{i === at && <span className="block h-full w-1/2 rounded-full bg-blue-600" />}</span>
          <span className={`mt-3 flex items-center gap-1.5 text-[12.5px] leading-tight sm:text-[14px] ${i === at ? 'font-bold text-slate-900' : i < at ? 'font-semibold text-slate-700' : 'font-medium text-slate-500'}`}>{i < at && <Check aria-label="Done" className="h-4 w-4 shrink-0 text-blue-600" />}{s}</span>
        </li>
      ))}
    </ol>
  )
}

function Line({ name, children, strong }) {
  return <div className="flex items-baseline justify-between gap-4 py-2"><dt className="shrink-0 text-slate-600">{name}</dt><dd className={`min-w-0 break-words text-right ${strong ? 'font-bold' : 'font-semibold'} text-slate-900`}>{children}</dd></div>
}

function Summary({ o, paid }) {
  const [done, setDone] = useState(false)
  const length = monthsText(o.months)
  return (
    <aside aria-label="Order summary" className="self-start overflow-hidden rounded-2xl border border-slate-200 bg-white sm:grid sm:grid-cols-2 sm:items-center lg:block">
      <img src={desktopShot} alt="Spectranox Security OS desktop" style={{ background: '#000' }} className="block aspect-[16/9] w-full object-cover sm:h-full sm:object-contain lg:h-auto lg:object-cover" />
      <div className="p-5 sm:p-6">
        <h3 className="text-[18px] font-bold leading-snug text-slate-900">{o.edition_label}</h3>
        <p className="mt-1 text-[14px] text-slate-600">Spectranox Security OS{length ? `, ${length}` : ''}</p>
        <dl className="mt-4 border-t border-slate-200 pt-2 text-[14px]">
          {o.discount_paise > 0 && <><Line name="Price">{rupees(o.list_paise)}</Line><Line name={o.offer && o.coupon ? `Offer and coupon ${o.coupon}` : o.offer ? 'Offer' : `Coupon ${o.coupon}`}>− {rupees(o.discount_paise)}</Line></>}
          <div className="flex items-baseline justify-between gap-4 py-2"><dt className="text-slate-600">{paid ? 'Paid' : 'Total'}</dt><dd className="text-[24px] font-bold leading-none tracking-tight text-slate-900">{priceText(o)}</dd></div>
        </dl>
        <dl className="mt-2 border-t border-slate-200 pt-2 text-[14px]">
          <div className="flex items-center justify-between gap-4"><dt className="text-slate-600">Order number</dt><dd className="flex items-center font-semibold text-slate-900">{o.ref}
            <button type="button" onClick={async () => { setDone(await copyText(o.ref)); setTimeout(() => setDone(false), 1500) }} aria-label="Copy order number" className="-mr-3 grid h-10 w-10 place-items-center rounded-full text-blue-600 hover:bg-blue-50">{done ? <Check className="h-4 w-4" /> : <Copy className="h-4 w-4" />}</button></dd></div>
          <Line name="Ordered">{fmtDateTime(o.created_at)}</Line>
        </dl>
      </div>
    </aside>
  )
}

/* The screenshot the buyer sent, so they can see what is being checked. */
function Sent({ o }) {
  const [bad, setBad] = useState(false)
  return (
    <div className="flex flex-col gap-5 sm:flex-row sm:items-start sm:gap-6">
      {o.proof_url && !bad && <a href={fileUrl(o.proof_url)} target="_blank" rel="noopener noreferrer" className="block w-fit shrink-0 overflow-hidden rounded-xl border border-slate-200 bg-slate-50"><img src={fileUrl(o.proof_url)} onError={() => setBad(true)} alt="The payment screenshot you sent" className="block h-56 w-auto max-w-full object-contain" /></a>}
      <div className="min-w-0 flex-1">
        <h3 className="text-[18px] font-bold text-slate-900">Payment sent</h3>
        <dl className="mt-2 divide-y divide-slate-200 text-[14px]">
          <Line name="Amount">{priceText(o)}</Line>
          <Line name="Sent">{fmtDateTime(o.updated_at)}</Line>
          {o.pay_reference && <Line name="Transaction number">{o.pay_reference}</Line>}
        </dl>
      </div>
    </div>
  )
}

export function OrderCard({ o, pay, onPaid, onCancel, page = false }) {
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')
  const at = AT[o.status] || 0
  const now = o.status === 'requested' && o.price_paise == null ? { ...NOW.requested, text: 'We are working out your price. It appears on this page with the payment details.' } : NOW[o.status] || NOW.requested
  const I = now.icon
  const H = page ? 'h1' : 'h2'
  const run = async (fn) => { setBusy(true); setErr(''); const m = await fn().catch(() => 'That did not go through. Please try again.'); setBusy(false); if (m) setErr(m) }
  let host = ''
  try { host = o.pay_link ? new URL(o.pay_link).hostname : '' } catch { /* shown without a host */ }
  const cancel = ['requested', 'awaiting_payment'].includes(o.status)
  return (
    <article className="grid gap-8 pb-8 lg:grid-cols-[minmax(0,1fr)_340px] lg:gap-10 xl:grid-cols-[minmax(0,1fr)_380px] xl:gap-14">
      <div className="min-w-0">
        <header className="flex items-start gap-4 sm:gap-5">
          <span className="btn-on-solid grid h-12 w-12 shrink-0 place-items-center rounded-2xl bg-blue-600 text-white sm:h-14 sm:w-14"><I aria-hidden className="h-6 w-6" /></span>
          <div className="min-w-0">
            <H className="text-[clamp(1.55rem,2.6vw,2.1rem)] font-bold leading-[1.15] tracking-[-0.02em] text-slate-900">{now.title}</H>
            <p className="mt-2 max-w-xl text-[15px] leading-relaxed text-slate-600">{now.text}</p>
          </div>
        </header>
        <div className="mt-8"><Progress at={at} /></div>
        {o.status === 'awaiting_payment' && (
          <div className="mt-8 divide-y divide-slate-200 border-t border-slate-200">
            <div className="min-w-0 py-7">
              <p className="text-[20px] font-bold tracking-tight text-slate-900">Pay {priceText(o)}</p>
              {pay && <PayBox o={o} pay={pay} />}
              {o.pay_note && <p className="mt-3 whitespace-pre-line break-words text-[14px] leading-relaxed text-slate-700">{o.pay_note}</p>}
              {!pay && <p className="mt-2 text-[13px] text-slate-600">Write {o.ref} as the payment note.</p>}
              {o.pay_link && <a href={o.pay_link} target="_blank" rel="noopener noreferrer" className={`${btnPrimary} mt-3`}>Pay now<ExternalLink className="h-4 w-4" /></a>}
              {host && <p className="mt-1.5 break-all text-[12px] text-slate-600">Opens {host}</p>}
            </div>
            <div className="py-7"><ProofForm o={o} busy={busy} onSend={(file, reference) => run(() => onPaid(o.id, file, reference))} /></div>
          </div>
        )}
        {o.status === 'payment_reported' && <div className="mt-8 border-t border-slate-200 pt-7"><Sent o={o} /></div>}
        {err && <p role="alert" className="mt-3 text-[13px] font-semibold text-rose-700">{err}</p>}
        <div className="mt-7 flex flex-wrap items-center gap-x-5 gap-y-3 border-t border-slate-200 pt-6">
          <Link to="/portal/messages" className={btnGhost}><MessageSquare className="h-4 w-4" />Message us</Link>
          {cancel && <button type="button" disabled={busy} onClick={() => run(() => onCancel(o.id))} className="min-h-[44px] text-[14px] font-semibold text-slate-600 underline underline-offset-4 hover:text-rose-700">Cancel order</button>}
        </div>
      </div>
      <Summary o={o} paid={o.status === 'paid'} />
    </article>
  )
}

export function OrderHistory({ orders }) {
  if (!orders.length) return null
  return (
    <details className="mb-6 border-t border-slate-200 py-4">
      <summary className="min-h-[40px] cursor-pointer text-[14px] font-bold text-slate-800">Earlier orders ({orders.length})</summary>
      <ul className="mt-2 space-y-2 text-[13px] text-slate-600">
        {orders.map((o) => <li key={o.id} className="flex flex-wrap justify-between gap-x-4"><span>{o.edition_label} · {o.ref}</span><span>{o.status === 'issued' ? 'Licence given' : 'Cancelled'} · {fmtDate(o.updated_at)}</span></li>)}
      </ul>
    </details>
  )
}
