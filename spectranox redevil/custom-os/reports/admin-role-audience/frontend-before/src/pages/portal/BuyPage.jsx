import { useCallback, useEffect, useRef, useState } from 'react'
import { Link, useNavigate, useOutletContext, useParams, useSearchParams } from 'react-router-dom'
import { ArrowLeft, BadgePercent, TicketPercent, X } from 'lucide-react'
import { api, Header, ErrorNote, Skeleton, btnPrimary, btnGhost, field, label } from './kit.jsx'
import { LINE_ICON, OFFER_ID, offerUntil, perText, priceText, rupees } from '../../lib/securityOsEditions.js'
import { fetchCurrentUser } from '../../auth/currentUser.js'
import { OrderCard, orderPaidForm } from './EditionShop.jsx'
import ContactGate from './ContactGate.jsx'
import { ConfirmBar } from './ConfirmYou.jsx'

/* =========================================================================
   PAYMENT PAGE of one edition: /portal/security-os/buy/:edition[?offer=<id>]
   Before the order: what it includes, an offer, a coupon, the total. After
   it: the QR code and the screenshot, on the same page. The server works the
   price out again when the order is placed.

   An offer is a lower price for some days. Its id comes with the link from
   Security OS (?offer=...) or with the edition itself; the page only passes
   the id on. The price, the offer's name and the reason an offer is not given
   are always the server's. An offer and a coupon are not used together: the
   server charges the lower of the two prices and says so.
   ========================================================================= */

const send = (body) => api('security-os.php', { method: 'POST', body })
const OPEN = (o) => !['issued', 'cancelled'].includes(o.status)

/* price(coupon) asks the server for the price with this coupon (and the offer of the page)
   and answers '' or the server's words when the coupon cannot be used. */
function Coupon({ quote, price }) {
  const [code, setCode] = useState('')
  const [busy, setBusy] = useState(false)
  const [bad, setBad] = useState('')
  const apply = async (e) => {
    e.preventDefault()
    if (!code.trim()) return
    setBusy(true); setBad('')
    const m = await price(code)
    setBusy(false)
    if (m) setBad(m); else setCode('')
  }
  if (quote?.coupon) {
    return (
      <p className="flex min-h-[48px] items-center gap-3 rounded-xl bg-emerald-50 px-4 text-[14px] font-bold text-emerald-800"><TicketPercent className="h-5 w-5 shrink-0" /><span className="min-w-0 flex-1 break-all">{quote.coupon} saves you {rupees(quote.discount_paise)}</span>
        <button type="button" aria-label="Remove coupon" onClick={() => price('')} className="grid h-10 w-10 place-items-center rounded-full hover:bg-emerald-100"><X className="h-4 w-4" /></button></p>
    )
  }
  return (
    <form onSubmit={apply}>
      <label htmlFor="coupon" className={label}>Coupon code</label>
      <div className="flex gap-2">
        <input id="coupon" className={`${field} min-w-0 uppercase placeholder:normal-case`} value={code} onChange={(e) => { setCode(e.target.value); setBad('') }} maxLength={40} autoComplete="off" autoCapitalize="characters" spellCheck={false} placeholder="Have a code?" />
        <button type="submit" disabled={busy || !code.trim()} className={btnGhost}>{busy ? 'Checking…' : 'Apply'}</button>
      </div>
      {bad && <p role="alert" className="mt-2 text-[13px] font-semibold text-rose-700">{bad}</p>}
    </form>
  )
}

export default function BuyPage() {
  const { edition } = useParams()
  const [search] = useSearchParams()
  const linked = (search.get('offer') || '').toLowerCase() // the offer of the link, checked by the server
  const { user } = useOutletContext() || {}
  const [d, setD] = useState(null)
  const [problem, setProblem] = useState('')
  const [quote, setQuote] = useState(null)
  const [note, setNote] = useState('')
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')
  const [verify, setVerify] = useState(false)
  const [confirm, setConfirm] = useState('') // why a session opened from a laptop needs the normal sign-in
  const navigate = useNavigate()
  const offers = useRef([]) // offer ids to ask the server about: the link's first, then the edition's own
  const load = useCallback(async () => {
    setProblem('')
    const r = await send({ action: 'checkout', edition })
    if (!r.ok) { setProblem(r.message); return }
    /* The price with the offer, from the server. An offer that is not given leaves the
       normal price and the server's sentence; the edition's own offer is tried after it. */
    offers.current = [...new Set([linked, r.edition.offer?.id].filter((id) => id && OFFER_ID.test(id)))]
    let first = null
    for (const id of r.edition.for_sale && r.edition.price_paise != null ? offers.current : []) {
      const q = await send({ action: 'quote', edition, offer: id })
      if (!q.ok) continue
      first = first || q
      if (q.offer) { first = q; break }
    }
    setQuote(first)
    setD(r)
  }, [edition, linked])
  useEffect(() => { setD(null); setQuote(null); load() }, [load])
  /* The price with a coupon ('' = without one). The offer goes along: the server uses the
     lower of the two prices. Answers '' or why the coupon cannot be used. */
  const price = async (coupon) => {
    const offer = quote?.offer?.id || offers.current[0] || ''
    const r = await send({ action: 'quote', edition, coupon, ...(offer ? { offer } : {}) })
    if (!r.ok) return r.message || 'This did not work. Please try again.'
    // Without an offer in the answer, the edition's own offer may still hold.
    const other = !r.offer && !r.coupon ? offers.current.find((id) => id !== offer) : ''
    const again = other ? await send({ action: 'quote', edition, coupon, offer: other }) : null
    setQuote(again?.ok && again.offer ? again : r)
    return ''
  }

  /* While the team has the next step, look again now and then, so the QR code,
     the approval or the key appears without reloading. */
  const order = d?.orders.find((o) => o.edition === d.edition.id && OPEN(o))
  const waiting = !!order && order.status !== 'awaiting_payment'
  const last = useRef(0)
  useEffect(() => { if (order) last.current = order.id }, [order])
  useEffect(() => {
    if (last.current && !order && d?.orders.find((o) => o.id === last.current)?.status === 'issued') navigate('/portal/security-os')
  }, [d, order, navigate])
  useEffect(() => {
    if (!waiting) return undefined
    const look = async () => {
      if (document.hidden) return
      const r = await send({ action: 'checkout', edition })
      if (r.ok) setD(r)
    }
    const t = setInterval(look, 20000)
    document.addEventListener('visibilitychange', look)
    return () => { clearInterval(t); document.removeEventListener('visibilitychange', look) }
  }, [waiting, edition])

  const back = <Link to="/portal/security-os" className="mb-5 inline-flex min-h-[44px] items-center gap-2 text-[14px] font-bold text-blue-700"><ArrowLeft className="h-4 w-4" />Security OS</Link>
  if (problem) return <>{back}<ErrorNote onRetry={load}>{problem}</ErrorNote></>
  if (!d) return <>{back}<Skeleton rows={2} className="h-44" /></>

  const e = d.edition
  const total = e.price_paise == null ? null : quote ? quote.price_paise : e.price_paise
  const offer = e.price_paise != null && quote?.offer ? quote.offer : null // given by the server for this buyer, today
  const step = async (body, form) => {
    const r = form ? await api('security-os.php', { method: 'POST', form }) : await send(body)
    if (r.code === 'confirm_needed') { setConfirm('To cancel an order, sign in once.'); window.scrollTo?.({ top: 0 }); return '' }
    if (!r.ok) return r.message
    setD((x) => ({ ...x, orders: r.orders, pay: r.pay }))
    return ''
  }
  const needPhone = () => { if (user?.laptop) { setConfirm('Your phone number is not verified yet. Sign in once to add it.'); window.scrollTo?.({ top: 0 }) } else setVerify(true) }
  const place = async (ev) => {
    ev.preventDefault()
    if (!d.phone_ok) { needPhone(); return }
    setBusy(true); setErr('')
    const r = await send({ action: 'order', edition: e.id, note, coupon: quote?.coupon || '', ...(quote?.offer ? { offer: quote.offer.id } : {}), ...(total == null ? {} : { total }) })
    setBusy(false)
    if (r.ok) { setD((x) => ({ ...x, orders: r.orders, pay: r.pay })); window.scrollTo?.({ top: 0 }); return }
    if (r.code === 'phone_required') { needPhone(); return }
    if (['price_changed', 'coupon'].includes(r.code)) { setQuote(null); load() }
    setErr(r.message)
  }

  if (order) {
    return (
      <>
        {back}
        {confirm && <ConfirmBar>{confirm}</ConfirmBar>}
        <OrderCard page o={order} pay={d.pay} onPaid={(id, file, ref) => step(null, orderPaidForm(id, file, ref))} onCancel={(id) => step({ action: 'order_cancel', id })} />
      </>
    )
  }
  return (
    <>
      {back}
      {confirm && <ConfirmBar>{confirm}</ConfirmBar>}
      {verify && <ContactGate user={user} onClose={() => setVerify(false)} onDone={() => { setVerify(false); fetchCurrentUser({ force: true }); load() }} />}
      <Header title={e.label} sub="One licence key for Spectranox Security OS." />
      <div className="grid gap-10 lg:grid-cols-[minmax(0,1.1fr)_minmax(0,1fr)] lg:gap-16">
        <section aria-labelledby="buy-has">
          <h2 id="buy-has" className="text-[18px] font-bold text-slate-900">What you get</h2>
          <ul className="mt-4 divide-y divide-slate-200">
            {e.lines.map((l) => { const I = LINE_ICON[l.kind] || LINE_ICON.more; return <li key={l.text} className="flex items-center gap-4 py-3.5 text-[15px] text-slate-800"><I className="h-5 w-5 shrink-0 text-blue-600" />{l.text}</li> })}
          </ul>
        </section>
        <section aria-labelledby="buy-pay" className="self-start rounded-2xl border border-slate-200 bg-white p-6 sm:p-8">
          <h2 id="buy-pay" className="text-[18px] font-bold text-slate-900">Your order</h2>
          <dl className="mt-5 space-y-3 text-[15px] text-slate-700">
            <div className="flex justify-between gap-4"><dt>{e.label}{e.months ? `, ${e.months === 12 ? '1 year' : e.months === 1 ? '1 month' : `${e.months} months`}` : ''}</dt>
              <dd className="shrink-0 font-semibold text-slate-900">{offer ? <><span className="sr-only">Normal price </span><s className="font-medium text-slate-500">{priceText(e)}</s></> : priceText(e)}</dd></div>
            {offer && <div className="flex justify-between gap-4 text-emerald-700"><dt className="min-w-0"><span className="flex items-center gap-2 font-bold"><BadgePercent className="h-5 w-5 shrink-0" />{offer.label}</span>{offerUntil(offer) && <span className="mt-0.5 block pl-7 text-[13px]">{offer.scope === 'user' ? 'Your own offer, ' : ''}{offerUntil(offer)}</span>}{!offerUntil(offer) && offer.scope === 'user' && <span className="mt-0.5 block pl-7 text-[13px]">Your own offer</span>}</dt><dd className="shrink-0 font-bold">{rupees(offer.price_paise)}</dd></div>}
            {quote?.coupon && quote.discount_paise > 0 && <div className="flex justify-between gap-4 text-emerald-700"><dt>Coupon {quote.coupon}</dt><dd className="shrink-0 font-semibold">− {rupees(offer ? offer.price_paise - quote.price_paise : quote.discount_paise)}</dd></div>}
            {total != null && <div className="flex items-baseline justify-between gap-4 border-t border-slate-200 pt-4"><dt className="font-bold text-slate-900">You pay</dt><dd className="text-[28px] font-bold leading-none tracking-tight text-slate-900">{total === 0 ? 'Nothing' : rupees(total)}</dd></div>}
            {offer && total > 0 && <div className="flex justify-end text-[13.5px] font-semibold text-emerald-700"><dd>You save {rupees(e.price_paise - total)}</dd></div>}
          </dl>
          {quote?.offer_message && <p role="status" className="mt-5 rounded-xl bg-amber-50 px-4 py-3 text-[13.5px] font-semibold text-amber-900">{quote.offer_message}</p>}
          {quote?.note && <p role="status" className="mt-5 rounded-xl bg-slate-100 px-4 py-3 text-[13.5px] text-slate-800">{quote.note}</p>}
          {e.for_sale ? (
            <>
              {total != null && <div className="mt-6"><Coupon quote={quote} price={price} /></div>}
              <form onSubmit={place} className="mt-5">
                <label className="block"><span className={label}>Note (optional)</span><textarea className={`${field} h-20`} value={note} maxLength={500} onChange={(ev) => setNote(ev.target.value)} placeholder="Anything we should know" /></label>
                {err && <p role="alert" className="mt-3 text-[13px] font-semibold text-rose-700">{err}</p>}
                <button type="submit" disabled={busy} className={`${btnPrimary} mt-5 min-h-[50px] w-full`}>{busy ? 'One moment…' : total == null ? 'Ask for the price' : total === 0 ? 'Get my licence' : !d.can_pay ? 'Place order' : `Continue to pay ${rupees(total)}`}</button>
                {total > 0 && <p className="mt-3 text-center text-[13px] text-slate-600">{d.can_pay ? 'Next: scan our QR code and upload the payment screenshot.' : 'The payment details are not ready yet. They appear on your order as soon as we add them.'}</p>}
              </form>
            </>
          ) : <p className="mt-6 text-[14px] text-slate-700">This edition is not on sale now.</p>}
        </section>
      </div>
      {perText(e) && <p className="mt-8 text-[13.5px] text-slate-600">The licence does not renew by itself. We never charge you again without a new order.</p>}
    </>
  )
}
