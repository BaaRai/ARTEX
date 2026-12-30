import { useCallback, useEffect, useRef, useState } from 'react'
import { Link, useNavigate, useOutletContext, useParams } from 'react-router-dom'
import { ArrowLeft, TicketPercent, X } from 'lucide-react'
import { api, Header, ErrorNote, Skeleton, btnPrimary, btnGhost, field, label } from './kit.jsx'
import { LINE_ICON, perText, priceText, rupees } from '../../lib/securityOsEditions.js'
import { fetchCurrentUser } from '../../auth/currentUser.js'
import { OrderCard, orderPaidForm } from './EditionShop.jsx'
import ContactGate from './ContactGate.jsx'

/* =========================================================================
   PAYMENT PAGE of one edition: /portal/security-os/buy/:edition
   Before the order: what it includes, a coupon, the total. After it: the QR
   code and the screenshot, on the same page. The server works the price out
   again when the order is placed.
   ========================================================================= */

const send = (body) => api('security-os.php', { method: 'POST', body })
const OPEN = (o) => !['issued', 'cancelled'].includes(o.status)

function Coupon({ edition, quote, onQuote }) {
  const [code, setCode] = useState('')
  const [busy, setBusy] = useState(false)
  const [bad, setBad] = useState('')
  const apply = async (e) => {
    e.preventDefault()
    if (!code.trim()) return
    setBusy(true); setBad('')
    const r = await send({ action: 'quote', edition, coupon: code })
    setBusy(false)
    if (r.ok) { onQuote(r); setCode('') } else setBad(r.message)
  }
  if (quote?.coupon) {
    return (
      <p className="flex min-h-[48px] items-center gap-3 rounded-xl bg-emerald-50 px-4 text-[14px] font-bold text-emerald-800"><TicketPercent className="h-5 w-5 shrink-0" /><span className="min-w-0 flex-1 break-all">{quote.coupon} saves you {rupees(quote.discount_paise)}</span>
        <button type="button" aria-label="Remove coupon" onClick={() => onQuote(null)} className="grid h-10 w-10 place-items-center rounded-full hover:bg-emerald-100"><X className="h-4 w-4" /></button></p>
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
  const { user } = useOutletContext() || {}
  const [d, setD] = useState(null)
  const [problem, setProblem] = useState('')
  const [quote, setQuote] = useState(null)
  const [note, setNote] = useState('')
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')
  const [verify, setVerify] = useState(false)
  const navigate = useNavigate()
  const load = useCallback(async () => {
    setProblem('')
    const r = await send({ action: 'checkout', edition })
    if (r.ok) setD(r); else setProblem(r.message)
  }, [edition])
  useEffect(() => { setD(null); setQuote(null); load() }, [load])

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
  const step = async (body, form) => {
    const r = form ? await api('security-os.php', { method: 'POST', form }) : await send(body)
    if (!r.ok) return r.message
    setD((x) => ({ ...x, orders: r.orders, pay: r.pay }))
    return ''
  }
  const place = async (ev) => {
    ev.preventDefault()
    if (!d.phone_ok) { setVerify(true); return }
    setBusy(true); setErr('')
    const r = await send({ action: 'order', edition: e.id, note, coupon: quote?.coupon || '', ...(total == null ? {} : { total }) })
    setBusy(false)
    if (r.ok) { setD((x) => ({ ...x, orders: r.orders, pay: r.pay })); window.scrollTo?.({ top: 0 }); return }
    if (r.code === 'phone_required') { setVerify(true); return }
    if (['price_changed', 'coupon'].includes(r.code)) { setQuote(null); load() }
    setErr(r.message)
  }

  if (order) {
    return (
      <>
        {back}
        <OrderCard page o={order} pay={d.pay} onPaid={(id, file, ref) => step(null, orderPaidForm(id, file, ref))} onCancel={(id) => step({ action: 'order_cancel', id })} />
      </>
    )
  }
  return (
    <>
      {back}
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
            <div className="flex justify-between gap-4"><dt>{e.label}{e.months ? `, ${e.months === 12 ? '1 year' : e.months === 1 ? '1 month' : `${e.months} months`}` : ''}</dt><dd className="shrink-0 font-semibold text-slate-900">{priceText(e)}</dd></div>
            {quote?.discount_paise > 0 && <div className="flex justify-between gap-4 text-emerald-700"><dt>Coupon {quote.coupon}</dt><dd className="shrink-0 font-semibold">− {rupees(quote.discount_paise)}</dd></div>}
            {total != null && <div className="flex items-baseline justify-between gap-4 border-t border-slate-200 pt-4"><dt className="font-bold text-slate-900">You pay</dt><dd className="text-[28px] font-bold leading-none tracking-tight text-slate-900">{total === 0 ? 'Nothing' : rupees(total)}</dd></div>}
          </dl>
          {e.for_sale ? (
            <>
              {total != null && <div className="mt-6"><Coupon edition={e.id} quote={quote} onQuote={setQuote} /></div>}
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
