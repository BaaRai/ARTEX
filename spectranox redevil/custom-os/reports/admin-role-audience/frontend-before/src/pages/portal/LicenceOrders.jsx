import { useCallback, useEffect, useMemo, useState } from 'react'
import { BadgeCheck, Copy, ImageUp, KeyRound, Link2, QrCode, ShieldCheck } from 'lucide-react'
import { api, Header, Panel, ErrorNote, Skeleton, Empty, Chips, Badge, SearchBox, useConfirm, btnPrimary, btnGhost, btnDanger, field, label, fmtDateTime, fileUrl, timeAgo } from './kit.jsx'
import { priceText, rupees } from '../../lib/securityOsEditions.js'
import { IssueLicence, LicenceServer, Licences } from './LicenceServer.jsx'
import { Coupons, Editions, Offers } from './EditionsAdmin.jsx'
import { copyText } from '../../lib/portalReturn.js'

/* =========================================================================
   LICENCE ORDERS (privilege "licences")

   People order a Security OS edition from their account; pay to the QR
   code saved below and upload a screenshot. Here the team compares it with the
   account, approves it or sends it back, and issues the licence.
   ========================================================================= */

export const ORDER_STATE = {
  requested: ['New', 'blue'], awaiting_payment: ['Waiting for payment', 'slate'], payment_reported: ['Check payment', 'amber'],
  paid: ['Issue licence', 'violet'], issued: ['Done', 'emerald'], cancelled: ['Cancelled', 'slate'],
}
const TODO = ['payment_reported', 'paid', 'requested']

/* Where buyers pay. Only a super admin can change it. */
const PAY = [['payee', 'Account holder name', 'As printed by the bank'], ['upi_id', 'UPI ID', 'name@bank'], ['bank_name', 'Bank', ''], ['account_no', 'Account number', ''], ['ifsc', 'IFSC code', 'ABCD0123456']]
function PayQr({ pay, canEdit, onSaved }) {
  const [state, setState] = useState('')
  const [ask, dialog] = useConfirm()
  const send = async (file) => {
    if (!file) return
    if (file.size > 8 * 1024 * 1024) { setState('This picture is over 8 MB.'); return }
    setState('busy')
    const form = new FormData()
    form.append('action', 'pay_qr'); form.append('qr', file)
    const r = await api('licence-orders.php', { method: 'POST', form })
    setState(r.ok ? 'Saved. Scan it once with your own phone to check it.' : r.message || 'The picture could not be saved.')
    if (r.ok) onSaved(r.pay)
  }
  const remove = async () => {
    if (!(await ask({ title: 'Remove the QR code?', body: 'Buyers will see your UPI ID or bank details instead, if they are saved.', confirmLabel: 'Remove', tone: 'danger' }))) return
    setState('busy')
    const r = await api('licence-orders.php', { method: 'POST', body: { action: 'pay_qr_remove' } })
    setState(r.ok ? '' : r.message)
    if (r.ok) onSaved(r.pay)
  }
  return (
    <div className="flex flex-wrap items-center gap-5 border-b border-slate-100 px-5 py-5">
      {dialog}
      {pay?.qr_url ? <img src={fileUrl(pay.qr_url)} alt="QR code buyers see" className="h-auto w-36 rounded-xl border border-slate-200" />
        : <span className="grid size-36 place-items-center rounded-xl bg-slate-100 text-slate-400"><QrCode className="size-12" /></span>}
      <div className="min-w-0 flex-1 basis-56">
        <p className="text-[14.5px] font-bold text-slate-900">Your payment QR code</p>
        <p className="mt-1 text-[13px] text-slate-600">{pay?.qr_url ? 'Buyers scan this one.' : pay?.upi_id ? 'Buyers now scan a code made from your UPI ID. Upload your own to use that instead.' : 'Upload the QR code from your bank or UPI app.'}</p>
        {canEdit && (
          <div className="mt-3 flex flex-wrap gap-2">
            <label className={`${pay?.qr_url ? btnGhost : btnPrimary} cursor-pointer focus-within:ring-2 focus-within:ring-blue-600/40`}><ImageUp className="size-4" />{state === 'busy' ? 'Saving…' : pay?.qr_url ? 'Change' : 'Upload QR code'}
              <input type="file" name="qr" accept="image/png,image/jpeg,image/webp" className="sr-only" disabled={state === 'busy'} onChange={(e) => { send(e.target.files[0]); e.target.value = '' }} /></label>
            {pay?.qr_url && <button type="button" className={btnDanger} onClick={remove}>Remove</button>}
          </div>
        )}
        {state && state !== 'busy' && <p role="status" className="mt-2 text-[12.5px] font-semibold text-slate-800">{state}</p>}
      </div>
    </div>
  )
}

function PayDetails({ pay, canEdit, onSaved }) {
  const [f, setF] = useState(() => Object.fromEntries(PAY.map(([k]) => [k, pay?.[k] || ''])))
  const [state, setState] = useState('')
  const [ask, dialog] = useConfirm()
  const changed = PAY.some(([k]) => f[k].trim() !== (pay?.[k] || ''))
  if (!canEdit) return <p className="px-5 py-4 text-[13.5px] text-slate-700">{pay ? `People pay to ${pay.payee}${pay.upi_id ? `, UPI ${pay.upi_id}` : ''}${pay.account_no ? `, account ending ${pay.account_no.slice(-4)}` : ''}.` : 'Not set yet.'} A super admin can change this.</p>
  const save = async (e) => {
    e.preventDefault()
    if (!(await ask({ title: 'Is every digit right?', body: `People will pay to ${[f.payee, f.upi_id, f.account_no && `account ${f.account_no}, ${f.ifsc}`].filter(Boolean).join(' · ') || 'nobody: this removes the details'}.`, confirmLabel: 'Yes, save', tone: 'primary' }))) return
    setState('busy')
    const r = await api('licence-orders.php', { method: 'POST', body: { action: 'pay', ...f } })
    setState(r.ok ? 'saved' : r.message)
    if (r.ok) onSaved(r.pay)
  }
  return (
    <form onSubmit={save} autoComplete="off" className="grid gap-4 px-5 py-5 sm:grid-cols-2">
      {dialog}
      {PAY.map(([k, name, ph]) => <label key={k}><span className={label}>{name}</span><input className={field} value={f[k]} onChange={(e) => { setF({ ...f, [k]: e.target.value }); setState('') }} placeholder={ph} inputMode={k === 'account_no' ? 'numeric' : undefined} maxLength={120} /></label>)}
      <div className="flex flex-wrap items-center gap-3 self-end">
        <button type="submit" disabled={!changed || state === 'busy'} className={btnPrimary}>{state === 'busy' ? 'Saving…' : 'Save'}</button>
        {state && state !== 'busy' && <span role="status" className={`text-[12.5px] font-semibold ${state === 'saved' ? 'text-emerald-700' : 'text-rose-700'}`}>{state === 'saved' ? 'Saved.' : state}</span>}
      </div>
    </form>
  )
}

function Order({ o, last, act, saved, own }) {
  const [open, setOpen] = useState(false)
  const [f, setF] = useState({ price: o.price_paise == null ? '' : String(o.price_paise / 100), pay_note: o.pay_note || (saved ? '' : last.note), pay_link: o.pay_link || last.link })
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')
  const [copied, setCopied] = useState(false)
  const [back, setBack] = useState(null) // the reason being written for the buyer
  const [ask, dialog] = useConfirm()
  const [name, tone] = ORDER_STATE[o.status] || [o.status, 'slate']

  const run = async (body, confirm) => {
    if (confirm && !(await ask(confirm))) return
    setBusy(true); setErr('')
    const r = await act({ id: o.id, ...body })
    setBusy(false)
    if (!r.ok) setErr(r.message || 'That did not work.')
    else setOpen(false)
  }
  const live = !['issued', 'cancelled'].includes(o.status)
  return (
    <li className="px-5 py-5">
      {dialog}
      <div className="flex flex-wrap items-start gap-x-4 gap-y-3">
        <span className="grid size-11 shrink-0 place-items-center rounded-xl bg-blue-50 text-blue-600"><ShieldCheck className="size-5" /></span>
        <div className="min-w-0 flex-1 basis-60">
          <p className="flex flex-wrap items-center gap-2 text-[14.5px] font-bold text-slate-900">{o.edition_label}<Badge tone={tone}>{name}</Badge></p>
          <p className="mt-1 break-words text-[13px] text-slate-700">{o.name || 'Deleted user'}{o.company ? `, ${o.company}` : ''}{o.email ? ` · ${o.email}` : ''}{o.phone ? ` · ${o.phone}` : ''}</p>
          <p className="mt-0.5 text-[12.5px] text-slate-500">{o.ref} · {priceText({ price_paise: o.price_paise })} · ordered {timeAgo(o.created_at)}{o.handled_by ? ` · handled by ${o.handled_by}` : ''}</p>
          {o.coupon && <p className="mt-1 text-[13px] font-semibold text-emerald-700">Coupon {o.coupon}{o.discount_paise > 0 ? `: ${rupees(o.list_paise)} less ${rupees(o.discount_paise)}` : ''}</p>}
          {o.offer && <p className="mt-1 text-[13px] font-semibold text-emerald-700">Offer {o.offer}{o.discount_paise > 0 ? `: ${rupees(o.list_paise)} less ${rupees(o.discount_paise)}` : ''}</p>}
          {o.buyer_note && <p className="mt-2 whitespace-pre-line break-words text-[13px] text-slate-700">“{o.buyer_note}”</p>}
          {o.proof_url && (
            <a href={fileUrl(o.proof_url)} target="_blank" rel="noopener noreferrer" className="mt-3 block w-fit">
              <img src={fileUrl(o.proof_url)} alt={`Payment screenshot for ${o.ref}`} loading="lazy" className="max-h-56 w-auto max-w-full rounded-xl border border-slate-200" />
              <span className="mt-1 block text-[12.5px] font-semibold text-blue-700">Open full size</span>
            </a>
          )}
          {o.pay_reference && <p className="mt-2 break-all text-[13px] font-semibold text-slate-900">Payment reference: {o.pay_reference}</p>}
          {o.team_note && <p className="mt-2 text-[13px] text-slate-600">{o.team_note}</p>}
        </div>
        {live && (
          <div className="flex w-full flex-wrap gap-2 sm:w-auto">
            {['requested', 'awaiting_payment'].includes(o.status) && <button type="button" disabled={busy} onClick={() => setOpen((v) => !v)} aria-expanded={open} className={o.status === 'requested' ? btnPrimary : btnGhost}>{o.status === 'requested' ? 'Send payment details' : 'Edit payment details'}</button>}
            {['awaiting_payment', 'payment_reported'].includes(o.status) && (
              <button type="button" disabled={busy} className={o.status === 'payment_reported' ? btnPrimary : btnGhost}
                onClick={() => run({ action: 'confirm_payment' }, { title: 'Has the money arrived?', body: `Confirm only after you have seen ${priceText({ price_paise: o.price_paise })} from ${o.name || 'this user'} in your account${o.pay_reference ? ` (reference ${o.pay_reference})` : ''}.`, confirmLabel: 'Approve', tone: 'primary' })}>Approve payment</button>
            )}
            {o.status === 'payment_reported' && back === null && <button type="button" disabled={busy} className={btnGhost} onClick={() => setBack('')}>Ask for another</button>}
            {o.status === 'paid' && !own && <button type="button" disabled={busy} className={btnPrimary} onClick={() => run({ action: 'issued' }, { title: 'Licence issued?', body: 'Confirm only after you have issued it in the Admin Center.', confirmLabel: 'It is issued', tone: 'primary' })}><BadgeCheck className="size-4" />Mark as issued</button>}
            <button type="button" disabled={busy} className={btnDanger} onClick={() => run({ action: 'cancel' }, { title: 'Cancel this order?', body: o.status === 'paid' ? 'This order is paid. Cancelling does not return the money: refund it yourself.' : 'The user sees it as cancelled.', confirmLabel: 'Cancel order' })}>Cancel</button>
          </div>
        )}
      </div>
      {o.status === 'paid' && own && <IssueLicence o={o} run={run} busy={busy} />}
      {o.status === 'paid' && !own && (
        <div className="mt-4 flex flex-wrap items-center gap-x-4 gap-y-3 rounded-xl bg-violet-50 px-4 py-3 text-[13px] text-violet-950">
          <KeyRound className="size-4 shrink-0" />
          <p className="min-w-0 flex-1 basis-60">Admin Center → Users → <b>{o.phone || o.email}</b> → “Issue a licence” → {o.edition_label}. The order closes by itself when the user next opens their Security OS page.</p>
          <button type="button" className={btnGhost} onClick={async () => { setCopied(await copyText(o.phone || o.email || '')); setTimeout(() => setCopied(false), 1600) }}><Copy className="size-4" />{copied ? 'Copied' : 'Copy number'}</button>
        </div>
      )}
      {back !== null && (
        <form className="mt-4 border-t border-slate-100 pt-4" onSubmit={(e) => { e.preventDefault(); run({ action: 'send_back', note: back }) }}>
          <label><span className={label}>What should the buyer send?</span><textarea autoFocus className={`${field} h-20`} value={back} onChange={(e) => setBack(e.target.value)} maxLength={500} placeholder="The amount is not readable. Please upload the full screenshot." /></label>
          <div className="mt-3 flex gap-2"><button type="submit" disabled={busy || !back.trim()} className={btnPrimary}>Send back</button><button type="button" className={btnGhost} onClick={() => setBack(null)}>Close</button></div>
        </form>
      )}
      {open && (
        <form className="mt-4 grid gap-4 border-t border-slate-100 pt-4 sm:grid-cols-[160px_1fr]" onSubmit={(e) => { e.preventDefault(); run({ action: 'request_payment', ...f }) }}>
          <label><span className={label}>Price (₹)</span><input className={field} inputMode="decimal" value={f.price} onChange={(e) => setF({ ...f, price: e.target.value })} placeholder="4999" /></label>
          <label className="sm:col-span-2"><span className={label}>{saved ? 'Extra note (optional)' : 'How to pay'}</span><textarea className={`${field} h-24`} value={f.pay_note} onChange={(e) => setF({ ...f, pay_note: e.target.value })} maxLength={1000} placeholder={saved ? 'Your saved UPI and bank details are shown anyway.' : 'UPI or bank details. The user sees this text.'} /></label>
          <button type="submit" disabled={busy} className={`${btnPrimary} sm:col-span-2 sm:justify-self-start`}>{busy ? 'Sending…' : 'Show to user'}</button>
        </form>
      )}
      {!open && o.status === 'awaiting_payment' && o.pay_link && <p className="mt-2 flex items-center gap-1.5 break-all text-[12.5px] text-slate-500"><Link2 className="size-3.5 shrink-0" />{o.pay_link}</p>}
      {err && <p role="alert" className="mt-3 text-[13px] font-semibold text-rose-700">{err}</p>}
      {!live && <p className="mt-1 pl-[60px] text-[12px] text-slate-500">{fmtDateTime(o.updated_at)}</p>}
    </li>
  )
}

export default function LicenceOrders() {
  const [d, setD] = useState(null)
  const [err, setErr] = useState('')
  const [tab, setTab] = useState('todo')
  const [q, setQ] = useState('')
  const load = useCallback(async () => {
    const r = await api('licence-orders.php')
    if (r.ok) { setD(r); setErr('') } else setErr(r.message)
  }, [])
  useEffect(() => { load() }, [load])
  const act = async (body) => {
    const r = await api('licence-orders.php', { method: 'POST', body })
    if (r.ok || r.status === 409) await load()
    window.dispatchEvent(new Event('sx-licence-orders'))
    return r
  }
  const orders = useMemo(() => d?.orders || [], [d])
  const groups = { todo: (o) => TODO.includes(o.status), waiting: (o) => o.status === 'awaiting_payment', done: (o) => ['issued', 'cancelled'].includes(o.status) }
  const term = q.trim().toLowerCase()
  const rows = orders.filter(groups[tab]).filter((o) => !term || `${o.ref} ${o.name} ${o.email} ${o.phone} ${o.company} ${o.pay_reference} ${o.edition_label}`.toLowerCase().includes(term))
  const n = (k) => orders.filter(groups[k]).length

  /* First on the page while buyers cannot pay; kept there after saving, so it does not jump away. */
  const [needPay, setNeedPay] = useState(false)
  useEffect(() => { if (d && !d.pay && d.editions.some((e) => e.for_sale && e.price_paise)) setNeedPay(true) }, [d])
  const paySaved = (pay) => { setD((x) => ({ ...x, pay })); load() } // waiting orders open for payment
  const payPanel = d && (
          <Panel title="Where people pay" sub={needPay ? 'Add your QR code or UPI ID. Buyers cannot pay until you do.' : 'Shown to a buyer with an unpaid order.'} className={needPay ? 'mb-6' : 'mt-6'}>
            <PayQr pay={d.pay} canEdit={d.can_edit_pay} onSaved={paySaved} />
            <PayDetails pay={d.pay} canEdit={d.can_edit_pay} onSaved={paySaved} />
          </Panel>
  )

  return (
    <>
      <Header title="Licence orders" sub="Security OS editions people have asked to buy." />
      <ErrorNote onRetry={load}>{err}</ErrorNote>
      {!d ? !err && <Skeleton rows={4} /> : (
        <>
          {!d.enabled && !d.server && <p className="mb-5 rounded-xl bg-amber-50 px-4 py-3 text-[13px] text-amber-900">Licences are not connected on this server yet, so nobody can order.</p>}
          {needPay && payPanel}
          <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
            <Chips value={tab} onChange={setTab} items={[{ key: 'todo', label: 'To do', count: n('todo') }, { key: 'waiting', label: 'Waiting for payment', count: n('waiting') }, { key: 'done', label: 'Finished', count: n('done') }]} />
            <SearchBox value={q} onChange={setQ} placeholder="Search orders" />
          </div>
          <Panel>
            {rows.length ? <ul className="divide-y divide-slate-100">{rows.map((o) => <Order key={`${o.id}-${o.status}`} o={o} act={act} saved={!!d.pay} own={d.own_server} last={{ note: d.last_pay_note, link: '' }} />)}</ul>
              : <Empty icon={<ShieldCheck className="size-5" />} title={term ? 'No order matches' : tab === 'todo' ? 'Nothing to do' : 'No orders here'} sub={tab === 'todo' && !term ? 'New orders and reported payments appear here.' : ''} />}
          </Panel>
          <Editions editions={d.editions} keysOn={d.enabled && d.own_server} onSaved={(editions) => setD((x) => ({ ...x, editions }))} />
          <Coupons coupons={d.coupons} editions={d.editions} onSaved={(coupons) => setD((x) => ({ ...x, coupons }))} />
          {d.offers && <Offers offers={d.offers} editions={d.editions} onSaved={(offers) => setD((x) => ({ ...x, offers }))} />}
          {d.enabled && d.own_server && <Licences editions={d.editions} version={orders.filter((o) => o.status === 'issued').length} />}
          {d.server && <LicenceServer server={d.server} onSaved={(r) => setD((x) => ({ ...x, server: r.server, enabled: r.enabled, editions: r.editions }))} />}
          {!needPay && payPanel}
        </>
      )}
    </>
  )
}
