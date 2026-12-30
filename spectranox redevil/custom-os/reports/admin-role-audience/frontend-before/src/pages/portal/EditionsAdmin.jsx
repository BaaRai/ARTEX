import { useState } from 'react'
import { BadgePercent, ChevronDown, FileUp, TicketPercent } from 'lucide-react'
import { api, Panel, Empty, Badge, useConfirm, btnPrimary, btnGhost, btnDanger, field, label, fmtDate } from './kit.jsx'
import { LINE_ICON, offerUntil, perText, priceText, rupees } from '../../lib/securityOsEditions.js'

/* Prices, limits, features and coupons of the Security OS editions.
   The limits are written into each licence and applied by the OS itself. */

const post = (body) => api('licence-orders.php', { method: 'POST', body })
const Box = ({ name, children, hint, className = '' }) => <label className={`block min-w-0 ${className}`}><span className={label}>{name}</span>{children}{hint && <span className="mt-1.5 block text-[12.5px] text-slate-600">{hint}</span>}</label>
const Check = ({ on, set, children }) => <label className="flex min-h-[40px] cursor-pointer items-center gap-3 text-[13.5px] font-semibold text-slate-800"><input type="checkbox" checked={on} onChange={(e) => set(e.target.checked)} className="size-4 shrink-0 rounded border-slate-300 text-blue-600" />{children}</label>
const SIZES = [1.5, 2, 4, 8, 16, 24, 32, 48, 72, 92]

function start(e) {
  const p = e.plan || {}
  return { price: e.price_paise == null ? '' : String(e.price_paise / 100), for_sale: e.for_sale, months: String(p.months ?? 0), max_devices: String(p.max_devices ?? ''), model_b: String(p.model_b ?? ''),
    tokens_m: String(p.tokens_m ?? 0), scan: p.scan || 'any', sites: String(p.sites || 10), targets: (p.targets || []).join('\n'), extras: e.extras.join('\n') }
}

function EditionForm({ e, keysOn, onSaved }) {
  const [f, setF] = useState(() => start(e))
  const [apply, setApply] = useState(false)
  const [state, setState] = useState('')
  const [bad, setBad] = useState(false)
  const put = (k) => (ev) => { setF({ ...f, [k]: ev.target.value }); setState('') }
  const covers = SIZES.find((s) => s >= Number(f.model_b))
  const save = async (ev) => {
    ev.preventDefault(); setState('busy')
    const body = { action: 'edition', edition: e.id, ...f, apply }
    if (f.scan !== 'own') delete body.sites
    if (f.scan !== 'listed') delete body.targets
    const r = await post(body)
    setBad(!r.ok || !!r.warning)
    setState(r.ok ? r.warning || (r.changed ? `Saved. ${r.changed} ${r.changed === 1 ? 'licence' : 'licences'} changed too.` : 'Saved.') : r.message)
    if (r.ok) onSaved(r.editions)
  }
  return (
    <form onSubmit={save} className="grid gap-x-5 gap-y-5 border-t border-slate-100 px-5 py-6 sm:grid-cols-2 lg:grid-cols-3">
      {!e.free && <Box name="Price (₹)" hint="Empty shows “Price on request”."><input className={field} inputMode="decimal" value={f.price} onChange={put('price')} placeholder="7499" /></Box>}
      {!e.free && <Box name="Licence lasts"><select className={field} value={f.months} onChange={put('months')}>{[...new Set(['1', '3', '6', '12', '24', '36', '0', f.months])].map((m) => <option key={m} value={m}>{m === '0' ? 'No end date' : m === '12' ? '1 year' : m === '1' ? '1 month' : Number(m) % 12 ? `${m} months` : `${m / 12} years`}</option>)}</select></Box>}
      <Box name="Computers"><input className={field} inputMode="numeric" value={f.max_devices} onChange={put('max_devices')} /></Box>
      <Box name="On-device AI, up to (B)" hint={covers && covers !== Number(f.model_b) ? `Security OS has no ${f.model_b}B size. People can use up to ${covers}B.` : ''}><input className={field} inputMode="decimal" value={f.model_b} onChange={put('model_b')} /></Box>
      <Box name="Online AI, million tokens a month" hint={Number(f.tokens_m) > 0 ? 'Unused tokens do not carry over. If you also change licences already given out, theirs change from next month.' : '0 means on the computer only.'}><input className={field} inputMode="decimal" value={f.tokens_m} onChange={put('tokens_m')} /></Box>
      <Box name="May scan"><select className={field} value={f.scan} onChange={put('scan')}><option value="listed">Only the targets I list</option><option value="own">Their own websites</option><option value="any">Any target, no limit</option></select></Box>
      {f.scan === 'own' && <Box name="Websites a month"><input className={field} inputMode="numeric" value={f.sites} onChange={put('sites')} /></Box>}
      {f.scan === 'listed' && <Box name="Allowed targets" hint="One on each line. The user’s own local network stays allowed." className="sm:col-span-2 lg:col-span-3"><textarea className={`${field} h-36 font-mono`} value={f.targets} onChange={put('targets')} spellCheck={false} /></Box>}
      <Box name="More features" hint="One on each line, at most 12. Shown under the limits above. These are words only: nothing switches on by itself." className="sm:col-span-2 lg:col-span-3"><textarea className={`${field} h-28`} value={f.extras} onChange={put('extras')} placeholder="Priority support" /></Box>
      <div className="flex flex-wrap items-center gap-x-6 gap-y-3 sm:col-span-2 lg:col-span-3">
        {!e.free && <Check on={f.for_sale} set={(v) => { setF({ ...f, for_sale: v }); setState('') }}>For sale</Check>}
        {keysOn && <Check on={apply} set={setApply}>Also change AI and scan limits of licences already given out</Check>}
        <button type="submit" disabled={state === 'busy'} className={btnPrimary}>{state === 'busy' ? 'Saving…' : 'Save'}</button>
        {state && state !== 'busy' && <span role="status" className={`text-[13px] font-semibold ${bad ? 'text-rose-700' : 'text-emerald-700'}`}>{state}</span>}
      </div>
    </form>
  )
}

export function Editions({ editions, keysOn, onSaved }) {
  const [open, setOpen] = useState('')
  return (
    <Panel title="Editions and prices" sub="What people see and get. Changes count for new licences." className="mt-6">
      <ul className="divide-y divide-slate-100">
        {editions.map((e) => (
          <li key={e.id}>
            <button type="button" aria-expanded={open === e.id} onClick={() => setOpen(open === e.id ? '' : e.id)} className="flex w-full items-start gap-4 px-5 py-5 text-left">
              <span className="min-w-0 flex-1">
                <span className="flex flex-wrap items-baseline gap-x-3 gap-y-1"><b className="text-[15.5px] text-slate-900">{e.label}</b><span className="text-[14px] font-semibold text-slate-700">{priceText(e)} {perText(e)}</span>{!e.free && !e.for_sale && <Badge tone="slate">Not for sale</Badge>}</span>
                <span className="mt-2 flex flex-wrap gap-x-5 gap-y-1.5 text-[13px] text-slate-600">{e.lines.map((l) => { const I = LINE_ICON[l.kind] || LINE_ICON.more; return <span key={l.text} className="inline-flex items-center gap-1.5"><I className="size-3.5 shrink-0 text-blue-600" />{l.text}</span> })}</span>
              </span>
              <span className="flex min-h-[28px] shrink-0 items-center gap-1 text-[13.5px] font-bold text-blue-700">{open === e.id ? 'Close' : 'Edit'}<ChevronDown className={`size-4 transition-transform ${open === e.id ? 'rotate-180' : ''}`} /></span>
            </button>
            {open === e.id && <EditionForm e={e} keysOn={keysOn} onSaved={onSaved} />}
          </li>
        ))}
      </ul>
    </Panel>
  )
}

const EMPTY = { code: '', kind: 'percent', value: '', edition: '', max_uses: '', valid_until: '', once_each: true }
export function Coupons({ coupons, editions, onSaved }) {
  const [add, setAdd] = useState(false)
  const [f, setF] = useState(EMPTY)
  const [err, setErr] = useState('')
  const [busy, setBusy] = useState(false)
  const [ask, dialog] = useConfirm()
  const paid = editions.filter((e) => !e.free)
  const go = async (body) => {
    setBusy(true); setErr('')
    const r = await post(body)
    setBusy(false)
    if (r.ok) onSaved(r.coupons); else setErr(r.message)
    return r.ok
  }
  const put = (k) => (ev) => { setF({ ...f, [k]: ev.target.value }); setErr('') }
  return (
    <Panel title="Coupon codes" sub="People type a code on the payment page." className="mt-6" action={<button type="button" className={add ? btnGhost : btnPrimary} aria-expanded={add} onClick={() => { setAdd((v) => !v); setErr('') }}>{add ? 'Close' : 'New coupon'}</button>}>
      {dialog}
      {add && (
        <form className="grid gap-5 border-b border-slate-100 px-5 py-6 sm:grid-cols-2 lg:grid-cols-3" onSubmit={async (e) => { e.preventDefault(); if (await go({ action: 'coupon', ...f })) { setF(EMPTY); setAdd(false) } }}>
          <Box name="Code"><input className={`${field} uppercase placeholder:normal-case`} value={f.code} onChange={put('code')} placeholder="WELCOME10" maxLength={30} autoComplete="off" spellCheck={false} required /></Box>
          <Box name="Discount"><span className="flex gap-2"><input className={`${field} min-w-0`} inputMode="decimal" value={f.value} onChange={put('value')} placeholder="10" required /><select aria-label="Discount in" className={`${field} !w-28`} value={f.kind} onChange={put('kind')}><option value="percent">%</option><option value="amount">₹</option></select></span></Box>
          <Box name="Edition"><select className={field} value={f.edition} onChange={put('edition')}><option value="">All paid editions</option>{paid.map((e) => <option key={e.id} value={e.id}>{e.label}</option>)}</select></Box>
          <Box name="Uses in total"><input className={field} inputMode="numeric" value={f.max_uses} onChange={put('max_uses')} placeholder="No limit" /></Box>
          <Box name="Last day"><input type="date" className={field} value={f.valid_until} onChange={put('valid_until')} /></Box>
          <div className="flex items-end"><Check on={f.once_each} set={(v) => setF({ ...f, once_each: v })}>Once for each person</Check></div>
          <div className="sm:col-span-2 lg:col-span-3"><button type="submit" disabled={busy} className={btnPrimary}>{busy ? 'Saving…' : 'Create coupon'}</button></div>
        </form>
      )}
      {err && <p role="alert" className="px-5 pt-4 text-[13px] font-semibold text-rose-700">{err}</p>}
      {coupons.length ? (
        <ul className="divide-y divide-slate-100">
          {coupons.map((c) => (
            <li key={c.code} className="flex flex-wrap items-center gap-x-4 gap-y-3 px-5 py-4">
              <div className="min-w-0 flex-1 basis-60">
                <p className="flex flex-wrap items-center gap-2 break-all text-[15px] font-bold text-slate-900">{c.code}<Badge tone={!c.active || c.ended ? 'slate' : 'emerald'}>{!c.active ? 'Off' : c.ended ? 'Ended' : 'On'}</Badge></p>
                <p className="mt-1 text-[13px] text-slate-600">{c.kind === 'percent' ? `${c.value}%` : rupees(c.value * 100)} off · {c.edition ? editions.find((e) => e.id === c.edition)?.label : 'all paid editions'} · used {c.uses}{c.max_uses ? ` of ${c.max_uses}` : ''}{c.valid_until ? ` · until ${fmtDate(c.valid_until)}` : ''}{c.once_each ? ' · once for each person' : ''}</p>
              </div>
              <button type="button" disabled={busy} className={btnGhost} onClick={() => go({ action: 'coupon_switch', code: c.code, on: !c.active })}>{c.active ? 'Switch off' : 'Switch on'}</button>
              {c.uses === 0 && <button type="button" disabled={busy} className={btnDanger} onClick={async () => { if (await ask({ title: `Delete ${c.code}?`, body: 'Nobody can use it any more.', confirmLabel: 'Delete' })) go({ action: 'coupon_remove', code: c.code }) }}>Delete</button>}
            </li>
          ))}
        </ul>
      ) : !add && <Empty icon={<TicketPercent className="size-5" />} title="No coupons yet" sub="Create one to give people a discount." />}
    </Panel>
  )
}

/* Offers: a lower price for some days, for everyone or for one person. They are made in the
   Admin Center; a website that is its own licence server gets them from the Admin Center's
   file, which replaces everything shown here. Server side: le_offers_import(). */
const OFFER_STATE = { active: ['Running', 'emerald'], scheduled: ['Starts later', 'blue'], ended: ['Ended', 'slate'] }
export function Offers({ offers, editions, onSaved }) {
  const [state, setState] = useState('')
  const [bad, setBad] = useState(false)
  const upload = async (file) => {
    if (!file) return
    if (file.size > 2 * 1024 * 1024) { setBad(true); setState('This file is too large to be the offers file.'); return }
    setState('busy')
    const form = new FormData()
    form.append('action', 'offers_import'); form.append('file', file)
    const r = await api('licence-orders.php', { method: 'POST', form })
    setBad(!r.ok)
    setState(r.ok ? (r.count ? `Saved. ${r.count} ${r.count === 1 ? 'offer is' : 'offers are'} on the website now.` : 'Saved. No offer is running now.') : r.message || 'The file could not be read.')
    if (r.ok) onSaved(r.offers)
  }
  const ed = (id) => editions.find((e) => e.id === id)
  return (
    <Panel title="Offers" sub="A lower price for some days." className="mt-6"
      action={<label className={`${btnPrimary} cursor-pointer focus-within:ring-2 focus-within:ring-blue-600/40`}><FileUp className="size-4" />{state === 'busy' ? 'Reading…' : 'Upload offers file'}
        <input type="file" name="offers" accept=".json,application/json" className="sr-only" disabled={state === 'busy'} onChange={(e) => { upload(e.target.files[0]); e.target.value = '' }} /></label>}>
      <p className="border-b border-slate-100 px-5 py-4 text-[13px] text-slate-600">In the Admin Center open <b>Offers</b> and press <b>File for the website</b>. Upload that file again after every change there: it replaces the list below.</p>
      {state && state !== 'busy' && <p role={bad ? 'alert' : 'status'} className={`px-5 pt-4 text-[13px] font-semibold ${bad ? 'text-rose-700' : 'text-emerald-700'}`}>{state}</p>}
      {offers.length ? (
        <ul className="divide-y divide-slate-100">
          {offers.map((o) => {
            const [name, tone] = OFFER_STATE[o.state] || [o.state, 'slate']
            const e = ed(o.edition)
            const lower = e?.price_paise != null && o.price_paise < e.price_paise
            return (
              <li key={o.id} className="px-5 py-4">
                <p className="flex flex-wrap items-center gap-2 break-words text-[15px] font-bold text-slate-900">{o.label}<Badge tone={tone}>{name}</Badge>{o.state === 'active' && !lower && <Badge tone="amber">Not shown: not lower than the price</Badge>}{o.scope === 'user' && !o.computers && !o.licences && <Badge tone="amber">Reaches nobody yet: this person has no licence or computer</Badge>}</p>
                <p className="mt-1 text-[13px] text-slate-600">{e?.label || o.edition} · {rupees(o.price_paise)}{e?.price_paise != null ? ` instead of ${rupees(e.price_paise)}` : ''}{o.starts ? ` · from ${fmtDate(o.starts)}` : ''}{o.ends ? ` · ${offerUntil(o)}` : ' · no last day'} · {o.scope === 'user' ? `for one person (${o.computers} ${o.computers === 1 ? 'computer' : 'computers'}, ${o.licences} ${o.licences === 1 ? 'licence' : 'licences'})` : 'for everyone'}</p>
              </li>
            )
          })}
        </ul>
      ) : <Empty icon={<BadgePercent className="size-5" />} title="No offers on the website" sub="Upload the offers file to show a lower price for some days." />}
    </Panel>
  )
}
