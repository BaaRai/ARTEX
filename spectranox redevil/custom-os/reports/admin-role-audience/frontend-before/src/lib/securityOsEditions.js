/* How a Security OS edition is described, on the public page and in the
   account. Names, limits, features and prices come from the server. */
import { BrainCircuit, Check, Cloud, CloudOff, Laptop, Target } from 'lucide-react'

export const rupees = (paise) => {
  const whole = paise % 100 === 0
  return new Intl.NumberFormat('en-IN', { style: 'currency', currency: 'INR', minimumFractionDigits: whole ? 0 : 2, maximumFractionDigits: 2 }).format(paise / 100)
}
export const priceText = (e) => (e.free ? 'Free' : e.price_paise == null ? 'Price on request' : rupees(e.price_paise))
/* "a year", said beside a price. */
export const perText = (e) => (e.free || e.price_paise == null || !e.months ? '' : e.months === 12 ? 'a year' : e.months === 1 ? 'a month' : `for ${e.months} months`)
export const LINE_ICON = { computers: Laptop, model: BrainCircuit, online: Cloud, offline: CloudOff, scan: Target, more: Check }

/* One credit of a licence is 1,000 tokens of online AI. */
export const tokensText = (credits) => {
  const n = Number(credits || 0) * 1000
  return n >= 1e6 ? `${+(n / 1e6).toFixed(2)}M` : n >= 1000 ? `${Math.round(n / 1000)}K` : '0'
}

/* What is left, and of how much when the licence is refilled every month. */
export const tokensLeft = (l) => (l.credits_monthly > 0 ? [`${tokensText(l.credits)} of ${tokensText(l.credits_monthly)}`, 'online AI tokens this month'] : [l.credits ? tokensText(l.credits) : 'None', 'online AI tokens'])

/* The payment page of an edition. With an offer the address ends in "?offer=<id>", as the link
   from Security OS does: the server checks the offer and decides the price. */
export const OFFER_ID = /^[a-z0-9-]{1,32}$/
export const buyPath = (id, offer) => `/portal/security-os/buy/${id}${offer && OFFER_ID.test(offer) ? `?offer=${offer}` : ''}`

/* An offer is a lower price for some days: { id, label, price_paise, ends?, scope }.
   Only one that really is lower than the normal price is shown. */
export const offerOf = (e) => (e && !e.free && e.offer && e.price_paise != null && e.offer.price_paise < e.price_paise ? e.offer : null)
/* "until 5 January", or '' for an offer without a last day. */
export const offerUntil = (o) => {
  const m = /^(\d{4})-(\d\d)-(\d\d)$/.exec(o?.ends || '')
  return m ? `until ${new Date(Date.UTC(+m[1], +m[2] - 1, +m[3])).toLocaleDateString('en-IN', { day: 'numeric', month: 'long', timeZone: 'UTC' })}` : ''
}
