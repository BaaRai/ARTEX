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

export const buyPath = (id) => `/portal/security-os/buy/${id}`
