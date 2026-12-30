/* What the search of the site and of the portal finds. Everybody finds services,
 * products and public pages; account pages only after signing in, and pages of the
 * team only with the privilege for them (the server checks again when one opens). */
import { services } from '../data/services.js'
import { LEGAL } from '../data/legalDocs.js'
import { can } from '../pages/portal/access.js'

const SERVICES = services.map((s) => ({ label: s.title, to: `/services/${s.slug}`, category: 'Service', words: `${s.tagline || ''} ${s.short || ''}` }))

/* As in ITEMS of pages/Products.jsx, which carries all the pictures. */
const PRODUCTS = [
  ['Security OS', '/securityos', 'operating system kali linux security testing licence'],
  ['RedEvil', '/products?product=redevil', 'security testing browser'],
  ['Defender', '/products?product=defender', 'web application security firewall'],
  ['SOC', '/products?product=soc', 'threat monitoring security operations'],
  ['PowerLMS', '/products?product=powerlms', 'ai learning management school college courses'],
  ['HRMS', '/products?product=hrms', 'people operations attendance payroll employees'],
  ['Seagul', '/products?product=seagul', 'drone vtol'],
].map(([label, to, words]) => ({ label, to, words, category: 'Product' }))

const PAGES = [
  ['Home', '/', ''],
  ['All services', '/services', ''],
  ['All products', '/products', 'software'],
  ['About us', '/about', 'team founders company vision'],
  ['Careers', '/careers', 'jobs internship hiring openings work'],
  ['Contact us', '/contact', 'quote enquiry phone email address price cost'],
  ['How we work', '/how-we-work', 'process steps timeline'],
  ['Questions and answers', '/faqs', 'faq help'],
  ['Security OS documentation', '/securityos/documentation', 'install download update help'],
  ['Verify an employee', '/verify/employee', 'check staff id card background'],
  ['Verify a document', '/verify/document', 'check certificate offer experience letter code'],
  ['Legal and company details', '/legal', 'grievance registered office'],
].map(([label, to, words]) => ({ label, to, words, category: 'Page' }))
  .concat(LEGAL.map((d) => ({ label: d.title, to: `/${d.slug}`, words: d.what, category: 'Policy' })))

/* client: pages of customers; area: the privilege a page needs. */
const ACCOUNT = [
  { label: 'Home', to: '/portal', category: 'Security OS' },
  { label: 'Security OS: licence key, computers, editions', to: '/portal/security-os', category: 'Security OS' },
  { label: 'Projects', to: '/portal/projects', category: 'Workspace', client: true },
  { label: 'Services: request a quote', to: '/portal/services', category: 'Workspace', client: true },
  { label: 'Approvals: quotes, invoices, sign-offs', to: '/portal/approvals', category: 'Workspace' },
  { label: 'Documents & files', to: '/portal/documents', category: 'Workspace' },
  { label: 'Team', to: '/portal/team', category: 'Engagement', client: true },
  { label: 'Meetings: request a call', to: '/portal/meetings', category: 'Engagement', client: true },
  { label: 'Messages', to: '/portal/messages', category: 'Engagement' },
  { label: 'Billing & invoices', to: '/portal/billing', category: 'Operations' },
  { label: 'Analytics', to: '/portal/analytics', category: 'Operations' },
  { label: 'Support', to: '/portal/support', category: 'Help', client: true },
  { label: 'Change requests', to: '/portal/change-requests', category: 'Operations' },
  { label: 'Deliverables & milestones', to: '/portal/deliverables', category: 'Operations' },
  { label: 'Help articles', to: '/portal/knowledge', category: 'Help', client: true },
  { label: 'Account & profile settings', to: '/portal/settings', category: 'Account' },
  { label: 'All engagements (pipeline)', to: '/portal/engagements', category: 'Delivery', area: 'projects' },
  { label: 'Users: all accounts and privileges', to: '/portal/users', category: 'People', area: 'users' },
  { label: 'Licence orders and prices', to: '/portal/licence-orders', category: 'People', area: 'licences' },
  { label: 'Contact form leads', to: '/portal/contact', category: 'People', area: 'leads' },
  { label: 'Job applications', to: '/portal/applications', category: 'Hiring', area: 'hiring' },
  { label: 'Verification: employees and documents', to: '/portal/verification', category: 'Hiring', area: 'verification' },
  { label: 'Internship & job openings', to: '/portal/internships', category: 'Hiring', area: 'hiring' },
  { label: 'Site content: page media, showcase projects, reviews', to: '/portal/static-page', category: 'Website', area: 'content' },
  { label: 'Social media links', to: '/portal/social-media', category: 'Website', area: 'content' },
  { label: 'Export or import the site content', to: '/portal/cms-transfer', category: 'Website', area: 'content', superOnly: true },
  { label: 'Visitor analytics & WhatsApp settings', to: '/portal/insight', category: 'Insight', area: 'analytics' },
  { label: 'Activity log', to: '/portal/activity', category: 'Insight', area: 'activity' },
  { label: 'Security: attacks, blocked addresses, website log', to: '/portal/security', category: 'Insight', area: 'security' },
]

export const START = ['/services/website-development', '/services/cyber-security', '/securityos', '/verify/employee', '/contact']

export function itemsFor(user) {
  const signedOut = [{ label: 'Sign in', to: '/login', words: 'account portal log in', category: 'Page' }, { label: 'Create an account', to: '/signup', words: 'register sign up', category: 'Page' }]
  const mine = user
    ? ACCOUNT.filter((p) => (p.area ? can(user, p.area) && (!p.superOnly || user.role === 'super_admin') : p.client ? !can(user, 'projects') : true))
    : signedOut
  return [...SERVICES, ...PRODUCTS, ...PAGES, ...mine]
}

const plain = (t) => t.toLowerCase().replace(/[^\p{L}\p{N}]+/gu, ' ').trim()

/** Every typed word must occur; names that start with the words come first. */
export function searchSite(query, user) {
  const q = plain(query)
  if (!q) return []
  const typed = q.split(' ')
  return itemsFor(user)
    .map((item, i) => {
      const name = plain(item.label)
      const all = `${name} ${plain(item.words || '')} ${plain(item.category)}`
      if (!typed.every((w) => all.includes(w))) return null
      const rank = name.startsWith(q) ? 0 : ` ${name}`.includes(` ${q}`) ? 1 : typed.every((w) => name.includes(w)) ? 2 : 3
      return { item, rank, i }
    })
    .filter(Boolean)
    .sort((a, b) => a.rank - b.rank || a.i - b.i)
    .map((x) => x.item)
}
