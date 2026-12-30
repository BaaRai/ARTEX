/* Everyone who signs in is a user. What else they can open follows from their
   privileges (api/_privileges.php decides; this only hides what would be
   refused). One list for the menu, the routes and the privilege editor. */
export const AREAS = [
  { key: 'projects', label: 'Projects & billing', what: 'Every project, quote, invoice, file and message' },
  { key: 'users', label: 'Users', what: 'Add, edit, sign out and disable ordinary users' },
  { key: 'licences', label: 'Licence orders', what: 'Security OS prices, payments and orders' },
  { key: 'leads', label: 'Contact leads', what: 'Enquiries from the website' },
  { key: 'hiring', label: 'Hiring', what: 'Openings, job applications and résumés' },
  { key: 'content', label: 'Website content', what: 'Pictures, reviews, showcase projects, social links' },
  { key: 'analytics', label: 'Visitor analytics', what: 'Visits and WhatsApp settings' },
  { key: 'activity', label: 'Activity log', what: 'Who did what, and when' },
  { key: 'security', label: 'Security', what: 'Attacks, blocked addresses, website log and protection' },
  { key: 'verification', label: 'Verification', what: 'Employees and documents that companies can check' },
]

export const privilegesOf = (u) => {
  if (!u) return []
  if (Array.isArray(u.privileges)) return u.privileges
  return ['admin', 'super_admin'].includes(u.role) ? AREAS.map((a) => a.key) : []
}
export const can = (u, area) => privilegesOf(u).includes(area)
export const isTeam = (u) => !!u && (['admin', 'super_admin'].includes(u.role) || privilegesOf(u).length > 0)

/* Panel pages by area. superOnly: also needs the super admin role. */
export const MANAGE = [
  { group: 'People & sales', items: [
    { to: '/portal/users', icon: 'users', label: 'Users', area: 'users' },
    { to: '/portal/licence-orders', icon: 'shield', label: 'Licence orders', area: 'licences', tone: 'amber' },
    { to: '/portal/contact', icon: 'mail', label: 'Contact leads', area: 'leads' },
  ] },
  { group: 'Hiring', items: [
    { to: '/portal/applications', icon: 'file', label: 'Job applications', area: 'hiring' },
    { to: '/portal/internships', icon: 'briefcase', label: 'Openings', area: 'hiring' },
    { to: '/portal/verification', icon: 'shield', label: 'Verification', area: 'verification' },
  ] },
  { group: 'Website', items: [
    { to: '/portal/static-page', icon: 'image', label: 'Site content (CMS)', area: 'content' },
    { to: '/portal/social-media', icon: 'share', label: 'Social links', area: 'content' },
    { to: '/portal/cms-transfer', icon: 'upload', label: 'Export / import', area: 'content', superOnly: true },
  ] },
  { group: 'Insight', items: [
    { to: '/portal/security', icon: 'shield', label: 'Security', area: 'security' },
    { to: '/portal/insight', icon: 'eye', label: 'Visitor analytics', area: 'analytics' },
    { to: '/portal/activity', icon: 'shield', label: 'Activity log', area: 'activity' },
  ] },
]
export const manageItems = (u) => MANAGE.flatMap((g) => g.items).filter((i) => can(u, i.area) && (!i.superOnly || u?.role === 'super_admin'))
