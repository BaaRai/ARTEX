import { Component, useState, useMemo, useEffect, useLayoutEffect, useRef } from 'react'
import '@fontsource-variable/dm-sans/wght.css'
import './portal/portal.css'
import { Routes, Route, Link, NavLink, Navigate, Outlet, useLocation, useNavigate, useOutletContext, useParams } from 'react-router-dom'

/* Service artwork, shared with the public services grid on the homepage so
   the portal cards read as the same catalogue rather than a second one. */
import portalHero from '../assets/spectranox-technologies-website-development-code-on-monitors-photo.jpg'
import Seo from '../components/Seo.jsx'
import { motion, AnimatePresence } from 'framer-motion'
import { useToast } from '../components/Toast.jsx'
import PageMediaManager from './portal/PageMediaManager.jsx'
import ProjectLifecycle from './portal/ProjectLifecycle.jsx'
import ContactGate from './portal/ContactGate.jsx'
import CmsTransfer from './portal/CmsTransfer.jsx'
import AdminProjects from './portal/AdminProjects.jsx'
import AnalyticsDashboard from './portal/AnalyticsDashboard.jsx'
import SocialLinksManager from './portal/SocialLinksManager.jsx'
import VerificationAdmin from './portal/VerificationAdmin.jsx'
import SiteSearch from '../components/SiteSearch.jsx'
import { searchSite } from '../lib/siteSearch.js'
import ActivityLog from './portal/ActivityLog.jsx'
import SecurityOps from './portal/SecurityOps.jsx'
import TwoStep from './portal/TwoStep.jsx'
import UsersManager from './portal/UsersManager.jsx'
import { SERVICES } from '../data/serviceCards.js'
import layers from '../assets/servicespage/spectranox-technologies-services-glass-layers.webp'
import ThemeSwitch from '../components/ThemeSwitch.jsx'
import SecurityOsPage from './portal/SecurityOsPage.jsx'
import BuyPage from './portal/BuyPage.jsx'
import RemotePage from './portal/RemotePage.jsx'
import { SecurityHero, SecurityWays, StartProject } from './portal/SecurityHome.jsx'
import LicenceOrders from './portal/LicenceOrders.jsx'
import { MANAGE, can, isTeam, manageItems } from './portal/access.js'
import ProfileFace from '../components/ProfileFace.jsx'
import ConfirmYou, { ConnectedLaptops, LAPTOP_PAGES, LaptopAccount } from './portal/ConfirmYou.jsx'
import { rememberReturn, useSecurityOsEnabled } from '../lib/portalReturn.js'
import {
  AreaTiles, ClientDashboard, StaffDashboard, ProjectsPage, ApprovalsPage, BillingPage, ChangeRequestsPage, DocumentsPage,
  DeliverablesPage, ProjectAnalyticsPage, MeetingsPage, SupportPage, TeamPage, KnowledgePage,
} from './portal/Workspace.jsx'
import { isStaffUser, invalidateEngagements, useEngagements, Panel, DataList, SearchBox, Skeleton, ErrorNote, Chips, useConfirm, btnPrimary, btnGhost } from './portal/kit.jsx'
import { clearCurrentUser, getCachedUser, setCurrentUser, useCurrentUser, fetchCurrentUser, getSessionId, leavePortal, needsPhone, installSessionGuard } from '../auth/currentUser.js'
import { apiAsset } from '../lib/apiAsset.js'
import { saveProfilePicture } from '../lib/profilePicture.js'

/* =========================================================================
   SPECTRANOX CLIENT PORTAL
   Self-contained dashboard application. Mounted at /portal with nested
   routes for every module. Dark theme, glass surfaces, brand gradient.
   ========================================================================= */

installSessionGuard()

/* ----------------------------- Tokens (inline) -------------------------- */
/* Every authenticated call carries the session token in a header rather than
   the query string: query strings land in access logs, browser history and
   Referer headers, and this token is a bearer credential. */
function authHeaders() {
  const token = localStorage.getItem('session_id') || ''
  return token ? { 'X-Session-Id': token } : {}
}

const T = {
  bgApp: 'var(--pt-bgApp)',
  bgS1: 'var(--pt-bgS1)',
  bgS2: 'var(--pt-bgS2)',
  bgS3: 'var(--pt-bgS3)',
  border: 'var(--pt-border)',
  borderSubtle: 'var(--pt-borderSubtle)',
  glass50: 'var(--pt-glass50)',
  glass100: 'var(--pt-glass100)',
  brandGrad: '#215df6',
  brandGradSoft: 'var(--pt-brandGradSoft)',
}

/* ----------------------------- Icon set --------------------------------- */
const Icon = ({ n, className = 'h-5 w-5' }) => {
  const P = {
    dashboard: <><rect x="3" y="3" width="7" height="9" rx="1.5" /><rect x="14" y="3" width="7" height="5" rx="1.5" /><rect x="14" y="12" width="7" height="9" rx="1.5" /><rect x="3" y="16" width="7" height="5" rx="1.5" /></>,
    home: <><path d="M3 10.5L12 3l9 7.5" /><path d="M5 9.5V20a1 1 0 001 1h12a1 1 0 001-1V9.5" /><path d="M9.5 21v-6h5v6" /></>,
    image: <><rect x="3" y="4" width="18" height="16" rx="2" /><circle cx="8.5" cy="9.5" r="1.8" /><path d="M21 16l-5-5-5 5-2-2-6 6" /></>,
    video: <><rect x="2" y="5" width="14" height="14" rx="2.5" /><path d="M16 10l6-3.5v11L16 14z" /></>,
    trash: <><path d="M4 7h16" /><path d="M10 11v6M14 11v6" /><path d="M6 7l1 13a1 1 0 001 1h8a1 1 0 001-1l1-13" /><path d="M9 7V4h6v3" /></>,
    refresh: <><path d="M21 12a9 9 0 11-2.64-6.36" /><path d="M21 3v6h-6" /></>,
    folder: <path d="M3 7a2 2 0 012-2h4l2 2h8a2 2 0 012 2v9a2 2 0 01-2 2H5a2 2 0 01-2-2z" />,
    grid: <><rect x="3" y="3" width="8" height="8" rx="1.5" /><rect x="13" y="3" width="8" height="8" rx="1.5" /><rect x="3" y="13" width="8" height="8" rx="1.5" /><rect x="13" y="13" width="8" height="8" rx="1.5" /></>,
    check2: <><circle cx="12" cy="12" r="9" /><path d="M8 12l3 3 5-6" /></>,
    file: <><path d="M14 2H6a2 2 0 00-2 2v16a2 2 0 002 2h12a2 2 0 002-2V8z" /><path d="M14 2v6h6M9 14h6M9 18h4" /></>,
    users: <><circle cx="9" cy="8" r="3.5" /><path d="M2 21v-1a5 5 0 015-5h4a5 5 0 015 5v1" /><circle cx="17" cy="9" r="2.5" /><path d="M22 21v-1a4 4 0 00-3-3.87" /></>,
    cal: <><rect x="3" y="5" width="18" height="16" rx="2" /><path d="M3 9h18M8 3v4M16 3v4" /></>,
    chat: <path d="M21 15a2 2 0 01-2 2H7l-4 4V5a2 2 0 012-2h14a2 2 0 012 2z" />,
    money: <><circle cx="12" cy="12" r="9" /><path d="M15 9.5a2.5 2.5 0 00-2.5-1.5h-1A2.5 2.5 0 0010 13a2.5 2.5 0 002.5 1.5h.5A2.5 2.5 0 0114 19a2.5 2.5 0 01-2.5 1.5h-1A2.5 2.5 0 018 17M12 6v2M12 16v2" /></>,
    chart: <path d="M3 21h18M5 21V10M11 21V4M17 21v-7" />,
    cap: <><path d="M2 9.5L12 5l10 4.5L12 14 2 9.5z" /><path d="M6 11.5V16c0 1.4 2.7 3 6 3s6-1.6 6-3v-4.5" /><path d="M22 9.5V15" /></>,
    ticket: <><path d="M3 9a2 2 0 012-2h14a2 2 0 012 2v3a2 2 0 00-2 2 2 2 0 002 2v3a2 2 0 01-2 2H5a2 2 0 01-2-2v-3a2 2 0 002-2 2 2 0 00-2-2z" /><path d="M12 7v10" /></>,
    download: <><path d="M12 3v12M7 10l5 5 5-5" /><path d="M5 21h14" /></>,
    book: <><path d="M4 4h12a4 4 0 014 4v12H8a4 4 0 01-4-4z" /><path d="M4 4v12a4 4 0 014 4h12" /></>,
    gear: <><circle cx="12" cy="12" r="3" /><path d="M19.4 15a1.65 1.65 0 00.33 1.82l.06.06a2 2 0 11-2.83 2.83l-.06-.06a1.65 1.65 0 00-1.82-.33 1.65 1.65 0 00-1 1.51V21a2 2 0 11-4 0v-.09a1.65 1.65 0 00-1-1.51 1.65 1.65 0 00-1.82.33l-.06.06A2 2 0 113.4 16.96l.06-.06A1.65 1.65 0 003.79 15a1.65 1.65 0 00-1.51-1H2a2 2 0 110-4h.09a1.65 1.65 0 001.51-1 1.65 1.65 0 00-.33-1.82l-.06-.06a2 2 0 112.83-2.83l.06.06A1.65 1.65 0 009 4.21a1.65 1.65 0 001-1.51V2a2 2 0 114 0v.09a1.65 1.65 0 001 1.51 1.65 1.65 0 001.82-.33l.06-.06a2 2 0 112.83 2.83l-.06.06A1.65 1.65 0 0019.79 9a1.65 1.65 0 001.51 1H22a2 2 0 110 4h-.09a1.65 1.65 0 00-1.51 1z" /></>,
    bell: <path d="M6 19V11a6 6 0 0112 0v8M3 19h18M10 22h4" />,
    search: <><circle cx="11" cy="11" r="7" /><path d="M21 21l-4-4" /></>,
    plus: <path d="M12 5v14M5 12h14" />,
    arrow: <path d="M5 12h14M13 5l7 7-7 7" />,
    arrowUp: <path d="M12 19V5M5 12l7-7 7 7" />,
    arrowDown: <path d="M12 5v14M5 12l7 7 7-7" />,
    chevR: <path d="M9 6l6 6-6 6" />,
    chevL: <path d="M15 6l-6 6 6 6" />,
    chevD: <path d="M6 9l6 6 6-6" />,
    menu: <path d="M3 6h18M3 12h18M3 18h18" />,
    close: <path d="M6 6l12 12M6 18L18 6" />,
    dot: <circle cx="12" cy="12" r="3" />,
    star: <path d="M12 3l2.9 6.1 6.6.6-5 4.6 1.5 6.6L12 17.6 6 20.5l1.5-6.6-5-4.6 6.6-.6L12 3z" />,
    spark: <path d="M12 3l1.7 5.3L19 10l-5.3 1.7L12 17l-1.7-5.3L5 10l5.3-1.7L12 3z" />,
    shield: <path d="M12 3l8 3v6c0 5-3.5 8.5-8 9-4.5-.5-8-4-8-9V6l8-3z" />,
    bolt: <path d="M13 2L4 14h7l-1 8 9-12h-7l1-8z" />,
    play: <path d="M6 4l14 8-14 8V4z" />,
    pin: <><path d="M12 21v-7" /><path d="M8 14h8l-1-4 2-3-2-4H9L7 7l2 3z" /></>,
    upload: <><path d="M12 21V9M7 14l5-5 5 5" /><path d="M5 3h14" /></>,
    eye: <><path d="M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12z" /><circle cx="12" cy="12" r="3" /></>,
    pen: <path d="M12 19l7-7 3 3-7 7-3-3zM18 13l-7.5-1.5L2 2l3.5 14.5L13 18l5-5z" />,
    mail: <><rect x="3" y="5" width="18" height="14" rx="2" /><path d="M3 7l9 6 9-6" /></>,
    external: <><path d="M14 4h6v6" /><path d="M20 4l-8 8" /><path d="M18 13v6a1 1 0 01-1 1H5a1 1 0 01-1-1V7a1 1 0 011-1h6" /></>,
    share: <><circle cx="18" cy="5" r="3" /><circle cx="6" cy="12" r="3" /><circle cx="18" cy="19" r="3" /><path d="m8.6 13.5 6.8 4M15.4 6.5l-6.8 4" /></>,
    logo: <path d="M3 12l5-9 5 9-5 9zM13 12l5-9 4 9-4 9z" />,
    briefcase: <><rect x="2" y="7" width="20" height="14" rx="2" /><path d="M16 21V5a2 2 0 00-2-2h-4a2 2 0 00-2 2v16" /></>,
    x: <path d="M6 6l12 12M6 18L18 6" />,
    user: <><circle cx="12" cy="8" r="4" /><path d="M4 21v-1a6 6 0 016-6h4a6 6 0 016 6v1" /></>,
    sync: <><path d="M21 12a9 9 0 11-2.64-6.36" /><path d="M21 3v6h-6" /></>,
    alert: <><path d="M12 3l10 18H2z" /><path d="M12 10v5M12 18h.01" /></>,
    logout: <><path d="M9 21H5a2 2 0 01-2-2V5a2 2 0 012-2h4" /><polyline points="16 17 21 12 16 7" /><line x1="21" y1="12" x2="9" y2="12" /></>,
  }
  return (
    <svg viewBox="0 0 24 24" className={className} fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round">
      {P[n]}
    </svg>
  )
}

/* ----------------------------- Brand mark ------------------------------- */
function Brand({ collapsed }) {
  return (
    <Link to="/" className="pt-logo" title="Spectranox website" aria-label="Spectranox website">
      <img src="/favicon.svg" alt="" width="34" height="34" />
      {!collapsed && <span className="pt-word">SPECTRA<b>NOX</b></span>}
    </Link>
  )
}

/* ----------------------------- Nav config ------------------------------- */
/* Security OS first, for everybody (2026-12-23). A person's own project pages
   fold away until they have a project. People who run projects get
   PROJECT_NAV in their place; every other panel page comes from access.js. */
const OS_NAV = {
  items: [
    { to: '/portal', exact: true, icon: 'home', label: 'Home' },
    { to: '/portal/security-os', icon: 'shield', label: 'Security OS', needs: 'securityOs', not: '/portal/security-os/remote' },
    // Spectranox AI (remote control of your laptop): shown to everyone; without a paid plan it opens with an example.
    { to: '/portal/security-os/remote', icon: 'spark', label: 'Spectranox AI', needs: 'securityOs', ai: true },
  ],
}
const CLIENT_NAV = [
  {
    label: 'My projects', fold: true,
    items: [
      { to: '/portal/projects', icon: 'folder', label: 'Projects' },
      { to: '/portal/approvals', icon: 'check2', label: 'Approvals' },
      { to: '/portal/meetings', icon: 'cal', label: 'Meetings' },
      { to: '/portal/documents', icon: 'file', label: 'Documents' },
      { to: '/portal/billing', icon: 'money', label: 'Billing' },
      { to: '/portal/change-requests', icon: 'pen', label: 'Change requests' },
      { to: '/portal/deliverables', icon: 'download', label: 'Deliverables' },
      { to: '/portal/analytics', icon: 'chart', label: 'Analytics' },
    ],
  },
  {
    label: 'Work with us',
    items: [
      { to: '/portal/services', icon: 'grid', label: 'Services' },
      { to: '/portal/messages', icon: 'chat', label: 'Messages' },
      { to: '/portal/team', icon: 'users', label: 'Team' },
      { to: '/portal/support', icon: 'ticket', label: 'Support' },
      { to: 'https://www.skillsuprise.com/', icon: 'cap', label: 'Skillsuprise LMS Portal', away: true },
      { to: '/portal/knowledge', icon: 'book', label: 'Help articles' },
    ],
  },
]

const PROJECT_NAV = [
  {
    label: 'Projects',
    items: [
      { to: '/portal/approvals', icon: 'check2', label: 'Action queue' },
      { to: '/portal/messages', icon: 'chat', label: 'Messages' },
      { to: '/portal/engagements', icon: 'folder', label: 'All engagements' },
      { to: '/portal/billing', icon: 'money', label: 'Invoices' },
      { to: '/portal/change-requests', icon: 'pen', label: 'Change requests' },
      { to: '/portal/deliverables', icon: 'download', label: 'Milestones' },
      { to: '/portal/documents', icon: 'file', label: 'Documents' },
      { to: '/portal/analytics', icon: 'chart', label: 'Delivery & revenue' },
    ],
  },
]

/* One menu for everybody: Security OS, then what their privileges open, then
   their own work. Licence orders sit with Security OS. */
function navFor(user, securityOs, opts = {}) {
  const { aiPaid = false, hasProjects = false } = opts
  const manage = manageItems(user)
  const orders = manage.filter((i) => i.area === 'licences').map((i) => ({ ...i, icon: 'money' }))
  const own = isStaffUser(user) ? PROJECT_NAV : ['admin', 'super_admin'].includes(user.role) ? [] : CLIENT_NAV
  const groups = [
    { ...OS_NAV, items: [...OS_NAV.items, ...orders] },
    ...(own === PROJECT_NAV ? own : []),
    ...MANAGE.map((g) => ({ label: g.group, items: g.items.filter((i) => manage.includes(i) && i.area !== 'licences') })),
    ...(own === PROJECT_NAV ? [] : own),
  ]
  return groups
    .map((g) => ({
      ...g,
      items: g.items
        // Security OS pages only when the licence service is set up on the server.
        .filter((i) => i.needs !== 'securityOs' || securityOs)
        // The Team page is only useful once a client has a project (and so a team on it).
        .filter((i) => i.to !== '/portal/team' || hasProjects)
        // Spectranox AI is shown to everyone and always clickable; free plans land on an explainer
        // + upgrade page, so it carries an "Upgrade" hint until the account is on a paid plan.
        .map((i) => (i.ai && !aiPaid ? { ...i, tag: 'Upgrade' } : i)),
    }))
    .filter((g) => g.items.length)
}

/* Licence orders the team has to act on, for the menu badge. */
function useOrdersWaiting(want) {
  const [n, setN] = useState(0)
  const { pathname } = useLocation()
  useEffect(() => {
    if (!want) { setN(0); return undefined }
    let alive = true
    const load = () => fetch(`${import.meta.env.VITE_API_BASE || '/api'}/licence-orders.php?count=1`, { headers: authHeaders() })
      .then((r) => r.json()).then((d) => { if (alive && d.success) setN(d.waiting || 0) }).catch(() => { /* no badge */ })
    load()
    window.addEventListener('sx-licence-orders', load)
    return () => { alive = false; window.removeEventListener('sx-licence-orders', load) }
  }, [want, pathname])
  return n
}

/* ----------------------------- Sidebar ---------------------------------- */
const Face = ({ user }) => (
  <span className="pt-face"><ProfileFace src={user?.profile_pic} name={user?.name || ' '} className={undefined} /></span>
)

function NavGroup({ g, slim, badge, start, onGo }) {
  const { pathname } = useLocation()
  const here = g.items.some((i) => pathname === i.to || pathname.startsWith(`${i.to}/`))
  const [open, setOpen] = useState(null)
  const show = slim || !g.fold || (open ?? (start || here))
  return (
    <div className="pt-group">
      {!slim && g.label && (g.fold
        ? <button type="button" aria-expanded={show} onClick={() => setOpen(!show)}>{g.label}<Icon n="chevR" className="h-4 w-4" /></button>
        : <p>{g.label}</p>)}
      {show && (
        <ul>
          {g.items.map((it) => {
            const n = badge(it.to)
            if (it.away) {
              return (
                <li key={it.to}>
                  <a href={it.to} target="_blank" rel="noopener noreferrer" onClick={onGo} title={slim ? it.label : undefined}>
                    <Icon n={it.icon} />
                    <span className={slim ? 'sr-only' : undefined}>{it.label}</span>
                    <span className="sr-only">(opens in a new tab)</span>
                    {!slim && <Icon n="external" />}
                  </a>
                </li>
              )
            }
            return (
              <li key={it.to}>
                <NavLink to={it.to} end={it.exact} className={({ isActive }) => (isActive && pathname !== it.not ? 'active' : '')} aria-current={pathname === it.not ? false : 'page'} onClick={onGo} title={slim ? it.label : undefined}>
                  <Icon n={it.icon} />
                  {slim ? <span className="sr-only">{it.label}{it.tag ? ` (${it.tag})` : ''}</span> : <span>{it.label}</span>}
                  {!slim && it.tag && <span className="pt-count" style={{ background: 'rgba(37,99,235,.16)', color: '#93c5fd' }}>{it.tag}</span>}
                  {n > 0 && <span className="pt-count">{n}</span>}
                </NavLink>
              </li>
            )
          })}
        </ul>
      )}
    </div>
  )
}

/* Counts of real things waiting: decisions, unread messages, licence orders. */
function useBadges(user, projects, unread) {
  const orders = useOrdersWaiting(can(user, 'licences'))
  const approvals = projects.filter((p) => ['quoted', 'payment_verified'].includes(p.status)).length
  return (to) => ({ '/portal/approvals': approvals, '/portal/messages': unread, '/portal/licence-orders': orders })[to] || 0
}

function Sidebar({ user, projects, badge, securityOs, aiPaid, collapsed, setCollapsed, mobileOpen, setMobileOpen, onOpenProfile }) {
  const groups = useMemo(() => (user ? navFor(user, securityOs, { aiPaid, hasProjects: projects.length > 0 }) : []), [user, securityOs, aiPaid, projects.length])
  const close = () => setMobileOpen(false)
  const box = useRef(null)
  useEffect(() => {
    if (!mobileOpen) return undefined
    const before = document.activeElement
    box.current?.querySelector('nav a')?.focus()
    const k = (e) => { if (e.key === 'Escape') setMobileOpen(false) }
    window.addEventListener('keydown', k)
    return () => { window.removeEventListener('keydown', k); before?.focus?.() }
  }, [mobileOpen, setMobileOpen])
  /* The narrow menu is for wide screens; the drawer always shows words. */
  const slim = collapsed && !mobileOpen
  return (
    <>
      {mobileOpen && <div className="fixed inset-0 z-40 bg-black/70 lg:hidden" onClick={close} />}
      <aside ref={box} className={`pt-side${slim ? ' is-slim' : ''}${mobileOpen ? ' is-open' : ''}`}>
        <Brand collapsed={slim} />
        <button type="button" className="pt-slim" onClick={() => setCollapsed(!collapsed)} aria-label={collapsed ? 'Widen the menu' : 'Narrow the menu'}><Icon n={collapsed ? 'chevR' : 'chevL'} /></button>
        <nav aria-label="Your account">
          {groups.map((g, i) => <NavGroup key={g.label || i} g={g} slim={slim} badge={badge} start={projects.length > 0} onGo={close} />)}
        </nav>
        <button type="button" className="pt-me" onClick={() => { close(); onOpenProfile() }} aria-label="Your account settings">
          <Face user={user} />
          {!slim && <span>{user ? <><b>{user.name}</b><small>{user.email}</small></> : <span className="block h-3 w-24 animate-pulse rounded bg-slate-200" />}</span>}
        </button>
      </aside>
    </>
  )
}

/* Phones: the main places, under the thumb. */
function PhoneTabs({ user, badge, securityOs, onMenu }) {
  if (!user) return null
  const staff = isStaffUser(user)
  const tabs = [
    ['/portal', 'home', 'Home', true],
    ...(securityOs ? [['/portal/security-os', 'shield', 'Licence']] : []),
    ...(can(user, 'licences') ? [['/portal/licence-orders', 'money', 'Orders']] : staff ? [['/portal/engagements', 'folder', 'Projects']] : isTeam(user) ? [] : [['/portal/projects', 'folder', 'Projects']]),
    ...(staff || !isTeam(user) ? [['/portal/messages', 'chat', 'Messages']] : []),
  ]
  return (
    <nav className="pt-tabs" aria-label="Main places">
      {tabs.map(([to, icon, label, end]) => <NavLink key={to} to={to} end={end}><Icon n={icon} />{label}{badge(to) > 0 && <span className="pt-count">{badge(to)}</span>}</NavLink>)}
      <button type="button" onClick={onMenu}><Icon n="menu" />Menu</button>
    </nav>
  )
}

/* ----------------------------- Top bar ---------------------------------- */
function TopBar({ user, projects = [], unread = 0, onMenu, onToggleSide, sideCollapsed, onLogout }) {
  const navigate = useNavigate();
  const location = useLocation();

  /* "New request" only goes to the services picker, so on that page and the
     consult form it is a button pointing at where you already are. */
  const onRequestFlow = location.pathname.startsWith('/portal/services');
  const [showNotif, setShowNotif] = useState(false);
  const [showUserDropdown, setShowUserDropdown] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const menusRef = useRef(null);

  /* Menus close on an outside click, Escape, or navigation. */
  useEffect(() => {
    if (!showNotif && !showUserDropdown && !searchQuery) return undefined;
    const close = (e) => {
      if (e.type === 'keydown' && e.key !== 'Escape') return;
      if (e.type === 'mousedown' && menusRef.current && menusRef.current.contains(e.target)) return;
      setShowNotif(false); setShowUserDropdown(false);
      if (e.type === 'keydown' || (e.type === 'mousedown' && !e.target.closest?.('[data-search]'))) setSearchQuery('');
    };
    document.addEventListener('mousedown', close);
    document.addEventListener('keydown', close);
    return () => { document.removeEventListener('mousedown', close); document.removeEventListener('keydown', close); };
  }, [showNotif, showUserDropdown, searchQuery]);
  useEffect(() => { setShowNotif(false); setShowUserDropdown(false); setSearchQuery(''); }, [location.pathname]);

  const searchResults = useMemo(() => {
    return searchSite(searchQuery, user).slice(0, 9);
  }, [searchQuery, user]);

  const quotedProjects = useMemo(() => {
    return (projects || []).filter(p => p.status === 'quoted' || p.status === 'payment_verified');
  }, [projects]);

  return (
    <header className="pt-top">
      <button
        className="hidden h-11 w-11 place-items-center rounded-lg text-slate-600 hover:bg-slate-100 hover:text-white md:grid lg:!hidden"
        onClick={onMenu}
        aria-label="Open menu"
      >
        <Icon n="menu" className="h-5 w-5" />
      </button>

      <Link to="/" className="flex items-center gap-2.5 md:hidden" aria-label="Spectranox website"><img src="/favicon.svg" alt="" width="30" height="30" /><span className="pt-word !text-[15px] max-[439px]:hidden">SPECTRA<b>NOX</b></span></Link>

      {/* Header Search Input Bar (Hidden on Mobile) */}
      <div data-search className="relative hidden md:block flex-1 max-w-md font-sans">
        <div className="relative flex items-center">
          <Icon n="search" className="absolute left-3 h-4 w-4 text-slate-400 pointer-events-none" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search services, products and pages" aria-label="Search services, products and pages"
            className="h-11 w-full rounded-xl border border-slate-200 pl-9 pr-10 text-[14px] text-slate-800 transition"
          />
          {searchQuery && (
            <button
              onClick={() => setSearchQuery('')}
              aria-label="Clear the search" className="absolute right-1 grid h-9 w-9 place-items-center text-slate-400 hover:text-white"
            >
              <Icon n="x" className="h-3.5 w-3.5" />
            </button>
          )}
        </div>

        {/* Dropdown Results */}
        {searchResults.length > 0 && (
          <div className="absolute left-0 right-0 top-11 z-50 rounded-xl border border-slate-200 bg-white p-2 shadow-2xl text-[14px] font-sans">
            <div className="space-y-1 max-h-60 overflow-y-auto">
              {searchResults.map((item) => (
                <Link
                  key={item.to}
                  to={item.to}
                  onClick={() => setSearchQuery('')}
                  className="flex min-h-[44px] items-center justify-between gap-3 rounded-lg px-3 py-2 text-slate-800 transition hover:bg-blue-50"
                >
                  <span className="font-semibold">{item.label}</span>
                  <span className="text-[12px] text-slate-500">{item.category}</span>
                </Link>
              ))}
            </div>
          </div>
        )}
      </div>

      <div ref={menusRef} className="ml-auto flex items-center gap-2 relative">
        <span className="md:hidden"><SiteSearch user={user} className="text-slate-600 hover:bg-slate-100" /></span>
        <button
          className="relative grid h-11 w-11 place-items-center rounded-full text-slate-600 transition hover:bg-slate-100 hover:text-white"
          onClick={() => { setShowNotif(!showNotif); setShowUserDropdown(false); }}
          aria-expanded={showNotif}
          aria-label="Notifications"
        >
          <Icon n="bell" className="h-4 w-4" />
          {(quotedProjects.length > 0 || unread > 0) && (
            <span
              className="absolute right-2.5 top-2.5 h-2 w-2 rounded-full bg-[#fecb69]"
            />
          )}
        </button>

        {showNotif && (
          <div className="absolute right-0 top-12 w-[min(20rem,calc(100vw-2rem))] rounded-xl border bg-white p-4 shadow-xl z-50 text-slate-800" style={{ borderColor: T.border }}>
            <div className="text-xs font-bold text-slate-500 uppercase tracking-wider mb-2">Alerts</div>
            <div className="space-y-2 max-h-60 overflow-y-auto">
              {unread > 0 && (
                <Link
                  to="/portal/messages"
                  onClick={() => setShowNotif(false)}
                  className="block rounded-lg p-2.5 hover:bg-slate-50 text-xs border border-transparent hover:border-slate-100 transition"
                >
                  <div className="font-semibold text-blue-600 mb-0.5">{unread === 1 ? '1 unread message' : `${unread} unread messages`}</div>
                  <div className="text-slate-600 leading-normal">{isStaffUser(user) ? 'Users are waiting for a reply.' : 'The team replied to you.'}</div>
                </Link>
              )}
              {quotedProjects.length === 0 ? (
                unread > 0 ? null : <div className="text-xs text-slate-400 py-2 text-center">No new notifications.</div>
              ) : (
                quotedProjects.map((p) => {
                  const isPaymentVerified = p.status === 'payment_verified';
                  const alertText = isPaymentVerified
                    ? `Payment verified for "${p.project_name}". Download the agreement and upload the signed copy.`
                    : `Your quote for "${p.project_name}" is ready to review${p.quote_range ? ` (${p.quote_range})` : ''}.`;
                  return (
                    <Link
                      key={p.id}
                      to={`/portal/engagements/${p.id}`}
                      onClick={() => setShowNotif(false)}
                      className="block rounded-lg p-2.5 hover:bg-slate-50 text-xs border border-transparent hover:border-slate-100 transition"
                    >
                      <div className="font-semibold text-blue-600 mb-0.5">
                        {isPaymentVerified ? 'Agreement to sign' : 'Quote ready'}
                      </div>
                      <div className="text-slate-600 leading-normal">{alertText}</div>
                    </Link>
                  );
                })
              )}
            </div>
          </div>
        )}

        {!onRequestFlow && user && !isStaffUser(user) && !['admin', 'super_admin'].includes(user.role) && (
          <Link
            to="/portal/services"
            className="hidden min-h-[44px] items-center gap-2 rounded-xl bg-blue-600 px-4 text-[14px] font-bold text-white transition hover:bg-blue-500 sm:inline-flex"
          >
            <Icon n="plus" className="h-4 w-4" />
            New request
          </Link>
        )}

        <ThemeSwitch />
        {/* User Top Bar Avatar Menu */}
        <div className="relative">
          <button
            onClick={() => { setShowUserDropdown(!showUserDropdown); setShowNotif(false); }}
            aria-expanded={showUserDropdown}
            aria-label="Account menu"
            className="flex min-h-[44px] items-center gap-2.5 rounded-full py-0.5 pl-1 pr-3 text-slate-800 transition hover:bg-slate-100"
          >
            <Face user={user} />
            <span className="hidden max-w-[130px] truncate text-[14px] font-semibold text-slate-800 sm:inline">
              {user ? user.name : ''}
            </span>
            <Icon n="chevD" className="h-3 w-3 text-slate-500" />
          </button>

          {showUserDropdown && (
            <div className="absolute right-0 top-12 w-56 rounded-xl border border-slate-200 bg-white p-1.5 shadow-xl z-50 text-slate-800 font-sans text-[14px]">
              <button
                onClick={() => {
                  setShowUserDropdown(false);
                  navigate('/portal/settings');
                }}
                className="flex min-h-[40px] w-full items-center gap-2.5 rounded-lg px-3 py-2 text-left font-semibold text-slate-700 hover:bg-slate-100 transition-colors"
              >
                <Icon n="user" className="h-4 w-4 text-blue-600" />
                Your account
              </button>
              <a href="/" className="flex min-h-[44px] w-full items-center gap-2.5 rounded-lg px-3 py-2 font-semibold text-slate-700 transition-colors hover:bg-slate-100"><Icon n="home" className="h-4 w-4 text-blue-600" />Spectranox website</a>
              <button
                onClick={() => {
                  setShowUserDropdown(false);
                  onLogout();
                }}
                className="flex min-h-[40px] w-full items-center gap-2.5 rounded-lg px-3 py-2 text-left font-semibold text-rose-600 hover:bg-rose-50 transition-colors"
              >
                <Icon n="logout" className="h-4 w-4 text-rose-600" />
                Log out
              </button>
            </div>
          )}
        </div>
      </div>
    </header>
  )
}

/* ----------------------------- Static Page CMS (Super Admin) ------------------------------- */
/* --------------------------- Social Media (Super Admin) -------------------- */
function PortalSocialMedia() {
  const { user } = useOutletContext();

  if (!user) { // who may open it is decided by <Area>
    return (
      <Card className="p-8 text-center bg-white">
        <Icon n="shield" className="mx-auto h-12 w-12 text-rose-500" />
        <h2 className="mt-3 font-sans text-xl font-bold text-slate-900">Access Restricted</h2>
        <p className="mt-2 text-sm text-slate-600">You need Super Admin privileges to manage social media links.</p>
      </Card>
    );
  }

  return (
    <>
      <PageHeader
        title="Social Media Links"
        sub="Add your social profiles here, each one appears as an icon in the site footer."
      />
      <SocialLinksManager />
    </>
  );
}

/* --------------------------- Internships (Super Admin) -------------------- */
/* ==========================================================================
   JOB APPLICATIONS

   Everything submitted from a /careers/:slug page. The list is deliberately
   flat rather than paged: a studio this size gets tens of applications, not
   thousands, and a hiring lead reading through them wants one scroll.

   Opening a row fetches the full record, because the two long answers are the
   whole reason to read an application and pulling them for every row would
   make the list heavy for no gain.
   ========================================================================== */
const APPLICATION_STATUSES = ['new', 'shortlisted', 'interviewing', 'hired', 'rejected'];

const STATUS_STYLE = {
  new:          'bg-blue-50 text-blue-700 ring-blue-600/20',
  shortlisted:  'bg-violet-50 text-violet-700 ring-violet-600/20',
  interviewing: 'bg-amber-50 text-amber-800 ring-amber-600/20',
  hired:        'bg-emerald-50 text-emerald-700 ring-emerald-600/20',
  rejected:     'bg-slate-100 text-slate-600 ring-slate-500/20',
};

function ApplicationStatusPill({ value }) {
  return (
    <span className={`inline-flex rounded-full px-2.5 py-0.5 text-[11px] font-bold uppercase tracking-wide ring-1 ${STATUS_STYLE[value] || STATUS_STYLE.rejected}`}>
      {value}
    </span>
  );
}

function PortalJobApplications() {
  const { user } = useOutletContext() || {};
  const [rows, setRows] = useState([]);
  const [counts, setCounts] = useState({ all: 0 });
  const [filter, setFilter] = useState('all');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [openRow, setOpenRow] = useState(null);
  const [detail, setDetail] = useState(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [q, setQ] = useState('');
  const [askConfirm, confirmDialog] = useConfirm();
  const { showToast } = useToast();

  const API_BASE = import.meta.env.VITE_API_BASE || '/api';
  /* Resumes are served by the same Apache vhost as the API, so the file URL is
     the API base with the /api suffix traded for the stored relative path. */
  const fileUrl = (rel) => {
    /* resume_url is a signed api/file.php link (root-relative once prefixed);
       an old bare path is relative to the api folder. */
    const v = String(rel || '').replace(/^\//, '');
    return v.startsWith('api/') ? `/${v}` : `${API_BASE.replace(/\/$/, '')}/${v}`;
  };

  const fetchRows = async (status = filter) => {
    setLoading(true);
    setError('');
    try {
      const q = status && status !== 'all' ? `?status=${encodeURIComponent(status)}` : '';
      const res = await fetch(`${API_BASE}/manage_job_applications.php${q}`, { headers: authHeaders() });
      const data = await res.json();
      if (data.success) {
        setRows(Array.isArray(data.applications) ? data.applications : []);
        if (data.counts) setCounts(data.counts);
      } else {
        setError(data.message || 'Failed to fetch applications.');
      }
    } catch {
      setError('Network error fetching applications.');
    }
    setLoading(false);
  };

  useEffect(() => { fetchRows(filter); /* eslint-disable-next-line */ }, [filter]);

  const openDetail = async (id) => {
    setOpenRow(id);
    setDetail(null);
    setDetailLoading(true);
    try {
      const res = await fetch(`${API_BASE}/manage_job_applications.php?id=${id}`, { headers: authHeaders() });
      const data = await res.json();
      if (data.success) setDetail(data.application);
    } catch { /* the panel shows its own empty state */ }
    setDetailLoading(false);
  };

  const setStatus = async (id, status) => {
    try {
      const res = await fetch(`${API_BASE}/manage_job_applications.php`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...authHeaders() },
        body: JSON.stringify({ action: 'status', id, status }),
      });
      const data = await res.json();
      if (data.success) {
        setRows((r) => r.map((x) => (x.id === id ? { ...x, status } : x)));
        setDetail((d) => (d && d.id === id ? { ...d, status } : d));
        fetchRows(filter);
        showToast(`Marked ${status}`, 'success');
      } else {
        showToast(data.message || 'Failed to update status.', 'error');
      }
    } catch {
      showToast('Error updating status.', 'error');
    }
  };

  const remove = async (id) => {
    const row = rows.find((x) => x.id === id);
    const ok = await askConfirm({ title: 'Delete this application?', body: `The application${row ? ` from ${row.name}` : ''} and its resume file are deleted for good. This cannot be undone.`, confirmLabel: 'Delete application' });
    if (!ok) return;
    try {
      const res = await fetch(`${API_BASE}/manage_job_applications.php`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...authHeaders() },
        body: JSON.stringify({ action: 'delete', id }),
      });
      const data = await res.json();
      if (data.success) {
        if (openRow === id) { setOpenRow(null); setDetail(null); }
        fetchRows(filter);
        showToast('Application deleted', 'info');
      } else {
        showToast(data.message || 'Failed to delete.', 'error');
      }
    } catch {
      showToast('Error deleting application.', 'error');
    }
  };

  const visibleRows = rows.filter((r) => !q.trim() || `${r.name} ${r.email} ${r.phone || ''} ${r.job_title || ''}`.toLowerCase().includes(q.trim().toLowerCase()));

  return (
    <>
      <PageHeader
        title="Job Applications"
        sub="Everything submitted from the careers pages, with both screening answers and the resume."
        action={
          <button
            type="button"
            onClick={() => fetchRows(filter)}
            className="inline-flex items-center gap-2 rounded-xl border border-slate-200 bg-white px-4 py-2 text-sm font-semibold text-slate-700 shadow-sm transition hover:bg-slate-50"
          >
            <Icon n="refresh" className="h-4 w-4" />
            Refresh
          </button>
        }
      />

      {error && (
        <div className="mb-6 rounded-xl border border-rose-500/20 bg-rose-50 px-4 py-3 text-sm font-semibold text-rose-800">
          {error}
        </div>
      )}

      {/* status filter */}
      <div className="mb-5 flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
      <div className="flex flex-wrap gap-2">
        {['all', ...APPLICATION_STATUSES].map((sname) => (
          <button
            key={sname}
            type="button"
            onClick={() => setFilter(sname)}
            className={
              'inline-flex min-h-[40px] items-center rounded-full px-3.5 py-1.5 text-xs font-bold capitalize transition ' +
              (filter === sname
                ? 'bg-slate-900 text-white'
                : 'border border-slate-200 bg-white text-slate-600 hover:bg-slate-50')
            }
          >
            {sname}
            <span className={filter === sname ? 'ml-1.5 text-white/90' : 'ml-1.5 text-slate-400'}>
              {counts[sname] ?? 0}
            </span>
          </button>
        ))}
      </div>
      <SearchBox value={q} onChange={setQ} placeholder="Search name, email or role" />
      </div>

      <Card className="p-0 bg-white border border-slate-200 overflow-hidden">
        {loading ? (
          <div className="py-16 text-center text-sm text-slate-500">Loading applications…</div>
        ) : visibleRows.length === 0 ? (
          <div className="py-16 text-center">
            <Icon n="file" className="mx-auto h-10 w-10 text-slate-300" />
            <p className="mt-3 text-sm font-semibold text-slate-700">
              {filter === 'all' ? 'No applications yet' : `Nothing in "${filter}"`}
            </p>
            <p className="mt-1 text-sm text-slate-500">
              Applications land here the moment someone applies from a careers page.
            </p>
          </div>
        ) : (
          <div className="divide-y divide-slate-100">
            {visibleRows.map((r) => (
              <div key={r.id}>
                <div className="flex flex-wrap items-center gap-3 px-5 py-4 transition hover:bg-slate-50/70">
                  <button
                    type="button"
                    onClick={() => (openRow === r.id ? setOpenRow(null) : openDetail(r.id))}
                    aria-expanded={openRow === r.id}
                    className="min-w-0 flex-1 basis-full text-left sm:basis-0"
                  >
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-sm font-bold text-slate-900">{r.name}</span>
                      <ApplicationStatusPill value={r.status} />
                    </div>
                    <div className="mt-0.5 truncate text-xs text-slate-500">
                      {r.job_title || 'Role removed'} · {r.email}
                      {r.phone ? ` · ${r.phone}` : ''}
                    </div>
                  </button>

                  <span className="hidden text-[11px] font-medium text-slate-400 sm:block">
                    {new Date(r.created_at.replace(' ', 'T')).toLocaleDateString(undefined, {
                      day: 'numeric', month: 'short', year: 'numeric',
                    })}
                  </span>

                  <select
                    value={r.status}
                    onChange={(e) => setStatus(r.id, e.target.value)}
                    aria-label={`Status for ${r.name}`}
                    className="min-h-[40px] rounded-lg border border-slate-200 bg-white px-2 py-1.5 text-xs font-semibold capitalize text-slate-700"
                  >
                    {APPLICATION_STATUSES.map((v) => (
                      <option key={v} value={v}>{v}</option>
                    ))}
                  </select>

                  {r.resume_path && (
                    <a
                      href={fileUrl(r.resume_url || r.resume_path)}
                      target="_blank"
                      rel="noreferrer"
                      className="inline-flex min-h-[40px] items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-bold text-slate-700 transition hover:bg-slate-50"
                    >
                      <Icon n="download" className="h-3.5 w-3.5" />
                      Resume
                    </a>
                  )}

                  <button
                    type="button"
                    onClick={() => remove(r.id)}
                    aria-label={`Delete application from ${r.name}`}
                    className="grid size-10 place-items-center rounded-lg text-slate-400 transition hover:bg-rose-50 hover:text-rose-600"
                  >
                    <Icon n="trash" className="h-4 w-4" />
                  </button>
                </div>

                {openRow === r.id && (
                  <div className="border-t border-slate-100 bg-slate-50/70 px-5 py-5">
                    {detailLoading ? (
                      <p className="text-sm text-slate-500">Loading…</p>
                    ) : !detail ? (
                      <p className="text-sm text-slate-500">Could not load this application.</p>
                    ) : (
                      <div className="grid gap-5 lg:grid-cols-2">
                        <div>
                          <h4 className="text-[11px] font-bold uppercase tracking-widest text-slate-500">
                            Why should we hire you?
                          </h4>
                          <p className="mt-2 whitespace-pre-line text-sm leading-relaxed text-slate-700">
                            {detail.why_hire}
                          </p>
                        </div>
                        <div>
                          <h4 className="text-[11px] font-bold uppercase tracking-widest text-slate-500">
                            Why do you want to work with us?
                          </h4>
                          <p className="mt-2 whitespace-pre-line text-sm leading-relaxed text-slate-700">
                            {detail.why_us}
                          </p>
                        </div>
                        <div className="lg:col-span-2 flex flex-wrap items-center gap-4 border-t border-slate-200 pt-4 text-xs text-slate-500">
                          <span>Applied {new Date(detail.created_at.replace(' ', 'T')).toLocaleString()}</span>
                          <a href={`mailto:${detail.email}`} className="font-semibold text-blue-600 hover:underline">
                            {detail.email}
                          </a>
                          {detail.phone && (
                            <a href={`tel:${detail.phone}`} className="font-semibold text-blue-600 hover:underline">
                              {detail.phone}
                            </a>
                          )}
                          {detail.resume_path && (
                            <a
                              href={fileUrl(detail.resume_url || detail.resume_path)}
                              target="_blank"
                              rel="noreferrer"
                              className="font-semibold text-blue-600 hover:underline"
                            >
                              {detail.resume_name || 'Download resume'}
                            </a>
                          )}
                        </div>
                      </div>
                    )}
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </Card>
      {confirmDialog}
    </>
  );
}

function PortalInternshipsManager() {
  const { user } = useOutletContext();
  const navigate = useNavigate();
  const { showToast } = useToast();
  const [internships, setInternships] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [q, setQ] = useState('');
  const [askConfirm, confirmDialog] = useConfirm();

  const API_BASE = import.meta.env.VITE_API_BASE || "/api";

  const fetchInternships = async () => {
    setLoading(true);
    setError('');
    try {
      const res = await fetch(`${API_BASE}/manage_internships.php`, { headers: { ...authHeaders() } });
      const data = await res.json();
      if (data.success && Array.isArray(data.internships)) {
        setInternships(data.internships);
      } else {
        setError(data.message || 'Failed to fetch openings.');
      }
    } catch (err) {
      setError('Network error fetching openings.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchInternships();
  }, []);

  const handleDelete = async (item) => {
    const ok = await askConfirm({ title: 'Delete this opening?', body: `“${item.title}” is removed from the careers page straight away, together with the applications received for it. To keep them, close the role instead.`, confirmLabel: 'Delete opening' });
    if (!ok) return;
    try {
      const res = await fetch(`${API_BASE}/manage_internships.php`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...authHeaders() },
        body: JSON.stringify({ action: 'delete', id: item.id })
      });
      const data = await res.json();
      if (res.ok && data.success) {
        showToast('Opening deleted', 'info');
        fetchInternships();
      } else {
        showToast(data.message || 'Failed to delete the opening.', 'error');
      }
    } catch (err) {
      showToast('Network error deleting the opening.', 'error');
    }
  };

  const term = q.trim().toLowerCase();
  const rows = internships.filter((i) => !term || `${i.title} ${i.department} ${i.type} ${i.location}`.toLowerCase().includes(term));

  return (
    <>
      <PageHeader
        title="Job & internship openings"
        sub="Roles listed on the public careers page. Applications arrive under Job applications."
        action={
          <button type="button" onClick={() => navigate('/portal/internships/add')} className={btnPrimary}>
            <Icon n="plus" className="h-4 w-4" />
            Add opening
          </button>
        }
      />

      {error && (
        <div role="alert" className="mb-6 flex flex-wrap items-center justify-between gap-3 rounded-xl border border-rose-500/20 bg-rose-50 px-4 py-3 text-sm font-semibold text-rose-800">
          {error}
          <button type="button" onClick={fetchInternships} className="min-h-[36px] rounded-lg border border-rose-200 bg-white px-3 text-xs font-bold">Try again</button>
        </div>
      )}

      <Panel
        title={`Openings (${internships.length})`}
        action={<SearchBox value={q} onChange={setQ} placeholder="Search title, team or location" />}
        bodyClass="overflow-hidden rounded-b-2xl"
      >
        {loading ? <Skeleton rows={3} className="h-12" /> : (
          <DataList
            rows={rows}
            columns={[
              { key: 'title', label: 'Role', className: 'w-[30%]', render: (i) => (
                <span className="inline-flex flex-wrap items-center gap-2">
                  <span className="font-semibold text-slate-900">{i.title}</span>
                  {Number(i.is_open ?? 1) !== 1 && <span className="rounded-full bg-slate-100 px-2 py-0.5 text-[10.5px] font-bold uppercase tracking-wide text-slate-600 ring-1 ring-slate-300">Closed</span>}
                </span>
              ) },
              { key: 'department', label: 'Team', className: 'w-[16%]', render: (i) => i.department || '—' },
              { key: 'type', label: 'Type', className: 'w-[13%]', render: (i) => i.type || '—' },
              { key: 'experience', label: 'Experience', className: 'w-[13%]', render: (i) => i.experience || '—' },
              { key: 'location', label: 'Location', className: 'w-[13%]', render: (i) => i.location || '—' },
              { key: 'actions', label: '', wrap: true, className: 'w-[180px] text-right', render: (i) => (
                <span className="inline-flex gap-2">
                  <button type="button" onClick={() => navigate(`/portal/internships/edit/${i.id}`, { state: { item: i } })} className="min-h-[40px] rounded-lg border border-slate-200 bg-white px-3 text-[12.5px] font-bold text-slate-700 hover:bg-slate-50">Edit</button>
                  <button type="button" onClick={() => handleDelete(i)} className="min-h-[40px] rounded-lg border border-rose-200 bg-rose-50 px-3 text-[12.5px] font-bold text-rose-700 hover:bg-rose-100">Delete</button>
                </span>) },
            ]}
            empty={<PortalEmpty icon="briefcase" title={internships.length ? 'No opening matches that' : 'No openings yet'} sub={internships.length ? 'Clear the search.' : 'Add a role and it appears on the careers page straight away.'} cta={false} />}
          />
        )}
      </Panel>
      {confirmDialog}
    </>
  );
}

/* -------------------- Add / Edit Internship Separate Page -------------------- */
function AddEditInternshipPage() {
  const navigate = useNavigate();
  const location = useLocation();
  const { id } = useParams();
  const { user } = useOutletContext();
  const { showToast } = useToast();

  const existingItem = location.state?.item || null;

  /* Every column the API saves is on the form. The edit used to send only
     the five short fields, and manage_internships.php writes all of them, so
     saving any change blanked the role's summary, description,
     responsibilities, requirements and salary, and reopened a closed role. */
  const fromItem = (it) => ({
    title: it?.title || '',
    department: it?.department ?? 'Engineering',
    type: it?.type || 'Full-time',
    experience: it?.experience ?? '1+ Years',
    location: it?.location ?? 'Remote / Hybrid',
    summary: it?.summary || '',
    description: it?.description || '',
    responsibilities: it?.responsibilities || '',
    requirements: it?.requirements || '',
    salary_range: it?.salary_range || '',
    is_open: it ? Number(it.is_open ?? 1) === 1 : true,
  });
  const [formData, setFormData] = useState(() => fromItem(existingItem));
  const [loading, setLoading] = useState(id && !existingItem);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');

  const API_BASE = import.meta.env.VITE_API_BASE || "/api";

  useEffect(() => {
    if (id && !existingItem) {
      fetch(`${API_BASE}/manage_internships.php`, { headers: { ...authHeaders() } })
        .then(res => res.json())
        .then(data => {
          if (data.success && Array.isArray(data.internships)) {
            const found = data.internships.find(i => String(i.id) === String(id));
            if (found) {
              setFormData(fromItem(found));
            } else {
              setError('Internship position not found.');
            }
          }
          setLoading(false);
        })
        .catch(() => {
          setError('Failed to fetch internship details.');
          setLoading(false);
        });
    }
  }, [id, existingItem]);

  if (!user) { // who may open it is decided by <Area>
    return (
      <Card className="p-8 text-center bg-white">
        <Icon n="shield" className="mx-auto h-12 w-12 text-rose-500" />
        <h2 className="mt-3 font-sans text-xl font-bold text-slate-900">Access Restricted</h2>
        <p className="mt-2 text-sm text-slate-600">You need Super Admin privileges to access this page.</p>
      </Card>
    );
  }

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (formData.title.trim().length < 3) {
      setError('Please enter a position title (at least 3 characters).');
      return;
    }
    setError('');
    setSubmitting(true);
    const action = id ? 'edit' : 'add';
    const payload = {
      action,
      id: id ? (parseInt(id) || existingItem?.id) : undefined,
      ...formData,
      is_open: formData.is_open ? 1 : 0,
    };

    try {
      const res = await fetch(`${API_BASE}/manage_internships.php`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...authHeaders() },
        body: JSON.stringify(payload)
      });
      const data = await res.json();
      if (res.ok && data.success) {
        showToast(id ? 'Opening updated' : 'Opening created', 'success');
        navigate('/portal/internships');
      } else {
        setError(data.message || 'Failed to save the opening.');
      }
    } catch (err) {
      setError('Network error saving the opening.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="mx-auto max-w-3xl space-y-6 font-sans">
      <div className="flex items-center gap-3">
        <button
          type="button"
          onClick={() => navigate('/portal/internships')}
          className="inline-flex items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3.5 py-2 text-xs font-bold text-slate-700 hover:bg-slate-50 transition shadow-sm"
        >
          <Icon n="chevL" className="h-4 w-4" />
          Back to Internships
        </button>
      </div>

      <PageHeader
        title={id ? 'Edit Internship Position' : 'Add New Internship Position'}
        sub={id ? 'Update position details, requirements, and job location.' : 'Create a new open role or internship to display on the public Careers page.'}
      />

      {error && (
        <div className="rounded-xl border border-rose-500/20 bg-rose-50 px-4 py-3 text-sm font-semibold text-rose-800">
          {error}
        </div>
      )}

      {loading ? (
        <Card className="p-12 text-center text-sm text-slate-500 bg-white">Loading position details...</Card>
      ) : (
        <Card className="p-6 sm:p-8 bg-white border border-slate-200 w-full">
          <form onSubmit={handleSubmit} className="space-y-6">
            <div>
              <label className="block text-xs font-bold text-slate-700 uppercase tracking-wider mb-2">
                Position Title *
              </label>
              <input
                type="text"
                required
                value={formData.title}
                onChange={(e) => setFormData({ ...formData, title: e.target.value })}
                placeholder="e.g. Senior React Developer / Full Stack Intern"
                className="w-full rounded-xl border border-slate-300 px-4 py-3 text-sm font-sans focus:border-blue-500 focus:outline-none shadow-sm"
              />
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-6">
              <div>
                <label className="block text-xs font-bold text-slate-700 uppercase tracking-wider mb-2">
                  Department
                </label>
                <input
                  type="text"
                  value={formData.department}
                  onChange={(e) => setFormData({ ...formData, department: e.target.value })}
                  placeholder="e.g. Engineering / Design / DevOps"
                  className="w-full rounded-xl border border-slate-300 px-4 py-3 text-sm font-sans focus:border-blue-500 focus:outline-none shadow-sm"
                />
              </div>

              <div>
                <label className="block text-xs font-bold text-slate-700 uppercase tracking-wider mb-2">
                  Job Type
                </label>
                <select
                  value={formData.type}
                  onChange={(e) => setFormData({ ...formData, type: e.target.value })}
                  className="w-full rounded-xl border border-slate-300 px-4 py-3 text-sm font-sans focus:border-blue-500 focus:outline-none shadow-sm bg-white"
                >
                  <option value="Full-time">Full-time</option>
                  <option value="Part-time">Part-time</option>
                  <option value="Internship">Internship</option>
                  <option value="Contract">Contract</option>
                </select>
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-6">
              <div>
                <label className="block text-xs font-bold text-slate-700 uppercase tracking-wider mb-2">
                  Required Experience
                </label>
                <input
                  type="text"
                  value={formData.experience}
                  onChange={(e) => setFormData({ ...formData, experience: e.target.value })}
                  placeholder="e.g. Freshers / 0-1 Years / 3+ Years"
                  className="w-full rounded-xl border border-slate-300 px-4 py-3 text-sm font-sans focus:border-blue-500 focus:outline-none shadow-sm"
                />
              </div>

              <div>
                <label className="block text-xs font-bold text-slate-700 uppercase tracking-wider mb-2">
                  Location & Work Mode
                </label>
                <input
                  type="text"
                  value={formData.location}
                  onChange={(e) => setFormData({ ...formData, location: e.target.value })}
                  placeholder="e.g. Remote / Hybrid / On-site"
                  className="w-full rounded-xl border border-slate-300 px-4 py-3 text-sm font-sans focus:border-blue-500 focus:outline-none shadow-sm"
                />
              </div>
            </div>

            <div>
              <label htmlFor="job-summary" className="block text-xs font-bold text-slate-700 uppercase tracking-wider mb-2">
                Short summary
              </label>
              <textarea id="job-summary" rows={2} maxLength={2000}
                value={formData.summary}
                onChange={(e) => setFormData({ ...formData, summary: e.target.value })}
                placeholder="One or two lines shown with the role on the careers page"
                className="w-full rounded-xl border border-slate-300 px-4 py-3 text-sm font-sans focus:border-blue-500 focus:outline-none shadow-sm"
              />
            </div>
            <div>
              <label htmlFor="job-description" className="block text-xs font-bold text-slate-700 uppercase tracking-wider mb-2">
                About the role
              </label>
              <textarea id="job-description" rows={5} maxLength={10000}
                value={formData.description}
                onChange={(e) => setFormData({ ...formData, description: e.target.value })}
                placeholder="What the person will work on and with whom"
                className="w-full rounded-xl border border-slate-300 px-4 py-3 text-sm font-sans focus:border-blue-500 focus:outline-none shadow-sm"
              />
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-6">
              <div>
                <label htmlFor="job-resp" className="block text-xs font-bold text-slate-700 uppercase tracking-wider mb-2">
                  Responsibilities
                </label>
                <textarea id="job-resp" rows={5} maxLength={10000}
                  value={formData.responsibilities}
                  onChange={(e) => setFormData({ ...formData, responsibilities: e.target.value })}
                  placeholder="One per line"
                  className="w-full rounded-xl border border-slate-300 px-4 py-3 text-sm font-sans focus:border-blue-500 focus:outline-none shadow-sm"
                />
              </div>
              <div>
                <label htmlFor="job-reqs" className="block text-xs font-bold text-slate-700 uppercase tracking-wider mb-2">
                  Requirements
                </label>
                <textarea id="job-reqs" rows={5} maxLength={10000}
                  value={formData.requirements}
                  onChange={(e) => setFormData({ ...formData, requirements: e.target.value })}
                  placeholder="One per line"
                  className="w-full rounded-xl border border-slate-300 px-4 py-3 text-sm font-sans focus:border-blue-500 focus:outline-none shadow-sm"
                />
              </div>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-6">
              <div>
                <label htmlFor="job-salary" className="block text-xs font-bold text-slate-700 uppercase tracking-wider mb-2">
                  Salary range (optional)
                </label>
                <input id="job-salary" type="text" maxLength={120}
                  value={formData.salary_range}
                  onChange={(e) => setFormData({ ...formData, salary_range: e.target.value })}
                  placeholder="e.g. ₹6–9 LPA"
                  className="w-full rounded-xl border border-slate-300 px-4 py-3 text-sm font-sans focus:border-blue-500 focus:outline-none shadow-sm"
                />
              </div>
              <label className="flex min-h-[48px] cursor-pointer items-center gap-3 self-end rounded-xl border border-slate-200 px-4 py-3">
                <input type="checkbox" checked={formData.is_open}
                  onChange={(e) => setFormData({ ...formData, is_open: e.target.checked })}
                  className="h-4 w-4 accent-blue-600" />
                <span className="text-sm font-semibold text-slate-800">Open for applications</span>
              </label>
            </div>

            <div className="flex items-center justify-end gap-3 pt-6 border-t border-slate-100">
              <button
                type="button"
                onClick={() => navigate('/portal/internships')}
                className="rounded-xl border border-slate-300 px-5 py-2.5 text-sm font-semibold text-slate-700 hover:bg-slate-50 transition"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={submitting}
                className="rounded-xl bg-blue-600 px-6 py-2.5 text-sm font-bold text-white hover:bg-blue-700 disabled:opacity-50 transition shadow-md"
              >
                {submitting ? 'Saving...' : id ? 'Update Position' : 'Create Position'}
              </button>
            </div>
          </form>
        </Card>
      )}
    </div>
  );
}

function StaticPageManager() {
  const { user } = useOutletContext();
  const navigate = useNavigate();
  const { showToast } = useToast();
  /* The review editors come back here with ?tab=written / ?tab=video so the
     admin lands on the list they were working in, not on page media. */
  const [activeTab, setActiveTabState] = useState(() => {
    const t = new URLSearchParams(window.location.search).get('tab');
    return ['media', 'written', 'video'].includes(t) ? t : 'media';
  }); // media | written | video
  const setActiveTab = (k) => {
    setActiveTabState(k);
    try { window.history.replaceState(window.history.state, '', k === 'media' ? window.location.pathname : `${window.location.pathname}?tab=${k}`) } catch { /* ignore */ }
  };

  const [reviews, setReviews] = useState([]);
  const [selectedPage, setSelectedPage] = useState('');
  const [videos, setVideos] = useState([]);

  const API_BASE = import.meta.env.VITE_API_BASE || "/api";
  const sessionId = localStorage.getItem('session_id');

  const [reviewsLoading, setReviewsLoading] = useState(true);
  const [videosLoading, setVideosLoading] = useState(true);
  const [reviewQuery, setReviewQuery] = useState('');
  const [videoQuery, setVideoQuery] = useState('');
  const [askConfirm, confirmDialog] = useConfirm();

  const fetchWrittenReviews = () => {
    const url = selectedPage ? `${API_BASE}/manage_reviews.php?action=list&page_path=${encodeURIComponent(selectedPage)}` : `${API_BASE}/manage_reviews.php?action=list`;
    fetch(url, { headers: authHeaders() })
      .then(res => res.json())
      .then(data => { if (data.success) setReviews(data.reviews || []); else showToast(data.message || 'Could not load reviews', 'error'); })
      .catch(() => showToast('Could not load reviews', 'error'))
      .finally(() => setReviewsLoading(false));
  };

  const fetchVideoReviews = () => {
    fetch(`${API_BASE}/manage_review_videos.php?action=list`, { headers: authHeaders() })
      .then(res => res.json())
      .then(data => { if (data.success) setVideos(data.videos || []); else showToast(data.message || 'Could not load video reviews', 'error'); })
      .catch(() => showToast('Could not load video reviews', 'error'))
      .finally(() => setVideosLoading(false));
  };

  useEffect(() => {
    fetchWrittenReviews();
    fetchVideoReviews();
  }, [selectedPage]);

  const handleDeleteReview = async (r) => {
    const ok = await askConfirm({ title: 'Delete this review?', body: `The review from ${r.client_name} is removed from the site straight away. This cannot be undone.`, confirmLabel: 'Delete review' });
    if (!ok) return;
    try {
      const res = await fetch(`${API_BASE}/manage_reviews.php`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...authHeaders() },
        body: JSON.stringify({ action: 'delete', id: r.id })
      });
      const data = await res.json();
      if (res.ok && data.success) {
        showToast('Review deleted', 'info');
        fetchWrittenReviews();
      } else {
        showToast(data.message || 'Delete failed', 'error');
      }
    } catch {
      showToast('Network error', 'error');
    }
  };

  const handleDeleteVideo = async (v) => {
    const ok = await askConfirm({ title: 'Delete this video review?', body: `The video from ${v.client_name} is removed from the site straight away. This cannot be undone.`, confirmLabel: 'Delete video' });
    if (!ok) return;
    try {
      const res = await fetch(`${API_BASE}/manage_review_videos.php`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...authHeaders() },
        body: JSON.stringify({ action: 'delete', id: v.id })
      });
      const data = await res.json();
      if (res.ok && data.success) {
        showToast('Video review deleted', 'info');
        fetchVideoReviews();
      } else {
        showToast(data.message || 'Delete failed', 'error');
      }
    } catch {
      showToast('Network error', 'error');
    }
  };

  if (!user) { // who may open it is decided by <Area>
    return (
      <Card className="p-8 text-center bg-white">
        <Icon n="shield" className="mx-auto h-12 w-12 text-rose-500" />
        <h2 className="mt-3 font-sans text-xl font-bold text-slate-900">Access Restricted</h2>
        <p className="mt-2 text-sm text-slate-600">You need Super Admin privileges to access the Static Page Content Manager.</p>
      </Card>
    );
  }

  return (
    <div className="space-y-6 font-sans">
      <PageHeader
        title="Static Page Content Manager"
        sub="Manage every image and video on the public site block by block, plus client reviews and video testimonials."
      />

      {/* Tabs */}
      <div role="tablist" className="-mx-4 flex gap-1 overflow-x-auto border-b border-slate-200 px-4 sm:mx-0 sm:px-0">
        {[
          ['media', 'Page media (images & videos)'],
          ['written', `Written reviews (${reviews.length})`],
          ['video', `Video reviews (${videos.length})`],
        ].map(([k, l]) => (
          <button key={k} role="tab" aria-selected={activeTab === k} type="button" onClick={() => setActiveTab(k)}
            className={`min-h-[44px] shrink-0 whitespace-nowrap border-b-2 px-3 text-sm font-bold transition-colors ${activeTab === k ? 'border-blue-600 text-blue-600' : 'border-transparent text-slate-500 hover:text-slate-800'}`}>
            {l}
          </button>
        ))}
      </div>

      {activeTab === 'media' && <PageMediaManager />}

      {activeTab === 'written' && (
        <Panel
          title="Written reviews"
          sub="Quotes shown on the homepage and service pages. Each review appears on the page it is assigned to."
          action={<button type="button" onClick={() => navigate('/portal/static-page/add-review')} className={btnPrimary}><Icon n="plus" className="h-4 w-4" />Add review</button>}
          bodyClass="overflow-hidden rounded-b-2xl"
        >
          <div className="flex flex-col gap-3 border-b border-slate-100 p-4 sm:flex-row sm:items-center sm:justify-between">
            <label className="flex items-center gap-2 text-[12px] font-bold uppercase tracking-wider text-slate-500">
              Page
              <select value={selectedPage} onChange={(e) => setSelectedPage(e.target.value)} className="min-h-[40px] rounded-xl border border-slate-200 bg-white px-3 text-[13px] font-semibold normal-case tracking-normal text-slate-800">
                <option value="">All pages</option>
                {REVIEW_PAGES.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
              </select>
            </label>
            <SearchBox value={reviewQuery} onChange={setReviewQuery} placeholder="Search client, company or quote" />
          </div>
          {reviewsLoading ? <Skeleton rows={3} className="h-12" /> : (
            <DataList
              rows={reviews.filter((r) => !reviewQuery.trim() || `${r.client_name} ${r.client_role} ${r.client_company} ${r.quote}`.toLowerCase().includes(reviewQuery.trim().toLowerCase()))}
              columns={[
                { key: 'client_name', label: 'Client', className: 'w-[22%]', render: (r) => <span className="min-w-0"><span className="block truncate font-semibold text-slate-900">{r.client_name}</span><span className="block truncate text-[12px] text-slate-500">{[r.client_role, r.client_company].filter(Boolean).join(' · ')}</span></span> },
                { key: 'page_path', label: 'Page', className: 'w-[20%]', render: (r) => <span className="font-mono text-[12px] text-blue-700">{(REVIEW_PAGES.find(([v]) => v === r.page_path) || [null, r.page_path])[1]}</span> },
                { key: 'rating', label: 'Rating', className: 'w-[10%]', render: (r) => <span className="font-bold text-amber-600">★ {r.rating}</span> },
                { key: 'quote', label: 'Quote', className: 'w-[30%]', render: (r) => <span className="text-slate-600">{r.quote}</span> },
                { key: 'actions', label: '', wrap: true, className: 'w-[180px] text-right', render: (r) => (
                  <span className="inline-flex gap-2">
                    <button type="button" onClick={() => navigate(`/portal/static-page/edit-review/${r.id}`, { state: { review: r } })} className="min-h-[40px] rounded-lg border border-slate-200 bg-white px-3 text-[12.5px] font-bold text-slate-700 hover:bg-slate-50">Edit</button>
                    <button type="button" onClick={() => handleDeleteReview(r)} className="min-h-[40px] rounded-lg border border-rose-200 bg-rose-50 px-3 text-[12.5px] font-bold text-rose-700 hover:bg-rose-100">Delete</button>
                  </span>) },
              ]}
              empty={<PortalEmpty icon="star" title={reviews.length ? 'No review matches that' : 'No written reviews yet'} sub={reviews.length ? 'Clear the search or pick another page.' : 'Add the first client quote and choose the page it should appear on.'} cta={false} />}
            />
          )}
        </Panel>
      )}

      {activeTab === 'video' && (
        <Panel
          title="Video reviews"
          sub="Client testimonial videos shown in the reviews section of the site."
          action={<button type="button" onClick={() => navigate('/portal/static-page/add-video-review')} className={btnPrimary}><Icon n="plus" className="h-4 w-4" />Add video review</button>}
          bodyClass="overflow-hidden rounded-b-2xl"
        >
          <div className="border-b border-slate-100 p-4"><SearchBox value={videoQuery} onChange={setVideoQuery} placeholder="Search client or quote" /></div>
          {videosLoading ? <Skeleton rows={3} className="h-12" /> : (
            <DataList
              rows={videos.filter((v) => !videoQuery.trim() || `${v.client_name} ${v.client_role} ${v.client_company} ${v.quote}`.toLowerCase().includes(videoQuery.trim().toLowerCase()))}
              columns={[
                { key: 'client_name', label: 'Client', className: 'w-[24%]', render: (v) => <span className="min-w-0"><span className="block truncate font-semibold text-slate-900">{v.client_name}</span><span className="block truncate text-[12px] text-slate-500">{[v.client_role, v.client_company].filter(Boolean).join(' · ')}</span></span> },
                { key: 'video_url', label: 'Video', className: 'w-[22%]', render: (v) => <a href={apiAsset(v.video_url)} target="_blank" rel="noreferrer" className="font-mono text-[12px] text-blue-700 hover:underline">{String(v.video_url || '').split('/').pop()}</a> },
                { key: 'duration', label: 'Length', className: 'w-[10%]', render: (v) => v.duration || '—' },
                { key: 'quote', label: 'Quote', className: 'w-[26%]', render: (v) => <span className="text-slate-600">{v.quote || '—'}</span> },
                { key: 'actions', label: '', wrap: true, className: 'w-[180px] text-right', render: (v) => (
                  <span className="inline-flex gap-2">
                    <button type="button" onClick={() => navigate(`/portal/static-page/edit-video-review/${v.id}`, { state: { video: v } })} className="min-h-[40px] rounded-lg border border-slate-200 bg-white px-3 text-[12.5px] font-bold text-slate-700 hover:bg-slate-50">Edit</button>
                    <button type="button" onClick={() => handleDeleteVideo(v)} className="min-h-[40px] rounded-lg border border-rose-200 bg-rose-50 px-3 text-[12.5px] font-bold text-rose-700 hover:bg-rose-100">Delete</button>
                  </span>) },
              ]}
              empty={<PortalEmpty icon="video" title={videos.length ? 'No video matches that' : 'No video reviews yet'} sub={videos.length ? 'Clear the search.' : 'Upload a client testimonial video to show it on the site.'} cta={false} />}
            />
          )}
        </Panel>
      )}
      {confirmDialog}
    </div>
  );
}

const REVIEW_PAGES = [
  ['homepage', 'Homepage'],
  ['/services/website-development', 'Website Development'],
  ['/services/app-development', 'App Development'],
  ['/services/software-development', 'Software Development'],
  ['/services/cyber-security', 'Cyber Security'],
  ['/services/drone-development', 'Drone Development'],
  ['/services/iot-development', 'IoT Projects'],
  ['/services/ai-automation', 'AI & Automation'],
  ['/services/ui-ux-design', 'UI / UX Design'],
  ['/services/digital-marketing', 'Digital Marketing'],
  ['/services/social-media-management', 'Social Media Management'],
  ['/services/business-consulting', 'Business Consulting'],
];

/* — Add / Edit Written Review Page — */
function AddEditReviewPage() {
  const navigate = useNavigate();
  const location = useLocation();
  const { id } = useParams();
  const { showToast } = useToast();
  const existingReview = location.state?.review || null;

  const [form, setForm] = useState({
    client_name: existingReview?.client_name || '',
    client_role: existingReview?.client_role || '',
    client_company: existingReview?.client_company || '',
    client_country: existingReview?.client_country || '',
    quote: existingReview?.quote || '',
    rating: existingReview?.rating || 5,
    page_path: existingReview?.page_path || 'homepage',
    avatar_url: existingReview?.avatar_url || ''
  });
  const [avatarFile, setAvatarFile] = useState(null);
  const [avatarPreview, setAvatarPreview] = useState(existingReview?.avatar_url || '');
  const [isSubmitting, setIsSubmitting] = useState(false);
  /* A direct visit or refresh on /edit-review/:id has no router state. The
     form used to open empty, and saving it blanked the live review. */
  const [loadingExisting, setLoadingExisting] = useState(Boolean(id && !existingReview));
  const [loadError, setLoadError] = useState('');

  const API_BASE = import.meta.env.VITE_API_BASE || "/api";
  const sessionId = localStorage.getItem('session_id');

  useEffect(() => {
    if (!id || existingReview) return;
    fetch(`${API_BASE}/manage_reviews.php?action=list`, { headers: authHeaders() })
      .then(r => r.json())
      .then(d => {
        const r = (d.reviews || []).find(x => String(x.id) === String(id));
        if (!r) { setLoadError('That review no longer exists.'); return; }
        setForm({ client_name: r.client_name || '', client_role: r.client_role || '', client_company: r.client_company || '', client_country: r.client_country || '', quote: r.quote || '', rating: r.rating || 5, page_path: r.page_path || 'homepage', avatar_url: r.avatar_url || '' });
        setAvatarPreview(r.avatar_url || '');
      })
      .catch(() => setLoadError('Could not load this review.'))
      .finally(() => setLoadingExisting(false));
  }, [id]); // eslint-disable-line react-hooks/exhaustive-deps

  const handleAvatarFile = (e) => {
    const file = e.target.files[0];
    if (file) {
      if (file.size > 5 * 1024 * 1024) { showToast('That image is over 5 MB.', 'error'); e.target.value = ''; return; }
      setAvatarFile(file);
      setAvatarPreview(URL.createObjectURL(file));
    }
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    setIsSubmitting(true);

    const formData = new FormData();
    formData.append('action', id ? 'edit' : 'add');
    formData.append('session_id', sessionId || '');
    if (id) formData.append('id', id);

    Object.keys(form).forEach(key => {
      formData.append(key, form[key]);
    });

    if (avatarFile) {
      formData.append('avatar_file', avatarFile);
    }

    try {
      const res = await fetch(`${API_BASE}/manage_reviews.php`, {
        method: 'POST',
        headers: authHeaders(),
        body: formData,
      });
      const data = await res.json();
      if (res.ok && data.success) {
        showToast(data.message || 'Review saved successfully!', 'success');
        navigate('/portal/static-page?tab=written');
      } else {
        showToast(data.message || 'Failed to save review', 'error');
      }
    } catch {
      showToast('Network error saving review', 'error');
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <div className="max-w-3xl mx-auto space-y-6 font-sans">
      <div className="flex items-center justify-between">
        <button
          onClick={() => navigate('/portal/static-page?tab=written')}
          className="inline-flex items-center gap-2 text-xs font-bold text-slate-500 hover:text-slate-900 bg-white border border-slate-200 px-3 py-1.5 rounded-lg transition"
        >
          <Icon n="chevL" className="h-3.5 w-3.5" /> Back to CMS
        </button>
        <h1 className="font-bold tracking-tight text-slate-900">
          {id ? 'Edit client review' : 'Add a client review'}
        </h1>
      </div>

      {loadError && <div role="alert" className="rounded-xl border border-rose-200 bg-rose-50 px-4 py-3 text-sm font-semibold text-rose-800">{loadError}</div>}
      {loadingExisting ? <Card className="p-10 text-center text-sm text-slate-500">Loading review…</Card> : !loadError && (
      <Card className="p-6 sm:p-8 bg-white">
        <form onSubmit={handleSubmit} className="space-y-5 text-xs text-slate-800">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label className="block mb-1 font-bold uppercase tracking-wider text-slate-500">Client Name *</label>
              <input
                type="text"
                required
                value={form.client_name}
                onChange={(e) => setForm({ ...form, client_name: e.target.value })}
                className="w-full rounded-xl border border-slate-300 p-2.5 font-semibold text-slate-800 focus:border-blue-500 focus:outline-none"
              />
            </div>
            <div>
              <label className="block mb-1 font-bold uppercase tracking-wider text-slate-500">Role / Job Title</label>
              <input
                type="text"
                value={form.client_role}
                onChange={(e) => setForm({ ...form, client_role: e.target.value })}
                className="w-full rounded-xl border border-slate-300 p-2.5 font-semibold text-slate-800 focus:border-blue-500 focus:outline-none"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label className="block mb-1 font-bold uppercase tracking-wider text-slate-500">Company Name</label>
              <input
                type="text"
                value={form.client_company}
                onChange={(e) => setForm({ ...form, client_company: e.target.value })}
                className="w-full rounded-xl border border-slate-300 p-2.5 font-semibold text-slate-800 focus:border-blue-500 focus:outline-none"
              />
            </div>
            <div>
              <label className="block mb-1 font-bold uppercase tracking-wider text-slate-500">Country / Location</label>
              <input
                type="text"
                value={form.client_country}
                onChange={(e) => setForm({ ...form, client_country: e.target.value })}
                className="w-full rounded-xl border border-slate-300 p-2.5 font-semibold text-slate-800 focus:border-blue-500 focus:outline-none"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label className="block mb-1 font-bold uppercase tracking-wider text-slate-500">Page Path *</label>
              <select
                value={form.page_path}
                onChange={(e) => setForm({ ...form, page_path: e.target.value })}
                className="w-full rounded-xl border border-slate-300 p-2.5 font-semibold text-slate-800 bg-white focus:border-blue-500 focus:outline-none"
              >
                <option value="homepage">Homepage</option>
                <option value="/services/website-development">Website Development</option>
                <option value="/services/app-development">App Development</option>
                <option value="/services/software-development">Software Development</option>
                <option value="/services/cyber-security">Cyber Security</option>
                <option value="/services/drone-development">Drone Development</option>
                <option value="/services/iot-development">IoT Projects</option>
                <option value="/services/ai-automation">AI & Automation</option>
                <option value="/services/ui-ux-design">UI / UX Design</option>
                <option value="/services/digital-marketing">Digital Marketing</option>
                <option value="/services/social-media-management">Social Media Management</option>
                <option value="/services/business-consulting">Business Consulting</option>
              </select>
            </div>
            <div>
              <label className="block mb-1 font-bold uppercase tracking-wider text-slate-500">Rating (1 to 5)</label>
              <input
                type="number"
                min="1"
                max="5"
                value={form.rating}
                onChange={(e) => setForm({ ...form, rating: Math.min(5, Math.max(1, parseInt(e.target.value) || 5)) })}
                className="w-full rounded-xl border border-slate-300 p-2.5 font-semibold text-slate-800 focus:border-blue-500 focus:outline-none"
              />
            </div>
          </div>

          <div>
            <label className="block mb-1 font-bold uppercase tracking-wider text-slate-500">Client Review Quote *</label>
            <textarea
              rows={4}
              required
              value={form.quote}
              onChange={(e) => setForm({ ...form, quote: e.target.value })}
              className="w-full rounded-xl border border-slate-300 p-2.5 font-medium text-slate-800 focus:border-blue-500 focus:outline-none"
              placeholder="Enter client's testimonial quote..."
            />
          </div>

          {/* Avatar Image File Picker */}
          <div>
            <label className="block mb-1 font-bold uppercase tracking-wider text-slate-500">Client Avatar Image (Choose File)</label>
            <div className="flex items-center gap-4 p-3 border border-dashed border-slate-300 rounded-xl bg-slate-50">
              {avatarPreview ? (
                <img
                  src={apiAsset(avatarPreview)}
                  alt="Avatar preview"
                  className="h-12 w-12 rounded-full object-cover border border-blue-500"
                />
              ) : (
                <div className="h-12 w-12 rounded-full bg-blue-100 text-blue-600 flex items-center justify-center font-bold">
                  Avatar
                </div>
              )}
              <div className="flex-1 min-w-0">
                <input
                  type="file"
                  accept="image/*"
                  onChange={handleAvatarFile}
                  className="block w-full text-xs text-slate-500 file:mr-3 file:py-1.5 file:px-3 file:rounded-lg file:border-0 file:text-xs file:font-bold file:bg-blue-600 file:text-white hover:file:bg-blue-700 cursor-pointer"
                />
                <p className="mt-1 text-[10px] text-slate-400">Click Choose File to pick an avatar image from file manager.</p>
              </div>
            </div>
          </div>

          <div className="flex items-center justify-end gap-3 pt-4 border-t">
            <button
              type="button"
              onClick={() => navigate('/portal/static-page?tab=written')}
              className="rounded-xl border border-slate-200 bg-white px-5 py-2.5 font-bold text-slate-700 hover:bg-slate-50"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={isSubmitting}
              className="rounded-xl bg-blue-600 px-6 py-2.5 font-bold text-white shadow-md hover:bg-blue-700 disabled:opacity-50"
            >
              {isSubmitting ? 'Saving Review...' : 'Save Review'}
            </button>
          </div>
        </form>
      </Card>
      )}
    </div>
  );
}

/* — Add / Edit Video Review Page — */
function AddEditVideoReviewPage() {
  const navigate = useNavigate();
  const location = useLocation();
  const { id } = useParams();
  const { showToast } = useToast();
  const existingVideo = location.state?.video || null;

  const [form, setForm] = useState({
    client_name: existingVideo?.client_name || '',
    client_role: existingVideo?.client_role || '',
    client_company: existingVideo?.client_company || '',
    client_country: existingVideo?.client_country || '',
    quote: existingVideo?.quote || '',
    video_url: existingVideo?.video_url || '',
    thumbnail_url: existingVideo?.thumbnail_url || '',
    rating: existingVideo?.rating || 5,
    duration: existingVideo?.duration || '',
    highlight: existingVideo?.highlight || '',
    highlight_label: existingVideo?.highlight_label || '',
    category: existingVideo?.category || '',
    avatar_url: existingVideo?.avatar_url || ''
  });

  const [videoFile, setVideoFile] = useState(null);
  const [videoPreviewUrl, setVideoPreviewUrl] = useState(existingVideo?.video_url || '');
  const [thumbnailFile, setThumbnailFile] = useState(null);
  const [avatarFile, setAvatarFile] = useState(null);
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [loadingExisting, setLoadingExisting] = useState(Boolean(id && !existingVideo));
  const [loadError, setLoadError] = useState('');

  const API_BASE = import.meta.env.VITE_API_BASE || "/api";
  const sessionId = localStorage.getItem('session_id');

  /* Direct visit / refresh on the edit URL: load the record instead of
     opening an empty form that would blank it on save. */
  useEffect(() => {
    if (!id || existingVideo) return;
    fetch(`${API_BASE}/manage_review_videos.php?action=list`, { headers: authHeaders() })
      .then(r => r.json())
      .then(d => {
        const v = (d.videos || []).find(x => String(x.id) === String(id));
        if (!v) { setLoadError('That video review no longer exists.'); return; }
        setForm(f => Object.fromEntries(Object.keys(f).map(k => [k, v[k] ?? (k === 'rating' ? 5 : '')])));
        setVideoPreviewUrl(v.video_url || '');
      })
      .catch(() => setLoadError('Could not load this video review.'))
      .finally(() => setLoadingExisting(false));
  }, [id]); // eslint-disable-line react-hooks/exhaustive-deps

  // Handle Video File selection & Auto Duration Calculation
  const handleVideoFileChange = (e) => {
    const file = e.target.files[0];
    if (file) {
      setVideoFile(file);
      const url = URL.createObjectURL(file);
      setVideoPreviewUrl(url);
    }
  };

  // Callback on hidden video loadedmetadata event
  const handleLoadedMetadata = (e) => {
    const durInSeconds = Math.round(e.target.duration);
    if (durInSeconds > 0) {
      const m = String(Math.floor(durInSeconds / 60)).padStart(2, '0');
      const s = String(durInSeconds % 60).padStart(2, '0');
      const formattedDuration = `${m}:${s}`;
      setForm(prev => ({ ...prev, duration: formattedDuration }));
      showToast(`Video duration calculated automatically: ${formattedDuration}`, 'info');
    }
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    setIsSubmitting(true);

    const formData = new FormData();
    formData.append('action', id ? 'edit' : 'add');
    formData.append('session_id', sessionId || '');
    if (id) formData.append('id', id);

    Object.keys(form).forEach(key => {
      formData.append(key, form[key]);
    });

    if (videoFile) formData.append('video_file', videoFile);
    if (thumbnailFile) formData.append('thumbnail_file', thumbnailFile);
    if (avatarFile) formData.append('avatar_file', avatarFile);

    try {
      const res = await fetch(`${API_BASE}/manage_review_videos.php`, {
        method: 'POST',
        headers: authHeaders(),
        body: formData,
      });
      const data = await res.json();
      if (res.ok && data.success) {
        showToast(data.message || 'Video review saved successfully!', 'success');
        navigate('/portal/static-page?tab=video');
      } else {
        showToast(data.message || 'Failed to save video review', 'error');
      }
    } catch {
      showToast('Network error saving video review', 'error');
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <div className="max-w-3xl mx-auto space-y-6 font-sans">
      {/* Hidden Video element for metadata duration calculation */}
      {videoFile && videoPreviewUrl && (
        <video
          src={videoPreviewUrl}
          onLoadedMetadata={handleLoadedMetadata}
          className="hidden"
          preload="metadata"
        />
      )}

      <div className="flex items-center justify-between">
        <button
          onClick={() => navigate('/portal/static-page?tab=video')}
          className="inline-flex items-center gap-2 text-xs font-bold text-slate-500 hover:text-slate-900 bg-white border border-slate-200 px-3 py-1.5 rounded-lg transition"
        >
          <Icon n="chevL" className="h-3.5 w-3.5" /> Back to CMS
        </button>
        <h2 className="font-sans text-lg font-bold text-slate-900">
          {id ? 'Edit Video Review' : 'Add New Video Review'}
        </h2>
      </div>

      {loadError && <div role="alert" className="rounded-xl border border-rose-200 bg-rose-50 px-4 py-3 text-sm font-semibold text-rose-800">{loadError}</div>}
      {loadingExisting ? <Card className="p-10 text-center text-sm text-slate-500">Loading video review…</Card> : !loadError && (
      <Card className="p-6 sm:p-8 bg-white">
        <form onSubmit={handleSubmit} className="space-y-5 text-xs text-slate-800">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label className="block mb-1 font-bold uppercase tracking-wider text-slate-500">Client Name *</label>
              <input
                type="text"
                required
                value={form.client_name}
                onChange={(e) => setForm({ ...form, client_name: e.target.value })}
                className="w-full rounded-xl border border-slate-300 p-2.5 font-semibold text-slate-800 focus:border-blue-500 focus:outline-none"
              />
            </div>
            <div>
              <label className="block mb-1 font-bold uppercase tracking-wider text-slate-500">Role / Job Title</label>
              <input
                type="text"
                value={form.client_role}
                onChange={(e) => setForm({ ...form, client_role: e.target.value })}
                className="w-full rounded-xl border border-slate-300 p-2.5 font-semibold text-slate-800 focus:border-blue-500 focus:outline-none"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label className="block mb-1 font-bold uppercase tracking-wider text-slate-500">Company Name</label>
              <input
                type="text"
                value={form.client_company}
                onChange={(e) => setForm({ ...form, client_company: e.target.value })}
                className="w-full rounded-xl border border-slate-300 p-2.5 font-semibold text-slate-800 focus:border-blue-500 focus:outline-none"
              />
            </div>
            <div>
              <label className="block mb-1 font-bold uppercase tracking-wider text-slate-500">Country / Location</label>
              <input
                type="text"
                value={form.client_country}
                onChange={(e) => setForm({ ...form, client_country: e.target.value })}
                className="w-full rounded-xl border border-slate-300 p-2.5 font-semibold text-slate-800 focus:border-blue-500 focus:outline-none"
              />
            </div>
          </div>

          {/* Video File Picker with Auto Duration */}
          <div className="p-4 border border-blue-200 rounded-2xl bg-blue-50/50 space-y-3">
            <label className="block font-bold uppercase tracking-wider text-blue-900">
              Video File (Choose File from File Manager) *
            </label>
            <input
              type="file"
              accept="video/*"
              onChange={handleVideoFileChange}
              className="block w-full text-xs text-slate-600 file:mr-3 file:py-2 file:px-4 file:rounded-xl file:border-0 file:text-xs file:font-bold file:bg-blue-600 file:text-white hover:file:bg-blue-700 cursor-pointer"
            />
            {videoFile && (
              <div className="text-[11px] font-semibold text-blue-700 flex items-center gap-2">
                ✓ Selected video: <span className="font-mono">{videoFile.name}</span> ({(videoFile.size / (1024 * 1024)).toFixed(2)} MB)
              </div>
            )}
            <div>
              <label className="block mb-1 font-bold uppercase tracking-wider text-slate-500">Video Duration (Auto Calculated)</label>
              <input
                type="text"
                value={form.duration}
                onChange={(e) => setForm({ ...form, duration: e.target.value })}
                placeholder="e.g. 02:30 (Auto fills when video is chosen)"
                className="w-full rounded-xl border border-slate-300 p-2.5 font-mono font-bold text-blue-600 bg-white focus:border-blue-500 focus:outline-none"
              />
            </div>
          </div>

          {/* Thumbnail File Picker */}
          <div>
            <label className="block mb-1 font-bold uppercase tracking-wider text-slate-500">Thumbnail Image (Choose File)</label>
            <input
              type="file"
              accept="image/*"
              onChange={(e) => setThumbnailFile(e.target.files[0])}
              className="block w-full text-xs text-slate-500 file:mr-3 file:py-1.5 file:px-3 file:rounded-lg file:border-0 file:text-xs file:font-bold file:bg-slate-700 file:text-white hover:file:bg-slate-800 cursor-pointer"
            />
          </div>

          {/* Avatar File Picker */}
          <div>
            <label className="block mb-1 font-bold uppercase tracking-wider text-slate-500">Client Avatar Image (Choose File)</label>
            <input
              type="file"
              accept="image/*"
              onChange={(e) => setAvatarFile(e.target.files[0])}
              className="block w-full text-xs text-slate-500 file:mr-3 file:py-1.5 file:px-3 file:rounded-lg file:border-0 file:text-xs file:font-bold file:bg-slate-700 file:text-white hover:file:bg-slate-800 cursor-pointer"
            />
          </div>

          <div>
            <label className="block mb-1 font-bold uppercase tracking-wider text-slate-500">Testimonial Quote</label>
            <textarea
              rows={3}
              value={form.quote}
              onChange={(e) => setForm({ ...form, quote: e.target.value })}
              className="w-full rounded-xl border border-slate-300 p-2.5 font-medium text-slate-800 focus:border-blue-500 focus:outline-none"
            />
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label className="block mb-1 font-bold uppercase tracking-wider text-slate-500">Category</label>
              <input
                type="text"
                value={form.category}
                onChange={(e) => setForm({ ...form, category: e.target.value })}
                placeholder="Operations · Healthcare"
                className="w-full rounded-xl border border-slate-300 p-2.5 font-semibold text-slate-800 focus:border-blue-500 focus:outline-none"
              />
            </div>
            <div>
              <label className="block mb-1 font-bold uppercase tracking-wider text-slate-500">Rating (1 to 5)</label>
              <input
                type="number"
                min="1"
                max="5"
                value={form.rating}
                onChange={(e) => setForm({ ...form, rating: Math.min(5, Math.max(1, parseInt(e.target.value) || 5)) })}
                className="w-full rounded-xl border border-slate-300 p-2.5 font-semibold text-slate-800 focus:border-blue-500 focus:outline-none"
              />
            </div>
          </div>

          <div className="flex items-center justify-end gap-3 pt-4 border-t">
            <button
              type="button"
              onClick={() => navigate('/portal/static-page?tab=video')}
              className="rounded-xl border border-slate-200 bg-white px-5 py-2.5 font-bold text-slate-700 hover:bg-slate-50"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={isSubmitting}
              className="rounded-xl bg-blue-600 px-6 py-2.5 font-bold text-white shadow-md hover:bg-blue-700 disabled:opacity-50"
            >
              {isSubmitting ? 'Saving Video Review...' : 'Save Video Review'}
            </button>
          </div>
        </form>
      </Card>
      )}
    </div>
  );
}

/* ----------------------------- Shell ------------------------------------ */
/* Unread messages for the menu badge and the bell. Clients count replies
   from the team across their threads; staff count client messages nobody on
   the team has read yet (the staff inbox). Re-read on navigation, on focus,
   every minute, and when the Messages page reads or sends something. */
function useUnreadMessages(user) {
  const [unread, setUnread] = useState(0)
  const loc = useLocation()
  const staff = isStaffUser(user)
  const email = user?.email || ''
  useEffect(() => {
    if (!email) { setUnread(0); return undefined }
    let alive = true
    const API_BASE = import.meta.env.VITE_API_BASE || '/api'
    const load = () => {
      if (!localStorage.getItem('session_id')) return
      fetch(`${API_BASE}/portal-messages.php${staff ? '?inbox=1' : ''}`, { headers: authHeaders() })
        .then((r) => r.json())
        .then((d) => {
          if (!alive || !d.success) return
          const n = staff
            ? (d.accounts || []).reduce((t, a) => t + (Number(a.unread_by_team) || 0), 0)
            : (d.threads || []).reduce((t, x) => t + (Number(x.unread) || 0), 0)
          setUnread(n)
        })
        .catch(() => { /* the badge simply stays as it was */ })
    }
    load()
    const iv = setInterval(load, 60000)
    window.addEventListener('focus', load)
    window.addEventListener('portal:messages-changed', load)
    return () => { alive = false; clearInterval(iv); window.removeEventListener('focus', load); window.removeEventListener('portal:messages-changed', load) }
  }, [email, staff, loc.pathname])
  return unread
}

function PortalShell() {
  const [collapsed, setCollapsed] = useState(false)
  const [mobileOpen, setMobileOpen] = useState(false)
  const [user, setUser] = useState(null)
  const [projects, setProjects] = useState([])
  const [teamMembers, setTeamMembers] = useState([])
  const [showLogoutModal, setShowLogoutModal] = useState(false)
  const [isLoggingOut, setIsLoggingOut] = useState(false)
  const loc = useLocation()
  const navigate = useNavigate()
  const { showToast } = useToast()

  const [projectsLoaded, setProjectsLoaded] = useState(false)
  const [unreachable, setUnreachable] = useState(false)
  const [attempt, setAttempt] = useState(0)
  /* Opened from a connected laptop: only the pages in LAPTOP_PAGES, no messages, no projects. */
  const laptop = !!(user || getCachedUser())?.laptop
  const unreadMessages = useUnreadMessages(laptop ? null : user)
  const securityOs = useSecurityOsEnabled(!!user)
  const tier = useTier()
  // No "Upgrade" hint for somebody with a paid licence, or with an order for one under way.
  const aiPaid = laptop || !!(tier && ((tier.edition_label && !/free/i.test(tier.edition_label)) || tier.order))
  const badge = useBadges(user, projects, unreadMessages)
  /* The website's dark look, also for dialogs drawn outside this tree. */
  useLayoutEffect(() => {
    const root = document.documentElement
    root.classList.add('pt-on')
    return () => root.classList.remove('pt-on')
  }, [])
  /* One-off notice handed over by the sign-in page (e.g. password reset). */
  /* Read in the initializer, removed in an effect: StrictMode runs
     initializers twice, and removing there lost the notice. */
  const [notice, setNotice] = useState(() => {
    try { return sessionStorage.getItem('portal_notice') || '' } catch { return '' }
  })
  useEffect(() => { try { sessionStorage.removeItem('portal_notice') } catch { /* ignore */ } }, [])

  const confirmLogout = async () => {
    setIsLoggingOut(true);
    const API_BASE = import.meta.env.VITE_API_BASE || "/api";
    /* logout.php ends the session named by the X-Session-Id header. It used
       to be sent an email address only, which it ignores, so the token stayed
       valid on the server after "Logged out". */
    try {
      await fetch(`${API_BASE}/logout.php`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...authHeaders() },
        body: '{}',
      });
    } catch (err) {
      /* still clear the local session below */
    }
    leavePortal();
  };

  useEffect(() => { setMobileOpen(false) }, [loc.pathname])

  useEffect(() => {
    const API_BASE = import.meta.env.VITE_API_BASE || "/api";
    fetch(`${API_BASE}/get-team.php`)
      .then(res => res.json())
      .then(data => {
        if (data.ok && data.sections && data.sections.team) {
          setTeamMembers(data.sections.team);
        }
      })
      .catch(() => { /* the Team page shows its own empty state */ });
  }, []);

  /* The client's own projects, for the sidebar badges, alerts and the
     services page. Read from the lifecycle endpoint (session in the header)
     rather than get-projects.php, which takes the token in the query string.
     Staff get every project from that endpoint, which is not "their"
     projects, so the shell keeps none for them. */
  const fetchProjects = (who = user) => {
    if (!localStorage.getItem('session_id')) return;
    if (who && (who.laptop || isStaffUser(who))) { setProjects([]); setProjectsLoaded(true); return; }
    const API_BASE = import.meta.env.VITE_API_BASE || "/api";
    fetch(`${API_BASE}/project-lifecycle.php?list=1`, { headers: authHeaders() })
      .then(res => res.json())
      .then(data => {
        if (data.success && data.projects) {
          setProjects(data.projects.map(p => ({ ...p, status: p.status ? p.status.toLowerCase() : 'pending' })));
        }
      })
      .catch(() => { /* pages that need projects load their own and show errors */ })
      .finally(() => setProjectsLoaded(true));
    invalidateEngagements();
  };

  useEffect(() => {
    /* Signing in brings the person back to the page they opened. */
    const signIn = () => {
      const { pathname, search } = window.location; // already /login when this runs twice
      if (pathname.startsWith('/portal')) rememberReturn(pathname + search);
      navigate('/login');
    };
    if (!localStorage.getItem('session_id')) {
      signIn();
      return;
    }
    setUnreachable(false);
    fetchCurrentUser({ force: true })
      .then(u => {
        if (u) {
          setUser(u);
          fetchProjects(u);
        } else if (!getSessionId()) {
          signIn();
        } else {
          setUnreachable(true); // the server did not answer: nothing private opens, nobody is signed out
        }
      });
  }, [navigate, attempt]);

  return (
    <div id="portal-root" className="min-h-screen">
      <Sidebar
        user={user}
        projects={projects}
        badge={badge}
        securityOs={securityOs}
        aiPaid={aiPaid}
        collapsed={collapsed}
        setCollapsed={setCollapsed}
        mobileOpen={mobileOpen}
        setMobileOpen={setMobileOpen}
        onOpenProfile={() => navigate('/portal/settings')}
      />
      <div className={`pt-body${collapsed ? ' is-slim' : ''}`}>
        <TopBar
          user={user}
          projects={projects}
          unread={unreadMessages}
          onMenu={() => setMobileOpen(true)}
          onToggleSide={() => setCollapsed(!collapsed)}
          sideCollapsed={collapsed}
          onOpenProfile={() => navigate('/portal/settings')}
          onLogout={() => setShowLogoutModal(true)}
        />
        <main className="pt-main">
          {user?.two_step_needed && (
            <div role="status" className="mb-5 flex flex-wrap items-center justify-between gap-3 rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-[14px] text-amber-900">
              <span className="font-semibold">Your team requires two-step sign-in. Turn it on to manage things again.</span>
              <Link to="/portal/settings?section=security" className="inline-flex min-h-[40px] items-center font-bold underline">Turn it on</Link>
            </div>
          )}
          {notice && (
            <div role="status" className="mb-5 flex items-start justify-between gap-3 rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-[13.5px] text-amber-900">
              <span>{notice} <Link to="/forgot-password" className="font-bold underline">Forgot password</Link></span>
              <button type="button" onClick={() => setNotice('')} aria-label="Dismiss" className="grid size-10 shrink-0 place-items-center rounded-lg hover:bg-amber-100"><Icon n="x" className="h-4 w-4" /></button>
            </div>
          )}
          {laptop && user && (
            <div className="mb-6 flex flex-wrap items-center justify-between gap-x-4 rounded-xl border border-slate-200 bg-white px-4 py-1.5 text-[13.5px] text-slate-700">
              <span className="min-w-0 py-1.5">Opened from your laptop as <b className="text-slate-900">{user.name}</b></span>
              <button type="button" onClick={() => setShowLogoutModal(true)} className="min-h-[40px] font-bold text-blue-700">Not you? Sign out</button>
            </div>
          )}
          <ScreenBoundary key={loc.pathname}>
            {/* No page opens before the server has said who this is. */}
            {!user ? (unreachable
              ? <ErrorNote onRetry={() => setAttempt((n) => n + 1)}>Could not reach the server. Please try again.</ErrorNote>
              : <Skeleton rows={3} className="h-28" />)
              : laptop && !LAPTOP_PAGES.test(loc.pathname) ? <ConfirmYou />
              : <Outlet context={{ user, setUser, projects, projectsLoaded, setProjects, fetchProjects, teamMembers }} />}
          </ScreenBoundary>
        </main>
      </div>

      <PhoneTabs user={user} badge={badge} securityOs={securityOs} onMenu={() => setMobileOpen(true)} />

      {/* Logout Confirmation Modal */}
      <AnimatePresence>
        {showLogoutModal && (
          <div className="fixed inset-0 z-[9999] flex items-start justify-center overflow-y-auto p-4 sm:items-center">
            <motion.div
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              exit={{ opacity: 0 }}
              onClick={() => !isLoggingOut && setShowLogoutModal(false)}
              className="absolute inset-0 bg-black/70 backdrop-blur-md"
            />
            <motion.div
              initial={{ opacity: 0, scale: 0.92, y: 20 }}
              animate={{ opacity: 1, scale: 1, y: 0 }}
              exit={{ opacity: 0, scale: 0.92, y: 20 }}
              transition={{ type: 'spring', damping: 25, stiffness: 300 }}
              className="relative z-10 w-full max-w-md overflow-hidden rounded-2xl border border-slate-200 bg-white p-6 sm:p-8 shadow-2xl text-slate-900 font-sans"
            >
              <div className="flex items-start gap-4">
                <div className="flex h-12 w-12 shrink-0 items-center justify-center rounded-xl bg-rose-50 text-rose-600 border border-rose-100">
                  <Icon n="logout" className="h-6 w-6" />
                </div>
                <div className="flex-1">
                  <h3 className="font-sans text-lg font-bold text-slate-900 tracking-tight">Log out?</h3>
                  <p className="mt-1.5 text-xs text-slate-600 leading-relaxed">
                    Anything you have not saved is lost.
                  </p>
                </div>
              </div>
              <div className="mt-6 flex items-center justify-end gap-3 pt-4 border-t border-slate-100">
                <button
                  type="button"
                  disabled={isLoggingOut}
                  onClick={() => setShowLogoutModal(false)}
                  className="rounded-xl border border-slate-200 bg-white px-4 py-2.5 text-xs font-semibold text-slate-700 hover:bg-slate-50 transition-colors disabled:opacity-50"
                >
                  Cancel
                </button>
                <button
                  type="button"
                  disabled={isLoggingOut}
                  onClick={confirmLogout}
                  className="inline-flex items-center gap-2 rounded-xl bg-rose-600 px-5 py-2.5 text-xs font-semibold text-white shadow-md hover:bg-rose-700 transition-colors disabled:opacity-50"
                >
                  {isLoggingOut ? 'Logging out...' : 'Log out'}
                </button>
              </div>
            </motion.div>
          </div>
        )}
      </AnimatePresence>
    </div>
  )
}

/* One broken screen must never blank the whole portal: the boundary sits
   inside the shell, so the sidebar and top bar stay, and it resets when the
   route changes (keyed by pathname). */
class ScreenBoundary extends Component {
  constructor(props) { super(props); this.state = { failed: false } }
  static getDerivedStateFromError() { return { failed: true } }
  componentDidCatch(err) { console.error('[portal] screen crashed:', err) }
  render() {
    if (!this.state.failed) return this.props.children
    return (
      <Card className="mx-auto max-w-lg p-8 text-center">
        <Icon n="alert" className="mx-auto h-10 w-10 text-amber-500" />
        <h2 className="mt-3 font-sans text-lg font-bold text-slate-900">Something went wrong on this screen</h2>
        <p className="mt-1.5 text-sm text-slate-500">The rest of the portal still works. Reload to try again, or go back to the dashboard.</p>
        <div className="mt-5 flex flex-wrap justify-center gap-2">
          <button type="button" onClick={() => window.location.reload()} className="btn-on-solid inline-flex min-h-[40px] items-center rounded-xl bg-blue-600 px-4 text-sm font-bold text-white hover:bg-blue-700">Reload</button>
          <Link to="/portal" className="inline-flex min-h-[40px] items-center rounded-xl border border-slate-200 bg-white px-4 text-sm font-bold text-slate-700 hover:bg-slate-50">Back to home</Link>
        </div>
      </Card>
    )
  }
}

/* ============================== ATOMS ================================== */
function Card({ children, className = '', as: Tag = 'div', ...rest }) {
  return (
    <Tag
      className={
        'relative overflow-hidden rounded-2xl border shadow-[0_1px_2px_rgba(15,23,42,0.04),0_8px_24px_-16px_rgba(15,23,42,0.12)] ' +
        className
      }
      style={{ background: T.bgS2, borderColor: T.border }}
      {...rest}
    >
      {children}
    </Tag>
  )
}

function PageHeader({ title, sub, action }) {
  return (
    <div className="mb-6 flex flex-wrap items-end justify-between gap-4 lg:mb-8">
      <div className="min-w-0">
        <h1 className="text-[clamp(1.75rem,2.8vw,2.35rem)] font-bold leading-[1.1] tracking-[-0.02em] text-white">{title}</h1>
        {sub && <p className="mt-2 max-w-2xl text-[15px] leading-relaxed text-slate-600">{sub}</p>}
      </div>
      {action}
    </div>
  )
}

function Sparkline({ data = [], color = '#A78BFA', height = 36 }) {
  if (!data.length) return null
  const max = Math.max(...data)
  const min = Math.min(...data)
  const span = max - min || 1
  const w = 100
  const pts = data.map((v, i) => {
    const x = (i / (data.length - 1)) * w
    const y = height - ((v - min) / span) * (height - 4) - 2
    return `${x},${y}`
  })
  return (
    <svg viewBox={`0 0 ${w} ${height}`} className="h-9 w-full" preserveAspectRatio="none">
      <defs>
        <linearGradient id={`sg-${color}`} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor={color} stopOpacity="0.4" />
          <stop offset="100%" stopColor={color} stopOpacity="0" />
        </linearGradient>
      </defs>
      <polyline points={`${pts.join(' ')} ${w},${height} 0,${height}`} fill={`url(#sg-${color})`} />
      <polyline points={pts.join(' ')} fill="none" stroke={color} strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  )
}

function KPI({ label, value }) {
  return (
    <Card className="p-5 transition-transform hover:-translate-y-0.5">
      <div className="font-sans text-[10px] font-bold uppercase tracking-[0.22em] text-slate-500">{label}</div>
      <div className="mt-3 font-sans text-[clamp(1.75rem,3vw,2.2rem)] font-bold tracking-tight text-white">{value}</div>
    </Card>
  )
}

function StatusPill({ tone = 'default', children }) {
  const map = {
    success: 'bg-emerald-400/15 text-emerald-300 ring-emerald-400/30',
    warning: 'bg-amber-400/15 text-amber-300 ring-amber-400/30',
    danger: 'bg-rose-400/15 text-rose-300 ring-rose-400/30',
    info: 'bg-sky-400/15 text-sky-300 ring-sky-400/30',
    brand: 'bg-violet-400/15 text-violet-300 ring-violet-400/30',
    default: 'bg-white/10 text-slate-300 ring-white/10',
  }
  return (
    <span className={'inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 font-sans text-[10px] font-bold uppercase tracking-wider ring-1 ' + map[tone]}>
      {children}
    </span>
  )
}

function Avatar({ src, name, size = 28 }) {
  return (
    <img src={src} alt={name} className="rounded-full object-cover ring-2 ring-[#0d1525]" style={{ width: size, height: size }} />
  )
}

function AvatarStack({ users = [], extra }) {
  return (
    <div className="flex items-center">
      {users.map((u, i) => (
        <div key={i} style={{ marginLeft: i === 0 ? 0 : -8 }}>
          <Avatar src={u.src} name={u.name} />
        </div>
      ))}
      {extra && (
        <span
          className="grid h-7 w-7 place-items-center rounded-full bg-white/10 text-[10px] font-bold text-slate-300 ring-2 ring-[#0d1525]"
          style={{ marginLeft: -8 }}
        >
          +{extra}
        </span>
      )}
    </div>
  )
}

function ProgressBar({ value = 0, gradient = T.brandGrad }) {
  return (
    <div className="h-1.5 w-full overflow-hidden rounded-full bg-white/[0.06]">
      <div className="h-full rounded-full" style={{ width: `${value}%`, background: gradient }} />
    </div>
  )
}

/* Shown wherever a module has nothing real to display yet. These pages used to
   ship worked examples so the sidebar felt complete, but a signed-in client
   cannot tell a sample invoice from their own, so the examples are gone. */
function PortalEmpty({ icon = 'folder', title, sub, action = null, cta = true }) {
  return (
    <div className="px-6 py-16 text-center">
      {/* A soft ring rather than a bare glyph: an empty module should still
          look like part of a finished product. */}
      <span className="mx-auto grid size-14 place-items-center rounded-2xl bg-blue-50 text-blue-600 ring-1 ring-blue-600/10">
        <Icon n={icon} className="h-6 w-6" />
      </span>
      <p className="mt-5 font-sans text-[15px] font-bold text-slate-900">{title}</p>
      {sub && <p className="mx-auto mt-2 max-w-sm text-[13.5px] leading-relaxed text-slate-600">{sub}</p>}
      {action ||
        (cta && (
          <Link
            to="/portal/services"
            className="mt-6 inline-flex items-center gap-2 rounded-xl border border-slate-200 bg-white px-5 py-2.5 text-[13px] font-bold text-slate-800 transition-colors hover:border-blue-600/30 hover:bg-slate-50"
          >
            Start a project
            <Icon n="arrow" className="h-3.5 w-3.5" />
          </Link>
        ))}
    </div>
  )
}

function PortalDashboard() {
  const { user, projects, projectsLoaded } = useOutletContext();
  if (!user || (!isStaffUser(user) && !projectsLoaded)) {
    return <div className="space-y-4" aria-busy="true"><div className="h-80 animate-pulse rounded-3xl bg-slate-100" /><div className="h-40 animate-pulse rounded-2xl bg-slate-100" /></div>;
  }
  const team = ['admin', 'super_admin'].includes(user.role);
  return (
    <>
      <SecurityHero user={user} />
      {!isTeam(user) && <SecurityWays />}
      {isStaffUser(user) ? <StaffDashboard user={user} />
        : isTeam(user) ? <><AreaTiles user={user} />{!team && projects?.length > 0 && <div className="mt-10"><ClientDashboard /></div>}</>
          : projects?.length ? <ClientDashboard /> : <StartProject picture={portalHero} />}
    </>
  );
}

/* — Services: the same pictures and words as the website's Services page — */
const OPEN_REQUEST = ['pending', 'quoted', 'accepted', 'payment_submitted', 'payment_verified', 'agreement_submitted']
const quoteFor = (name) => `/portal/services/consult?service=${encodeURIComponent(name)}`
function PortalServices() {
  const { projects } = useOutletContext()
  return (
    <>
      <PageHeader title="What do you need next?" sub="Pick a service and tell us what you want. We reply with a fixed quote." />
      <ul className="ps">
        {SERVICES.map((s) => {
          /* the name requests are stored under */
          const name = s.slug === 'ai-automation' ? 'AI & Automation' : s.title
          const mine = projects.find((p) => p.service_name === name && OPEN_REQUEST.includes(p.status))
          return (
            <li key={s.slug} className="ps-card">
              <img src={s.img} alt="" width="680" height="374" loading="lazy" decoding="async" />
              <div className="ps-text">
                <h2>{s.title}</h2>
                <p>{s.info}</p>
              </div>
              {mine && (
                <Link to={`/portal/engagements/${mine.id}`} className="ps-mine">
                  <Icon n="check2" />
                  <span>{mine.status === 'pending' ? 'Quote requested' : mine.status === 'quoted' ? 'Your quote is ready' : 'Your project is open'}</span>
                  <Icon n="arrow" />
                </Link>
              )}
              <Link to={quoteFor(name)} className="ps-go" aria-label={`Request a quote: ${s.title}`}>{mine ? 'Request another' : 'Request a quote'}<Icon n="arrow" /></Link>
            </li>
          )
        })}
        <li className="ps-card ps-else" style={{ backgroundImage: `linear-gradient(180deg, rgba(8,16,34,.1) 20%, #0a1730 68%), url(${layers})` }}>
          <div className="ps-text">
            <h2>Something else?</h2>
            <p>Tell us your goal. We work out what it takes.</p>
          </div>
          <Link to="/portal/services/consult" className="ps-go">Describe your project<Icon n="arrow" /></Link>
        </li>
      </ul>
    </>
  )
}

/* — Messages — */
/* ==========================================================================
   MESSAGES

   Rebuilt against a real backend. The previous version was a mock: the channel
   list was six invented project channels, the direct list was the public
   marketing roster, replies were synthesised when you clicked a name, and Send
   only pushed onto local state, so a client could type a message, watch it
   appear, and believe they had contacted the team when nothing had been sent.

   Threads are now derived from the client's own projects, every message is
   persisted, and the composer posts to the API.
   ========================================================================== */

/* Deterministic tint from the name, so a person keeps the same colour across
   the thread list and the transcript without storing anything. */
const AVATAR_TINTS = [
  ['#1d4ed8', '#dbeafe'], ['#7c3aed', '#ede9fe'], ['#0f766e', '#ccfbf1'],
  ['#b45309', '#fef3c7'], ['#be123c', '#ffe4e6'], ['#4338ca', '#e0e7ff'],
]

function Initials({ name, size = 36, team = false }) {
  const label = (name || '?').trim()
  const initials = label.split(/\s+/).slice(0, 2).map((w) => w[0]).join('').toUpperCase()
  let h = 0
  for (let i = 0; i < label.length; i += 1) h = (h * 31 + label.charCodeAt(i)) >>> 0
  const [fg, bg] = AVATAR_TINTS[h % AVATAR_TINTS.length]
  return (
    <span
      className="grid shrink-0 place-items-center rounded-full font-sans font-bold"
      style={{
        width: size, height: size,
        background: team ? bg : '#0f172a',
        color: team ? fg : '#ffffff',
        fontSize: Math.round(size * 0.36),
      }}
      aria-hidden
    >
      {initials || '?'}
    </span>
  )
}

function threadTime(iso) {
  if (!iso) return ''
  const d = new Date(String(iso).replace(' ', 'T'))
  if (Number.isNaN(d.getTime())) return ''
  const now = new Date()
  const sameDay = d.toDateString() === now.toDateString()
  return sameDay
    ? d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' })
    : d.toLocaleDateString(undefined, { day: 'numeric', month: 'short' })
}

function PortalMessages() {
  /* Defensive: the page should degrade to its empty state rather than throw if
     it is ever rendered outside the portal shell's outlet. */
  const { user } = useOutletContext() || {}
  const email = user?.email || ''
  const staff = isStaffUser(user)
  const API_BASE = import.meta.env.VITE_API_BASE || '/api'
  const location = useLocation()
  const params = new URLSearchParams(location.search)

  /* Staff answer clients: pick a client, then one of that client's threads.
     api/portal-messages.php lets staff read and reply on any account by
     passing user_email; a client only ever reaches their own. */
  const eng = useEngagements()
  const [client, setClient] = useState(params.get('client') || '')
  const [clientQuery, setClientQuery] = useState('')
  const [inbox, setInbox] = useState(null)
  const loadInbox = () => {
    if (!staff) return
    fetch(`${API_BASE}/portal-messages.php?inbox=1`, { headers: authHeaders() })
      .then((r) => r.json()).then((d) => setInbox(d.success ? d.accounts || [] : []))
      .catch(() => setInbox([]))
  }
  useEffect(() => { loadInbox() /* eslint-disable-next-line */ }, [staff])
  const clients = useMemo(() => {
    if (!staff) return []
    const m = new Map()
    ;(inbox || []).forEach((a) => {
      const k = String(a.user_email || '').toLowerCase()
      if (k) m.set(k, { email: a.user_email, name: a.name || a.user_email, projects: 0, unread: a.unread_by_team || 0, last: a.last })
    })
    eng.projects.forEach((p) => {
      const k = String(p.user_email || '').toLowerCase()
      if (k && !m.has(k)) m.set(k, { email: p.user_email, name: p.client_name || p.user_email, projects: 0, unread: 0 })
      if (k) m.get(k).projects += 1
    })
    const c = params.get('client')
    if (c && !m.has(c.toLowerCase())) m.set(c.toLowerCase(), { email: c, name: c, projects: 0 })
    return [...m.values()]
  }, [staff, eng.projects, inbox]) // eslint-disable-line react-hooks/exhaustive-deps

  const [threads, setThreads] = useState([])
  const [active, setActive] = useState(params.get('thread') || 'general')
  const [messages, setMessages] = useState([])
  const [loadingThreads, setLoadingThreads] = useState(true)
  const [loadingThread, setLoadingThread] = useState(false)
  const [sending, setSending] = useState(false)
  const [error, setError] = useState('')
  const [text, setText] = useState('')
  const [query, setQuery] = useState('')
  const [showList, setShowList] = useState(true)
  const scrollerRef = useRef(null)

  const who = staff ? client : email
  const forClient = staff && client ? `user_email=${encodeURIComponent(client)}` : ''

  const loadThreads = async (quiet = false) => {
    if (!who) { setLoadingThreads(false); setThreads([]); return }
    if (!quiet) setLoadingThreads(true)
    try {
      const res = await fetch(`${API_BASE}/portal-messages.php${forClient ? `?${forClient}` : ''}`, { headers: authHeaders() })
      const d = await res.json()
      if (d.success) { setThreads(d.threads || []); setError('') }
      else setError(d.message || 'Could not load conversations.')
    } catch { setError('Could not reach the server.') }
    setLoadingThreads(false)
  }

  /* Only the newest load may write the transcript. Without this a slow
     response for the thread as it was before a send (or for the thread the
     user just left) landed after the send and wiped the new message from
     view, leaving "No messages here yet" under a list that said "You: …". */
  const loadSeq = useRef(0)
  const loadThread = async (key, quiet = false) => {
    const seq = ++loadSeq.current
    if (!who) { setMessages([]); return }
    if (!quiet) setLoadingThread(true)
    try {
      const res = await fetch(
        `${API_BASE}/portal-messages.php?thread=${encodeURIComponent(key)}${forClient ? `&${forClient}` : ''}`,
        { headers: authHeaders() }
      )
      const d = await res.json()
      if (seq !== loadSeq.current) return
      setMessages(d.success ? (d.messages || []) : [])
      if (d.success) window.dispatchEvent(new Event('portal:messages-changed'))
      if (!d.success) setError(d.message || 'Could not open that conversation.')
      else if (staff) { loadInbox(); loadThreads(true) }
    } catch { if (seq === loadSeq.current) setMessages([]) }
    if (seq === loadSeq.current) setLoadingThread(false)
  }

  useEffect(() => { loadThreads() /* eslint-disable-next-line */ }, [who])
  useEffect(() => { loadThread(active) /* eslint-disable-next-line */ }, [active, who])

  // Keep the newest message in view as the transcript grows.
  useEffect(() => {
    const el = scrollerRef.current
    if (el) el.scrollTop = el.scrollHeight
  }, [messages])

  const send = async (e) => {
    e.preventDefault()
    const body = text.trim()
    if (!body || sending || !who) return
    setSending(true)
    setError('')

    /* Optimistic, but flagged pending until the server confirms, so a failed
       send cannot leave anyone believing a message went out. */
    const temp = { id: `tmp-${Date.now()}`, sender_type: staff ? 'team' : 'client', sender_name: user?.name || 'You', body, created_at: null, pending: true }
    setMessages((m) => [...m, temp])
    setText('')

    try {
      const res = await fetch(`${API_BASE}/portal-messages.php`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...authHeaders() },
        body: JSON.stringify(staff ? { action: 'reply', user_email: client, thread: active, body } : { thread: active, body }),
      })
      const d = await res.json()
      if (res.ok && d.success) {
        setMessages((m) => m.map((x) => (x.id === temp.id ? d.message : x)))
        /* Re-read the thread so a load that was still in flight cannot
           replace the transcript with its older copy. */
        loadThread(active, true)
        loadThreads(true)
        loadInbox()
      } else {
        setMessages((m) => m.filter((x) => x.id !== temp.id))
        setText(body)
        setError(d.message || 'That message did not send.')
      }
    } catch {
      setMessages((m) => m.filter((x) => x.id !== temp.id))
      setText(body)
      setError('Could not reach the server. Nothing was sent.')
    }
    setSending(false)
  }

  const visible = useMemo(() => {
    const q = query.trim().toLowerCase()
    if (!q) return threads
    return threads.filter((t) => `${t.label} ${t.sub || ''}`.toLowerCase().includes(q))
  }, [threads, query])

  const current = threads.find((t) => t.key === active)
  const totalUnread = threads.reduce((n, t) => n + (t.unread || 0), 0)
  const mineType = staff ? 'team' : 'client'
  const clientName = clients.find((c) => c.email.toLowerCase() === client.toLowerCase())?.name || client
  const shownClients = clients.filter((c) => !clientQuery.trim() || `${c.name} ${c.email}`.toLowerCase().includes(clientQuery.trim().toLowerCase()))

  const pickThread = (key) => { setActive(key); setShowList(false) }

  return (
    <>
      <PageHeader
        title={staff ? 'User messages' : 'Conversations'}
        sub={
          staff
            ? 'Pick a user to read and answer their conversations. Replies are sent as the Spectranox team.'
            : totalUnread > 0
              ? `${totalUnread} unread ${totalUnread === 1 ? 'reply' : 'replies'} from your team.`
              : 'One thread per project, plus a general channel for anything else. Every message is kept on the record.'
        }
      />

      {error && (
        <div role="alert" className="mb-4 rounded-xl border border-rose-200 bg-rose-50 px-4 py-3 text-sm font-semibold text-rose-700">
          {error}
        </div>
      )}

      {staff && (
        <Card className="mb-4 p-4">
          <div className="flex flex-col gap-3 md:flex-row md:items-end">
            <label className="block min-w-0 flex-1">
              <span className="mb-1.5 block font-sans text-[11px] font-bold uppercase tracking-[0.12em] text-slate-500">User</span>
              <select
                value={client}
                onChange={(e) => { setClient(e.target.value); setActive('general'); setShowList(true) }}
                className="min-h-[44px] w-full rounded-xl border border-slate-200 bg-white px-3 text-[14px] text-slate-900"
              >
                <option value="">{eng.loading ? 'Loading users…' : 'Choose a user'}</option>
                {shownClients.map((c) => (
                  <option key={c.email} value={c.email}>{c.unread ? `● ${c.unread} new · ` : ''}{c.name}{c.name !== c.email ? ` (${c.email})` : ''}</option>
                ))}
              </select>
            </label>
            <form
              className="flex min-w-0 flex-1 gap-2"
              onSubmit={(e) => { e.preventDefault(); const v = clientQuery.trim(); if (/^\S+@\S+\.\S+$/.test(v)) { setClient(v); setActive('general'); setShowList(true) } }}
            >
              <label className="block min-w-0 flex-1">
                <span className="mb-1.5 block font-sans text-[11px] font-bold uppercase tracking-[0.12em] text-slate-500">Filter, or open by email</span>
                <input value={clientQuery} onChange={(e) => setClientQuery(e.target.value)} placeholder="name or client@email.com"
                  className="min-h-[44px] w-full rounded-xl border border-slate-200 bg-white px-3 text-[14px] text-slate-900" />
              </label>
              <button type="submit" className="mt-auto min-h-[44px] shrink-0 rounded-xl border border-slate-200 bg-white px-4 text-[13px] font-bold text-slate-700 hover:bg-slate-50">Open</button>
            </form>
          </div>
          <p className="mt-2 text-[12px] text-slate-500">Users with a project or a conversation are listed. Anyone else can be opened by their account email.</p>
        </Card>
      )}

      {staff && !client ? (
        <Card>
          {inbox === null ? <Skeleton rows={3} className="h-12" /> : !inbox.length ? (
            <PortalEmpty icon="chat" title="No user conversations yet" sub="Choose a user above to start one. Their general conversation and one per project open here." cta={false} />
          ) : (
            <>
              <div className="border-b px-5 py-4 font-sans text-[15px] font-bold text-slate-900" style={{ borderColor: T.borderSubtle }}>Latest conversations</div>
              <ul className="divide-y divide-slate-100">
                {inbox.map((a) => (
                  <li key={a.user_email}>
                    <button type="button" onClick={() => { setClient(a.user_email); setActive(a.last?.thread_key || 'general'); setShowList(false) }}
                      className="flex min-h-[56px] w-full items-center gap-3 px-5 py-3 text-left hover:bg-slate-50">
                      <Initials name={a.name || a.user_email} team={false} />
                      <span className="min-w-0 flex-1">
                        <span className="flex items-center gap-2">
                          <span className="truncate text-[13.5px] font-bold text-slate-900">{a.name || a.user_email}</span>
                          {a.unread_by_team > 0 && <span className="btn-on-solid shrink-0 rounded-full bg-blue-600 px-1.5 text-[10px] font-bold text-white">{a.unread_by_team} new</span>}
                          <span className="ml-auto shrink-0 text-[11px] text-slate-400">{threadTime(a.last?.created_at)}</span>
                        </span>
                        <span className="mt-0.5 block truncate text-[12.5px] text-slate-500">{a.last ? `${a.last.sender_name}: ${a.last.body}` : ''}</span>
                      </span>
                    </button>
                  </li>
                ))}
              </ul>
            </>
          )}
        </Card>
      ) : (
      <Card className="overflow-hidden">
        <div className="grid grid-cols-12">
          {/* ------------------ thread list ------------------ */}
          <aside className={'col-span-12 border-b lg:col-span-4 lg:block lg:border-b-0 lg:border-r xl:col-span-3 ' + (showList ? 'block' : 'hidden')} style={{ borderColor: T.borderSubtle }}>
            <div className="border-b p-4" style={{ borderColor: T.borderSubtle }}>
              {staff && <div className="mb-3 truncate text-[13px] font-bold text-slate-900">{clientName}</div>}
              <SearchBox value={query} onChange={setQuery} placeholder="Search conversations" className="sm:w-full" />
            </div>

            <div className="max-h-[420px] overflow-y-auto lg:max-h-[560px]">
              {loadingThreads ? (
                <div className="space-y-2 p-4">
                  {[0, 1, 2].map((i) => (
                    <div key={i} className="h-14 animate-pulse rounded-xl bg-slate-100" />
                  ))}
                </div>
              ) : visible.length === 0 ? (
                <p className="px-5 py-8 text-center text-[13px] text-slate-500">No conversations match that.</p>
              ) : (
                <ul className="p-2">
                  {visible.map((t) => {
                    const on = t.key === active
                    return (
                      <li key={t.key}>
                        <button
                          type="button"
                          onClick={() => pickThread(t.key)}
                          aria-current={on}
                          className={
                            'flex w-full items-start gap-3 rounded-xl px-3 py-3 text-left transition ' +
                            (on ? 'bg-blue-50 ring-1 ring-blue-600/15' : 'hover:bg-slate-50')
                          }
                        >
                          <span
                            className={
                              'mt-0.5 grid size-9 shrink-0 place-items-center rounded-xl ' +
                              (on ? 'btn-on-solid bg-blue-600 text-white' : 'bg-slate-100 text-slate-500')
                            }
                          >
                            <Icon n={t.key === 'general' ? 'chat' : 'folder'} className="h-4 w-4" />
                          </span>
                          <span className="min-w-0 flex-1">
                            <span className="flex items-center gap-2">
                              <span className={'truncate text-[13.5px] font-bold ' + (on ? 'text-blue-700' : 'text-slate-900')}>
                                {t.label}
                              </span>
                              {(staff ? t.unread_by_team : t.unread) > 0 && (
                                <span className="btn-on-solid ml-auto shrink-0 rounded-full bg-blue-600 px-1.5 py-0.5 font-sans text-[10px] font-bold text-white">
                                  {staff ? t.unread_by_team : t.unread}
                                </span>
                              )}
                            </span>
                            <span className="mt-0.5 block truncate text-[12px] text-slate-500">
                              {t.last ? `${!staff && t.last.sender_type === 'client' ? 'You' : t.last.sender_name}: ${t.last.body}` : t.sub}
                            </span>
                          </span>
                        </button>
                      </li>
                    )
                  })}
                </ul>
              )}
            </div>
          </aside>

          {/* ------------------ transcript ------------------ */}
          <section className={'col-span-12 h-[min(560px,calc(100dvh-180px))] min-h-[420px] flex-col lg:col-span-8 lg:flex xl:col-span-9 ' + (showList ? 'hidden' : 'flex')}>
            <header className="flex items-center justify-between gap-3 border-b px-4 py-3 sm:px-5 sm:py-4" style={{ borderColor: T.borderSubtle }}>
              <button type="button" onClick={() => setShowList(true)} className="grid size-10 shrink-0 place-items-center rounded-xl border border-slate-200 text-slate-600 lg:hidden" aria-label="Back to conversations">
                <Icon n="chevL" className="h-4 w-4" />
              </button>
              <div className="min-w-0 flex-1">
                <div className="truncate font-sans text-[15px] font-bold text-slate-900">
                  {current?.label || 'General'}
                </div>
                <div className="mt-0.5 truncate font-sans text-[11px] text-slate-500">
                  {staff ? `${clientName} · ` : ''}{staff && (current?.key || active) === 'general' ? 'General conversation' : current?.sub || 'Account'}
                  {current?.status ? ` · ${String(current.status).replace(/_/g, ' ')}` : ''}
                </div>
              </div>
              <span className="hidden shrink-0 items-center gap-1.5 rounded-full bg-slate-100 px-3 py-1 font-sans text-[10px] font-bold uppercase tracking-wider text-slate-600 sm:inline-flex">
                <Icon n="shield" className="h-3 w-3" />
                On the record
              </span>
            </header>

            <div ref={scrollerRef} className="flex-1 space-y-5 overflow-y-auto bg-slate-50/60 p-4 sm:p-5">
              {loadingThread ? (
                <div className="space-y-4">
                  {[0, 1].map((i) => (
                    <div key={i} className="flex gap-3">
                      <div className="size-9 animate-pulse rounded-full bg-slate-200" />
                      <div className="flex-1 space-y-2">
                        <div className="h-3 w-32 animate-pulse rounded bg-slate-200" />
                        <div className="h-3 w-2/3 animate-pulse rounded bg-slate-200" />
                      </div>
                    </div>
                  ))}
                </div>
              ) : messages.length === 0 ? (
                <div className="grid h-full place-items-center px-6 text-center">
                  <div>
                    <span className="mx-auto grid size-14 place-items-center rounded-2xl bg-blue-50 text-blue-600 ring-1 ring-blue-600/10">
                      <Icon n="chat" className="h-6 w-6" />
                    </span>
                    <p className="mt-5 font-sans text-[15px] font-bold text-slate-900">No messages here yet</p>
                    <p className="mx-auto mt-2 max-w-sm text-[13.5px] leading-relaxed text-slate-600">
                      {staff
                        ? 'Write the first message. The user sees it in their portal on this conversation.'
                        : 'Anything you send lands with the team who handle your account, and stays on this thread so nothing gets lost in an inbox.'}
                    </p>
                  </div>
                </div>
              ) : (
                messages.map((m) => {
                  const mine = m.sender_type === mineType
                  return (
                    <div key={m.id} className={'flex gap-3 ' + (mine ? 'flex-row-reverse' : '')}>
                      <Initials name={m.sender_name} team={m.sender_type === 'team'} />
                      <div className={'min-w-0 max-w-[78%] ' + (mine ? 'text-right' : '')}>
                        <div className={'flex items-baseline gap-2 ' + (mine ? 'justify-end' : '')}>
                          <span className="font-sans text-[12.5px] font-bold text-slate-900">
                            {mine && !staff ? 'You' : m.sender_name}
                          </span>
                          <span className="font-sans text-[10px] text-slate-400">
                            {m.pending ? 'Sending…' : threadTime(m.created_at)}
                          </span>
                        </div>
                        <div
                          className={
                            'mt-1.5 inline-block whitespace-pre-wrap break-words rounded-2xl px-4 py-2.5 text-left text-[13.5px] leading-relaxed ' +
                            (mine
                              ? 'btn-on-solid bg-blue-600 text-white' + (m.pending ? ' opacity-60' : '')
                              : 'bg-white text-slate-700 ring-1 ring-slate-200')
                          }
                        >
                          {m.body}
                        </div>
                      </div>
                    </div>
                  )
                })
              )}
            </div>

            <form onSubmit={send} className="border-t p-3" style={{ borderColor: T.borderSubtle }}>
              <div className="flex items-end gap-2 rounded-2xl border border-slate-200 bg-white p-2 focus-within:border-blue-600/40 focus-within:ring-2 focus-within:ring-blue-600/15">
                <textarea
                  value={text}
                  onChange={(e) => setText(e.target.value)}
                  onKeyDown={(e) => {
                    // Enter sends, Shift+Enter breaks the line.
                    if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); send(e) }
                  }}
                  rows={1}
                  maxLength={5000}
                  placeholder={staff ? `Reply to ${clientName} as the team` : `Message ${current?.label || 'General'}`}
                  aria-label="Write a message"
                  className="max-h-32 min-h-[40px] flex-1 resize-none bg-transparent px-2 py-2 text-[14px] text-slate-800 outline-none placeholder:text-slate-400"
                />
                <button
                  type="submit"
                  disabled={!text.trim() || sending}
                  className="btn-on-solid inline-flex min-h-[40px] shrink-0 items-center gap-2 rounded-xl bg-blue-600 px-4 py-2.5 text-[13px] font-bold text-white transition hover:bg-blue-700 disabled:cursor-not-allowed disabled:opacity-40"
                >
                  {sending ? 'Sending…' : 'Send'}
                </button>
              </div>
              <p className="mt-2 hidden px-1 font-sans text-[11px] text-slate-400 sm:block">
                Enter to send, Shift + Enter for a new line.
              </p>
            </form>
          </section>
        </div>
      </Card>
      )}
    </>
  )
}

/* — Settings — */
/* The Security OS edition of this account; null while unknown or not set up. */
function useTier() {
  // A laptop session is not told the licence (ConfirmYou.jsx), so it does not ask.
  const on = useSecurityOsEnabled(!getCachedUser()?.laptop)
  const [tier, setTier] = useState(null)
  useEffect(() => {
    if (!on) return undefined
    let live = true
    fetch(`${import.meta.env.VITE_API_BASE || '/api'}/security-os.php`, { method: 'POST', headers: { 'Content-Type': 'application/json', ...authHeaders() }, body: JSON.stringify({ action: 'tier' }) })
      .then((r) => r.json()).then((d) => { if (live && d.success) setTier(d) }).catch(() => { /* the row stays away */ })
    return () => { live = false }
  }, [on])
  return tier
}

function PortalSettings() {
  const { user, setUser } = useOutletContext();
  const { showToast } = useToast();
  const [name, setName] = useState(user ? user.name : '');
  const [company, setCompany] = useState(user?.company || '');
  const [changingPhone, setChangingPhone] = useState(false);
  const tier = useTier();
  const [picBusy, setPicBusy] = useState('');
  const picInput = useRef(null);
  const [isSubmitting, setIsSubmitting] = useState(false);

  const [activeSection, setActiveSection] = useState(() => (new URLSearchParams(window.location.search).get('section') === 'security' ? 'Sign-in & security' : 'Profile'));
  /* Only sections that do something. The rest (company, integrations,
     notifications…) used to open a card saying they were "managed by your
     account administrator", which is not true of anything. */
  const sections = ['Profile', 'Sign-in & security'];

  useEffect(() => {
    if (user) {
      setName(user.name || '');
      setCompany(user.company || '');
    }
    // By value: a new picture must not wipe a name typed and not saved yet.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [user?.id, user?.name, user?.company]);

  /* Saved at once, apart from the form below: a picture is its own step. */
  const changePicture = async (file) => {
    if (picBusy) return;
    setPicBusy(file ? 'save' : 'remove');
    try {
      const fresh = await saveProfilePicture(file);
      // What is typed below and not saved yet stays.
      setUser({ ...fresh });
      setCurrentUser(fresh);
      window.dispatchEvent(new Event('storage'));
      showToast(file ? 'Picture saved.' : 'Picture removed.', 'success');
    } catch (err) {
      showToast(err.message, 'error');
    } finally {
      setPicBusy('');
    }
  };

  const handleSave = async (e) => {
    e.preventDefault();
    setIsSubmitting(true);
    const sessionId = localStorage.getItem('session_id');
    const API_BASE = import.meta.env.VITE_API_BASE || "/api";

    const formData = new FormData();
    formData.append('session_id', sessionId || '');
    formData.append('name', name);
    formData.append('company', company);

    try {
      const res = await fetch(`${API_BASE}/update_profile.php`, {
        method: 'POST',
        headers: authHeaders(),
        body: formData,
      });
      const data = await res.json();
      if (res.ok && data.success) {
        setUser(data.user);
        // Refresh the shared copy so the public navbar picks up the new
        // name/avatar without persisting anything to localStorage.
        setCurrentUser(data.user);
        window.dispatchEvent(new Event('storage'));
        showToast("Profile updated successfully!", "success");
      } else {
        showToast(data.message || "Failed to update profile", "error");
      }
    } catch {
      showToast("Network error updating profile", "error");
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <>
      <PageHeader title="Your account" sub="Your details, your Security OS edition and how you sign in." />
      {changingPhone && <ContactGate user={user} change onClose={() => setChangingPhone(false)} onDone={async () => { setChangingPhone(false); const u = await fetchCurrentUser({ force: true }); if (u) setUser(u); showToast('Phone number changed.', 'success'); }} />}
      {tier && (
        <Link to="/portal/security-os" className="mb-6 flex flex-wrap items-center gap-4 rounded-2xl bg-blue-50 px-5 py-4 transition hover:bg-blue-100">
          <span className="btn-on-solid grid h-12 w-12 shrink-0 place-items-center rounded-full bg-blue-600 text-white"><Icon n="shield" className="h-5 w-5" /></span>
          <span className="min-w-0 flex-1 basis-40"><span className="block text-[16px] font-bold text-slate-900">{tier.edition_label || 'No licence yet'}</span><span className="block text-[12.5px] text-slate-600">Security OS</span></span>
          <span className="text-[13.5px] font-bold text-blue-700">{tier.edition_label ? 'Manage or upgrade' : 'Get a licence'} →</span>
        </Link>
      )}
      <div className="grid grid-cols-12 gap-5 font-sans text-slate-800">
        {/* Mobile Horizontal Scrollable Strip (Same style as /portal/static-page) */}
        <div className="col-span-12 sticky top-16 z-20 -mx-4 border-y border-slate-200 bg-white/95 px-4 py-2 backdrop-blur lg:hidden">
          <div className="flex gap-2 overflow-x-auto pb-1">
            {sections.map((s) => {
              const active = s === activeSection;
              return (
                <button
                  key={s}
                  type="button"
                  onClick={() => setActiveSection(s)}
                  className={`flex-none rounded-xl border px-3.5 py-2 text-xs font-bold whitespace-nowrap transition-all ${
                    active
                      ? 'border-blue-600 bg-blue-600 text-white shadow-sm'
                      : 'border-slate-200 bg-white text-slate-700 hover:border-blue-300'
                  }`}
                >
                  {s}
                </button>
              );
            })}
          </div>
        </div>

        {/* Desktop Vertical Left Block */}
        <Card className="hidden lg:block lg:col-span-3 p-4 bg-white self-start sticky top-20">
          <ul className="space-y-1 text-[13px]">
            {sections.map((s) => {
              const active = s === activeSection;
              return (
                <li key={s}>
                  <button
                    type="button"
                    onClick={() => setActiveSection(s)}
                    className={`w-full text-left rounded-xl px-3 py-2 font-semibold transition-colors ${
                      active
                        ? 'bg-blue-50 text-blue-600 border border-blue-200 shadow-sm'
                        : 'text-slate-500 hover:text-slate-900 hover:bg-slate-50 border border-transparent'
                    }`}
                  >
                    {s}
                  </button>
                </li>
              );
            })}
          </ul>
        </Card>

        {/* Right Settings Form / Card Content */}
        <Card className="col-span-12 p-6 lg:col-span-9 bg-white">
          <h3 className="font-sans text-base font-bold text-slate-900">{activeSection}</h3>
          
          {activeSection === 'Profile' ? (
            <form onSubmit={handleSave} className="mt-5 space-y-6">
              {/* Avatar Section */}
              <div className="flex items-center gap-5">
                <div className="btn-on-solid relative grid h-20 w-20 flex-none place-items-center overflow-hidden rounded-full bg-blue-600 text-2xl font-bold text-white ring-2 ring-blue-200 ring-offset-2">
                  <ProfileFace src={user?.profile_pic} name={user?.name} alt="Your profile picture" />
                  {picBusy && <span className="absolute inset-0 grid place-items-center bg-black/65"><span className="h-6 w-6 animate-spin rounded-full border-2 border-white/40 border-t-white" /></span>}
                </div>
                <div>
                  <input ref={picInput} type="file" accept="image/jpeg,image/png,image/webp,image/gif" className="hidden" aria-label="Choose a profile picture" onChange={(e) => { const f = e.target.files[0]; e.target.value = ''; if (f) changePicture(f); }} />
                  <div className="flex flex-wrap gap-2">
                    <button type="button" disabled={Boolean(picBusy)} onClick={() => picInput.current?.click()} className={btnPrimary}>{picBusy === 'save' ? 'Saving…' : user?.profile_pic ? 'Change picture' : 'Add a picture'}</button>
                    {user?.profile_pic && <button type="button" disabled={Boolean(picBusy)} onClick={() => changePicture(null)} className={btnGhost}>{picBusy === 'remove' ? 'Removing…' : 'Remove'}</button>}
                  </div>
                </div>
              </div>

              {/* Inputs Grid */}
              <div className="grid grid-cols-1 gap-5 sm:grid-cols-2 text-xs">
                {/* Full Name (Editable) */}
                <div>
                  <label className="block mb-1.5 font-bold uppercase tracking-wider text-slate-500">Full name</label>
                  <input
                    type="text"
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    required
                    minLength={2}
                    maxLength={100}
                    className="w-full rounded-xl border border-slate-300 bg-white p-3 font-semibold text-slate-800 focus:border-blue-500 focus:outline-none shadow-sm"
                  />
                </div>

                {/* Email Address (Disabled) */}
                <div>
                  <label className="block mb-1.5 font-bold uppercase tracking-wider text-slate-500">Email address</label>
                  <input
                    type="email"
                    value={user ? user.email : ''}
                    disabled
                    className="w-full rounded-xl border border-slate-200 bg-slate-100 p-3 font-medium text-slate-500 cursor-not-allowed"
                  />
                </div>

                <div>
                  <span className="block mb-1.5 font-bold uppercase tracking-wider text-slate-500">Phone</span>
                  <div className="flex items-center justify-between gap-3 rounded-xl border border-slate-200 bg-slate-50 py-1.5 pl-3 pr-1.5">
                    <span className="min-w-0 truncate font-semibold text-slate-800">{user?.phone || 'Not added'}{user?.phone && <span className={user.contact_verified_at ? 'ml-2 text-emerald-700' : 'ml-2 text-amber-700'}>{user.contact_verified_at ? 'Verified' : 'Not verified'}</span>}</span>
                    <button type="button" onClick={() => setChangingPhone(true)} className="min-h-[40px] shrink-0 rounded-lg px-3 font-bold text-blue-700 hover:bg-blue-50">{user?.phone ? (user.contact_verified_at ? 'Change' : 'Verify') : 'Add'}</button>
                  </div>
                </div>

                <div>
                  <label htmlFor="pf-company" className="block mb-1.5 font-bold uppercase tracking-wider text-slate-500">Company (optional)</label>
                  <input
                    id="pf-company"
                    type="text"
                    value={company}
                    onChange={(e) => setCompany(e.target.value)}
                    maxLength={120}
                    autoComplete="organization"
                    className="w-full rounded-xl border border-slate-300 bg-white p-3 font-semibold text-slate-800 focus:border-blue-500 focus:outline-none shadow-sm"
                  />
                </div>

              </div>

              {/* Submit Action */}
              <div className="flex justify-end gap-3 pt-4 border-t border-slate-100">
                <button
                  type="submit"
                  disabled={isSubmitting}
                  className="rounded-xl bg-blue-600 px-6 py-2.5 text-xs font-bold text-white shadow-md hover:bg-blue-700 transition disabled:opacity-50"
                >
                  {isSubmitting ? 'Saving Changes...' : 'Save Changes'}
                </button>
              </div>
            </form>
          ) : (
            <div className="mt-5 space-y-4 text-[13.5px] text-slate-600">
              <div className="rounded-xl border border-slate-200 p-4">
                <div className="font-bold text-slate-900">Password</div>
                <p className="mt-1">To change your password, we send you a one-time code or link.</p>
                <Link to="/forgot-password" className="mt-3 inline-flex min-h-[40px] items-center rounded-xl border border-slate-200 bg-white px-4 text-[13px] font-bold text-slate-800 hover:bg-slate-50">Change my password</Link>
              </div>
              <TwoStep />
              {!isTeam(user) && <ConnectedLaptops />}
              <div className="rounded-xl border border-slate-200 p-4">
                <div className="font-bold text-slate-900">Email</div>
                <p className="mt-1">Your email ({user?.email}) identifies your account and cannot be changed here. <Link to="/portal/messages" className="font-bold text-blue-600 hover:underline">Message the team</Link> if they need updating.</p>
              </div>
            </div>
          )}
        </Card>
      </div>
    </>
  );
}

/* — Contact Form Leads Manager (Super Admin & Portal) — */
/* Shared by the leads list and the lead detail page. */
function getStatusBadge(status) {
  switch (status || 'new') {
    case 'new':
      return <span className="inline-flex items-center gap-1.5 rounded-full bg-cyan-50 px-2.5 py-1 text-[11px] font-bold text-cyan-700 border border-cyan-200"><span className="h-1.5 w-1.5 rounded-full bg-cyan-500 animate-pulse" /> New Enquiry</span>;
    case 'contacted':
      return <span className="inline-flex items-center gap-1.5 rounded-full bg-amber-50 px-2.5 py-1 text-[11px] font-bold text-amber-700 border border-amber-200"><span className="h-1.5 w-1.5 rounded-full bg-amber-500" /> Contacted</span>;
    case 'in_progress':
      return <span className="inline-flex items-center gap-1.5 rounded-full bg-blue-50 px-2.5 py-1 text-[11px] font-bold text-blue-700 border border-blue-200"><span className="h-1.5 w-1.5 rounded-full bg-blue-500" /> In Progress</span>;
    case 'closed':
      return <span className="inline-flex items-center gap-1.5 rounded-full bg-emerald-50 px-2.5 py-1 text-[11px] font-bold text-emerald-700 border border-emerald-200"><span className="h-1.5 w-1.5 rounded-full bg-emerald-500" /> Closed</span>;
    default:
      return <span className="inline-flex items-center gap-1.5 rounded-full bg-slate-100 px-2.5 py-1 text-[11px] font-bold text-slate-700 border border-slate-200">New</span>;
  }
}

function PortalContactLeads() {
  const { showToast } = useToast();
  const navigate = useNavigate();
  const [leads, setLeads] = useState([]);
  const [loading, setLoading] = useState(true);
  const [searchTerm, setSearchTerm] = useState('');
  const [statusFilter, setStatusFilter] = useState('all');

  const API_BASE = import.meta.env.VITE_API_BASE || "/api";

  const fetchLeads = async () => {
    setLoading(true);
    try {
      const res = await fetch(`${API_BASE}/get-leads.php`, { headers: authHeaders() });
      const data = await res.json();
      if (res.ok && data.success) {
        setLeads(data.leads || []);
      } else {
        showToast(data.message || 'Failed to load leads', 'error');
      }
    } catch {
      showToast('Network error loading leads', 'error');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchLeads();
  }, []);

  const filteredLeads = useMemo(() => {
    return leads.filter(l => {
      const matchesSearch =
        (l.name && l.name.toLowerCase().includes(searchTerm.toLowerCase())) ||
        (l.email && l.email.toLowerCase().includes(searchTerm.toLowerCase())) ||
        (l.phone && l.phone.toLowerCase().includes(searchTerm.toLowerCase())) ||
        (l.interest && l.interest.toLowerCase().includes(searchTerm.toLowerCase())) ||
        (l.message && l.message.toLowerCase().includes(searchTerm.toLowerCase()));

      const matchesStatus =
        statusFilter === 'all' ||
        (statusFilter === 'new' && (l.status === 'new' || !l.status)) ||
        l.status === statusFilter;

      return matchesSearch && matchesStatus;
    });
  }, [leads, searchTerm, statusFilter]);

  const stats = useMemo(() => {
    const total = leads.length;
    const newCount = leads.filter(l => !l.status || l.status === 'new').length;
    const contactedCount = leads.filter(l => l.status === 'contacted').length;
    const closedCount = leads.filter(l => l.status === 'closed').length;
    const progressCount = leads.filter(l => l.status === 'in_progress').length;
    return { total, newCount, contactedCount, closedCount, progressCount };
  }, [leads]);

  return (
    <>
      <PageHeader
        title="Contact Form Submissions"
        sub="Enquiries sent from the contact forms on the website. Open one to reply, update its status or add notes."
        action={
          <div className="flex items-center gap-2">
            <button
              onClick={fetchLeads}
              className="inline-flex items-center gap-2 rounded-xl border border-slate-200 bg-white px-4 py-2 text-xs font-bold text-slate-700 hover:bg-slate-50 transition shadow-sm"
            >
              <Icon n="sync" className="h-3.5 w-3.5" /> Refresh
            </button>
          </div>
        }
      />

      {/* KPI Cards */}
      <div className="grid grid-cols-2 gap-4 sm:grid-cols-4 mb-6 font-sans">
        <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
          <div className="text-[11px] font-bold uppercase tracking-wider text-slate-500">Total Enquiries</div>
          <div className="mt-2 font-sans text-2xl font-bold text-slate-900">{stats.total}</div>
        </div>
        <div className="rounded-2xl border border-cyan-200 bg-cyan-50/50 p-5 shadow-sm">
          <div className="text-[11px] font-bold uppercase tracking-wider text-cyan-800">New / Unread</div>
          <div className="mt-2 font-sans text-2xl font-bold text-cyan-700">{stats.newCount}</div>
        </div>
        <div className="rounded-2xl border border-amber-200 bg-amber-50/50 p-5 shadow-sm">
          <div className="text-[11px] font-bold uppercase tracking-wider text-amber-800">Contacted</div>
          <div className="mt-2 font-sans text-2xl font-bold text-amber-700">{stats.contactedCount}</div>
        </div>
        <div className="rounded-2xl border border-emerald-200 bg-emerald-50/50 p-5 shadow-sm">
          <div className="text-[11px] font-bold uppercase tracking-wider text-emerald-800">Closed / Won</div>
          <div className="mt-2 font-sans text-2xl font-bold text-emerald-700">{stats.closedCount}</div>
        </div>
      </div>

      {/* Filter and Search Bar */}
      <div className="mb-6 flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between font-sans">
        {/* Status Pills */}
        <div className="flex flex-wrap items-center gap-2">
          {[
            { id: 'all', label: 'All Leads', count: stats.total },
            { id: 'new', label: 'New', count: stats.newCount },
            { id: 'contacted', label: 'Contacted', count: stats.contactedCount },
            { id: 'in_progress', label: 'In progress', count: stats.progressCount },
            { id: 'closed', label: 'Closed', count: stats.closedCount },
          ].map((tab) => (
            <button
              key={tab.id}
              onClick={() => setStatusFilter(tab.id)}
              className={`inline-flex min-h-[40px] items-center gap-2 rounded-xl px-4 py-2 text-xs font-bold transition ${
                statusFilter === tab.id
                  ? 'btn-on-solid bg-blue-600 text-white shadow-md'
                  : 'bg-white text-slate-600 border border-slate-200 hover:bg-slate-50'
              }`}
            >
              {tab.label}
              <span className={`rounded-full px-2 py-0.5 text-[10px] ${statusFilter === tab.id ? 'bg-black/25 text-white' : 'bg-slate-100 text-slate-500'}`}>
                {tab.count}
              </span>
            </button>
          ))}
        </div>

        {/* Live Search Input */}
        <div className="relative w-full sm:w-72">
          <input
            type="text"
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            placeholder="Search by name, email, topic..."
            className="w-full rounded-xl border border-slate-300 bg-white py-2 pl-9 pr-4 text-xs font-semibold text-slate-800 focus:border-blue-500 focus:outline-none shadow-sm"
          />
          <Icon n="search" className="absolute left-3 top-2.5 h-4 w-4 text-slate-400" />
        </div>
      </div>

      {/* Leads list — a card opens its own /portal/contact-details/:id page
          rather than expanding inline, which pushed the list around on mobile. */}
      <div className="font-sans">
        <div>
          {loading ? (
            <Card className="p-12 text-center bg-white">
              <div className="inline-block h-8 w-8 animate-spin rounded-full border-4 border-blue-600 border-t-transparent" />
              <p className="mt-3 text-xs font-bold text-slate-500">Loading contact submissions...</p>
            </Card>
          ) : filteredLeads.length === 0 ? (
            <Card className="p-12 text-center bg-white">
              <div className="mx-auto flex h-14 w-14 items-center justify-center rounded-2xl bg-slate-100 text-slate-400">
                <Icon n="mail" className="h-7 w-7" />
              </div>
              <h3 className="mt-4 font-sans text-base font-bold text-slate-900">No leads found</h3>
              <p className="mt-1 text-xs text-slate-500">
                {searchTerm ? `No submissions matching "${searchTerm}"` : 'No contact submissions received yet.'}
              </p>
            </Card>
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {filteredLeads.map((lead) => {
                return (
                  <div
                    key={lead.id}
                    role="button"
                    tabIndex={0}
                    onClick={() => navigate(`/portal/contact-details/${lead.id}`, { state: { lead } })}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        navigate(`/portal/contact-details/${lead.id}`, { state: { lead } });
                      }
                    }}
                    className="group cursor-pointer rounded-2xl border border-slate-200/80 bg-white p-5 transition-all hover:border-slate-300 hover:shadow-md"
                  >
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div className="flex min-w-0 flex-1 items-center gap-3">
                        <div className="flex h-11 w-11 flex-none items-center justify-center rounded-xl bg-blue-600 font-bold text-white text-sm shadow-sm">
                          {lead.name ? lead.name.charAt(0).toUpperCase() : 'C'}
                        </div>
                        <div className="min-w-0">
                          <h4 className="truncate font-bold text-sm text-slate-900 group-hover:text-blue-600 transition">
                            {lead.name}
                          </h4>
                          {/* Stacked, not side by side: in a two-column grid the
                              email broke mid-address and the phone wrapped
                              into its own column. */}
                          <div className="mt-0.5 flex min-w-0 flex-col text-xs text-slate-500">
                            <span className="truncate" title={lead.email}>{lead.email}</span>
                            {lead.phone && <span className="truncate">{lead.phone}</span>}
                          </div>
                        </div>
                      </div>
                      <div className="flex items-center gap-2">
                        {getStatusBadge(lead.status)}
                      </div>
                    </div>

                    {/* Interest Badge & Message Snippet */}
                    <div className="mt-4">
                      {lead.interest && (
                        <span className="inline-block rounded-md bg-slate-100 px-2.5 py-1 text-[10px] font-bold uppercase tracking-wider text-slate-600 mb-2">
                          Topic: {lead.interest}
                        </span>
                      )}
                      <p className="text-xs text-slate-600 line-clamp-2 leading-relaxed font-medium">
                        "{lead.message}"
                      </p>
                    </div>

                    {/* Footer Date & Actions */}
                    <div className="mt-4 flex items-center justify-between border-t pt-3 text-[11px] text-slate-400">
                      <span>Submitted: {new Date(String(lead.created_at).replace(' ', 'T')).toLocaleString()}</span>
                      <span className="font-bold text-blue-600 group-hover:underline">
                        View Details →
                      </span>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>

      </div>
    </>
  );
}

/* — Contact Lead Detail Page (/portal/contact-details/:id) — */
function PortalContactLeadDetail() {
  const { id } = useParams();
  const navigate = useNavigate();
  const location = useLocation();
  const { showToast } = useToast();

  // The list hands the row over in router state so the page paints instantly;
  // a direct visit or a refresh falls back to fetching it by id.
  const [lead, setLead] = useState(location.state?.lead || null);
  const [loading, setLoading] = useState(!location.state?.lead);
  /* the list hands over the row for an instant paint; the full record (with
     notes) is always fetched as well */
  const [notFound, setNotFound] = useState(false);
  const [isUpdating, setIsUpdating] = useState(false);
  const [askConfirm, confirmDialog] = useConfirm();
  const [noteText, setNoteText] = useState('');
  const [noteBusy, setNoteBusy] = useState(false);

  const API_BASE = import.meta.env.VITE_API_BASE || "/api";

  const addNote = async () => {
    const note = noteText.trim();
    if (note.length < 2) return;
    setNoteBusy(true);
    try {
      const res = await fetch(`${API_BASE}/get-leads.php`, { method: 'POST', headers: { 'Content-Type': 'application/json', ...authHeaders() }, body: JSON.stringify({ action: 'add_note', id: lead.id, note }) });
      const d = await res.json().catch(() => ({}));
      if (res.ok && d.success) { setLead(prev => ({ ...prev, notes: [...(prev.notes || []), d.note] })); setNoteText(''); showToast('Note added', 'success'); }
      else showToast(d.message || 'The note was not saved.', 'error');
    } catch { showToast('Network error saving the note.', 'error'); }
    setNoteBusy(false);
  };

  const deleteNote = async (n) => {
    const ok = await askConfirm({ title: 'Delete this note?', body: 'The note is removed for everyone. This cannot be undone.', confirmLabel: 'Delete note' });
    if (!ok) return;
    try {
      const res = await fetch(`${API_BASE}/get-leads.php`, { method: 'POST', headers: { 'Content-Type': 'application/json', ...authHeaders() }, body: JSON.stringify({ action: 'delete_note', id: lead.id, note_id: n.id }) });
      const d = await res.json().catch(() => ({}));
      if (res.ok && d.success) setLead(prev => ({ ...prev, notes: (prev.notes || []).filter(x => x.id !== n.id) }));
      else showToast(d.message || 'The note was not deleted.', 'error');
    } catch { showToast('Network error deleting the note.', 'error'); }
  };

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const res = await fetch(`${API_BASE}/get-leads.php?id=${encodeURIComponent(id)}`, { headers: authHeaders() });
        const data = await res.json();
        if (cancelled) return;
        if (res.ok && data.success && data.lead) setLead(data.lead);
        else setNotFound(true);
      } catch {
        if (!cancelled) showToast('Network error loading this enquiry', 'error');
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => { cancelled = true; };
  }, [id]);

  const handleUpdateStatus = async (newStatus) => {
    setIsUpdating(true);
    try {
      const res = await fetch(`${API_BASE}/get-leads.php`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...authHeaders() },
        body: JSON.stringify({ action: 'update_status', id: lead.id, status: newStatus }),
      });
      const data = await res.json();
      if (res.ok && data.success) {
        showToast(`Lead marked as ${newStatus}`, 'success');
        setLead(prev => ({ ...prev, status: newStatus }));
      } else {
        showToast(data.message || 'Failed to update status', 'error');
      }
    } catch {
      showToast('Network error updating status', 'error');
    } finally {
      setIsUpdating(false);
    }
  };

  const handleDeleteLead = async () => {
    const ok = await askConfirm({ title: 'Delete this enquiry?', body: `The enquiry from ${lead.name || lead.email} is deleted for good. This cannot be undone.`, confirmLabel: 'Delete enquiry' });
    if (!ok) return;
    try {
      const res = await fetch(`${API_BASE}/get-leads.php`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...authHeaders() },
        body: JSON.stringify({ action: 'delete', id: lead.id }),
      });
      const data = await res.json();
      if (res.ok && data.success) {
        showToast('Lead deleted successfully', 'info');
        navigate('/portal/contact');
      } else {
        showToast(data.message || 'Failed to delete lead', 'error');
      }
    } catch {
      showToast('Network error deleting lead', 'error');
    }
  };

  const backToList = (
    <button
      onClick={() => navigate('/portal/contact')}
      className="inline-flex items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3.5 py-2 text-xs font-bold text-slate-600 transition hover:bg-slate-50"
    >
      <Icon n="chevL" className="h-3.5 w-3.5" /> Back to leads
    </button>
  );

  if (loading && !lead) {
    return (
      <Card className="p-12 text-center bg-white">
        <div className="inline-block h-8 w-8 animate-spin rounded-full border-4 border-blue-600 border-t-transparent" />
        <p className="mt-3 text-xs font-bold text-slate-500">Loading enquiry details...</p>
      </Card>
    );
  }

  if (notFound || !lead) {
    return (
      <Card className="p-12 text-center bg-white">
        <div className="mx-auto flex h-14 w-14 items-center justify-center rounded-2xl bg-slate-100 text-slate-400">
          <Icon n="mail" className="h-7 w-7" />
        </div>
        <h3 className="mt-4 font-sans text-base font-bold text-slate-900">Enquiry not found</h3>
        <p className="mt-1 text-xs text-slate-500">It may have already been deleted.</p>
        <div className="mt-5 flex justify-center">{backToList}</div>
      </Card>
    );
  }

  const mailto = `mailto:${lead.email}?subject=Re:%20Enquiry%20regarding%20${encodeURIComponent(lead.interest || 'Spectranox Services')}`;

  return (
    <>
      <PageHeader
        title="Enquiry Details"
        sub={`Submitted by ${lead.name || 'a website visitor'}`}
        action={backToList}
      />

      <Card className="bg-white p-5 sm:p-6 space-y-6 font-sans">
        {/* Client Info Header */}
        <div className="flex items-center gap-4">
          <div className="flex h-14 w-14 flex-none items-center justify-center rounded-2xl bg-blue-600 font-bold text-white text-xl shadow-md">
            {lead.name ? lead.name.charAt(0).toUpperCase() : 'C'}
          </div>
          <div className="min-w-0">
            <h4 className="truncate font-bold text-base text-slate-900">{lead.name}</h4>
            <div className="mt-1">{getStatusBadge(lead.status)}</div>
          </div>
        </div>

        {/* Quick Contact Links */}
        <div className="space-y-2 text-xs bg-slate-50 p-4 rounded-xl border border-slate-200">
          <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1">
            <span className="font-bold text-slate-500 uppercase tracking-wider text-[10px]">Email</span>
            <a href={mailto} className="flex min-h-[40px] min-w-0 items-center gap-1 break-all font-semibold text-blue-600 hover:underline">
              {lead.email} <Icon n="external" className="h-3 w-3 flex-none" />
            </a>
          </div>
          {lead.phone && (
            <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1 pt-2 border-t border-slate-200">
              <span className="font-bold text-slate-500 uppercase tracking-wider text-[10px]">Phone</span>
              <a href={`tel:${lead.phone}`} className="inline-flex min-h-[40px] items-center font-semibold text-blue-600 hover:underline">
                {lead.phone}
              </a>
            </div>
          )}
          {lead.interest && (
            <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1 pt-2 border-t border-slate-200">
              <span className="font-bold text-slate-500 uppercase tracking-wider text-[10px]">Service Interest</span>
              <span className="font-semibold text-slate-800">{lead.interest}</span>
            </div>
          )}
          <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1 pt-2 border-t border-slate-200">
            <span className="font-bold text-slate-500 uppercase tracking-wider text-[10px]">Submission Time</span>
            <span className="font-semibold text-slate-700">{new Date(String(lead.created_at).replace(' ', 'T')).toLocaleString()}</span>
          </div>
        </div>

        {/* Full Message Block */}
        <div>
          <label className="block mb-2 font-bold uppercase tracking-wider text-slate-500 text-[10px]">Full Message</label>
          <div className="rounded-xl border border-slate-200 bg-slate-50 p-4 text-xs leading-relaxed text-slate-800 whitespace-pre-wrap font-medium">
            {lead.message}
          </div>
        </div>

        {/* Internal notes */}
        <div className="space-y-3 pt-4 border-t">
          <label className="block font-bold uppercase tracking-wider text-slate-500 text-[10px]">Internal notes (team only)</label>
          {(lead.notes || []).length === 0 ? (
            <p className="text-xs text-slate-500">No notes yet. Record calls, follow-ups and decisions here.</p>
          ) : (
            <ul className="space-y-2">
              {lead.notes.map((n) => (
                <li key={n.id} className="rounded-xl border border-slate-200 bg-white p-3">
                  <div className="flex items-start justify-between gap-3">
                    <p className="min-w-0 whitespace-pre-wrap text-[13px] leading-relaxed text-slate-800">{n.body}</p>
                    <button type="button" onClick={() => deleteNote(n)} aria-label="Delete note" className="grid size-10 shrink-0 place-items-center rounded-lg text-slate-400 hover:bg-rose-50 hover:text-rose-600"><Icon n="trash" className="h-4 w-4" /></button>
                  </div>
                  <p className="mt-1 text-[11px] text-slate-500">{n.author_name || 'Team'} · {new Date(String(n.created_at).replace(' ', 'T')).toLocaleString()}</p>
                </li>
              ))}
            </ul>
          )}
          <div className="flex flex-col gap-2 sm:flex-row sm:items-end">
            <textarea rows={2} value={noteText} onChange={(e) => setNoteText(e.target.value)} maxLength={4000} placeholder="Add a note, e.g. Called, sending a quote on Monday" aria-label="New note"
              className="min-w-0 flex-1 rounded-xl border border-slate-200 bg-white px-3 py-2 text-[13px]" />
            <button type="button" disabled={noteBusy || noteText.trim().length < 2} onClick={addNote}
              className="btn-on-solid min-h-[40px] rounded-xl bg-blue-600 px-4 text-xs font-bold text-white hover:bg-blue-700 disabled:opacity-50">{noteBusy ? 'Saving…' : 'Add note'}</button>
          </div>
        </div>

        {/* Update Status Controls */}
        <div className="space-y-3 pt-4 border-t">
          <label className="block font-bold uppercase tracking-wider text-slate-500 text-[10px]">Update Lead Status</label>
          <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
            {[
              { id: 'new', label: 'Mark New' },
              { id: 'contacted', label: 'Mark Contacted' },
              { id: 'in_progress', label: 'In Progress' },
              { id: 'closed', label: 'Close Lead' },
            ].map((st) => (
              <button
                key={st.id}
                disabled={isUpdating}
                onClick={() => handleUpdateStatus(st.id)}
                className={`rounded-xl py-2 px-3 text-xs font-bold transition border disabled:opacity-60 ${
                  lead.status === st.id
                    ? 'btn-on-solid bg-blue-600 text-white border-blue-600 shadow-sm'
                    : 'bg-white text-slate-700 border-slate-200 hover:bg-slate-50'
                }`}
              >
                {st.label}
              </button>
            ))}
          </div>
        </div>

        {/* Action Buttons */}
        <div className="flex flex-wrap items-center justify-between gap-3 pt-4 border-t">
          <button
            onClick={handleDeleteLead}
            className="rounded-xl border border-rose-200 bg-rose-50 px-4 py-2 text-xs font-bold text-rose-600 hover:bg-rose-100 transition"
          >
            Delete Enquiry
          </button>
          <a
            href={mailto}
            className="btn-on-solid rounded-xl bg-blue-600 px-5 py-2 text-xs font-bold text-white shadow-md hover:bg-blue-700 transition inline-flex items-center gap-1.5"
          >
            <Icon n="mail" className="h-3.5 w-3.5" /> Reply Email
          </a>
        </div>
      </Card>
      {confirmDialog}
    </>
  );
}

/* — Project Consultation Request Page — */
function PortalConsult() {
  const navigate = useNavigate();
  const { showToast } = useToast();
  const { fetchProjects } = useOutletContext();
  const searchParams = new URLSearchParams(useLocation().search);
  const serviceName = searchParams.get('service') || 'Custom Project';

  const [projectName, setProjectName] = useState('');
  const [description, setDescription] = useState('');
  const [files, setFiles] = useState([]);
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [error, setError] = useState('');

  const handleFileChange = (e) => {
    const selected = Array.from(e.target.files);
    e.target.value = '';
    if (files.length + selected.length > 5) {
      setError('You can attach up to 5 files.');
      return;
    }
    const tooBig = selected.find((f) => f.size > 10 * 1024 * 1024);
    if (tooBig) {
      setError(`“${tooBig.name}” is over 10 MB. Please attach a smaller file or share a link in the brief.`);
      return;
    }
    setError('');
    setFiles([...files, ...selected]);
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (projectName.trim().length < 3) {
      setError('Give the project a name (at least 3 characters).');
      return;
    }
    if (description.trim().length < 20) {
      setError('Tell us a little more in the brief (at least 20 characters) so we can quote accurately.');
      return;
    }

    setIsSubmitting(true);
    setError('');

    try {
      const sessionId = localStorage.getItem('session_id');
      const API_BASE = import.meta.env.VITE_API_BASE || "/api";

      const formData = new FormData();
      formData.append('session_id', sessionId);
      formData.append('service_name', serviceName);
      formData.append('project_name', projectName);
      formData.append('description', description);

      files.forEach((f) => {
        formData.append('files[]', f);
      });

      const res = await fetch(`${API_BASE}/request-quote.php`, {
        method: 'POST',
        headers: authHeaders(),
        body: formData,
      });

      const data = await res.json();
      if (res.ok && data.success) {
        showToast('Quote request sent. We usually reply with a quote within one working day.', 'success');
        fetchProjects(); // Refresh the list of quotes/projects
        navigate('/portal/projects');
      } else {
        setError(data.message || 'Failed to submit quote request.');
      }
    } catch (err) {
      console.error(err);
      setError('A network error occurred. Please try again.');
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <>
      <PageHeader
        title="Request a Project Quote"
        sub={`Provide specifications for your new ${serviceName} project.`}
      />
      <Card className="max-w-2xl mx-auto p-6">
        <form onSubmit={handleSubmit} className="space-y-5">
          {error && (
            <div className="rounded-lg bg-rose-50 border border-rose-100 p-3 text-sm text-rose-600">
              {error}
            </div>
          )}

          <div>
            <label className="block text-sm font-semibold text-slate-700">Service Category</label>
            <input
              type="text"
              disabled
              value={serviceName}
              className="mt-1.5 w-full rounded-lg border bg-slate-50 px-3 py-2 text-sm text-slate-500 cursor-not-allowed outline-none"
            />
          </div>

          <div>
            <label className="block text-sm font-semibold text-slate-700">Project Title *</label>
            <input
              type="text"
              required
              placeholder="e.g. Acme Corporation E-commerce Platform"
              value={projectName}
              onChange={(e) => setProjectName(e.target.value)}
              className="mt-1.5 w-full rounded-lg border bg-white px-3 py-2 text-sm text-slate-800 outline-none focus:border-blue-500"
            />
          </div>

          <div>
            <label className="block text-sm font-semibold text-slate-700">Project Brief & Details *</label>
            <textarea
              required
              rows={6}
              placeholder="Explain the overall project scope, required pages/screens, functionalities, timeline constraints, and direct business goals..."
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              className="mt-1.5 w-full rounded-lg border bg-white px-3 py-2 text-sm text-slate-800 outline-none focus:border-blue-500"
            />
          </div>

          <div>
            <label className="block text-sm font-semibold text-slate-700">Supporting Files or Mockups (Up to 5 files)</label>
            <label className="mt-1.5 flex cursor-pointer items-center justify-center rounded-lg border border-dashed border-slate-300 px-6 py-6 bg-slate-50/50 hover:bg-slate-50 transition">
              <div className="text-center">
                <Icon n="upload" className="mx-auto h-8 w-8 text-slate-400" />
                <div className="mt-2 text-xs text-slate-600">
                  <span className="relative rounded-md font-semibold text-blue-600 hover:text-blue-500">
                    <span>Upload briefs or images</span>
                    <input
                      type="file"
                      multiple
                      className="sr-only"
                      onChange={handleFileChange}
                    />
                  </span>
                </div>
                <p className="mt-1 text-[10px] text-slate-500">PDF, images, Word or Excel · up to 10 MB each · max 5 files</p>
              </div>
            </label>

            {files.length > 0 && (
              <div className="mt-3 space-y-2">
                <div className="text-xs font-semibold text-slate-500">Selected Files ({files.length}/5):</div>
                {files.map((f, i) => (
                  <div key={i} className="flex items-center justify-between rounded-lg border p-2 bg-slate-50 text-xs">
                    <span className="font-medium text-slate-700 truncate max-w-md">{f.name} ({(f.size / 1024 / 1024).toFixed(2)} MB)</span>
                    <button
                      type="button"
                      onClick={() => setFiles(files.filter((_, idx) => idx !== i))}
                      className="text-red-500 hover:text-red-700 font-semibold"
                    >
                      Remove
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="pt-3 flex justify-end gap-3 border-t border-slate-100">
            <button
              type="button"
              disabled={isSubmitting}
              onClick={() => navigate('/portal/services')}
              className="rounded-lg border bg-white px-4 py-2 text-sm font-semibold text-slate-600 hover:bg-slate-50 transition"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={isSubmitting}
              className="rounded-lg bg-blue-600 px-5 py-2 text-sm font-bold text-white hover:bg-blue-700 transition flex items-center gap-2"
            >
              {isSubmitting ? 'Submitting...' : 'Get a Quote'}
            </button>
          </div>
        </form>
      </Card>
    </>
  );
}

/* The old project page (/portal/projects/:id) ran a parallel payment flow with
   placeholder bank details and a simulated card checkout. Everything it did is
   on the engagement page now, so old links land there. */
function LegacyProjectRedirect() {
  const { projectId } = useParams()
  return <Navigate to={`/portal/engagements/${projectId}`} replace />
}

/* Pages that need a privilege: without it a person who follows a link sees a
   plain refusal, and the page never fires its API calls. */
function Area({ need, children }) {
  const { user } = useOutletContext() || {}
  if (!user) return null
  if (!can(user, need)) {
    return (
      <Card className="p-10 text-center">
        <Icon n="shield" className="mx-auto h-10 w-10 text-slate-400" />
        <h2 className="mt-3 font-sans text-lg font-bold text-slate-900">You don&apos;t have access to this.</h2>
        <p className="mt-1 text-sm text-slate-500">A super admin can give you this privilege.</p>
        <Link to="/portal" className="mt-5 inline-flex min-h-[40px] items-center rounded-xl border border-slate-200 bg-white px-4 text-sm font-bold text-slate-700 hover:bg-slate-50">Back to home</Link>
      </Card>
    )
  }
  return children
}

/* ============================== ROUTER ================================ */
export default function Portal() {
  const { user, loading } = useCurrentUser()
  const [later, setLater] = useState(false)

  /* Only a signed-in account can be missing a number. When there is no user —
     signed out, or the session has not resolved yet — fall through to the
     shell, which is what redirects to /login. Gating here instead would send
     visitors to a phone form they have no account to attach it to. */
  if (loading && !user) {
    /* light, like the portal itself (was dark navy: a dark flash on every load) */
    return (
      <div className="grid min-h-screen place-items-center" style={{ background: T.bgApp }} role="status" aria-label="Loading">
        <div className="size-7 animate-spin rounded-full border-2 border-slate-200 border-t-blue-600" />
      </div>
    )
  }

  // A laptop session cannot save a number: the payment page sends it to the normal sign-in.
  if (needsPhone(user) && !later && !user.laptop) {
    return (
      <>
        <Seo title="Verify your number — Spectranox" description="Confirm a contact number to open your Spectranox workspace." path="/portal" />
        <ContactGate
          user={user}
          /* Offered only when the server cannot send codes at all: a fault of
             ours must not lock people out. The number stays unverified, and
             what needs a verified one (a licence) still asks for it. */
          onLater={() => setLater(true)}
          onDone={() => {
            /* Re-read from the server rather than patching the cache: the gate
               closes on what the account actually holds, so a save that only
               half-succeeded cannot open it. */
            fetchCurrentUser({ force: true })
          }}
        />
      </>
    )
  }

  return (
    <>
      <Seo title="Your account — Spectranox" description="Spectranox account: projects, approvals, billing, support and deliverables in one place." path="/portal" />
      <Routes>
        <Route element={<PortalShell />}>
          <Route index element={<PortalDashboard />} />
          <Route path="onboarding" element={<Navigate to="/portal" replace />} />
          <Route path="projects" element={<ProjectsPage />} />
          <Route path="projects/:projectId" element={<LegacyProjectRedirect />} />
          <Route path="engagements/:projectId" element={<ProjectLifecycle />} />
          <Route path="engagements" element={<Area need="projects"><AdminProjects /></Area>} />
          <Route path="insight" element={<Area need="analytics"><AnalyticsDashboard /></Area>} />
          <Route path="verification" element={<Area need="verification"><VerificationAdmin /></Area>} />
          <Route path="security" element={<Area need="security"><SecurityOps /></Area>} />
          <Route path="activity" element={<Area need="activity"><ActivityLog /></Area>} />
          <Route path="users" element={<Area need="users"><UsersManager /></Area>} />
          <Route path="licence-orders" element={<Area need="licences"><LicenceOrders /></Area>} />
          <Route path="clients" element={<Navigate to="/portal/users" replace />} />
          <Route path="services" element={<PortalServices />} />
          <Route path="services/consult" element={<PortalConsult />} />
          <Route path="approvals" element={<ApprovalsPage />} />
          <Route path="documents" element={<DocumentsPage />} />
          <Route path="team" element={<TeamPage />} />
          <Route path="meetings" element={<MeetingsPage />} />
          <Route path="messages" element={<PortalMessages />} />
          <Route path="billing" element={<BillingPage />} />
          <Route path="analytics" element={<ProjectAnalyticsPage />} />
          <Route path="support" element={<SupportPage />} />
          <Route path="change-requests" element={<ChangeRequestsPage />} />
          <Route path="deliverables" element={<DeliverablesPage />} />
          <Route path="knowledge" element={<KnowledgePage />} />
          <Route path="security-os" element={<SecurityOsPage />} />
          <Route path="security-os/buy/:edition" element={<BuyPage />} />
          <Route path="security-os/remote" element={<RemotePage />} />
          <Route path="settings" element={user?.laptop ? <LaptopAccount /> : <PortalSettings />} />
          <Route path="contact" element={<Area need="leads"><PortalContactLeads /></Area>} />
          <Route path="contact-leads" element={<Area need="leads"><PortalContactLeads /></Area>} />
          <Route path="contact-details/:id" element={<Area need="leads"><PortalContactLeadDetail /></Area>} />
          <Route path="social-media" element={<Area need="content"><PortalSocialMedia /></Area>} />
          <Route path="internships" element={<Area need="hiring"><PortalInternshipsManager /></Area>} />
          <Route path="internships/add" element={<Area need="hiring"><AddEditInternshipPage /></Area>} />
          <Route path="internships/edit/:id" element={<Area need="hiring"><AddEditInternshipPage /></Area>} />
          <Route path="applications" element={<Area need="hiring"><PortalJobApplications /></Area>} />
          <Route path="cms-transfer" element={<Area need="content"><CmsTransfer /></Area>} />
          <Route path="static-page" element={<Area need="content"><StaticPageManager /></Area>} />
          <Route path="static-page/add-review" element={<Area need="content"><AddEditReviewPage /></Area>} />
          <Route path="static-page/edit-review/:id" element={<Area need="content"><AddEditReviewPage /></Area>} />
          <Route path="static-page/add-video-review" element={<Area need="content"><AddEditVideoReviewPage /></Area>} />
          <Route path="static-page/edit-video-review/:id" element={<Area need="content"><AddEditVideoReviewPage /></Area>} />
          <Route path="*" element={<Navigate to="/portal" replace />} />
        </Route>
      </Routes>
    </>
  )
}
