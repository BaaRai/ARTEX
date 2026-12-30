import { useEffect } from 'react'
import { NavLink, useLocation } from 'react-router-dom'
import { Home, LayoutDashboard, FolderKanban, Boxes, Mail, MessagesSquare, ShieldCheck, Inbox } from 'lucide-react'
import { getSessionId, useCurrentUser, needsPhone } from '../auth/currentUser.js'
import { can } from '../pages/portal/access.js'

/* =========================================================================
   ClientTabBar — the bottom tab bar a signed-in client gets on a phone.

   Rendered once, from App, so it follows the client across the marketing
   site and the portal rather than existing twice. It shows only when there
   is a session and only below lg, which is the same breakpoint at which the
   portal's own sidebar collapses into a drawer — so on a phone the client
   always has one-tap reach of the five places they actually go, instead of
   opening a drawer for every move.

   Deliberately not shown on the auth screens: a tab bar under a login form
   invites taps that would throw away a half-filled form.
   ========================================================================= */

const TABS = [
  { to: '/', label: 'Home', Icon: Home, end: true },
  { to: '/services', label: 'Services', Icon: Boxes },
  { to: '/securityos', label: 'Security OS', Icon: ShieldCheck },
  { to: '/portal', label: 'Account', Icon: LayoutDashboard, end: true },
  { to: '/contact', label: 'Contact', Icon: Mail },
]

/* The team (admin, super admin) gets its own five: the client shortcuts to
   Services and Contact are pages a staff member never needs. (2026-12-11) */
const STAFF_TABS = [
  { to: '/', label: 'Home', Icon: Home, end: true },
  { to: '/portal', label: 'Portal', Icon: LayoutDashboard, end: true },
  { to: '/portal/engagements', label: 'Projects', Icon: FolderKanban },
  { to: '/portal/messages', label: 'Messages', Icon: MessagesSquare },
  { to: '/portal/contact-leads', label: 'Leads', Icon: Inbox },
]

/* Routes where the bar must stay out of the way. The portal has its own bar
   with its menu in it (Portal.jsx, PhoneTabs). */
const HIDDEN_ON = [/^\/portal/, /^\/login/, /^\/signup/, /^\/forgot-password/, /^\/reset-password/]

export default function ClientTabBar() {
  const { pathname } = useLocation()
  /* Subscribed, not read once: without this the bar would keep its state from
     first render, so it would linger after a sign-out and stay missing after a
     sign-in until something else happened to re-render this component. */
  const { user } = useCurrentUser()
  const signedIn = Boolean(getSessionId() || user)
  const hidden = HIDDEN_ON.some((re) => re.test(pathname))
  /* An account that still owes us a number has no workspace to reach, so the
     shortcuts to it would be five taps that all land on the same wall. */
  const active = signedIn && !hidden && !needsPhone(user)

  /* While the bar is up it owns the bottom strip of the viewport, so the page
     needs to end above it and the WhatsApp bubble needs to sit higher. Both
     are done from one injected rule that is removed with the component —
     nothing to unwind by hand if the client signs out. */
  useEffect(() => {
    if (!active) return
    const style = document.createElement('style')
    style.setAttribute('data-client-tabbar', '')
    style.textContent = `
      @media (max-width: 1023.98px) {
        body { padding-bottom: calc(58px + env(safe-area-inset-bottom, 0px)); }
        /* lift the floating WhatsApp bubble clear of the bar */
        .sv .sv-project { bottom: calc(76px + env(safe-area-inset-bottom, 0px)); }
        .sx-wa-fab { bottom: calc(76px + env(safe-area-inset-bottom, 0px)) !important; }
      }
    `
    document.head.appendChild(style)
    return () => style.remove()
  }, [active])

  if (!active) return null
  const isStaff = can(user, 'projects')
  const tabs = isStaff ? STAFF_TABS.filter((t) => t.label !== 'Leads' || can(user, 'leads')) : TABS

  return (
    <nav
      aria-label={isStaff ? 'Team shortcuts' : 'Shortcuts'}
      className="fixed inset-x-0 bottom-0 z-40 border-t border-[#1a2946] bg-[#080e1b]/95 backdrop-blur-xl lg:hidden"
      style={{
        paddingBottom: 'env(safe-area-inset-bottom, 0px)',
        boxShadow: '0 -8px 24px -18px rgba(15,23,42,0.45)',
      }}
    >
      <ul className="mx-auto flex max-w-lg items-stretch px-1.5">
        {tabs.map(({ to, label, Icon, end }) => (
          <li key={to} className="min-w-0 flex-1 basis-0">
            <NavLink
              to={to}
              end={end}
              className={({ isActive }) =>
                `relative flex h-[58px] flex-col items-center justify-center gap-[7px] whitespace-nowrap font-['DM_Sans_Variable'] text-[11px] font-medium transition-colors ${
                  isActive ? 'text-[#7db5ff]' : 'text-[#a4b3cd] active:text-white'
                }`
              }
            >
              {({ isActive }) => (
                <>
                  {/* the indicator sits on the bar's own top edge */}
                  <span
                    aria-hidden="true"
                    className={`absolute left-1/2 top-0 h-[2px] w-7 -translate-x-1/2 rounded-b-full bg-[#3b82ff] transition-opacity ${
                      isActive ? 'opacity-100' : 'opacity-0'
                    }`}
                  />
                  <Icon className="h-[18px] w-[18px]" strokeWidth={isActive ? 2.1 : 1.7} />
                  <span className="leading-none">{label}</span>
                </>
              )}
            </NavLink>
          </li>
        ))}
      </ul>
    </nav>
  )
}
