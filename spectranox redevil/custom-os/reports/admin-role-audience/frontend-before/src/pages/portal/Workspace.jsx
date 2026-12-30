import { useEffect, useMemo, useState } from 'react'
import { Link, useNavigate, useOutletContext } from 'react-router-dom'
import {
  ArrowRight, BookOpen, CalendarClock, CheckCircle2, ChevronDown, CircleDollarSign, Download, FileText,
  FolderKanban, GitPullRequestArrow, BriefcaseBusiness, Eye, FolderOpenDot, Image as ImageIcon, Inbox, LifeBuoy, MessageSquare, Package, Plus, ScrollText, ShieldCheck, Users, UsersRound,
} from 'lucide-react'
import {
  api, isStaffUser, rupees, fmtDate, fmtDateTime, timeAgo, parseDate, stageLabel, ACTIVE_STAGES, SETUP_STAGES,
  CLOSED_STAGES, projectFiles, fileUrl, useEngagements, invalidateEngagements, Header, Panel, Stat, Badge, Empty,
  ErrorNote, Notice, Skeleton, Chips, SearchBox, DataList, btnPrimary, btnGhost, field, label, useConfirm,
} from './kit.jsx'
import { apiAsset } from '../../lib/apiAsset.js'
import { can, manageItems } from './access.js'

/* =========================================================================
   WORKSPACE PAGES (rebuilt 2026-12-11)

   Every figure on these screens is read from the engagement record
   (api/project-lifecycle.php) or the messages store (api/portal-messages.php).
   Where the product has no backend for something yet (meetings, tickets,
   release builds) the page says so and routes the person to the thing that
   does work, rather than showing invented rows.
   ========================================================================= */

const engagementLink = (p, hash = '') => `/portal/engagements/${p.id}${hash}`
const today = () => { const d = new Date(); d.setHours(0, 0, 0, 0); return d }
const isOverdueInvoice = (i) => i.status === 'sent' && parseDate(i.due_date) && parseDate(i.due_date) < today()
const invoiceState = (i) => (i.status === 'sent' && i.payment_ref ? 'reported' : isOverdueInvoice(i) ? 'overdue' : i.status)
const invoiceLabel = { sent: 'Due', reported: 'Payment reported', overdue: 'Overdue', paid: 'Paid', void: 'Void', draft: 'Draft' }

function ProjectName({ p, staff }) {
  return (
    <span className="min-w-0">
      <span className="block truncate font-semibold text-slate-900">{p.project_name}</span>
      <span className="block truncate text-[12px] text-slate-500">{p.service_name}{staff ? ` · ${p.client_name || p.user_email}` : ''}</span>
    </span>
  )
}

function Progress({ value }) {
  return (
    <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-100">
      <div className="h-full rounded-full bg-blue-600" style={{ width: `${Math.max(0, Math.min(100, value || 0))}%` }} />
    </div>
  )
}

/* ------------------------------------------------------- action queue ---- */
/* What is waiting, and on whom. The same list drives the dashboard card,
   the sidebar badge and the Approvals page, so the three never disagree. */
export function buildQueue(d, staff) {
  const items = []
  const sentQuoteFor = new Set(d.quotes.filter((q) => q.status === 'sent').map((q) => q.project?.id))
  if (staff) {
    d.projects.forEach((p) => {
      if (p.status === 'pending') items.push({ key: `p${p.id}`, kind: 'Quote requested', text: 'Build and send a quote', p, at: p.created_at, tone: 'blue' })
      if (p.status === 'accepted') items.push({ key: `a${p.id}`, kind: 'Quote accepted', text: 'Issue the first invoice', p, at: p.created_at, tone: 'emerald' })
      if (p.status === 'payment_submitted') items.push({ key: `ps${p.id}`, kind: 'Payment proof uploaded', text: 'Check the payment and move the project on', p, at: p.created_at, tone: 'amber' })
      if (p.status === 'agreement_submitted') items.push({ key: `ag${p.id}`, kind: 'Signed agreement uploaded', text: 'Review it and start the build', p, at: p.created_at, tone: 'amber' })
      if (p.status === 'at_risk') items.push({ key: `r${p.id}`, kind: 'At risk', text: 'Project is marked at risk', p, at: p.created_at, tone: 'rose' })
    })
    d.invoices.filter((i) => i.status === 'sent' && i.payment_ref).forEach((i) =>
      items.push({ key: `i${i.id}`, kind: 'Payment reported', text: `${i.number} · ref ${i.payment_ref} · confirm it landed`, p: i.project, at: i.created_at, tone: 'amber', hash: '#invoices' }))
    d.changes.filter((c) => ['submitted', 'under_review'].includes(c.status)).forEach((c) =>
      items.push({ key: `c${c.id}`, kind: 'Change request', text: c.title, p: c.project, at: c.created_at, tone: 'violet', hash: '#changes' }))
    /* approved (by the client via decide_change, or by the team) = work to schedule */
    d.changes.filter((c) => c.status === 'approved').forEach((c) =>
      items.push({ key: `ca${c.id}`, kind: 'Change approved', text: `${c.title} · schedule the work`, p: c.project, at: c.responded_at || c.created_at, tone: 'emerald', hash: '#changes' }))
    d.milestones.filter((m) => m.status !== 'done' && parseDate(m.due_date) && parseDate(m.due_date) < today()).forEach((m) =>
      items.push({ key: `m${m.id}`, kind: 'Milestone overdue', text: `${m.title} (due ${fmtDate(m.due_date)})`, p: m.project, at: m.due_date, tone: 'rose' }))
  } else {
    d.quotes.filter((q) => q.status === 'sent').forEach((q) =>
      items.push({ key: `q${q.id}`, kind: 'Quote to review', text: `Version ${q.version} · ${rupees(q.total_paise, { round: true })}${q.valid_until ? ` · valid until ${fmtDate(q.valid_until)}` : ''}`, p: q.project, at: q.sent_at || q.created_at, tone: 'blue' }))
    d.projects.forEach((p) => {
      if (p.status === 'quoted' && !sentQuoteFor.has(p.id) && p.quote_range)
        items.push({ key: `e${p.id}`, kind: 'Estimate to review', text: `Estimated ${p.quote_range}`, p, at: p.created_at, tone: 'blue' })
      if (p.status === 'payment_verified')
        items.push({ key: `ag${p.id}`, kind: 'Agreement to sign', text: 'Download, sign and upload the agreement', p, at: p.created_at, tone: 'amber', hash: '#brief' })
    })
    d.changes.filter((c) => c.status === 'quoted').forEach((c) => {
      const cost = c.impact_paise != null ? rupees(c.impact_paise, { round: true }) : ''
      const days = c.impact_days != null ? `+${c.impact_days} day${Number(c.impact_days) === 1 ? '' : 's'}` : ''
      items.push({ key: `cq${c.id}`, kind: 'Change to approve', text: [c.title, cost, days].filter(Boolean).join(' · '), p: c.project, at: c.responded_at || c.created_at, tone: 'violet', hash: '#changes' })
    })
    d.invoices.filter((i) => i.status === 'sent' && !i.payment_ref).forEach((i) =>
      items.push({ key: `i${i.id}`, kind: isOverdueInvoice(i) ? 'Invoice overdue' : 'Invoice due', text: `${i.number} · ${rupees(i.total_paise)}${i.due_date ? ` · due ${fmtDate(i.due_date)}` : ''}`, p: i.project, at: i.created_at, tone: isOverdueInvoice(i) ? 'rose' : 'amber', hash: '#invoices' }))
  }
  return items.sort((a, b) => (parseDate(b.at)?.getTime() || 0) - (parseDate(a.at)?.getTime() || 0))
}

function QueueList({ items, staff, limit }) {
  const list = limit ? items.slice(0, limit) : items
  return (
    <ul className="divide-y divide-slate-100">
      {list.map((it) => (
        <li key={it.key}>
          <Link to={engagementLink(it.p, it.hash || '')} className="flex min-h-[56px] items-center gap-3 px-5 py-3.5 transition hover:bg-slate-50">
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2">
                <Badge tone={it.tone}>{it.kind}</Badge>
                <span className="truncate text-[13.5px] font-semibold text-slate-900">{it.p?.project_name}</span>
              </div>
              <p className="mt-1 truncate text-[12.5px] text-slate-500">
                {it.text}{staff && it.p ? ` · ${it.p.client_name || it.p.user_email}` : ''}
              </p>
            </div>
            <ArrowRight className="h-4 w-4 shrink-0 text-slate-400" />
          </Link>
        </li>
      ))}
    </ul>
  )
}

/* ============================================================ DASHBOARD == */
export function ClientDashboard() {
  const d = useEngagements()
  const [threads, setThreads] = useState(null)
  useEffect(() => { api('portal-messages.php').then((r) => setThreads(r.ok ? r.threads || [] : [])) }, [])
  const queue = useMemo(() => buildQueue(d, false), [d])
  const active = d.projects.filter((p) => ACTIVE_STAGES.includes(p.status))
  const outstanding = d.invoices.filter((i) => i.status === 'sent').reduce((n, i) => n + Number(i.total_paise || 0), 0)
  const msDone = d.milestones.filter((m) => m.status === 'done').length
  const upcoming = d.milestones.filter((m) => m.status !== 'done')
    .sort((a, b) => (parseDate(a.due_date)?.getTime() || 9e15) - (parseDate(b.due_date)?.getTime() || 9e15)).slice(0, 5)
  const withMessages = (threads || []).filter((t) => t.last).slice(0, 4)

  return (
    <>
      <div className="mb-5 flex flex-wrap items-center justify-between gap-3">
        <h2 className="sh-h2 !mb-0">Your projects</h2>
        <Link to="/portal/services" className={btnPrimary}><Plus className="h-4 w-4" />Request a service</Link>
      </div>
      <ErrorNote onRetry={() => d.reload()}>{d.error}</ErrorNote>

      <div className="grid grid-cols-2 gap-3 sm:gap-4 lg:grid-cols-4">
        <Stat label="Active projects" value={d.loading ? '…' : active.length} hint={`${d.projects.length} on your account`} />
        <Stat label="Waiting on you" value={d.loading ? '…' : queue.length} tone={queue.length ? 'amber' : 'slate'} hint="Quotes, invoices, sign-offs" />
        <Stat label="Outstanding" value={d.loading ? '…' : outstanding ? rupees(outstanding, { round: true }) : '₹0'} hint="Issued, not yet paid" />
        <Stat label="Milestones" value={d.loading ? '…' : d.milestones.length ? `${msDone}/${d.milestones.length}` : '—'} hint="Delivered of planned" />
      </div>

      <div className="mt-5 grid gap-5 xl:grid-cols-3">
        <Panel title="In progress" className="xl:col-span-2" action={<Link to="/portal/projects" className="-my-2 inline-flex min-h-[40px] items-center text-[12.5px] font-bold text-blue-600 hover:underline">All projects</Link>}>
          {d.loading ? <Skeleton rows={2} /> : (
            <ul className="divide-y divide-slate-100">
              {d.projects.slice(0, 5).map((p) => (
                <li key={p.id}>
                  <Link to={engagementLink(p)} className="grid min-h-[56px] grid-cols-1 items-center gap-2 px-5 py-3.5 transition hover:bg-slate-50 sm:grid-cols-[1fr_180px_auto] sm:gap-4">
                    <ProjectName p={p} />
                    <div>
                      <div className="mb-1 flex justify-between text-[11.5px] text-slate-500"><span>{stageLabel(p.status)}</span><span>{p.progress}%</span></div>
                      <Progress value={p.progress} />
                    </div>
                    <ArrowRight className="hidden h-4 w-4 text-slate-400 sm:block" />
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </Panel>

        <Panel title="Waiting on you" action={queue.length > 4 ? <Link to="/portal/approvals" className="-my-2 inline-flex min-h-[40px] items-center text-[12.5px] font-bold text-blue-600 hover:underline">See all</Link> : null}>
          {d.loading ? <Skeleton rows={2} /> : queue.length
            ? <QueueList items={queue} limit={4} />
            : <Empty icon={<CheckCircle2 className="h-5 w-5" />} title="All clear" sub="Quotes, invoices and sign-offs that need you will show up here." />}
        </Panel>

        <Panel title="Coming up" sub="Milestones on your delivery plans">
          {d.loading ? <Skeleton rows={2} /> : upcoming.length ? (
            <ul className="divide-y divide-slate-100">
              {upcoming.map((m) => (
                <li key={m.id} className="flex items-center gap-3 px-5 py-3.5">
                  <div className="min-w-0 flex-1">
                    <div className="truncate text-[13.5px] font-semibold text-slate-900">{m.title}</div>
                    <div className="truncate text-[12px] text-slate-500">{m.project?.project_name} · {m.due_date ? `due ${fmtDate(m.due_date)}` : 'no date yet'}</div>
                  </div>
                  <Badge value={m.status} />
                </li>
              ))}
            </ul>
          ) : <Empty title="No milestones yet" sub="Your delivery plan appears once a quote is accepted." />}
        </Panel>

        <Panel title="Recent activity">
          {d.loading ? <Skeleton rows={3} className="h-10" /> : d.events.length ? (
            <ul className="divide-y divide-slate-100">
              {d.events.slice(0, 6).map((e) => (
                <li key={e.id} className="px-5 py-3">
                  <p className="text-[13px] leading-snug text-slate-800">{e.summary}</p>
                  <p className="mt-0.5 truncate text-[11.5px] text-slate-500">{e.project?.project_name} · {timeAgo(e.created_at)}</p>
                </li>
              ))}
            </ul>
          ) : <Empty title="No activity yet" sub="Every quote, payment and status change is logged here." />}
        </Panel>

        <Panel title="Messages" action={<Link to="/portal/messages" className="-my-2 inline-flex min-h-[40px] items-center text-[12.5px] font-bold text-blue-600 hover:underline">Open inbox</Link>}>
          {threads === null ? <Skeleton rows={2} className="h-10" /> : withMessages.length ? (
            <ul className="divide-y divide-slate-100">
              {withMessages.map((t) => (
                <li key={t.key}>
                  <Link to={`/portal/messages?thread=${encodeURIComponent(t.key)}`} className="block px-5 py-3 transition hover:bg-slate-50">
                    <div className="flex items-center gap-2">
                      <span className="truncate text-[13.5px] font-semibold text-slate-900">{t.label}</span>
                      {t.unread > 0 && <span className="btn-on-solid ml-auto rounded-full bg-blue-600 px-1.5 text-[10px] font-bold text-white">{t.unread}</span>}
                    </div>
                    <p className="mt-0.5 truncate text-[12.5px] text-slate-500">{t.last.sender_type === 'client' ? 'You' : t.last.sender_name}: {t.last.body}</p>
                  </Link>
                </li>
              ))}
            </ul>
          ) : <Empty title="No messages yet" sub="Ask the team anything. Every message stays on the record." action={<Link to="/portal/messages" className={btnGhost}>Write a message</Link>} />}
        </Panel>
      </div>
    </>
  )
}

/* Start page of somebody who manages some areas but not the projects. */
const AREA_ICON = { users: UsersRound, licences: ShieldCheck, leads: Inbox, hiring: BriefcaseBusiness, content: ImageIcon, analytics: Eye, activity: ScrollText, security: ShieldCheck }
export function AreaTiles({ user }) {
  return (
    <>
      <h2 className="sh-h2">What you manage</h2>
      <ul className="grid gap-x-8 sm:grid-cols-2">
        {manageItems(user).map((i) => {
          const I = AREA_ICON[i.area] || FolderOpenDot
          return (
            <li key={i.to} className="border-b border-slate-200">
              <Link to={i.to} className="group flex min-h-[84px] items-center gap-4 py-4">
                <span className="grid h-12 w-12 shrink-0 place-items-center rounded-full bg-blue-50 text-blue-600"><I className="h-5 w-5" /></span>
                <span className="min-w-0 flex-1 text-[15px] font-bold text-slate-900 group-hover:text-blue-700">{i.label}</span>
                <span aria-hidden className="text-slate-400 transition group-hover:translate-x-1">→</span>
              </Link>
            </li>
          )
        })}
      </ul>
    </>
  )
}

export function StaffDashboard({ user }) {
  const d = useEngagements()
  const [leads, setLeads] = useState(null)
  const [apps, setApps] = useState(null)
  const seesLeads = can(user, 'leads')
  const seesHiring = can(user, 'hiring')
  useEffect(() => {
    if (seesLeads) api('get-leads.php').then((r) => setLeads(r.ok ? r.leads || [] : []))
    if (seesHiring) api('manage_job_applications.php').then((r) => setApps(r.ok ? r : { counts: {} }))
  }, [seesLeads, seesHiring])
  const queue = useMemo(() => buildQueue(d, true), [d])
  const open = d.projects.filter((p) => !CLOSED_STAGES.includes(p.status))
  const newLeads = (leads || []).filter((l) => !l.status || l.status === 'new')

  return (
    <>
      <div className="mb-5 flex flex-wrap items-center justify-between gap-3">
        <h2 className="sh-h2 !mb-0">Project work</h2>
        <div className="flex flex-wrap gap-2"><Link to="/portal/engagements" className={btnGhost}>All engagements</Link>{seesLeads && <Link to="/portal/contact" className={btnPrimary}>Lead inbox</Link>}</div>
      </div>
      <ErrorNote onRetry={() => d.reload()}>{d.error}</ErrorNote>

      <div className="grid grid-cols-2 gap-3 sm:gap-4 lg:grid-cols-4">
        <Stat label="Open engagements" value={d.loading ? '…' : open.length} hint={`${d.projects.length} in total`} />
        <Stat label="Needs the team" value={d.loading ? '…' : queue.length} tone={queue.length ? 'amber' : 'slate'} hint="Quotes, payments, changes" />
        {seesLeads && <Stat label="New enquiries" value={leads === null ? '…' : newLeads.length} tone={newLeads.length ? 'blue' : 'slate'} hint={`${(leads || []).length} in the inbox`} />}
        {seesHiring && <Stat label="New applications" value={apps === null ? '…' : apps.counts?.new ?? 0} hint={`${apps?.counts?.all ?? 0} received`} />}
      </div>

      <div className="mt-5 grid gap-5 xl:grid-cols-3">
        <Panel title="Needs the team" className="xl:col-span-2" action={<Link to="/portal/approvals" className="-my-2 inline-flex min-h-[40px] items-center text-[12.5px] font-bold text-blue-600 hover:underline">Full queue</Link>}>
          {d.loading ? <Skeleton rows={3} /> : queue.length
            ? <QueueList items={queue} staff limit={6} />
            : <Empty icon={<CheckCircle2 className="h-5 w-5" />} title="Nothing waiting on the team" sub="Quote requests, reported payments and change requests appear here." />}
        </Panel>

        {seesLeads && <Panel title="Latest enquiries" action={<Link to="/portal/contact" className="-my-2 inline-flex min-h-[40px] items-center text-[12.5px] font-bold text-blue-600 hover:underline">Inbox</Link>}>
          {leads === null ? <Skeleton rows={3} className="h-10" /> : leads.length ? (
            <ul className="divide-y divide-slate-100">
              {leads.slice(0, 5).map((l) => (
                <li key={l.id}>
                  <Link to={`/portal/contact-details/${l.id}`} state={{ lead: l }} className="block px-5 py-3 transition hover:bg-slate-50">
                    <div className="flex items-center gap-2">
                      <span className="truncate text-[13.5px] font-semibold text-slate-900">{l.name}</span>
                      <span className="ml-auto shrink-0"><Badge value={l.status || 'new'} /></span>
                    </div>
                    <p className="mt-0.5 truncate text-[12.5px] text-slate-500">{l.interest ? `${l.interest} · ` : ''}{timeAgo(l.created_at)}</p>
                  </Link>
                </li>
              ))}
            </ul>
          ) : <Empty title="No enquiries yet" sub="Contact form submissions land here." />}
        </Panel>}

        <Panel title="Recent project activity" className="xl:col-span-2">
          {d.loading ? <Skeleton rows={3} className="h-10" /> : d.events.length ? (
            <ul className="divide-y divide-slate-100">
              {d.events.slice(0, 8).map((e) => (
                <li key={e.id}>
                  <Link to={engagementLink(e.project)} className="block px-5 py-3 transition hover:bg-slate-50">
                    <p className="text-[13px] leading-snug text-slate-800">{e.summary}</p>
                    <p className="mt-0.5 truncate text-[11.5px] text-slate-500">{e.project?.project_name} · {e.actor_name || e.actor_email || 'System'} · {timeAgo(e.created_at)}</p>
                  </Link>
                </li>
              ))}
            </ul>
          ) : <Empty title="No project activity yet" sub="Every quote, invoice and status change on any engagement is logged here." />}
        </Panel>

        {manageItems(user).length > 0 && (
          <Panel title="Manage">
            <ul className="grid grid-cols-2 gap-2 p-4">
              {manageItems(user).map((i) => (
                <li key={i.to}><Link to={i.to} className="flex min-h-[44px] items-center rounded-xl border border-slate-200 px-3 text-[13px] font-semibold text-slate-700 transition hover:border-blue-300 hover:bg-blue-50/40">{i.label}</Link></li>
              ))}
            </ul>
          </Panel>
        )}
      </div>
    </>
  )
}

/* ============================================================= PROJECTS == */
export function ProjectsPage() {
  const { user } = useOutletContext() || {}
  const staff = isStaffUser(user)
  const d = useEngagements()
  const [tab, setTab] = useState(() => { const t = new URLSearchParams(window.location.search).get('tab'); return t === 'quoted' ? 'setup' : ['all', 'active', 'setup', 'pending', 'closed'].includes(t) ? t : 'all' })
  const [q, setQ] = useState('')
  const groups = {
    all: () => true,
    active: (p) => ACTIVE_STAGES.includes(p.status),
    setup: (p) => SETUP_STAGES.includes(p.status) || p.status === 'quoted',
    pending: (p) => p.status === 'pending',
    closed: (p) => CLOSED_STAGES.includes(p.status),
  }
  const tabs = [
    { key: 'all', label: 'All' }, { key: 'active', label: 'In build' }, { key: 'setup', label: 'Quote & setup' },
    { key: 'pending', label: 'Awaiting quote' }, { key: 'closed', label: 'Closed' },
  ].map((t) => ({ ...t, count: d.projects.filter(groups[t.key]).length }))
  const term = q.trim().toLowerCase()
  const rows = d.projects.filter(groups[tab] || groups.all).filter((p) =>
    !term || `${p.project_name} ${p.service_name} ${p.user_email} ${p.client_name || ''}`.toLowerCase().includes(term))
  const invoicesFor = (p) => d.invoices.filter((i) => i.project?.id === p.id)
  const contractFor = (p) => d.quotes.find((q2) => String(q2.id) === String(p.accepted_quote_id))

  return (
    <>
      <Header title={staff ? 'User projects' : 'Your projects'}
        sub={staff ? 'Every project on the system. Open one to quote, invoice, plan milestones or move its stage.' : 'Every engagement on your account, from quote request to delivery.'}
        action={staff ? <Link to="/portal/engagements" className={btnGhost}>Pipeline view</Link> : <Link to="/portal/services" className={btnPrimary}><Plus className="h-4 w-4" />New project</Link>} />
      <ErrorNote onRetry={() => d.reload()}>{d.error}</ErrorNote>
      <div className="mb-5 flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
        <Chips items={tabs} value={tab} onChange={setTab} />
        <SearchBox value={q} onChange={setQ} placeholder={staff ? 'Search project, service or user' : 'Search projects'} />
      </div>
      {d.loading ? <Panel><Skeleton rows={3} className="h-24" /></Panel> : !rows.length ? (
        <Panel>
          <Empty icon={<FolderKanban className="h-5 w-5" />} title={d.projects.length ? 'No projects in this view' : 'No projects yet'}
            sub={d.projects.length ? 'Try another filter or clear the search.' : staff ? 'User quote requests will appear here.' : 'Pick a service and tell us what you need. A senior engineer replies with a fixed quote.'}
            action={!staff && !d.projects.length ? <Link to="/portal/services" className={btnPrimary}>Request a service</Link> : null} />
        </Panel>
      ) : (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
          {rows.map((p) => {
            const inv = invoicesFor(p)
            const due = inv.filter((i) => i.status === 'sent').reduce((n, i) => n + Number(i.total_paise || 0), 0)
            const contract = contractFor(p)
            return (
              <Link key={p.id} to={engagementLink(p)} className="group flex flex-col rounded-2xl border border-slate-200 bg-white p-5 shadow-[0_1px_2px_rgba(15,23,42,0.04)] transition hover:-translate-y-0.5 hover:border-blue-300">
                <div className="flex items-start justify-between gap-3">
                  <h3 className="line-clamp-2 min-w-0 text-[17px] font-bold leading-snug text-slate-900">{p.project_name}</h3>
                  <Badge value={p.status}>{p.stage_label || stageLabel(p.status)}</Badge>
                </div>
                <p className="mt-1 truncate text-[13px] text-blue-600">{p.service_name}</p>
                {staff && <p className="mt-0.5 truncate text-[12.5px] text-slate-500">{p.client_name || p.user_email}</p>}
                <div className="mt-4">
                  <div className="mb-1 flex justify-between text-[11.5px] text-slate-500"><span>Stage progress</span><span>{p.progress}%</span></div>
                  <Progress value={p.progress} />
                </div>
                <dl className="mt-4 grid grid-cols-2 gap-3 border-t border-slate-100 pt-4 text-[12.5px]">
                  <div><dt className="font-sans text-[10px] font-bold uppercase tracking-[0.12em] text-slate-400">Contract</dt>
                    <dd className="mt-0.5 font-semibold text-slate-800">{contract ? rupees(contract.total_paise, { round: true }) : p.quote_range || '—'}</dd></div>
                  <div><dt className="font-sans text-[10px] font-bold uppercase tracking-[0.12em] text-slate-400">Due now</dt>
                    <dd className="mt-0.5 font-semibold text-slate-800">{due ? rupees(due, { round: true }) : '—'}</dd></div>
                  <div><dt className="font-sans text-[10px] font-bold uppercase tracking-[0.12em] text-slate-400">Requested</dt>
                    <dd className="mt-0.5 text-slate-700">{fmtDate(p.created_at)}</dd></div>
                  <div><dt className="font-sans text-[10px] font-bold uppercase tracking-[0.12em] text-slate-400">Target</dt>
                    <dd className="mt-0.5 text-slate-700">{p.target_delivery ? fmtDate(p.target_delivery) : p.est_days || '—'}</dd></div>
                </dl>
                <span className="mt-4 inline-flex items-center gap-1 text-[13px] font-bold text-blue-600">Open project <ArrowRight className="h-3.5 w-3.5 transition group-hover:translate-x-0.5" /></span>
              </Link>
            )
          })}
        </div>
      )}
    </>
  )
}

/* ============================================================ APPROVALS == */
export function ApprovalsPage() {
  const { user } = useOutletContext() || {}
  const staff = isStaffUser(user)
  const d = useEngagements()
  const queue = useMemo(() => buildQueue(d, staff), [d, staff])
  /* the other side of the queue: what is waiting on the other party */
  const waitingOther = useMemo(() => buildQueue(d, !staff), [d, staff])
  const decided = d.quotes.filter((q) => ['accepted', 'declined'].includes(q.status)).slice(0, 8)

  return (
    <>
      <Header title={staff ? 'Team action queue' : 'Decisions waiting on you'}
        sub={staff ? 'Everything blocked on the team: quote requests, reported payments, change requests and overdue milestones.' : 'Quotes to accept, invoices to pay and agreements to sign, across all your projects.'} />
      <ErrorNote onRetry={() => d.reload()}>{d.error}</ErrorNote>
      <div className="grid gap-5 xl:grid-cols-3">
        <Panel title={staff ? 'Waiting on the team' : 'Waiting on you'} sub={d.loading ? '' : `${queue.length} open`} className="xl:col-span-2">
          {d.loading ? <Skeleton rows={3} /> : queue.length ? <QueueList items={queue} staff={staff} />
            : <Empty icon={<CheckCircle2 className="h-5 w-5" />} title={staff ? 'Nothing waiting on the team' : 'Nothing waiting on you'}
              sub={staff ? 'New quote requests, reported payments and change requests will appear here.' : 'When the team sends a quote or an invoice it appears here for your decision.'} />}
        </Panel>
        <div className="space-y-5">
          <Panel title={staff ? 'Waiting on users' : 'Waiting on the team'} sub={d.loading ? '' : `${waitingOther.length} open`}>
            {d.loading ? <Skeleton rows={2} className="h-10" /> : waitingOther.length ? <QueueList items={waitingOther} staff={staff} limit={6} />
              : <p className="px-5 py-6 text-[13px] text-slate-500">Nothing outstanding.</p>}
          </Panel>
          <Panel title="Recently decided quotes">
            {d.loading ? <Skeleton rows={2} className="h-10" /> : decided.length ? (
              <ul className="divide-y divide-slate-100">
                {decided.map((q) => (
                  <li key={q.id}>
                    <Link to={engagementLink(q.project)} className="flex items-center gap-3 px-5 py-3 transition hover:bg-slate-50">
                      <span className="min-w-0 flex-1">
                        <span className="block truncate text-[13.5px] font-semibold text-slate-900">{q.project?.project_name}</span>
                        <span className="block truncate text-[12px] text-slate-500">v{q.version} · {rupees(q.total_paise, { round: true })} · {fmtDate(q.responded_at)}</span>
                      </span>
                      <Badge value={q.status} />
                    </Link>
                  </li>
                ))}
              </ul>
            ) : <p className="px-5 py-6 text-[13px] text-slate-500">No quotes decided yet.</p>}
          </Panel>
        </div>
      </div>
    </>
  )
}

/* ============================================================== BILLING == */
export function BillingPage() {
  const { user } = useOutletContext() || {}
  const staff = isStaffUser(user)
  const d = useEngagements()
  const [tab, setTab] = useState('all')
  const [q, setQ] = useState('')
  const year = new Date().getFullYear()
  const inv = d.invoices
  const due = inv.filter((i) => i.status === 'sent')
  const sum = (list) => list.reduce((n, i) => n + Number(i.total_paise || 0), 0)
  const paidYear = inv.filter((i) => i.status === 'paid' && parseDate(i.paid_at)?.getFullYear() === year)
  const filters = {
    all: (i) => i.status !== 'void', due: (i) => i.status === 'sent', overdue: isOverdueInvoice,
    paid: (i) => i.status === 'paid', draft: (i) => i.status === 'draft', void: (i) => i.status === 'void',
  }
  const tabs = [
    { key: 'all', label: 'All' }, { key: 'due', label: 'Due' }, { key: 'overdue', label: 'Overdue' }, { key: 'paid', label: 'Paid' },
    ...(staff ? [{ key: 'draft', label: 'Draft' }] : []), { key: 'void', label: 'Void' },
  ].map((t) => ({ ...t, count: inv.filter(filters[t.key]).length }))
  const term = q.trim().toLowerCase()
  const rows = inv.filter(filters[tab]).filter((i) => !term || `${i.number} ${i.title} ${i.project?.project_name} ${i.project?.user_email}`.toLowerCase().includes(term))

  const columns = [
    { key: 'number', label: 'Invoice', className: 'w-[30%]', render: (i) => (
      <span className="min-w-0"><span className="block truncate font-semibold text-slate-900">{i.number}</span><span className="block truncate text-[12px] text-slate-500">{i.title}</span></span>) },
    { key: 'project', label: 'Project', className: 'w-[24%]', render: (i) => (
      <span className="block truncate">{i.project?.project_name}{staff ? <span className="block truncate text-[12px] text-slate-500">{i.project?.client_name || i.project?.user_email}</span> : null}</span>) },
    { key: 'amount', label: 'Amount', className: 'w-[14%]', render: (i) => <span className="font-semibold text-slate-900">{rupees(i.total_paise)}</span> },
    { key: 'due', label: 'Due', className: 'w-[16%]', render: (i) => (i.status === 'paid' ? `Paid ${fmtDate(i.paid_at)}` : fmtDate(i.due_date)) },
    { key: 'status', label: 'Status', className: 'w-[16%] text-right', render: (i) => { const s = invoiceState(i); return <Badge value={s}>{invoiceLabel[s] || s}</Badge> } },
  ]

  return (
    <>
      <Header title={staff ? 'Invoices' : 'Billing'}
        sub={staff ? 'Every invoice across all engagements. Issue, confirm or void one from its project.' : 'Invoices for your projects. Pay by bank transfer or UPI and report the reference on the invoice.'} />
      <ErrorNote onRetry={() => d.reload()}>{d.error}</ErrorNote>
      <div className="mb-5 grid grid-cols-2 gap-3 sm:gap-4 lg:grid-cols-4">
        <Stat label="Outstanding" value={d.loading ? '…' : rupees(sum(due), { round: true })} tone={due.length ? 'amber' : 'slate'} hint={`${due.length} invoice${due.length === 1 ? '' : 's'} due`} />
        <Stat label="Overdue" value={d.loading ? '…' : rupees(sum(due.filter(isOverdueInvoice)), { round: true })} tone={due.some(isOverdueInvoice) ? 'rose' : 'slate'} hint={`${due.filter(isOverdueInvoice).length} past due date`} />
        <Stat label={`Paid in ${year}`} value={d.loading ? '…' : rupees(sum(paidYear), { round: true })} tone="emerald" hint={`${paidYear.length} invoice${paidYear.length === 1 ? '' : 's'}`} />
        <Stat label="Reported paid" value={d.loading ? '…' : due.filter((i) => i.payment_ref).length} hint="Awaiting confirmation" />
      </div>
      <div className="mb-4 flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
        <Chips items={tabs} value={tab} onChange={setTab} />
        <SearchBox value={q} onChange={setQ} placeholder="Search invoice or project" />
      </div>
      <Panel bodyClass="overflow-hidden rounded-2xl">
        {d.loading ? <Skeleton rows={3} /> : (
          <DataList columns={columns} rows={rows} onRowLink={(i) => engagementLink(i.project, '#invoices')}
            empty={<Empty icon={<CircleDollarSign className="h-5 w-5" />} title={inv.length ? 'No invoices in this view' : 'No invoices yet'}
              sub={inv.length ? 'Try another filter.' : staff ? 'Issue an invoice from a project once its quote is accepted.' : 'Invoices appear here once a quote is accepted and the first milestone is billed.'} />} />
        )}
      </Panel>
    </>
  )
}

/* ====================================================== CHANGE REQUESTS == */
export function ChangeRequestsPage() {
  const { user } = useOutletContext() || {}
  const staff = isStaffUser(user)
  const d = useEngagements()
  const [tab, setTab] = useState('open')
  const [raising, setRaising] = useState(false)
  const [form, setForm] = useState({ project_id: '', title: '', detail: '' })
  const [busy, setBusy] = useState(false)
  const [msg, setMsg] = useState(null)
  const [respond, setRespond] = useState(null)
  const [ask, dialog] = useConfirm()
  const eligible = d.projects.filter((p) => ACTIVE_STAGES.includes(p.status))
  const openSt = ['submitted', 'under_review', 'quoted', 'approved']
  const filters = { open: (c) => openSt.includes(c.status), done: (c) => ['implemented', 'rejected'].includes(c.status), all: () => true }
  const tabs = [{ key: 'open', label: 'Open' }, { key: 'done', label: 'Closed' }, { key: 'all', label: 'All' }]
    .map((t) => ({ ...t, count: d.changes.filter(filters[t.key]).length }))
  const rows = d.changes.filter(filters[tab])

  const raise = async (e) => {
    e.preventDefault()
    if (!form.project_id || form.title.trim().length < 3 || form.detail.trim().length < 10) {
      setMsg({ tone: 'amber', text: 'Pick the project, give the change a short title and at least a sentence of detail.' }); return
    }
    setBusy(true); setMsg(null)
    const r = await api('project-lifecycle.php', { method: 'POST', body: { action: 'raise_change', project_id: Number(form.project_id), title: form.title.trim(), detail: form.detail.trim() } })
    setBusy(false)
    if (r.ok) {
      setMsg({ tone: 'emerald', text: r.message || 'Change request sent. The team will review it and reply with any cost or timeline impact.' })
      setForm({ project_id: '', title: '', detail: '' }); setRaising(false); invalidateEngagements(); d.reload()
    } else setMsg({ tone: 'amber', text: r.message || 'That did not go through. Nothing was sent.' })
  }

  /* client answer to a priced change; confirmed first */
  const decideChange = async (c, decision) => {
    const impact = [c.impact_paise != null ? rupees(c.impact_paise) : '', c.impact_days != null ? `${c.impact_days} extra day${Number(c.impact_days) === 1 ? '' : 's'}` : ''].filter(Boolean).join(' and ')
    const ok = await ask(decision === 'approve'
      ? { title: 'Approve this change?', body: `“${c.title}” goes ahead${impact ? ` for ${impact}` : ''}. The team will schedule it.`, confirmLabel: 'Approve change', tone: 'primary' }
      : { title: 'Reject this change?', body: `“${c.title}” will not be made and nothing is charged for it.`, confirmLabel: 'Reject change' })
    if (!ok) return
    setBusy(true); setMsg(null)
    const r = await api('project-lifecycle.php', { method: 'POST', body: { action: 'decide_change', project_id: c.project.id, change_id: c.id, decision } })
    setBusy(false)
    if (r.ok) { setMsg({ tone: 'emerald', text: r.message || 'Saved.' }); invalidateEngagements(); d.reload() }
    else setMsg({ tone: 'amber', text: r.message || 'That did not save.' })
  }

  const submitResponse = async (c) => {
    setBusy(true); setMsg(null)
    const r = await api('project-lifecycle.php', { method: 'POST', body: { action: 'respond_change', project_id: c.project.id, change_id: c.id, ...respond } })
    setBusy(false)
    if (r.ok) { setMsg({ tone: 'emerald', text: r.message || 'Response saved.' }); setRespond(null); invalidateEngagements(); d.reload() }
    else setMsg({ tone: 'amber', text: r.message || 'That did not save.' })
  }

  return (
    <>
      {dialog}
      <Header title="Scope changes"
        sub={staff ? 'Changes users have asked for on live projects. Reply with the cost and timeline impact, then approve or reject.' : 'Ask for something new on a live project. The team replies with any cost and timeline impact before anything changes.'}
        action={!staff ? <button type="button" className={btnPrimary} onClick={() => setRaising((v) => !v)} disabled={!eligible.length && !raising}><Plus className="h-4 w-4" />{raising ? 'Close' : 'Raise a change'}</button> : null} />
      <ErrorNote onRetry={() => d.reload()}>{d.error}</ErrorNote>
      {msg && <div className="mb-5"><Notice tone={msg.tone}>{msg.text}</Notice></div>}
      {!staff && !d.loading && !eligible.length && (
        <div className="mb-5"><Notice>Change requests open once a project is in build. {d.projects.length ? 'None of your projects is in build yet.' : ''}</Notice></div>
      )}
      {raising && (
        <Panel title="New change request" className="mb-5">
          <form onSubmit={raise} className="grid gap-4 p-5 md:grid-cols-2">
            <div className="md:col-span-2">
              <label className={label} htmlFor="cr-project">Project</label>
              <select id="cr-project" className={field} value={form.project_id} onChange={(e) => setForm({ ...form, project_id: e.target.value })} required>
                <option value="">Choose a project in build</option>
                {eligible.map((p) => <option key={p.id} value={p.id}>{p.project_name}</option>)}
              </select>
            </div>
            <div className="md:col-span-2">
              <label className={label} htmlFor="cr-title">What should change</label>
              <input id="cr-title" className={field} maxLength={190} value={form.title} onChange={(e) => setForm({ ...form, title: e.target.value })} placeholder="e.g. Add a Hindi version of the checkout" required />
            </div>
            <div className="md:col-span-2">
              <label className={label} htmlFor="cr-detail">Details</label>
              <textarea id="cr-detail" className={field} rows={4} maxLength={4000} value={form.detail} onChange={(e) => setForm({ ...form, detail: e.target.value })} placeholder="What you need, why, and any deadline." required />
            </div>
            <div className="flex flex-wrap gap-2 md:col-span-2">
              <button type="submit" className={btnPrimary} disabled={busy}>{busy ? 'Sending…' : 'Send change request'}</button>
              <button type="button" className={btnGhost} onClick={() => setRaising(false)}>Cancel</button>
            </div>
          </form>
        </Panel>
      )}
      <div className="mb-4"><Chips items={tabs} value={tab} onChange={setTab} /></div>
      <Panel>
        {d.loading ? <Skeleton rows={3} /> : !rows.length ? (
          <Empty icon={<GitPullRequestArrow className="h-5 w-5" />} title={d.changes.length ? 'Nothing in this view' : 'No change requests'}
            sub={staff ? 'User change requests on live projects will appear here.' : 'Scope changes you raise are tracked here from request to sign-off.'} />
        ) : (
          <ul className="divide-y divide-slate-100">
            {rows.map((c) => (
              <li key={c.id} className="px-5 py-4">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-[14.5px] font-bold text-slate-900">{c.title}</span>
                      <Badge value={c.status} />
                    </div>
                    <p className="mt-1 text-[12.5px] text-slate-500">
                      <Link to={engagementLink(c.project, '#changes')} className="font-semibold text-blue-600 hover:underline">{c.project?.project_name}</Link>
                      {' · '}raised by {c.raised_by_name || c.raised_by} · {fmtDate(c.created_at)}
                    </p>
                  </div>
                  {(c.impact_paise != null || c.impact_days != null) && (
                    <div className="flex flex-wrap gap-2 text-[12px]">
                      {c.impact_paise != null && <span className="rounded-full border border-slate-200 px-2.5 py-1 font-semibold text-slate-700">Cost {rupees(c.impact_paise, { round: true })}</span>}
                      {c.impact_days != null && <span className="rounded-full border border-slate-200 px-2.5 py-1 font-semibold text-slate-700">+{c.impact_days} day{Number(c.impact_days) === 1 ? '' : 's'}</span>}
                    </div>
                  )}
                </div>
                {c.detail && <p className="mt-2 whitespace-pre-line text-[13.5px] leading-relaxed text-slate-700">{c.detail}</p>}
                {c.admin_response && (
                  <div className="mt-3 rounded-xl bg-slate-50 px-4 py-3 text-[13px] text-slate-700">
                    <span className="font-bold text-slate-900">Team reply: </span>{c.admin_response}
                  </div>
                )}
                {!staff && c.status === 'quoted' && (
                  <div className="mt-3 rounded-xl border border-violet-200 bg-violet-50/60 p-3">
                    <p className="text-[13px] font-semibold text-slate-800">The team has priced this change. Do you want it?</p>
                    <div className="mt-2 flex flex-wrap gap-2">
                      <button type="button" className={btnPrimary} disabled={busy} onClick={() => decideChange(c, 'approve')}>Approve change</button>
                      <button type="button" className={btnGhost} disabled={busy} onClick={() => decideChange(c, 'reject')}>Reject</button>
                    </div>
                  </div>
                )}
                {staff && !['implemented', 'rejected'].includes(c.status) && (
                  respond?.id === c.id ? (
                    <div className="mt-3 grid gap-2 rounded-xl border border-slate-200 p-3 sm:grid-cols-4">
                      <select className={`${field} sm:col-span-1`} value={respond.status} onChange={(e) => setRespond({ ...respond, status: e.target.value })} aria-label="New status">
                        {['under_review', 'quoted', 'approved', 'rejected', 'implemented'].map((s) => <option key={s} value={s}>{s.replace(/_/g, ' ')}</option>)}
                      </select>
                      <input className={field} inputMode="decimal" placeholder="Cost impact ₹" value={respond.impact_cost} onChange={(e) => setRespond({ ...respond, impact_cost: e.target.value })} aria-label="Cost impact in rupees" />
                      <input className={field} inputMode="numeric" placeholder="Extra days" value={respond.impact_days} onChange={(e) => setRespond({ ...respond, impact_days: e.target.value })} aria-label="Extra days" />
                      <textarea className={`${field} sm:col-span-4`} rows={2} placeholder="Reply to the user" value={respond.response} onChange={(e) => setRespond({ ...respond, response: e.target.value })} aria-label="Reply" />
                      <div className="flex flex-wrap gap-2 sm:col-span-4">
                        <button type="button" className={btnPrimary} disabled={busy} onClick={() => submitResponse(c)}>{busy ? 'Saving…' : 'Save response'}</button>
                        <button type="button" className={btnGhost} onClick={() => setRespond(null)}>Cancel</button>
                      </div>
                    </div>
                  ) : (
                    <button type="button" className={`${btnGhost} mt-3`} onClick={() => setRespond({ id: c.id, status: c.status === 'submitted' ? 'under_review' : c.status, response: c.admin_response || '', impact_cost: c.impact_paise != null ? String(c.impact_paise / 100) : '', impact_days: c.impact_days ?? '' })}>Respond</button>
                  )
                )}
              </li>
            ))}
          </ul>
        )}
      </Panel>
    </>
  )
}

/* ============================================================ DOCUMENTS == */
const fmtSize = (n) => (!n ? '' : n > 1048576 ? `${(n / 1048576).toFixed(1)} MB` : `${Math.max(1, Math.round(n / 1024))} KB`)

function UploadFile({ projects, onDone }) {
  const [open, setOpen] = useState(false)
  const [pid, setPid] = useState('')
  const [file, setFile] = useState(null)
  const [lbl, setLbl] = useState('')
  const [busy, setBusy] = useState(false)
  const [msg, setMsg] = useState(null)
  if (!open) return <button type="button" className={btnPrimary} onClick={() => setOpen(true)} disabled={!projects.length}><Plus className="h-4 w-4" />Upload a file</button>
  const submit = async (e) => {
    e.preventDefault()
    if (!pid) { setMsg({ ok: false, text: 'Choose the project the file belongs to.' }); return }
    if (!file) { setMsg({ ok: false, text: 'Choose a file.' }); return }
    if (file.size > 10 * 1024 * 1024) { setMsg({ ok: false, text: 'That file is over 10 MB. Share a link in Messages instead.' }); return }
    setBusy(true); setMsg(null)
    const fd = new FormData()
    fd.append('action', 'add_file'); fd.append('project_id', pid); fd.append('file', file)
    if (lbl.trim()) fd.append('label', lbl.trim())
    const r = await api('project-lifecycle.php', { method: 'POST', form: fd })
    setBusy(false)
    if (r.ok) { setMsg({ ok: true, text: 'File uploaded.' }); setFile(null); setLbl(''); setPid(''); invalidateEngagements(); onDone(); setOpen(false) }
    else setMsg({ ok: false, text: r.message || (r.status === 413 ? 'That file is too large.' : r.status === 415 ? 'That file type is not accepted. Use PDF, Word, Excel, text or an image.' : 'The upload failed.') })
  }
  return (
    <form onSubmit={submit} className="w-full rounded-2xl border border-slate-200 bg-white p-4 sm:w-auto sm:min-w-[420px]">
      <div className="grid gap-3">
        <select className={field} value={pid} onChange={(e) => setPid(e.target.value)} aria-label="Project">
          <option value="">Choose a project</option>
          {projects.map((p) => <option key={p.id} value={p.id}>{p.project_name}</option>)}
        </select>
        <input type="file" accept=".pdf,.doc,.docx,.xls,.xlsx,.csv,.txt,.ppt,.pptx,image/*" onChange={(e) => setFile(e.target.files?.[0] || null)} aria-label="File"
          className="min-w-0 text-[13px] file:mr-3 file:min-h-[40px] file:rounded-lg file:border-0 file:bg-slate-100 file:px-3 file:font-bold file:text-slate-800" />
        <input className={field} value={lbl} onChange={(e) => setLbl(e.target.value)} placeholder="Label (optional), e.g. Brand guidelines" maxLength={120} aria-label="Label" />
        {msg && <p className={`text-[12.5px] font-semibold ${msg.ok ? 'text-emerald-700' : 'text-rose-700'}`}>{msg.text}</p>}
        <div className="flex flex-wrap gap-2">
          <button type="submit" className={btnPrimary} disabled={busy}>{busy ? 'Uploading…' : 'Upload'}</button>
          <button type="button" className={btnGhost} onClick={() => { setOpen(false); setMsg(null) }}>Cancel</button>
        </div>
        <p className="text-[11.5px] text-slate-500">PDF, Word, Excel, text or images, up to 10 MB. Everyone on the project can see it.</p>
      </div>
    </form>
  )
}

export function DocumentsPage() {
  const { user } = useOutletContext() || {}
  const staff = isStaffUser(user)
  const d = useEngagements()
  const [kind, setKind] = useState('all')
  const [q, setQ] = useState('')
  const files = useMemo(() => [
    ...(d.files || []).map((f) => ({
      path: f.path, url: f.url, name: f.label || f.original_name || f.path, kind: f.uploaded_by === 'team' ? 'Shared by Spectranox' : 'Uploaded by user',
      project: f.project, at: f.created_at, by: f.uploader_name, size: f.size_bytes, key: `u${f.id}`,
    })),
    ...d.projects.flatMap(projectFiles).map((f, i) => ({ ...f, key: `${f.project.id}-${f.kind}-${i}` })),
  ], [d.projects, d.files])
  const kinds = [...new Set(files.map((f) => f.kind))]
  const term = q.trim().toLowerCase()
  const rows = files.filter((f) => (kind === 'all' || f.kind === kind) && (!term || `${f.name} ${f.project?.project_name} ${f.project?.user_email}`.toLowerCase().includes(term)))
  const uploadable = d.projects.filter((p) => !['cancelled'].includes(p.status))
  const columns = [
    { key: 'name', label: 'File', className: 'w-[36%]', render: (f) => (
      <span className="flex min-w-0 items-center gap-2.5"><FileText className="h-4 w-4 shrink-0 text-blue-600" />
        <span className="min-w-0"><span className="block truncate font-semibold text-slate-900" title={f.name}>{f.name}</span>
          {(f.by || f.size || f.at) && <span className="block truncate text-[11.5px] text-slate-500">{[f.by, fmtSize(f.size), f.at ? fmtDate(f.at) : ''].filter(Boolean).join(' · ')}</span>}</span></span>) },
    { key: 'kind', label: 'Type', className: 'w-[20%]', render: (f) => f.kind },
    { key: 'project', label: 'Project', className: 'w-[28%]', render: (f) => <span className="block truncate">{f.project?.project_name}{staff ? <span className="block truncate text-[12px] text-slate-500">{f.project?.client_name || f.project?.user_email}</span> : null}</span> },
    { key: 'dl', label: '', wrap: true, className: 'w-[120px] text-right', render: (f) => (
      <a href={fileUrl(f.url || f.path)} target="_blank" rel="noreferrer" className="inline-flex min-h-[40px] items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 text-[12.5px] font-bold text-slate-700 hover:bg-slate-50">
        <Download className="h-3.5 w-3.5" />Open</a>) },
  ]
  return (
    <>
      <Header title="Documents"
        sub="Files shared on your projects: briefs and attachments, payment proofs, agreements and anything uploaded since."
        action={<UploadFile projects={uploadable} onDone={() => d.reload()} />} />
      <ErrorNote onRetry={() => d.reload()}>{d.error}</ErrorNote>
      <div className="mb-4 flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
        <Chips items={[{ key: 'all', label: 'All', count: files.length }, ...kinds.map((k) => ({ key: k, label: k, count: files.filter((f) => f.kind === k).length }))]} value={kind} onChange={setKind} />
        <SearchBox value={q} onChange={setQ} placeholder="Search files" />
      </div>
      <Panel bodyClass="overflow-hidden rounded-2xl">
        {d.loading ? <Skeleton rows={3} /> : (
          <DataList columns={columns} rows={rows} rowKey={(f) => f.key}
            empty={<Empty icon={<FileText className="h-5 w-5" />} title={files.length ? 'No files match' : 'No documents yet'}
              sub={files.length ? 'Try another filter.' : uploadable.length ? 'Upload a file to a project, or attach files with your next quote request.' : 'Files appear here once you have a project.'}
              action={!staff && !d.projects.length ? <Link to="/portal/services" className={btnGhost}>Start a quote request</Link> : null} />} />
        )}
      </Panel>
    </>
  )
}

/* ========================================================= DELIVERABLES == */
export function DeliverablesPage() {
  const { user } = useOutletContext() || {}
  const staff = isStaffUser(user)
  const d = useEngagements()
  const byProject = useMemo(() => d.projects.map((p) => ({ p, ms: d.milestones.filter((m) => m.project?.id === p.id) })).filter((x) => x.ms.length), [d])
  const done = d.milestones.filter((m) => m.status === 'done').length
  return (
    <>
      <Header title="Delivery plan"
        sub="Milestones agreed on each project and what has been handed over so far." />
      <ErrorNote onRetry={() => d.reload()}>{d.error}</ErrorNote>
      <div className="mb-5 grid grid-cols-2 gap-3 sm:gap-4 lg:grid-cols-4">
        <Stat label="Delivered" value={d.loading ? '…' : done} tone="emerald" hint="Milestones marked done" />
        <Stat label="In progress" value={d.loading ? '…' : d.milestones.filter((m) => m.status === 'in_progress').length} tone="amber" />
        <Stat label="Planned" value={d.loading ? '…' : d.milestones.filter((m) => m.status === 'pending').length} />
        <Stat label="Blocked" value={d.loading ? '…' : d.milestones.filter((m) => m.status === 'blocked').length} tone="rose" />
      </div>
      {d.loading ? <Panel><Skeleton rows={3} /></Panel> : !byProject.length ? (
        <Panel><Empty icon={<Package className="h-5 w-5" />} title="No delivery plan yet"
          sub={staff ? 'Add milestones on a project page once its quote is accepted.' : 'Your milestones appear here once a quote is accepted and the team sets out the plan.'} /></Panel>
      ) : (
        <div className="space-y-5">
          {byProject.map(({ p, ms }) => (
            <Panel key={p.id} title={p.project_name} sub={`${ms.filter((m) => m.status === 'done').length} of ${ms.length} delivered${staff ? ` · ${p.client_name || p.user_email}` : ''}`}
              action={<Link to={engagementLink(p)} className="-my-2 inline-flex min-h-[40px] items-center text-[12.5px] font-bold text-blue-600 hover:underline">Open project</Link>}>
              <ol className="divide-y divide-slate-100">
                {ms.map((m, i) => (
                  <li key={m.id} className="flex items-start gap-3 px-5 py-3.5">
                    <span className={'mt-0.5 grid size-7 shrink-0 place-items-center rounded-full text-[12px] font-bold ' + (m.status === 'done' ? 'btn-on-solid bg-emerald-600 text-white' : 'bg-slate-100 text-slate-600')}>
                      {m.status === 'done' ? <CheckCircle2 className="h-4 w-4" /> : i + 1}
                    </span>
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2"><span className="text-[14px] font-semibold text-slate-900">{m.title}</span><Badge value={m.status} /></div>
                      {m.detail && <p className="mt-1 text-[13px] text-slate-600">{m.detail}</p>}
                      <p className="mt-1 text-[12px] text-slate-500">{m.status === 'done' && m.completed_at ? `Delivered ${fmtDate(m.completed_at)}` : m.due_date ? `Due ${fmtDate(m.due_date)}` : 'No date set'}</p>
                    </div>
                  </li>
                ))}
              </ol>
            </Panel>
          ))}
        </div>
      )}
    </>
  )
}

/* ============================================================ ANALYTICS == */
export function ProjectAnalyticsPage() {
  const { user } = useOutletContext() || {}
  const staff = isStaffUser(user)
  const d = useEngagements()
  const sum = (l) => l.reduce((n, x) => n + Number(x.total_paise || 0), 0)
  const accepted = d.quotes.filter((q) => q.status === 'accepted')
  const paid = d.invoices.filter((i) => i.status === 'paid')
  const due = d.invoices.filter((i) => i.status === 'sent')
  const stageCounts = Object.entries(d.projects.reduce((m, p) => ({ ...m, [p.status]: (m[p.status] || 0) + 1 }), {})).sort((a, b) => b[1] - a[1])
  const max = Math.max(1, ...stageCounts.map(([, n]) => n))
  const byService = Object.entries(d.projects.reduce((m, p) => ({ ...m, [p.service_name]: (m[p.service_name] || 0) + 1 }), {})).sort((a, b) => b[1] - a[1])
  /* invoiced per month, last 6 months, from issued invoices */
  const months = Array.from({ length: 6 }, (_, i) => { const dt = new Date(); dt.setDate(1); dt.setMonth(dt.getMonth() - (5 - i)); return dt })
  const perMonth = months.map((m) => ({
    label: m.toLocaleDateString(undefined, { month: 'short' }),
    paid: sum(paid.filter((x) => { const p = parseDate(x.paid_at); return p && p.getMonth() === m.getMonth() && p.getFullYear() === m.getFullYear() })),
    issued: sum(d.invoices.filter((x) => { const p = parseDate(x.issued_at); return x.status !== 'void' && p && p.getMonth() === m.getMonth() && p.getFullYear() === m.getFullYear() })),
  }))
  const mMax = Math.max(1, ...perMonth.map((m) => Math.max(m.paid, m.issued)))

  return (
    <>
      <Header title={staff ? 'Delivery & revenue' : 'Project analytics'}
        sub={staff ? 'Pipeline and money across every engagement, from the project records.' : 'Where your projects stand and what has been billed, from your project records.'}
        action={staff ? <Link to="/portal/insight" className={btnGhost}>Website visitor analytics</Link> : null} />
      <ErrorNote onRetry={() => d.reload()}>{d.error}</ErrorNote>
      <div className="mb-5 grid grid-cols-2 gap-3 sm:gap-4 lg:grid-cols-4">
        <Stat label="Projects" value={d.loading ? '…' : d.projects.length} hint={`${d.projects.filter((p) => ACTIVE_STAGES.includes(p.status)).length} in build or live`} />
        <Stat label="Contract value" value={d.loading ? '…' : rupees(sum(accepted), { round: true })} hint={`${accepted.length} accepted quote${accepted.length === 1 ? '' : 's'}`} />
        <Stat label="Paid" value={d.loading ? '…' : rupees(sum(paid), { round: true })} tone="emerald" hint={`${paid.length} invoice${paid.length === 1 ? '' : 's'}`} />
        <Stat label="Outstanding" value={d.loading ? '…' : rupees(sum(due), { round: true })} tone={due.length ? 'amber' : 'slate'} hint={`${due.length} due`} />
      </div>
      <div className="grid gap-5 xl:grid-cols-3">
        <Panel title="Billed per month" sub="Issued vs paid, last six months" className="xl:col-span-2">
          {d.loading ? <Skeleton rows={1} className="h-48" /> : !d.invoices.length ? (
            <Empty title="No invoices yet" sub="This chart fills in once invoices are issued." />
          ) : (
            <div className="p-5">
              <div className="flex h-48 items-end gap-2 sm:gap-4">
                {perMonth.map((m) => (
                  <div key={m.label} className="flex h-full min-w-0 flex-1 flex-col justify-end">
                    <div className="flex h-full items-end justify-center gap-1">
                      <div className="w-1/2 max-w-[22px] rounded-t bg-slate-400" style={{ height: `${(m.issued / mMax) * 100}%` }} title={`Issued ${rupees(m.issued, { round: true })}`} />
                      <div className="w-1/2 max-w-[22px] rounded-t bg-blue-600" style={{ height: `${(m.paid / mMax) * 100}%` }} title={`Paid ${rupees(m.paid, { round: true })}`} />
                    </div>
                    <div className="mt-2 text-center text-[11px] font-semibold text-slate-500">{m.label}</div>
                  </div>
                ))}
              </div>
              <div className="mt-4 flex gap-4 text-[12px] text-slate-600">
                <span className="inline-flex items-center gap-1.5"><span className="size-2.5 rounded-sm bg-slate-400" />Issued</span>
                <span className="inline-flex items-center gap-1.5"><span className="size-2.5 rounded-sm bg-blue-600" />Paid</span>
              </div>
            </div>
          )}
        </Panel>
        <Panel title="Projects by stage">
          {d.loading ? <Skeleton rows={3} className="h-8" /> : !stageCounts.length ? <Empty title="No projects yet" /> : (
            <ul className="space-y-3 p-5">
              {stageCounts.map(([s, n]) => (
                <li key={s}>
                  <div className="mb-1 flex justify-between text-[12.5px] text-slate-600"><span>{stageLabel(s)}</span><span className="font-semibold">{n}</span></div>
                  <div className="h-2 overflow-hidden rounded-full bg-slate-100"><div className="h-full rounded-full bg-blue-600" style={{ width: `${(n / max) * 100}%` }} /></div>
                </li>
              ))}
            </ul>
          )}
        </Panel>
        <Panel title="By service" className="xl:col-span-3">
          {d.loading ? <Skeleton rows={2} className="h-8" /> : !byService.length ? <Empty title="No projects yet" /> : (
            <ul className="grid gap-x-8 gap-y-3 p-5 sm:grid-cols-2 lg:grid-cols-3">
              {byService.map(([s, n]) => (
                <li key={s} className="flex items-center justify-between gap-3 border-b border-slate-100 pb-2 text-[13.5px]"><span className="truncate text-slate-700">{s}</span><span className="font-bold text-slate-900">{n}</span></li>
              ))}
            </ul>
          )}
        </Panel>
      </div>
    </>
  )
}

/* ============================================ message-backed request form == */
/* Meetings and support have no store of their own yet (see api-requests.md);
   both are sent as a message on the relevant thread, which the team already
   reads and answers, so the request is real and on the record. */
function RequestForm({ kind, fields, compose, submitLabel, onSent }) {
  const d = useEngagements()
  const [form, setForm] = useState({ thread: 'general' })
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')
  const set = (k, v) => setForm((f) => ({ ...f, [k]: v }))
  const submit = async (e) => {
    e.preventDefault()
    const missing = fields.find((f) => f.required && !String(form[f.key] || '').trim())
    if (missing) { setErr(`Please fill in “${missing.label}”.`); return }
    setBusy(true); setErr('')
    const r = await api('portal-messages.php', { method: 'POST', body: { thread: form.thread, body: compose(form) } })
    setBusy(false)
    if (r.ok) { onSent(form.thread); setForm({ thread: 'general' }) }
    else setErr(r.message || `Your ${kind} was not sent. Please try again.`)
  }
  return (
    <form onSubmit={submit} className="grid gap-4 p-5 sm:grid-cols-2" noValidate>
      <div className="sm:col-span-2">
        <label className={label} htmlFor={`${kind}-thread`}>About</label>
        <select id={`${kind}-thread`} className={field} value={form.thread} onChange={(e) => set('thread', e.target.value)}>
          <option value="general">My account in general</option>
          {d.projects.map((p) => <option key={p.id} value={`project:${p.id}`}>{p.project_name}</option>)}
        </select>
      </div>
      {fields.map((f) => (
        <div key={f.key} className={f.wide ? 'sm:col-span-2' : ''}>
          <label className={label} htmlFor={`${kind}-${f.key}`}>{f.label}{f.required ? ' *' : ''}</label>
          {f.type === 'select' ? (
            <select id={`${kind}-${f.key}`} className={field} value={form[f.key] || ''} onChange={(e) => set(f.key, e.target.value)}>
              <option value="">Choose…</option>
              {f.options.map((o) => <option key={o} value={o}>{o}</option>)}
            </select>
          ) : f.type === 'textarea' ? (
            <textarea id={`${kind}-${f.key}`} className={field} rows={4} maxLength={3000} value={form[f.key] || ''} onChange={(e) => set(f.key, e.target.value)} placeholder={f.placeholder} />
          ) : (
            <input id={`${kind}-${f.key}`} type={f.type || 'text'} className={field} value={form[f.key] || ''} onChange={(e) => set(f.key, e.target.value)} placeholder={f.placeholder} min={f.min} />
          )}
        </div>
      ))}
      {err && <p role="alert" className="text-[13px] font-semibold text-rose-700 sm:col-span-2">{err}</p>}
      <div className="sm:col-span-2"><button type="submit" className={btnPrimary} disabled={busy}>{busy ? 'Sending…' : submitLabel}</button></div>
    </form>
  )
}

function SentNotice({ thread, what }) {
  return (
    <Notice tone="emerald">
      Your {what} was sent to the team and is on the record in Messages.{' '}
      <Link className="font-bold underline" to={`/portal/messages?thread=${encodeURIComponent(thread)}`}>Open the conversation</Link>
    </Notice>
  )
}

/* ============================================================= MEETINGS == */
export function MeetingsPage() {
  const { user } = useOutletContext() || {}
  const staff = isStaffUser(user)
  const [sent, setSent] = useState(null)
  /* Tomorrow in the visitor's own calendar (toISOString is UTC, which in
     India before 05:30 made "tomorrow" today). */
  const minDate = (() => { const d = new Date(Date.now() + 86400000); return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}` })()
  return (
    <>
      <Header title="Meetings"
        sub={staff ? 'Users request calls from their portal. Each request arrives as a message on their thread.' : 'Ask for a call with the team. Pick a time that suits you and we confirm it in Messages.'} />
      {staff ? (
        <Panel>
          <Empty icon={<CalendarClock className="h-5 w-5" />} title="Meeting requests arrive in Messages"
            sub="There is no shared calendar in the portal yet. User call requests are posted to their conversation, marked “Meeting request”."
            action={<Link to="/portal/messages" className={btnPrimary}>Open user messages</Link>} />
        </Panel>
      ) : (
        <div className="grid gap-5 lg:grid-cols-3">
          <Panel title="Request a call" className="lg:col-span-2">
            {sent && <div className="px-5 pt-5"><SentNotice thread={sent} what="meeting request" /></div>}
            <RequestForm kind="meeting" submitLabel="Send meeting request" onSent={setSent}
              fields={[
                { key: 'type', label: 'Type of call', type: 'select', required: true, options: ['Quick sync (15 min)', 'Working session (30 min)', 'Review & decisions (45 min)', 'Kick-off'] },
                { key: 'date', label: 'Preferred date', type: 'date', required: true, min: minDate },
                { key: 'time', label: 'Preferred time (IST)', type: 'time', required: true },
                { key: 'alt', label: 'Another time that works', placeholder: 'e.g. Thursday after 4 pm' },
                { key: 'agenda', label: 'What would you like to cover?', type: 'textarea', wide: true, placeholder: 'A line or two is enough.' },
              ]}
              compose={(f) => `Meeting request: ${f.type}\nPreferred: ${f.date} at ${f.time} IST${f.alt ? `\nAlternative: ${f.alt}` : ''}${f.agenda ? `\nAgenda: ${f.agenda}` : ''}`} />
          </Panel>
          <Panel title="How it works">
            <ol className="space-y-3 p-5 text-[13.5px] leading-relaxed text-slate-600">
              <li><span className="font-bold text-slate-900">1.</span> Send a request with a time that suits you.</li>
              <li><span className="font-bold text-slate-900">2.</span> The team replies in Messages to confirm, usually within one working day, with the meeting link.</li>
              <li><span className="font-bold text-slate-900">3.</span> Notes and decisions from the call are posted back to the same conversation.</li>
            </ol>
          </Panel>
        </div>
      )}
    </>
  )
}

/* ============================================================== SUPPORT == */
export function SupportPage() {
  const { user } = useOutletContext() || {}
  const staff = isStaffUser(user)
  const [sent, setSent] = useState(null)
  const [wa, setWa] = useState(null)
  useEffect(() => { api('analytics.php?public=1').then((r) => setWa(r.ok && r.whatsapp?.enabled ? r.whatsapp : null)) }, [])
  return (
    <>
      <Header title="Support"
        sub={staff ? 'User support requests arrive as messages, marked “Support request”, on their project or account thread.' : 'Something not working, or a question about your project? Tell us here and it goes straight to the team.'} />
      {staff ? (
        <Panel>
          <Empty icon={<LifeBuoy className="h-5 w-5" />} title="Support requests arrive in Messages"
            sub="There is no separate ticket queue yet. Reply to the user on the same conversation."
            action={<Link to="/portal/messages" className={btnPrimary}>Open user messages</Link>} />
        </Panel>
      ) : (
        <div className="grid gap-5 lg:grid-cols-3">
          <Panel title="Ask for help" className="lg:col-span-2">
            {sent && <div className="px-5 pt-5"><SentNotice thread={sent} what="support request" /></div>}
            <RequestForm kind="support" submitLabel="Send to support" onSent={setSent}
              fields={[
                { key: 'topic', label: 'Topic', type: 'select', required: true, options: ['Something is broken', 'Question about my project', 'Billing or invoice', 'Account or sign-in', 'Something else'] },
                { key: 'urgency', label: 'How urgent?', type: 'select', required: true, options: ['Normal', 'High: blocks my work', 'Critical: live site or app is down'] },
                { key: 'subject', label: 'Subject', required: true, wide: true, placeholder: 'One line summary' },
                { key: 'details', label: 'Details', type: 'textarea', required: true, wide: true, placeholder: 'What happened, what you expected, and any link or page involved.' },
              ]}
              compose={(f) => `Support request [${f.urgency}] ${f.topic}\nSubject: ${f.subject}\n\n${f.details}`} />
          </Panel>
          <Panel title="Other ways to reach us">
            <div className="space-y-3 p-5 text-[13.5px] text-slate-600">
              <Link to="/portal/messages" className="flex min-h-[44px] items-center gap-2 rounded-xl border border-slate-200 px-3 font-semibold text-slate-800 hover:bg-slate-50"><MessageSquare className="h-4 w-4 text-blue-600" />Messages</Link>
              {wa?.number && (
                <a href={`https://wa.me/${wa.number}?text=${encodeURIComponent(wa.greeting || '')}`} target="_blank" rel="noreferrer" className="flex min-h-[44px] items-center gap-2 rounded-xl border border-slate-200 px-3 font-semibold text-slate-800 hover:bg-slate-50">
                  <span className="grid size-4 place-items-center rounded-full bg-emerald-500 text-[9px] font-bold text-white">W</span>WhatsApp +{wa.number}
                </a>
              )}
              <Link to="/portal/knowledge" className="flex min-h-[44px] items-center gap-2 rounded-xl border border-slate-200 px-3 font-semibold text-slate-800 hover:bg-slate-50"><BookOpen className="h-4 w-4 text-blue-600" />Help articles</Link>
            </div>
          </Panel>
        </div>
      )}
    </>
  )
}

/* ================================================================= TEAM == */
/* Team photos are stored relative to the api folder (uploads/about/…), so
   they go through apiAsset; a photo that fails falls back to initials. */
function TeamAvatar({ src, name }) {
  const [failed, setFailed] = useState(false)
  const url = src ? apiAsset(src) : ''
  if (!url || failed) return <span className="grid size-12 shrink-0 place-items-center rounded-full bg-blue-50 font-bold text-blue-700">{(name || '?').trim().slice(0, 1)}</span>
  return <img src={url} alt="" loading="lazy" onError={() => setFailed(true)} className="size-12 shrink-0 rounded-full object-cover ring-2 ring-slate-100" />
}

export function TeamPage() {
  const { teamMembers = [] } = useOutletContext() || {}
  const navigate = useNavigate()
  const [loaded, setLoaded] = useState(teamMembers.length > 0)
  useEffect(() => { if (teamMembers.length) setLoaded(true); else { const t = setTimeout(() => setLoaded(true), 2500); return () => clearTimeout(t) } return undefined }, [teamMembers.length])
  return (
    <>
      <Header title="The Spectranox team"
        sub="The people behind the studio. Message the team from any conversation and the right engineer picks it up."
        action={<button type="button" className={btnPrimary} onClick={() => navigate('/portal/messages')}><MessageSquare className="h-4 w-4" />Message the team</button>} />
      {!teamMembers.length ? (
        <Panel>{loaded
          ? <Empty icon={<Users className="h-5 w-5" />} title="Team profiles are not available right now" sub="You can still reach everyone through Messages." />
          : <Skeleton rows={2} className="h-20" />}</Panel>
      ) : (
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-3">
          {teamMembers.map((m) => (
            <div key={m.id} className="flex flex-col rounded-2xl border border-slate-200 bg-white p-5 shadow-[0_1px_2px_rgba(15,23,42,0.04)]">
              <div className="flex items-center gap-3">
                <TeamAvatar src={m.imageUrl} name={m.title} />
                <div className="min-w-0">
                  <div className="truncate text-[15px] font-bold text-slate-900">{m.title}</div>
                  <div className="truncate text-[12.5px] font-semibold text-blue-600">{m.subtitle || 'Spectranox'}</div>
                </div>
              </div>
              {m.body && <p className="mt-4 line-clamp-4 border-t border-slate-100 pt-3 text-[13px] leading-relaxed text-slate-600">{m.body}</p>}
            </div>
          ))}
        </div>
      )}
    </>
  )
}

/* ============================================================ KNOWLEDGE == */
const ARTICLES = [
  { cat: 'Getting started', t: 'How a project runs in this portal', b: 'You request a service and describe what you need. The team replies with a quote (scope, price, timeline). Once you accept it, the team sets out milestones and issues invoices against them. Every step is logged on the project page under Project history, which you and the team both see.' },
  { cat: 'Getting started', t: 'Requesting a quote', b: 'Go to Services, pick the closest service and choose Consult. Give the project a name, describe it in your own words and attach up to five files (briefs, mockups, screenshots). The request appears under Projects as “Quote requested”.' },
  { cat: 'Quotes', t: 'Reviewing and accepting a quote', b: 'When a quote is ready it appears at the top of the project page and in Approvals. Each line item is listed with tax and total. Accept it to move the project into setup, or decline it with a reason and the team can send a revised version.' },
  { cat: 'Quotes', t: 'Why a quote shows as “superseded”', b: 'If the team sends a new version of a quote, the earlier one is kept for the record and marked superseded. Only the latest version can be accepted.' },
  { cat: 'Billing', t: 'Paying an invoice', b: 'Invoices are listed under Billing and on each project. Pay by the bank transfer or UPI details the team gives you, then open the invoice on the project page and enter the transaction reference. The team confirms the payment and the invoice is marked paid. A user can report a payment but cannot mark an invoice paid.' },
  { cat: 'Billing', t: 'What “Overdue” and “Payment reported” mean', b: 'Overdue means an invoice is past its due date and no payment reference has been entered. Payment reported means you entered a reference and the team has not yet confirmed it landed.' },
  { cat: 'Delivery', t: 'Milestones and deliverables', b: 'After a quote is accepted the team adds milestones to the project. Each one shows as planned, in progress, done or blocked. Deliverables lists every milestone across your projects.' },
  { cat: 'Delivery', t: 'Asking for a change', b: 'Once a project is in build, open Change requests and choose “Raise a change”. Describe what you need. The team reviews it and replies with any cost or timeline impact before anything is changed.' },
  { cat: 'Communication', t: 'Messages', b: 'Each project has its own conversation, plus a General one for your account. Everything sent there stays on the record for both sides. Meeting requests and support requests are posted to the same conversations.' },
  { cat: 'Account', t: 'Changing your name or profile picture', b: 'Open Settings, change your name or picture and choose Save changes. Your email address and verified phone number cannot be changed from the portal; message the team if they need updating.' },
  { cat: 'Account', t: 'Forgotten password', b: 'On the sign-in page choose “Forgot password”, enter your email and follow the link we send. The link works once and expires after a short time.' },
]

export function KnowledgePage() {
  const [q, setQ] = useState('')
  const [open, setOpen] = useState(null)
  const term = q.trim().toLowerCase()
  const rows = ARTICLES.filter((a) => !term || `${a.cat} ${a.t} ${a.b}`.toLowerCase().includes(term))
  const cats = [...new Set(rows.map((a) => a.cat))]
  return (
    <>
      <Header title="Help articles" sub="Short answers about how projects, quotes, invoices and messages work in this portal."
        action={<SearchBox value={q} onChange={setQ} placeholder="Search help" />} />
      {!rows.length ? (
        <Panel><Empty icon={<BookOpen className="h-5 w-5" />} title="No article matches that" sub="Ask the team directly and we will answer." action={<Link to="/portal/support" className={btnPrimary}>Ask support</Link>} /></Panel>
      ) : (
        <div className="grid gap-5 lg:grid-cols-2">
          {cats.map((c) => (
            <Panel key={c} title={c}>
              <ul className="divide-y divide-slate-100">
                {rows.filter((a) => a.cat === c).map((a) => {
                  const on = open === a.t || !!term
                  return (
                    <li key={a.t}>
                      <button type="button" onClick={() => setOpen(on && !term ? null : a.t)} aria-expanded={on}
                        className="flex min-h-[48px] w-full items-center justify-between gap-3 px-5 py-3 text-left text-[14px] font-semibold text-slate-900 hover:bg-slate-50">
                        {a.t}<ChevronDown className={`h-4 w-4 shrink-0 text-slate-400 transition ${on ? 'rotate-180' : ''}`} />
                      </button>
                      {on && <p className="px-5 pb-4 text-[13.5px] leading-relaxed text-slate-600">{a.b}</p>}
                    </li>
                  )
                })}
              </ul>
            </Panel>
          ))}
        </div>
      )}
      <p className="mt-5 text-[13px] text-slate-500">Still stuck? <Link to="/portal/support" className="font-bold text-blue-600 hover:underline">Ask support</Link>.</p>
    </>
  )
}
