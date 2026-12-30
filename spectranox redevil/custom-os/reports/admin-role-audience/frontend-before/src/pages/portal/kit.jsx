import { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { createPortal } from 'react-dom'
import { can } from './access.js'

/* =========================================================================
   PORTAL KIT (2026-12-11)

   Shared pieces for the rebuilt workspace screens: one fetch helper that
   always sends the session header, the engagement aggregate every workspace
   page reads from, and the handful of layout atoms that keep those pages
   looking like one product (header, panel, stat, empty/error/loading states,
   a table that turns into cards on a phone).
   ========================================================================= */

export const API_BASE = import.meta.env.VITE_API_BASE || '/api'

export function authHeaders() {
  const t = (typeof localStorage !== 'undefined' && localStorage.getItem('session_id')) || ''
  return t ? { 'X-Session-Id': t } : {}
}

/** fetch + JSON with the session header. Never throws: returns {ok, status, ...body}. */
export async function api(path, { method = 'GET', body, form, headers = {} } = {}) {
  try {
    const opts = { method, headers: { ...authHeaders(), ...headers } }
    if (form) opts.body = form
    else if (body !== undefined) {
      opts.headers['Content-Type'] = 'application/json'
      opts.body = JSON.stringify(body)
    }
    const res = await fetch(`${API_BASE}/${path.replace(/^\//, '')}`, opts)
    const data = await res.json().catch(() => ({}))
    return { ...data, ok: res.ok && data.success !== false && data.ok !== false, status: res.status }
  } catch {
    return { ok: false, status: 0, success: false, message: 'Could not reach the server.' }
  }
}

/** api() for code with try/catch: a refusal is thrown with the server's words. */
export async function must(path, opts) {
  const d = await api(path, opts)
  if (!d.ok) throw new Error(d.message || 'That did not work. Please try again.')
  return d
}

/* On the project side: sees everyone's projects, not only their own. */
export const isStaffUser = (u) => can(u, 'projects')

/* ------------------------------------------------------------ formatting -- */
export const rupees = (paise, { round = false } = {}) =>
  new Intl.NumberFormat('en-IN', {
    style: 'currency', currency: 'INR',
    maximumFractionDigits: round ? 0 : 2, minimumFractionDigits: round ? 0 : 2,
  }).format((Number(paise) || 0) / 100)

export function parseDate(v) {
  if (!v) return null
  const d = new Date(String(v).replace(' ', 'T'))
  return Number.isNaN(d.getTime()) ? null : d
}
export const fmtDate = (v) => {
  const d = parseDate(v)
  return d ? d.toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' }) : '—'
}
export const fmtDateTime = (v) => {
  const d = parseDate(v)
  return d ? d.toLocaleString(undefined, { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' }) : ''
}
export function timeAgo(v) {
  const d = parseDate(v)
  if (!d) return ''
  const s = Math.round((Date.now() - d.getTime()) / 1000)
  if (s < 60) return 'just now'
  if (s < 3600) return `${Math.floor(s / 60)} min ago`
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`
  if (s < 86400 * 7) return `${Math.floor(s / 86400)} d ago`
  return fmtDate(v)
}

/* Project stages, mirrored from api/_lifecycle.php LC_STAGES. */
export const STAGES = {
  pending: 'Quote requested', quoted: 'Quote sent', quote_declined: 'Quote declined',
  accepted: 'Quote accepted', payment_submitted: 'Payment submitted', payment_verified: 'Payment verified',
  agreement_submitted: 'Agreement signed', on_track: 'In build', at_risk: 'At risk', live: 'Live',
  completed: 'Delivered', maintenance: 'In maintenance', cancelled: 'Cancelled',
}
export const ACTIVE_STAGES = ['on_track', 'at_risk', 'live', 'maintenance']
export const SETUP_STAGES = ['quoted', 'accepted', 'payment_submitted', 'payment_verified', 'agreement_submitted']
export const CLOSED_STAGES = ['completed', 'cancelled', 'quote_declined']
export const stageLabel = (s) => STAGES[s] || String(s || '').replace(/_/g, ' ')

/* Project files stored on the project row (brief attachments, payment proof,
   agreements). file_path is either a JSON array or a single path. */
export function projectFiles(p) {
  /* Client documents live in a private folder and are opened through signed
     links (api/file.php, valid 2 h) that the API returns next to each path:
     file_path_urls[i], payment_screenshot_url, admin_agreement_file_url,
     signed_agreement_url. The stored path is only used for the file name. */
  const out = []
  let brief = []
  if (p.file_path) {
    try { brief = String(p.file_path).trim().startsWith('[') ? JSON.parse(p.file_path) : [p.file_path] } catch { brief = [p.file_path] }
  }
  const briefUrls = Array.isArray(p.file_path_urls) ? p.file_path_urls : []
  brief.filter(Boolean).forEach((f, i) => out.push({ path: f, url: briefUrls[i] || null, kind: 'Brief attachment', by: 'User', at: p.created_at }))
  if (p.payment_screenshot) out.push({ path: p.payment_screenshot, url: p.payment_screenshot_url || null, kind: 'Payment proof', by: 'User' })
  if (p.admin_agreement_file) out.push({ path: p.admin_agreement_file, url: p.admin_agreement_file_url || null, kind: 'Agreement (from Spectranox)', by: 'Spectranox' })
  if (p.signed_agreement) out.push({ path: p.signed_agreement, url: p.signed_agreement_url || null, kind: 'Signed agreement', by: 'User' })
  return out.map((f) => ({ ...f, name: fileDisplayName(f.path), project: p }))
}
export function fileDisplayName(path) {
  const base = String(path || '').split('/').pop() || ''
  /* uploads are stored as <time>_<n>_<original> or <kind>_<time>_<original> */
  const m = base.match(/^\d{6,}_(?:\d+_)?(.+)$/) || base.match(/^(?:payment|agreement)_\d{6,}_?(.+)$/)
  return decodeURIComponent((m ? m[1] : base) || base)
}
/* Pass the signed `url` from the API when there is one. A bare stored path
   only still works for public files. */
export const fileUrl = (path) => {
  const v = String(path || '').replace(/^\.?\//, '')
  if (!v) return '#'
  if (/^https?:/i.test(v)) return v
  return v.startsWith('api/') ? `/${v}` : `${API_BASE}/${v}`
}

/* ------------------------------------------------- engagement aggregate --- */
/* One call (api/project-lifecycle.php?overview=1) returns every project the
   caller may see, with their quotes, milestones, changes, invoices, files and
   the latest events. Each child row is tagged with its project object here so
   pages can show and link it. A module cache keeps page-to-page navigation
   from refetching everything. */
let cache = null
let cacheAt = 0
let inflight = null

async function loadEngagements() {
  const d = await api('project-lifecycle.php?overview=1')
  if (!d.ok) return { error: d.message || 'Could not load your projects.', projects: [] }
  const projects = d.projects || []
  const byId = new Map(projects.map((p) => [String(p.id), p]))
  const tag = (list) => (list || []).map((x) => ({ ...x, project: byId.get(String(x.project_id)) || { id: x.project_id, project_name: x.project_name || 'Project' } }))
  const byNewest = (a, b) => (parseDate(b.created_at)?.getTime() || 0) - (parseDate(a.created_at)?.getTime() || 0)
  return {
    projects,
    isStaff: !!d.is_staff,
    quotes: tag(d.quotes).sort(byNewest),
    milestones: tag(d.milestones),
    changes: tag(d.changes).sort(byNewest),
    invoices: tag(d.invoices).sort(byNewest),
    events: tag(d.events).sort(byNewest),
    files: tag(d.files).sort(byNewest),
  }
}

export function invalidateEngagements() { cache = null; cacheAt = 0 }

export function useEngagements() {
  const [state, setState] = useState(() => (cache ? { ...cache, loading: false } : { loading: true, projects: [], quotes: [], milestones: [], changes: [], invoices: [], events: [], files: [] }))
  const reload = useCallback(async (force = true) => {
    if (!force && cache && Date.now() - cacheAt < 30000) { setState({ ...cache, loading: false }); return }
    setState((s) => ({ ...s, loading: !cache }))
    if (!inflight || force) inflight = loadEngagements()
    const data = await inflight
    inflight = null
    if (!data.error) { cache = data; cacheAt = Date.now() }
    setState({ quotes: [], milestones: [], changes: [], invoices: [], events: [], files: [], ...data, loading: false })
  }, [])
  useEffect(() => { reload(false) }, [reload])
  /* Signed file links expire after 2 hours: a tab left open that long
     refetches when it is focused again. */
  useEffect(() => {
    const onFocus = () => { if (cacheAt && Date.now() - cacheAt > 60 * 60 * 1000) reload(true) }
    window.addEventListener('focus', onFocus)
    return () => window.removeEventListener('focus', onFocus)
  }, [reload])
  return { ...state, reload }
}

/* ------------------------------------------------------------------ atoms -- */
export const btn = 'inline-flex min-h-[40px] items-center justify-center gap-2 rounded-xl px-4 py-2 text-[13px] font-bold transition disabled:cursor-not-allowed disabled:opacity-50'
export const btnPrimary = `${btn} btn-on-solid bg-blue-600 text-white hover:bg-blue-700`
export const btnGhost = `${btn} border border-slate-200 bg-white text-slate-800 hover:bg-slate-50`
export const btnDanger = `${btn} border border-rose-200 bg-rose-50 text-rose-700 hover:bg-rose-100`
export const field = 'w-full rounded-xl border border-slate-200 bg-white px-3.5 py-2.5 text-[14px] text-slate-900 outline-none transition focus:border-blue-600 focus:ring-2 focus:ring-blue-600/15'
export const label = 'mb-1.5 block font-sans text-[11px] font-bold uppercase tracking-[0.12em] text-slate-500'

export function Header({ title, sub, action }) {
  return (
    <div className="mb-6 flex flex-wrap items-end justify-between gap-4 lg:mb-8">
      <div className="min-w-0">
        <h1 className="text-[clamp(1.75rem,2.8vw,2.35rem)] font-bold leading-[1.1] tracking-[-0.02em] text-slate-900">{title}</h1>
        {sub && <p className="mt-2 max-w-2xl text-[15px] leading-relaxed text-slate-600">{sub}</p>}
      </div>
      {action && <div className="flex flex-wrap items-center gap-2">{action}</div>}
    </div>
  )
}

export function Panel({ title, sub, action, children, className = '', bodyClass = '' }) {
  return (
    <section className={`min-w-0 rounded-2xl border border-slate-200 bg-white shadow-[0_1px_2px_rgba(15,23,42,0.04),0_8px_24px_-16px_rgba(15,23,42,0.12)] ${className}`}>
      {(title || action) && (
        <header className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-100 px-5 py-4">
          <div className="min-w-0">
            <h2 className="font-sans text-[15px] font-bold text-slate-900">{title}</h2>
            {sub && <p className="mt-0.5 text-[12.5px] text-slate-500">{sub}</p>}
          </div>
          {action}
        </header>
      )}
      <div className={bodyClass}>{children}</div>
    </section>
  )
}

export function Stat({ label: l, value, hint, tone = 'slate' }) {
  const tones = { slate: 'text-slate-900', blue: 'text-blue-700', amber: 'text-amber-700', emerald: 'text-emerald-700', rose: 'text-rose-700' }
  return (
    <div className="min-w-0 rounded-2xl border border-slate-200 bg-white p-4 shadow-[0_1px_2px_rgba(15,23,42,0.04)] sm:p-5">
      <div className="truncate font-sans text-[10.5px] font-bold uppercase tracking-[0.16em] text-slate-500">{l}</div>
      <div className={`mt-2 truncate font-sans text-[clamp(1.3rem,2.4vw,1.75rem)] font-bold tracking-tight ${tones[tone] || tones.slate}`}>{value}</div>
      {hint && <div className="mt-1 truncate text-[12px] text-slate-500">{hint}</div>}
    </div>
  )
}

const PILL = {
  slate: 'bg-slate-100 text-slate-600 ring-slate-500/20', blue: 'bg-blue-50 text-blue-700 ring-blue-600/20',
  amber: 'bg-amber-50 text-amber-800 ring-amber-600/20', emerald: 'bg-emerald-50 text-emerald-700 ring-emerald-600/20',
  rose: 'bg-rose-50 text-rose-700 ring-rose-600/20', violet: 'bg-violet-50 text-violet-700 ring-violet-600/20',
}
const STATUS_TONE = {
  draft: 'slate', sent: 'blue', accepted: 'emerald', declined: 'rose', superseded: 'slate', paid: 'emerald',
  overdue: 'rose', void: 'slate', pending: 'slate', in_progress: 'amber', done: 'emerald', blocked: 'rose',
  submitted: 'blue', under_review: 'amber', quoted: 'violet', approved: 'emerald', rejected: 'rose',
  implemented: 'emerald', reported: 'amber', on_track: 'emerald', at_risk: 'rose', live: 'emerald',
  completed: 'emerald', maintenance: 'blue', cancelled: 'slate', quote_declined: 'rose', payment_submitted: 'amber',
  payment_verified: 'blue', agreement_submitted: 'blue', new: 'blue', contacted: 'amber', closed: 'emerald',
}
export function Badge({ tone, value, children }) {
  const t = tone || STATUS_TONE[value] || 'slate'
  return (
    <span className={`inline-flex shrink-0 items-center rounded-full px-2.5 py-0.5 text-[11px] font-bold uppercase tracking-wide ring-1 ${PILL[t] || PILL.slate}`}>
      {children || String(value || '').replace(/_/g, ' ').replace(/^./, (x) => x.toUpperCase())}
    </span>
  )
}

export function Empty({ icon, title, sub, action }) {
  return (
    <div className="px-6 py-14 text-center">
      {icon && <span className="mx-auto grid size-12 place-items-center rounded-2xl bg-blue-50 text-blue-600 ring-1 ring-blue-600/10">{icon}</span>}
      <p className="mt-4 font-sans text-[15px] font-bold text-slate-900">{title}</p>
      {sub && <p className="mx-auto mt-1.5 max-w-md text-[13.5px] leading-relaxed text-slate-500">{sub}</p>}
      {action && <div className="mt-5 flex flex-wrap justify-center gap-2">{action}</div>}
    </div>
  )
}

export function ErrorNote({ children, onRetry }) {
  if (!children) return null
  return (
    <div role="alert" className="mb-5 flex flex-wrap items-center justify-between gap-3 rounded-xl border border-rose-200 bg-rose-50 px-4 py-3 text-[13px] font-semibold text-rose-800">
      <span className="min-w-0">{children}</span>
      {onRetry && <button type="button" onClick={onRetry} className="min-h-[36px] rounded-lg border border-rose-200 bg-white px-3 text-[12px] font-bold text-rose-700 hover:bg-rose-100">Try again</button>}
    </div>
  )
}

export function Notice({ tone = 'blue', children }) {
  const t = { blue: 'border-blue-200 bg-blue-50 text-blue-900', amber: 'border-amber-200 bg-amber-50 text-amber-900', emerald: 'border-emerald-200 bg-emerald-50 text-emerald-900' }
  return <div className={`rounded-xl border px-4 py-3 text-[13px] leading-relaxed ${t[tone]}`}>{children}</div>
}

export function Skeleton({ rows = 3, className = 'h-16' }) {
  return (
    <div className="space-y-2 p-4" aria-busy="true" aria-label="Loading">
      {Array.from({ length: rows }).map((_, i) => <div key={i} className={`animate-pulse rounded-xl bg-slate-100 ${className}`} />)}
    </div>
  )
}

/* Filter chips with counts. */
export function Chips({ items, value, onChange }) {
  return (
    <div className="flex flex-wrap gap-2">
      {items.map((it) => (
        <button key={it.key} type="button" onClick={() => onChange(it.key)} aria-pressed={value === it.key}
          className={'inline-flex min-h-[40px] items-center rounded-full px-3.5 text-[12.5px] font-bold transition ' +
            (value === it.key ? 'btn-on-solid bg-blue-600 text-white' : 'border border-slate-200 bg-white text-slate-600 hover:bg-slate-50')}>
          {it.label}
          {it.count != null && <span className={value === it.key ? 'ml-1.5 text-white/90' : 'ml-1.5 text-slate-400'}>{it.count}</span>}
        </button>
      ))}
    </div>
  )
}

export function SearchBox({ value, onChange, placeholder = 'Search', className = '' }) {
  return (
    <label className={`relative block w-full sm:w-72 ${className}`}>
      <span className="sr-only">{placeholder}</span>
      <svg viewBox="0 0 24 24" className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" fill="none" stroke="currentColor" strokeWidth="1.8"><circle cx="11" cy="11" r="7" /><path d="M21 21l-4-4" /></svg>
      <input type="search" value={value} onChange={(e) => onChange(e.target.value)} placeholder={placeholder}
        className="min-h-[40px] w-full rounded-xl border border-slate-200 bg-white py-2 pl-9 pr-3 text-[13.5px] text-slate-800 outline-none focus:border-blue-600 focus:ring-2 focus:ring-blue-600/15" />
    </label>
  )
}

/* A list that is a table from lg up and a stack of cards below it.
   columns: [{key, label, className, render(row)}]; primary: column key shown as card title. */
export function DataList({ columns, rows, rowKey = (r) => r.id, onRowLink, empty }) {
  if (!rows.length) return empty || null
  return (
    <>
      <div className="hidden lg:block">
        <table className="w-full table-fixed text-left text-[13.5px]">
          <thead>
            <tr className="border-b border-slate-100 bg-slate-50/70">
              {columns.map((c) => (
                <th key={c.key} scope="col" className={`px-4 py-3 font-sans text-[10.5px] font-bold uppercase tracking-[0.14em] text-slate-500 ${c.className || ''}`}>{c.label}</th>
              ))}
              {onRowLink && <th scope="col" className="w-[104px] px-4 py-3"><span className="sr-only">Open</span></th>}
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {rows.map((r) => (
              <tr key={rowKey(r)} className="align-middle transition hover:bg-slate-50/70">
                {columns.map((c) => (
                  <td key={c.key} className={`px-4 py-3.5 text-slate-700 ${c.className || ''}`}>
                    <div className={c.wrap ? 'min-w-0' : 'min-w-0 truncate'}>{c.render ? c.render(r) : r[c.key]}</div>
                  </td>
                ))}
                {onRowLink && (
                  <td className="px-4 py-3.5 text-right">
                    <Link to={onRowLink(r)} className="inline-flex min-h-[40px] items-center whitespace-nowrap rounded-lg px-2 text-[13px] font-bold text-blue-600 hover:underline">Open →</Link>
                  </td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <ul className="divide-y divide-slate-100 lg:hidden">
        {rows.map((r) => (
          <li key={rowKey(r)} className="px-4 py-4">
            {columns.map((c, i) => (
              i === 0
                ? <div key={c.key} className="min-w-0 font-semibold text-slate-900">{c.render ? c.render(r) : r[c.key]}</div>
                : (
                  <div key={c.key} className="mt-1.5 flex min-w-0 items-center justify-between gap-3 text-[13px]">
                    {c.label && <span className="shrink-0 font-sans text-[10.5px] font-bold uppercase tracking-[0.12em] text-slate-400">{c.label}</span>}
                    <span className={`min-w-0 text-right text-slate-700 ${c.label ? '' : 'w-full'}`}>{c.render ? c.render(r) : r[c.key]}</span>
                  </div>
                )
            ))}
            {onRowLink && <Link to={onRowLink(r)} className="mt-3 inline-flex min-h-[40px] items-center text-[13px] font-bold text-blue-600">Open →</Link>}
          </li>
        ))}
      </ul>
    </>
  )
}

/* Confirm dialog for destructive actions (replaces window.confirm, which a
   phone renders as an unstyled native sheet and some webviews suppress). */
export function ConfirmDialog({ open, title, body, confirmLabel = 'Delete', tone = 'danger', busy, onConfirm, onCancel }) {
  useEffect(() => {
    if (!open) return undefined
    const k = (e) => { if (e.key === 'Escape' && !busy) onCancel() }
    window.addEventListener('keydown', k)
    return () => window.removeEventListener('keydown', k)
  }, [open, busy, onCancel])
  if (!open) return null
  /* Portalled to <body>: the portal's <main> is its own stacking context, so a
     dialog rendered inside it sat underneath the sidebar. */
  return createPortal(
    <div className="fixed inset-0 z-[9999] flex items-end justify-center p-4 sm:items-center" role="dialog" aria-modal="true" aria-labelledby="confirm-title">
      <button type="button" aria-label="Cancel" className="absolute inset-0 bg-black/65" onClick={() => !busy && onCancel()} />
      <div className="relative w-full max-w-md rounded-2xl border border-slate-200 bg-white p-6 shadow-2xl">
        <h3 id="confirm-title" className="font-sans text-[17px] font-bold text-slate-900">{title}</h3>
        {body && <p className="mt-2 text-[13.5px] leading-relaxed text-slate-600">{body}</p>}
        <div className="mt-6 flex flex-wrap justify-end gap-2">
          <button type="button" className={btnGhost} disabled={busy} onClick={onCancel}>Cancel</button>
          <button type="button" disabled={busy} onClick={onConfirm}
            className={tone === 'danger' ? `${btn} btn-on-solid bg-rose-600 text-white hover:bg-rose-700` : btnPrimary}>
            {busy ? 'Working…' : confirmLabel}
          </button>
        </div>
      </div>
    </div>,
    document.body
  )
}

/* Hook for a confirm dialog: const [ask, dialog] = useConfirm(); await ask({...}) */
export function useConfirm() {
  const [st, setSt] = useState(null)
  const ask = useCallback((opts) => new Promise((resolve) => setSt({ ...opts, resolve })), [])
  const dialog = (
    <ConfirmDialog open={!!st} title={st?.title} body={st?.body} confirmLabel={st?.confirmLabel} tone={st?.tone}
      onCancel={() => { st?.resolve(false); setSt(null) }}
      onConfirm={() => { st?.resolve(true); setSt(null) }} />
  )
  return [ask, dialog]
}

export function AccessDenied({ what = 'this page' }) {
  return (
    <div className="rounded-2xl border border-slate-200 bg-white p-10 text-center">
      <p className="font-sans text-[15px] font-bold text-slate-900">You don&apos;t have access to {what}.</p>
      <p className="mt-2 text-[13.5px] text-slate-500">It is only available to the Spectranox team.</p>
      <Link to="/portal" className={`${btnGhost} mt-5`}>Back to dashboard</Link>
    </div>
  )
}
