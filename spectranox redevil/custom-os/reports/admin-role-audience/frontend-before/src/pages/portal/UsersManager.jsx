import { useCallback, useEffect, useMemo, useState } from 'react'
import { createPortal } from 'react-dom'
import { Link } from 'react-router-dom'
import { AREAS } from './access.js'

/* =========================================================================
   USERS (privilege "users") — 2026-12-11, privileges 2026-12-23

   Over /api/manage-users.php: search and filter every account, open one to
   see its projects, sign-ins and activity, edit details and an internal
   note, sign it out everywhere, disable or re-enable it, add new users
   (and, for a super admin, team members, roles and privileges).
   ========================================================================= */

const API_BASE = import.meta.env.VITE_API_BASE || '/api'
const authHeaders = (json = false) => {
  const t = localStorage.getItem('session_id') || ''
  return { ...(t ? { 'X-Session-Id': t } : {}), ...(json ? { 'Content-Type': 'application/json' } : {}) }
}
const api = async (path, opts = {}) => {
  const res = await fetch(`${API_BASE}/${path}`, opts)
  let d = null
  try { d = await res.json() } catch { /* not JSON */ }
  if (!d) d = { success: false, message: `The server answered ${res.status}.` }
  return d
}
const post = (body) => api('manage-users.php', { method: 'POST', headers: authHeaders(true), body: JSON.stringify(body) })

const ROLE_LABEL = { client: 'User', admin: 'Admin', super_admin: 'Super admin' }
const ROLE_STYLE = {
  client: 'bg-slate-100 text-slate-700 ring-slate-200',
  admin: 'bg-blue-50 text-blue-700 ring-blue-200',
  super_admin: 'bg-violet-50 text-violet-700 ring-violet-200',
}

const fmt = (v, time = false) => {
  if (!v) return '—'
  const d = new Date(String(v).replace(' ', 'T'))
  if (Number.isNaN(d.getTime())) return '—'
  return d.toLocaleString(undefined, time ? { day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit' } : { day: 'numeric', month: 'short', year: 'numeric' })
}
const ago = (v) => {
  if (!v) return 'Never'
  const d = new Date(String(v).replace(' ', 'T'))
  const s = Math.max(0, Math.round((Date.now() - d.getTime()) / 1000))
  if (Number.isNaN(s)) return '—'
  if (s < 90) return 'Just now'
  if (s < 3600) return `${Math.floor(s / 60)} min ago`
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`
  return `${Math.floor(s / 86400)} d ago`
}
const initials = (n = '') => n.trim().split(/\s+/).slice(0, 2).map((p) => p[0]?.toUpperCase() || '').join('') || '?'

function Card({ children, className = '' }) {
  return <div className={`rounded-2xl border border-slate-200 bg-white shadow-[0_1px_2px_rgba(15,23,42,0.04)] ${className}`}>{children}</div>
}
function Stat({ label, value, tone = 'text-slate-900' }) {
  return (
    <Card className="p-4 sm:p-5">
      <div className="text-[10px] font-bold uppercase tracking-[0.16em] text-slate-500">{label}</div>
      <div className={`mt-1.5 text-[24px] font-bold tracking-tight sm:text-[26px] ${tone}`}>{value ?? '—'}</div>
    </Card>
  )
}
function RoleBadge({ role, u }) {
  if (role === 'client' && u?.privileges?.length) return <span className="inline-flex items-center rounded-full bg-emerald-50 px-2 py-0.5 text-[11px] font-semibold text-emerald-700 ring-1 ring-inset ring-emerald-200">User +{u.privileges.length}</span>
  return <span className={`inline-flex items-center rounded-full px-2 py-0.5 text-[11px] font-semibold ring-1 ring-inset ${ROLE_STYLE[role] || ROLE_STYLE.client}`}>{ROLE_LABEL[role] || role}</span>
}
function StatusDot({ u }) {
  if (u.disabled_at) return <span className="inline-flex items-center gap-1.5 text-[12px] font-medium text-rose-700"><i className="size-2 rounded-full bg-rose-500" />Disabled</span>
  const online = u.signed_in && u.last_seen && Date.now() - new Date(String(u.last_seen).replace(' ', 'T')).getTime() < 15 * 60 * 1000
  if (online) return <span className="inline-flex items-center gap-1.5 text-[12px] font-medium text-emerald-700"><i className="size-2 rounded-full bg-emerald-500" />Online</span>
  return <span className="inline-flex items-center gap-1.5 text-[12px] text-slate-500"><i className="size-2 rounded-full bg-slate-300" />{u.signed_in ? 'Signed in' : 'Signed out'}</span>
}
function Avatar({ u, size = 36 }) {
  const src = u.profile_pic ? (/^https?:/.test(u.profile_pic) ? u.profile_pic : `${API_BASE}/${String(u.profile_pic).replace(/^\/?(api\/)?/, '')}`) : ''
  const [bad, setBad] = useState(false)
  return src && !bad ? (
    <img src={src} alt="" onError={() => setBad(true)} className="shrink-0 rounded-full object-cover" style={{ width: size, height: size }} />
  ) : (
    <span className="grid shrink-0 place-items-center rounded-full bg-gradient-to-br from-blue-600 to-violet-600 text-[12px] font-bold text-white btn-on-solid" style={{ width: size, height: size }}>{initials(u.name)}</span>
  )
}

function Modal({ title, onClose, children, wide = false }) {
  useEffect(() => {
    const k = (e) => e.key === 'Escape' && onClose()
    window.addEventListener('keydown', k)
    return () => window.removeEventListener('keydown', k)
  }, [onClose])
  return createPortal(
    <div className="fixed inset-0 z-[90] flex items-end justify-center bg-black/65 p-0 sm:items-center sm:p-4" onClick={onClose} role="presentation">
      <div className={`max-h-[92vh] w-full overflow-y-auto rounded-t-2xl bg-white shadow-2xl sm:rounded-2xl ${wide ? 'sm:max-w-[560px]' : 'sm:max-w-[440px]'}`} onClick={(e) => e.stopPropagation()} role="dialog" aria-modal="true" aria-label={title}>
        <div className="sticky top-0 flex items-center justify-between gap-3 border-b border-slate-100 bg-white px-5 py-4">
          <h3 className="text-[15px] font-bold text-slate-900">{title}</h3>
          <button type="button" onClick={onClose} className="grid size-10 place-items-center rounded-full text-slate-500 hover:bg-slate-100" aria-label="Close">
            <svg viewBox="0 0 24 24" className="size-5" fill="none" stroke="currentColor" strokeWidth="2"><path d="M6 6l12 12M18 6 6 18" strokeLinecap="round" /></svg>
          </button>
        </div>
        <div className="px-5 py-4">{children}</div>
      </div>
    </div>,
    document.body,
  )
}

const input = 'h-10 w-full rounded-xl border border-slate-200 bg-white px-3 text-[13.5px] text-slate-900 outline-none focus:border-blue-500 focus:ring-2 focus:ring-blue-500/15'
const btn = 'inline-flex h-10 items-center justify-center gap-2 rounded-xl px-4 text-[13px] font-semibold transition disabled:opacity-50'

/* ------------------------------------------------------------ create */

function CreateUser({ isSuper, onClose, onCreated }) {
  const [f, setF] = useState({ name: '', email: '', phone: '', role: 'client' })
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')
  const [done, setDone] = useState(null)
  const [copied, setCopied] = useState(false)

  const submit = async (e) => {
    e.preventDefault()
    setErr('')
    if (f.name.trim().length < 2) return setErr('Please enter the person\'s name.')
    if (!/^\S+@\S+\.\S+$/.test(f.email.trim())) return setErr('Please enter a valid email address.')
    setBusy(true)
    const d = await post({ action: 'create', ...f })
    setBusy(false)
    if (!d.success) return setErr(d.message || 'Could not create the account.')
    setDone(d)
    onCreated()
  }

  if (done) {
    return (
      <Modal title="Account created" onClose={onClose}>
        <p className="text-[13.5px] text-slate-700">
          <strong>{done.user?.email}</strong> can use this first password within 3 days. It only leads
          to choosing their own password. It is shown only once, so pass it on securely.
        </p>
        <div className="mt-4 flex items-center gap-2 rounded-xl border border-slate-200 bg-slate-50 p-3">
          <code className="min-w-0 flex-1 break-all font-mono text-[15px] font-semibold text-slate-900">{done.temporary_password}</code>
          <button
            type="button"
            className={`${btn} h-9 shrink-0 border border-slate-200 bg-white text-slate-700 hover:bg-slate-50`}
            onClick={async () => {
              try { await navigator.clipboard.writeText(done.temporary_password); setCopied(true) } catch { setCopied(false) }
            }}
          >
            {copied ? 'Copied' : 'Copy'}
          </button>
        </div>
        <button type="button" onClick={onClose} className={`${btn} mt-5 w-full bg-slate-900 text-white hover:bg-slate-800`}>Done</button>
      </Modal>
    )
  }

  return (
    <Modal title="Add an account" onClose={onClose}>
      <form onSubmit={submit} className="space-y-3">
        <label className="block">
          <span className="mb-1 block text-[12.5px] font-medium text-slate-700">Full name</span>
          <input className={input} value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} maxLength={100} autoFocus />
        </label>
        <label className="block">
          <span className="mb-1 block text-[12.5px] font-medium text-slate-700">Email</span>
          <input type="email" className={input} value={f.email} onChange={(e) => setF({ ...f, email: e.target.value })} maxLength={100} />
        </label>
        <label className="block">
          <span className="mb-1 block text-[12.5px] font-medium text-slate-700">Phone <span className="text-slate-400">(optional)</span></span>
          <input type="tel" className={input} value={f.phone} onChange={(e) => setF({ ...f, phone: e.target.value })} maxLength={30} placeholder="+91 …" />
        </label>
        <label className="block">
          <span className="mb-1 block text-[12.5px] font-medium text-slate-700">Role</span>
          <select className={input} value={f.role} onChange={(e) => setF({ ...f, role: e.target.value })} disabled={!isSuper}>
            <option value="client">User</option>
            {isSuper && <option value="admin">Admin (team)</option>}
            {isSuper && <option value="super_admin">Super admin (team)</option>}
          </select>
          {!isSuper && <span className="mt-1 block text-[11.5px] text-slate-500">Only a super admin can add team members.</span>}
        </label>
        {err && <p className="rounded-xl bg-rose-50 px-3 py-2 text-[13px] text-rose-700">{err}</p>}
        <div className="flex gap-2 pt-1">
          <button type="button" onClick={onClose} className={`${btn} flex-1 border border-slate-200 text-slate-700 hover:bg-slate-50`}>Cancel</button>
          <button type="submit" disabled={busy} className={`${btn} flex-1 bg-blue-600 text-white hover:bg-blue-700`}>{busy ? 'Creating…' : 'Create account'}</button>
        </div>
      </form>
    </Modal>
  )
}

/* --------------------------------------------------------- privileges */

function Privileges({ u, busy, onSave }) {
  const [on, setOn] = useState(() => new Set(u.privileges))
  const changed = on.size !== u.privileges.length || u.privileges.some((p) => !on.has(p))
  const flip = (k) => setOn((s) => { const n = new Set(s); if (n.has(k)) n.delete(k); else n.add(k); return n })
  return (
    <Card className="p-4">
      <h4 className="text-[13.5px] font-bold text-slate-900">What {u.name.split(' ')[0]} can manage</h4>
      <ul className="mt-2 divide-y divide-slate-100">
        {AREAS.map((a) => (
          <li key={a.key}>
            <button type="button" role="switch" aria-checked={on.has(a.key)} onClick={() => flip(a.key)} className="flex min-h-[56px] w-full items-center gap-4 py-2 text-left">
              <span className="min-w-0 flex-1"><span className="block text-[13.5px] font-semibold text-slate-900">{a.label}</span><span className="block text-[12px] text-slate-500">{a.what}</span></span>
              <span aria-hidden className={`relative h-6 w-11 shrink-0 rounded-full transition ${on.has(a.key) ? 'bg-blue-600' : 'bg-slate-300'}`}><i className={`absolute top-0.5 size-5 rounded-full bg-white shadow transition-[left] ${on.has(a.key) ? 'left-[22px]' : 'left-0.5'}`} /></span>
            </button>
          </li>
        ))}
      </ul>
      <button type="button" disabled={!changed || busy} onClick={() => onSave(AREAS.map((a) => a.key).filter((k) => on.has(k)))} className={`${btn} mt-3 w-full bg-slate-900 text-white hover:bg-slate-800 sm:w-auto`}>{busy ? 'Saving…' : 'Save privileges'}</button>
    </Card>
  )
}

/* ------------------------------------------------------------ detail */

function UserDetail({ id, isSuper, onClose, onChanged }) {
  const [d, setD] = useState(null)
  const [err, setErr] = useState('')
  const [msg, setMsg] = useState('')
  const [busy, setBusy] = useState('')
  const [edit, setEdit] = useState(null)
  const [confirm, setConfirm] = useState(null)

  const load = useCallback(async () => {
    const r = await api(`manage-users.php?id=${id}`, { headers: authHeaders() })
    if (r.success) {
      setD(r)
      setEdit({ name: r.user.name, phone: r.user.phone || '', whatsapp: r.user.whatsapp || '', admin_note: r.user.admin_note || '' })
      setErr('')
    } else setErr(r.message || 'Could not load this account.')
  }, [id])
  useEffect(() => { load() }, [load])

  useEffect(() => {
    const k = (e) => e.key === 'Escape' && !confirm && onClose()
    window.addEventListener('keydown', k)
    return () => window.removeEventListener('keydown', k)
  }, [onClose, confirm])

  const act = async (body, okText) => {
    setBusy(body.action)
    setMsg('')
    setErr('')
    const r = await post({ id, ...body })
    setBusy('')
    setConfirm(null)
    if (!r.success) return setErr(r.message || 'That did not work.')
    setMsg(okText)
    await load()
    onChanged()
  }

  const u = d?.user
  const canManage = d?.can_manage && !d?.is_self

  return createPortal(
    <div className="fixed inset-0 z-[85] flex justify-end bg-black/65" onClick={onClose} role="presentation">
      <aside className="flex h-full w-full max-w-[560px] flex-col bg-slate-50 shadow-2xl" onClick={(e) => e.stopPropagation()} role="dialog" aria-modal="true" aria-label="Account details">
        <div className="flex items-center justify-between gap-3 border-b border-slate-200 bg-white px-5 py-4">
          <div className="flex min-w-0 items-center gap-3">
            {u && <Avatar u={u} size={44} />}
            <div className="min-w-0">
              <div className="truncate text-[16px] font-bold text-slate-900">{u?.name || 'Loading…'}</div>
              <div className="truncate text-[12.5px] text-slate-500">{u?.email}</div>
            </div>
          </div>
          <button type="button" onClick={onClose} className="grid size-10 shrink-0 place-items-center rounded-full text-slate-500 hover:bg-slate-100" aria-label="Close">
            <svg viewBox="0 0 24 24" className="size-5" fill="none" stroke="currentColor" strokeWidth="2"><path d="M6 6l12 12M18 6 6 18" strokeLinecap="round" /></svg>
          </button>
        </div>

        <div className="flex-1 space-y-4 overflow-y-auto p-4 sm:p-5">
          {/* Sticky: "Save details" sits at the bottom of a long drawer, and
              a result shown only at the top of the scroll area was never seen. */}
          {err && <p role="alert" className="sticky top-0 z-10 rounded-xl bg-rose-50 px-4 py-3 text-[13px] text-rose-700 shadow-sm ring-1 ring-rose-200">{err}</p>}
          {msg && <p role="status" className="sticky top-0 z-10 rounded-xl bg-emerald-50 px-4 py-3 text-[13px] text-emerald-800 shadow-sm ring-1 ring-emerald-200">{msg}</p>}
          {!d ? (
            !err && <p className="py-10 text-center text-[13px] text-slate-500">Loading…</p>
          ) : (
            <>
              <Card className="p-4">
                <div className="flex flex-wrap items-center gap-2">
                  <RoleBadge role={u.role} u={u} />
                  <StatusDot u={u} />
                  {u.two_step && <span className="text-[12px] text-emerald-700">· Two-step sign-in</span>}
                  {!u.email_verified_at && <span className="text-[12px] text-amber-700">· E-mail not verified</span>}
                  {u.contact_verified_at ? (
                    <span className="text-[12px] text-emerald-700">· Phone verified</span>
                  ) : (
                    <span className="text-[12px] text-amber-700">· Phone not verified</span>
                  )}
                </div>
                <dl className="mt-3 grid grid-cols-2 gap-x-4 gap-y-2 text-[13px]">
                  <dt className="text-slate-500">Joined</dt><dd className="text-slate-900">{fmt(u.created_at)}</dd>
                  <dt className="text-slate-500">Last active</dt><dd className="text-slate-900">{ago(u.last_seen)}</dd>
                  <dt className="text-slate-500">Last sign-in</dt><dd className="text-slate-900">{fmt(d.logins.last_login, true)}</dd>
                  <dt className="text-slate-500">Sign-ins / failed</dt><dd className="text-slate-900">{d.logins.count} / <span className={d.logins.failed ? 'text-rose-700' : ''}>{d.logins.failed}</span></dd>
                  {u.disabled_at && (<><dt className="text-slate-500">Disabled on</dt><dd className="text-rose-700">{fmt(u.disabled_at, true)}</dd></>)}
                </dl>
              </Card>

              {d.is_self && <p className="rounded-xl bg-blue-50 px-4 py-3 text-[12.5px] text-blue-800">This is your own account. Change your details in Settings.</p>}
              {!d.can_manage && !d.is_self && <p className="rounded-xl bg-amber-50 px-4 py-3 text-[12.5px] text-amber-800">Only a super admin can change people who can manage something.</p>}

              {canManage && (
                <Card className="p-4">
                  <h4 className="text-[13.5px] font-bold text-slate-900">Actions</h4>
                  <div className="mt-3 grid gap-2 sm:grid-cols-2">
                    <button type="button" disabled={!!busy || !u.signed_in} onClick={() => setConfirm({ action: 'sign_out', title: 'Sign out of all devices?', text: `${u.name} will need to sign in again.`, ok: 'Signed out of all devices.' })} className={`${btn} border border-slate-200 bg-white text-slate-700 hover:bg-slate-50`}>
                      Sign out everywhere
                    </button>
                    {u.disabled_at ? (
                      <button type="button" disabled={!!busy} onClick={() => act({ action: 'enable' }, 'Account re-enabled. They can sign in again.')} className={`${btn} bg-emerald-600 text-white hover:bg-emerald-700`}>
                        Re-enable account
                      </button>
                    ) : (
                      <button type="button" disabled={!!busy} onClick={() => setConfirm({ action: 'disable', title: 'Disable this account?', text: `${u.name} will be signed out and cannot sign in until you re-enable the account. Their projects and messages are kept.`, ok: 'Account disabled.', danger: true })} className={`${btn} border border-rose-200 bg-rose-50 text-rose-700 hover:bg-rose-100`}>
                        Disable account
                      </button>
                    )}
                  </div>
                  {isSuper && u.two_step && !d.is_self && (
                    <button type="button" disabled={!!busy} onClick={() => setConfirm({ action: 'two_step_off', title: 'Turn off two-step sign-in?', text: `Only do this when ${u.name} has lost their phone and you are sure it is really them. A password alone will open the account.`, ok: 'Two-step sign-in is off for this account.', danger: true })} className={`${btn} mt-2 w-full border border-slate-200 bg-white text-slate-700 hover:bg-slate-50`}>
                      Turn off two-step sign-in
                    </button>
                  )}
                  {isSuper && (
                    <label className="mt-3 block">
                      <span className="mb-1 block text-[12.5px] font-medium text-slate-700">Role</span>
                      <select
                        className={input}
                        value={u.role}
                        disabled={!!busy}
                        onChange={(e) => {
                          const role = e.target.value
                          setConfirm({ action: 'set_role', role, title: `Make ${u.name} ${ROLE_LABEL[role]}?`, text: role === 'client' ? 'They keep their own account and lose everything they could manage.' : 'They will get access to the admin tools after signing in again.', ok: `Role changed to ${ROLE_LABEL[role]}.`, danger: role !== 'client' })
                        }}
                      >
                        <option value="client">User</option>
                        <option value="admin">Admin</option>
                        <option value="super_admin">Super admin</option>
                      </select>
                    </label>
                  )}
                </Card>
              )}

              {isSuper && canManage && u.role !== 'super_admin' && <Privileges key={u.privileges.join()} u={u} busy={busy === 'set_privileges'} onSave={(privileges) => act({ action: 'set_privileges', privileges }, 'Privileges saved. They apply at once.')} />}

              {d.can_manage && edit && (
                <Card className="p-4">
                  <h4 className="text-[13.5px] font-bold text-slate-900">Details</h4>
                  <form
                    className="mt-3 space-y-3"
                    onSubmit={(e) => {
                      e.preventDefault()
                      if (edit.name.trim().length < 2) return setErr('Name is too short.')
                      act({ action: 'update', ...edit }, 'Details saved.')
                    }}
                  >
                    <label className="block">
                      <span className="mb-1 block text-[12.5px] font-medium text-slate-700">Name</span>
                      <input className={input} value={edit.name} maxLength={100} onChange={(e) => setEdit({ ...edit, name: e.target.value })} />
                    </label>
                    <div className="grid gap-3 sm:grid-cols-2">
                      <label className="block">
                        <span className="mb-1 block text-[12.5px] font-medium text-slate-700">Phone</span>
                        <input type="tel" className={input} value={edit.phone} maxLength={30} onChange={(e) => setEdit({ ...edit, phone: e.target.value })} />
                      </label>
                      <label className="block">
                        <span className="mb-1 block text-[12.5px] font-medium text-slate-700">WhatsApp</span>
                        <input type="tel" className={input} value={edit.whatsapp} maxLength={30} onChange={(e) => setEdit({ ...edit, whatsapp: e.target.value })} />
                      </label>
                    </div>
                    <label className="block">
                      <span className="mb-1 block text-[12.5px] font-medium text-slate-700">Internal note <span className="text-slate-400">(only the team sees this)</span></span>
                      <textarea className={`${input} h-24 py-2`} value={edit.admin_note} maxLength={1000} onChange={(e) => setEdit({ ...edit, admin_note: e.target.value })} />
                    </label>
                    <button type="submit" disabled={!!busy} className={`${btn} w-full bg-slate-900 text-white hover:bg-slate-800 sm:w-auto`}>{busy === 'update' ? 'Saving…' : 'Save details'}</button>
                  </form>
                </Card>
              )}

              <Card>
                <h4 className="border-b border-slate-100 px-4 py-3 text-[13.5px] font-bold text-slate-900">Projects ({d.projects.length})</h4>
                {d.projects.length === 0 ? (
                  <p className="px-4 py-6 text-center text-[13px] text-slate-500">No projects yet.</p>
                ) : (
                  <ul className="divide-y divide-slate-100">
                    {d.projects.map((p) => (
                      <li key={p.id}>
                        <Link to={`/portal/engagements/${p.id}`} className="flex items-center justify-between gap-3 px-4 py-3 hover:bg-slate-50">
                          <span className="min-w-0">
                            <span className="block truncate text-[13.5px] font-medium text-slate-900">{p.project_name}</span>
                            <span className="block truncate text-[12px] text-slate-500">{p.service_name} · {fmt(p.created_at)}</span>
                          </span>
                          <span className="shrink-0 rounded-full bg-slate-100 px-2 py-0.5 text-[11px] font-semibold capitalize text-slate-700">{String(p.status || '').replace(/_/g, ' ')}</span>
                        </Link>
                      </li>
                    ))}
                  </ul>
                )}
              </Card>

              <Card>
                <h4 className="border-b border-slate-100 px-4 py-3 text-[13.5px] font-bold text-slate-900">Recent activity</h4>
                {d.activity.length === 0 ? (
                  <p className="px-4 py-6 text-center text-[13px] text-slate-500">Nothing recorded yet.</p>
                ) : (
                  <ul className="divide-y divide-slate-100">
                    {d.activity.map((a) => (
                      <li key={a.id} className="px-4 py-2.5">
                        <div className="flex items-baseline justify-between gap-3">
                          <span className={`min-w-0 text-[13px] ${a.level === 'warning' || a.level === 'critical' ? 'text-amber-800' : 'text-slate-800'}`}>{a.summary || a.action}</span>
                          <span className="shrink-0 text-[11.5px] text-slate-500">{ago(a.created_at)}</span>
                        </div>
                        <div className="truncate text-[11.5px] text-slate-400">{a.ip || ''}</div>
                      </li>
                    ))}
                  </ul>
                )}
              </Card>
            </>
          )}
        </div>
      </aside>

      {confirm && (
        <Modal title={confirm.title} onClose={() => setConfirm(null)}>
          <p className="text-[13.5px] text-slate-700">{confirm.text}</p>
          <div className="mt-5 flex gap-2">
            <button type="button" onClick={() => setConfirm(null)} className={`${btn} flex-1 border border-slate-200 text-slate-700 hover:bg-slate-50`}>Cancel</button>
            <button
              type="button"
              disabled={!!busy}
              onClick={() => act(confirm.role ? { action: 'set_role', role: confirm.role } : { action: confirm.action }, confirm.ok)}
              className={`${btn} flex-1 text-white ${confirm.danger ? 'bg-rose-600 hover:bg-rose-700' : 'bg-blue-600 hover:bg-blue-700'}`}
            >
              {busy ? 'Working…' : 'Confirm'}
            </button>
          </div>
        </Modal>
      )}
    </div>,
    document.body,
  )
}

/* ------------------------------------------------------------ page */

export default function UsersManager() {
  const [filters, setFilters] = useState({ q: '', role: '', status: '', sort: 'newest' })
  const [q, setQ] = useState('')
  const [page, setPage] = useState(1)
  const [data, setData] = useState(null)
  const [loading, setLoading] = useState(true)
  const [err, setErr] = useState('')
  const [openId, setOpenId] = useState(0)
  const [creating, setCreating] = useState(false)

  // Search as you type, after a short pause.
  useEffect(() => {
    const t = setTimeout(() => { setFilters((f) => ({ ...f, q })); setPage(1) }, 300)
    return () => clearTimeout(t)
  }, [q])

  const qs = useMemo(() => {
    const p = new URLSearchParams()
    Object.entries(filters).forEach(([k, v]) => v && p.set(k, v))
    p.set('page', String(page))
    p.set('per_page', '25')
    return p.toString()
  }, [filters, page])

  const load = useCallback(async () => {
    setLoading(true)
    const d = await api(`manage-users.php?${qs}`, { headers: authHeaders() })
    if (d.success) { setData(d); setErr('') } else setErr(d.message || 'Could not load accounts.')
    setLoading(false)
  }, [qs])
  useEffect(() => { load() }, [load])

  const isSuper = data?.actor?.role === 'super_admin'
  const c = data?.counts || {}
  const pages = data ? Math.max(1, Math.ceil(data.total / data.per_page)) : 1
  const setF = (patch) => { setFilters((f) => ({ ...f, ...patch })); setPage(1) }

  return (
    <div className="mx-auto w-full max-w-[1280px]">
      <div className="mb-5 flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h1 className="text-[24px] font-bold tracking-tight text-slate-900 sm:text-[28px]">Users</h1>
          <p className="mt-1 max-w-[60ch] text-[13.5px] text-slate-600">Every account on the portal: who they are, their projects, when they were last active, and what they can open.</p>
        </div>
        <button type="button" onClick={() => setCreating(true)} className={`${btn} bg-blue-600 text-white hover:bg-blue-700`}>
          <svg viewBox="0 0 24 24" className="size-4" fill="none" stroke="currentColor" strokeWidth="2.2"><path d="M12 5v14M5 12h14" strokeLinecap="round" /></svg>
          Add account
        </button>
      </div>

      <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
        <Stat label="All users" value={c.total} />
        <Stat label="Can manage" value={c.team} tone="text-violet-700" />
        <Stat label="Online now" value={c.online} tone="text-emerald-700" />
        <Stat label="New (30 days)" value={c.new_30d} tone="text-blue-700" />
        <div className="col-span-2 lg:col-span-1"><Stat label="Disabled" value={c.disabled} tone={c.disabled ? 'text-rose-700' : 'text-slate-900'} /></div>
      </div>

      <Card className="mt-5">
        <div className="flex flex-wrap gap-3 border-b border-slate-100 p-4 [&>*]:min-w-[150px] [&>*]:flex-[1_1_160px]">
          <input className={`${input} !flex-[2_1_260px]`} placeholder="Search name, email or phone…" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search accounts" />
          <select className={input} value={filters.role} onChange={(e) => setF({ role: e.target.value })} aria-label="Role">
            <option value="">All roles</option>
            <option value="client">Users</option>
            <option value="team">Can manage something</option>
            <option value="admin">Admins</option>
            <option value="super_admin">Super admins</option>
          </select>
          <select className={input} value={filters.status} onChange={(e) => setF({ status: e.target.value })} aria-label="Status">
            <option value="">Any status</option>
            <option value="online">Online now</option>
            <option value="active">Active (not disabled)</option>
            <option value="disabled">Disabled</option>
            <option value="unverified">Phone not verified</option>
          </select>
          <select className={input} value={filters.sort} onChange={(e) => setF({ sort: e.target.value })} aria-label="Sort">
            <option value="newest">Newest first</option>
            <option value="oldest">Oldest first</option>
            <option value="name">Name A–Z</option>
            <option value="active">Recently active</option>
          </select>
        </div>

        {err && <p className="m-4 rounded-xl bg-rose-50 px-4 py-3 text-[13px] text-rose-700">{err}</p>}

        {!data && loading ? (
          <p className="px-5 py-12 text-center text-[13px] text-slate-500">Loading accounts…</p>
        ) : data && data.users.length === 0 ? (
          <p className="px-5 py-12 text-center text-[13px] text-slate-500">No accounts match.</p>
        ) : data ? (
          <>
            <div className="hidden overflow-x-auto xl:block">
              <table className="w-full table-fixed text-left text-[13px]">
                <thead className="bg-slate-50 text-[11px] font-bold uppercase tracking-[0.12em] text-slate-500">
                  <tr>
                    <th className="px-4 py-2.5">Account</th>
                    <th className="w-[120px] px-2 py-2.5">Role</th>
                    <th className="w-[140px] px-2 py-2.5">Phone</th>
                    <th className="w-[80px] px-2 py-2.5 text-center">Projects</th>
                    <th className="w-[130px] px-2 py-2.5">Status</th>
                    <th className="w-[120px] px-4 py-2.5">Last active</th>
                  </tr>
                </thead>
                <tbody className={`divide-y divide-slate-100 ${loading ? 'opacity-60' : ''}`}>
                  {data.users.map((u) => (
                    <tr key={u.id} className="cursor-pointer hover:bg-slate-50" onClick={() => setOpenId(u.id)}>
                      <td className="px-4 py-3">
                        <div className="flex min-w-0 items-center gap-3">
                          <Avatar u={u} />
                          <div className="min-w-0">
                            <div className="truncate font-medium text-slate-900">{u.name}</div>
                            <div className="truncate text-[12px] text-slate-500">{u.email}</div>
                          </div>
                        </div>
                      </td>
                      <td className="px-2 py-3"><RoleBadge role={u.role} u={u} /></td>
                      <td className="truncate px-2 py-3 text-slate-700">{u.phone || '—'}</td>
                      <td className="px-2 py-3 text-center font-semibold text-slate-900">{u.projects}</td>
                      <td className="px-2 py-3"><StatusDot u={u} /></td>
                      <td className="px-4 py-3 text-slate-600">{ago(u.last_seen)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <ul className={`divide-y divide-slate-100 xl:hidden ${loading ? 'opacity-60' : ''}`}>
              {data.users.map((u) => (
                <li key={u.id}>
                  <button type="button" onClick={() => setOpenId(u.id)} className="flex w-full items-center gap-3 px-4 py-3.5 text-left active:bg-slate-50">
                    <Avatar u={u} size={40} />
                    <span className="min-w-0 flex-1">
                      <span className="flex items-center justify-between gap-2">
                        <span className="truncate text-[14px] font-medium text-slate-900">{u.name}</span>
                        <RoleBadge role={u.role} u={u} />
                      </span>
                      <span className="block truncate text-[12.5px] text-slate-500">{u.email}</span>
                      <span className="mt-1 flex items-center gap-3"><StatusDot u={u} /><span className="text-[12px] text-slate-500">{u.projects} project{u.projects === 1 ? '' : 's'}</span></span>
                    </span>
                  </button>
                </li>
              ))}
            </ul>
            <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-100 px-4 py-3 text-[12.5px] text-slate-600">
              <span>{data.total} account{data.total === 1 ? '' : 's'} · page {data.page} of {pages}</span>
              <div className="flex gap-2">
                <button type="button" disabled={page <= 1} onClick={() => setPage((p) => p - 1)} className="h-9 rounded-xl border border-slate-200 px-3 font-semibold disabled:opacity-40">Previous</button>
                <button type="button" disabled={page >= pages} onClick={() => setPage((p) => p + 1)} className="h-9 rounded-xl border border-slate-200 px-3 font-semibold disabled:opacity-40">Next</button>
              </div>
            </div>
          </>
        ) : null}
      </Card>

      {openId > 0 && <UserDetail id={openId} isSuper={isSuper} onClose={() => setOpenId(0)} onChanged={load} />}
      {creating && <CreateUser isSuper={isSuper} onClose={() => setCreating(false)} onCreated={load} />}
    </div>
  )
}
