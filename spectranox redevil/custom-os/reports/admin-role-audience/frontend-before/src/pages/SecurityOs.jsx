import { useEffect, useRef, useState } from 'react'
import { Link, useLocation, useNavigate, useParams } from 'react-router-dom'
import {
  Anchor, ArrowRight, ArrowUpCircle, Ban, BookOpen, Boxes, Check, CheckCircle2, Circle, CircleHelp, Cloud, Compass, Copy, Crown,
  DoorOpen, Download, EyeOff, FileCheck2, Fingerprint, Flame, FolderInput, Home, KeyRound, Laptop, LifeBuoy, LockKeyhole, Mail,
  MonitorPlay, Phone, Play, Plug, RadioTower, RefreshCw, Search, Settings, ShieldCheck, Shuffle, Target, Unplug, Upload, Usb,
  UserPlus, Wrench, X, XCircle, Zap,
} from 'lucide-react'
import '@fontsource-variable/dm-sans/wght.css'
import Seo from '../components/Seo.jsx'
import AiPentest from '../components/AiPentest.jsx'
import OsFamily from '../components/OsFamily.jsx'
import NotFound from './NotFound.jsx'
import { site } from '../data/site.js'
import { copyText, rememberReturn } from '../lib/portalReturn.js'
import { LINE_ICON, buyPath, offerOf, offerUntil, perText, priceText, rupees } from '../lib/securityOsEditions.js'
import { FINGERPRINT, canCheck, findSum, fingerprintOf, kindOf, readSum, signedBy } from '../lib/osImageCheck.js'
import desktop from '../assets/securityos/spectranox-technologies-security-os-desktop.webp'
import licenceScreen from '../assets/securityos/spectranox-technologies-security-os-licence-screen.webp'
import wifiScreen from '../assets/securityos/spectranox-technologies-security-os-wifi-screen.webp'
import settingsScreen from '../assets/securityos/spectranox-technologies-security-os-settings.webp'
import aiScreen from '../assets/securityos/spectranox-technologies-security-os-ai-settings.webp'
import artexScreen from '../assets/securityos/spectranox-technologies-security-os-artex-dashboard.webp'
import './SecurityOs.css'

/* =========================================================================
   SPECTRANOX SECURITY OS, public pages

   The addresses are built into the operating system (guard.json): its screens
   send people to /license, /support, /privacy, /documentation and /verify.
   Everything said here was read from the OS project on 2026-12-23. When the
   OS changes what it sends or how it starts, these pages change with it.
   ========================================================================= */

const API_BASE = import.meta.env.VITE_API_BASE || '/api'
const BASE = '/securityos'

const TABS = [
  ['', 'Overview', Home],
  ['license', 'Get licence', KeyRound],
  ['documentation', 'Help', BookOpen],
  ['verify', 'Check a download', FileCheck2],
  ['privacy', 'Privacy', LockKeyhole],
  ['support', 'Support', LifeBuoy],
]
const to = (p) => (p ? `${BASE}/${p}` : BASE)

function Tabs({ page }) {
  const row = useRef(null)
  /* On a phone the row is wider than the screen: bring the open page into view. */
  useEffect(() => {
    const on = row.current?.querySelector('[aria-current]')
    if (on) row.current.scrollLeft = on.offsetLeft - row.current.offsetLeft - 40
  }, [page])
  return (
    <nav className="so-tabs" aria-label="Security OS pages" ref={row}>
      {TABS.map(([p, label, I]) => (
        <Link key={p} to={to(p)} aria-current={p === page ? 'page' : undefined}><I size={17} aria-hidden />{label}</Link>
      ))}
    </nav>
  )
}

function CopyButton({ text, label = 'Copy', className = 'so-copy' }) {
  const [done, setDone] = useState(false)
  const icon = className === 'so-copy'
  return (
    <button type="button" className={className} aria-label={icon ? (done ? 'Copied' : label) : undefined}
      onClick={async () => { if (await copyText(text)) { setDone(true); setTimeout(() => setDone(false), 1800) } }}>
      {done ? <Check size={18} aria-hidden /> : <Copy size={18} aria-hidden />}{!icon && (done ? 'Copied' : label)}
    </button>
  )
}

const Cmd = ({ children }) => (
  <div className="so-cmd"><pre>{children}</pre><CopyButton text={children} label="Copy this command" /></div>
)

const Screen = ({ src, alt, h, w, eager }) => (
  <img className="so-screen" src={src} alt={alt} width={w} height={h} loading={eager ? 'eager' : 'lazy'} decoding="async" />
)

/* ------------------------------------------------------------- overview --- */

const STAGES = [
  ['Reconnaissance', Search], ['Resource development', Boxes], ['Initial access', DoorOpen], ['Execution', Play],
  ['Persistence', Anchor], ['Privilege escalation', ArrowUpCircle], ['Defense evasion', EyeOff], ['Credential access', KeyRound],
  ['Discovery', Compass], ['Lateral movement', Shuffle], ['Collection', FolderInput], ['Command and control', RadioTower],
  ['Exfiltration', Upload], ['Impact', Flame], ['Forensics', Fingerprint], ['Services and other tools', Wrench],
]

/* The line takes itself away at the launch, so it can never be out of date. */
const LAUNCH = Date.parse('2026-12-23T20:00:00+05:30')

function Overview() {
  const [soon, setSoon] = useState(() => Date.now() < LAUNCH)
  useEffect(() => {
    if (!soon) return undefined
    const t = setInterval(() => { if (Date.now() >= LAUNCH) setSoon(false) }, 15000)
    return () => clearInterval(t)
  }, [soon])
  const ways = [
    ['license', KeyRound, 'Get your licence key', 'Create an account and choose an edition.'],
    ['documentation', BookOpen, 'Get started and fix problems', 'USB stick, virtual machine, passwords, updates.'],
    ['verify', FileCheck2, 'Check your download', 'Make sure your copy is really ours.'],
    ['privacy', LockKeyhole, 'See what it sends', 'And what it never does.'],
    ['support', LifeBuoy, 'Talk to us', 'By e-mail, phone or WhatsApp.'],
  ]
  return (
    <>
      <div className="so-hero">
        <div>
          <h1>Spectranox Security OS</h1>
          <p className="so-lead">An AI-powered operating system for penetration testing. The tools are already inside, and so is the assistant that runs them.</p>
          {soon && <p className="so-launch">Launching 23 December 2026, 8 PM IST</p>}
          <div className="so-btns">
            <Link className="so-btn" to={to('license')}><KeyRound size={19} aria-hidden />Get licence</Link>
            <Link className="so-btn is-line" to={to('documentation')}><BookOpen size={19} aria-hidden />Read the help</Link>
          </div>
        </div>
        <Screen src={desktop} w={1600} h={900} eager alt="The Spectranox Security OS desktop, with its app bar at the bottom" />
      </div>

      <section className="so-band so-ask">
        <div>
          <h2>Forget the commands. <em>Just ask.</em></h2>
          <p className="so-lead">Say what you want in plain words. Spectranox AI plans the test, starts the right tools and explains what it found.</p>
        </div>
        <AiPentest />
      </section>

      <section className="so-band">
        <h2>Every stage of a test, <em>in one menu</em></h2>
        <p className="so-lead">More than 300 tool entries, sorted the way a real test runs.</p>
        <ol className="so-stages">
          {STAGES.map(([name, I]) => <li key={name}><I aria-hidden /><span>{name}</span></li>)}
        </ol>
      </section>

      <section className="so-band so-where">
        <div>
          <h2>You choose <em>where the AI runs</em></h2>
          <dl>
            <div><Laptop aria-hidden /><dt>On your computer</dt><dd>Download a model once. After that it answers without the internet.</dd></div>
            <div><Cloud aria-hidden /><dt>In Spectranox Cloud</dt><dd>For larger models than your computer can hold.</dd></div>
            <div><Plug aria-hidden /><dt>With your own provider</dt><dd>OpenAI, Claude or your own server, with your own key.</dd></div>
          </dl>
        </div>
        <Screen src={aiScreen} w={1362} h={904} alt="The AI page in Spectranox Settings, with a choice between this device and online" />
      </section>

      <section className="so-band so-base">
        <h2>Built on Kali Linux, <em>with more inside</em></h2>
        <OsFamily />
        <p className="so-small">Spectranox Security OS is a separate product. These projects do not make or endorse it, and their names and logos belong to their owners.</p>
      </section>

      <section className="so-band so-artex">
        <Screen src={artexScreen} w={958} h={597} alt="The ARTEX dashboard with tasks, findings, a usage chart and an activity feed" />
        <div>
          <h2>ARTEX plans, tests and <em>keeps the proof</em></h2>
          <p className="so-lead">Give it a goal. Its agents work through the steps, and one dashboard shows every task and finding.</p>
          <p className="so-small">HexStrike AI is inside too, and connects AI agents to the tools. The picture shows ARTEX’s public demo, translated.</p>
        </div>
      </section>

      <section className="so-doom">
        <div className="so-sky" aria-hidden="true" />
        <h2>Built for <strong>Doomsday</strong></h2>
        <p className="so-lead">One command takes the computer off every network.</p>
        <dl>
          <div><dt>Lockdown</dt><dd>Everything off now, and back on when you say so.</dd></div>
          <div><dt>Doomsday</dt><dd>Permanent. Networking and local AI stay off until the owner’s recovery code.</dd></div>
        </dl>
        <Link className="so-btn is-line" to={`${to('documentation')}#emergency`}><Unplug size={19} aria-hidden />See how it works</Link>
      </section>

      <ul className="so-ways">
        {ways.map(([p, I, title, line]) => (
          <li key={p}><Link to={to(p)}><I aria-hidden /><b>{title}</b><span>{line}</span><ArrowRight size={20} aria-hidden /></Link></li>
        ))}
      </ul>
    </>
  )
}

/* -------------------------------------------------------------- licence --- */

function Licence() {
  const navigate = useNavigate()
  const [off, setOff] = useState(false)
  const [editions, setEditions] = useState([])
  useEffect(() => {
    let live = true
    fetch(`${API_BASE}/security-os.php?editions=1`).then((r) => r.json()).then((d) => { if (live) { setOff(d.enabled === false); setEditions(d.editions || []) } }).catch(() => { /* the portal says so itself */ })
    return () => { live = false }
  }, [])
  const [signedIn] = useState(() => { try { return !!localStorage.getItem('session_id') } catch { return false } })
  /* Signed in: straight to the licence page. Otherwise register or sign in first, then arrive there. */
  const go = (p, to = '/portal/security-os') => { if (!signedIn) rememberReturn(to); navigate(signedIn ? to : p) }
  return (
    <>
    <div className="so-hero is-even">
      <div>
        <h1>Get your licence key</h1>
        <p className="so-lead">{signedIn ? 'Your keys and editions are in your Spectranox account.' : 'Create a Spectranox account and your key appears in it.'}</p>
        <ol className="so-steps so-gap" style={{ marginTop: 40 }}>
          <li><h3>Create your account</h3><p>Enter your e-mail and WhatsApp number. We send a code to each.</p></li>
          <li><h3>Choose an edition</h3><p>One edition is free. For the others, scan our QR code, pay and upload the screenshot.</p></li>
          <li><h3>Type your key in Security OS</h3><p>Copy the key from your account and type it on the first screen.</p></li>
        </ol>
        {off && <p className="so-note is-warn" style={{ marginTop: 28 }}>You can create your account now. Keys cannot be shown on the website yet, so <Link className="so-link" to={to('support')}>write to us</Link> for yours.</p>}
        <div className="so-btns">
          {signedIn
            ? <button type="button" className="so-btn" onClick={() => go()}><KeyRound size={19} aria-hidden />Open my licences</button>
            : (
              <>
                <button type="button" className="so-btn" onClick={() => go('/signup')}><UserPlus size={19} aria-hidden />Create my account</button>
                <button type="button" className="so-btn is-line" onClick={() => go('/login')}><KeyRound size={19} aria-hidden />Sign in</button>
              </>
            )}
        </div>
      </div>
      <Screen src={licenceScreen} w={1400} h={788} eager alt="The licence screen of Spectranox Security OS, asking for the 25-character key" />
    </div>
    {editions.length > 0 && (
      <section className="so-gap" aria-labelledby="ed-t">
        <h2 id="ed-t">Choose your edition</h2>
        <ol className="so-eds">
          {editions.map((e, i) => {
            const I = [KeyRound, ShieldCheck, Crown][Math.min(i, 2)]
            const offer = offerOf(e) // a lower price for some days; the server checks it again at the order
            return (
              <li key={e.id}>
                <i><I aria-hidden /></i>
                <div>
                  <h3>{e.label}</h3>
                  <p className="so-ed-price">{offer ? <><span className="so-sr">Normal price </span><s>{priceText(e)}</s><span className="so-sr"> Offer price</span> {rupees(offer.price_paise)}</> : priceText(e)} {perText(e) && <small>{perText(e)}</small>}</p>
                  {offer && <p className="so-ed-offer">{offer.label}{offerUntil(offer) && <span>{offerUntil(offer)}</span>}</p>}
                  <ul className="so-ed-has">{e.lines.map((l) => { const L = LINE_ICON[l.kind] || LINE_ICON.more; return <li key={l.text}><L aria-hidden />{l.text}</li> })}</ul>
                  {e.free ? <button type="button" className="so-btn is-line" onClick={() => go('/signup')}>Get free key</button> : e.for_sale && <button type="button" className="so-btn" onClick={() => go('/signup', buyPath(e.id, offer?.id))}>Buy licence</button>}
                </div>
              </li>
            )
          })}
        </ol>
      </section>
    )}
    </>
  )
}

/* ----------------------------------------------------------------- help --- */

const HELP = [
  ['need', 'What you need', CircleHelp],
  ['usb', 'Start from a USB stick', Usb],
  ['vm', 'Run it in a virtual machine', MonitorPlay],
  ['first', 'The first start', Zap],
  ['password', 'Passwords', LockKeyhole],
  ['settings', 'Settings', Settings],
  ['updates', 'Updates', RefreshCw],
  ['targets', 'What you may scan', Target],
  ['emergency', 'Cut the network', Unplug],
  ['problems', 'If something goes wrong', LifeBuoy],
]

function Sec({ id, children }) {
  const [, title, I] = HELP.find((h) => h[0] === id)
  return <section className="so-sec" id={id} aria-labelledby={`${id}-t`}><h2 id={`${id}-t`}><I aria-hidden />{title}</h2>{children}</section>
}

function Help() {
  const [at, setAt] = useState(HELP[0][0])
  useEffect(() => {
    const spot = () => {
      let now = HELP[0][0]
      for (const [id] of HELP) if ((document.getElementById(id)?.getBoundingClientRect().top ?? 1e9) < 200) now = id
      if (window.innerHeight + window.scrollY > document.querySelector('.so').offsetHeight - 40) now = HELP.at(-1)[0]
      setAt(now)
    }
    spot()
    window.addEventListener('scroll', spot, { passive: true })
    return () => window.removeEventListener('scroll', spot)
  }, [])
  return (
    <>
      <h1>Help</h1>
      <p className="so-lead">From the download to your first test.</p>
      <div className="so-doc">
        <nav className="so-toc" aria-label="On this page">
          {HELP.map(([id, title]) => <Link key={id} to={`#${id}`} aria-current={at === id ? 'true' : undefined}>{title}</Link>)}
        </nav>
        <div>
          <Sec id="need">
            <dl className="so-dl">
              <div><dt>Computer</dt><dd>A 64-bit Intel or AMD PC. In a virtual machine, give it 4 to 8 GB of memory.</dd></div>
              <div><dt>USB stick</dt><dd>16 GB or larger. Everything on it is erased.</dd></div>
              <div><dt>Internet</dt><dd>Needed to activate your licence.</dd></div>
              <div><dt>Licence key</dt><dd><Link className="so-link" to={to('license')}>Find it in your account</Link>.</dd></div>
            </dl>
            <p className="so-note">Before you use the image, <Link className="so-link" to={to('verify')}>check your download</Link>.</p>
          </Sec>

          <Sec id="usb">
            <ol className="so-steps">
              <li><h3>Put the image on the stick</h3><p>Use Rufus or Ventoy. If Rufus asks how to write it, choose the DD image mode.</p></li>
              <li><h3>Restart from the stick</h3><p>Open your computer’s boot menu as it starts, often with F12, F10 or Esc, and pick the stick.</p></li>
              <li><h3>Turn Secure Boot off if it will not start</h3><p>Security OS does not support UEFI Secure Boot. The switch is in your computer’s firmware settings.</p></li>
            </ol>
            <p className="so-note is-warn">Started from a stick, the system is fresh each time: files you save are gone after a restart, unless the stick has a persistence partition.</p>
          </Sec>

          <Sec id="vm">
            <p>Create a <strong>Debian 64-bit</strong> machine in VirtualBox, VMware, Hyper-V or QEMU, and attach the image as its disc. Give it 4 to 8 GB of memory and 4 processors.</p>
            <p className="so-note is-warn">In VirtualBox on Windows, do not choose exactly 2 processors. When Hyper-V or Memory integrity is on, the machine can freeze. Use 1, or 3 and more.</p>
          </Sec>

          <Sec id="first">
            <ol className="so-steps">
              <li><h3>Connect</h3><p>Plug in a cable, or use the Wi-Fi button on the licence screen.</p></li>
              <li><h3>Type your licence key</h3><p>You need the internet for this step.</p></li>
              <li><h3>Create your account, if you are asked</h3><p>It lets you reset the system password later. You can also do this another time.</p></li>
            </ol>
            <Screen src={wifiScreen} w={1200} h={676} alt="Choosing a Wi-Fi network on the licence screen" />
          </Sec>

          <Sec id="password">
            <p>Until you set your own, the user name is <code>spectranox</code> and the password is <code>spectranox</code>. Everybody knows them, so set your own on a system you keep.</p>
            <h3>Forgot your password?</h3>
            <p>Sign in to your account on this website, open “Security OS”, find the computer and press “Forgot password”. Type the code you get on the computer’s “Reset your password” screen. If you do not see that button, <Link className="so-link" to={to('support')}>ask support</Link>.</p>
          </Sec>

          <Sec id="settings">
            <p>Open <strong>Spectranox Settings</strong> from the app bar.</p>
            <dl className="so-dl">
              <div><dt>AI</dt><dd>Where the assistant runs: on this computer, in Spectranox Cloud, or with your own provider.</dd></div>
              <div><dt>License</dt><dd>Your edition, your credits and your device ID.</dd></div>
              <div><dt>Permitted targets</dt><dd>What you may scan, if limits are set for you.</dd></div>
              <div><dt>Privacy and feedback</dt><dd>Which reports are sent, and a way to write to us.</dd></div>
              <div><dt>Notices</dt><dd>Messages about your licence and updates.</dd></div>
            </dl>
          </Sec>

          <Sec id="updates">
            <p>The system looks for updates soon after it starts and every 12 hours. To look yourself, open <strong>Settings, Updates</strong>.</p>
            <p>Every update is signed. The system refuses one that is not from Spectranox.</p>
            <p className="so-note">Started from a USB stick without persistence, an update lasts until you shut down.</p>
          </Sec>

          <Sec id="targets">
            <p className="so-note is-stop">Test only systems you own, or have written permission to test. Anything else can be a crime.</p>
            <p>Your licence can come with a list of allowed or blocked targets. You see it under <strong>Settings, Permitted targets</strong>.</p>
          </Sec>

          <Sec id="emergency">
            <p>To take the computer off every network at once, open the Root Terminal and type:</p>
            <Cmd>sudo protocol lockdown</Cmd>
            <p>Nothing is deleted. To connect again, restart or type:</p>
            <Cmd>sudo protocol lockdown stop</Cmd>
            <Screen src={settingsScreen} w={1400} h={788} alt="The Emergency protocols page in Spectranox Settings" />
            <p className="so-note is-stop"><span><strong>“Doomsday” is different.</strong> It is permanent, it also ends the licence on that computer, and only its one-time recovery code brings it back. Read its page in Settings first.</span></p>
          </Sec>

          <Sec id="problems">
            <dl className="so-dl">
              <div><dt>The key is not recognised</dt><dd>Check each group against your account. Copy it from there, not from a message.</dd></div>
              <div><dt>It cannot reach the licence server</dt><dd>Some campus and office networks block it. Try your phone’s hotspot.</dd></div>
              <div><dt>It asks for the key again</dt><dd>The licence may have ended or been paused. Its state is shown in your account.</dd></div>
              <div><dt>No Wi-Fi networks</dt><dd>Turn Wi-Fi on with the computer’s own key or switch, or plug in a cable.</dd></div>
            </dl>
            <p>Still stuck? <Link className="so-link" to={to('support')}>Contact support</Link>.</p>
          </Sec>
        </div>
      </div>
    </>
  )
}

/* --------------------------------------------------------------- verify --- */

const GROUPS = FINGERPRINT.match(/.{8}/g)
const IMG = 'spectranox-1.0-amd64.iso'

const Result = ({ state, title, children }) => {
  const I = state === 'ok' ? CheckCircle2 : state === 'bad' ? XCircle : Circle
  return <li className={state ? `is-${state}` : ''}><I aria-hidden /><div><b>{title}</b>{children}</div></li>
}

function Checker() {
  const [files, setFiles] = useState({})
  const [res, setRes] = useState(null)
  const [over, setOver] = useState(false)
  const [pasted, setPasted] = useState('')
  const [odd, setOdd] = useState('')

  const take = async (list) => {
    const next = { ...files }
    const strange = []
    for (const f of list) {
      const k = kindOf(f.name)
      if (k && f.size < 100000) next[k] = f
      else strange.push(f.name)
    }
    setOdd(strange.length ? (strange.some((n) => /\.iso$/i.test(n)) ? 'The image itself is not needed here, only the three small files beside it.' : `Not one of the three files: ${strange.slice(0, 2).join(', ')}`) : '')
    setFiles(next)
    setPasted('')
    if (!next.key || !next.sum || !next.sig) { setRes(null); return }
    const [pem, sumBuf, sig] = await Promise.all([next.key.text(), next.sum.arrayBuffer(), next.sig.arrayBuffer()])
    const { der, print } = await fingerprintOf(pem)
    const key = print === FINGERPRINT
    const signed = key ? await signedBy(der, sig, sumBuf) : false
    setRes({ key, signed, sum: readSum(new TextDecoder().decode(sumBuf)) })
  }

  const have = ['key', 'sum', 'sig'].filter((k) => files[k])
  const good = res?.key && res.signed === true && res.sum
  const mine = findSum(pasted)
  const same = good && mine ? mine === res.sum.sum : null
  const bad = res && (!res.key || res.signed === false || (res.signed && !res.sum) || same === false)
  const name = good ? res.sum.name : IMG
  const safeName = /^[A-Za-z0-9._-]+$/.test(name) ? name : IMG

  if (!canCheck()) return <p className="so-note is-warn" style={{ marginTop: 24 }}>This check needs a secure (https) connection. Open this page as spectranox.in, or use the commands below.</p>
  return (
    <>
      <div className="so-check">
        <label className={`so-drop ${over ? 'is-over' : ''}`}
          onDragOver={(e) => { e.preventDefault(); setOver(true) }} onDragLeave={() => setOver(false)}
          onDrop={(e) => { e.preventDefault(); setOver(false); take([...e.dataTransfer.files]) }}>
          <input type="file" multiple onChange={(e) => { const l = [...e.target.files]; e.target.value = ''; take(l) }} />
          <Download aria-hidden />
          <b>{have.length === 3 ? 'Check other files' : have.length ? `${3 - have.length} more to go` : 'Choose the three small files'}</b>
          <small>They end in .sha512, .sha512.sig and <span style={{ whiteSpace: 'nowrap' }}>.guard-public.pem</span></small>
          {odd && <small role="alert" style={{ color: '#ffc76b' }}>{odd}</small>}
        </label>
        <ol className="so-res" aria-live="polite">
          <Result state={!res ? '' : res.key ? 'ok' : 'bad'} title={!res ? 'Is the key ours?' : res.key ? 'The key is ours' : 'This is not our key'}>
            <p>{!res ? 'Its fingerprint must be the one above.' : res.key ? 'Its fingerprint is the one above.' : 'The key file does not have the fingerprint above. Do not use this copy.'}</p>
          </Result>
          <Result state={!res || !res.key || res.signed === null ? '' : res.signed && res.sum ? 'ok' : 'bad'}
            title={res?.key && res.signed === null ? 'Your browser cannot check this' : res?.key && !(res.signed && res.sum) ? 'The signature is wrong' : res?.key ? 'The checksum is signed by us' : 'Is the checksum signed by us?'}>
            <p>{res?.key && res.signed === null ? 'Update your browser, or use the commands below.' : res?.key && !(res.signed && res.sum) ? 'The checksum was changed after we signed it. Do not use this copy.' : res?.key ? 'Nobody has changed it.' : 'The signature shows if somebody changed it.'}</p>
          </Result>
          <Result state={same === null ? '' : same ? 'ok' : 'bad'} title={same === false ? 'The image is different' : same ? 'The image matches' : 'Does the image match?'}>
            {!good && <p>Your own computer does this last step.</p>}
            {good && (
              <>
                <p>In Windows, open Terminal in the folder of the image and run this. It takes a few minutes.</p>
                <div style={{ marginTop: 10 }}><Cmd>{`certutil -hashfile ${safeName} SHA512`}</Cmd></div>
                <label><textarea className="so-hash" spellCheck="false" aria-label="Paste the result" placeholder="Paste the result here" value={pasted} onChange={(e) => setPasted(e.target.value)} /></label>
                {pasted.trim() && !mine && <p role="alert" style={{ color: '#ffc76b' }}>That is not a full SHA-512 result. It has 128 letters and numbers.</p>}
              </>
            )}
          </Result>
        </ol>
      </div>
      {same && <p className="so-verdict is-ok" role="status"><ShieldCheck aria-hidden />Genuine. This is our image, unaltered.</p>}
      {bad && <p className="so-verdict is-bad" role="alert"><XCircle aria-hidden />{same === false ? 'Do not use this copy. Download it again; if it fails again, tell us where you got it.' : 'Do not use this copy. Delete it, and tell us where you got it.'}</p>}
    </>
  )
}

function Verify() {
  return (
    <>
      <h1>Check your download</h1>
      <p className="so-lead">A changed copy can look exactly like ours. This tells them apart.</p>
      <section className="so-print" aria-labelledby="fp">
        <div className="so-print-top"><h2 id="fp">Our key fingerprint</h2><CopyButton className="so-btn is-line" text={FINGERPRINT} label="Copy" /></div>
        <p className="so-print-val" aria-label={GROUPS.join(' ')}>{GROUPS.map((g, i) => <span key={i} aria-hidden>{g}</span>)}</p>
        <p className="so-print-note">Trust it only here. Type <strong>spectranox.in/securityos/verify</strong> into your browser yourself, never from a link that came with a download.</p>
      </section>
      <section className="so-gap" aria-labelledby="chk">
        <h2 id="chk">Check it here</h2>
        <p style={{ marginTop: 10 }}>The files stay on your computer. Nothing is uploaded.</p>
        <Checker />
        <details className="so-more">
          <summary>Check with commands instead (Linux)</summary>
          <div>
            <p>Run these in the folder of the image. First, this must print the fingerprint above:</p>
            <Cmd>{`openssl pkey -pubin -in ${IMG}.guard-public.pem -outform DER | sha256sum`}</Cmd>
            <p>This must say “Signature Verified Successfully”:</p>
            <Cmd>{`openssl pkeyutl -verify -pubin -inkey ${IMG}.guard-public.pem -rawin -in ${IMG}.sha512 -sigfile ${IMG}.sha512.sig`}</Cmd>
            <p>And this must say “OK”:</p>
            <Cmd>{`sha512sum -c ${IMG}.sha512`}</Cmd>
          </div>
        </details>
      </section>
    </>
  )
}

/* -------------------------------------------------------------- privacy --- */

const Ticks = ({ no, items }) => (
  <ul className={`so-ticks ${no ? 'is-no' : ''}`}>{items.map((t, i) => <li key={i}>{no ? <Ban aria-hidden /> : <Check aria-hidden />}<span>{t}</span></li>)}</ul>
)

function Privacy() {
  return (
    <>
      <h1>Security OS privacy</h1>
      <p className="so-lead">What the system sends to Spectranox, and what it does not.</p>
      <p className="so-soft" style={{ marginTop: 14, fontSize: 15 }}>Last updated: December 24, 2026</p>

      <div className="so-two so-gap" style={{ marginTop: 52 }}>
        <section><h2>Sent to run your licence</h2>
          <Ticks items={[
            'A one-way code made from your licence key, not the key itself',
            'A device ID: a one-way code made from hardware numbers. It does not name you or the computer',
            'The system version, the time, and what happened, such as “activated”',
            'When something costs credits: which tool or feature it was',
            'While you are connected: your edition, the AI mode and model size, whether it runs from a USB stick, and whether the scan limits are working',
          ]} />
        </section>
        <section><h2>Never sent in reports</h2>
          <Ticks no items={[<>Your prompts to the AI, unless you <Link className="so-link" to="#remote">save conversations</Link></>, 'What is in your files', 'Your user name or computer name', 'Your licence key', <>The targets you scan, with <Link className="so-link" to="#scan">one exception</Link></>]} />
        </section>
      </div>

      <div className="so-gap">
        <section className="so-sec"><h2>You choose the reports</h2>
          <dl className="so-dl">
            <div><dt>Off</dt><dd>No error or usage reports. The licence messages above and security reports are still sent.</dd></div>
            <div><dt>Error reports</dt><dd>On from the start. When one of our programs fails: which one, the kind of error, a short cleaned-up message, where in our code it happened, the one-way code of your key, your edition, the AI mode and model size, and the Python version. Also, when you change the AI settings: the mode, provider and model size you chose.</dd></div>
            <div><dt>With usage summary</dt><dd>Now and then also the versions, a hardware summary and the AI settings in use.</dd></div>
          </dl>
          <p>Change it under <strong>Settings, Privacy and feedback</strong>. An organisation that manages your licence can fix this choice for you.</p>
        </section>

        <section className="so-sec"><h2>Security reports</h2>
          <p>The system tells us when one of its own files was changed, when it refuses a settings file or update that is not from us, when an update was installed or failed, and when a licence key was refused.</p>
        </section>

        <section className="so-sec" id="scan"><h2>If scan limits are set for your licence</h2>
          <p>Your licence can come with rules about what may be scanned. When the rules ask for reports, each blocked attempt is sent to us: the tool, <strong>the target</strong> and the rule that stopped it. Scans that are allowed are not reported.</p>
        </section>

        <section className="so-sec"><h2>The AI assistant</h2>
          <dl className="so-dl">
            <div><dt>On your computer</dt><dd>Your prompts stay there, unless you turn on saving or remote control below.</dd></div>
            <div><dt>Spectranox Cloud</dt><dd>Your prompt is sent to our servers to be answered. Answering it does not store the prompt or the answer. We do record how much was used, when, the model and the credits.</dd></div>
            <div><dt>Your own provider</dt><dd>Your prompts go to the company you chose, under its own privacy policy.</dd></div>
          </dl>
        </section>

        <section className="so-sec" id="remote"><h2>Saved conversations and remote control</h2>
          <p>Both are <strong>off until you turn them on</strong>, on the laptop itself. You can turn them off there at any time.</p>
          <dl className="so-dl">
            <div><dt>What is saved</dt><dd>While they are on, your conversations are copied to your account: what you wrote, the answers, the tools that ran and their results. Passwords and keys we recognise are removed first.</dd></div>
            <div><dt>Who can read them</dt><dd>Only you, signed in to your account. Our administration screens do not show them.</dd></div>
            <div><dt>How it connects</dt><dd>The laptop only reaches out. Nothing on it waits for connections from the internet.</dd></div>
            <div><dt>Risky steps</dt><dd>They still wait for your Allow, on the laptop or on the website page.</dd></div>
          </dl>
        </section>

        <section className="so-sec"><h2>Your account</h2>
          <p>Your name, e-mail address and phone number belong to your account. They are used to show you your licence and to reset the system password. They are kept apart from the licence records.</p>
          <p>The password you set on the computer never leaves it. Only a one-way proof of it is sent.</p>
          <p>If you send feedback from Settings, we get what you wrote, your rating, the one-way code of your key, your edition and AI mode, and an e-mail address or system details if you add them.</p>
        </section>

        <section className="so-sec"><h2>Where it goes</h2>
          <p>Licence records, reports and any conversations you save are kept in a Google Firebase database that we run. As with any connection, the servers can see your internet address. Devices cannot read each other’s reports.</p>
        </section>

        <section className="so-sec"><h2>Your questions and requests</h2>
          <p>To ask for a copy of your data, or for it to be corrected or deleted, write to <a className="so-link" href={`mailto:${site.email}`}>{site.email}</a>. Our general <Link className="so-link" to="/privacy">privacy policy</Link> also applies, and covers this website.</p>
        </section>
      </div>
    </>
  )
}

/* -------------------------------------------------------------- support --- */

function Support() {
  const mail = `mailto:${site.email}?subject=${encodeURIComponent('Security OS support')}&body=${encodeURIComponent('Device ID: \n\nWhat happened: \n')}`
  return (
    <>
      <h1>Support</h1>
      <p className="so-lead">Tell us your device ID and what happened. The ID lets us find your computer without knowing anything else about it.</p>
      <div className="so-btns">
        <a className="so-btn" href={mail}><Mail size={19} aria-hidden />E-mail us</a>
        <a className="so-btn is-line" href={`tel:${site.phone.replace(/\s/g, '')}`}><Phone size={19} aria-hidden />{site.phone}</a>
      </div>
      <p className="so-soft" style={{ marginTop: 16 }}>{site.email}</p>
      <div className="so-two so-gap">
        <section><h2>Find your device ID</h2>
          <dl className="so-dl" style={{ marginTop: 20 }}>
            <div style={{ display: 'block' }}><dt>On the licence screen</dt><dd>Press “Where can I find my key?”. The ID is on that page.</dd></div>
            <div style={{ display: 'block' }}><dt>On the desktop</dt><dd>Open Settings, then License.</dd></div>
          </dl>
        </section>
        <section><h2>Keep these to yourself</h2>
          <ul className="so-ticks is-no">
            <li><X aria-hidden /><span>Your full licence key. The last five characters are enough.</span></li>
            <li><X aria-hidden /><span>Your passwords and recovery codes. We never ask for them.</span></li>
          </ul>
        </section>
      </div>
      <p className="so-note so-gap">Many answers are already in the <Link className="so-link" to={`${to('documentation')}#problems`}>help pages</Link>.</p>
    </>
  )
}

const PAGES = { '': Overview, license: Licence, documentation: Help, verify: Verify, privacy: Privacy, support: Support }

export default function SecurityOs() {
  const page = (useParams().page || '').toLowerCase()
  const { hash } = useLocation()
  /* After ScrollToTop, which returns every new page to its top twice. */
  useEffect(() => {
    if (!hash) return undefined
    const t = setTimeout(() => document.getElementById(hash.slice(1))?.scrollIntoView(), 90)
    return () => clearTimeout(t)
  }, [hash, page])
  const Page = Object.hasOwn(PAGES, page) ? PAGES[page] : null
  if (!Page) return <NotFound />
  return (
    <main className="so">
      <Seo path={to(page)} />
      <div className="so-wrap"><Tabs page={page} /><Page /></div>
    </main>
  )
}
