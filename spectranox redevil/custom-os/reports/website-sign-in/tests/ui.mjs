import { launch, sleep } from 'file:///D:/newprojects/spectranoxs-7-8-26/local-qa/cdp.mjs'
import http from 'node:http'; import crypto from 'node:crypto'; import fs from 'node:fs'; import { execFileSync } from 'node:child_process'
const S = JSON.parse(fs.readFileSync('F:/tmp-oslink-test/seed.json')); const SITE = 'http://localhost:8097'
const OUT = 'D:/artex/spectranox redevil/custom-os/reports/website-sign-in/'
const sql = (q) => execFileSync('C:/xampp/mysql/bin/mysql.exe', ['-uroot', '-N', 'spectranox_oslink_test', '-e', q]).toString()
const W = +process.argv[2], H = +process.argv[3], T = String(W), light = process.argv[4] === 'light', tag = light ? T + '-light' : T
let n = 0, bad = 0; const ok = (m, c, x = '') => { n++; if (!c) bad++; console.log(c ? 'PASS' : 'FAIL', m, c ? '' : JSON.stringify(x).slice(0, 300)) }
class Laptop {
  constructor(lic = 'L1', m = 'a', finish = true) { this.secret = crypto.randomBytes(32).toString('hex'); this.finish = finish; this.p = { key_hash: S[lic].hash, machine: m.repeat(24), token: crypto.createHmac('sha256', S[lic].key).update('spectranox-account-v1').digest('hex') } }
  listen() { return new Promise((r) => { this.srv = http.createServer(async (q, a) => { const c = new URL(q.url, 'http://x').searchParams.get('code'); a.writeHead(302, { Location: SITE + '/os' }); a.end(); if (q.url.startsWith('/done') && this.finish) { await sleep(900); this.fin = await this.call('finish', { code: c }) } }).listen(0, '127.0.0.1', () => { this.port = this.srv.address().port; r() }) }) }
  async call(action, x = {}) { return (await fetch(SITE + '/api/os-link.php', { method: 'POST', body: JSON.stringify({ action, ...this.p, laptop: this.secret, ...x }) })).json() }
  async url(to = 'plans') { const d = await this.call('ticket', { to, port: this.port }); if (!d.url) throw new Error(JSON.stringify(d)); return d.url }
}
const clear = () => sql('delete from rate_limit; delete from security_block')
const signin = async (n) => (await (await fetch(SITE + '/api/login.php', { method: 'POST', body: JSON.stringify({ email: n + '.oslinktest@example.com', password: 'Mango-tree-417' }) })).json()).user.session_id
clear(); sql("delete from licence_order")
const b = await launch({ width: W, height: H }); 
const until = async (expr, ms = 9000) => { for (let i = 0; i < ms / 150; i++) { try { if (await b.ev(expr)) return true } catch { /* leaving */ } await sleep(150) } return false }
const text = () => b.ev('document.body.innerText'); const has = (t, ms) => until(`document.body.innerText.includes(${JSON.stringify(t)})`, ms)
const press = async (t) => { await b.ev(`(()=>{const e=[...document.querySelectorAll('button,a')].filter(e=>e.offsetParent&&e.innerText.trim()===${JSON.stringify(t)}).pop();if(!e)throw new Error('no '+${JSON.stringify(t)});e.setAttribute('data-press','1')})()`); await b.click('[data-press]'); await b.ev(`document.querySelectorAll('[data-press]').forEach(e=>e.removeAttribute('data-press'))`).catch(() => {}) }
const shot = async (n) => { await sleep(900); const over = await b.ev('document.documentElement.scrollWidth-innerWidth'); ok(`${n}: nothing wider than the screen`, over <= 0, over); await b.shot(`${OUT}${tag}-${n}.png`) }
const path = () => b.ev('location.pathname+location.search+location.hash')
await b.nav(SITE + '/login'); if (light) await b.ev("localStorage.setItem('sx-theme','light')")
const L = new Laptop(); await L.listen()
await b.nav(await L.url('buy:security')); ok('first visit asks to sign in', await has('Sign in once'), await text()); ok('ticket gone from the address', (await path()) === '/os', await path()); ok('ticket gone from storage', (await b.ev("sessionStorage.getItem('os_ticket')")) === null)
const hist = (await b.s('Page.getNavigationHistory')).entries.map((e) => e.url).join(' '); ok('ticket gone from the history', !hist.includes('t='), hist); await shot('1-first-visit')
await press('Sign in'); ok('sign-in page', await has('Sign in to get your Security OS licence')); await b.type('input[name=email]', 'asha.oslinktest@example.com'); await b.type('input[name=password]', 'Mango-tree-417'); await shot('2-sign-in'); await press('Log in')
ok('back to connect', await has('Connect this laptop?')); await shot('3-connect'); await press('Connect'); ok('waits for the laptop', await has('Connecting your laptop')); ok('connected', await has('Your laptop is connected')); await b.shot(`${OUT}${tag}-4-connected.png`)
ok('goes on to the chosen plan', await until("location.pathname==='/portal/security-os/buy/security'"), await path()); ok('laptop finished', L.fin?.ok, L.fin)
await b.nav(SITE + '/portal/settings?section=security'); ok('list on the account page', await has('Computer AAAAAA')); await b.ev("document.getElementById('laptops').scrollIntoView({block:'center'})"); await shot('5-account-page-list')
// second visit, another browser state: nobody signed in
const full = await b.ev("localStorage.getItem('session_id')"); await b.ev("localStorage.removeItem('session_id')")
await b.nav(await L.url('plans')); ok('second visit goes straight in', await until("location.pathname==='/portal/security-os'")); ok('plans shown', await has('Your edition')); ok('says who', await has('Opened from your laptop as Asha Oslinktest')); await shot('6-second-visit-plans')
ok('own full session elsewhere still works', (await (await fetch(SITE + '/api/get-users.php', { headers: { 'X-Session-Id': full } })).json()).success)
const lap = await b.ev("localStorage.getItem('session_id')")
await b.nav(await L.url('buy:enterprise')); ok('payment page', await has('Your order')); await shot('7-payment-page'); await press(`Continue to pay ₹16,499`); ok('order placed, QR shown', await has('Pay for your licence')); await shot('8-pay'); await press('Cancel order'); ok('cancel asks to confirm', await has("Confirm it's you")); ok('still in the session', !!(await b.ev("localStorage.getItem('session_id')")))
await b.nav(await L.url('account')); ok('account', await has('a***@example.com')); await shot('9-account')
await b.nav(SITE + '/portal/messages'); ok('private page asks to confirm', await has('This page has private details')); ok('not signed out by it', !!(await b.ev("localStorage.getItem('session_id')"))); await shot('10-confirm'); 
await b.ev(`[...document.querySelectorAll('main button')].find(e=>e.innerText.trim()==='Sign in').click()`); await until("location.pathname==='/login'"); await sleep(400); await b.type('input[name=email]', 'asha.oslinktest@example.com'); await b.type('input[name=password]', 'Mango-tree-417'); await press('Log in'); ok('comes back to the same page', await until("location.pathname==='/portal/messages'"), await path()); 
const mine = await b.ev("localStorage.getItem('session_id')"); ok('full session now', mine !== lap); await b.nav(await L.url('plans')); ok('own full session is kept', await until("location.pathname==='/portal/security-os'") && (await b.ev("localStorage.getItem('session_id')")) === mine)
// another account in this browser
clear(); const bela = await signin('bela'); await b.ev(`localStorage.setItem('session_id','${bela}')`); await b.nav(await L.url('plans')); ok('asks which account', await has('Which account?')); ok('not overwritten', (await b.ev("localStorage.getItem('session_id')")) === bela); await shot('11-which-account'); await press('Stay in this one'); await until("location.pathname==='/portal/security-os'"); ok('stays', (await b.ev("localStorage.getItem('session_id')")) === bela)
await b.nav(await L.url('plans')); await has('Which account?'); await press("Use the laptop's account"); ok('switches', await has('Opened from your laptop as Asha')); await press('Not you? Sign out'); await has('Log'); await sleep(500)
// refusals
await b.ev("localStorage.removeItem('session_id')"); const u = await L.url('plans'); await b.nav(u); await until("location.pathname==='/portal/security-os'"); await b.ev("localStorage.removeItem('session_id')"); await b.nav(SITE + '/contact'); await b.nav(u); ok('used ticket', await has('has been used or is too old')); await shot('12-used-ticket'); await press('Go on to the website'); ok('goes on', await until("location.pathname==='/securityos/license'"), await path())
const boss = await signin('boss'); await b.ev(`localStorage.setItem('session_id','${boss}')`); const M = new Laptop('L2', 'b', false); await M.listen(); await b.nav(await M.url('plans')); ok('team account', await has('Team account')); await shot('13-team-account')
const a2 = await signin('asha'); await b.ev(`localStorage.setItem('session_id','${a2}')`); await b.nav(await M.url('account')); ok('asked to connect', await has('Connect this laptop?'), [await path(), await text()]); await press('Connect'); ok('laptop never confirms: says so', await has('could not be connected', 15000)); await shot('14-not-connected'); await press('Go on to the website'); ok('and goes on', await until("location.pathname==='/portal/settings'"), await path()); ok('nothing connected', (await M.call('status')).linked === false)
await b.nav(await M.url('plans')); await has('Connect this laptop?'); await press('Not now'); ok('not now goes on', await until("location.pathname==='/portal/security-os'"))
await b.ev("localStorage.removeItem('session_id')"); await b.nav(await M.url('buy:security:ny2027')); await has('Sign in once'); await press('Create an account'); ok('sign-up keeps the choice', await has('Then choose your Security OS licence') && (await b.ev("sessionStorage.getItem('os_connect')")).includes('/buy/security?offer=ny2027'))
console.log('console errors:', b.logs.filter((l) => !/favicon/.test(l)).slice(0, 12)); console.log(n - bad, 'of', n)
b.close(); L.srv.close(); M.srv.close(); await sleep(300); process.exit(0)
