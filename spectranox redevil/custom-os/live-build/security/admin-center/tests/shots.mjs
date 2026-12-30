// Full-size pictures of the console's pages, taken with a headless browser on this PC.
//
//   node shots.mjs BASE_URL OUT_DIR PLAN.json
//
// Signs in with SPX_EMAIL / SPX_PASSWORD from the environment (the trial's throwaway account),
// then for every entry of the plan opens the page, optionally runs a step in it, and saves a PNG.
// A plan entry: {"name": "licences", "hash": "#/licenses", "height": 900, "width": 1440, "phone": true,
//                "run": "JavaScript run in the page, may be async", "wait": 600}
// "phone": the page is told it is a touch device ("width" is then usually 390).
// No dependencies: it talks to the browser's debugging port with Node's own WebSocket.
import { spawn } from 'node:child_process';
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync, rmSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const [base, outDir, planFile] = process.argv.slice(2);
if (!base || !outDir || !planFile) { console.error('usage: node shots.mjs BASE_URL OUT_DIR PLAN.json'); process.exit(2); }
const plan = JSON.parse(readFileSync(planFile, 'utf8'));
const browsers = ['C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe', 'C:/Program Files/Google/Chrome/Application/chrome.exe',
  '/usr/bin/chromium', '/usr/bin/google-chrome'];
const exe = process.env.SPX_BROWSER || browsers.find((p) => existsSync(p));
if (!exe) { console.error('no Chromium-based browser found; set SPX_BROWSER'); process.exit(1); }
const port = 9300 + Math.floor(Math.random() * 500);
const profile = mkdtempSync(join(tmpdir(), 'spx-shots-'));
mkdirSync(outDir, { recursive: true });
// A headless window counts as hidden or covered: the browser then slows its timers and stops
// drawing, and taking a picture waits up to a minute for a frame (seen on Windows; SPX_TIMING=1
// shows it in the "capture" step). These switches keep it drawing at full speed.
const child = spawn(exe, ['--headless=new', `--remote-debugging-port=${port}`, `--user-data-dir=${profile}`, '--no-first-run', '--no-default-browser-check',
  '--disable-gpu', '--hide-scrollbars', '--window-size=1440,900', '--disable-background-timer-throttling', '--disable-renderer-backgrounding',
  '--disable-backgrounding-occluded-windows', '--disable-features=IntensiveWakeUpThrottling,CalculateNativeWinOcclusion', 'about:blank'], { stdio: 'ignore' });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function target() {
  for (let i = 0; i < 60; i += 1) {
    try {
      const list = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
      const page = list.find((t) => t.type === 'page');
      if (page) return page.webSocketDebuggerUrl;
    } catch (err) { /* not up yet */ }
    await sleep(250);
  }
  throw new Error('the browser did not start');
}

let failed = 0;
try {
  const ws = new WebSocket(await target());
  await new Promise((resolve, reject) => { ws.onopen = resolve; ws.onerror = reject; });
  let next = 0;
  const waiting = new Map();
  const problems = [];
  ws.onmessage = (event) => {
    const msg = JSON.parse(event.data);
    if (msg.id && waiting.has(msg.id)) { const { resolve, reject } = waiting.get(msg.id); waiting.delete(msg.id); if (msg.error) reject(new Error(msg.error.message)); else resolve(msg.result); }
    if (msg.method === 'Runtime.exceptionThrown') problems.push('exception: ' + (msg.params.exceptionDetails.exception?.description || msg.params.exceptionDetails.text));
    if (msg.method === 'Runtime.consoleAPICalled' && msg.params.type === 'error') problems.push('console.error: ' + msg.params.args.map((a) => a.value || a.description).join(' '));
    if (msg.method === 'Log.entryAdded' && msg.params.entry.level === 'error' && !/runtime\.lastError/.test(msg.params.entry.text)) problems.push('log: ' + msg.params.entry.text + ' ' + (msg.params.entry.url || ''));
  };
  const send = (method, params = {}) => new Promise((resolve, reject) => { const id = (next += 1); waiting.set(id, { resolve, reject }); ws.send(JSON.stringify({ id, method, params })); });
  const evaluate = async (expression) => {
    const r = await send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
    if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text);
    return r.result.value;
  };
  const settle = async (extra = 500) => {
    for (let i = 0; i < 80; i += 1) {
      const busy = await evaluate("!!document.querySelector('.loading, .boot') || document.readyState !== 'complete'");
      if (!busy) break;
      await sleep(150);
    }
    await sleep(extra);
  };
  await send('Page.enable'); await send('Runtime.enable'); await send('Log.enable');
  const size = async (width, height, phone = false) => {
    await send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: phone });
    await send('Emulation.setTouchEmulationEnabled', { enabled: phone });
  };
  await size(1440, 900);
  await send('Page.navigate', { url: base + '/' });
  await settle();
  if (process.env.SPX_PASSWORD_FILE) process.env.SPX_PASSWORD = readFileSync(process.env.SPX_PASSWORD_FILE, 'utf8').trim();
  if (process.env.SPX_EMAIL) {
    const status = await evaluate(`fetch('/api/login', {method: 'POST', headers: {'Content-Type': 'application/json'}, credentials: 'same-origin',
      body: JSON.stringify({email: ${JSON.stringify(process.env.SPX_EMAIL)}, password: ${JSON.stringify(process.env.SPX_PASSWORD || '')}})}).then((r) => r.status)`);
    if (status !== 200) throw new Error('sign-in failed with status ' + status);
  }
  // SPX_TIMING=1 prints how long each step of a picture took (to find out why a run is slow).
  const timing = process.env.SPX_TIMING ? [] : null;
  const step = async (name, work) => {
    const started = Date.now();
    const result = await work();
    if (timing) timing.push(name + ' ' + (Date.now() - started) + ' ms');
    return result;
  };
  for (const shot of plan) {
    const before = problems.length;
    if (timing) timing.length = 0;
    await size(shot.width || 1440, shot.height || 900, !!shot.phone);
    if (shot.signout) { await evaluate("fetch('/api/session').then((r) => r.json()).then((s) => fetch('/api/logout', {method: 'POST', headers: {'Content-Type': 'application/json', 'X-CSRF-Token': s.csrf || ''}, body: '{}'}))"); }
    await step('blank', () => send('Page.navigate', { url: 'about:blank' }));          // a full load every time, whatever the last page left
    await sleep(120);
    await step('open', () => send('Page.navigate', { url: base + '/' + (shot.hash || '') }));
    await step('settle', () => settle(shot.wait || 500));
    if (shot.run) { await step('run', () => evaluate(`(async () => { ${shot.run} })()`)); await step('settle', () => settle(shot.wait || 500)); }
    // A slide or fade that is still running holds the picture back for up to a minute in a
    // headless browser (and would be caught half-way): bring every one of them to its end first.
    // A graph draws on the frame after it gets its width, so it can start growing after this
    // step began: finish what runs, wait a few frames, and again, until nothing is running.
    await step('still', () => evaluate(`(async () => {
      for (let round = 0; round < 6; round += 1) {
        const running = document.getAnimations();
        running.forEach((a) => { try { a.finish(); } catch (err) { /* one that never ends */ } });
        // Two frames, or 150 ms where the browser draws none (a frame is not promised).
        await new Promise((r) => { const t = setTimeout(r, 150); requestAnimationFrame(() => requestAnimationFrame(() => { clearTimeout(t); setTimeout(r, 40); })); });
        if (!running.length && !document.getAnimations().length) break;
      }
    })()`));
    const png = await step('capture', () => send('Page.captureScreenshot', { format: 'png' }));
    writeFileSync(join(outDir, shot.name + '.png'), Buffer.from(png.data, 'base64'));
    const fresh = problems.slice(before);
    failed += fresh.length;
    console.log(shot.name + '.png' + (fresh.length ? '   PROBLEMS: ' + fresh.join(' | ') : '') + (timing ? '   [' + timing.join(', ') + ']' : ''));
  }
  ws.close();
} catch (err) {
  console.error('failed: ' + err.message);
  failed += 1;
} finally {
  child.kill();
  await sleep(400);
  try { rmSync(profile, { recursive: true, force: true }); } catch (err) { /* the browser may still hold a file for a moment */ }
}
process.exit(failed ? 1 : 0);
