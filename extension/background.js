// ARTEX Traffic Capture — background service worker.
//
// Captures the network activity of one tab through the chrome.debugger API
// (Network domain) and pushes text request/response pairs to the ARTEX
// ingest endpoint in batches. State lives in chrome.storage.session so the
// popup and the (short-lived) service worker share one view; the queue is
// deliberately in-memory — a browser restart drops unsent entries, which is
// the acceptable failure mode for a manual capture session.

const FLUSH_AT = 10; // entries per batch
// JavaScript string length, in UTF-16 code units, not bytes. The server
// ingest cap is 256 KiB of bytes and remains the backstop.
const MAX_BODY = 256 * 1024;
const MAX_TRACKED = 500; // unfinished requests kept in memory
const EXTRA_WAIT_MS = 500; // longest wait for the headers of an *ExtraInfo event
const SKIP_MIME = ["image/", "font/", "audio/", "video/", "application/octet-stream"];
const SENSITIVE_HEADERS = new Set(["authorization", "proxy-authorization", "cookie", "set-cookie"]);
const REDACTED_MARKER = "[REDACTED]";

function normalizeHost(host) {
  let h = String(host || "").trim().toLowerCase();
  if (h.startsWith("[") && h.endsWith("]")) h = h.slice(1, -1);
  return h.replace(/\.+$/, "");
}

function isLoopbackHost(host) {
  const h = normalizeHost(host);
  if (h === "localhost" || h === "::1" || h === "0:0:0:0:0:0:0:1") return true;
  const m = /^127\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h);
  if (!m) return false;
  return Number(m[1]) <= 255 && Number(m[2]) <= 255 && Number(m[3]) <= 255;
}

function parseHttpUrl(raw) {
  const text = String(raw || "").trim();
  if (!text) return null;
  if (typeof URL === "function") {
    try {
      const u = new URL(text);
      const protocol = u.protocol.toLowerCase();
      if (protocol !== "http:" && protocol !== "https:") return null;
      const hostname = normalizeHost(u.hostname);
      if (!hostname) return null;
      const port = u.port || "";
      const effectivePort = port || (protocol === "https:" ? "443" : "80");
      return {
        protocol,
        hostname,
        port,
        effectivePort,
        hasUserinfo: Boolean(u.username || u.password),
      };
    } catch (_) {
      return null;
    }
  }
  const m = /^(https?):\/\/([^/?#]+)/i.exec(text);
  if (!m) return null;
  const protocol = m[1].toLowerCase() + ":";
  let authority = m[2];
  let hasUserinfo = false;
  const at = authority.lastIndexOf("@");
  if (at >= 0) {
    hasUserinfo = true;
    authority = authority.slice(at + 1);
  }
  let host = authority;
  let port = "";
  if (authority.startsWith("[")) {
    const end = authority.indexOf("]");
    if (end < 0) return null;
    host = authority.slice(1, end);
    const rest = authority.slice(end + 1);
    if (rest.startsWith(":")) port = rest.slice(1);
    else if (rest !== "") return null;
  } else {
    const colon = authority.lastIndexOf(":");
    if (colon >= 0) {
      host = authority.slice(0, colon);
      port = authority.slice(colon + 1);
    }
  }
  if (port && !/^\d{1,5}$/.test(port)) return null;
  const hostname = normalizeHost(host);
  if (!hostname) return null;
  const effectivePort = port || (protocol === "https:" ? "443" : "80");
  const defaultPort = protocol === "https:" ? "443" : "80";
  return { protocol, hostname, port: port === defaultPort ? "" : port, effectivePort, hasUserinfo };
}

function validateServerUrl(raw) {
  const cleaned = String(raw || "").trim().replace(/\/+$/, "");
  const parsed = parseHttpUrl(cleaned);
  if (!parsed) {
    return { ok: false, error: "Invalid ARTEX URL (must start with https:// or loopback http://)." };
  }
  if (parsed.hasUserinfo) {
    return { ok: false, error: "ARTEX URL must not include embedded credentials." };
  }
  if (parsed.protocol === "http:" && !isLoopbackHost(parsed.hostname)) {
    return {
      ok: false,
      error: "Plain http:// ARTEX URL is only allowed for loopback hosts (localhost, 127.0.0.1, [::1]); use https:// for remote servers.",
    };
  }
  return { ok: true, url: cleaned, parsed };
}

function parseAllowedHosts(raw) {
  const list = Array.isArray(raw) ? raw : String(raw || "").split(/[\s,]+/);
  const out = [];
  const seen = new Set();
  for (const item of list) {
    let token = String(item || "").trim().toLowerCase();
    if (!token) continue;
    if (token.startsWith("*.")) {
      const base = normalizeHost(token.slice(2));
      if (!base || base.includes("*") || base.includes("/") || !base.includes(".")) continue;
      token = "*." + base;
    } else {
      token = normalizeHost(token);
      if (!token || token.includes("*") || token.includes("/") || token.includes(" ")) continue;
    }
    if (!seen.has(token)) {
      seen.add(token);
      out.push(token);
    }
  }
  return out;
}

function hostnameMatchesScope(hostname, allowedHosts) {
  const host = normalizeHost(hostname);
  if (!host || !Array.isArray(allowedHosts) || allowedHosts.length === 0) return false;
  for (const pattern of allowedHosts) {
    if (pattern.startsWith("*.")) {
      const suffix = pattern.slice(1); // ".example.com"
      if (host.endsWith(suffix) && host.length > suffix.length) return true;
    } else if (host === pattern) {
      return true;
    }
  }
  return false;
}

function sameOriginAsServer(parsedReq, serverParsed) {
  if (!parsedReq || !serverParsed) return false;
  const sameHost =
    parsedReq.hostname === serverParsed.hostname ||
    (isLoopbackHost(parsedReq.hostname) && isLoopbackHost(serverParsed.hostname));
  if (!sameHost) return false;
  if (serverParsed.port) {
    return parsedReq.effectivePort === serverParsed.effectivePort;
  }
  const reqDefault = parsedReq.protocol === "https:" ? "443" : "80";
  return parsedReq.effectivePort === reqDefault || parsedReq.effectivePort === serverParsed.effectivePort;
}

function headersCarryToken(headers, token) {
  const tok = String(token || "").trim();
  if (!tok || !headers) return false;
  const entries = Array.isArray(headers)
    ? headers.filter((h) => h && h.name != null).map((h) => [String(h.name), h.value])
    : Object.entries(headers);
  for (const [k, v] of entries) {
    const lk = String(k).toLowerCase();
    const raw = String(v ?? "");
    if (raw.trim() === tok) return true;
    if (lk === "authorization" || lk === "proxy-authorization") {
      for (const part of raw.split(",")) {
        const m = /^\s*bearer\s+(\S+)\s*$/i.exec(part);
        if (m && m[1] === tok) return true;
      }
    }
    if (lk === "cookie" || lk === "set-cookie") {
      for (const line of raw.split("\n")) {
        for (const pair of line.split(";")) {
          const eq = pair.indexOf("=");
          if (eq >= 0 && pair.slice(eq + 1).trim() === tok) return true;
        }
      }
    }
  }
  return false;
}

function redactSensitiveHeaders(headers) {
  const out = {};
  for (const [k, v] of Object.entries(headers || {})) {
    out[k] = SENSITIVE_HEADERS.has(String(k).toLowerCase()) ? REDACTED_MARKER : v;
  }
  return out;
}

let session = {
  capturing: false,
  tabId: null,
  allowedHosts: [],
  serverOrigin: null,
  token: "",
  redactHeaders: false,
  queue: [], // pending ExternalExchange objects
  requests: new Map(), // debugger requestId -> partial request info
  extras: new Map(), // debugger requestId -> headers from the *ExtraInfo events, one entry per hop
  pending: new Set(), // exchanges on their way to the queue
  stopping: false, // Stop was pressed; only accepted exchanges still finish
  ingested: 0,
  failed: 0,
  dropped: 0,
  lastError: "",
};

async function saveState() {
  await chrome.storage.session.set({
    capturing: session.capturing,
    tabId: session.tabId,
    allowedHosts: session.allowedHosts,
    ingested: session.ingested,
    failed: session.failed,
    dropped: session.dropped,
    lastError: session.lastError,
    queued: session.queue.length,
  });
}

async function getConfig() {
  const { serverUrl = "", token = "", allowedHosts = "", redactHeaders = false } = await chrome.storage.local.get([
    "serverUrl",
    "token",
    "allowedHosts",
    "redactHeaders",
  ]);
  return {
    serverUrl: String(serverUrl || "").trim().replace(/\/+$/, ""),
    token: String(token || "").trim(),
    allowedHosts: String(allowedHosts || "").trim(),
    redactHeaders: Boolean(redactHeaders),
  };
}

async function getActiveTab() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  return tab || null;
}

function isUrlInScope(rawUrl, activeSession = session) {
  const parsed = parseHttpUrl(rawUrl);
  if (!parsed) return false;
  if (sameOriginAsServer(parsed, activeSession.serverOrigin)) return false;
  return hostnameMatchesScope(parsed.hostname, activeSession.allowedHosts);
}

async function start(msg) {
  if (session.capturing) return { ok: true };
  const cfg = await getConfig();
  if (!cfg.serverUrl || !cfg.token) {
    return { ok: false, error: "Set the ARTEX URL and token first." };
  }
  const serverCheck = validateServerUrl(cfg.serverUrl);
  if (!serverCheck.ok) {
    return { ok: false, error: serverCheck.error };
  }
  const tab = await getActiveTab();
  if (!tab || tab.id == null) return { ok: false, error: "No active tab." };
  const tabParsed = parseHttpUrl(tab.url || "");
  if (!tabParsed) {
    return { ok: false, error: "Active tab must be an http:// or https:// page." };
  }
  if (sameOriginAsServer(tabParsed, serverCheck.parsed)) {
    return { ok: false, error: "Cannot capture the ARTEX panel tab." };
  }
  const explicitRaw = msg && msg.allowedHosts != null ? msg.allowedHosts : cfg.allowedHosts;
  const explicitTrimmed = String(explicitRaw || "").trim();
  const explicitHosts = parseAllowedHosts(explicitTrimmed);
  if (explicitTrimmed !== "" && explicitHosts.length === 0) {
    return {
      ok: false,
      error: "Allowed hosts contains no valid host patterns (use exact hostnames or *.domain.tld).",
    };
  }
  const allowedHosts = explicitHosts.length > 0 ? explicitHosts : [tabParsed.hostname];
  const redactHeaders = msg && msg.redactHeaders != null ? Boolean(msg.redactHeaders) : cfg.redactHeaders;

  const tabId = tab.id;
  try {
    await chrome.debugger.attach({ tabId }, "1.3");
  } catch (e) {
    return { ok: false, error: `attach failed: ${e.message}` };
  }
  await chrome.debugger.sendCommand({ tabId }, "Network.enable", {});
  session = {
    ...session,
    capturing: true,
    tabId,
    allowedHosts,
    serverOrigin: serverCheck.parsed,
    token: cfg.token,
    redactHeaders,
    queue: [],
    requests: new Map(),
    extras: new Map(),
    pending: new Set(),
    stopping: false,
    ingested: 0,
    failed: 0,
    dropped: 0,
    lastError: "",
  };
  chrome.action.setBadgeText({ text: "REC" });
  chrome.action.setBadgeBackgroundColor({ color: "#c2410c" });
  await saveState();
  return { ok: true, allowedHosts };
}

async function stop() {
  const owner = session;
  const tabId = owner.capturing ? owner.tabId : null;
  // Take no new exchange, and finish the ones already accepted (including any
  // that were still waiting for ExtraInfo when debugger detach fired).
  owner.stopping = true;
  while (owner.pending.size) await Promise.allSettled(owner.pending);
  if (session === owner) {
    await flush();
  }
  if (tabId != null) {
    try {
      await chrome.debugger.sendCommand({ tabId }, "Network.disable", {});
      await chrome.debugger.detach({ tabId });
    } catch (_) {
      // tab may already be gone; nothing to do
    }
  }
  if (session === owner) {
    session.capturing = false;
    session.tabId = null;
    session.allowedHosts = [];
    session.serverOrigin = null;
    session.token = "";
    session.requests.clear();
    for (const [id, entry] of session.extras) {
      entry.chainOpen = false;
      cleanupExtras(session, id, entry);
    }
    chrome.action.setBadgeText({ text: "" });
    await saveState();
  }
  return { ok: true };
}

function skipBody(mimeType) {
  const mt = (mimeType || "").toLowerCase();
  return SKIP_MIME.some((p) => mt.startsWith(p));
}

function truncate(s) {
  if (s.length <= MAX_BODY) return s;
  return s.slice(0, MAX_BODY) + "\n... [truncated by extension]";
}

function isExtrasLive(entry) {
  return Boolean(entry && (entry.chainOpen || entry.activeCaptures > 0));
}

function cleanupExtras(owner, requestId, entry) {
  if (!entry || isExtrasLive(entry)) return;
  if (owner.extras.get(requestId) === entry) {
    owner.extras.delete(requestId);
  }
}

// CDP reports Cookie and Set-Cookie only in the *ExtraInfo events, which can
// arrive before or after the event they belong to.
function extrasFor(requestId, owner = session) {
  let extras = owner.extras.get(requestId);
  if (!extras) {
    if (owner.extras.size >= MAX_TRACKED) {
      // Evict unattached/finished entries first, then excluded chains with no
      // pending captures, before ever touching an active in-scope entry.
      let victim = null;
      for (const [id, entry] of owner.extras) {
        if (!isExtrasLive(entry)) {
          victim = id;
          break;
        }
      }
      if (victim === null) {
        for (const [id, entry] of owner.extras) {
          if (entry.activeCaptures === 0 && !owner.requests.has(id)) {
            victim = id;
            break;
          }
        }
      }
      if (victim === null) {
        victim = owner.extras.keys().next().value;
      }
      owner.extras.delete(victim);
    }
    extras = {
      request: [],
      response: [],
      nextHop: 0,
      lastHop: null,
      activeCaptures: 0,
      chainOpen: false,
    };
    owner.extras.set(requestId, extras);
  }
  return extras;
}

// waitForExtras returns the full headers of one hop once both events are in.
async function waitForExtras(info, owner) {
  if (!info.hasExtra) return {};
  const { extras, hop } = info;
  for (let waited = 0; waited < EXTRA_WAIT_MS && !(extras.request[hop] && extras.response[hop]); waited += 20) {
    if (owner && session !== owner) return {};
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
  return { request: extras.request[hop], response: extras.response[hop] };
}

// mergeHeaders prefers the full headers and keeps what only the base has.
function mergeHeaders(base, full) {
  if (!full) return base;
  const out = {};
  const names = new Set();
  for (const [k, v] of Object.entries(full)) {
    if (k.startsWith(":")) continue; // HTTP/2 pseudo-header
    out[k] = v;
    names.add(k.toLowerCase());
  }
  for (const [k, v] of Object.entries(base)) if (!names.has(k.toLowerCase())) out[k] = v;
  return out;
}

function track(exchange) {
  const owner = session;
  const { pending } = owner;
  const done = exchange
    .catch((e) => {
      if (session !== owner) return;
      session.lastError = e.message;
      saveState();
    })
    .finally(() => pending.delete(done));
  pending.add(done);
  return done;
}

function trackCapture(owner, reqId, extras, exchange) {
  extras.activeCaptures++;
  const done = track(
    exchange.finally(() => {
      extras.activeCaptures--;
      cleanupExtras(owner, reqId, extras);
    })
  );
  extras.lastHop = done;
  return done;
}

async function queueExchange(info, response, includeBody = true) {
  const owner = session;
  const tabId = owner.tabId;
  // Snapshot filtering context when the exchange is accepted so debugger detach
  // clearing session state does not drop already-accepted exchanges or disable
  // token checks / redaction for them.
  const filterCtx = {
    allowedHosts: Array.isArray(owner.allowedHosts) ? [...owner.allowedHosts] : [],
    serverOrigin: owner.serverOrigin,
    token: owner.token,
    redactHeaders: owner.redactHeaders,
  };
  const respHeaders = {};
  // CDP hands back response.headers as a plain object (dict), not an array of
  // {name,value} records; iterating it with for...of throws "object is not
  // iterable" and no exchange is ever queued. Accept both shapes.
  const rawHeaders = response.headers || {};
  if (Array.isArray(rawHeaders)) {
    for (const h of rawHeaders) {
      if (h && h.name != null) respHeaders[String(h.name).toLowerCase()] = h.value;
    }
  } else {
    for (const [k, v] of Object.entries(rawHeaders)) respHeaders[String(k).toLowerCase()] = v;
  }
  const mime = respHeaders["content-type"] || "";
  // On navigations CDP joins repeated headers with "\n", and ingest rejects a
  // value with a line break. Join them with a comma, as CDP does for fetch.
  const oneLine = (headers) =>
    Object.fromEntries(
      Object.entries(headers).map(([k, v]) => [
        k,
        // Ingest takes one cookie per line; their dates contain commas.
        k.toLowerCase() === "set-cookie" ? String(v ?? "") : String(v ?? "").replaceAll("\n", ", "),
      ])
    );

  let reqBody = info.postData || "";
  let respBody = "";
  if (includeBody && !skipBody(mime) && tabId != null) {
    try {
      const body = await chrome.debugger.sendCommand(
        { tabId },
        "Network.getResponseBody",
        { requestId: info.requestId }
      );
      if (body && !body.base64Encoded) {
        respBody = truncate(body.body || "");
      }
    } catch (_) {
      // body already discarded by the browser; capture the pair without bodies
    }
  }

  // After the body: the browser may discard it while this waits.
  const extra = await waitForExtras(info, owner);
  for (const [k, v] of Object.entries(extra.response || {})) respHeaders[k.toLowerCase()] = v;
  await info.previousHop;
  if (session !== owner) return; // another capture started during the wait

  let reqHeaders = oneLine(mergeHeaders(info.headers || {}, extra.request));
  let finalRespHeaders = oneLine(respHeaders);
  if (
    !isUrlInScope(info.url, filterCtx) ||
    headersCarryToken(reqHeaders, filterCtx.token) ||
    headersCarryToken(finalRespHeaders, filterCtx.token)
  ) {
    session.dropped++;
    await saveState();
    return;
  }
  if (filterCtx.redactHeaders) {
    reqHeaders = redactSensitiveHeaders(reqHeaders);
    finalRespHeaders = redactSensitiveHeaders(finalRespHeaders);
  }

  session.queue.push({
    method: info.method,
    url: info.url,
    status: response.status || 0,
    requestHeaders: reqHeaders,
    requestBody: reqBody,
    responseHeaders: finalRespHeaders,
    responseBody: respBody,
  });
  if (session.queue.length >= FLUSH_AT) await flush();
}

async function flush() {
  if (session.queue.length === 0) return;
  const { serverUrl, token } = await getConfig();
  if (!serverUrl || !token) {
    session.lastError = "missing server URL or token";
    await saveState();
    return;
  }
  const serverCheck = validateServerUrl(serverUrl);
  if (!serverCheck.ok) {
    session.lastError = serverCheck.error;
    await saveState();
    return;
  }
  const rawBatch = session.queue.splice(0, FLUSH_AT);
  const batch = rawBatch.filter((ex) => {
    const parsed = parseHttpUrl(ex.url);
    if (!parsed || sameOriginAsServer(parsed, serverCheck.parsed)) return false;
    if (headersCarryToken(ex.requestHeaders, token) || headersCarryToken(ex.responseHeaders, token)) return false;
    return true;
  });
  if (batch.length < rawBatch.length) {
    session.dropped += rawBatch.length - batch.length;
  }
  if (batch.length === 0) {
    await saveState();
    return;
  }
  try {
    const res = await fetch(`${serverCheck.url}/api/traffic/ingest`, {
      method: "POST",
      headers: { "Authorization": `Bearer ${token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ exchanges: batch }),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}: ${(await res.text()).slice(0, 200)}`);
    const out = await res.json();
    session.ingested += out.ingested || 0;
    session.failed += out.failed || 0;
    session.lastError = out.failed ? `${out.failed} entries rejected by the server` : "";
  } catch (e) {
    // put the batch back (oldest first) but cap the queue so a dead server
    // cannot grow memory unbounded
    session.queue = batch.concat(session.queue).slice(0, 200);
    session.lastError = e.message;
  }
  await saveState();
}

chrome.debugger.onEvent.addListener((source, method, params) => {
  if (!session.capturing || !source.tabId || source.tabId !== session.tabId) return;
  const owner = session;
  if (method === "Network.requestWillBeSentExtraInfo") {
    extrasFor(params.requestId, owner).request.push(params.headers || {});
  } else if (method === "Network.responseReceivedExtraInfo") {
    extrasFor(params.requestId, owner).response.push(params.headers || {});
  } else if (owner.stopping) {
    return;
  } else if (method === "Network.requestWillBeSent") {
    const reqId = params.requestId;
    const extras = extrasFor(reqId, owner);
    extras.chainOpen = true;
    if (params.redirectResponse) {
      const prior = owner.requests.get(reqId);
      const priorHasExtra = !!params.redirectHasExtraInfo;
      if (prior) {
        // CDP keeps the same requestId across a redirect and reports the hop
        // through redirectResponse; there is no retrievable redirect body.
        prior.hasExtra = priorHasExtra;
        if (priorHasExtra) extras.nextHop++;
        trackCapture(owner, reqId, extras, queueExchange(prior, params.redirectResponse, false));
      } else if (priorHasExtra) {
        // A dropped prior hop may still emit *ExtraInfo events; advance the
        // absolute cursor so a later in-scope hop never reads its headers.
        extras.nextHop++;
      }
    }
    const hop = extras.nextHop;
    const previousHop = extras.lastHop;
    if (!isUrlInScope(params.request.url, owner) || headersCarryToken(params.request.headers, owner.token)) {
      owner.requests.delete(reqId);
      owner.dropped++;
      saveState();
      return;
    }
    const postData = truncate(params.request.postData || "");
    if (!owner.requests.has(reqId) && owner.requests.size >= MAX_TRACKED) {
      const oldest = owner.requests.keys().next().value;
      owner.requests.delete(oldest);
    }
    owner.requests.set(reqId, {
      requestId: reqId,
      method: params.request.method,
      url: params.request.url,
      headers: params.request.headers,
      postData,
      extras,
      hop, // absolute index into extras; hops without ExtraInfo do not advance it
      previousHop, // keeps accepted hops in a redirect chain in order across excluded hops
    });
  } else if (method === "Network.responseReceived") {
    const info = owner.requests.get(params.requestId);
    if (info) {
      info.response = params.response;
      info.hasExtra = !!params.hasExtraInfo;
    }
  } else if (method === "Network.loadingFailed") {
    const reqId = params.requestId;
    owner.requests.delete(reqId);
    const extras = owner.extras.get(reqId);
    if (extras) {
      extras.chainOpen = false;
      cleanupExtras(owner, reqId, extras);
    }
  } else if (method === "Network.loadingFinished") {
    const reqId = params.requestId;
    const info = owner.requests.get(reqId);
    owner.requests.delete(reqId);
    const extras = owner.extras.get(reqId);
    if (!info || !info.response) {
      if (extras) {
        extras.chainOpen = false;
        cleanupExtras(owner, reqId, extras);
      }
      return;
    }
    info.extras.chainOpen = false;
    trackCapture(owner, reqId, info.extras, queueExchange(info, info.response));
  }
});

chrome.debugger.onDetach.addListener((source) => {
  if (session.capturing && source.tabId === session.tabId) {
    // DevTools opened, or the tab navigated somewhere undebaggable: stop
    // cleanly instead of silently dropping events. Pending exchanges already
    // accepted keep their snapshotted filtering context until they settle.
    const owner = session;
    owner.capturing = false;
    owner.tabId = null;
    owner.allowedHosts = [];
    owner.serverOrigin = null;
    owner.token = "";
    owner.requests.clear();
    for (const [id, entry] of owner.extras) {
      entry.chainOpen = false;
      cleanupExtras(owner, id, entry);
    }
    owner.lastError = "debugger detached (DevTools opened?)";
    chrome.action.setBadgeText({ text: "" });
    saveState();
  }
});

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  (async () => {
    switch (msg?.type) {
      case "getState": {
        sendResponse({
          capturing: session.capturing,
          tabId: session.tabId,
          allowedHosts: session.allowedHosts,
          ingested: session.ingested,
          failed: session.failed,
          dropped: session.dropped,
          queued: session.queue.length,
          lastError: session.lastError,
          configured: !!(await getConfig()).serverUrl,
        });
        return;
      }
      case "start":
        sendResponse(await start(msg));
        return;
      case "stop":
        sendResponse(await stop());
        return;
      case "flushNow": {
        const owner = session;
        if (!owner.capturing) {
          while (owner.pending.size) await Promise.allSettled(owner.pending);
        }
        if (session === owner) await flush();
        sendResponse(await stateSnapshot());
        return;
      }
      default:
        sendResponse({ ok: false, error: "unknown message" });
    }
  })();
  return true; // async sendResponse
});

async function stateSnapshot() {
  return {
    capturing: session.capturing,
    tabId: session.tabId,
    allowedHosts: session.allowedHosts,
    ingested: session.ingested,
    failed: session.failed,
    dropped: session.dropped,
    queued: session.queue.length,
    lastError: session.lastError,
  };
}
