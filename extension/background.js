// ARTEX Traffic Capture — background service worker.
//
// Captures network activity for up to two concurrent browser jars — normal
// (storeId "0", default label "account_a") and incognito (storeId "1", default
// label "account_b") — via chrome.debugger (Network domain) with an automatic
// chrome.webRequest fallback when CDP attach is refused (e.g. password manager
// iframes), upgrading back to chrome.debugger once navigation completes.
//
// When live session sync is enabled, fresh in-scope cookies and observed
// credential/CSRF headers are pushed to ARTEX's RAM-only session vault
// (POST /api/traffic/sessions) and revoked on stop (DELETE /api/traffic/sessions/<label>).
// Synced cookies and token headers live strictly in service-worker memory and
// are never persisted to chrome.storage.local or chrome.storage.session.
// Only non-secret capture ownership metadata is persisted to chrome.storage.session
// so webRequest fallback mode survives MV3 service-worker suspension.

const FLUSH_AT = 10; // entries per batch
// JavaScript string length, in UTF-16 code units, not bytes. The server
// ingest cap is 256 KiB of bytes and remains the backstop.
const MAX_BODY = 256 * 1024;
const MAX_TRACKED = 500; // unfinished requests kept in memory per jar
const MAX_LIVE_TOKENS = 200; // live credential/CSRF headers kept in memory per jar
const MAX_EVICTED_TOKEN_SEQ = 2000; // bounded per-key seq history for evicted tokens
const MAX_EXCLUDED_TOKENS = 32; // RAM-only ARTEX tokens excluded per jar (initial + most recent 31)
const EXTRA_WAIT_MS = 500; // longest wait for the headers of an *ExtraInfo event
const WEBREQUEST_FLUSH_DELAY_MS = 3000; // prompt flush in webRequest mode before MV3 idle suspension
const WEBREQUEST_FLUSH_RETRY_MS = 5000; // retry delay when a webRequest auto-flush fails
const SESSION_SYNC_DEBOUNCE_MS = 400; // debounce window for cookie/token re-sync
const SESSION_SYNC_TIMEOUT_MS = 5000; // max wait for POST /api/traffic/sessions
const SESSION_REVOKE_TIMEOUT_MS = 3000; // max wait for DELETE /api/traffic/sessions/<label>
const INGEST_FLUSH_TIMEOUT_MS = 5000; // max wait for POST /api/traffic/ingest
const SKIP_MIME = ["image/", "font/", "audio/", "video/", "application/octet-stream"];
const SENSITIVE_HEADERS = new Set(["authorization", "proxy-authorization", "cookie", "set-cookie"]);
const REDACTED_MARKER = "[REDACTED]";

const VALID_JARS = new Set(["normal", "incognito"]);
const LABEL_RE = /^[A-Za-z0-9_-]{1,24}$/;
const RESERVED_LABELS = new Set(["anon", "signed_out", "signed-out"]);
const EXPLICIT_TOKEN_HEADERS = new Set([
  "authorization",
  "x-csrf-token",
  "x-xsrf-token",
  "x-api-key",
]);
const TOKEN_HEADER_RE =
  /(^|-)(auth|token|jwt|secret|session|sessionid|api-?key|csrf|xsrf|csrftoken|xsrftoken)(-|$)/i;

function scheduleTimer(fn, ms) {
  if (typeof setTimeout === "function") return setTimeout(fn, ms);
  fn();
  return null;
}

function cancelTimer(id) {
  if (id == null) return;
  if (typeof clearTimeout === "function") {
    clearTimeout(id);
  } else if (typeof id.unref === "function") {
    id.unref();
  }
}

function createAbortHandle() {
  const controller = typeof AbortController === "function" ? new AbortController() : null;
  let aborted = false;
  const listeners = new Set();
  return {
    get aborted() {
      return aborted;
    },
    get signal() {
      return controller ? controller.signal : undefined;
    },
    onAbort(fn) {
      if (aborted) {
        fn();
        return () => {};
      }
      listeners.add(fn);
      return () => listeners.delete(fn);
    },
    abort() {
      if (aborted) return;
      aborted = true;
      if (controller) {
        try {
          controller.abort();
        } catch (_) {}
      }
      for (const fn of listeners) {
        try {
          fn();
        } catch (_) {}
      }
      listeners.clear();
    },
  };
}

async function fetchBounded(url, init, timeoutMs, abortHandle = null) {
  const handle = abortHandle || createAbortHandle();
  if (handle.aborted) {
    throw new Error("request aborted");
  }
  const fetchInit = handle.signal ? { ...init, signal: handle.signal } : { ...init };
  let timer = null;
  let timedOut = false;
  let settled = false;
  let unsubAbort = null;
  const fetchPromise = Promise.resolve().then(() => fetch(url, fetchInit));
  fetchPromise.catch(() => {});

  const guardPromise = new Promise((_, reject) => {
    unsubAbort = handle.onAbort(() => {
      reject(new Error(timedOut ? `request timed out after ${timeoutMs}ms` : "request aborted"));
    });
    if (timeoutMs > 0 && typeof setTimeout === "function") {
      timer = setTimeout(() => {
        if (settled) return;
        timedOut = true;
        handle.abort();
      }, timeoutMs);
    }
  });
  guardPromise.catch(() => {});

  try {
    return await Promise.race([fetchPromise, guardPromise]);
  } finally {
    settled = true;
    cancelTimer(timer);
    if (unsubAbort) unsubAbort();
  }
}

function raceTimeout(promise, timeoutMs) {
  if (!(timeoutMs > 0) || typeof setTimeout !== "function") return promise;
  let timer = null;
  let settled = false;
  const p = Promise.resolve(promise);
  p.catch(() => {});
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => {
      if (settled) return;
      reject(new Error(`request timed out after ${timeoutMs}ms`));
    }, timeoutMs);
  });
  timeout.catch(() => {});
  return Promise.race([p, timeout]).finally(() => {
    settled = true;
    cancelTimer(timer);
  });
}

function hasCookiesApi() {
  return Boolean(
    typeof chrome !== "undefined" &&
      chrome &&
      chrome.cookies &&
      typeof chrome.cookies.getAll === "function"
  );
}

function hasWebRequestApi() {
  return Boolean(
    typeof chrome !== "undefined" &&
      chrome &&
      chrome.webRequest &&
      chrome.webRequest.onBeforeSendHeaders &&
      typeof chrome.webRequest.onBeforeSendHeaders.addListener === "function"
  );
}

function defaultLabelForJar(jar) {
  return jar === "incognito" ? "account_b" : "account_a";
}

function defaultStoreIdForJar(jar) {
  return jar === "incognito" ? "1" : "0";
}

function normalizeJar(raw) {
  return raw === "incognito" ? "incognito" : "normal";
}

function jarForTab(tab) {
  return tab && tab.incognito ? "incognito" : "normal";
}

function validateLabel(raw, jar) {
  const trimmed = String(raw ?? "").trim();
  const label = trimmed || defaultLabelForJar(jar);
  if (!LABEL_RE.test(label)) {
    return {
      ok: false,
      error: "Account label must be 1-24 characters using letters, numbers, '_' or '-'.",
    };
  }
  if (RESERVED_LABELS.has(label.toLowerCase())) {
    return {
      ok: false,
      error: `Account label "${label}" is reserved; choose another label (e.g. ${defaultLabelForJar(jar)}).`,
    };
  }
  return { ok: true, label };
}

function normalizeHost(host) {
  let h = String(host || "").trim().toLowerCase();
  if (h.startsWith("[") && h.endsWith("]")) h = h.slice(1, -1);
  return h.replace(/\.+$/, "");
}

function isIpLiteral(host) {
  const h = normalizeHost(host);
  if (!h) return false;
  if (h.includes(":")) return true;
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(h);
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

function canonicalServerUrl(raw) {
  const cleaned = String(raw || "").trim().replace(/\/+$/, "");
  const parsed = parseHttpUrl(cleaned);
  if (!parsed) return "";
  let pathname = "";
  let search = "";
  if (typeof URL === "function") {
    try {
      const u = new URL(cleaned);
      pathname = u.pathname.replace(/\/+$/, "");
      search = u.search || "";
    } catch (_) {
      return "";
    }
  } else {
    const m = /^https?:\/\/[^/?#]+([^?#]*)(\?[^#]*)?/i.exec(cleaned);
    if (m) {
      pathname = (m[1] || "").replace(/\/+$/, "");
      search = m[2] || "";
    }
  }
  const host = parsed.hostname.includes(":") ? `[${parsed.hostname}]` : parsed.hostname;
  return `${parsed.protocol}//${host}:${parsed.effectivePort}${pathname}${search}`;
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

function normalizeTokenList(tokenOrTokens) {
  if (!tokenOrTokens) return [];
  if (typeof tokenOrTokens === "string") {
    const trimmed = tokenOrTokens.trim();
    return trimmed ? [trimmed] : [];
  }
  const out = [];
  const seen = new Set();
  if (Array.isArray(tokenOrTokens) || tokenOrTokens instanceof Set) {
    for (const tok of tokenOrTokens) {
      const trimmed = String(tok || "").trim();
      if (trimmed && !seen.has(trimmed)) {
        seen.add(trimmed);
        out.push(trimmed);
      }
    }
  }
  return out;
}

function rememberExcludedToken(owner, tok) {
  if (!owner || !owner.excludedTokens) return;
  const trimmed = String(tok || "").trim();
  if (!trimmed) return;
  const first = owner.excludedTokens.values().next().value;
  if (owner.excludedTokens.has(trimmed)) {
    if (trimmed !== first) {
      owner.excludedTokens.delete(trimmed);
      owner.excludedTokens.add(trimmed);
    }
    return;
  }
  while (owner.excludedTokens.size >= MAX_EXCLUDED_TOKENS) {
    const iter = owner.excludedTokens.values();
    iter.next(); // preserve the initial token
    const oldestRecent = iter.next().value;
    if (oldestRecent === undefined) break;
    owner.excludedTokens.delete(oldestRecent);
  }
  owner.excludedTokens.add(trimmed);
}

function excludedTokensFor(owner, ...extra) {
  const out = [];
  const seen = new Set();
  const add = (tok) => {
    const trimmed = String(tok || "").trim();
    if (trimmed && !seen.has(trimmed)) {
      seen.add(trimmed);
      out.push(trimmed);
    }
  };
  if (owner) {
    if (owner.excludedTokens) {
      for (const tok of owner.excludedTokens) add(tok);
    }
    add(owner.token);
    if (owner.retainedIngest) add(owner.retainedIngest.token);
  }
  for (const item of extra) {
    if (!item) continue;
    if (typeof item === "string") {
      add(item);
    } else if (Array.isArray(item) || item instanceof Set) {
      for (const tok of item) add(tok);
    } else {
      add(item);
    }
  }
  return out;
}

function headersCarryToken(headers, tokenOrTokens) {
  const tokens = normalizeTokenList(tokenOrTokens);
  if (tokens.length === 0 || !headers) return false;
  const tokenSet = tokens.length > 1 ? new Set(tokens) : null;
  const singleTok = tokens[0];
  const matches = (val) => (tokenSet ? tokenSet.has(val) : val === singleTok);
  const entries = Array.isArray(headers)
    ? headers.filter((h) => h && h.name != null).map((h) => [String(h.name), h.value])
    : Object.entries(headers);
  for (const [k, v] of entries) {
    const lk = String(k).toLowerCase();
    const raw = String(v ?? "");
    if (matches(raw.trim())) return true;
    if (lk === "authorization" || lk === "proxy-authorization") {
      for (const part of raw.split(",")) {
        const m = /^\s*bearer\s+(\S+)\s*$/i.exec(part);
        if (m && matches(m[1])) return true;
      }
    }
    if (lk === "cookie" || lk === "set-cookie") {
      for (const line of raw.split("\n")) {
        for (const pair of line.split(";")) {
          const eq = pair.indexOf("=");
          if (eq >= 0 && matches(pair.slice(eq + 1).trim())) return true;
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

function isTokenHeaderName(name) {
  const lower = String(name || "").trim().toLowerCase();
  if (!lower || lower.startsWith(":")) return false;
  if (lower === "cookie" || lower === "set-cookie" || lower === "proxy-authorization") return false;
  if (EXPLICIT_TOKEN_HEADERS.has(lower)) return true;
  return TOKEN_HEADER_RE.test(lower);
}

function cookieDomainHost(domain) {
  return normalizeHost(String(domain || "").replace(/^\.+/, ""));
}

function cookieBelongsToServer(cookie, serverOrigin) {
  if (!cookie || !serverOrigin) return false;
  const host = cookieDomainHost(cookie.domain);
  if (!host) return false;
  if (host === serverOrigin.hostname) return true;
  if (isLoopbackHost(host) && isLoopbackHost(serverOrigin.hostname)) return true;
  return false;
}

function cookieMatchesScope(cookie, allowedHosts) {
  if (!cookie || !Array.isArray(allowedHosts) || allowedHosts.length === 0) return false;
  const rawDomain = String(cookie.domain || "").trim().toLowerCase();
  const host = cookieDomainHost(rawDomain);
  if (!host) return false;
  if (hostnameMatchesScope(host, allowedHosts)) return true;
  const hostOnly = cookie.hostOnly != null ? Boolean(cookie.hostOnly) : !rawDomain.startsWith(".");
  if (hostOnly || !host.includes(".")) return false;
  const dotSuffix = "." + host;
  for (const pattern of allowedHosts) {
    if (pattern.startsWith("*.")) {
      const base = pattern.slice(2);
      if (base === host || base.endsWith(dotSuffix)) return true;
    } else if (pattern === host || pattern.endsWith(dotSuffix)) {
      return true;
    }
  }
  return false;
}

function cookiePartitionId(cookie) {
  if (!cookie || !cookie.partitionKey || !cookie.partitionKey.topLevelSite) return "";
  const parsed = parseHttpUrl(cookie.partitionKey.topLevelSite);
  const site = parsed
    ? `${parsed.protocol}//${parsed.hostname}${parsed.port ? ":" + parsed.port : ""}`
    : String(cookie.partitionKey.topLevelSite).trim().toLowerCase();
  const crossSite =
    cookie.partitionKey.hasCrossSiteAncestor == null
      ? ""
      : cookie.partitionKey.hasCrossSiteAncestor
      ? "|cs1"
      : "|cs0";
  return site + crossSite;
}

function cookiePartitionMatchesTab(topParsed, owner) {
  if (!owner || !owner.partitionHost) return true;
  if (owner.partitionScheme && topParsed.protocol !== owner.partitionScheme) return false;
  const topHost = topParsed.hostname;
  const tabHost = owner.partitionHost;
  if (topHost === tabHost) return true;
  // Chrome CHIPS sets topLevelSite to the registrable site (eTLD+1), which can
  // be a multi-label parent domain of the captured tab's hostname.
  return !isIpLiteral(tabHost) && !isIpLiteral(topHost) && topHost.includes(".") && tabHost.endsWith("." + topHost);
}

function cookiePartitionAllowed(cookie, owner, excludedOrigins = null) {
  if (!cookie || !cookie.partitionKey || !cookie.partitionKey.topLevelSite) return true;
  const topParsed = parseHttpUrl(cookie.partitionKey.topLevelSite);
  if (!topParsed) return false;
  if (sameOriginAsServer(topParsed, owner.serverOrigin)) return false;
  if (Array.isArray(excludedOrigins)) {
    for (const origin of excludedOrigins) {
      if (sameOriginAsServer(topParsed, origin)) return false;
    }
  }
  if (!hostnameMatchesScope(topParsed.hostname, owner.allowedHosts)) return false;
  return cookiePartitionMatchesTab(topParsed, owner);
}

function updatePartitionContextFromUrl(owner, rawUrl) {
  if (!owner || !rawUrl) return false;
  const parsed = parseHttpUrl(rawUrl);
  if (!parsed) return false;
  const nextScheme = parsed.protocol;
  const nextHost = parsed.hostname;
  if (owner.partitionScheme === nextScheme && owner.partitionHost === nextHost) {
    return false;
  }
  owner.partitionScheme = nextScheme;
  owner.partitionHost = nextHost;
  return true;
}

function cookieCarriesToken(cookie, tokenOrTokens) {
  const tokens = normalizeTokenList(tokenOrTokens);
  if (tokens.length === 0 || !cookie) return false;
  const val = String(cookie.value ?? "").trim();
  for (const tok of tokens) {
    if (val === tok) return true;
  }
  return headersCarryToken({ Cookie: `${cookie.name}=${cookie.value ?? ""}` }, tokens);
}

function queryDomainsForScope(allowedHosts) {
  const out = [];
  const seen = new Set();
  const add = (d) => {
    if (d && !seen.has(d)) {
      seen.add(d);
      out.push(d);
    }
  };
  for (const pattern of allowedHosts || []) {
    const base = pattern.startsWith("*.") ? pattern.slice(2) : pattern;
    if (!base) continue;
    add(base);
    if (isIpLiteral(base)) continue;
    const parts = base.split(".");
    // Include parent domain suffixes (at least 2 labels) so domain cookies like
    // ".example.com" that apply to "app.example.com" are returned by chrome.cookies.getAll.
    for (let i = 1; i <= parts.length - 2; i++) {
      add(parts.slice(i).join("."));
    }
  }
  return out;
}

function createJarSession(jar) {
  const normJar = normalizeJar(jar);
  return {
    jar: normJar,
    storeId: defaultStoreIdForJar(normJar),
    label: defaultLabelForJar(normJar),
    capturing: false,
    mode: "idle", // "idle" | "debugger" | "webRequest"
    fallbackReason: "",
    tabId: null,
    allowedHosts: [],
    partitionScheme: "",
    partitionHost: "",
    serverUrl: "",
    syncedServerUrl: "",
    staleSyncServerUrl: "",
    staleSyncLabel: "",
    serverOrigin: null,
    token: "",
    excludedTokens: new Set(), // RAM-only ARTEX tokens to exclude; never persisted
    retainedIngest: null, // { serverUrl, token } kept in RAM only while an idle owner still has queued exchanges
    redactHeaders: false,
    syncSession: false,
    sessionSynced: false,
    syncedCookieCount: 0,
    syncedTokenHeaders: [],
    lastSyncAt: "",
    lastSyncError: "",
    syncTimer: null,
    syncAbort: null,
    syncInFlight: null,
    revokeInFlight: null,
    syncDirty: false,
    syncEpoch: 0,
    nextTokenSeq: 1,
    tokens: new Map(), // `${host}\0${headerLower}` -> { host, parsedUrl, name, value, seq }
    evictedTokenSeq: new Map(), // `${host}\0${headerLower}` -> highest evicted seq
    pendingTokenInfos: new Set(), // in-flight queueExchange infos awaiting token observation
    queue: [], // pending ExternalExchange objects
    flushTimer: null, // auto-flush timer in webRequest fallback mode
    flushAbort: null, // active AbortHandle for POST /api/traffic/ingest
    flushInFlight: null, // serializes concurrent flush() calls
    flushFailCount: 0, // counts failed flushOnce attempts so stop never retries a fresh timeout
    requests: new Map(), // debugger requestId -> partial request info
    extras: new Map(), // debugger requestId -> headers from *ExtraInfo events, one entry per hop
    webRequests: new Map(), // webRequest requestId -> partial request info
    pending: new Set(), // exchanges on their way to the queue
    stopping: false, // Stop was pressed; only accepted exchanges still finish
    upgradingDebugger: false,
    ingested: 0,
    failed: 0,
    dropped: 0,
    lastError: "",
  };
}

const sessionsByJar = {
  normal: createJarSession("normal"),
  incognito: createJarSession("incognito"),
};

// Synchronously reserved in-progress start() operations keyed by jar so concurrent
// starts cannot collide on jar, tabId, or normalized label before publishing.
const pendingStarts = new Map();

// Per-normalized-label set of in-flight session POST/DELETE promises across both
// jars so label reuse waits until prior sync and revocation work have settled.
const labelPendingOps = new Map();

function trackLabelOp(label, promise) {
  const key = String(label || "").trim().toLowerCase();
  if (!key || !promise) return promise;
  let set = labelPendingOps.get(key);
  if (!set) {
    set = new Set();
    labelPendingOps.set(key, set);
  }
  const settled = Promise.resolve(promise).finally(() => {
    const cur = labelPendingOps.get(key);
    if (cur) {
      cur.delete(settled);
      if (cur.size === 0) labelPendingOps.delete(key);
    }
  });
  set.add(settled);
  return promise;
}

async function waitForLabelOps(label) {
  const key = String(label || "").trim().toLowerCase();
  if (!key) return;
  while (true) {
    const set = labelPendingOps.get(key);
    if (!set || set.size === 0) return;
    await Promise.allSettled([...set]);
  }
}

function isCurrentOwner(owner) {
  return Boolean(owner && sessionsByJar[owner.jar] === owner);
}

function findSessionByTabId(tabId, expectedMode = null) {
  if (tabId == null) return null;
  for (const jar of ["normal", "incognito"]) {
    const s = sessionsByJar[jar];
    if (s.capturing && s.tabId === tabId && (!expectedMode || s.mode === expectedMode)) {
      return s;
    }
  }
  return null;
}

function jarSummary(owner) {
  return {
    jar: owner.jar,
    storeId: owner.storeId,
    label: owner.label,
    capturing: owner.capturing,
    mode: owner.mode,
    fallbackReason: owner.fallbackReason,
    tabId: owner.tabId,
    allowedHosts: [...owner.allowedHosts],
    partitionScheme: owner.partitionScheme,
    partitionHost: owner.partitionHost,
    serverUrl: owner.serverUrl || "",
    staleSyncServerUrl: owner.staleSyncServerUrl || "",
    staleSyncLabel: owner.staleSyncLabel || "",
    redactHeaders: Boolean(owner.redactHeaders),
    syncSession: owner.syncSession,
    syncEpoch: owner.syncEpoch,
    sessionSynced: owner.sessionSynced,
    syncedCookieCount: owner.syncedCookieCount,
    syncedTokenHeaders: [...owner.syncedTokenHeaders],
    lastSyncAt: owner.lastSyncAt,
    lastSyncError: owner.lastSyncError,
    ingested: owner.ingested,
    failed: owner.failed,
    dropped: owner.dropped,
    queued: owner.queue.length,
    lastError: effectiveLastError(owner),
  };
}

function updateActionBadge() {
  if (!chrome.action || typeof chrome.action.setBadgeText !== "function") return;
  const active = [sessionsByJar.normal, sessionsByJar.incognito].filter((s) => s.capturing);
  if (active.length === 0) {
    chrome.action.setBadgeText({ text: "" });
    return;
  }
  if (active.length >= 2) {
    chrome.action.setBadgeText({ text: "2x" });
    chrome.action.setBadgeBackgroundColor({ color: "#c2410c" });
    return;
  }
  const only = active[0];
  if (only.mode === "webRequest") {
    chrome.action.setBadgeText({ text: "WR" });
    chrome.action.setBadgeBackgroundColor({ color: "#b45309" });
    return;
  }
  chrome.action.setBadgeText({ text: "REC" });
  chrome.action.setBadgeBackgroundColor({ color: "#c2410c" });
}

async function saveState(primary = sessionsByJar.normal) {
  if (
    typeof chrome === "undefined" ||
    !chrome ||
    !chrome.storage ||
    !chrome.storage.session ||
    typeof chrome.storage.session.set !== "function"
  ) {
    return;
  }
  const s = primary || sessionsByJar.normal;
  try {
    await chrome.storage.session.set({
      capturing: s.capturing,
      tabId: s.tabId,
      allowedHosts: s.allowedHosts,
      ingested: s.ingested,
      failed: s.failed,
      dropped: s.dropped,
      lastError: effectiveLastError(s),
      queued: s.queue.length,
      jars: {
        normal: jarSummary(sessionsByJar.normal),
        incognito: jarSummary(sessionsByJar.incognito),
      },
    });
  } catch (_) {}
}

let stateReady = !(
  typeof chrome !== "undefined" &&
  chrome &&
  chrome.storage &&
  chrome.storage.session &&
  typeof chrome.storage.session.get === "function"
);
let readyPromise = stateReady ? Promise.resolve() : null;

async function revokeStaleLabel(label, serverUrl, token) {
  if (!hasCookiesApi() || !label || !serverUrl || !token) return false;
  const run = (async () => {
    try {
      const res = await fetchBounded(
        `${serverUrl}/api/traffic/sessions/${encodeURIComponent(label)}`,
        {
          method: "DELETE",
          headers: { Authorization: `Bearer ${token}` },
        },
        SESSION_REVOKE_TIMEOUT_MS
      );
      return Boolean(res && (res.ok || res.status === 404));
    } catch (_) {
      return false;
    }
  })();
  trackLabelOp(label, run);
  return await run;
}

function isSyncSlotActivelyOwned(serverUrl, label, excludeOwner = null) {
  const canon = canonicalServerUrl(serverUrl);
  const normLabel = String(label || "").trim().toLowerCase();
  if (!canon || !normLabel) return false;
  for (const j of ["normal", "incognito"]) {
    const cur = sessionsByJar[j];
    if (
      cur &&
      cur !== excludeOwner &&
      cur.capturing &&
      (cur.syncSession || cur.sessionSynced) &&
      cur.label.toLowerCase() === normLabel &&
      canonicalServerUrl(cur.serverUrl || cur.syncedServerUrl) === canon
    ) {
      return true;
    }
    const pending = pendingStarts.get(j);
    if (
      pending &&
      !pending.cancelled &&
      !(excludeOwner && j === excludeOwner.jar) &&
      pending.syncSession &&
      pending.normalizedLabel === normLabel &&
      canonicalServerUrl(pending.serverUrl) === canon
    ) {
      return true;
    }
  }
  return false;
}

function lostQueuedCount(saved) {
  return saved && typeof saved.queued === "number" && Number.isFinite(saved.queued) && saved.queued > 0
    ? Math.floor(saved.queued)
    : 0;
}

function formatRestartQueueLossError(lostQueued, priorError) {
  const base = `Lost ${lostQueued} queued exchange${lostQueued === 1 ? "" : "s"} after extension restart`;
  const prior = String(priorError || "").trim();
  if (!prior || prior.startsWith("Lost ")) return base;
  return `${base} (previous error: ${prior})`;
}

function hasSavedQueueLossNotice(saved) {
  return Boolean(saved && typeof saved.lastError === "string" && saved.lastError.startsWith("Lost "));
}

function savedStaleSyncRef(saved) {
  if (!saved || typeof saved !== "object") return null;
  const rawUrl = typeof saved.staleSyncServerUrl === "string" ? saved.staleSyncServerUrl.trim() : "";
  const rawLabel = typeof saved.staleSyncLabel === "string" ? saved.staleSyncLabel.trim() : "";
  if (!rawUrl || !rawLabel) return null;
  const urlCheck = validateServerUrl(rawUrl);
  const labelCheck = validateLabel(rawLabel, saved.jar);
  if (!urlCheck.ok || !labelCheck.ok) return null;
  return { serverUrl: urlCheck.url, label: labelCheck.label };
}

function formatStaleSyncNotice(label, serverUrl) {
  return `Could not revoke live session "${label}" on ${serverUrl} after extension restart; reconnect that ARTEX server to revoke it.`;
}

function combineErrorWithStaleSyncNotice(baseError, label, serverUrl) {
  const notice = formatStaleSyncNotice(label, serverUrl);
  const base = String(baseError || "").trim();
  if (!base) return notice;
  if (base.includes(notice)) return base;
  return `${base}; ${notice}`;
}

function stripStaleSyncNotice(lastError, label, serverUrl) {
  const current = String(lastError || "").trim();
  if (!current) return "";
  const notice = formatStaleSyncNotice(label, serverUrl);
  if (current === notice) return "";
  const suffixed = `; ${notice}`;
  if (current.endsWith(suffixed)) {
    return current.slice(0, -suffixed.length).trim();
  }
  if (current.includes(notice)) {
    return current
      .replace(suffixed, "")
      .replace(notice, "")
      .replace(/^;\s*|;\s*$/g, "")
      .trim();
  }
  return current;
}

function effectiveLastError(owner) {
  if (!owner) return "";
  if (owner.staleSyncServerUrl && owner.staleSyncLabel) {
    return combineErrorWithStaleSyncNotice(owner.lastError, owner.staleSyncLabel, owner.staleSyncServerUrl);
  }
  return owner.lastError || "";
}

function cleanSavedError(saved) {
  const raw = saved && typeof saved.lastError === "string" ? saved.lastError.trim() : "";
  if (!raw) return "";
  const staleRef = savedStaleSyncRef(saved);
  return staleRef ? stripStaleSyncNotice(raw, staleRef.label, staleRef.serverUrl) : raw;
}

function restoreStateOnce() {
  if (stateReady) return readyPromise || Promise.resolve();
  if (readyPromise) return readyPromise;
  readyPromise = (async () => {
    try {
      const stored = await chrome.storage.session.get(["jars"]);
      const savedJars = stored && stored.jars && typeof stored.jars === "object" ? stored.jars : null;
      if (!savedJars) return;

      const anySavedCapturing = ["normal", "incognito"].some(
        (j) => savedJars[j] && savedJars[j].capturing
      );
      const anySavedQueued = ["normal", "incognito"].some(
        (j) => lostQueuedCount(savedJars[j]) > 0
      );
      const anySavedLossNotice = ["normal", "incognito"].some(
        (j) => hasSavedQueueLossNotice(savedJars[j])
      );
      const anySavedStaleSync = ["normal", "incognito"].some(
        (j) => Boolean(savedStaleSyncRef(savedJars[j]))
      );
      if (!anySavedCapturing && !anySavedQueued && !anySavedLossNotice && !anySavedStaleSync) return;

      let cfg = null;
      let serverCheck = { ok: false };
      let configValid = false;
      if (anySavedCapturing || anySavedStaleSync) {
        cfg = await getConfig();
        serverCheck = cfg.serverUrl ? validateServerUrl(cfg.serverUrl) : { ok: false };
        configValid = Boolean(cfg.serverUrl && cfg.token && serverCheck.ok);
      }

      let restoredAny = false;
      let needsSave = false;
      const toSyncAfterRestore = [];
      const claimedTabs = new Set();
      const claimedLabels = new Set();
      const deferredStale = [];

      const applyIdleQueueLoss = (jar, saved, lostQueued, cleanPriorError) => {
        if (!(lostQueued > 0)) return;
        const owner = sessionsByJar[jar];
        if (owner.capturing || owner.stopping || pendingStarts.has(jar)) return;
        owner.ingested =
          typeof saved.ingested === "number" && Number.isFinite(saved.ingested) ? saved.ingested : owner.ingested;
        owner.failed =
          typeof saved.failed === "number" && Number.isFinite(saved.failed) ? saved.failed : owner.failed;
        owner.dropped =
          typeof saved.dropped === "number" && Number.isFinite(saved.dropped) ? saved.dropped : owner.dropped;
        owner.lastError = formatRestartQueueLossError(lostQueued, cleanPriorError);
        needsSave = true;
      };

      const restoreIdleQueueLossNotice = (jar, saved, cleanPriorError) => {
        if (!hasSavedQueueLossNotice(saved)) return;
        const owner = sessionsByJar[jar];
        if (owner.capturing || owner.stopping || pendingStarts.has(jar) || owner.lastError) return;
        owner.ingested =
          typeof saved.ingested === "number" && Number.isFinite(saved.ingested) ? saved.ingested : owner.ingested;
        owner.failed =
          typeof saved.failed === "number" && Number.isFinite(saved.failed) ? saved.failed : owner.failed;
        owner.dropped =
          typeof saved.dropped === "number" && Number.isFinite(saved.dropped) ? saved.dropped : owner.dropped;
        owner.lastError = cleanPriorError || saved.lastError;
      };

      // Phase 1: restore eligible capturing webRequest jars across BOTH jars first
      // so active (serverUrl, label) ownership is complete before any stale-session
      // DELETE or reconciliation runs in Phase 2.
      for (const jar of ["normal", "incognito"]) {
        const saved = savedJars[jar];
        if (!saved) continue;
        const lostQueued = lostQueuedCount(saved);
        const cleanPriorError = cleanSavedError(saved);
        const priorStaleRef = savedStaleSyncRef(saved);

        if (!saved.capturing) {
          if (lostQueued > 0) {
            applyIdleQueueLoss(jar, saved, lostQueued, cleanPriorError);
          } else if (hasSavedQueueLossNotice(saved)) {
            restoreIdleQueueLossNotice(jar, saved, cleanPriorError);
          }
          if (priorStaleRef) {
            deferredStale.push({
              jar,
              owner: sessionsByJar[jar],
              saved,
              refs: [priorStaleRef],
              isActiveRestored: false,
            });
          }
          continue;
        }

        if (sessionsByJar[jar].capturing || sessionsByJar[jar].stopping || pendingStarts.has(jar)) {
          continue;
        }

        const labelCheck = validateLabel(saved.label, jar);
        const label = labelCheck.ok ? labelCheck.label : defaultLabelForJar(jar);
        const normLabel = label.toLowerCase();

        const savedServerUrl = typeof saved.serverUrl === "string" ? saved.serverUrl.trim() : "";
        let jarServerCheck = serverCheck;
        let jarConfigValid = configValid;
        if (savedServerUrl) {
          const savedCheck = validateServerUrl(savedServerUrl);
          jarServerCheck = savedCheck;
          jarConfigValid = Boolean(
            configValid &&
              savedCheck.ok &&
              canonicalServerUrl(savedCheck.url) === canonicalServerUrl(serverCheck.url)
          );
        }

        const queueTeardown = () => {
          needsSave = true;
          if (lostQueued > 0) {
            applyIdleQueueLoss(jar, saved, lostQueued, cleanPriorError);
          } else if (hasSavedQueueLossNotice(saved)) {
            restoreIdleQueueLossNotice(jar, saved, cleanPriorError);
          }
          const refs = [];
          if (saved.syncSession && labelCheck.ok && jarServerCheck.ok) {
            refs.push({ serverUrl: jarServerCheck.url, label });
          }
          if (
            priorStaleRef &&
            !refs.some(
              (r) =>
                canonicalServerUrl(r.serverUrl) === canonicalServerUrl(priorStaleRef.serverUrl) &&
                r.label.toLowerCase() === priorStaleRef.label.toLowerCase()
            )
          ) {
            refs.push(priorStaleRef);
          }
          if (refs.length > 0) {
            deferredStale.push({
              jar,
              owner: sessionsByJar[jar],
              saved,
              refs,
              isActiveRestored: false,
            });
          }
        };

        if (saved.mode !== "webRequest" || !hasWebRequestApi() || !jarConfigValid) {
          queueTeardown();
          continue;
        }
        const tabId = typeof saved.tabId === "number" ? saved.tabId : null;
        const allowedHosts = parseAllowedHosts(saved.allowedHosts);
        if (tabId == null || allowedHosts.length === 0 || claimedTabs.has(tabId) || claimedLabels.has(normLabel)) {
          queueTeardown();
          continue;
        }
        let tabObj = null;
        if (chrome.tabs && typeof chrome.tabs.get === "function") {
          try {
            tabObj = await chrome.tabs.get(tabId);
            if (!tabObj || jarForTab(tabObj) !== jar) {
              queueTeardown();
              continue;
            }
          } catch (_) {
            queueTeardown();
            continue;
          }
        }
        if (sessionsByJar[jar].capturing || sessionsByJar[jar].stopping || pendingStarts.has(jar)) {
          continue;
        }

        const restored = createJarSession(jar);
        restored.storeId =
          typeof saved.storeId === "string" && saved.storeId ? saved.storeId : defaultStoreIdForJar(jar);
        restored.label = label;
        restored.capturing = true;
        restored.mode = "webRequest";
        restored.fallbackReason = String(saved.fallbackReason || "");
        restored.tabId = tabId;
        restored.allowedHosts = allowedHosts;
        restored.partitionScheme =
          typeof saved.partitionScheme === "string" && saved.partitionScheme
            ? saved.partitionScheme.toLowerCase()
            : "";
        restored.partitionHost =
          typeof saved.partitionHost === "string" && saved.partitionHost
            ? normalizeHost(saved.partitionHost)
            : "";
        const partitionUpdated = Boolean(
          tabObj && tabObj.url && updatePartitionContextFromUrl(restored, tabObj.url)
        );
        restored.serverUrl = jarServerCheck.url;
        restored.syncedServerUrl = "";
        restored.serverOrigin = jarServerCheck.parsed;
        restored.token = cfg.token;
        rememberExcludedToken(restored, cfg.token);
        restored.redactHeaders = Boolean(saved.redactHeaders);
        restored.syncSession = Boolean(saved.syncSession) && hasCookiesApi();
        restored.syncEpoch =
          typeof saved.syncEpoch === "number" && Number.isFinite(saved.syncEpoch) ? saved.syncEpoch : 0;
        restored.sessionSynced = false;
        restored.syncedCookieCount =
          typeof saved.syncedCookieCount === "number" && Number.isFinite(saved.syncedCookieCount)
            ? saved.syncedCookieCount
            : 0;
        restored.syncedTokenHeaders = Array.isArray(saved.syncedTokenHeaders)
          ? saved.syncedTokenHeaders.map((h) => String(h))
          : [];
        restored.lastSyncAt = String(saved.lastSyncAt || "");
        restored.lastSyncError = String(saved.lastSyncError || "");
        restored.ingested =
          typeof saved.ingested === "number" && Number.isFinite(saved.ingested) ? saved.ingested : 0;
        restored.failed =
          typeof saved.failed === "number" && Number.isFinite(saved.failed) ? saved.failed : 0;
        restored.dropped =
          typeof saved.dropped === "number" && Number.isFinite(saved.dropped) ? saved.dropped : 0;
        restored.lastError =
          lostQueued > 0
            ? formatRestartQueueLossError(lostQueued, cleanPriorError)
            : cleanPriorError;

        sessionsByJar[jar] = restored;
        claimedTabs.add(tabId);
        claimedLabels.add(normLabel);
        restoredAny = true;
        if (lostQueued > 0 || saved.queued || saved.sessionSynced || partitionUpdated) needsSave = true;
        if (partitionUpdated && restored.syncSession) {
          toSyncAfterRestore.push(restored);
        }
        if (priorStaleRef) {
          deferredStale.push({
            jar,
            owner: restored,
            saved,
            refs: [priorStaleRef],
            isActiveRestored: true,
          });
        }
      }

      // Phase 2: reconcile all deferred stale-session and torn-down sync references
      // now that BOTH jars have completed Phase 1 restoration.
      for (const item of deferredStale) {
        const { jar, owner, saved, refs, isActiveRestored } = item;
        if (!isCurrentOwner(owner)) continue;
        if (!isActiveRestored && (owner.capturing || owner.stopping || pendingStarts.has(jar))) {
          continue;
        }

        let preservedRef = null;
        for (const ref of refs) {
          const staleCanon = canonicalServerUrl(ref.serverUrl);
          if (isSyncSlotActivelyOwned(ref.serverUrl, ref.label)) {
            if (saved.staleSyncServerUrl || saved.staleSyncLabel) {
              needsSave = true;
            }
            continue;
          }

          const canRevoke = Boolean(
            hasCookiesApi() &&
              configValid &&
              canonicalServerUrl(serverCheck.url) === staleCanon
          );
          if (canRevoke) {
            const revoked = await revokeStaleLabel(ref.label, serverCheck.url, cfg.token);
            if (!isCurrentOwner(owner)) break;
            if (!isActiveRestored && (owner.capturing || owner.stopping || pendingStarts.has(jar))) {
              break;
            }
            if (revoked) {
              if (saved.staleSyncServerUrl || saved.staleSyncLabel) {
                needsSave = true;
              }
              continue;
            }
          }

          if (!preservedRef) {
            preservedRef = ref;
          }
        }

        if (!isCurrentOwner(owner)) continue;
        if (!isActiveRestored && (owner.capturing || owner.stopping || pendingStarts.has(jar))) {
          continue;
        }

        if (preservedRef) {
          if (!isActiveRestored) {
            owner.ingested =
              typeof saved.ingested === "number" && Number.isFinite(saved.ingested) ? saved.ingested : owner.ingested;
            owner.failed =
              typeof saved.failed === "number" && Number.isFinite(saved.failed) ? saved.failed : owner.failed;
            owner.dropped =
              typeof saved.dropped === "number" && Number.isFinite(saved.dropped) ? saved.dropped : owner.dropped;
            if (!saved.capturing && !owner.lastError) {
              const cleanPrior = cleanSavedError(saved);
              if (cleanPrior) owner.lastError = cleanPrior;
            }
          }
          owner.staleSyncServerUrl = preservedRef.serverUrl;
          owner.staleSyncLabel = preservedRef.label;
          if (
            saved.staleSyncServerUrl !== owner.staleSyncServerUrl ||
            saved.staleSyncLabel !== owner.staleSyncLabel ||
            String(saved.lastError || "") !== effectiveLastError(owner)
          ) {
            needsSave = true;
          }
        } else {
          owner.staleSyncServerUrl = "";
          owner.staleSyncLabel = "";
          const priorStaleRef = savedStaleSyncRef(saved);
          if (priorStaleRef) {
            owner.lastError = stripStaleSyncNotice(owner.lastError, priorStaleRef.label, priorStaleRef.serverUrl);
          }
          if (
            saved.staleSyncServerUrl ||
            saved.staleSyncLabel ||
            String(saved.lastError || "") !== effectiveLastError(owner)
          ) {
            needsSave = true;
          }
        }
      }

      if (restoredAny || needsSave) {
        updateActionBadge();
      }
      if (needsSave) {
        const primary = sessionsByJar.normal.capturing
          ? sessionsByJar.normal
          : sessionsByJar.incognito.capturing
          ? sessionsByJar.incognito
          : effectiveLastError(sessionsByJar.normal)
          ? sessionsByJar.normal
          : effectiveLastError(sessionsByJar.incognito)
          ? sessionsByJar.incognito
          : sessionsByJar.normal;
        await saveState(primary);
      }
      for (const owner of toSyncAfterRestore) {
        scheduleSessionSync(owner, true);
      }
    } catch (_) {
      // Never block service worker startup if session storage is unavailable.
    } finally {
      stateReady = true;
    }
  })();
  return readyPromise;
}

function whenStateReady(fn) {
  if (stateReady) {
    fn();
    return;
  }
  restoreStateOnce().then(() => {
    try {
      fn();
    } catch (_) {}
  });
}

async function getConfig() {
  const stored = await chrome.storage.local.get([
    "serverUrl",
    "token",
    "allowedHosts",
    "redactHeaders",
    "syncSession",
    "labelNormal",
    "labelIncognito",
  ]);
  const {
    serverUrl = "",
    token = "",
    allowedHosts = "",
    redactHeaders = false,
    syncSession,
    labelNormal = "",
    labelIncognito = "",
  } = stored || {};
  return {
    serverUrl: String(serverUrl || "").trim().replace(/\/+$/, ""),
    token: String(token || "").trim(),
    allowedHosts: String(allowedHosts || "").trim(),
    redactHeaders: Boolean(redactHeaders),
    syncSession: syncSession != null ? Boolean(syncSession) : null,
    labelNormal: String(labelNormal || "").trim(),
    labelIncognito: String(labelIncognito || "").trim(),
  };
}

async function getActiveTab() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  return tab || null;
}

async function resolveTargetJar(msg, preferSoleActive = false) {
  if (msg && VALID_JARS.has(msg.jar)) return msg.jar;
  if (preferSoleActive) {
    const active = ["normal", "incognito"].filter((j) => sessionsByJar[j].capturing);
    if (active.length === 1) return active[0];
    if (active.length === 0 && msg && msg.type === "stop") {
      const pending = ["normal", "incognito"].filter((j) => pendingStarts.has(j));
      if (pending.length === 1) return pending[0];
    }
  }
  const tab = await getActiveTab();
  return jarForTab(tab);
}

async function resolveStoreId(tab, jar) {
  if (tab && typeof tab.cookieStoreId === "string" && tab.cookieStoreId) {
    return tab.cookieStoreId;
  }
  if (hasCookiesApi() && typeof chrome.cookies.getAllCookieStores === "function" && tab && tab.id != null) {
    try {
      const stores = await chrome.cookies.getAllCookieStores();
      if (Array.isArray(stores)) {
        const found = stores.find((st) => Array.isArray(st.tabIds) && st.tabIds.includes(tab.id));
        if (found && found.id != null) return String(found.id);
      }
    } catch (_) {
      // fall through to standard Chromium storeId
    }
  }
  return defaultStoreIdForJar(jar);
}

function isUrlInScope(rawUrl, activeSession) {
  if (!activeSession) return false;
  const parsed = parseHttpUrl(rawUrl);
  if (!parsed) return false;
  if (sameOriginAsServer(parsed, activeSession.serverOrigin)) return false;
  return hostnameMatchesScope(parsed.hostname, activeSession.allowedHosts);
}

async function getAllCookiesForDomain(domain, storeId) {
  try {
    return await chrome.cookies.getAll({ domain, storeId, partitionKey: {} });
  } catch (_) {
    return await chrome.cookies.getAll({ domain, storeId });
  }
}

async function readScopedCookies(owner, excludedOrigins = [], excludedTokens = null) {
  if (!hasCookiesApi() || !owner || !owner.allowedHosts.length) return [];
  const origins = [];
  if (owner.serverOrigin) origins.push(owner.serverOrigin);
  for (const origin of excludedOrigins || []) {
    if (origin) origins.push(origin);
  }
  const tokens = excludedTokensFor(owner, excludedTokens);
  const domains = queryDomainsForScope(owner.allowedHosts);
  // Key strictly by the server SessionVault's flat RFC 6265 key:
  // (name, normalizedDomain, path, hostOnly).
  // Unpartitioned cookies always win over partitioned cookies for the same key;
  // conflicting partitioned cookies from distinct partitions with no unpartitioned
  // cookie fail closed (dropped) so one partition can never overwrite another.
  const byVaultKey = new Map();
  const nowSec = Date.now() / 1000;
  for (const domain of domains) {
    const rawList = await getAllCookiesForDomain(domain, owner.storeId);
    if (!Array.isArray(rawList)) continue;
    for (const c of rawList) {
      if (!c || !c.name) continue;
      if (c.storeId != null && String(c.storeId) !== String(owner.storeId)) continue;
      if (typeof c.expirationDate === "number" && c.expirationDate > 0 && c.expirationDate <= nowSec) {
        continue;
      }
      if (!cookiePartitionAllowed(c, owner, origins)) continue;
      if (origins.some((origin) => cookieBelongsToServer(c, origin))) continue;
      if (!cookieMatchesScope(c, owner.allowedHosts)) continue;
      if (cookieCarriesToken(c, tokens)) continue;
      const rawDomain = String(c.domain || "").trim();
      const hostOnly = c.hostOnly != null ? Boolean(c.hostOnly) : !rawDomain.startsWith(".");
      const bareDomain = cookieDomainHost(rawDomain);
      if (!bareDomain) continue;
      const normDomain = hostOnly ? bareDomain : "." + bareDomain;
      const normPath = String(c.path || "/");
      const vaultKey = `${String(c.name)}\0${normDomain}\0${normPath}\0${hostOnly ? "1" : "0"}`;
      const partId = cookiePartitionId(c);
      const expires =
        typeof c.expirationDate === "number" && Number.isFinite(c.expirationDate) && c.expirationDate > 0
          ? Math.floor(c.expirationDate)
          : 0;
      const record = {
        name: String(c.name),
        value: String(c.value ?? ""),
        domain: String(c.domain || ""),
        path: normPath,
        secure: Boolean(c.secure),
        httpOnly: Boolean(c.httpOnly),
        hostOnly,
        expires,
      };
      const existing = byVaultKey.get(vaultKey);
      if (!partId) {
        if (!existing || existing.kind !== "unpartitioned") {
          byVaultKey.set(vaultKey, { kind: "unpartitioned", partId: "", cookie: record });
        }
      } else if (!existing) {
        byVaultKey.set(vaultKey, { kind: "partitioned", partId, cookie: record });
      } else if (existing.kind === "partitioned" && existing.partId !== partId) {
        byVaultKey.set(vaultKey, { kind: "ambiguous", partId: "", cookie: null });
      }
    }
  }
  const out = [];
  for (const entry of byVaultKey.values()) {
    if (entry.cookie) out.push(entry.cookie);
  }
  return out;
}

function getUnobservedTokenState(owner) {
  let minSeq = owner.nextTokenSeq;
  let hosts = null;
  const consider = (info) => {
    if (!info || info.tokensObserved || typeof info.tokenSeq !== "number") return;
    if (info.tokenSeq < minSeq) minSeq = info.tokenSeq;
    if (info.tokenHost) {
      if (!hosts) hosts = new Set();
      hosts.add(info.tokenHost);
    }
  };
  for (const info of owner.requests.values()) consider(info);
  for (const info of owner.webRequests.values()) consider(info);
  for (const info of owner.pendingTokenInfos) consider(info);
  return { minSeq, hosts };
}

function pruneEvictedTokenSeq(owner) {
  if (owner.evictedTokenSeq.size <= MAX_LIVE_TOKENS) return;
  const { minSeq, hosts } = getUnobservedTokenState(owner);
  for (const [k, evictedSeq] of owner.evictedTokenSeq) {
    if (evictedSeq < minSeq) {
      owner.evictedTokenSeq.delete(k);
    }
  }
  if (owner.evictedTokenSeq.size <= MAX_EVICTED_TOKEN_SEQ) return;
  for (const [k] of owner.evictedTokenSeq) {
    const sep = k.indexOf("\0");
    const host = sep >= 0 ? k.slice(0, sep) : "";
    if (!hosts || !hosts.has(host)) {
      owner.evictedTokenSeq.delete(k);
      if (owner.evictedTokenSeq.size <= MAX_EVICTED_TOKEN_SEQ) return;
    }
  }
  while (owner.evictedTokenSeq.size > MAX_EVICTED_TOKEN_SEQ) {
    const oldest = owner.evictedTokenSeq.keys().next().value;
    owner.evictedTokenSeq.delete(oldest);
  }
}

function observeRequestTokens(owner, rawUrl, headers, reqSeq = null) {
  if (!owner || !owner.syncSession || !owner.capturing || owner.stopping || !hasCookiesApi()) return false;
  if (!headers) return false;
  const parsed = parseHttpUrl(rawUrl);
  if (!parsed || !isUrlInScope(rawUrl, owner)) return false;
  const excluded = excludedTokensFor(owner);
  if (headersCarryToken(headers, excluded)) return false;

  const entries = Array.isArray(headers)
    ? headers.filter((h) => h && h.name != null).map((h) => [String(h.name), h.value])
    : Object.entries(headers);

  const seq = typeof reqSeq === "number" ? reqSeq : owner.nextTokenSeq++;
  let changed = false;
  for (const [rawName, rawVal] of entries) {
    if (!isTokenHeaderName(rawName)) continue;
    const name = String(rawName).trim();
    const value = String(rawVal ?? "").replaceAll("\n", ", ").trim();
    if (!value || value === REDACTED_MARKER) continue;
    if (headersCarryToken({ [name]: value }, excluded)) continue;
    const key = `${parsed.hostname}\0${name.toLowerCase()}`;
    const prev = owner.tokens.get(key);
    const evictedSeq = owner.evictedTokenSeq.get(key) || 0;
    if (prev) {
      if (seq < prev.seq || seq < evictedSeq) continue;
      if (prev.value === value && prev.name === name) {
        if (seq > prev.seq) prev.seq = seq;
        continue;
      }
      owner.tokens.delete(key);
    } else {
      if (seq <= evictedSeq) continue;
      if (owner.tokens.size >= MAX_LIVE_TOKENS) {
        const oldestKey = owner.tokens.keys().next().value;
        const oldestEntry = owner.tokens.get(oldestKey);
        owner.tokens.delete(oldestKey);
        if (oldestEntry) {
          const prevFloor = owner.evictedTokenSeq.get(oldestKey) || 0;
          owner.evictedTokenSeq.delete(oldestKey);
          owner.evictedTokenSeq.set(oldestKey, Math.max(prevFloor, oldestEntry.seq));
        }
        pruneEvictedTokenSeq(owner);
      }
    }
    owner.evictedTokenSeq.delete(key);
    owner.tokens.set(key, { host: parsed.hostname, parsedUrl: parsed, name, value, seq });
    changed = true;
  }

  if (changed) {
    scheduleSessionSync(owner);
  }
  return changed;
}

function tryObserveCdpRequestTokens(owner, info) {
  if (!owner || !info || info.tokensObserved || !info.responseReceived) return;
  let extraReqHeaders = null;
  if (info.hasExtra) {
    extraReqHeaders = info.extras && info.extras.request ? info.extras.request[info.hop] : null;
    if (!extraReqHeaders) return;
  }
  const merged = oneLineHeaders(mergeHeaders(info.headers || {}, extraReqHeaders));
  info.tokensObserved = true;
  if (!isUrlInScope(info.url, owner) || headersCarryToken(merged, excludedTokensFor(owner))) {
    info.jwtRejected = true;
    return;
  }
  observeRequestTokens(owner, info.url, merged, info.tokenSeq);
}

function scheduleSessionSync(owner, immediate = false) {
  if (!owner || !isCurrentOwner(owner) || !owner.capturing || owner.stopping || !owner.syncSession) return;
  if (!hasCookiesApi()) return;
  cancelTimer(owner.syncTimer);
  owner.syncTimer = null;
  if (immediate) {
    syncSessionNow(owner);
    return;
  }
  const epoch = owner.syncEpoch;
  owner.syncTimer = scheduleTimer(() => {
    owner.syncTimer = null;
    if (!isCurrentOwner(owner) || !owner.capturing || owner.stopping || owner.syncEpoch !== epoch) return;
    syncSessionNow(owner);
  }, SESSION_SYNC_DEBOUNCE_MS);
}

function resolvePinnedTarget(
  owner,
  currentCfg,
  {
    pinnedServerUrl = undefined,
    pinnedToken = undefined,
    failClosedOnDowngrade = false,
  } = {}
) {
  const cfg = currentCfg || { serverUrl: "", token: "" };
  const currentServerParsed = cfg.serverUrl ? parseHttpUrl(cfg.serverUrl) : null;
  const currentServerCheck = cfg.serverUrl ? validateServerUrl(cfg.serverUrl) : null;

  const rawPinnedUrl =
    pinnedServerUrl !== undefined
      ? pinnedServerUrl
      : (owner && (owner.serverUrl || owner.syncedServerUrl)) || "";
  const rawPinnedToken =
    pinnedToken !== undefined ? pinnedToken : (owner && owner.token) || "";
  const priorOwnerToken = (owner && owner.token) || "";
  const priorRetainedToken = (owner && owner.retainedIngest && owner.retainedIngest.token) || "";
  const ownerRetainsExclusions = Boolean(
    owner &&
      (owner.capturing ||
        owner.stopping ||
        owner.retainedIngest ||
        owner.queue.length > 0 ||
        owner.pending.size > 0 ||
        owner.flushInFlight)
  );
  if (ownerRetainsExclusions) {
    rememberExcludedToken(owner, priorOwnerToken);
    rememberExcludedToken(owner, rawPinnedToken);
    rememberExcludedToken(owner, priorRetainedToken);
    rememberExcludedToken(owner, cfg.token);
  }

  // Fail closed during active capture if stored serverUrl was downgraded to an
  // insecure or invalid URL (preserves security invariant tested by scope.test.mjs).
  if (failClosedOnDowngrade && owner && owner.capturing && currentServerCheck && !currentServerCheck.ok) {
    return { ok: false, error: currentServerCheck.error };
  }
  const hasPinnedDest = Boolean(rawPinnedUrl);
  const destUrl = hasPinnedDest ? rawPinnedUrl : cfg.serverUrl;
  if (!destUrl) {
    return { ok: false, error: "missing server URL or token" };
  }
  const serverCheck = validateServerUrl(destUrl);
  if (!serverCheck.ok) {
    return { ok: false, error: serverCheck.error };
  }

  const destCanonical = canonicalServerUrl(serverCheck.url);
  const sameDestAsCurrent = Boolean(
    currentServerCheck &&
      currentServerCheck.ok &&
      destCanonical &&
      canonicalServerUrl(currentServerCheck.url) === destCanonical
  );

  // Adopt a replacement credential from currentCfg ONLY when currentCfg points
  // to the same canonical destination as destUrl; never send a different server's
  // token to destUrl.
  let token = "";
  if (sameDestAsCurrent && cfg.token) {
    token = cfg.token;
    if (owner) {
      if (owner.retainedIngest && canonicalServerUrl(owner.retainedIngest.serverUrl) === destCanonical) {
        owner.retainedIngest.token = token;
      }
      if (owner.serverUrl && canonicalServerUrl(owner.serverUrl) === destCanonical) {
        owner.token = token;
      }
    }
  } else if (hasPinnedDest) {
    token = rawPinnedToken || "";
  } else {
    token = cfg.token || "";
  }
  if (!token) {
    return { ok: false, error: "missing server URL or token" };
  }
  if (ownerRetainsExclusions) {
    rememberExcludedToken(owner, token);
  }

  // Exclude panel origins and ARTEX JWTs across BOTH the pinned/submission
  // destination and the current configuration so switching settings mid-capture
  // or before a retained flush never leaks another panel's traffic, cookies, or JWT.
  const excludedOrigins = [];
  if (serverCheck.parsed) excludedOrigins.push(serverCheck.parsed);
  if (owner && owner.serverOrigin) excludedOrigins.push(owner.serverOrigin);
  if (owner && owner.syncedServerUrl) {
    const syncedParsed = parseHttpUrl(owner.syncedServerUrl);
    if (syncedParsed) excludedOrigins.push(syncedParsed);
  }
  if (owner && owner.retainedIngest && owner.retainedIngest.serverUrl) {
    const retainedParsed = parseHttpUrl(owner.retainedIngest.serverUrl);
    if (retainedParsed) excludedOrigins.push(retainedParsed);
  }
  if (currentServerParsed) excludedOrigins.push(currentServerParsed);

  const excludedTokens = new Set(
    excludedTokensFor(owner, token, priorOwnerToken, rawPinnedToken, priorRetainedToken, cfg.token)
  );

  return {
    ok: true,
    serverCheck,
    token,
    excludedOrigins,
    excludedTokens,
  };
}

async function syncSessionNow(owner) {
  if (!owner || !isCurrentOwner(owner) || !owner.capturing || owner.stopping || !owner.syncSession) {
    return { ok: false, skipped: true };
  }
  if (!hasCookiesApi()) return { ok: false, skipped: true };
  if (owner.syncInFlight) {
    owner.syncDirty = true;
    return owner.syncInFlight;
  }

  const label = owner.label;
  const run = (async () => {
    let lastResult = { ok: false };
    do {
      owner.syncDirty = false;
      const epoch = owner.syncEpoch;
      if (!isCurrentOwner(owner) || !owner.capturing || owner.stopping || !owner.syncSession) {
        return { ok: false, skipped: true };
      }
      const cfg = await getConfig();
      if (!isCurrentOwner(owner) || !owner.capturing || owner.stopping || !owner.syncSession || owner.syncEpoch !== epoch) {
        return { ok: false, skipped: true };
      }
      const target = resolvePinnedTarget(owner, cfg, { failClosedOnDowngrade: true });
      if (!target.ok) {
        owner.lastSyncError = target.error;
        await saveState(owner);
        return { ok: false, error: target.error };
      }
      let abortHandle = null;
      try {
        const cookies = await readScopedCookies(owner, target.excludedOrigins, target.excludedTokens);
        if (!isCurrentOwner(owner) || !owner.capturing || owner.stopping || !owner.syncSession || owner.syncEpoch !== epoch) {
          return { ok: false, skipped: true };
        }
        const tokens = [];
        for (const entry of owner.tokens.values()) {
          if (!hostnameMatchesScope(entry.host, owner.allowedHosts)) continue;
          if (target.excludedOrigins.some((origin) => sameOriginAsServer(entry.parsedUrl, origin))) continue;
          if (headersCarryToken({ [entry.name]: entry.value }, target.excludedTokens)) continue;
          tokens.push({ host: entry.host, name: entry.name, value: entry.value });
        }
        const payload = {
          label: owner.label,
          jar: owner.jar,
          sites: [...owner.allowedHosts],
          cookies,
          tokens,
        };
        abortHandle = createAbortHandle();
        owner.syncAbort = abortHandle;
        const res = await fetchBounded(
          `${target.serverCheck.url}/api/traffic/sessions`,
          {
            method: "POST",
            headers: {
              Authorization: `Bearer ${target.token}`,
              "Content-Type": "application/json",
            },
            body: JSON.stringify(payload),
          },
          SESSION_SYNC_TIMEOUT_MS,
          abortHandle
        );
        if (!isCurrentOwner(owner) || !owner.capturing || owner.stopping || !owner.syncSession || owner.syncEpoch !== epoch) {
          return { ok: false, skipped: true };
        }
        if (!res.ok) {
          const text =
            typeof res.text === "function"
              ? (await raceTimeout(res.text(), SESSION_SYNC_TIMEOUT_MS)).slice(0, 200)
              : "";
          throw new Error(`session sync HTTP ${res.status}${text ? `: ${text}` : ""}`);
        }
        let body = {};
        try {
          body = await raceTimeout(res.json(), SESSION_SYNC_TIMEOUT_MS);
        } catch (_) {
          body = {};
        }
        // Recheck ownership and syncEpoch after awaiting res.json() so a disconnect
        // or stop during body parsing never restores stale sessionSynced state.
        if (!isCurrentOwner(owner) || !owner.capturing || owner.stopping || !owner.syncSession || owner.syncEpoch !== epoch) {
          return { ok: false, skipped: true };
        }
        const meta = body && body.session ? body.session : {};
        owner.syncedServerUrl = target.serverCheck.url;
        owner.sessionSynced = true;
        owner.syncedCookieCount =
          typeof meta.cookie_count === "number" ? meta.cookie_count : cookies.length;
        owner.syncedTokenHeaders = Array.isArray(meta.token_headers)
          ? meta.token_headers
          : [...new Set(tokens.map((t) => t.name))];
        owner.lastSyncAt = meta.updated_at || new Date().toISOString();
        owner.lastSyncError = "";
        lastResult = { ok: true, session: meta };
      } catch (e) {
        if (isCurrentOwner(owner) && owner.capturing && !owner.stopping && owner.syncSession && owner.syncEpoch === epoch) {
          owner.lastSyncError = e.message;
        }
        lastResult = { ok: false, error: e.message };
      } finally {
        if (abortHandle && owner.syncAbort === abortHandle) {
          owner.syncAbort = null;
        }
      }
      if (isCurrentOwner(owner) && owner.syncEpoch === epoch) {
        await saveState(owner);
      }
    } while (owner.syncDirty && isCurrentOwner(owner) && owner.capturing && !owner.stopping && owner.syncSession);
    return lastResult;
  })().finally(() => {
    owner.syncInFlight = null;
  });

  owner.syncInFlight = run;
  trackLabelOp(label, run);
  return run;
}

async function revokeSession(owner) {
  if (!owner) return;
  if (owner.revokeInFlight) return owner.revokeInFlight;
  cancelTimer(owner.syncTimer);
  owner.syncTimer = null;
  owner.syncDirty = false;
  owner.syncEpoch++;
  if (owner.syncAbort) {
    owner.syncAbort.abort();
    owner.syncAbort = null;
  }
  const shouldDelete = Boolean(
    (owner.syncSession || owner.sessionSynced || owner.syncInFlight) && hasCookiesApi() && owner.label
  );
  const label = owner.label;
  const normalizedLabel = String(label || "").trim().toLowerCase();
  const pinnedServerUrl = owner.serverUrl || owner.syncedServerUrl || "";
  const pinnedToken = owner.token || "";
  const priorSync = owner.syncInFlight;
  owner.tokens.clear();
  owner.evictedTokenSeq.clear();
  owner.syncSession = false;
  owner.sessionSynced = false;
  owner.syncedServerUrl = "";
  owner.syncedCookieCount = 0;
  owner.syncedTokenHeaders = [];
  owner.lastSyncAt = "";
  owner.lastSyncError = "";

  const run = (async () => {
    if (priorSync) {
      await Promise.allSettled([priorSync]);
    }
    if (!shouldDelete) return;
    // Defensive cross-jar check: never delete a newly active capture on either jar
    // with a stale revoke.
    for (const j of ["normal", "incognito"]) {
      const current = sessionsByJar[j];
      if (current !== owner && current.capturing && current.label.toLowerCase() === normalizedLabel) {
        return;
      }
    }
    try {
      const currentCfg = await getConfig();
      const effectivePinnedToken =
        pinnedServerUrl &&
        owner.serverUrl &&
        owner.token &&
        canonicalServerUrl(owner.serverUrl) === canonicalServerUrl(pinnedServerUrl)
          ? owner.token
          : pinnedToken;
      const target = resolvePinnedTarget(owner, currentCfg, {
        pinnedServerUrl,
        pinnedToken: effectivePinnedToken,
        failClosedOnDowngrade: false,
      });
      if (!target.ok) return;
      await fetchBounded(
        `${target.serverCheck.url}/api/traffic/sessions/${encodeURIComponent(label)}`,
        {
          method: "DELETE",
          headers: { Authorization: `Bearer ${target.token}` },
        },
        SESSION_REVOKE_TIMEOUT_MS
      );
    } catch (_) {
      // best-effort server cleanup
    }
  })().finally(() => {
    owner.revokeInFlight = null;
    clearRetainedIngestIfDrained(owner);
  });

  owner.revokeInFlight = run;
  if (normalizedLabel) {
    trackLabelOp(normalizedLabel, run);
  }
  return run;
}

async function revokePendingStaleSync(owner, currentCfg = null) {
  if (!owner || !owner.staleSyncServerUrl || !owner.staleSyncLabel) return false;
  if (!hasCookiesApi()) return false;
  const staleUrl = owner.staleSyncServerUrl;
  const staleLabel = owner.staleSyncLabel;
  const staleCheck = validateServerUrl(staleUrl);
  if (!staleCheck.ok) {
    owner.staleSyncServerUrl = "";
    owner.staleSyncLabel = "";
    return false;
  }
  const cfg = currentCfg || (await getConfig());
  if (isSyncSlotActivelyOwned(staleCheck.url, staleLabel, owner)) {
    owner.staleSyncServerUrl = "";
    owner.staleSyncLabel = "";
    owner.lastError = stripStaleSyncNotice(owner.lastError, staleLabel, staleUrl);
    return true;
  }
  const cfgCheck = cfg && cfg.serverUrl ? validateServerUrl(cfg.serverUrl) : { ok: false };
  const staleCanon = canonicalServerUrl(staleCheck.url);
  if (!cfg || !cfg.token || !cfgCheck.ok || canonicalServerUrl(cfgCheck.url) !== staleCanon) {
    return false;
  }
  const revoked = await revokeStaleLabel(staleLabel, cfgCheck.url, cfg.token);
  if (revoked && owner.staleSyncServerUrl === staleUrl && owner.staleSyncLabel === staleLabel) {
    owner.staleSyncServerUrl = "";
    owner.staleSyncLabel = "";
    owner.lastError = stripStaleSyncNotice(owner.lastError, staleLabel, staleUrl);
  }
  return revoked;
}

async function start(msg) {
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
  const tabJar = jarForTab(tab);
  if (msg && VALID_JARS.has(msg.jar) && msg.jar !== tabJar) {
    return { ok: false, error: "Requested jar does not match the active tab window." };
  }
  const jar = tabJar;
  const existing = sessionsByJar[jar];
  if (existing.capturing && !existing.stopping) {
    return {
      ok: true,
      jar,
      label: existing.label,
      mode: existing.mode,
      allowedHosts: existing.allowedHosts,
    };
  }
  if (existing.stopping) {
    return {
      ok: false,
      error: `Capture is currently stopping in the ${jar} window; try again.`,
    };
  }
  if (pendingStarts.has(jar)) {
    return {
      ok: false,
      error: `A capture start is already in progress for the ${jar} window.`,
    };
  }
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

  const savedLabel = jar === "incognito" ? cfg.labelIncognito : cfg.labelNormal;
  const rawLabel = msg && msg.label != null ? msg.label : savedLabel;
  const labelCheck = validateLabel(rawLabel, jar);
  if (!labelCheck.ok) {
    return { ok: false, error: labelCheck.error };
  }
  const label = labelCheck.label;
  const normalizedLabel = label.toLowerCase();

  const otherJar = jar === "incognito" ? "normal" : "incognito";
  const otherSession = sessionsByJar[otherJar];
  const otherPending = pendingStarts.get(otherJar);
  if (
    (otherSession.capturing && otherSession.tabId === tab.id) ||
    (otherPending && otherPending.tabId === tab.id)
  ) {
    return {
      ok: false,
      error: `Tab ${tab.id} is already being captured in the ${otherJar} session.`,
    };
  }
  if (
    (otherSession.capturing && otherSession.label.toLowerCase() === normalizedLabel) ||
    (otherPending && otherPending.normalizedLabel === normalizedLabel)
  ) {
    return {
      ok: false,
      error: `Account label "${label}" is already active in the ${otherJar} window; use a distinct label.`,
    };
  }

  const cookiesAvail = hasCookiesApi();
  let syncSession = false;
  if (cookiesAvail) {
    if (msg && msg.syncSession != null) {
      syncSession = Boolean(msg.syncSession);
    } else if (cfg.syncSession != null) {
      syncSession = Boolean(cfg.syncSession);
    } else {
      syncSession = true;
    }
  }

  const tabId = tab.id;
  // Synchronously reserve ownership before any await so concurrent starts on
  // either jar cannot collide on jar, tabId, or normalized label.
  const reservation = {
    jar,
    tabId,
    label,
    normalizedLabel,
    serverUrl: serverCheck.url,
    syncSession,
    cancelled: false,
  };
  pendingStarts.set(jar, reservation);

  let mode = "debugger";
  let fallbackReason = "";
  let attached = false;
  let next = null;

  try {
    // When the previous owner already has retained queued or in-flight flush work,
    // drain any accepted pending exchanges and flush them to the previous owner's
    // destination before replacing it. When the previous owner has ONLY post-detach
    // pending exchanges (no queued or flushing batch), start() intentionally
    // supersedes them so an exchange waiting across a detach stays out of the next
    // capture (extra_info.test.mjs), while flushNow/stop still deliver them
    // (scope.test.mjs).
    if (sessionsByJar[jar] === existing && (existing.queue.length > 0 || existing.flushInFlight)) {
      let canFlush = true;
      const MAX_DRAIN_ITERS = 32;
      for (let iter = 0; iter < MAX_DRAIN_ITERS && isCurrentOwner(existing); iter++) {
        if (pendingStarts.get(jar) !== reservation || reservation.cancelled) {
          return { ok: false, error: "Capture start was cancelled." };
        }
        if (existing.pending.size > 0) {
          await Promise.allSettled([...existing.pending]);
          continue;
        }
        if (existing.flushInFlight) {
          const failBeforeWait = existing.flushFailCount;
          while (existing.flushInFlight) {
            await Promise.allSettled([existing.flushInFlight]);
          }
          if (existing.flushFailCount !== failBeforeWait) canFlush = false;
          continue;
        }
        if (!canFlush || existing.queue.length === 0) break;
        const before = existing.queue.length;
        const ok = await flush(existing);
        if (!ok || existing.queue.length >= before) break;
      }
      if (pendingStarts.get(jar) !== reservation || reservation.cancelled) {
        return { ok: false, error: "Capture start was cancelled." };
      }
      if (
        isCurrentOwner(existing) &&
        (existing.queue.length > 0 || existing.pending.size > 0 || existing.flushInFlight)
      ) {
        await saveState(existing);
        const detail = existing.lastError ? ` (${existing.lastError})` : "";
        const pendingNote =
          existing.pending.size > 0 ? ` and ${existing.pending.size} pending exchange(s)` : "";
        return {
          ok: false,
          error: `Could not flush ${existing.queue.length} retained queued exchange(s)${pendingNote} from the previous capture${detail}; retry once the previous destination is reachable.`,
        };
      }
      if (isCurrentOwner(existing)) {
        existing.retainedIngest = null;
        existing.excludedTokens.clear();
      }
    }

    if (isCurrentOwner(existing) && existing.staleSyncServerUrl && existing.staleSyncLabel) {
      const revokedStale = await revokePendingStaleSync(existing, cfg);
      if (revokedStale && isCurrentOwner(existing)) {
        await saveState(existing);
      }
      if (pendingStarts.get(jar) !== reservation || reservation.cancelled) {
        return { ok: false, error: "Capture start was cancelled." };
      }
      if (isCurrentOwner(existing) && existing.staleSyncServerUrl && existing.staleSyncLabel) {
        const sameStaleSlot =
          canonicalServerUrl(serverCheck.url) === canonicalServerUrl(existing.staleSyncServerUrl) &&
          normalizedLabel === existing.staleSyncLabel.toLowerCase();
        if (syncSession && !sameStaleSlot) {
          return {
            ok: false,
            error: `Unrevoked live session "${existing.staleSyncLabel}" on ${existing.staleSyncServerUrl} is still pending cleanup; switch settings back to that ARTEX server to disconnect/revoke it, or disable "Sync live session" to start an unsynced capture.`,
          };
        }
      }
    }

    const storeId = await resolveStoreId(tab, jar);
    await waitForLabelOps(normalizedLabel);
    if (pendingStarts.get(jar) !== reservation || reservation.cancelled) {
      return { ok: false, error: "Capture start was cancelled." };
    }

    try {
      await chrome.debugger.attach({ tabId }, "1.3");
      attached = true;
      await chrome.debugger.sendCommand({ tabId }, "Network.enable", {});
    } catch (e) {
      if (attached) {
        try {
          await chrome.debugger.detach({ tabId });
        } catch (_) {}
        attached = false;
      }
      if (!hasWebRequestApi()) {
        return { ok: false, error: `attach failed: ${e.message}` };
      }
      mode = "webRequest";
      fallbackReason = `debugger unavailable (${e.message}); capturing via webRequest fallback (no response bodies)`;
    }

    await waitForLabelOps(normalizedLabel);
    if (pendingStarts.get(jar) !== reservation || reservation.cancelled) {
      if (attached) {
        try {
          await chrome.debugger.sendCommand({ tabId }, "Network.disable", {});
        } catch (_) {}
        try {
          await chrome.debugger.detach({ tabId });
        } catch (_) {}
        attached = false;
      }
      return { ok: false, error: "Capture start was cancelled." };
    }

    next = createJarSession(jar);
    next.storeId = storeId;
    next.label = label;
    next.capturing = true;
    next.mode = mode;
    next.fallbackReason = fallbackReason;
    next.tabId = tabId;
    next.allowedHosts = allowedHosts;
    next.partitionScheme = tabParsed.protocol;
    next.partitionHost = tabParsed.hostname;
    next.serverUrl = serverCheck.url;
    next.serverOrigin = serverCheck.parsed;
    next.token = cfg.token;
    rememberExcludedToken(next, cfg.token);
    next.redactHeaders = redactHeaders;
    next.syncSession = syncSession;
    const carryStaleSync = Boolean(
      sessionsByJar[jar] === existing &&
        existing.staleSyncServerUrl &&
        existing.staleSyncLabel &&
        !(
          syncSession &&
          canonicalServerUrl(serverCheck.url) === canonicalServerUrl(existing.staleSyncServerUrl) &&
          normalizedLabel === existing.staleSyncLabel.toLowerCase()
        )
    );
    if (carryStaleSync) {
      next.staleSyncServerUrl = existing.staleSyncServerUrl;
      next.staleSyncLabel = existing.staleSyncLabel;
    }

    // Atomically transfer ownership from pendingStarts to sessionsByJar[jar].
    if (sessionsByJar[jar] === existing) {
      const superseded = existing.pending.size + existing.queue.length;
      if (superseded > 0) {
        next.dropped += superseded;
      }
      existing.retainedIngest = null;
      existing.excludedTokens.clear();
    }
    sessionsByJar[jar] = next;
    if (pendingStarts.get(jar) === reservation) {
      pendingStarts.delete(jar);
    }
  } finally {
    if (pendingStarts.get(jar) === reservation) {
      pendingStarts.delete(jar);
    }
  }

  updateActionBadge();
  await saveState(next);

  if (syncSession && isCurrentOwner(next) && next.capturing && !next.stopping) {
    await syncSessionNow(next);
  }

  return {
    ok: true,
    jar,
    label,
    mode,
    allowedHosts,
    syncSession,
    fallbackReason,
  };
}

async function stopJar(jar) {
  const normJar = normalizeJar(jar);
  const pendingStart = pendingStarts.get(normJar);
  if (pendingStart) {
    pendingStart.cancelled = true;
  }
  const owner = sessionsByJar[normJar];
  const tabId = owner.capturing ? owner.tabId : null;
  const wasDebugger = owner.mode === "debugger";
  // Take no new exchange, and finish the ones already accepted (including any
  // that were still waiting for ExtraInfo when debugger detach fired).
  owner.stopping = true;
  cancelTimer(owner.flushTimer);
  owner.flushTimer = null;
  cancelTimer(owner.syncTimer);
  owner.syncTimer = null;
  owner.syncDirty = false;
  if (owner.syncAbort) {
    owner.syncAbort.abort();
    owner.syncAbort = null;
  }
  const stopFlushFailBase = owner.flushFailCount;
  try {
    while (owner.pending.size) await Promise.allSettled(owner.pending);
    if (isCurrentOwner(owner)) {
      let canFlush = owner.flushFailCount === stopFlushFailBase;
      while (owner.flushInFlight) {
        const priorOk = await owner.flushInFlight.catch(() => false);
        if (priorOk === false) canFlush = false;
      }
      if (owner.flushFailCount !== stopFlushFailBase) canFlush = false;
      while (canFlush && owner.queue.length > 0) {
        const before = owner.queue.length;
        const ok = await flush(owner);
        if (!ok || owner.queue.length >= before) break;
      }
    }
    if (tabId != null && wasDebugger) {
      try {
        await chrome.debugger.sendCommand({ tabId }, "Network.disable", {});
      } catch (_) {
        // tab may already be gone; nothing to do
      }
      try {
        await chrome.debugger.detach({ tabId });
      } catch (_) {
        // tab may already be gone; nothing to do
      }
    }
    await revokeSession(owner);
  } finally {
    if (isCurrentOwner(owner)) {
      cancelTimer(owner.flushTimer);
      owner.flushTimer = null;
      const hasRetainedWork =
        owner.queue.length > 0 || owner.pending.size > 0 || Boolean(owner.flushInFlight);
      if (hasRetainedWork) {
        if (!owner.retainedIngest && owner.serverUrl && owner.token) {
          owner.retainedIngest = { serverUrl: owner.serverUrl, token: owner.token };
        }
      } else {
        owner.retainedIngest = null;
        owner.excludedTokens.clear();
      }
      owner.capturing = false;
      owner.stopping = false;
      owner.mode = "idle";
      owner.fallbackReason = "";
      owner.tabId = null;
      owner.allowedHosts = [];
      owner.partitionScheme = "";
      owner.partitionHost = "";
      owner.serverUrl = "";
      owner.syncedServerUrl = "";
      owner.serverOrigin = null;
      owner.token = "";
      owner.tokens.clear();
      owner.evictedTokenSeq.clear();
      owner.pendingTokenInfos.clear();
      owner.requests.clear();
      owner.webRequests.clear();
      for (const [id, entry] of owner.extras) {
        entry.chainOpen = false;
        cleanupExtras(owner, id, entry);
      }
      updateActionBadge();
      try {
        await saveState(owner);
      } catch (_) {}
    }
  }
  return { ok: true, jar: owner.jar };
}

async function tryUpgradeDebugger(owner) {
  if (!owner || !isCurrentOwner(owner) || !owner.capturing || owner.stopping) {
    return { ok: false, upgraded: false };
  }
  if (owner.mode !== "webRequest" || owner.tabId == null) {
    return { ok: true, upgraded: false, mode: owner.mode };
  }
  if (owner.upgradingDebugger) {
    return { ok: false, upgraded: false };
  }
  owner.upgradingDebugger = true;
  const tabId = owner.tabId;
  let attached = false;
  try {
    await chrome.debugger.attach({ tabId }, "1.3");
    attached = true;
    if (!isCurrentOwner(owner) || !owner.capturing || owner.stopping || owner.tabId !== tabId) {
      try {
        await chrome.debugger.detach({ tabId });
      } catch (_) {}
      return { ok: false, upgraded: false };
    }
    await chrome.debugger.sendCommand({ tabId }, "Network.enable", {});
    if (!isCurrentOwner(owner) || !owner.capturing || owner.stopping || owner.tabId !== tabId) {
      try {
        await chrome.debugger.sendCommand({ tabId }, "Network.disable", {});
        await chrome.debugger.detach({ tabId });
      } catch (_) {}
      return { ok: false, upgraded: false };
    }
    owner.mode = "debugger";
    owner.fallbackReason = "";
    cancelTimer(owner.flushTimer);
    owner.flushTimer = null;
    // Retain any already in-flight webRequest entries so they finish cleanly
    // through onHeadersReceived / onBeforeRedirect / onCompleted / onErrorOccurred.
    updateActionBadge();
    await saveState(owner);
    return { ok: true, upgraded: true, mode: "debugger" };
  } catch (e) {
    if (attached) {
      try {
        await chrome.debugger.detach({ tabId });
      } catch (_) {}
    }
    if (isCurrentOwner(owner) && owner.capturing) {
      owner.fallbackReason = `debugger unavailable (${e.message}); capturing via webRequest fallback (no response bodies)`;
      await saveState(owner);
    }
    return { ok: false, upgraded: false, error: e.message };
  } finally {
    owner.upgradingDebugger = false;
  }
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
function extrasFor(requestId, owner) {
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
    if (owner && !isCurrentOwner(owner)) return {};
    await new Promise((resolve) => scheduleTimer(resolve, 20));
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

function oneLineHeaders(headers) {
  return Object.fromEntries(
    Object.entries(headers || {}).map(([k, v]) => [
      k,
      // Ingest takes one cookie per line; their dates contain commas.
      k.toLowerCase() === "set-cookie" ? String(v ?? "") : String(v ?? "").replaceAll("\n", ", "),
    ])
  );
}

function headersArrayToObject(headers, lowercaseKeys = false) {
  const out = {};
  if (!headers) return out;
  if (!Array.isArray(headers)) {
    for (const [k, v] of Object.entries(headers)) {
      const key = lowercaseKeys ? String(k).toLowerCase() : String(k);
      out[key] = v;
    }
    return out;
  }
  const keyMap = new Map();
  for (const h of headers) {
    if (!h || h.name == null) continue;
    const rawName = String(h.name);
    const lower = rawName.toLowerCase();
    const key = lowercaseKeys ? lower : keyMap.get(lower) || rawName;
    const val = String(h.value ?? "");
    if (keyMap.has(lower)) {
      const sep = lower === "set-cookie" ? "\n" : ", ";
      out[key] = out[key] + sep + val;
    } else {
      keyMap.set(lower, key);
      out[key] = val;
    }
  }
  return out;
}

function extractWebRequestBody(requestBody) {
  if (!requestBody) return "";
  try {
    if (requestBody.formData && typeof requestBody.formData === "object") {
      const pairs = [];
      for (const [k, vals] of Object.entries(requestBody.formData)) {
        for (const v of Array.isArray(vals) ? vals : [vals]) {
          pairs.push(`${encodeURIComponent(k)}=${encodeURIComponent(String(v ?? ""))}`);
        }
      }
      return truncate(pairs.join("&"));
    }
    if (Array.isArray(requestBody.raw) && typeof TextDecoder === "function") {
      const decoder = new TextDecoder("utf-8", { fatal: false });
      const parts = [];
      for (const chunk of requestBody.raw) {
        if (chunk && chunk.bytes) {
          parts.push(decoder.decode(chunk.bytes, { stream: true }));
        }
      }
      parts.push(decoder.decode());
      return truncate(parts.join(""));
    }
  } catch (_) {
    // best-effort body extraction
  }
  return "";
}

function clearRetainedIngestIfDrained(owner) {
  if (!owner) return;
  if (
    !owner.capturing &&
    !owner.stopping &&
    owner.queue.length === 0 &&
    owner.pending.size === 0 &&
    !owner.flushInFlight
  ) {
    owner.retainedIngest = null;
    owner.excludedTokens.clear();
  }
}

function track(owner, exchange) {
  const { pending } = owner;
  const done = exchange
    .catch((e) => {
      if (!isCurrentOwner(owner)) return;
      owner.lastError = e.message;
      saveState(owner);
    })
    .finally(() => {
      pending.delete(done);
      clearRetainedIngestIfDrained(owner);
    });
  pending.add(done);
  return done;
}

function trackCapture(owner, reqId, extras, exchange) {
  extras.activeCaptures++;
  const done = track(
    owner,
    exchange.finally(() => {
      extras.activeCaptures--;
      cleanupExtras(owner, reqId, extras);
    })
  );
  extras.lastHop = done;
  return done;
}

async function queueExchange(owner, info, response, includeBody = true) {
  const trackPendingToken = !info.tokensObserved;
  if (trackPendingToken) owner.pendingTokenInfos.add(info);
  try {
    const tabId = owner.tabId;
    // Snapshot filtering context when the exchange is accepted so debugger detach
    // clearing session state does not drop already-accepted exchanges or disable
    // token checks / redaction for them.
    const filterCtx = {
      allowedHosts: Array.isArray(owner.allowedHosts) ? [...owner.allowedHosts] : [],
      serverOrigin: owner.serverOrigin,
      token: owner.token,
      excludedTokens: excludedTokensFor(owner),
      redactHeaders: owner.redactHeaders,
    };
    const respHeaders = headersArrayToObject(response.headers || {}, true);
    const mime = respHeaders["content-type"] || "";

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
    if (!isCurrentOwner(owner)) return; // another capture started during the wait

    let reqHeaders = oneLineHeaders(mergeHeaders(info.headers || {}, extra.request));
    let finalRespHeaders = oneLineHeaders(respHeaders);
    const excluded = excludedTokensFor(owner, filterCtx.excludedTokens);
    if (
      info.jwtRejected ||
      !isUrlInScope(info.url, filterCtx) ||
      headersCarryToken(reqHeaders, excluded) ||
      headersCarryToken(finalRespHeaders, excluded)
    ) {
      info.tokensObserved = true;
      owner.dropped++;
      await saveState(owner);
      return;
    }

    // Observe live credential/CSRF headers BEFORE redaction so RAM-only session
    // sync still receives fresh tokens even when recorded traffic is redacted.
    if (!info.tokensObserved) {
      info.tokensObserved = true;
      observeRequestTokens(owner, info.url, reqHeaders, info.tokenSeq);
    }

    if (filterCtx.redactHeaders) {
      reqHeaders = redactSensitiveHeaders(reqHeaders);
      finalRespHeaders = redactSensitiveHeaders(finalRespHeaders);
    }

    owner.queue.push({
      method: info.method,
      url: info.url,
      status: response.status || 0,
      requestHeaders: reqHeaders,
      requestBody: reqBody,
      responseHeaders: finalRespHeaders,
      responseBody: respBody,
    });
    if (!owner.stopping && owner.queue.length >= FLUSH_AT) await flush(owner);
  } finally {
    if (trackPendingToken) owner.pendingTokenInfos.delete(info);
  }
}

function scheduleWebRequestFlush(owner, delayMs = WEBREQUEST_FLUSH_DELAY_MS) {
  if (!owner || !isCurrentOwner(owner) || !owner.capturing || owner.stopping || owner.mode !== "webRequest") {
    return;
  }
  if (owner.queue.length === 0 || owner.flushTimer != null) return;
  if (typeof setTimeout !== "function") return;
  owner.flushTimer = scheduleTimer(() => {
    owner.flushTimer = null;
    if (!isCurrentOwner(owner) || !owner.capturing || owner.stopping || owner.mode !== "webRequest") {
      return;
    }
    if (owner.queue.length === 0) return;
    track(owner, flush(owner));
  }, delayMs);
}

function queueWebRequestExchange(owner, info, statusCode, rawResponseHeaders) {
  if (!owner || !isCurrentOwner(owner) || !info) return;
  let reqHeaders = oneLineHeaders(info.headers || {});
  let respHeaders = oneLineHeaders(headersArrayToObject(rawResponseHeaders || [], true));
  const excluded = excludedTokensFor(owner);
  if (
    !isUrlInScope(info.url, owner) ||
    headersCarryToken(reqHeaders, excluded) ||
    headersCarryToken(respHeaders, excluded)
  ) {
    info.tokensObserved = true;
    owner.dropped++;
    saveState(owner);
    return;
  }
  if (!info.tokensObserved) {
    info.tokensObserved = true;
    observeRequestTokens(owner, info.url, reqHeaders, info.tokenSeq);
  }
  if (owner.redactHeaders) {
    reqHeaders = redactSensitiveHeaders(reqHeaders);
    respHeaders = redactSensitiveHeaders(respHeaders);
  }
  owner.queue.push({
    method: info.method || "GET",
    url: info.url,
    status: statusCode || 0,
    requestHeaders: reqHeaders,
    requestBody: info.postData || "",
    responseHeaders: respHeaders,
    responseBody: "",
  });
  if (!owner.stopping && owner.queue.length >= FLUSH_AT) {
    cancelTimer(owner.flushTimer);
    owner.flushTimer = null;
    track(owner, flush(owner));
  } else if (!owner.stopping && owner.mode === "webRequest") {
    scheduleWebRequestFlush(owner);
    saveState(owner);
  }
}

async function flush(owner) {
  if (!owner) return false;
  while (owner.flushInFlight) {
    await Promise.allSettled([owner.flushInFlight]);
  }
  if (owner.queue.length === 0) {
    clearRetainedIngestIfDrained(owner);
    return true;
  }
  const run = flushOnce(owner).finally(() => {
    if (owner.flushInFlight === run) owner.flushInFlight = null;
    clearRetainedIngestIfDrained(owner);
  });
  owner.flushInFlight = run;
  return run;
}

async function flushOnce(owner) {
  if (!owner || owner.queue.length === 0) return true;
  const currentCfg = await getConfig();
  // Pin active submissions and retained retries to one consistent destination:
  // retainedIngest -> startup owner.serverUrl -> currentCfg.serverUrl.
  const pinnedIngest =
    owner.retainedIngest ||
    (owner.serverUrl ? { serverUrl: owner.serverUrl, token: owner.token } : null);
  const target = resolvePinnedTarget(owner, currentCfg, {
    pinnedServerUrl: pinnedIngest ? pinnedIngest.serverUrl : "",
    pinnedToken: pinnedIngest ? pinnedIngest.token : "",
    failClosedOnDowngrade: true,
  });
  if (!target.ok) {
    owner.lastError = target.error;
    owner.flushFailCount++;
    await saveState(owner);
    return false;
  }
  const { serverCheck, token: submitToken, excludedOrigins, excludedTokens } = target;

  const rawBatch = owner.queue.splice(0, FLUSH_AT);
  const batch = rawBatch.filter((ex) => {
    const parsed = parseHttpUrl(ex.url);
    if (!parsed) return false;
    for (const origin of excludedOrigins) {
      if (sameOriginAsServer(parsed, origin)) return false;
    }
    if (
      headersCarryToken(ex.requestHeaders, excludedTokens) ||
      headersCarryToken(ex.responseHeaders, excludedTokens)
    ) {
      return false;
    }
    return true;
  });
  if (batch.length < rawBatch.length) {
    owner.dropped += rawBatch.length - batch.length;
  }
  if (batch.length === 0) {
    await saveState(owner);
    return true;
  }
  let ok = false;
  let abortHandle = null;
  try {
    abortHandle = createAbortHandle();
    owner.flushAbort = abortHandle;
    const res = await fetchBounded(
      `${serverCheck.url}/api/traffic/ingest`,
      {
        method: "POST",
        headers: { Authorization: `Bearer ${submitToken}`, "Content-Type": "application/json" },
        body: JSON.stringify({ exchanges: batch }),
      },
      INGEST_FLUSH_TIMEOUT_MS,
      abortHandle
    );
    if (!res.ok) {
      const text =
        typeof res.text === "function"
          ? (await raceTimeout(res.text(), INGEST_FLUSH_TIMEOUT_MS)).slice(0, 200)
          : "";
      throw new Error(`HTTP ${res.status}: ${text}`);
    }
    const out = await raceTimeout(res.json(), INGEST_FLUSH_TIMEOUT_MS);
    owner.ingested += out.ingested || 0;
    owner.failed += out.failed || 0;
    owner.lastError = out.failed ? `${out.failed} entries rejected by the server` : "";
    ok = true;
  } catch (e) {
    if (abortHandle) abortHandle.abort();
    // put the batch back (oldest first) but cap the queue so a dead server
    // cannot grow memory unbounded
    owner.queue = batch.concat(owner.queue).slice(0, 200);
    owner.lastError = e.message;
    owner.flushFailCount++;
  } finally {
    if (abortHandle && owner.flushAbort === abortHandle) {
      owner.flushAbort = null;
    }
  }
  await saveState(owner);
  if (
    isCurrentOwner(owner) &&
    owner.capturing &&
    !owner.stopping &&
    owner.mode === "webRequest" &&
    owner.queue.length > 0
  ) {
    scheduleWebRequestFlush(owner, owner.lastError ? WEBREQUEST_FLUSH_RETRY_MS : 0);
  }
  return ok;
}

function handleDebuggerEvent(source, method, params) {
  if (!source || !source.tabId) return;
  const owner = findSessionByTabId(source.tabId, "debugger");
  if (!owner) return;
  if (method === "Network.requestWillBeSentExtraInfo") {
    const extras = extrasFor(params.requestId, owner);
    extras.request.push(params.headers || {});
    if (!owner.stopping) {
      const info = owner.requests.get(params.requestId);
      if (info && info.responseReceived && info.hasExtra) {
        tryObserveCdpRequestTokens(owner, info);
      }
    }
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
        prior.responseReceived = true;
        tryObserveCdpRequestTokens(owner, prior);
        if (priorHasExtra) extras.nextHop++;
        trackCapture(owner, reqId, extras, queueExchange(owner, prior, params.redirectResponse, false));
      } else if (priorHasExtra) {
        // A dropped prior hop may still emit *ExtraInfo events; advance the
        // absolute cursor so a later in-scope hop never reads its headers.
        extras.nextHop++;
      }
    }
    const hop = extras.nextHop;
    const previousHop = extras.lastHop;
    if (!isUrlInScope(params.request.url, owner) || headersCarryToken(params.request.headers, excludedTokensFor(owner))) {
      owner.requests.delete(reqId);
      owner.dropped++;
      saveState(owner);
      return;
    }
    // Defer CDP token observation until responseReceived or redirectResponse
    // confirms whether this hop owns extras.request[hop] (and any ExtraInfo
    // passes the extension-JWT filter).
    const tokenSeq = owner.nextTokenSeq++;
    const parsedReqUrl = parseHttpUrl(params.request.url);
    const postData = truncate(params.request.postData || "");
    if (!owner.requests.has(reqId) && owner.requests.size >= MAX_TRACKED) {
      const oldest = owner.requests.keys().next().value;
      owner.requests.delete(oldest);
    }
    const info = {
      requestId: reqId,
      method: params.request.method,
      url: params.request.url,
      headers: params.request.headers,
      postData,
      extras,
      hop, // absolute index into extras; hops without ExtraInfo do not advance it
      previousHop, // keeps accepted hops in a redirect chain in order across excluded hops
      tokenSeq,
      tokenHost: parsedReqUrl ? parsedReqUrl.hostname : "",
      responseReceived: false,
      hasExtra: false,
      tokensObserved: false,
      jwtRejected: false,
    };
    owner.requests.set(reqId, info);
  } else if (method === "Network.responseReceived") {
    const info = owner.requests.get(params.requestId);
    if (info) {
      info.response = params.response;
      info.responseReceived = true;
      info.hasExtra = !!params.hasExtraInfo;
      tryObserveCdpRequestTokens(owner, info);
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
    trackCapture(owner, reqId, info.extras, queueExchange(owner, info, info.response));
  }
}

chrome.debugger.onEvent.addListener((source, method, params) => {
  whenStateReady(() => handleDebuggerEvent(source, method, params));
});

function handleDebuggerDetach(source) {
  if (!source || source.tabId == null) return;
  const owner = findSessionByTabId(source.tabId, "debugger");
  if (!owner) return;
  // DevTools opened, or the tab navigated somewhere undebaggable: stop
  // cleanly instead of silently dropping events. Pending exchanges already
  // accepted keep their snapshotted filtering context until they settle.
  cancelTimer(owner.flushTimer);
  owner.flushTimer = null;
  const hasRetainedWork =
    owner.queue.length > 0 || owner.pending.size > 0 || Boolean(owner.flushInFlight);
  if (hasRetainedWork) {
    if (!owner.retainedIngest && owner.serverUrl && owner.token) {
      owner.retainedIngest = { serverUrl: owner.serverUrl, token: owner.token };
    }
  } else {
    owner.retainedIngest = null;
    owner.excludedTokens.clear();
  }
  if (owner.syncSession || owner.sessionSynced || owner.syncInFlight) {
    revokeSession(owner);
  }
  owner.capturing = false;
  owner.mode = "idle";
  owner.fallbackReason = "";
  owner.tabId = null;
  owner.allowedHosts = [];
  owner.partitionScheme = "";
  owner.partitionHost = "";
  owner.serverUrl = "";
  owner.syncedServerUrl = "";
  owner.serverOrigin = null;
  owner.token = "";
  owner.evictedTokenSeq.clear();
  owner.requests.clear();
  owner.webRequests.clear();
  for (const [id, entry] of owner.extras) {
    entry.chainOpen = false;
    cleanupExtras(owner, id, entry);
  }
  owner.lastError = "debugger detached (DevTools opened?)";
  updateActionBadge();
  saveState(owner);
}

chrome.debugger.onDetach.addListener((source) => {
  whenStateReady(() => handleDebuggerDetach(source));
});

if (hasCookiesApi() && chrome.cookies.onChanged && typeof chrome.cookies.onChanged.addListener === "function") {
  chrome.cookies.onChanged.addListener((changeInfo) => {
    whenStateReady(() => {
      if (!changeInfo || !changeInfo.cookie) return;
      const cookie = changeInfo.cookie;
      const cookieStoreId = String(cookie.storeId ?? "0");
      for (const jar of ["normal", "incognito"]) {
        const owner = sessionsByJar[jar];
        if (!owner.capturing || owner.stopping || !owner.syncSession) continue;
        if (String(owner.storeId) !== cookieStoreId) continue;
        if (!cookiePartitionAllowed(cookie, owner)) continue;
        if (cookieBelongsToServer(cookie, owner.serverOrigin)) continue;
        if (!cookieMatchesScope(cookie, owner.allowedHosts)) continue;
        if (cookieCarriesToken(cookie, excludedTokensFor(owner))) continue;
        scheduleSessionSync(owner);
      }
    });
  });
}

function addWebRequestListener(event, fn, baseSpecs) {
  if (!event || typeof event.addListener !== "function") return;
  const filter = { urls: ["http://*/*", "https://*/*"] };
  if (!baseSpecs || baseSpecs.length === 0) {
    event.addListener(fn, filter);
    return;
  }
  try {
    event.addListener(fn, filter, [...baseSpecs, "extraHeaders"]);
  } catch (_) {
    event.addListener(fn, filter, baseSpecs);
  }
}

if (hasWebRequestApi()) {
  if (chrome.webRequest.onBeforeRequest) {
    addWebRequestListener(
      chrome.webRequest.onBeforeRequest,
      (details) => {
        whenStateReady(() => {
          if (!details || details.tabId == null || details.tabId < 0) return;
          const owner = findSessionByTabId(details.tabId, "webRequest");
          if (!owner || owner.stopping) return;
          if (!isUrlInScope(details.url, owner)) return;
          const parsedUrl = parseHttpUrl(details.url);
          const postData = extractWebRequestBody(details.requestBody);
          if (!owner.webRequests.has(details.requestId) && owner.webRequests.size >= MAX_TRACKED) {
            const oldest = owner.webRequests.keys().next().value;
            owner.webRequests.delete(oldest);
          }
          owner.webRequests.set(details.requestId, {
            requestId: details.requestId,
            method: details.method || "GET",
            url: details.url,
            headers: {},
            postData,
            statusCode: 0,
            responseHeaders: [],
            headersSent: false,
            tokenHost: parsedUrl ? parsedUrl.hostname : "",
            tokensObserved: false,
          });
        });
      },
      ["requestBody"]
    );
  }

  addWebRequestListener(
    chrome.webRequest.onBeforeSendHeaders,
    (details) => {
      whenStateReady(() => {
        if (!details || details.tabId == null || details.tabId < 0) return;
        const owner = findSessionByTabId(details.tabId);
        if (!owner || owner.stopping) return;
        const prev = owner.webRequests.get(details.requestId);
        // Once upgraded to debugger mode, ignore new webRequest starts and only
        // attach headers to an entry already started via onBeforeRequest.
        if (owner.mode !== "webRequest" && (!prev || prev.headersSent)) return;
        const reqHeaders = headersArrayToObject(details.requestHeaders || [], false);
        if (!isUrlInScope(details.url, owner) || headersCarryToken(reqHeaders, excludedTokensFor(owner))) {
          owner.webRequests.delete(details.requestId);
          owner.dropped++;
          saveState(owner);
          return;
        }
        const tokenSeq = prev && typeof prev.tokenSeq === "number" ? prev.tokenSeq : owner.nextTokenSeq++;
        const parsedUrl = parseHttpUrl(details.url);
        observeRequestTokens(owner, details.url, reqHeaders, tokenSeq);
        if (!prev && owner.webRequests.size >= MAX_TRACKED) {
          const oldest = owner.webRequests.keys().next().value;
          owner.webRequests.delete(oldest);
        }
        owner.webRequests.set(details.requestId, {
          requestId: details.requestId,
          method: details.method || (prev && prev.method) || "GET",
          url: details.url,
          headers: reqHeaders,
          postData: (prev && prev.postData) || "",
          statusCode: (prev && prev.statusCode) || 0,
          responseHeaders: (prev && prev.responseHeaders) || [],
          headersSent: true,
          tokenSeq,
          tokenHost: parsedUrl ? parsedUrl.hostname : "",
          tokensObserved: true,
        });
      });
    },
    ["requestHeaders"]
  );

  if (chrome.webRequest.onBeforeRedirect) {
    addWebRequestListener(
      chrome.webRequest.onBeforeRedirect,
      (details) => {
        whenStateReady(() => {
          if (!details || details.tabId == null || details.tabId < 0) return;
          const owner = findSessionByTabId(details.tabId);
          if (!owner || owner.stopping) return;
          const info = owner.webRequests.get(details.requestId);
          if (!info) return;
          owner.webRequests.delete(details.requestId);
          queueWebRequestExchange(owner, info, details.statusCode || 302, details.responseHeaders || []);
        });
      },
      ["responseHeaders"]
    );
  }

  if (chrome.webRequest.onHeadersReceived) {
    addWebRequestListener(
      chrome.webRequest.onHeadersReceived,
      (details) => {
        whenStateReady(() => {
          if (!details || details.tabId == null || details.tabId < 0) return;
          const owner = findSessionByTabId(details.tabId);
          if (!owner || owner.stopping) return;
          const info = owner.webRequests.get(details.requestId);
          if (info) {
            info.statusCode = details.statusCode || info.statusCode;
            if (details.responseHeaders) info.responseHeaders = details.responseHeaders;
          }
        });
      },
      ["responseHeaders"]
    );
  }

  if (chrome.webRequest.onCompleted) {
    addWebRequestListener(
      chrome.webRequest.onCompleted,
      (details) => {
        whenStateReady(() => {
          if (!details || details.tabId == null || details.tabId < 0) return;
          const owner = findSessionByTabId(details.tabId);
          if (!owner || owner.stopping) return;
          const info = owner.webRequests.get(details.requestId);
          if (!info) return;
          owner.webRequests.delete(details.requestId);
          const status = details.statusCode || info.statusCode || 0;
          const respHeaders = details.responseHeaders || info.responseHeaders || [];
          queueWebRequestExchange(owner, info, status, respHeaders);
        });
      },
      ["responseHeaders"]
    );
  }

  if (chrome.webRequest.onErrorOccurred) {
    addWebRequestListener(
      chrome.webRequest.onErrorOccurred,
      (details) => {
        whenStateReady(() => {
          if (!details || details.tabId == null || details.tabId < 0) return;
          const owner = findSessionByTabId(details.tabId);
          if (!owner) return;
          owner.webRequests.delete(details.requestId);
        });
      },
      []
    );
  }
}

if (chrome.tabs && chrome.tabs.onUpdated && typeof chrome.tabs.onUpdated.addListener === "function") {
  chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
    whenStateReady(() => {
      const owner = findSessionByTabId(tabId);
      if (!owner || owner.stopping) return;
      const nextUrl = (changeInfo && changeInfo.url) || (tab && tab.url) || "";
      if (nextUrl && updatePartitionContextFromUrl(owner, nextUrl)) {
        saveState(owner);
        if (owner.syncSession) {
          scheduleSessionSync(owner, true);
        }
      }
      if (changeInfo && changeInfo.status === "complete" && owner.mode === "webRequest") {
        tryUpgradeDebugger(owner);
      }
    });
  });
}

if (chrome.tabs && chrome.tabs.onRemoved && typeof chrome.tabs.onRemoved.addListener === "function") {
  chrome.tabs.onRemoved.addListener((tabId) => {
    whenStateReady(() => {
      const owner = findSessionByTabId(tabId, "webRequest");
      if (!owner || owner.stopping) return;
      stopJar(owner.jar);
    });
  });
}

async function stateSnapshot(owner) {
  return {
    capturing: owner.capturing,
    tabId: owner.tabId,
    allowedHosts: owner.allowedHosts,
    ingested: owner.ingested,
    failed: owner.failed,
    dropped: owner.dropped,
    queued: owner.queue.length,
    lastError: effectiveLastError(owner),
    jar: owner.jar,
    storeId: owner.storeId,
    label: owner.label,
    mode: owner.mode,
    fallbackReason: owner.fallbackReason,
    syncSession: owner.syncSession,
    sessionSynced: owner.sessionSynced,
    syncedCookieCount: owner.syncedCookieCount,
    syncedTokenHeaders: owner.syncedTokenHeaders,
    lastSyncAt: owner.lastSyncAt,
    lastSyncError: owner.lastSyncError,
    cookiesApiAvailable: hasCookiesApi(),
    webRequestApiAvailable: hasWebRequestApi(),
    jars: {
      normal: jarSummary(sessionsByJar.normal),
      incognito: jarSummary(sessionsByJar.incognito),
    },
  };
}

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  (async () => {
    await restoreStateOnce();
    switch (msg?.type) {
      case "getState": {
        const jar = await resolveTargetJar(msg, true);
        const owner = sessionsByJar[jar];
        const snapshot = await stateSnapshot(owner);
        sendResponse({
          ...snapshot,
          configured: !!(await getConfig()).serverUrl,
        });
        return;
      }
      case "start":
        sendResponse(await start(msg));
        return;
      case "stop": {
        const jar = await resolveTargetJar(msg, true);
        sendResponse(await stopJar(jar));
        return;
      }
      case "disconnectSession": {
        const jar = await resolveTargetJar(msg, true);
        const owner = sessionsByJar[jar];
        await revokeSession(owner);
        await revokePendingStaleSync(owner);
        if (isCurrentOwner(owner)) await saveState(owner);
        sendResponse({ ok: true, jar });
        return;
      }
      case "retryDebugger": {
        const jar = await resolveTargetJar(msg, true);
        const owner = sessionsByJar[jar];
        sendResponse(await tryUpgradeDebugger(owner));
        return;
      }
      case "syncNow": {
        const jar = await resolveTargetJar(msg, true);
        const owner = sessionsByJar[jar];
        sendResponse(await syncSessionNow(owner));
        return;
      }
      case "flushNow": {
        const jar = await resolveTargetJar(msg, true);
        const owner = sessionsByJar[jar];
        cancelTimer(owner.flushTimer);
        owner.flushTimer = null;
        if (!owner.capturing) {
          while (owner.pending.size) await Promise.allSettled(owner.pending);
        }
        if (isCurrentOwner(owner)) await flush(owner);
        sendResponse(await stateSnapshot(owner));
        return;
      }
      default:
        sendResponse({ ok: false, error: "unknown message" });
    }
  })();
  return true; // async sendResponse
});

// Eagerly restore any active webRequest fallback capture metadata on worker start.
restoreStateOnce();
