import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

function createHarness({
  serverUrl = "http://127.0.0.1:8787",
  token = "artex-panel-jwt-secret",
  allowedHosts = "",
  redactHeaders = false,
  syncSession = undefined,
  tabs = [{ id: 10, url: "https://app.example.com/dashboard", incognito: false }],
  activeTabIndex = 0,
  cookies = [],
  rejectPartitionKey = false,
  withCookies = true,
  withWebRequest = true,
  rejectExtraHeaders = false,
  attachFailCount = 0,
} = {}) {
  const listeners = {
    webRequest: {},
  };
  const ingestCalls = [];
  const postedExchanges = [];
  const sessionPosts = [];
  const sessionDeletes = [];
  const allFetches = [];
  const sessionStorageWrites = [];
  const localStorageWrites = [];
  const badgeHistory = [];
  const store = { serverUrl, token, allowedHosts, redactHeaders };
  if (syncSession !== undefined) store.syncSession = syncSession;

  let currentActiveTab = tabs[activeTabIndex] || tabs[0];
  let remainingAttachFails = attachFailCount;
  const cookieJar = [...cookies];

  function matchesCookieDomainQuery(cookieDomain, queryDomain) {
    const cd = String(cookieDomain || "").replace(/^\.+/, "").toLowerCase();
    const qd = String(queryDomain || "").replace(/^\.+/, "").toLowerCase();
    return cd === qd || cd.endsWith("." + qd);
  }

  const chrome = {
    storage: {
      session: {
        set: async (data) => {
          sessionStorageWrites.push(JSON.parse(JSON.stringify(data)));
        },
      },
      local: {
        get: async () => ({ ...store }),
        set: async (data) => {
          localStorageWrites.push(JSON.parse(JSON.stringify(data)));
          Object.assign(store, data);
        },
      },
    },
    tabs: {
      query: async () => (currentActiveTab ? [currentActiveTab] : []),
      onUpdated: { addListener: (fn) => (listeners.tabUpdated = fn) },
      onRemoved: { addListener: (fn) => (listeners.tabRemoved = fn) },
    },
    debugger: {
      attach: async () => {
        if (remainingAttachFails > 0) {
          remainingAttachFails--;
          throw new Error("Another debugger is already attached to the tab with id");
        }
      },
      detach: async () => {},
      sendCommand: async (_t, method) =>
        method === "Network.getResponseBody" ? { body: '{"cdp":true}', base64Encoded: false } : {},
      onEvent: { addListener: (fn) => (listeners.debuggerEvent = fn) },
      onDetach: { addListener: (fn) => (listeners.debuggerDetach = fn) },
    },
    action: {
      setBadgeText(v) {
        badgeHistory.push(v.text);
      },
      setBadgeBackgroundColor() {},
    },
    runtime: {
      onMessage: { addListener: (fn) => (listeners.message = fn) },
    },
  };

  if (withCookies) {
    chrome.cookies = {
      getAll: async (details) => {
        if (rejectPartitionKey && details && Object.prototype.hasOwnProperty.call(details, "partitionKey")) {
          throw new Error("Unexpected property: partitionKey");
        }
        return cookieJar
          .filter((c) => {
            if (details.storeId != null && String(c.storeId ?? "0") !== String(details.storeId)) return false;
            if (details.domain && !matchesCookieDomainQuery(c.domain, details.domain)) return false;
            return true;
          })
          .map((c) => ({ ...c }));
      },
      onChanged: { addListener: (fn) => (listeners.cookieChanged = fn) },
    };
  }

  if (withWebRequest) {
    const mkEvent = (name) => ({
      addListener: (fn, _filter, extraSpec) => {
        if (rejectExtraHeaders && Array.isArray(extraSpec) && extraSpec.includes("extraHeaders")) {
          throw new Error("extraHeaders not supported");
        }
        listeners.webRequest[name] = fn;
      },
    });
    chrome.webRequest = {
      onBeforeRequest: mkEvent("onBeforeRequest"),
      onBeforeSendHeaders: mkEvent("onBeforeSendHeaders"),
      onBeforeRedirect: mkEvent("onBeforeRedirect"),
      onHeadersReceived: mkEvent("onHeadersReceived"),
      onCompleted: mkEvent("onCompleted"),
      onErrorOccurred: mkEvent("onErrorOccurred"),
    };
  }

  const fetch = async (url, init = {}) => {
    const method = (init.method || "GET").toUpperCase();
    const parsedBody = init.body ? JSON.parse(init.body) : null;
    allFetches.push({ url, method, headers: init.headers || {}, body: parsedBody });

    if (url.endsWith("/api/traffic/ingest")) {
      ingestCalls.push({ url, headers: init.headers || {}, body: parsedBody });
      postedExchanges.push(...parsedBody.exchanges);
      return {
        ok: true,
        status: 200,
        json: async () => ({ ingested: parsedBody.exchanges.length, failed: 0 }),
        text: async () => "",
      };
    }

    if (url.endsWith("/api/traffic/sessions") && method === "POST") {
      sessionPosts.push({ url, headers: init.headers || {}, body: parsedBody });
      const tokenHeaders = [...new Set((parsedBody.tokens || []).map((t) => t.name))];
      return {
        ok: true,
        status: 200,
        json: async () => ({
          session: {
            label: parsedBody.label,
            jar: parsedBody.jar,
            sites: parsedBody.sites,
            cookie_count: (parsedBody.cookies || []).length,
            token_headers: tokenHeaders,
            updated_at: "2026-12-29T00:00:00Z",
          },
        }),
        text: async () => "",
      };
    }

    if (url.includes("/api/traffic/sessions/") && method === "DELETE") {
      sessionDeletes.push({ url, headers: init.headers || {} });
      return {
        ok: true,
        status: 200,
        json: async () => ({ deleted: true }),
        text: async () => "",
      };
    }

    return { ok: false, status: 404, text: async () => "not found", json: async () => ({}) };
  };

  const ctx = vm.createContext({
    chrome,
    fetch,
    console,
    Map,
    Set,
    URL,
    JSON,
    Promise,
    setTimeout,
    clearTimeout,
    TextDecoder,
    Date,
    Math,
  });
  vm.runInContext(readFileSync(new URL("../background.js", import.meta.url), "utf8"), ctx);

  const send = (msg) => new Promise((resolve) => listeners.message(msg, {}, resolve));
  const cdpEvent = (tabId, method, params) => listeners.debuggerEvent({ tabId }, method, params);
  const setActiveTab = (tab) => {
    currentActiveTab = tab;
  };
  const emitCookieChange = (cookie, removed = false, cause = "explicit") => {
    if (removed) {
      const idx = cookieJar.findIndex(
        (c) => c.name === cookie.name && c.domain === cookie.domain && String(c.storeId ?? "0") === String(cookie.storeId ?? "0")
      );
      if (idx >= 0) cookieJar.splice(idx, 1);
    } else {
      const idx = cookieJar.findIndex(
        (c) => c.name === cookie.name && c.domain === cookie.domain && String(c.storeId ?? "0") === String(cookie.storeId ?? "0")
      );
      if (idx >= 0) cookieJar[idx] = { ...cookie };
      else cookieJar.push({ ...cookie });
    }
    listeners.cookieChanged({ removed, cookie: { ...cookie }, cause });
  };

  return {
    store,
    cookieJar,
    listeners,
    ingestCalls,
    postedExchanges,
    sessionPosts,
    sessionDeletes,
    allFetches,
    sessionStorageWrites,
    localStorageWrites,
    badgeHistory,
    send,
    cdpEvent,
    setActiveTab,
    emitCookieChange,
  };
}

function emitCdpSimple(cdpEvent, tabId, id, method, url, reqHeaders = {}, respHeaders = {}) {
  cdpEvent(tabId, "Network.requestWillBeSent", {
    requestId: id,
    request: { method, url, headers: reqHeaders, postData: "" },
  });
  cdpEvent(tabId, "Network.responseReceived", {
    requestId: id,
    response: { status: 200, headers: { "content-type": "application/json", ...respHeaders } },
  });
  cdpEvent(tabId, "Network.loadingFinished", { requestId: id });
}

test("simultaneous normal (storeId 0, account_a) and incognito (storeId 1, account_b) capture and live session sync", async () => {
  const normalTab = { id: 10, url: "https://app.example.com/admin", incognito: false };
  const incogTab = { id: 20, url: "https://app.example.com/profile", incognito: true };
  const h = createHarness({
    allowedHosts: "app.example.com, *.api.example.com",
    tabs: [normalTab, incogTab],
    cookies: [
      {
        name: "sid",
        value: "normal-admin-session",
        domain: ".example.com",
        path: "/",
        secure: true,
        httpOnly: true,
        hostOnly: false,
        expirationDate: 1900000000.9,
        storeId: "0",
      },
      {
        name: "sid",
        value: "incognito-user-session",
        domain: ".example.com",
        path: "/",
        secure: true,
        httpOnly: true,
        hostOnly: false,
        expirationDate: 1900000000.2,
        storeId: "1",
      },
      {
        name: "api_pref",
        value: "v1-only",
        domain: "v1.api.example.com",
        path: "/v1",
        secure: true,
        httpOnly: false,
        hostOnly: true,
        storeId: "1",
      },
    ],
  });

  // Start normal jar (defaults to account_a, storeId "0").
  h.setActiveTab(normalTab);
  const startA = await h.send({ type: "start" });
  assert.equal(startA.ok, true);
  assert.equal(startA.jar, "normal");
  assert.equal(startA.label, "account_a");
  assert.equal(startA.mode, "debugger");

  // Start incognito jar simultaneously (defaults to account_b, storeId "1").
  h.setActiveTab(incogTab);
  const startB = await h.send({ type: "start" });
  assert.equal(startB.ok, true);
  assert.equal(startB.jar, "incognito");
  assert.equal(startB.label, "account_b");
  assert.equal(startB.mode, "debugger");

  // Verify exact server API contract on both initial session pushes.
  assert.equal(h.sessionPosts.length, 2);
  assert.equal(h.sessionPosts[0].url, "http://127.0.0.1:8787/api/traffic/sessions");
  assert.equal(h.sessionPosts[0].headers.Authorization, "Bearer artex-panel-jwt-secret");
  assert.deepEqual(h.sessionPosts[0].body, {
    label: "account_a",
    jar: "normal",
    sites: ["app.example.com", "*.api.example.com"],
    cookies: [
      {
        name: "sid",
        value: "normal-admin-session",
        domain: ".example.com",
        path: "/",
        secure: true,
        httpOnly: true,
        hostOnly: false,
        expires: 1900000000,
      },
    ],
    tokens: [],
  });
  assert.deepEqual(h.sessionPosts[1].body, {
    label: "account_b",
    jar: "incognito",
    sites: ["app.example.com", "*.api.example.com"],
    cookies: [
      {
        name: "sid",
        value: "incognito-user-session",
        domain: ".example.com",
        path: "/",
        secure: true,
        httpOnly: true,
        hostOnly: false,
        expires: 1900000000,
      },
      {
        name: "api_pref",
        value: "v1-only",
        domain: "v1.api.example.com",
        path: "/v1",
        secure: true,
        httpOnly: false,
        hostOnly: true,
        expires: 0,
      },
    ],
    tokens: [],
  });

  // Both jars show active in getState and badge indicates 2x.
  const state = await h.send({ type: "getState", jar: "incognito" });
  assert.equal(state.jars.normal.capturing, true);
  assert.equal(state.jars.normal.label, "account_a");
  assert.equal(state.jars.normal.syncedCookieCount, 1);
  assert.equal(state.jars.incognito.capturing, true);
  assert.equal(state.jars.incognito.label, "account_b");
  assert.equal(state.jars.incognito.syncedCookieCount, 2);
  assert.equal(h.badgeHistory.at(-1), "2x");

  // Emit traffic on both tabs simultaneously.
  emitCdpSimple(h.cdpEvent, 10, "a1", "GET", "https://app.example.com/api/admin/users");
  emitCdpSimple(h.cdpEvent, 20, "b1", "GET", "https://v1.api.example.com/me");

  // Stop only normal jar; incognito must remain active!
  await h.send({ type: "stop", jar: "normal" });
  assert.equal(h.sessionDeletes.length, 1);
  assert.equal(h.sessionDeletes[0].url, "http://127.0.0.1:8787/api/traffic/sessions/account_a");
  const afterNormalStop = await h.send({ type: "getState", jar: "incognito" });
  assert.equal(afterNormalStop.jars.normal.capturing, false);
  assert.equal(afterNormalStop.jars.incognito.capturing, true);
  assert.equal(h.badgeHistory.at(-1), "REC");

  // Stop incognito jar.
  await h.send({ type: "stop", jar: "incognito" });
  assert.equal(h.sessionDeletes.length, 2);
  assert.equal(h.sessionDeletes[1].url, "http://127.0.0.1:8787/api/traffic/sessions/account_b");
  assert.deepEqual(
    h.postedExchanges.map((e) => e.url),
    ["https://app.example.com/api/admin/users", "https://v1.api.example.com/me"]
  );
  assert.equal(h.badgeHistory.at(-1), "");

  // Raw cookie values must NEVER be persisted to chrome.storage.local or chrome.storage.session.
  assert.equal(h.localStorageWrites.length, 0);
  const dumpedSessionStorage = JSON.stringify(h.sessionStorageWrites);
  assert.equal(dumpedSessionStorage.includes("normal-admin-session"), false);
  assert.equal(dumpedSessionStorage.includes("incognito-user-session"), false);
});

test("label validation rejects reserved, malformed, and colliding labels across jars", async () => {
  const normalTab = { id: 10, url: "https://app.example.com/", incognito: false };
  const incogTab = { id: 20, url: "https://app.example.com/", incognito: true };
  const h = createHarness({ tabs: [normalTab, incogTab] });

  for (const bad of ["anon", "ANON", "signed_out", "Signed-Out", "bad label", "admin@corp", "a".repeat(25)]) {
    h.setActiveTab(normalTab);
    const res = await h.send({ type: "start", label: bad });
    assert.equal(res.ok, false, `expected label "${bad}" to be rejected`);
  }

  h.setActiveTab(normalTab);
  assert.equal((await h.send({ type: "start", label: "admin_1" })).ok, true);

  // Colliding label (case-insensitive) on incognito jar is refused.
  h.setActiveTab(incogTab);
  const collide = await h.send({ type: "start", label: "ADMIN_1" });
  assert.equal(collide.ok, false);
  assert.match(collide.error, /already active/i);

  // Distinct label succeeds.
  assert.equal((await h.send({ type: "start", label: "customer-2" })).ok, true);
  await h.send({ type: "stop", jar: "normal" });
  await h.send({ type: "stop", jar: "incognito" });
});

test("partitioned cookie filtering, panel origin exclusion, extension JWT exclusion, and partitionKey fallback", async () => {
  const h = createHarness({
    serverUrl: "https://artex.corp",
    token: "artex-super-secret-jwt",
    allowedHosts: "app.corp, *.svc.corp",
    rejectPartitionKey: true, // exercises older Chromium fallback to { domain, storeId }
    tabs: [{ id: 10, url: "https://app.corp/home", incognito: false }],
    cookies: [
      // Kept: exact host match
      { name: "app_sid", value: "valid-1", domain: "app.corp", path: "/", hostOnly: true, storeId: "0" },
      // Kept: partitioned cookie with in-scope topLevelSite
      {
        name: "part_ok",
        value: "valid-part",
        domain: "api.svc.corp",
        path: "/",
        hostOnly: true,
        partitionKey: { topLevelSite: "https://app.corp" },
        storeId: "0",
      },
      // Dropped: partitioned cookie with out-of-scope topLevelSite
      {
        name: "part_bad",
        value: "leak-part",
        domain: "api.svc.corp",
        path: "/",
        hostOnly: true,
        partitionKey: { topLevelSite: "https://tracker.unrelated.example" },
        storeId: "0",
      },
      // Dropped: partitioned cookie whose topLevelSite is the ARTEX panel origin
      {
        name: "part_panel",
        value: "panel-part",
        domain: "app.corp",
        path: "/",
        hostOnly: true,
        partitionKey: { topLevelSite: "https://artex.corp" },
        storeId: "0",
      },
      // Dropped: cookie belonging to the ARTEX panel host
      { name: "panel_sid", value: "panel-cookie", domain: "artex.corp", path: "/", hostOnly: true, storeId: "0" },
      // Dropped: cookie carrying the extension's own ARTEX JWT
      { name: "artex_token", value: "artex-super-secret-jwt", domain: "app.corp", path: "/", hostOnly: true, storeId: "0" },
      // Dropped: out-of-scope sibling host
      { name: "other_sid", value: "other-val", domain: "other.corp", path: "/", hostOnly: true, storeId: "0" },
      // Dropped: expired cookie
      { name: "old_sid", value: "expired", domain: "app.corp", path: "/", hostOnly: true, expirationDate: 1000, storeId: "0" },
    ],
  });

  const started = await h.send({ type: "start" });
  assert.equal(started.ok, true);
  assert.equal(h.sessionPosts.length, 1);
  assert.deepEqual(
    h.sessionPosts[0].body.cookies.map((c) => c.name).sort(),
    ["app_sid", "part_ok"]
  );

  // Request carrying the extension's own JWT must NOT populate synced tokens.
  emitCdpSimple(h.cdpEvent, 10, "t1", "GET", "https://app.corp/leak", {
    Authorization: "Bearer artex-super-secret-jwt",
    "X-CSRF-Token": "should-not-stick-with-panel-jwt",
  });
  await new Promise((r) => setTimeout(r, 450));
  assert.equal(h.sessionPosts.length, 1, "extension JWT request must never trigger token sync");

  await h.send({ type: "stop" });
});

test("token header capture and debounced chrome.cookies.onChanged re-sync isolated per jar", async () => {
  const normalTab = { id: 10, url: "https://app.example.com/", incognito: false };
  const incogTab = { id: 20, url: "https://app.example.com/", incognito: true };
  const h = createHarness({
    tabs: [normalTab, incogTab],
    cookies: [
      { name: "sid", value: "a-v1", domain: "app.example.com", path: "/", hostOnly: true, storeId: "0" },
      { name: "sid", value: "b-v1", domain: "app.example.com", path: "/", hostOnly: true, storeId: "1" },
    ],
  });

  h.setActiveTab(normalTab);
  await h.send({ type: "start", label: "alice" });
  h.setActiveTab(incogTab);
  await h.send({ type: "start", label: "bob" });
  assert.equal(h.sessionPosts.length, 2);

  // Observe token headers on normal tab (Authorization, X-CSRF-Token, regex-matched X-Session-Token; Cookie & X-Custom excluded).
  emitCdpSimple(h.cdpEvent, 10, "req1", "POST", "https://app.example.com/api/orders", {
    Authorization: "Bearer alice-jwt-1",
    "X-CSRF-Token": "csrf-aaa",
    "X-Session-Token": "sess-111",
    Cookie: "sid=a-v1",
    "X-Custom-Header": "ignored",
  });

  // Rapid cookie rotation in normal storeId "0" + unrelated out-of-scope cookie change within debounce window.
  h.emitCookieChange(
    { name: "sid", value: "a-v2", domain: "app.example.com", path: "/", hostOnly: true, storeId: "0" },
    false
  );
  h.emitCookieChange(
    { name: "track", value: "nope", domain: "unrelated.example", path: "/", hostOnly: true, storeId: "0" },
    false
  );

  // Wait past the 400ms debounce window; rapid updates must coalesce into a single POST for alice (and ZERO for bob).
  await new Promise((r) => setTimeout(r, 500));
  assert.equal(h.sessionPosts.length, 3);
  const latest = h.sessionPosts[2].body;
  assert.equal(latest.label, "alice");
  assert.equal(latest.jar, "normal");
  assert.deepEqual(
    latest.cookies.map((c) => `${c.name}=${c.value}`),
    ["sid=a-v2"]
  );
  assert.deepEqual(
    latest.tokens.map((t) => `${t.host}|${t.name}|${t.value}`).sort(),
    [
      "app.example.com|Authorization|Bearer alice-jwt-1",
      "app.example.com|X-CSRF-Token|csrf-aaa",
      "app.example.com|X-Session-Token|sess-111",
    ]
  );

  // Ensure token values never leak into chrome.storage.session.
  const dumpedSessionStorage = JSON.stringify(h.sessionStorageWrites);
  assert.equal(dumpedSessionStorage.includes("alice-jwt-1"), false);
  assert.equal(dumpedSessionStorage.includes("csrf-aaa"), false);

  await h.send({ type: "stop", jar: "normal" });
  await h.send({ type: "stop", jar: "incognito" });
});

test("redactHeaders redacts /api/traffic/ingest while still syncing live cookies and tokens to RAM-only /api/traffic/sessions", async () => {
  const h = createHarness({
    redactHeaders: true,
    tabs: [{ id: 10, url: "https://app.example.com/", incognito: false }],
    cookies: [{ name: "sid", value: "live-cookie-val", domain: "app.example.com", path: "/", hostOnly: true, storeId: "0" }],
  });

  await h.send({ type: "start" });
  assert.equal(h.sessionPosts.length, 1);
  assert.equal(h.sessionPosts[0].body.cookies[0].value, "live-cookie-val");

  // CDP request with Authorization + Cookie + X-CSRF-Token in ExtraInfo.
  h.cdpEvent(10, "Network.requestWillBeSent", {
    requestId: "r1",
    request: { method: "POST", url: "https://app.example.com/api/transfer", headers: { "X-CSRF-Token": "live-csrf-42" } },
  });
  h.cdpEvent(10, "Network.responseReceived", {
    requestId: "r1",
    hasExtraInfo: true,
    response: { status: 200, headers: { "content-type": "application/json" } },
  });
  h.cdpEvent(10, "Network.requestWillBeSentExtraInfo", {
    requestId: "r1",
    headers: { Authorization: "Bearer live-user-jwt", Cookie: "sid=live-cookie-val", "X-CSRF-Token": "live-csrf-42" },
  });
  h.cdpEvent(10, "Network.responseReceivedExtraInfo", {
    requestId: "r1",
    headers: { "set-cookie": "sid=rotated-cookie; HttpOnly" },
  });
  h.cdpEvent(10, "Network.loadingFinished", { requestId: "r1" });

  await new Promise((r) => setTimeout(r, 500));
  await h.send({ type: "stop" });

  // Recorded traffic sent to /api/traffic/ingest is redacted.
  assert.equal(h.postedExchanges.length, 1);
  assert.equal(h.postedExchanges[0].requestHeaders.Authorization, "[REDACTED]");
  assert.equal(h.postedExchanges[0].requestHeaders.Cookie, "[REDACTED]");
  assert.equal(h.postedExchanges[0].responseHeaders["set-cookie"], "[REDACTED]");

  // Live RAM-only session vault STILL received unredacted live credentials.
  const lastSync = h.sessionPosts.at(-1).body;
  assert.equal(lastSync.cookies[0].value, "live-cookie-val");
  assert.deepEqual(
    lastSync.tokens.map((t) => `${t.name}=${t.value}`).sort(),
    ["Authorization=Bearer live-user-jwt", "X-CSRF-Token=live-csrf-42"]
  );
});

test("stop and disconnectSession revoke server session via DELETE and wipe in-memory tokens", async () => {
  const h = createHarness({
    tabs: [{ id: 10, url: "https://app.example.com/", incognito: false }],
    cookies: [{ name: "sid", value: "live-1", domain: "app.example.com", path: "/", hostOnly: true, storeId: "0" }],
  });

  await h.send({ type: "start", label: "qa_tester" });
  emitCdpSimple(h.cdpEvent, 10, "1", "GET", "https://app.example.com/me", {
    Authorization: "Bearer temp-tok",
  });
  await new Promise((r) => setTimeout(r, 450));
  assert.equal(h.sessionPosts.length, 2);

  // disconnectSession revokes live session without stopping traffic capture.
  const disc = await h.send({ type: "disconnectSession" });
  assert.equal(disc.ok, true);
  assert.equal(h.sessionDeletes.length, 1);
  assert.equal(h.sessionDeletes[0].url, "http://127.0.0.1:8787/api/traffic/sessions/qa_tester");
  assert.equal(h.sessionDeletes[0].headers.Authorization, "Bearer artex-panel-jwt-secret");

  const stMid = await h.send({ type: "getState" });
  assert.equal(stMid.capturing, true);
  assert.equal(stMid.syncSession, false);
  assert.equal(stMid.sessionSynced, false);
  assert.equal(stMid.syncedCookieCount, 0);

  // Cookie changes after disconnectSession do NOT trigger any sync.
  h.emitCookieChange(
    { name: "sid", value: "live-2", domain: "app.example.com", path: "/", hostOnly: true, storeId: "0" },
    false
  );
  await new Promise((r) => setTimeout(r, 450));
  assert.equal(h.sessionPosts.length, 2);

  // Restart fresh capture and verify stop also revokes and clears tokens.
  await h.send({ type: "stop" });
  await h.send({ type: "start", label: "qa_tester" });
  assert.equal(h.sessionPosts.length, 3);
  assert.deepEqual(h.sessionPosts[2].body.tokens, [], "tokens from prior session must be wiped");

  // Downgrading serverUrl to plain remote http prevents sending DELETE with Bearer token.
  h.store.serverUrl = "http://attacker.example:8787";
  await h.send({ type: "stop" });
  assert.equal(h.sessionDeletes.length, 1, "must not send DELETE over plain http to non-loopback host");
});

test("chrome.debugger.attach failure errors without webRequest, and falls back + upgrades cleanly when webRequest is available", async () => {
  // Without chrome.webRequest: exact legacy error behavior.
  const noWr = createHarness({
    withCookies: false,
    withWebRequest: false,
    attachFailCount: 1,
  });
  const failRes = await noWr.send({ type: "start" });
  assert.equal(failRes.ok, false);
  assert.match(failRes.error, /^attach failed:/);

  // With chrome.webRequest: falls back cleanly, captures traffic & tokens, and upgrades on tab complete.
  const h = createHarness({
    redactHeaders: true,
    withCookies: true,
    withWebRequest: true,
    rejectExtraHeaders: true, // exercises fallback registration without extraHeaders
    attachFailCount: 1, // first attach fails, second (upgrade) succeeds
    cookies: [{ name: "sid", value: "wr-cookie", domain: "app.example.com", path: "/", hostOnly: true, storeId: "0" }],
  });

  const started = await h.send({ type: "start", label: "sso_user" });
  assert.equal(started.ok, true);
  assert.equal(started.mode, "webRequest");
  assert.equal(h.badgeHistory.at(-1), "WR");
  assert.equal(h.sessionPosts.length, 1);

  // In-scope webRequest exchange is captured (without response body), redacted on ingest, live on session sync.
  h.listeners.webRequest.onBeforeRequest({
    requestId: "wr-1",
    tabId: 10,
    method: "POST",
    url: "https://app.example.com/api/login",
    requestBody: { formData: { user: ["alice"] } },
  });
  h.listeners.webRequest.onBeforeSendHeaders({
    requestId: "wr-1",
    tabId: 10,
    method: "POST",
    url: "https://app.example.com/api/login",
    requestHeaders: [
      { name: "Authorization", value: "Bearer wr-live-jwt" },
      { name: "Cookie", value: "sid=wr-cookie" },
      { name: "X-CSRF-Token", value: "wr-csrf-9" },
    ],
  });
  h.listeners.webRequest.onCompleted({
    requestId: "wr-1",
    tabId: 10,
    statusCode: 200,
    responseHeaders: [
      { name: "Content-Type", value: "application/json" },
      { name: "Set-Cookie", value: "sid=wr-cookie-2; HttpOnly" },
    ],
  });

  // Out-of-scope, panel origin, and extension-token requests in webRequest mode are dropped.
  h.listeners.webRequest.onBeforeSendHeaders({
    requestId: "wr-out",
    tabId: 10,
    method: "GET",
    url: "https://sso.unrelated.example/callback",
    requestHeaders: [{ name: "Authorization", value: "Bearer sso-secret" }],
  });
  h.listeners.webRequest.onCompleted({ requestId: "wr-out", tabId: 10, statusCode: 200, responseHeaders: [] });

  h.listeners.webRequest.onBeforeSendHeaders({
    requestId: "wr-panel",
    tabId: 10,
    method: "GET",
    url: "http://127.0.0.1:8787/api/tasks",
    requestHeaders: [],
  });
  h.listeners.webRequest.onCompleted({ requestId: "wr-panel", tabId: 10, statusCode: 200, responseHeaders: [] });

  h.listeners.webRequest.onBeforeSendHeaders({
    requestId: "wr-jwt",
    tabId: 10,
    method: "GET",
    url: "https://app.example.com/leak",
    requestHeaders: [{ name: "Authorization", value: "Bearer artex-panel-jwt-secret" }],
  });
  h.listeners.webRequest.onCompleted({ requestId: "wr-jwt", tabId: 10, statusCode: 200, responseHeaders: [] });

  // Wait for debounced token sync in webRequest mode.
  await new Promise((r) => setTimeout(r, 450));
  assert.equal(h.sessionPosts.length, 2);
  assert.deepEqual(
    h.sessionPosts[1].body.tokens.map((t) => `${t.name}=${t.value}`).sort(),
    ["Authorization=Bearer wr-live-jwt", "X-CSRF-Token=wr-csrf-9"]
  );

  // Tab navigation completes -> upgrades cleanly to debugger mode without losing queued exchange or session state!
  h.listeners.tabUpdated(10, { status: "complete" });
  await new Promise((r) => setTimeout(r, 30));
  const upgradedState = await h.send({ type: "getState" });
  assert.equal(upgradedState.mode, "debugger");
  assert.equal(upgradedState.queued, 1, "queued webRequest exchange must survive upgrade");
  assert.equal(upgradedState.sessionSynced, true);
  assert.equal(h.badgeHistory.at(-1), "REC");

  // Subsequent exchange is captured via CDP with full response body!
  emitCdpSimple(h.cdpEvent, 10, "cdp-after", "GET", "https://app.example.com/api/data");
  await h.send({ type: "stop" });

  assert.equal(h.postedExchanges.length, 2);
  assert.equal(h.postedExchanges[0].url, "https://app.example.com/api/login");
  assert.equal(h.postedExchanges[0].requestBody, "user=alice");
  assert.equal(h.postedExchanges[0].responseBody, "");
  assert.equal(h.postedExchanges[0].requestHeaders.Authorization, "[REDACTED]");
  assert.equal(h.postedExchanges[0].requestHeaders.Cookie, "[REDACTED]");
  assert.equal(h.postedExchanges[0].responseHeaders["set-cookie"], "[REDACTED]");
  assert.equal(h.postedExchanges[1].url, "https://app.example.com/api/data");
  assert.equal(h.postedExchanges[1].responseBody, '{"cdp":true}');
});

test("in-memory live token map is capped at 200 entries and debugger detach revokes synced session", async () => {
  const h = createHarness({
    allowedHosts: "*.example.com",
    tabs: [{ id: 10, url: "https://app.example.com/", incognito: false }],
    cookies: [{ name: "sid", value: "s1", domain: ".example.com", path: "/", hostOnly: false, storeId: "0" }],
  });

  await h.send({ type: "start", label: "cap_test" });
  for (let i = 0; i < 215; i++) {
    h.cdpEvent(10, "Network.requestWillBeSent", {
      requestId: `tok-${i}`,
      request: {
        method: "GET",
        url: `https://svc${i}.example.com/api`,
        headers: { Authorization: `Bearer tok-${i}` },
      },
    });
  }
  await h.send({ type: "syncNow" });
  const latest = h.sessionPosts.at(-1).body;
  assert.equal(latest.tokens.length, 200);
  assert.equal(latest.tokens[0].value, "Bearer tok-15");
  assert.equal(latest.tokens[199].value, "Bearer tok-214");

  // Unexpected debugger detach revokes the live server session and clears sync state.
  h.listeners.debuggerDetach({ tabId: 10 });
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(h.sessionDeletes.length, 1);
  assert.equal(h.sessionDeletes[0].url, "http://127.0.0.1:8787/api/traffic/sessions/cap_test");
  const st = await h.send({ type: "getState" });
  assert.equal(st.capturing, false);
  assert.equal(st.sessionSynced, false);
  assert.equal(st.syncedCookieCount, 0);
});

