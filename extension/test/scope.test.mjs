import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

function load({
  serverUrl = "http://127.0.0.1:8787",
  token = "artex-admin-jwt-secret",
  allowedHosts = "",
  redactHeaders = false,
  tabUrl = "https://target.example/dashboard",
} = {}) {
  const listeners = {};
  const posted = [];
  const fetchCalls = [];
  const store = { serverUrl, token, allowedHosts, redactHeaders };
  const chrome = {
    storage: {
      session: { set: async () => {} },
      local: { get: async () => ({ ...store }) },
    },
    tabs: { query: async () => [{ id: 7, url: tabUrl }] },
    debugger: {
      attach: async () => {},
      detach: async () => {},
      sendCommand: async (_t, method) =>
        method === "Network.getResponseBody" ? { body: "ok", base64Encoded: false } : {},
      onEvent: { addListener: (fn) => (listeners.event = fn) },
      onDetach: { addListener: (fn) => (listeners.detach = fn) },
    },
    action: { setBadgeText() {}, setBadgeBackgroundColor() {} },
    runtime: { onMessage: { addListener: (fn) => (listeners.message = fn) } },
  };
  const fetch = async (url, init) => {
    fetchCalls.push({ url, init });
    posted.push(...JSON.parse(init.body).exchanges);
    return { ok: true, json: async () => ({ ingested: JSON.parse(init.body).exchanges.length, failed: 0 }) };
  };
  const ctx = vm.createContext({ chrome, fetch, console, Map, Set, URL, JSON, Promise, setTimeout });
  vm.runInContext(readFileSync(new URL("../background.js", import.meta.url), "utf8"), ctx);
  const send = (msg) => new Promise((resolve) => listeners.message(msg, {}, resolve));
  const ev = (m, p) => listeners.event({ tabId: 7 }, m, p);
  return { posted, fetchCalls, store, send, ev };
}

function emitSimple(ev, id, method, url, reqHeaders = {}, postData = "", respHeaders = {}) {
  ev("Network.requestWillBeSent", {
    requestId: id,
    request: { method, url, headers: reqHeaders, postData },
  });
  ev("Network.responseReceived", {
    requestId: id,
    response: { status: 200, headers: { "content-type": "text/plain", ...respHeaders } },
  });
  ev("Network.loadingFinished", { requestId: id });
}

test("default scope captures active tab host and drops unrelated hosts, panel origin, and extension token", async () => {
  const { posted, send, ev } = load({
    serverUrl: "http://127.0.0.1:8787",
    token: "artex-admin-jwt-secret",
    tabUrl: "https://target.example/app",
  });
  const started = await send({ type: "start" });
  assert.equal(started.ok, true);
  assert.deepEqual([...started.allowedHosts], ["target.example"]);

  // In-scope target request is recorded.
  emitSimple(ev, "1", "GET", "https://target.example/api/items", { "X-App": "1" });
  // Third-party SSO login with password in POST body is dropped.
  emitSimple(ev, "2", "POST", "https://sso.unrelated.example/login", { Cookie: "sso=secret" }, "user=alice&pass=Hunter2!");
  // Requests to the configured ARTEX panel origin (and loopback alias) are dropped.
  emitSimple(ev, "3", "GET", "http://127.0.0.1:8787/api/tasks", { Authorization: "Bearer other" });
  emitSimple(ev, "4", "GET", "http://localhost:8787/api/settings", {});
  // Request carrying the extension's own Bearer token (case-insensitive) is dropped even on the target host.
  emitSimple(ev, "5", "GET", "https://target.example/leak", { authorization: "bearer artex-admin-jwt-secret" });
  // Request whose ExtraInfo carries the extension token is dropped too.
  ev("Network.requestWillBeSent", {
    requestId: "6",
    request: { method: "GET", url: "https://target.example/leak-extra", headers: {} },
  });
  ev("Network.responseReceived", {
    requestId: "6",
    hasExtraInfo: true,
    response: { status: 200, headers: { "content-type": "text/plain" } },
  });
  ev("Network.requestWillBeSentExtraInfo", {
    requestId: "6",
    headers: { Authorization: "Bearer artex-admin-jwt-secret" },
  });
  ev("Network.responseReceivedExtraInfo", {
    requestId: "6",
    headers: { "content-type": "text/plain" },
  });
  ev("Network.loadingFinished", { requestId: "6" });

  await send({ type: "stop" });
  assert.deepEqual(
    posted.map((e) => e.url),
    ["https://target.example/api/items"]
  );
});

test("start refuses non-http(s) tabs and refuses the ARTEX panel tab", async () => {
  const chromeTab = load({ tabUrl: "chrome://settings" });
  assert.equal((await chromeTab.send({ type: "start" })).ok, false);

  const panelTab = load({ serverUrl: "http://127.0.0.1:8787", tabUrl: "http://localhost:8787/traffic" });
  const res = await panelTab.send({ type: "start" });
  assert.equal(res.ok, false);
  assert.match(res.error, /panel/i);
});

test("plain http serverUrl is rejected for non-loopback hosts and allowed for loopback and https", async () => {
  for (const bad of ["http://artex.remote:8787", "http://10.0.0.5:8787", "http://127.0.0.1.evil.test:8787", "ftp://artex.remote"]) {
    const h = load({ serverUrl: bad, tabUrl: "https://target.example/" });
    const res = await h.send({ type: "start" });
    assert.equal(res.ok, false, `expected ${bad} to be rejected`);
    assert.equal(h.fetchCalls.length, 0);
  }
  for (const okUrl of ["https://artex.remote:8787", "http://localhost:8787", "http://127.0.0.1:8787", "http://[::1]:8787"]) {
    const h = load({ serverUrl: okUrl, tabUrl: "https://target.example/" });
    const res = await h.send({ type: "start" });
    assert.equal(res.ok, true, `expected ${okUrl} to be allowed: ${res.error}`);
    await h.send({ type: "stop" });
  }
});

test("flush refuses to transmit Bearer token if storage serverUrl is downgraded to remote http", async () => {
  const { fetchCalls, store, send, ev } = load({
    serverUrl: "https://artex.remote:8787",
    token: "super-secret-jwt",
    tabUrl: "https://target.example/",
  });
  assert.equal((await send({ type: "start" })).ok, true);
  emitSimple(ev, "1", "GET", "https://target.example/page");
  store.serverUrl = "http://attacker.example:8787";
  await send({ type: "stop" });
  assert.equal(fetchCalls.length, 0, "token must never be sent over plain http to a non-loopback host");
});

test("cross-origin redirect captures scoped hop and drops out-of-scope redirect target", async () => {
  const { posted, send, ev } = load({ tabUrl: "https://target.example/" });
  assert.equal((await send({ type: "start" })).ok, true);

  ev("Network.requestWillBeSent", {
    requestId: "r1",
    request: { method: "GET", url: "https://target.example/login", headers: {} },
  });
  ev("Network.requestWillBeSent", {
    requestId: "r1",
    redirectResponse: { status: 302, headers: { Location: "https://sso.unrelated.example/oauth" } },
    request: { method: "GET", url: "https://sso.unrelated.example/oauth", headers: { Cookie: "sso=1" } },
  });
  ev("Network.responseReceived", {
    requestId: "r1",
    response: { status: 200, headers: { "content-type": "text/html" } },
  });
  ev("Network.loadingFinished", { requestId: "r1" });

  await send({ type: "stop" });
  assert.deepEqual(
    posted.map((e) => `${e.status} ${e.url}`),
    ["302 https://target.example/login"]
  );
});

test("explicit wildcard allowedHosts and opt-in header redaction work as configured", async () => {
  const { posted, send, ev } = load({
    serverUrl: "https://artex.corp",
    token: "panel-jwt",
    allowedHosts: "target.example, *.api.target.example",
    redactHeaders: true,
    tabUrl: "https://target.example/",
  });
  assert.equal((await send({ type: "start" })).ok, true);

  emitSimple(
    ev,
    "1",
    "GET",
    "https://v1.api.target.example/me",
    { Authorization: "Bearer app-tok", Cookie: "sid=abc", "X-Keep": "yes" },
    "",
    { "Set-Cookie": "sid=xyz; HttpOnly", "X-Resp": "ok" }
  );
  emitSimple(ev, "2", "GET", "https://evil-api.target.example/nope", {});
  emitSimple(ev, "3", "GET", "https://artex.corp/api/tasks", {});

  await send({ type: "stop" });
  assert.equal(posted.length, 1);
  assert.equal(posted[0].url, "https://v1.api.target.example/me");
  assert.equal(posted[0].requestHeaders.Authorization, "[REDACTED]");
  assert.equal(posted[0].requestHeaders.Cookie, "[REDACTED]");
  assert.equal(posted[0].requestHeaders["X-Keep"], "yes");
  assert.equal(posted[0].responseHeaders["set-cookie"], "[REDACTED]");
  assert.equal(posted[0].responseHeaders["x-resp"], "ok");
});

test("invalid wildcard allowedHosts input is rejected at start", async () => {
  const h = load({ allowedHosts: "*", tabUrl: "https://target.example/" });
  const res = await h.send({ type: "start" });
  assert.equal(res.ok, false);
});
