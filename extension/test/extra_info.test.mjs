import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

// Events in the order and shape Chrome 160 emits them: Cookie and Set-Cookie
// appear only in the *ExtraInfo events.
function load() {
  const listeners = {};
  const posted = [];
  const chrome = {
    storage: { session: { set: async () => {} }, local: { get: async () => ({ serverUrl: "http://a", token: "t" }) } },
    tabs: { query: async () => [{ id: 7 }] },
    debugger: {
      attach: async () => {}, detach: async () => {},
      sendCommand: async () => ({ body: "ok", base64Encoded: false }),
      onEvent: { addListener: (fn) => (listeners.event = fn) },
      onDetach: { addListener: () => {} },
    },
    action: { setBadgeText() {}, setBadgeBackgroundColor() {} },
    runtime: { onMessage: { addListener: (fn) => (listeners.message = fn) } },
  };
  const fetch = async (_u, init) => {
    posted.push(...JSON.parse(init.body).exchanges);
    return { ok: true, json: async () => ({ ingested: 1, failed: 0 }) };
  };
  vm.runInContext(readFileSync(new URL("../background.js", import.meta.url), "utf8"),
    vm.createContext({ chrome, fetch, console, Map, JSON, Promise, setTimeout }));
  const send = (msg) => new Promise((r) => listeners.message(msg, {}, r));
  const ev = (m, p) => listeners.event({ tabId: 7 }, m, p);
  return { posted, send, ev };
}

const lower = (h) => Object.fromEntries(Object.entries(h).map(([k, v]) => [k.toLowerCase(), v]));

test("captured exchanges keep the session cookies", async () => {
  const { posted, send, ev } = load();
  await send({ type: "start" });

  ev("Network.requestWillBeSent", { requestId: "1", request: { method: "GET", url: "https://app.example/me", headers: { "User-Agent": "x" } } });
  ev("Network.responseReceived", { requestId: "1", hasExtraInfo: true, response: { status: 200, headers: { "content-type": "text/html" } } });
  ev("Network.requestWillBeSentExtraInfo", { requestId: "1", headers: { "User-Agent": "x", Cookie: "sid=SECRET123" } });
  ev("Network.responseReceivedExtraInfo", { requestId: "1", statusCode: 200, headers: { "content-type": "text/html", "Set-Cookie": "csrf=abc; Path=/" } });
  ev("Network.loadingFinished", { requestId: "1" });
  await send({ type: "stop" });

  assert.equal(posted.length, 1);
  assert.equal(lower(posted[0].requestHeaders).cookie, "sid=SECRET123", "request Cookie header was dropped");
  assert.equal(lower(posted[0].responseHeaders)["set-cookie"], "csrf=abc; Path=/", "response Set-Cookie was dropped");
});

test("a login redirect gets its own cookies when they arrive after the next hop", async () => {
  const { posted, send, ev } = load();
  await send({ type: "start" });
  ev("Network.requestWillBeSent", { requestId: "2", request: { method: "POST", url: "https://app.example/login", headers: { "User-Agent": "x" } } });
  ev("Network.requestWillBeSent", {
    requestId: "2",
    redirectHasExtraInfo: true,
    redirectResponse: { status: 302, headers: { Location: "/home" } },
    request: { method: "GET", url: "https://app.example/home", headers: {} },
  });
  ev("Network.requestWillBeSentExtraInfo", { requestId: "2", headers: { ":authority": "app.example", "user-agent": "x", cookie: "pre=1" } });
  ev("Network.responseReceivedExtraInfo", { requestId: "2", headers: { location: "/home", "set-cookie": "sid=1\nb=2" } });
  ev("Network.responseReceived", { requestId: "2", hasExtraInfo: true, response: { status: 200, headers: {} } });
  ev("Network.requestWillBeSentExtraInfo", { requestId: "2", headers: { cookie: "sid=1" } });
  ev("Network.loadingFinished", { requestId: "2" });
  setTimeout(() => ev("Network.responseReceivedExtraInfo", { requestId: "2", headers: { "x-late": "1" } }), 60);
  await send({ type: "stop" });

  assert.deepEqual(posted.map((e) => e.status), [302, 200]);
  assert.deepEqual(posted[0].requestHeaders, { "user-agent": "x", cookie: "pre=1" });
  assert.equal(posted[0].responseHeaders["set-cookie"], "sid=1, b=2");
  assert.equal(posted[1].requestHeaders.cookie, "sid=1");
  assert.equal(posted[1].responseHeaders["x-late"], "1");
});
