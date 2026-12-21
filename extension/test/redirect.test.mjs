// The background worker captures network activity through the Chrome
// debugger API. Run: node --test extension/test/
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

function load() {
  const listeners = {};
  const posted = [];
  const store = { serverUrl: "http://artex.local", token: "t" };
  const chrome = {
    storage: {
      session: { set: async () => {} },
      local: { get: async () => store },
    },
    tabs: { query: async () => [{ id: 7 }] },
    debugger: {
      attach: async () => {},
      detach: async () => {},
      sendCommand: async (_t, method) => (method === "Network.getResponseBody" ? { body: "", base64Encoded: false } : {}),
      onEvent: { addListener: (fn) => (listeners.event = fn) },
      onDetach: { addListener: (fn) => (listeners.detach = fn) },
    },
    action: { setBadgeText() {}, setBadgeBackgroundColor() {} },
    runtime: { onMessage: { addListener: (fn) => (listeners.message = fn) } },
  };
  const fetch = async (_url, init) => {
    posted.push(...JSON.parse(init.body).exchanges);
    return { ok: true, json: async () => ({ ingested: 1, failed: 0 }) };
  };
  const ctx = vm.createContext({ chrome, fetch, console, Map, JSON, Promise });
  vm.runInContext(readFileSync(new URL("../background.js", import.meta.url), "utf8"), ctx);
  const send = (msg) => new Promise((resolve) => listeners.message(msg, {}, resolve));
  return { listeners, posted, send };
}

test("a login POST answered with 302 is captured, not overwritten by the redirect target", async () => {
  const { listeners, posted, send } = load();
  assert.equal((await send({ type: "start" })).ok, true);
  const ev = (m, p) => listeners.event({ tabId: 7 }, m, p);

  // POST /login -> 302 Location: /home (CDP keeps requestId "1" across the redirect).
  ev("Network.requestWillBeSent", {
    requestId: "1",
    request: { method: "POST", url: "https://app.example/login", headers: {}, postData: "user=a&pass=b" },
  });
  ev("Network.requestWillBeSent", {
    requestId: "1",
    redirectResponse: { status: 302, headers: { Location: "/home", "Set-Cookie": "sid=abc" } },
    request: { method: "GET", url: "https://app.example/home", headers: {} },
  });
  ev("Network.responseReceived", { requestId: "1", response: { status: 200, headers: { "content-type": "text/html" } } });
  ev("Network.loadingFinished", { requestId: "1" });
  await new Promise((r) => setTimeout(r, 20));
  await send({ type: "stop" });

  const login = posted.find((e) => e.method === "POST" && e.url === "https://app.example/login");
  assert.ok(login, "the POST /login -> 302 exchange (with its Set-Cookie) was never captured");
  assert.equal(login.status, 302);
});
