import ts from "typescript";

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import test from "node:test";
import vm from "node:vm";

const sourceURL = new URL("./target-gate-posture.ts", import.meta.url);
const require = createRequire(sourceURL);
const code = ts.transpileModule(readFileSync(sourceURL, "utf8"), {
  compilerOptions: { module: ts.ModuleKind.CommonJS },
}).outputText;
const context = { exports: {}, require, AbortController, setTimeout, clearTimeout, Promise, Error };
vm.runInNewContext(code, context, { filename: "target-gate-posture.js" });
const { createPostureRefresher } = context.exports;
const neverSettles = () => new Promise(() => undefined);

test("a hung initial request becomes unavailable within the deadline", async () => {
  let signal;
  let unavailable = 0;
  const refresher = createPostureRefresher(
    (receivedSignal) => {
      signal = receivedSignal;
      return neverSettles();
    },
    () => assert.fail("hung request must not produce a posture"),
    () => unavailable++,
    10,
  );
  await refresher.refresh();
  assert.equal(unavailable, 1);
  assert.equal(signal.aborted, true);
  refresher.dispose();
});

test("a hung refresh replaces an old value with unavailable", async () => {
  let calls = 0;
  let state = "loading";
  const refresher = createPostureRefresher(
    () => (++calls === 1 ? Promise.resolve({ count: 2 }) : neverSettles()),
    (value) => {
      state = `ready:${value.count}`;
    },
    () => {
      state = "unavailable";
    },
    10,
  );
  await refresher.refresh();
  assert.equal(state, "ready:2");
  await refresher.refresh();
  assert.equal(state, "unavailable");
  refresher.dispose();
});

test("a mutation queued behind a hung request gets a fresh read", async () => {
  let calls = 0;
  let resolveFresh;
  let unavailable = 0;
  const fresh = new Promise((resolve) => {
    resolveFresh = resolve;
  });
  const refresher = createPostureRefresher(
    () => (++calls === 1 ? neverSettles() : Promise.resolve({ count: 0 })),
    (value) => resolveFresh(value.count),
    () => unavailable++,
    10,
  );
  const first = refresher.refresh();
  void refresher.refresh(); // successful gate mutation while the first GET is in flight
  await first;
  assert.equal(await fresh, 0);
  assert.equal(calls, 2);
  assert.equal(unavailable, 1);
  refresher.dispose();
});

process.env.NEXT_PUBLIC_MOCK = "0";
const events = [];
let responseStatus = 200;
globalThis.window = {
  dispatchEvent: (event) => events.push(event.type),
  localStorage: { getItem: () => null },
  navigator: { languages: ["en"], language: "en" },
};
globalThis.localStorage = window.localStorage;
globalThis.Event = class {
  constructor(type) {
    this.type = type;
  }
};
globalThis.fetch = async () => ({
  status: responseStatus,
  ok: responseStatus < 400,
  json: async () => (responseStatus < 400 ? { ok: true } : { error: "fixture failure" }),
});

const { http, TARGET_GATE_POSTURE_REFRESH_EVENT } = await import("./api.ts");

test("successful direct task revival paths refresh posture, failed mutations do not", async () => {
  for (const [method, path] of [
    ["POST", "/tasks/7/goals"],
    ["PATCH", "/tasks/7/goals/4"],
    ["POST", "/tasks/7/intents/3/rerun"],
    ["POST", "/tasks/7/intents/rerun-blocked"],
    ["POST", "/exploration/findings/8/deepen"],
  ]) {
    await http(path, { method });
  }
  assert.deepEqual(events, Array(5).fill(TARGET_GATE_POSTURE_REFRESH_EVENT));
  responseStatus = 500;
  await assert.rejects(http("/tasks/7/goals", { method: "POST" }), /fixture failure/);
  assert.equal(events.length, 5);
});
