import { keepProxyFields, withActiveFromSettings } from "./proxy-views.ts";
import assert from "node:assert/strict";
import test from "node:test";

const direct = { global_proxy: "", global_proxy_pool_entry: null };
const viaEntry = { global_proxy: "__masked__", global_proxy_pool_entry: { id: 2, label: "us-1" } };
const entry = (id, active) => ({ id, label: `e${id}`, active });

test("the active entry comes from the settings, not the list", () => {
  // The list says entry 1 is active (an older read); the settings say entry 2.
  const list = [entry(1, true), entry(2, false), entry(3, false)];
  assert.deepEqual(
    withActiveFromSettings(list, viaEntry).map((e) => [e.id, e.active]),
    [
      [1, false],
      [2, true],
      [3, false],
    ],
  );
  // Set by hand or direct: no entry is active.
  assert.deepEqual(
    withActiveFromSettings(list, direct).map((e) => e.active),
    [false, false, false],
  );
});

test("withActiveFromSettings keeps entries that already match", () => {
  const list = [entry(1, false), entry(2, true)];
  const out = withActiveFromSettings(list, viaEntry);
  assert.equal(out[0], list[0]);
  assert.equal(out[1], list[1]);
});

test("keepProxyFields keeps the cached proxy state over another save's response", () => {
  const cached = { ...viaEntry, proxy_check_url: "__masked__", proxy_check_url_set: true, workers: 3 };
  const saved = { ...direct, proxy_check_url: "", proxy_check_url_set: false, workers: 5 };
  assert.deepEqual(keepProxyFields(saved, cached), { ...cached, workers: 5 });
  assert.equal(keepProxyFields(saved, undefined), saved);
});
