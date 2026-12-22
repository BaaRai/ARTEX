import { initialSystemSettingsPageState, systemSettingsPageReducer } from "./system-settings-page.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const reduce = (actions, state = initialSystemSettingsPageState) => actions.reduce(systemSettingsPageReducer, state);

const settings = {
  traffic_capture: true,
  agent_traffic_binding: false,
  web_search_enabled: true,
  web_search_backend: "tavily",
  brave_key_set: false,
  tavily_key_set: true,
  keenable_key_set: false,
  web_search_proxy: "http://proxy:8080",
  global_proxy: "",
  workers: 5,
  constraints_inject_planner: false,
};

test("traffic retention days round-trip through settings and edits", () => {
  const loaded = reduce([{ type: "settingsLoaded", settings: { ...settings, traffic_retention_days: 30 } }]);
  assert.equal(loaded.trafficRetention, "30");
  assert.equal(reduce([{ type: "settingsLoaded", settings }]).trafficRetention, "0");
  assert.equal(reduce([{ type: "retentionChanged", value: "7" }], loaded).trafficRetention, "7");
});

test("settingsLoaded keeps typed keys and returns the same state when nothing changed", () => {
  const typed = reduce([
    { type: "settingsLoaded", settings },
    { type: "apiKeyInputChanged", provider: "brave", input: "secret" },
  ]);
  const again = systemSettingsPageReducer(typed, { type: "settingsLoaded", settings });
  assert.equal(again, typed);
  assert.equal(again.apiKeys.brave.input, "secret");
});

test("apiKeySaved applies settings and clears only that provider's input", () => {
  const s = reduce([
    { type: "apiKeyInputChanged", provider: "brave", input: "b" },
    { type: "apiKeyInputChanged", provider: "keenable", input: "k" },
    { type: "apiKeySaved", provider: "brave", settings: { ...settings, brave_key_set: true } },
  ]);
  assert.deepEqual(s.apiKeys.brave, { set: true, input: "" });
  assert.equal(s.apiKeys.keenable.input, "k");
  assert.equal(s.switches.trafficCapture, true);
});

test("a dirty retention draft survives unrelated settings saves and syncs after its own save", () => {
  const loaded = reduce([{ type: "settingsLoaded", settings: { ...settings, traffic_retention_days: 7 } }]);
  const typed = reduce([{ type: "retentionChanged", value: "30" }], loaded);
  const other = reduce([{ type: "settingsLoaded", settings: { ...settings, traffic_retention_days: 7 } }], typed);
  assert.equal(other.trafficRetention, "30");
  const saved = reduce([{ type: "retentionSaved", days: 30 }], typed);
  assert.equal(saved.trafficRetention, "30");
  assert.equal(saved.retentionDirty, false);
  const reload = reduce([{ type: "settingsLoaded", settings: { ...settings, traffic_retention_days: 9 } }], saved);
  assert.equal(reload.trafficRetention, "9");
});

test("sandbox mode loads the stored choice, else the effective mode, and follows saves", () => {
  const load = (s) => reduce([{ type: "settingsLoaded", settings: s }]);
  // The stored operator choice wins over what the process currently runs.
  assert.equal(load({ ...settings, sandbox_mode: "off", sandbox_mode_effective: "required" }).sandboxMode, "off");
  // Never stored: show the running mode instead of a made-up default.
  assert.equal(load({ ...settings, sandbox_mode_effective: "off" }).sandboxMode, "off");
  // Nothing known: the secure default.
  assert.equal(load(settings).sandboxMode, "required");
  // A save echoes the server value; an explicit change is kept until then.
  const typed = reduce([{ type: "sandboxModeChanged", mode: "off" }], load(settings));
  assert.equal(typed.sandboxMode, "off");
  assert.equal(load({ ...settings, sandbox_mode: "off" }).sandboxMode, "off");
  // Stale API-key save responses must not overwrite a newly saved sandboxMode.
  const afterKey = reduce(
    [
      {
        type: "apiKeySaved",
        provider: "brave",
        settings: { ...settings, sandbox_mode: "required", brave_key_set: true },
      },
    ],
    typed,
  );
  assert.equal(afterKey.sandboxMode, "off");
  assert.equal(afterKey.apiKeys.brave.set, true);
});
