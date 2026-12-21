import { mergePatch, setSlice } from "@/lib/reducers/slice";
import type { Settings } from "@/lib/types";

/** On/off switches that save immediately (optimistic, reverted on failure). */
export type SettingsSwitches = {
  trafficCapture: boolean;
  agentTrafficBinding: boolean;
  /** Operation constraint injection scope (both on by default). */
  injectPlanner: boolean;
  injectWorker: boolean;
  /** Experimental: noa context compaction (off by default). */
  noaCompaction: boolean;
};

export type SettingsSwitch = keyof SettingsSwitches;

export type WebSearchSettings = {
  enabled: boolean;
  backend: string;
  proxy: string;
};

export type ApiKeyProvider = "brave" | "tavily" | "keenable";

/** A write-only search API key: whether one is stored, and what is typed into the input. */
export type ApiKeyField = { set: boolean; input: string };

export type RuntimeSettings = {
  pythonInterpreter: string;
  workers: string;
};

export type SystemSettingsPageState = {
  switches: SettingsSwitches;
  webSearch: WebSearchSettings;
  apiKeys: Record<ApiKeyProvider, ApiKeyField>;
  globalProxy: string;
  runtime: RuntimeSettings;
  /** Traffic retention in days, as typed; "0" keeps traffic forever. */
  trafficRetention: string;
  /** True while the retention input holds an edit not yet saved. */
  retentionDirty: boolean;
  /** Sandbox mode as saved ("required" | "off"); applies after a restart. */
  sandboxMode: string;
};

export type SystemSettingsPageAction =
  | { type: "settingsLoaded"; settings: Settings; preserveSandboxMode?: boolean }
  | { type: "switchChanged"; key: SettingsSwitch; value: boolean }
  | { type: "webSearchChanged"; patch: Partial<WebSearchSettings> }
  | { type: "apiKeyInputChanged"; provider: ApiKeyProvider; input: string }
  | { type: "apiKeySaved"; provider: ApiKeyProvider; settings: Settings }
  | { type: "globalProxyChanged"; value: string }
  | { type: "retentionChanged"; value: string }
  | { type: "retentionSaved"; days: number }
  | { type: "sandboxModeChanged"; mode: string }
  | { type: "runtimeChanged"; patch: Partial<RuntimeSettings> };

export const initialSystemSettingsPageState: SystemSettingsPageState = {
  switches: {
    trafficCapture: false,
    agentTrafficBinding: false,
    injectPlanner: true,
    injectWorker: true,
    noaCompaction: false,
  },
  webSearch: { enabled: false, backend: "ddgs", proxy: "" },
  apiKeys: {
    brave: { set: false, input: "" },
    tavily: { set: false, input: "" },
    keenable: { set: false, input: "" },
  },
  globalProxy: "",
  runtime: { pythonInterpreter: "", workers: "3" },
  trafficRetention: "0",
  retentionDirty: false,
  sandboxMode: "required",
};

function setApiKey(state: SystemSettingsPageState, provider: ApiKeyProvider, patch: Partial<ApiKeyField>) {
  const next = mergePatch(state.apiKeys[provider], patch);
  return next === state.apiKeys[provider] ? state : { ...state, apiKeys: { ...state.apiKeys, [provider]: next } };
}

/**
 * savedSandboxMode is the mode the operator chose (stored), falling back to
 * what this process runs. An empty string means "never set".
 */
export function savedSandboxMode(s: Pick<Settings, "sandbox_mode" | "sandbox_mode_effective">): string {
  if (s.sandbox_mode) return s.sandbox_mode;
  if (s.sandbox_mode_effective) return s.sandbox_mode_effective;
  return "required";
}

/**
 * runningSandboxMode is the mode this process actually runs now (the stored
 * choice only applies after a restart), falling back to the stored choice.
 */
export function runningSandboxMode(s: Pick<Settings, "sandbox_mode" | "sandbox_mode_effective">): string {
  if (s.sandbox_mode_effective) return s.sandbox_mode_effective;
  if (s.sandbox_mode) return s.sandbox_mode;
  return "required";
}

/** Copies server settings into the form. Typed API keys are left alone (the server never returns them). */
function applySettings(
  state: SystemSettingsPageState,
  s: Settings,
  preserveSandboxMode = false,
): SystemSettingsPageState {
  let next = setSlice(
    state,
    "switches",
    mergePatch(state.switches, {
      trafficCapture: !!s.traffic_capture,
      agentTrafficBinding: !!s.agent_traffic_binding,
      injectPlanner: s.constraints_inject_planner !== false,
      injectWorker: s.constraints_inject_worker !== false,
      noaCompaction: !!s.noa_compaction,
    }),
  );
  next = setSlice(
    next,
    "webSearch",
    mergePatch(next.webSearch, {
      enabled: !!s.web_search_enabled,
      backend: s.web_search_backend || "ddgs",
      proxy: s.web_search_proxy ?? "",
    }),
  );
  next = setApiKey(next, "brave", { set: !!s.brave_key_set });
  next = setApiKey(next, "tavily", { set: !!s.tavily_key_set });
  next = setApiKey(next, "keenable", { set: !!s.keenable_key_set });
  next = setSlice(next, "globalProxy", s.global_proxy ?? "");
  if (!state.retentionDirty) {
    next = setSlice(next, "trafficRetention", String(s.traffic_retention_days ?? 0));
  }
  // The stored choice wins; "" means never set, so show what the process runs.
  // Unrelated mutation responses must not revert a newer saved sandbox mode.
  if (!preserveSandboxMode) {
    next = setSlice(next, "sandboxMode", savedSandboxMode(s));
  }
  return setSlice(
    next,
    "runtime",
    mergePatch(next.runtime, { pythonInterpreter: s.python_interpreter ?? "", workers: String(s.workers ?? 3) }),
  );
}

export function systemSettingsPageReducer(
  state: SystemSettingsPageState,
  action: SystemSettingsPageAction,
): SystemSettingsPageState {
  switch (action.type) {
    case "settingsLoaded":
      return applySettings(state, action.settings, action.preserveSandboxMode);
    case "switchChanged":
      return setSlice(state, "switches", mergePatch(state.switches, { [action.key]: action.value }));
    case "webSearchChanged":
      return setSlice(state, "webSearch", mergePatch(state.webSearch, action.patch));
    case "retentionChanged": {
      const next = setSlice(state, "trafficRetention", action.value);
      return setSlice(next, "retentionDirty", true);
    }
    case "retentionSaved": {
      const next = setSlice(state, "trafficRetention", String(action.days));
      return setSlice(next, "retentionDirty", false);
    }
    case "sandboxModeChanged":
      return setSlice(state, "sandboxMode", action.mode);
    case "apiKeyInputChanged":
      return setApiKey(state, action.provider, { input: action.input });
    case "apiKeySaved":
      return setApiKey(applySettings(state, action.settings, true), action.provider, { input: "" });
    case "globalProxyChanged":
      return setSlice(state, "globalProxy", action.value);
    case "runtimeChanged":
      return setSlice(state, "runtime", mergePatch(state.runtime, action.patch));
  }
}
