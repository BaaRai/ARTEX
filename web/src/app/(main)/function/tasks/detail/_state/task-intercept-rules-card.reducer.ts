import {
  createRequests,
  isRequestAction,
  type RequestAction,
  type Requests,
  requestReducer,
} from "@/lib/reducers/request";
import { setSlice } from "@/lib/reducers/slice";
import type { AssetInterceptAction, AssetInterceptKind, AssetInterceptRule } from "@/lib/types";

export type InterceptRuleForm = {
  action: AssetInterceptAction;
  kind: AssetInterceptKind;
  pattern: string;
  note: string;
};

/** Inline editor; `id` is the rule being edited, null when closed. */
export type InterceptRuleEditor = InterceptRuleForm & { id: number | null };

export type TaskInterceptRulesCardState = {
  rules: AssetInterceptRule[];
  form: InterceptRuleForm;
  editor: InterceptRuleEditor;
  /** Add and inline save share one busy flag and error line. */
  requests: Requests<"save">;
};

export type TaskInterceptRulesCardAction =
  | RequestAction<"save">
  | { type: "rulesLoaded"; rules: AssetInterceptRule[] }
  | { type: "formChanged"; patch: Partial<InterceptRuleForm> }
  | { type: "editorChanged"; patch: Partial<InterceptRuleForm> }
  | { type: "ruleAdded" }
  | { type: "ruleSaved" }
  | { type: "editStarted"; rule: AssetInterceptRule }
  | { type: "editCancelled" }
  | { type: "ruleRemoved"; id: number }
  | { type: "ruleToggled"; id: number };

export const initialTaskInterceptRulesCardState: TaskInterceptRulesCardState = {
  rules: [],
  form: { action: "block", kind: "fuzzy_domain", pattern: "", note: "" },
  editor: { id: null, action: "block", kind: "fuzzy_domain", pattern: "", note: "" },
  requests: createRequests(["save"]),
};

export function taskInterceptRulesCardReducer(
  state: TaskInterceptRulesCardState,
  action: TaskInterceptRulesCardAction,
): TaskInterceptRulesCardState {
  if (isRequestAction<"save">(action)) return setSlice(state, "requests", requestReducer(state.requests, action));
  switch (action.type) {
    case "rulesLoaded":
      return { ...state, rules: action.rules };
    case "formChanged":
      return { ...state, form: { ...state.form, ...action.patch } };
    case "editorChanged":
      return { ...state, editor: { ...state.editor, ...action.patch } };
    case "ruleAdded":
      // Action and kind stay selected for the next rule.
      return { ...state, form: { ...state.form, pattern: "", note: "" } };
    case "ruleSaved":
    case "editCancelled":
      // Only the id closes the editor; the other editor fields are overwritten by the next editStarted.
      return { ...state, editor: { ...state.editor, id: null } };
    case "editStarted": {
      const { rule } = action;
      return {
        ...state,
        // Opening the editor clears the last save error.
        requests: requestReducer(state.requests, { type: "request/errorCleared", key: "save" }),
        editor: {
          id: rule.id,
          action: rule.action ?? "block",
          kind: rule.kind,
          pattern: rule.pattern,
          note: rule.note,
        },
      };
    }
    case "ruleRemoved":
      return { ...state, rules: state.rules.filter((x) => x.id !== action.id) };
    case "ruleToggled":
      return { ...state, rules: state.rules.map((x) => (x.id === action.id ? { ...x, enabled: !x.enabled } : x)) };
  }
}

/**
 * Scenario preset label of the card, with the version of its last update.
 * Three sources write it: the card's own gate read (initial fill), the
 * overview's task polling (e.g. a header timeout extension marks the preset
 * customized), and a Turbo toggle's response. A gate read that started
 * before a poll or toggle update is stale — its label predates theirs — so
 * it only applies when the version it captured at start is still current.
 * Otherwise the stale label would replace the newer one and polling would
 * never repair it: later polls carry the same string, so the poll effect
 * does not run again.
 */
export type ScenarioLabelState = { label: string; version: number };

export const initialScenarioLabelState: ScenarioLabelState = { label: "", version: 0 };

/** A poll or a Turbo response supersedes any gate read still in flight. */
export function scenarioLabelUpdated(state: ScenarioLabelState, label: string): ScenarioLabelState {
  return { label, version: state.version + 1 };
}

/** Switching tasks drops the label and supersedes the old task's reads. */
export function scenarioLabelReset(state: ScenarioLabelState): ScenarioLabelState {
  return { label: "", version: state.version + 1 };
}

/** The gate read fills the label only if nothing newer landed meanwhile. */
export function scenarioLabelGateLoaded(
  state: ScenarioLabelState,
  versionAtStart: number,
  label: string,
): ScenarioLabelState {
  return versionAtStart === state.version ? { label, version: state.version } : state;
}
