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
 * Scenario preset label of the card, ordered by request freshness.
 * Three sources write it: the card's own gate read (initial fill), the
 * overview's task polling (e.g. a header timeout extension marks the preset
 * customized), and a Turbo toggle's response. Arrival order is not
 * freshness: a poll that read the original label before a Turbo update can
 * finish after the update displayed the customized label, and a Turbo
 * response that captured the older label can arrive after a poll displayed
 * a newer one from a deadline edit. Either stale write would stick, because
 * later polls carry the same string and would not repair it. So every
 * source carries when its request started, and a write applies only if it
 * started no earlier than the completion of the write that set the current
 * label — a source that started before that completion may have read the
 * posture that write replaced. A source that started after it (the next
 * poll, a Turbo toggle back to the preset values) always applies, so
 * legitimate returns to the original label still land. The version also
 * supersedes gate reads across task switches, where timestamps alone
 * cannot tell the old task's read from the new task's.
 */
export type ScenarioLabelState = { label: string; version: number; completedAt: number };

export const initialScenarioLabelState: ScenarioLabelState = { label: "", version: 0, completedAt: 0 };

/** A poll or Turbo response applies only if it started after the current label was set. */
export function scenarioLabelUpdated(
  state: ScenarioLabelState,
  label: string,
  startedAt: number,
  completedAt: number,
): ScenarioLabelState {
  return startedAt >= state.completedAt ? { label, version: state.version + 1, completedAt } : state;
}

/** Switching tasks drops the label and supersedes the old task's reads. */
export function scenarioLabelReset(state: ScenarioLabelState): ScenarioLabelState {
  return { label: "", version: state.version + 1, completedAt: 0 };
}

/** The gate read fills the label only if nothing newer landed meanwhile. */
export function scenarioLabelGateLoaded(
  state: ScenarioLabelState,
  versionAtStart: number,
  label: string,
  startedAt: number,
  completedAt: number,
): ScenarioLabelState {
  return versionAtStart === state.version && startedAt >= state.completedAt
    ? { label, version: state.version, completedAt }
    : state;
}
