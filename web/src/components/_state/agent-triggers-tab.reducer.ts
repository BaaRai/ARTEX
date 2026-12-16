import { rebaseDraft } from "@/lib/reducers/draft";
import { mergePatch, setSlice } from "@/lib/reducers/slice";
import type { Agent, AgentTrigger } from "@/lib/types";

export type TriggerRunMode = "serial" | "parallel";
export type TriggerMergeMode = "by_task" | "all" | "none";

export type TriggerBehavior = {
  runMode: TriggerRunMode;
  mergeMode: TriggerMergeMode;
  /** Typed value; normalized and saved on blur. */
  maxParallel: string;
};

export type TriggerForm = {
  onInterval: boolean;
  intervalSec: string;
  onFinding: boolean;
  onGoalMet: boolean;
  onTaskTimeout: boolean;
  onToolCall: boolean;
  onTaskCreate: boolean;
  intervalMsg: string;
  findingMsg: string;
  goalMsg: string;
  taskTimeoutMsg: string;
  toolCallMsg: string;
  taskCreateMsg: string;
  toolNames: string[];
};

export type TriggerEditor = {
  /** null = create mode; otherwise the id of the trigger being edited. */
  editingId: number | null;
  form: TriggerForm;
};

export type TriggerPolicy = Pick<Agent, "trigger_run_mode" | "trigger_merge_mode" | "trigger_max_parallel">;

export type AgentTriggersTabState = {
  behavior: TriggerBehavior;
  /** Last policy confirmed by the server. */
  savedBehavior: TriggerBehavior;
  editor: TriggerEditor;
};

export type AgentTriggersTabAction =
  /** The agent's saved policy changed; replaces the local values the user has not changed. */
  | { type: "behaviorSynced"; policy: TriggerPolicy }
  | { type: "behaviorChanged"; patch: Partial<TriggerBehavior> }
  /** Saving these values failed; the ones still shown go back to the saved policy. */
  | { type: "behaviorRejected"; rejected: Partial<TriggerBehavior> }
  | { type: "formFieldChanged"; patch: Partial<TriggerForm> }
  | { type: "toolNameToggled"; key: string }
  | { type: "formReset" }
  | { type: "editStarted"; trigger: AgentTrigger };

export const emptyTriggerForm: TriggerForm = {
  onInterval: false,
  intervalSec: "60",
  onFinding: false,
  onGoalMet: false,
  onTaskTimeout: false,
  onToolCall: false,
  onTaskCreate: false,
  intervalMsg: "",
  findingMsg: "",
  goalMsg: "",
  taskTimeoutMsg: "",
  toolCallMsg: "",
  taskCreateMsg: "",
  toolNames: [],
};

function behaviorOf(agent?: TriggerPolicy): TriggerBehavior {
  return {
    runMode: agent?.trigger_run_mode ?? "serial",
    mergeMode: agent?.trigger_merge_mode ?? "all",
    maxParallel: String(agent?.trigger_max_parallel ?? 5),
  };
}

export function createAgentTriggersTabState(agent?: TriggerPolicy): AgentTriggersTabState {
  const behavior = behaviorOf(agent);
  return {
    behavior,
    savedBehavior: behavior,
    editor: { editingId: null, form: emptyTriggerForm },
  };
}

function formOf(trg: AgentTrigger): TriggerForm {
  return {
    onInterval: trg.interval_sec > 0,
    intervalSec: trg.interval_sec > 0 ? String(trg.interval_sec) : "60",
    onFinding: trg.on_finding,
    onGoalMet: trg.on_goal_met,
    onTaskTimeout: trg.on_task_timeout,
    onToolCall: trg.on_tool_call,
    onTaskCreate: trg.on_task_create,
    intervalMsg: trg.interval_message,
    findingMsg: trg.finding_message,
    goalMsg: trg.goal_message,
    taskTimeoutMsg: trg.task_timeout_message,
    toolCallMsg: trg.tool_call_message,
    taskCreateMsg: trg.task_create_message,
    // biome-ignore lint/suspicious/noUnnecessaryConditions: the backend may send null for a nil slice.
    toolNames: trg.tool_names ?? [],
  };
}

function setForm(state: AgentTriggersTabState, form: TriggerForm): AgentTriggersTabState {
  return form === state.editor.form ? state : { ...state, editor: { ...state.editor, form } };
}

export function agentTriggersTabReducer(
  state: AgentTriggersTabState,
  action: AgentTriggersTabAction,
): AgentTriggersTabState {
  switch (action.type) {
    case "behaviorSynced": {
      const saved = mergePatch(state.savedBehavior, behaviorOf(action.policy));
      const behavior = rebaseDraft(state.behavior, state.savedBehavior, saved);
      return setSlice(setSlice(state, "behavior", behavior), "savedBehavior", saved);
    }
    case "behaviorRejected":
      return setSlice(
        state,
        "behavior",
        rebaseDraft(state.behavior, { ...state.savedBehavior, ...action.rejected }, state.savedBehavior),
      );
    case "behaviorChanged":
      return setSlice(state, "behavior", mergePatch(state.behavior, action.patch));
    case "formFieldChanged":
      return setForm(state, mergePatch(state.editor.form, action.patch));
    case "toolNameToggled": {
      const { toolNames } = state.editor.form;
      const next = toolNames.includes(action.key)
        ? toolNames.filter((k) => k !== action.key)
        : [...toolNames, action.key];
      return setForm(state, { ...state.editor.form, toolNames: next });
    }
    case "formReset":
      if (state.editor.editingId === null && state.editor.form === emptyTriggerForm) return state;
      return { ...state, editor: { editingId: null, form: emptyTriggerForm } };
    case "editStarted":
      return { ...state, editor: { editingId: action.trigger.id, form: formOf(action.trigger) } };
  }
}
