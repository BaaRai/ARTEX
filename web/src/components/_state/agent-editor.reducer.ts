import { mergePatch, setSlice } from "@/lib/reducers/slice";
import type { AgentDetail, PromptVersion } from "@/lib/types";

/** Editable fields; numbers stay strings while typed and are parsed on save. */
export type AgentEditorForm = {
  prompt: string;
  maxTurns: string;
  runSecs: string;
  /** "" = follow (unbound); otherwise a profile id string. */
  llmProfileId: string;
  webSearch: boolean;
  interactiveShell: boolean;
  wrapup: string;
  wrapupTurns: string;
  ttWrapup: string;
  ttTurns: string;
};

export type AgentEditorVisibility = {
  mcp: number[];
  skill: string[];
};

/** Version shown in the view dialog and version compared with the current one (null = closed). */
export type AgentEditorVersionDialogs = {
  viewing: PromptVersion | null;
  diffing: PromptVersion | null;
};

export type AgentEditorState = {
  form: AgentEditorForm;
  visibility: AgentEditorVisibility;
  versionDialogs: AgentEditorVersionDialogs;
  preview: string;
};

export type AgentEditorAction =
  | { type: "agentLoaded"; detail: AgentDetail }
  | { type: "formFieldChanged"; patch: Partial<AgentEditorForm> }
  | { type: "variableInserted"; name: string }
  | { type: "previewRendered"; text: string }
  | { type: "visibilityChanged"; patch: Partial<AgentEditorVisibility> }
  | { type: "versionDialogsChanged"; patch: Partial<AgentEditorVersionDialogs> }
  | { type: "viewedVersionCompared" }
  | { type: "viewedVersionLoaded" };

export const initialAgentEditorState: AgentEditorState = {
  form: {
    prompt: "",
    maxTurns: "0",
    runSecs: "600",
    llmProfileId: "",
    webSearch: false,
    interactiveShell: false,
    wrapup: "",
    wrapupTurns: "0",
    ttWrapup: "",
    ttTurns: "0",
  },
  visibility: { mcp: [], skill: [] },
  versionDialogs: { viewing: null, diffing: null },
  preview: "",
};

/** Fills the form and visibility from a freshly loaded agent; unsaved edits are replaced. */
function fromDetail(state: AgentEditorState, d: AgentDetail): AgentEditorState {
  // biome-ignore-start lint/suspicious/noUnnecessaryConditions: the backend may send null for nil slices/strings despite the type.
  return {
    ...state,
    form: {
      prompt: d.prompt ?? "",
      maxTurns: String(d.agent?.max_turns ?? 0),
      runSecs: String(d.agent?.run_seconds ?? 600),
      llmProfileId: d.agent?.llm_profile_id != null ? String(d.agent.llm_profile_id) : "",
      webSearch: !!d.agent?.web_search,
      interactiveShell: !!d.agent?.interactive_shell,
      wrapup: d.wrapup_prompt ?? "",
      wrapupTurns: String(d.wrapup_max_turns ?? 0),
      ttWrapup: d.task_timeout_wrapup_prompt ?? "",
      ttTurns: String(d.task_timeout_wrapup_max_turns ?? 0),
    },
    visibility: { mcp: d.visibility?.mcp ?? [], skill: d.visibility?.skill ?? [] },
  };
  // biome-ignore-end lint/suspicious/noUnnecessaryConditions: see above.
}

export function agentEditorReducer(state: AgentEditorState, action: AgentEditorAction): AgentEditorState {
  switch (action.type) {
    case "agentLoaded":
      return fromDetail(state, action.detail);
    case "formFieldChanged":
      return setSlice(state, "form", mergePatch(state.form, action.patch));
    case "variableInserted":
      return { ...state, form: { ...state.form, prompt: `${state.form.prompt}{{.${action.name}}}` } };
    case "previewRendered":
      return action.text === state.preview ? state : { ...state, preview: action.text };
    case "visibilityChanged":
      return setSlice(state, "visibility", mergePatch(state.visibility, action.patch));
    case "versionDialogsChanged":
      return setSlice(state, "versionDialogs", mergePatch(state.versionDialogs, action.patch));
    case "viewedVersionCompared": {
      const { viewing } = state.versionDialogs;
      if (!viewing) return state;
      return { ...state, versionDialogs: { viewing: null, diffing: viewing } };
    }
    case "viewedVersionLoaded": {
      const { viewing } = state.versionDialogs;
      if (!viewing) return state;
      return {
        ...state,
        form: { ...state.form, prompt: viewing.template_text },
        versionDialogs: { ...state.versionDialogs, viewing: null },
      };
    }
  }
}
