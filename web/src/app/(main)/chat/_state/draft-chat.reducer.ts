import { type AgentFilterOption, resolveDraftAgentKey } from "@/lib/chat-agent-filter";

export type DraftChatForm = {
  agentKey: string;
  /** null = the default LLM profile. */
  llmProfileId: number | null;
  input: string;
};

export type DraftChatState = {
  form: DraftChatForm;
};

export type DraftChatAction =
  | { type: "agentChanged"; agentKey: string }
  /** The agent list or the sidebar filter changed: keep, default or fall back the picked agent. */
  | {
      type: "agentDefaultsChanged";
      agents: readonly AgentFilterOption[];
      defaultAgentKey: string | null;
      filterChanged: boolean;
    }
  | { type: "llmProfileChanged"; llmProfileId: number | null }
  | { type: "inputChanged"; input: string };

export const initialDraftChatState: DraftChatState = {
  form: { agentKey: "", llmProfileId: null, input: "" },
};

function patchForm(state: DraftChatState, patch: Partial<DraftChatForm>): DraftChatState {
  const form = { ...state.form, ...patch };
  return (Object.keys(patch) as (keyof DraftChatForm)[]).every((k) => form[k] === state.form[k])
    ? state
    : { ...state, form };
}

export function draftChatReducer(state: DraftChatState, action: DraftChatAction): DraftChatState {
  switch (action.type) {
    case "agentChanged":
      return patchForm(state, { agentKey: action.agentKey });
    case "agentDefaultsChanged":
      return patchForm(state, {
        agentKey: resolveDraftAgentKey(
          state.form.agentKey,
          action.agents,
          action.defaultAgentKey,
          action.filterChanged,
        ),
      });
    case "llmProfileChanged":
      return patchForm(state, { llmProfileId: action.llmProfileId });
    case "inputChanged":
      return patchForm(state, { input: action.input });
  }
}
