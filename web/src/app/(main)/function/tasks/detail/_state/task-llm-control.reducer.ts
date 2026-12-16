import { rebaseDraft } from "@/lib/reducers/draft";

/** Editable copy of the task's LLM profile chain, reset from the task whenever the popover opens. */
export type TaskLLMDraft = {
  profileIDs: string[];
  rotate: boolean;
  activeProfileID: string;
};

export type TaskLLMControlState = {
  open: boolean;
  draft: TaskLLMDraft;
};

export type TaskLLMControlAction =
  | { type: "openChanged"; open: boolean }
  | { type: "draftReset"; draft: TaskLLMDraft }
  /** The task changed while the editor is open: unsaved edits stay, the rest is updated. */
  | { type: "draftRebased"; base: TaskLLMDraft; next: TaskLLMDraft }
  | { type: "profileIDsChanged"; profileIDs: string[] }
  | { type: "rotateChanged"; rotate: boolean }
  | { type: "activeProfileChanged"; activeProfileID: string };

export function initTaskLLMControlState(draft: TaskLLMDraft): TaskLLMControlState {
  return { open: false, draft };
}

export function taskLLMControlReducer(state: TaskLLMControlState, action: TaskLLMControlAction): TaskLLMControlState {
  switch (action.type) {
    case "openChanged":
      return { ...state, open: action.open };
    case "draftReset":
      return { ...state, draft: action.draft };
    case "draftRebased": {
      const draft = rebaseDraft(state.draft, action.base, action.next);
      if (draft === state.draft) return state;
      const activeProfileID = draft.profileIDs.includes(draft.activeProfileID)
        ? draft.activeProfileID
        : (draft.profileIDs[0] ?? "");
      return { ...state, draft: { ...draft, activeProfileID } };
    }
    case "profileIDsChanged": {
      // Keep the active profile while it is still in the chain; otherwise fall back to the first one.
      const { profileIDs } = action;
      const current = state.draft.activeProfileID;
      const activeProfileID = profileIDs.includes(current) ? current : (profileIDs[0] ?? "");
      return { ...state, draft: { ...state.draft, profileIDs, activeProfileID } };
    }
    case "rotateChanged":
      return { ...state, draft: { ...state.draft, rotate: action.rotate } };
    case "activeProfileChanged":
      return { ...state, draft: { ...state.draft, activeProfileID: action.activeProfileID } };
  }
}
