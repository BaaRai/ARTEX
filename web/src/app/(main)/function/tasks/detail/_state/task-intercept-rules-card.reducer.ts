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
  form: InterceptRuleForm;
  editor: InterceptRuleEditor;
};

export type TaskInterceptRulesCardAction =
  | { type: "formChanged"; patch: Partial<InterceptRuleForm> }
  | { type: "editorChanged"; patch: Partial<InterceptRuleForm> }
  | { type: "ruleAdded" }
  | { type: "ruleSaved" }
  | { type: "editStarted"; rule: AssetInterceptRule }
  | { type: "editCancelled" };

export const initialTaskInterceptRulesCardState: TaskInterceptRulesCardState = {
  form: { action: "block", kind: "fuzzy_domain", pattern: "", note: "" },
  editor: { id: null, action: "block", kind: "fuzzy_domain", pattern: "", note: "" },
};

export function taskInterceptRulesCardReducer(
  state: TaskInterceptRulesCardState,
  action: TaskInterceptRulesCardAction,
): TaskInterceptRulesCardState {
  switch (action.type) {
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
        editor: {
          id: rule.id,
          action: rule.action ?? "block",
          kind: rule.kind,
          pattern: rule.pattern,
          note: rule.note,
        },
      };
    }
  }
}
