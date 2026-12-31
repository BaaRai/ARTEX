import type { TemplateSeed } from "@/components/_state/task-template-manager.reducer";
import type { AssetInterceptRuleInput, TaskTemplate } from "@/lib/types";

export type TemplatePicker = {
  inputValue: string;
  pending: TaskTemplate | null;
};

export type TemplateManagerDialog = {
  open: boolean;
  seed: TemplateSeed | null;
};

export type TaskTemplateControlsState = {
  picker: TemplatePicker;
  manager: TemplateManagerDialog;
};

export type TaskTemplateControlsAction =
  | { type: "inputValueChanged"; value: string }
  | { type: "confirmRequested"; template: TaskTemplate }
  | { type: "confirmClosed" }
  /** Confirmation dismissed: the combobox text returns to the selected template. */
  | { type: "confirmDismissed"; inputValue: string }
  | { type: "managerOpened"; seed: TemplateSeed | null }
  | { type: "managerOpenChanged"; open: boolean };

/** The new-task form fields applying a template replaces. */
export type TemplateApplyCurrent = {
  description: string;
  goal: string;
  categoryID?: number;
  interceptRules?: AssetInterceptRuleInput[];
};

/**
 * Field-by-field rule comparison, preserving list order. Serializing with
 * JSON.stringify would be property-order sensitive: the editor builds rules
 * with `enabled` last while the API returns saved rules with `enabled`
 * first, so equal rules could compare unequal.
 */
function interceptRulesEqual(
  current: AssetInterceptRuleInput[] | undefined,
  saved: AssetInterceptRuleInput[] | undefined,
): boolean {
  const a = current ?? [];
  const b = saved ?? [];
  if (a.length !== b.length) return false;
  return a.every((rule, i) => {
    const other = b[i];
    return (
      rule.action === other.action &&
      rule.kind === other.kind &&
      rule.pattern === other.pattern &&
      rule.note === other.note &&
      rule.enabled === other.enabled
    );
  });
}

/**
 * Whether applying `template` would overwrite something the operator already
 * entered, so the picker must ask first. Category and task-level rules count
 * alongside description and goal: built-in templates are seeded without
 * rules, so applying one whose saved rule list is still empty over entered
 * allow/block rules would silently drop those restrictions if only the text
 * fields were checked.
 */
export function templateApplyNeedsConfirm(current: TemplateApplyCurrent, template: TaskTemplate): boolean {
  const hasContent =
    current.description.trim() !== "" ||
    current.goal.trim() !== "" ||
    current.categoryID != null ||
    (current.interceptRules !== undefined && current.interceptRules.length > 0);
  if (!hasContent) return false;
  return (
    current.description !== template.description ||
    current.goal !== template.goal ||
    (current.categoryID ?? null) !== (template.category_id ?? null) ||
    !interceptRulesEqual(current.interceptRules, template.intercept_rules)
  );
}

export const initialTaskTemplateControlsState: TaskTemplateControlsState = {
  picker: { inputValue: "", pending: null },
  manager: { open: false, seed: null },
};

export function taskTemplateControlsReducer(
  state: TaskTemplateControlsState,
  action: TaskTemplateControlsAction,
): TaskTemplateControlsState {
  switch (action.type) {
    case "inputValueChanged":
      if (action.value === state.picker.inputValue) return state;
      return { ...state, picker: { ...state.picker, inputValue: action.value } };
    case "confirmRequested":
      return { ...state, picker: { ...state.picker, pending: action.template } };
    case "confirmClosed":
      if (state.picker.pending === null) return state;
      return { ...state, picker: { ...state.picker, pending: null } };
    case "confirmDismissed":
      return { ...state, picker: { pending: null, inputValue: action.inputValue } };
    case "managerOpened":
      return { ...state, manager: { open: true, seed: action.seed } };
    case "managerOpenChanged":
      if (action.open === state.manager.open) return state;
      return { ...state, manager: { ...state.manager, open: action.open } };
  }
}
