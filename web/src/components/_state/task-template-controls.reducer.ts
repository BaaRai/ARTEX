import type { TemplateSeed } from "@/components/_state/task-template-manager.reducer";
import type { TaskTemplate } from "@/lib/types";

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
