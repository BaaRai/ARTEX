import { rebaseDraft } from "@/lib/reducers/draft";

export type ConcurrencySettingsForm = {
  enabled: boolean;
  /** Raw input value; parsed and clamped on save. */
  limit: string;
};

export type ConcurrencySettingsDialogState = {
  open: boolean;
  form: ConcurrencySettingsForm;
  /** Server values the form was last filled from; fields that differ are unsaved edits. */
  base: ConcurrencySettingsForm;
};

export type ConcurrencySettingsDialogAction =
  | { type: "openChanged"; open: boolean }
  | { type: "formChanged"; patch: Partial<ConcurrencySettingsForm> }
  | { type: "settingsLoaded"; form: ConcurrencySettingsForm };

const DEFAULT_FORM: ConcurrencySettingsForm = { enabled: false, limit: "5" };

export const initialConcurrencySettingsDialogState: ConcurrencySettingsDialogState = {
  open: false,
  form: DEFAULT_FORM,
  base: DEFAULT_FORM,
};

export function concurrencySettingsDialogReducer(
  state: ConcurrencySettingsDialogState,
  action: ConcurrencySettingsDialogAction,
): ConcurrencySettingsDialogState {
  switch (action.type) {
    case "openChanged":
      if (action.open === state.open) return state;
      return { ...initialConcurrencySettingsDialogState, open: action.open };
    case "formChanged":
      return { ...state, form: { ...state.form, ...action.patch } };
    case "settingsLoaded":
      return { ...state, form: rebaseDraft(state.form, state.base, action.form), base: action.form };
  }
}
