export type ConcurrencySettingsForm = {
  enabled: boolean;
  /** Raw input value; parsed and clamped on save. */
  limit: string;
};

export type ConcurrencySettingsDialogState = {
  open: boolean;
  form: ConcurrencySettingsForm;
};

export type ConcurrencySettingsDialogAction =
  | { type: "openChanged"; open: boolean }
  | { type: "formChanged"; patch: Partial<ConcurrencySettingsForm> }
  | { type: "settingsLoaded"; form: ConcurrencySettingsForm };

export const initialConcurrencySettingsDialogState: ConcurrencySettingsDialogState = {
  open: false,
  form: { enabled: false, limit: "5" },
};

export function concurrencySettingsDialogReducer(
  state: ConcurrencySettingsDialogState,
  action: ConcurrencySettingsDialogAction,
): ConcurrencySettingsDialogState {
  switch (action.type) {
    case "openChanged":
      if (action.open === state.open) return state;
      return { ...state, open: action.open };
    case "formChanged":
      return { ...state, form: { ...state.form, ...action.patch } };
    case "settingsLoaded":
      return { ...state, form: action.form };
  }
}
