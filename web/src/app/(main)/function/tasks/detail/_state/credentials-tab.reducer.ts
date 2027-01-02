/** The "add credential" row. */
export type CredentialForm = {
  domain: string;
  username: string;
  /** Empty means the agent generates and records it. */
  password: string;
  note: string;
};

export type CredentialsTabState = {
  /** Last load/add/delete error, cleared by the next successful load. */
  error: string;
  form: CredentialForm;
};

export type CredentialsTabAction =
  | { type: "errorCleared" }
  | { type: "failed"; error: string }
  | { type: "formFieldChanged"; patch: Partial<CredentialForm> }
  | { type: "credentialAdded" };

const emptyForm: CredentialForm = { domain: "", username: "", password: "", note: "" };

export const initialCredentialsTabState: CredentialsTabState = {
  error: "",
  form: emptyForm,
};

export function credentialsTabReducer(state: CredentialsTabState, action: CredentialsTabAction): CredentialsTabState {
  switch (action.type) {
    case "errorCleared":
      return state.error ? { ...state, error: "" } : state;
    case "failed":
      return { ...state, error: action.error };
    case "formFieldChanged":
      return { ...state, form: { ...state.form, ...action.patch } };
    case "credentialAdded":
      return { ...state, form: emptyForm };
  }
}
