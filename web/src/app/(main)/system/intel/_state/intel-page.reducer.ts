export type IntelTab = "freshness" | "fingerprints" | "attack" | "deployment";

export type IntelPageState = {
  tab: IntelTab;
  /** Task id whose fingerprint fact row is expanded; null = all collapsed. */
  expandedFingerprint: string | null;
  showHints: boolean;
};

export type IntelPageAction =
  | { type: "tabChanged"; tab: IntelTab }
  | { type: "fingerprintToggled"; taskId: string }
  | { type: "hintsToggled" };

export function initIntelPageState(): IntelPageState {
  return { tab: "freshness", expandedFingerprint: null, showHints: false };
}

export function intelPageReducer(state: IntelPageState, action: IntelPageAction): IntelPageState {
  switch (action.type) {
    case "tabChanged":
      return { ...state, tab: action.tab };
    case "fingerprintToggled":
      return {
        ...state,
        expandedFingerprint: state.expandedFingerprint === action.taskId ? null : action.taskId,
      };
    case "hintsToggled":
      return { ...state, showHints: !state.showHints };
    default:
      return state;
  }
}
