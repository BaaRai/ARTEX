import { setSlice } from "@/lib/reducers/slice";

export type InterceptDecision = "allowed" | "denied" | "timeout";

export type InterceptApproval = {
  decided: InterceptDecision | null;
  /** Bumped by "Retry details" to reload the approval. */
  retry: number;
};

export type InterceptCardState = {
  detail: Record<string, unknown> | null;
  approval: InterceptApproval;
  expanded: boolean;
};

export type InterceptCardAction =
  | { type: "detailLoaded"; detail: Record<string, unknown> }
  | { type: "approvalLoaded"; status: string }
  | { type: "retryRequested" }
  | { type: "decided"; decision: InterceptDecision }
  | { type: "expandedChanged"; expanded: boolean };

export const initialInterceptCardState: InterceptCardState = {
  detail: null,
  approval: { decided: null, retry: 0 },
  expanded: false,
};

export function interceptCardReducer(state: InterceptCardState, action: InterceptCardAction): InterceptCardState {
  switch (action.type) {
    case "detailLoaded":
      return { ...state, detail: action.detail };
    case "approvalLoaded": {
      // An already-resolved approval (e.g. after a page refresh) shows its decision instead of the buttons.
      if (action.status === "pending" || action.status === state.approval.decided) return state;
      return { ...state, approval: { ...state.approval, decided: action.status as InterceptDecision } };
    }
    case "retryRequested":
      return { ...state, approval: { ...state.approval, retry: state.approval.retry + 1 } };
    case "decided":
      if (action.decision === state.approval.decided) return state;
      return { ...state, approval: { ...state.approval, decided: action.decision } };
    case "expandedChanged":
      return setSlice(state, "expanded", action.expanded);
  }
}
