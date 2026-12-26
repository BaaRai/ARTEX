import { mergePatch, setSlice } from "@/lib/reducers/slice";

export type TokenVersion = "old" | "new";
/** "all" = every profile; a number (or null for the default bucket) = one profile. */
export type TokenTab = number | null | "all";
export type TokenDays = 7 | 30 | 90 | 180 | 365;

export type TokenView = {
  /** Data source: old = activity (task.tokens + conversations), new = the llm_usage metering ledger. */
  version: TokenVersion;
  tab: TokenTab;
  days: TokenDays;
};

export type DashboardPageState = {
  tokenView: TokenView;
};

export type DashboardPageAction =
  | { type: "profilesLoaded"; profiles: readonly { id: number | string }[] }
  | { type: "tokenViewChanged"; patch: Partial<TokenView> };

export const initialDashboardPageState: DashboardPageState = {
  tokenView: { version: "old", tab: "all", days: 30 },
};

export function dashboardPageReducer(state: DashboardPageState, action: DashboardPageAction): DashboardPageState {
  switch (action.type) {
    case "profilesLoaded": {
      const { tab } = state.tokenView;
      return typeof tab === "number" && !action.profiles.some((profile) => Number(profile.id) === tab)
        ? setSlice(state, "tokenView", mergePatch(state.tokenView, { tab: "all" }))
        : state;
    }
    case "tokenViewChanged":
      return setSlice(state, "tokenView", mergePatch(state.tokenView, action.patch));
  }
}
