import {
  createRequests,
  isRequestAction,
  type RequestAction,
  type Requests,
  requestReducer,
} from "@/lib/reducers/request";
import { isSelectionAction, type SelectionAction, selectionReducer } from "@/lib/reducers/selection";
import { setSlice } from "@/lib/reducers/slice";
import type { AssetSyncResult } from "@/lib/types";

export type OASMDimension = "project" | "target";

/** One selectable row: a project with its asset count, or a target with its type. */
export type OASMRow = { id: string; name: string; detail: string };

export type OASMWorkbenchState = {
  dimension: OASMDimension;
  /** Text in the search box; it filters the list only once submitted as `search`. */
  draft: string;
  search: string;
  /**
   * Token of every page up to the current one, the first being "". OASM pages by cursor,
   * which only leads forward, so going back needs the tokens already seen.
   */
  pages: string[];
  /** Token of the next page; "" on the last one. */
  next: string;
  rows: OASMRow[];
  loading: boolean;
  /** Selected ids; always rows of the current page. */
  selection: Set<string>;
  assetTypes: Record<string, boolean>;
  createCompany: boolean;
  /** Last sync result; cleared when a new sync starts. */
  syncResult: AssetSyncResult | null;
  requests: Requests<"sync">;
};

export type OASMWorkbenchAction =
  | SelectionAction<string>
  | RequestAction<"sync">
  | { type: "dimensionChanged"; dimension: OASMDimension }
  | { type: "draftChanged"; draft: string }
  | { type: "searchSubmitted" }
  | { type: "nextPage" }
  | { type: "previousPage" }
  | { type: "listLoadStarted" }
  | { type: "listLoaded"; rows: OASMRow[]; next: string }
  | { type: "listLoadFailed" }
  | { type: "allRowsToggled" }
  | { type: "assetTypeToggled"; key: string; checked: boolean }
  | { type: "createCompanyChanged"; checked: boolean }
  | { type: "syncStarted" }
  | { type: "syncSucceeded"; result: AssetSyncResult };

const FIRST_PAGE = { pages: [""], next: "" };

export const initialOASMWorkbenchState: OASMWorkbenchState = {
  dimension: "project",
  draft: "",
  search: "",
  ...FIRST_PAGE,
  rows: [],
  loading: false,
  selection: new Set(),
  assetTypes: { subdomain: true, service: true },
  createCompany: false,
  syncResult: null,
  requests: createRequests(["sync"]),
};

export function oasmWorkbenchReducer(state: OASMWorkbenchState, action: OASMWorkbenchAction): OASMWorkbenchState {
  if (isSelectionAction<string>(action)) return setSlice(state, "selection", selectionReducer(state.selection, action));
  if (isRequestAction<"sync">(action)) return setSlice(state, "requests", requestReducer(state.requests, action));
  switch (action.type) {
    case "dimensionChanged":
      if (action.dimension === state.dimension) return state;
      // Ids of one dimension mean nothing in the other, so no row may outlive the switch.
      return { ...state, ...FIRST_PAGE, dimension: action.dimension, rows: [], selection: new Set() };
    case "draftChanged":
      return { ...state, draft: action.draft };
    case "searchSubmitted": {
      const search = state.draft.trim();
      // Nothing to load again: resetting would lose the token of the next page.
      if (search === state.search && state.pages.length === 1) return state;
      return { ...state, ...FIRST_PAGE, search };
    }
    case "nextPage":
      return state.next ? { ...state, pages: [...state.pages, state.next], next: "" } : state;
    case "previousPage":
      return state.pages.length > 1 ? { ...state, pages: state.pages.slice(0, -1), next: "" } : state;
    case "listLoadStarted":
      return { ...state, loading: true, selection: new Set() };
    case "listLoaded":
      return { ...state, loading: false, rows: action.rows, next: action.next, selection: new Set() };
    case "listLoadFailed":
      return { ...state, loading: false, rows: [], next: "", selection: new Set() };
    case "allRowsToggled": {
      const all = state.rows.length > 0 && state.selection.size === state.rows.length;
      return { ...state, selection: new Set(all ? [] : state.rows.map((r) => r.id)) };
    }
    case "assetTypeToggled":
      return { ...state, assetTypes: { ...state.assetTypes, [action.key]: action.checked } };
    case "createCompanyChanged":
      return { ...state, createCompany: action.checked };
    case "syncStarted":
      return {
        ...state,
        syncResult: null,
        requests: requestReducer(state.requests, { type: "request/started", key: "sync" }),
      };
    case "syncSucceeded":
      return { ...state, syncResult: action.result };
  }
}
