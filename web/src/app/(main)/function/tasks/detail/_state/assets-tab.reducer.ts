import {
  createPagination,
  isPaginationAction,
  type Pagination,
  type PaginationAction,
  paginationReducer,
  toFirstPage,
} from "@/lib/reducers/pagination";
import { mergePatch, setSlice } from "@/lib/reducers/slice";
import type { Asset, NewAssetType } from "@/lib/types";

export const DEFAULT_PAGE_SIZE = 50;

export type AssetsFilters = {
  /** Asset type tab. */
  tab: NewAssetType;
  /** Raw DSL search box value; empty means a plain listing. */
  query: string;
  dsl: string;
};

export type AssetsDialogs = {
  addOpen: boolean;
  /** Asset awaiting remove confirmation. */
  removeTarget: Asset | null;
};

export type AssetsTabState = {
  filters: AssetsFilters;
  /** Zero-based pages. */
  pagination: Pagination;
  refreshing: boolean;
  dialogs: AssetsDialogs;
};

export type AssetsTabAction =
  | PaginationAction
  | { type: "tabChanged"; tab: NewAssetType }
  | { type: "queryChanged"; query: string }
  | { type: "queryDebounced" }
  | { type: "refreshStarted" }
  | { type: "refreshFinished" }
  | { type: "dialogsChanged"; patch: Partial<AssetsDialogs> };

export const initialAssetsTabState: AssetsTabState = {
  filters: { tab: "root_domain", query: "", dsl: "" },
  pagination: createPagination(DEFAULT_PAGE_SIZE),
  refreshing: false,
  dialogs: { addOpen: false, removeTarget: null },
};

export function assetsTabReducer(state: AssetsTabState, action: AssetsTabAction): AssetsTabState {
  // Page-size changes restart server pagination inside the slice.
  if (isPaginationAction(action)) return setSlice(state, "pagination", paginationReducer(state.pagination, action));
  switch (action.type) {
    case "tabChanged":
      if (action.tab === state.filters.tab) return state;
      // DSL fields differ per type, so switching tabs also clears the search.
      return {
        ...state,
        filters: { tab: action.tab, query: "", dsl: "" },
        pagination: toFirstPage(state.pagination),
      };
    case "queryChanged": {
      if (action.query === state.filters.query) return state;
      const dsl = action.query.trim() ? state.filters.dsl : "";
      return {
        ...state,
        filters: { ...state.filters, query: action.query, dsl },
        pagination: toFirstPage(state.pagination),
      };
    }
    case "queryDebounced": {
      const dsl = state.filters.query.trim();
      if (dsl === state.filters.dsl) return state;
      return { ...state, filters: { ...state.filters, dsl } };
    }
    case "refreshStarted":
      return setSlice(state, "refreshing", true);
    case "refreshFinished":
      return setSlice(state, "refreshing", false);
    case "dialogsChanged":
      return setSlice(state, "dialogs", mergePatch(state.dialogs, action.patch));
  }
}
