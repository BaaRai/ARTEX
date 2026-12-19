import {
  createPagination,
  isPaginationAction,
  type Pagination,
  type PaginationAction,
  paginationReducer,
} from "@/lib/reducers/pagination";
import { setSlice } from "@/lib/reducers/slice";
import type { Finding } from "@/lib/types";

export const PAGE_SIZE = 20;

export type RetestsTabState = {
  /** One-based pages of PAGE_SIZE findings. */
  pagination: Pagination;
  /** Finding whose retest panel is shown. */
  selectedId: string;
};

export type RetestsTabAction =
  | PaginationAction
  | { type: "pageLoaded"; items: Finding[] }
  | { type: "findingSelected"; id: string };

export const initialRetestsTabState: RetestsTabState = {
  pagination: createPagination(PAGE_SIZE, 1),
  selectedId: "",
};

export function retestsTabReducer(state: RetestsTabState, action: RetestsTabAction): RetestsTabState {
  if (isPaginationAction(action)) return setSlice(state, "pagination", paginationReducer(state.pagination, action));
  switch (action.type) {
    case "pageLoaded": {
      // Keep the selection while it is still on the page; otherwise fall back to the first finding.
      const { items } = action;
      let selectedId = items.length > 0 ? items[0].id : "";
      if (items.some((finding) => finding.id === state.selectedId)) selectedId = state.selectedId;
      return selectedId === state.selectedId ? state : { ...state, selectedId };
    }
    case "findingSelected":
      return { ...state, selectedId: action.id };
  }
}
