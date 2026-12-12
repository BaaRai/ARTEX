import {
  createPagination,
  isPaginationAction,
  lastPage,
  type Pagination,
  type PaginationAction,
  paginationReducer,
  toFirstPage,
} from "@/lib/reducers/pagination";
import type { NotificationDelivery } from "@/lib/types";

export const PAGE_SIZE = 50;

export type DeliveryFilters = {
  /** undefined = all channels. */
  channelID: number | undefined;
  /** Delivery state; undefined = all states. */
  state: string | undefined;
};

export type DeliveryListState = {
  filters: DeliveryFilters;
  /** 1-based, fixed size. */
  pagination: Pagination;
  requestId: number;
  loading: boolean;
  error: string | null;
  items: NotificationDelivery[];
  total: number;
};

export type DeliveryListAction =
  | PaginationAction
  | { type: "refreshRequested" }
  | { type: "pageLoaded"; requestId: number; items: NotificationDelivery[]; total: number }
  | { type: "pageFailed"; requestId: number; error: string }
  | { type: "filtersChanged"; patch: Partial<DeliveryFilters> }
  | { type: "pageStepped"; delta: number };

export const initialDeliveryListState: DeliveryListState = {
  filters: { channelID: undefined, state: undefined },
  pagination: createPagination(PAGE_SIZE, 1),
  requestId: 0,
  loading: true,
  error: null,
  items: [],
  total: 0,
};

// Keep the current results during a refresh, but never show them under different filters or a different page.
function requestPage(state: DeliveryListState, filters: DeliveryFilters, pagination: Pagination): DeliveryListState {
  const sameFilters = filters === state.filters;
  return {
    filters,
    pagination,
    requestId: state.requestId + 1,
    loading: true,
    error: null,
    items: sameFilters && pagination === state.pagination ? state.items : [],
    total: sameFilters ? state.total : 0,
  };
}

export function deliveryListReducer(state: DeliveryListState, action: DeliveryListAction): DeliveryListState {
  if (isPaginationAction(action)) {
    const pagination = paginationReducer(state.pagination, action);
    return pagination === state.pagination ? state : requestPage(state, state.filters, pagination);
  }
  switch (action.type) {
    case "refreshRequested":
      return requestPage(state, state.filters, state.pagination);
    case "pageLoaded": {
      if (action.requestId !== state.requestId) return state;
      // The final page can disappear while viewing a filtered list.
      const last = lastPage(state.pagination, action.total);
      if (state.pagination.page > last) {
        return requestPage({ ...state, total: action.total }, state.filters, { ...state.pagination, page: last });
      }
      return { ...state, loading: false, items: action.items, total: action.total };
    }
    case "pageFailed":
      if (action.requestId !== state.requestId) return state;
      return { ...state, loading: false, error: action.error };
    case "filtersChanged": {
      const filters = { ...state.filters, ...action.patch };
      const same = filters.channelID === state.filters.channelID && filters.state === state.filters.state;
      // Every filter change returns to the first page (picking the current value again does too).
      const pagination = toFirstPage(state.pagination);
      if (same && pagination === state.pagination) return state;
      return requestPage(state, same ? state.filters : filters, pagination);
    }
    case "pageStepped": {
      const page = state.pagination.page + action.delta;
      return deliveryListReducer(state, { type: "pagination/pageChanged", page });
    }
  }
}
