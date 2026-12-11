import {
  createPagination,
  isPaginationAction,
  type Pagination,
  type PaginationAction,
  paginationReducer,
} from "@/lib/reducers/pagination";
import { isSelectionAction, type SelectionAction, selectionReducer } from "@/lib/reducers/selection";
import { mergePatch, setSlice } from "@/lib/reducers/slice";
import type { TaskStatus } from "@/lib/types";

export type TaskStatusFilter = TaskStatus | "all";

export type TasksFilters = {
  query: string;
  status: TaskStatusFilter;
  /** "all", the uncategorized sentinel, or a category ID as a string. */
  category: string;
  /** Set once the saved status/category filters were read from localStorage. */
  hydrated: boolean;
};

export type TasksPageState = {
  filters: TasksFilters;
  /** One-based, client-side pager over the filtered list. */
  pagination: Pagination;
  /** Unix seconds, ticked every second while a task is running. */
  nowSec: number;
  /** Multi-select survives paging/filter changes and only shrinks when a task disappears. */
  selectedIds: Set<string>;
};

export type TasksPageAction =
  | PaginationAction
  | SelectionAction<string>
  | { type: "filtersChanged"; patch: Partial<TasksFilters> }
  | { type: "filtersHydrated"; status?: TaskStatusFilter; category?: string }
  | { type: "clockTicked"; nowSec: number }
  | { type: "taskSelectionToggled"; id: string; checked: boolean }
  | { type: "pageSelectionToggled"; ids: string[]; checked: boolean }
  | { type: "tasksDeselected"; ids: string[] };

export function initTasksPageState(nowSec: number): TasksPageState {
  return {
    filters: { query: "", status: "all", category: "all", hydrated: false },
    pagination: createPagination(20, 1),
    nowSec,
    selectedIds: new Set(),
  };
}

function withSelection(state: TasksPageState, action: SelectionAction<string>): TasksPageState {
  return setSlice(state, "selectedIds", selectionReducer(state.selectedIds, action));
}

export function tasksPageReducer(state: TasksPageState, action: TasksPageAction): TasksPageState {
  if (isPaginationAction(action)) return setSlice(state, "pagination", paginationReducer(state.pagination, action));
  if (isSelectionAction<string>(action)) return withSelection(state, action);
  switch (action.type) {
    case "filtersChanged":
      return setSlice(state, "filters", mergePatch(state.filters, action.patch));
    case "filtersHydrated":
      return {
        ...state,
        filters: {
          ...state.filters,
          status: action.status ?? state.filters.status,
          category: action.category ?? state.filters.category,
          hydrated: true,
        },
      };
    case "clockTicked":
      if (action.nowSec === state.nowSec) return state;
      return { ...state, nowSec: action.nowSec };
    case "taskSelectionToggled":
      return withSelection(state, { type: "selection/changed", ids: [action.id], selected: action.checked });
    case "pageSelectionToggled":
      return withSelection(state, { type: "selection/changed", ids: action.ids, selected: action.checked });
    case "tasksDeselected":
      return withSelection(state, { type: "selection/changed", ids: action.ids, selected: false });
  }
}
