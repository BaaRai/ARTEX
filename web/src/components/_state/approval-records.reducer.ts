import {
  createPagination,
  isPaginationAction,
  type Pagination,
  type PaginationAction,
  paginationReducer,
  toFirstPage,
} from "@/lib/reducers/pagination";
import { isSelectionAction, type SelectionAction, selectionReducer } from "@/lib/reducers/selection";
import { mergePatch, setSlice } from "@/lib/reducers/slice";
import type { InterceptApprovalFilter } from "@/lib/types";

export const DEFAULT_PAGE_SIZE = 20;

export type ApprovalDecision = "allowed" | "denied";
export type BatchFailure = { id: number; error: string };

export type ApprovalBatch = {
  /** Decision awaiting confirmation; null = confirmation dialog closed. */
  decision: ApprovalDecision | null;
  errors: BatchFailure[];
};

export type ApprovalRecordsState = {
  filter: InterceptApprovalFilter;
  /** 1-based, like the intercept history API. */
  pagination: Pagination;
  /** Bumped after a manual reload or a decision so expanded rows refetch their detail. */
  revision: number;
  selection: Set<number>;
  batch: ApprovalBatch;
};

export type ApprovalRecordsAction =
  | PaginationAction
  | SelectionAction<number>
  | { type: "revisionBumped" }
  | { type: "filterChanged"; filter: InterceptApprovalFilter }
  | { type: "batchDecided"; failed: BatchFailure[] }
  | { type: "batchChanged"; patch: Partial<ApprovalBatch> };

export const initialApprovalRecordsState: ApprovalRecordsState = {
  filter: {},
  pagination: createPagination(DEFAULT_PAGE_SIZE, 1),
  revision: 0,
  selection: new Set(),
  batch: { decision: null, errors: [] },
};

export function approvalRecordsReducer(
  state: ApprovalRecordsState,
  action: ApprovalRecordsAction,
): ApprovalRecordsState {
  if (isPaginationAction(action)) return setSlice(state, "pagination", paginationReducer(state.pagination, action));
  if (isSelectionAction<number>(action)) return setSlice(state, "selection", selectionReducer(state.selection, action));
  switch (action.type) {
    case "revisionBumped":
      return { ...state, revision: state.revision + 1 };
    case "filterChanged":
      // A new filter starts over on the first page.
      return { ...state, filter: action.filter, pagination: toFirstPage(state.pagination) };
    case "batchDecided":
      // Ids that failed stay selected so the user can retry them.
      return {
        ...state,
        batch: { ...state.batch, errors: action.failed },
        selection: selectionReducer(state.selection, { type: "selection/set", ids: action.failed.map((f) => f.id) }),
        revision: state.revision + 1,
      };
    case "batchChanged":
      return setSlice(state, "batch", mergePatch(state.batch, action.patch));
  }
}
