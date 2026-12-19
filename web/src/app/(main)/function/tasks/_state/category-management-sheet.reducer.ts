import { mergePatch, setSlice } from "@/lib/reducers/slice";

export type CategoryManagementView = number | "uncategorized" | "new";

export type CategoryEditor = {
  view: CategoryManagementView;
  draftName: string;
};

export type CategoryTaskDrag = {
  activeTaskID: string | null;
};

export type CategoryManagementSheetState = {
  open: boolean;
  editor: CategoryEditor;
  deleteDialogOpen: boolean;
  drag: CategoryTaskDrag;
};

export type CategoryManagementSheetAction =
  | { type: "openChanged"; open: boolean }
  | { type: "viewSelected"; view: CategoryManagementView; draftName: string }
  | { type: "draftNameChanged"; draftName: string }
  | { type: "deleteDialogOpenChanged"; open: boolean }
  | { type: "dragChanged"; patch: Partial<CategoryTaskDrag> };

export const initialCategoryManagementSheetState: CategoryManagementSheetState = {
  open: false,
  editor: { view: "new", draftName: "" },
  deleteDialogOpen: false,
  drag: { activeTaskID: null },
};

export function categoryManagementSheetReducer(
  state: CategoryManagementSheetState,
  action: CategoryManagementSheetAction,
): CategoryManagementSheetState {
  switch (action.type) {
    case "openChanged":
      if (action.open === state.open) return state;
      return { ...state, open: action.open };
    case "viewSelected":
      return { ...state, editor: { view: action.view, draftName: action.draftName } };
    case "draftNameChanged":
      return { ...state, editor: { ...state.editor, draftName: action.draftName } };
    case "deleteDialogOpenChanged":
      if (action.open === state.deleteDialogOpen) return state;
      return { ...state, deleteDialogOpen: action.open };
    case "dragChanged":
      return setSlice(state, "drag", mergePatch(state.drag, action.patch));
  }
}
