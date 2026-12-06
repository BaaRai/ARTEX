import { createList, isListAction, type ListAction, type ListState, listReducer } from "@/lib/reducers/list";
import { setSlice } from "@/lib/reducers/slice";
import type { WorkspaceEntry, WorkspaceFile } from "@/lib/types";

/** Whether the sheet shows the file's preview or the text editor. */
export type WorkspaceEditorMode = "preview" | "edit";

/** Whether the directory listing is rendered as a table or as a thumbnail grid. */
export type WorkspaceViewMode = "list" | "grid";

/** File open in the view / edit sheet. */
export type WorkspaceEditor = {
  file: WorkspaceFile;
  content: string;
  dirty: boolean;
  /** A file opens in preview; the preview shows unsaved edits too. */
  mode: WorkspaceEditorMode;
  /** Kept on the editor (not a shared request flag): reopening a file starts idle, and a save that settles after
   * the sheet closed is ignored. */
  saving: boolean;
};

/** "New folder" dialog. */
export type WorkspaceMkdir = {
  open: boolean;
  name: string;
};

export type WorkspacePageState = {
  /** Directory currently listed in the table, as returned by the server. */
  path: string;
  /** Table list view or thumbnail tile grid view. */
  viewMode: WorkspaceViewMode;
  /** Its entries. */
  list: ListState<WorkspaceEntry>;
  editor: WorkspaceEditor | null;
  mkdir: WorkspaceMkdir;
};

export type WorkspacePageAction =
  | ListAction<WorkspaceEntry>
  | { type: "pathChanged"; path: string }
  | { type: "viewModeChanged"; viewMode: WorkspaceViewMode }
  | { type: "directoryLoaded"; path: string; entries: WorkspaceEntry[] }
  | { type: "fileOpened"; file: WorkspaceFile }
  | { type: "editorClosed" }
  | { type: "editorModeChanged"; mode: WorkspaceEditorMode }
  | { type: "editorContentChanged"; content: string }
  | { type: "saveStarted" }
  | { type: "saveSucceeded" }
  | { type: "saveFailed" }
  | { type: "mkdirOpenChanged"; open: boolean }
  | { type: "mkdirNameChanged"; name: string }
  | { type: "directoryCreated" };

export const initialWorkspacePageState: WorkspacePageState = {
  path: "",
  viewMode: "list",
  list: createList(),
  editor: null,
  mkdir: { open: false, name: "" },
};

function withEditor(
  state: WorkspacePageState,
  patch: (editor: WorkspaceEditor) => WorkspaceEditor,
): WorkspacePageState {
  if (!state.editor) return state;
  return { ...state, editor: patch(state.editor) };
}

export function workspacePageReducer(state: WorkspacePageState, action: WorkspacePageAction): WorkspacePageState {
  if (isListAction<WorkspaceEntry>(action)) return setSlice(state, "list", listReducer(state.list, action));
  switch (action.type) {
    case "pathChanged":
      if (action.path === state.path) return state;
      return { ...state, path: action.path };
    case "viewModeChanged":
      if (action.viewMode === state.viewMode) return state;
      return { ...state, viewMode: action.viewMode };
    case "directoryLoaded":
      return {
        ...state,
        path: action.path,
        list: listReducer(state.list, { type: "list/loaded", items: action.entries }),
      };
    case "fileOpened":
      return {
        ...state,
        editor: { file: action.file, content: action.file.content ?? "", dirty: false, saving: false, mode: "preview" },
      };
    case "editorClosed":
      return { ...state, editor: null };
    case "editorModeChanged":
      return withEditor(state, (e) => ({ ...e, mode: action.mode }));
    case "editorContentChanged":
      return withEditor(state, (e) => ({ ...e, content: action.content, dirty: true }));
    case "saveStarted":
      return withEditor(state, (e) => ({ ...e, saving: true }));
    case "saveSucceeded":
      return withEditor(state, (e) => ({ ...e, dirty: false, saving: false }));
    case "saveFailed":
      return withEditor(state, (e) => ({ ...e, saving: false }));
    case "mkdirOpenChanged":
      return { ...state, mkdir: { ...state.mkdir, open: action.open } };
    case "mkdirNameChanged":
      return { ...state, mkdir: { ...state.mkdir, name: action.name } };
    case "directoryCreated":
      return { ...state, mkdir: { open: false, name: "" } };
  }
}
