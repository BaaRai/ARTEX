import type { WorkspaceFile } from "@/lib/types";

/** Whether the sheet shows the file's preview or the text editor. */
export type WorkspaceEditorMode = "preview" | "edit";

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
  editor: WorkspaceEditor | null;
  mkdir: WorkspaceMkdir;
};

export type WorkspacePageAction =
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
  switch (action.type) {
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
