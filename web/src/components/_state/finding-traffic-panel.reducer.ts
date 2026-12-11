import { mergePatch, setSlice } from "@/lib/reducers/slice";
import type { FindingTrafficBinding, TrafficEvidenceRole } from "@/lib/types";

/** Role/note dialog for one binding; `binding` null = closed. */
export type FindingTrafficEditor = {
  binding: FindingTrafficBinding | null;
  role: TrafficEvidenceRole;
  note: string;
};

export type FindingTrafficPanelState = {
  editor: FindingTrafficEditor;
  adding: boolean;
  preview: string | null;
};

export type FindingTrafficPanelAction =
  | { type: "addingChanged"; open: boolean }
  | { type: "previewChanged"; id: string | null }
  | { type: "editStarted"; binding: FindingTrafficBinding }
  | { type: "editorChanged"; patch: Partial<FindingTrafficEditor> };

export const initialFindingTrafficPanelState: FindingTrafficPanelState = {
  editor: { binding: null, role: "supporting", note: "" },
  adding: false,
  preview: null,
};

export function findingTrafficPanelReducer(
  state: FindingTrafficPanelState,
  action: FindingTrafficPanelAction,
): FindingTrafficPanelState {
  switch (action.type) {
    case "addingChanged":
      return setSlice(state, "adding", action.open);
    case "previewChanged":
      return setSlice(state, "preview", action.id);
    case "editStarted":
      return { ...state, editor: { binding: action.binding, role: action.binding.role, note: action.binding.note } };
    case "editorChanged":
      return setSlice(state, "editor", mergePatch(state.editor, action.patch));
  }
}
