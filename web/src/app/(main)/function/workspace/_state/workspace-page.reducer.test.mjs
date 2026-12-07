import { initialWorkspacePageState, workspacePageReducer } from "./workspace-page.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const reduce = (actions, state = initialWorkspacePageState) => actions.reduce(workspacePageReducer, state);

const file = { path: "tasks/3/report.md", size: 7, binary: false, content: "# Title" };

test("an opened file starts in preview with its content", () => {
  const s = reduce([{ type: "fileOpened", file }]);
  assert.deepEqual(s.editor, { file, content: "# Title", dirty: false, saving: false, mode: "preview" });
});

test("switching to edit and back keeps unsaved changes", () => {
  const s = reduce([
    { type: "fileOpened", file },
    { type: "editorModeChanged", mode: "edit" },
    { type: "editorContentChanged", content: "# New title" },
    { type: "editorModeChanged", mode: "preview" },
  ]);
  assert.equal(s.editor.mode, "preview");
  assert.equal(s.editor.content, "# New title");
  assert.equal(s.editor.dirty, true);
});

test("opening another file returns to preview", () => {
  const s = reduce([
    { type: "fileOpened", file },
    { type: "editorModeChanged", mode: "edit" },
    { type: "fileOpened", file: { ...file, path: "tasks/3/out.json", content: "{}" } },
  ]);
  assert.equal(s.editor.mode, "preview");
  assert.equal(s.editor.content, "{}");
});

test("a mode change with no open file does nothing", () => {
  const s = workspacePageReducer(initialWorkspacePageState, { type: "editorModeChanged", mode: "edit" });
  assert.equal(s, initialWorkspacePageState);
});

test("an image opened without content gets an empty editor buffer", () => {
  const s = reduce([{ type: "fileOpened", file: { path: "shot.png", size: 2048, binary: true } }]);
  assert.equal(s.editor.content, "");
  assert.equal(s.editor.mode, "preview");
});

test("viewModeChanged toggles between list and grid views", () => {
  assert.equal(initialWorkspacePageState.viewMode, "list");
  const grid = workspacePageReducer(initialWorkspacePageState, { type: "viewModeChanged", viewMode: "grid" });
  assert.equal(grid.viewMode, "grid");
  assert.equal(workspacePageReducer(grid, { type: "viewModeChanged", viewMode: "grid" }), grid);
  const back = workspacePageReducer(grid, { type: "viewModeChanged", viewMode: "list" });
  assert.equal(back.viewMode, "list");
});
