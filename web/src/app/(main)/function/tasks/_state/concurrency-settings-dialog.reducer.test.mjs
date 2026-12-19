import {
  concurrencySettingsDialogReducer,
  initialConcurrencySettingsDialogState,
} from "./concurrency-settings-dialog.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const reduce = (actions, state = initialConcurrencySettingsDialogState) =>
  actions.reduce(concurrencySettingsDialogReducer, state);

test("only edited fields are kept, and reopening drops them", () => {
  const edited = reduce([
    { type: "openChanged", open: true },
    { type: "formChanged", patch: { limit: "9" } },
  ]);
  assert.deepEqual(edited.edits, { limit: "9" });
  const reopened = reduce(
    [
      { type: "openChanged", open: false },
      { type: "openChanged", open: true },
    ],
    edited,
  );
  assert.deepEqual(reopened, { open: true, edits: {} });
});
