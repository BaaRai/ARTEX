import {
  concurrencySettingsDialogReducer,
  initialConcurrencySettingsDialogState,
} from "./concurrency-settings-dialog.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const reduce = (actions, state = initialConcurrencySettingsDialogState) =>
  actions.reduce(concurrencySettingsDialogReducer, state);

test("a later settings read keeps the edited limit; reopening starts from the server values", () => {
  const loaded = { type: "settingsLoaded", form: { enabled: true, limit: "5" } };
  const edited = reduce([
    { type: "openChanged", open: true },
    loaded,
    { type: "formChanged", patch: { limit: "9" } },
    { type: "settingsLoaded", form: { enabled: false, limit: "7" } },
  ]);
  assert.deepEqual(edited.form, { enabled: false, limit: "9" });
  const reopened = reduce([{ type: "openChanged", open: false }, { type: "openChanged", open: true }, loaded], edited);
  assert.deepEqual(reopened.form, loaded.form);
});
