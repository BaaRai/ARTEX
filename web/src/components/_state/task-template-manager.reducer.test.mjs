import {
  initialTaskTemplateManagerState,
  MAX_TEMPLATE_TIMEOUT_MINUTES,
  parseTemplateTimeout,
  taskTemplateManagerReducer,
} from "./task-template-manager.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const tpl = (id) => ({ id, name: `t${id}`, description: "d", goal: "g", category_id: 2, intercept_rules: [] });
const reduce = (actions, state = initialTaskTemplateManagerState) => actions.reduce(taskTemplateManagerReducer, state);

test("opening without a seed edits the first template, or a blank one", () => {
  let s = reduce([{ type: "managerOpened", seed: null, templates: [tpl(7), tpl(8)] }]);
  assert.deepEqual([s.editor.selectedID, s.editor.draft.name, s.editor.draft.categoryID], [7, "t7", 2]);
  s = reduce([{ type: "managerOpened", seed: null, templates: [] }]);
  assert.deepEqual([s.editor.selectedID, s.editor.draft.name], [null, ""]);
});

test("deleting moves to another template from the old list and closes the confirmation", () => {
  let s = reduce([
    { type: "templateSelected", template: tpl(1) },
    { type: "deleteOpenChanged", open: true },
    { type: "templateDeleted", id: 1, templates: [tpl(1), tpl(2)] },
  ]);
  assert.deepEqual([s.editor.selectedID, s.deleteOpen], [2, false]);
  s = reduce([{ type: "templateDeleted", id: 1, templates: [tpl(1)] }]);
  assert.equal(s.editor.selectedID, null);
});

test("an update refreshes the draft but keeps the selection", () => {
  const before = reduce([{ type: "templateSelected", template: tpl(3) }]);
  const s = reduce(
    [{ type: "templateUpdated", template: { ...tpl(3), name: "renamed" }, submitted: before.editor }],
    before,
  );
  assert.deepEqual([s.editor.selectedID, s.editor.draft.name], [3, "renamed"]);
});

for (const type of ["templateCreated", "templateUpdated"]) {
  test(`${type} cannot overwrite a draft edited or selected during the request`, () => {
    const before = reduce([{ type: "templateSelected", template: tpl(3) }]);
    for (const action of [
      { type: "draftChanged", patch: { name: "newer edit" } },
      { type: "newStarted" },
      { type: "templateSelected", template: tpl(4) },
    ]) {
      const changed = reduce([action], before);
      assert.equal(reduce([{ type, template: tpl(3), submitted: before.editor }], changed), changed);
    }
  });
}

test("successful creation selects the saved template if its draft is still current", () => {
  const before = reduce([{ type: "newStarted" }, { type: "draftChanged", patch: { name: "t3" } }]);
  const after = reduce([{ type: "templateCreated", template: tpl(3), submitted: before.editor }], before);
  assert.equal(after.editor.selectedID, 3);
});

test("the editor takes the timeout from the template or from the new-task form", () => {
  let s = reduce([{ type: "templateSelected", template: { ...tpl(1), timeout_minutes: 90 } }]);
  assert.equal(s.editor.draft.timeoutMin, "90");
  s = reduce([{ type: "templateSelected", template: { ...tpl(1), timeout_minutes: 0 } }], s);
  assert.equal(s.editor.draft.timeoutMin, "");
  const seed = { description: "d", goal: "g", categoryID: null, interceptRules: [], timeoutMin: "45" };
  s = reduce([{ type: "managerOpened", seed, templates: [tpl(1)] }], s);
  assert.deepEqual([s.editor.selectedID, s.editor.draft.timeoutMin], [null, "45"]);
  s = reduce([{ type: "newStarted" }], s);
  assert.equal(s.editor.draft.timeoutMin, "");
});

test("a template made from the form takes the minutes the form would use, without rounding", () => {
  const seed = { description: "d", goal: "g", categoryID: null, interceptRules: [] };
  for (const [typed, draft] of [
    ["30.0", "30"],
    ["3e1", "30"],
    ["030", "30"],
    ["0", "0"],
    ["", ""],
    ["12.7", "12.7"],
    ["-5", "-5"],
  ]) {
    const s = reduce([{ type: "managerOpened", seed: { ...seed, timeoutMin: typed }, templates: [] }]);
    assert.equal(s.editor.draft.timeoutMin, draft, typed);
  }
});

test("a typed timeout is a whole number of minutes, and empty means none", () => {
  for (const [text, minutes] of [
    ["", 0],
    ["  ", 0],
    ["0", 0],
    [" 90 ", 90],
    [String(MAX_TEMPLATE_TIMEOUT_MINUTES), MAX_TEMPLATE_TIMEOUT_MINUTES],
  ])
    assert.equal(parseTemplateTimeout(text), minutes, JSON.stringify(text));
  for (const text of ["0.5", "-1", "1e3", "12,5", "abc", String(MAX_TEMPLATE_TIMEOUT_MINUTES + 1)])
    assert.equal(parseTemplateTimeout(text), null, JSON.stringify(text));
});
