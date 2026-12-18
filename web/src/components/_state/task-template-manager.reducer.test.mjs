import { initialTaskTemplateManagerState, taskTemplateManagerReducer } from "./task-template-manager.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const tpl = (id, goals = []) => ({
  id,
  name: `t${id}`,
  description: "d",
  goal: "g",
  category_id: 2,
  intercept_rules: [],
  goals,
});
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

test("template goals load in order and a seed draft carries them", () => {
  const goals = [{ text: "first", vulnclass: "auth" }, { text: "second" }];
  const selected = reduce([{ type: "templateSelected", template: tpl(5, goals) }]);
  assert.deepEqual(selected.editor.draft.goals, goals);

  const seeded = reduce([
    {
      type: "managerOpened",
      seed: { description: "d", goal: "g", categoryID: null, interceptRules: [], goals },
      templates: [],
    },
  ]);
  assert.deepEqual(seeded.editor.draft.goals, goals);
});

test("a template without goals starts with an empty goal list", () => {
  const s = reduce([{ type: "templateSelected", template: tpl(6) }]);
  assert.deepEqual(s.editor.draft.goals, []);
});

test("metadata edits keep goals untouched until the goal list changes", () => {
  const selected = reduce([{ type: "templateSelected", template: tpl(9, [{ text: "a" }]) }]);
  assert.equal(selected.editor.goalsDirty, false);
  const renamed = reduce([{ type: "draftChanged", patch: { name: "renamed" } }], selected);
  assert.equal(renamed.editor.goalsDirty, false);
  const cleared = reduce([{ type: "draftChanged", patch: { goals: [] } }], renamed);
  assert.equal(cleared.editor.goalsDirty, true);
  const saved = reduce([{ type: "templateUpdated", template: tpl(9, []), submitted: cleared.editor }], cleared);
  assert.equal(saved.editor.goalsDirty, false);
});

test("an in-flight metadata edit clears goalsDirty once the saved goals match the draft", () => {
  const selected = reduce([{ type: "templateSelected", template: tpl(9, [{ text: "a" }]) }]);
  const goalsEdited = reduce([{ type: "draftChanged", patch: { goals: [{ text: "b" }] } }], selected);
  const renamed = reduce([{ type: "draftChanged", patch: { name: "newer name" } }], goalsEdited);
  assert.equal(renamed.editor.goalsDirty, true);
  const saved = reduce(
    [{ type: "templateUpdated", template: tpl(9, [{ text: "b" }]), submitted: goalsEdited.editor }],
    renamed,
  );
  assert.equal(saved.editor.draft.name, "newer name");
  assert.deepEqual(saved.editor.draft.goals, [{ text: "b" }]);
  assert.equal(saved.editor.goalsDirty, false);
});

test("a metadata-only save does not clear goalsDirty when goals match again", () => {
  const selected = reduce([{ type: "templateSelected", template: tpl(9, [{ text: "a" }]) }]);
  const metadataEdited = reduce([{ type: "draftChanged", patch: { name: "renamed" } }], selected);
  assert.equal(metadataEdited.editor.goalsDirty, false);
  const goalsEdited = reduce([{ type: "draftChanged", patch: { goals: [{ text: "b" }] } }], metadataEdited);
  const goalsReverted = reduce([{ type: "draftChanged", patch: { goals: [{ text: "a" }] } }], goalsEdited);
  assert.equal(goalsReverted.editor.goalsDirty, true);
  const saved = reduce(
    [{ type: "templateUpdated", template: tpl(9, [{ text: "a" }]), submitted: metadataEdited.editor }],
    goalsReverted,
  );
  assert.equal(saved.editor.goalsDirty, true);
  assert.deepEqual(saved.editor.draft.goals, [{ text: "a" }]);
});

test("goal edits made during a save stay dirty after the response arrives", () => {
  const selected = reduce([{ type: "templateSelected", template: tpl(9, [{ text: "a" }]) }]);
  const goalsEdited = reduce([{ type: "draftChanged", patch: { goals: [{ text: "b" }] } }], selected);
  const editedAgain = reduce([{ type: "draftChanged", patch: { goals: [{ text: "c" }] } }], goalsEdited);
  const saved = reduce(
    [{ type: "templateUpdated", template: tpl(9, [{ text: "b" }]), submitted: goalsEdited.editor }],
    editedAgain,
  );
  assert.equal(saved.editor.goalsDirty, true);
  assert.deepEqual(saved.editor.draft.goals, [{ text: "c" }]);
});
