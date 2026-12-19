import { initialTaskTemplateControlsState, taskTemplateControlsReducer } from "./task-template-controls.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const tpl = (id, name = `t${id}`) => ({ id, name });
const reduce = (actions, state = initialTaskTemplateControlsState) =>
  actions.reduce(taskTemplateControlsReducer, state);

test("dismissing the overwrite confirmation restores the combobox text", () => {
  const s = reduce([
    { type: "inputValueChanged", value: "t2" },
    { type: "confirmRequested", template: tpl(2) },
    { type: "confirmDismissed", inputValue: "t1" },
  ]);
  assert.deepEqual(s.picker, { inputValue: "t1", pending: null });
});
