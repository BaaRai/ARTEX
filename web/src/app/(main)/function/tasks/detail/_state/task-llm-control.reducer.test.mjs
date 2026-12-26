import { initTaskLLMControlState, taskLLMControlReducer } from "./task-llm-control.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const state = initTaskLLMControlState({ profileIDs: ["a", "b"], rotate: false, activeProfileID: "b" });
const active = (profileIDs) =>
  taskLLMControlReducer(state, { type: "profileIDsChanged", profileIDs }).draft.activeProfileID;

test("editing the chain keeps the active profile while it is still in the chain", () => {
  assert.equal(active(["c", "b"]), "b");
});

test("removing the active profile falls back to the first one, or none", () => {
  assert.equal(active(["c", "a"]), "c");
  assert.equal(active([]), "");
});

test("an automatic failover keeps the edited chain and only moves the untouched active profile", () => {
  const base = { profileIDs: ["1", "2"], rotate: false, activeProfileID: "1" };
  const edited = taskLLMControlReducer(initTaskLLMControlState(base), { type: "rotateChanged", rotate: true });
  const next = { ...base, activeProfileID: "2" };
  assert.deepEqual(taskLLMControlReducer(edited, { type: "draftRebased", base, next }).draft, {
    ...next,
    rotate: true,
  });
});
