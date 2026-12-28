import { programScopeSelectionApplies } from "./program-scope.ts";
import assert from "node:assert/strict";
import test from "node:test";

// A saved program belongs to one company. After a company switch the selection
// still holds the previous company's id, and acting on it from here would delete
// a program the operator never selected on this page.
test("a selection from the previous company does not apply to the new options", () => {
  assert.equal(programScopeSelectionApplies([222], 111), false);
  assert.equal(programScopeSelectionApplies([], 111), false);
});

test("a selection the current options contain still applies", () => {
  assert.equal(programScopeSelectionApplies([111, 222], 222), true);
});

test("no selection never applies", () => {
  assert.equal(programScopeSelectionApplies([111], 0), false);
  assert.equal(programScopeSelectionApplies([111], -1), false);
});
