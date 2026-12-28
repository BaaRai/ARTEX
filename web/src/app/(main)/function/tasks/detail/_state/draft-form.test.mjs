import {
  draftFormErrors,
  draftFormFromTask,
  draftFormHasErrors,
  draftFormIsDirty,
  draftFormPatch,
  timeoutSecondsFromMinutes,
} from "./draft-form.ts";
import assert from "node:assert/strict";
import test from "node:test";

const task = {
  id: "42",
  description: "Check the login flow",
  goal: "",
  status: "draft",
  created_at: "2026-12-23T00:00:00Z",
  timeout_seconds: 5400,
};

test("a task's form carries its name, description, goal and timeout in minutes", () => {
  const form = draftFormFromTask({ ...task, name: "Login" });
  assert.equal(form.name, "Login");
  assert.equal(form.description, "Check the login flow");
  assert.equal(form.goal, "");
  assert.equal(form.timeoutMin, "90");
});

test("a task without a timeout shows an empty minutes field, not zero", () => {
  assert.equal(draftFormFromTask({ ...task, timeout_seconds: 0 }).timeoutMin, "");
  assert.equal(draftFormFromTask({ ...task, timeout_seconds: undefined }).timeoutMin, "");
});

test("minutes are turned into seconds, and junk or negatives mean no limit", () => {
  assert.equal(timeoutSecondsFromMinutes("15"), 900);
  assert.equal(timeoutSecondsFromMinutes("0"), 0);
  assert.equal(timeoutSecondsFromMinutes(""), 0);
  assert.equal(timeoutSecondsFromMinutes("abc"), 0);
  assert.equal(timeoutSecondsFromMinutes("-5"), 0);
});

test("an empty goal is a valid draft; an empty description and a bad timeout are not", () => {
  const errors = draftFormErrors({ name: "", description: "", goal: "", timeoutMin: "-1" });
  assert.equal(errors.description, "description-required");
  assert.equal(errors.timeout, "timeout-invalid");
  assert.equal(errors.name, undefined);
  assert.equal(draftFormHasErrors(errors), true);
  assert.equal(draftFormHasErrors(draftFormErrors({ name: "", description: "x", goal: "", timeoutMin: "" })), false);
});

test("a name longer than 200 characters is refused before it reaches the server", () => {
  const errors = draftFormErrors({ name: "n".repeat(201), description: "x", goal: "", timeoutMin: "" });
  assert.equal(errors.name, "name-too-long");
});

test("the patch carries only the fields that changed", () => {
  const original = draftFormFromTask(task);
  assert.deepEqual(draftFormPatch(original, { ...original, goal: "Find the admin panel" }), {
    goal: "Find the admin panel",
  });
  assert.deepEqual(draftFormPatch(original, { ...original, timeoutMin: "30" }), { timeoutSeconds: 1800 });
  assert.deepEqual(draftFormPatch(original, { ...original, timeoutMin: "" }), { timeoutSeconds: 0 });
});

test("whitespace-only edits are not a change", () => {
  const original = draftFormFromTask({ ...task, description: "Check the login flow" });
  assert.equal(draftFormIsDirty(original, { ...original, description: "  Check the login flow  " }), false);
  assert.equal(draftFormIsDirty(original, { ...original, description: "Check the login flow twice" }), true);
});

test("an unchanged form produces an empty patch", () => {
  const original = draftFormFromTask(task);
  assert.deepEqual(draftFormPatch(original, original), {});
});
