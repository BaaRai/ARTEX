import {
  initialScenarioLabelState,
  scenarioLabelGateLoaded,
  scenarioLabelReset,
  scenarioLabelUpdated,
} from "./task-intercept-rules-card.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

// Timestamps are request start/completion times: a write applies only if it
// started no earlier than the completion of the write that set the label.
test("a stale gate read does not replace the polled customized label", () => {
  // The gate GET starts and captures the version; the operator extends the
  // timeout and a poll supplies the customized label; the older gate GET
  // then completes with the original label and must be rejected, because
  // later polls carry the same customized string and would not repair it.
  let state = scenarioLabelReset(initialScenarioLabelState);
  const versionAtGateStart = state.version;
  state = scenarioLabelUpdated(state, "Client engagement (customized)", 10, 20);
  state = scenarioLabelGateLoaded(state, versionAtGateStart, "Client engagement", 0, 30);
  assert.equal(state.label, "Client engagement (customized)");
});

test("the gate read fills the label when nothing newer landed", () => {
  let state = scenarioLabelReset(initialScenarioLabelState);
  state = scenarioLabelGateLoaded(state, state.version, "Client engagement", 0, 10);
  assert.equal(state.label, "Client engagement");
});

test("a Turbo response supersedes a gate read in flight, and a reset supersedes both", () => {
  let state = scenarioLabelReset(initialScenarioLabelState);
  const versionAtGateStart = state.version;
  state = scenarioLabelUpdated(state, "Bug bounty (customized)", 10, 20);
  state = scenarioLabelGateLoaded(state, versionAtGateStart, "Bug bounty", 0, 30);
  assert.equal(state.label, "Bug bounty (customized)");

  const versionBeforeReset = state.version;
  state = scenarioLabelReset(state);
  assert.equal(state.label, "");
  state = scenarioLabelGateLoaded(state, versionBeforeReset, "Bug bounty", 40, 50);
  assert.equal(state.label, "");
});

test("a poll that predates a completed Turbo update does not replace its label", () => {
  // The overview poll reads the original label, the Turbo update completes
  // and displays the customized label, then the poll finishes: its label
  // predates the update and must be rejected. The next poll, started after
  // the update, confirms the customized label; a later poll carrying the
  // original label again (a legitimate return to the preset values) lands.
  let state = scenarioLabelReset(initialScenarioLabelState);
  state = scenarioLabelUpdated(state, "Bug bounty", 0, 10); // poll
  state = scenarioLabelUpdated(state, "Bug bounty (customized)", 20, 30); // Turbo response
  state = scenarioLabelUpdated(state, "Bug bounty", 15, 40); // stale poll, started before Turbo completed
  assert.equal(state.label, "Bug bounty (customized)");
  state = scenarioLabelUpdated(state, "Bug bounty (customized)", 50, 60); // fresh poll confirms
  assert.equal(state.label, "Bug bounty (customized)");
  state = scenarioLabelUpdated(state, "Bug bounty", 70, 80); // legitimate return
  assert.equal(state.label, "Bug bounty");
});

test("a Turbo response that predates a newer poll does not replace its label", () => {
  // The Turbo PATCH captures the older label; another operator's deadline
  // edit lands and a poll started after the toggle displays the newer
  // label; the delayed Turbo response must not overwrite it.
  let state = scenarioLabelReset(initialScenarioLabelState);
  state = scenarioLabelUpdated(state, "Bug bounty", 0, 10); // poll
  state = scenarioLabelUpdated(state, "Bug bounty (customized)", 30, 40); // poll after deadline edit
  state = scenarioLabelUpdated(state, "Bug bounty", 20, 50); // Turbo response, started before that poll
  assert.equal(state.label, "Bug bounty (customized)");
});

test("after a task switch the polled label re-applies, so a failed gate read keeps the badge", () => {
  // The reset clears the label; the poll effect then re-applies the current
  // task's polled label (its request may predate the switch). No gate write
  // follows when the gate read fails, and the badge stays populated.
  let state = scenarioLabelUpdated(initialScenarioLabelState, "Client engagement", 0, 10);
  state = scenarioLabelReset(state);
  assert.equal(state.label, "");
  state = scenarioLabelUpdated(state, "Bug bounty", 5, 20);
  assert.equal(state.label, "Bug bounty");
});
