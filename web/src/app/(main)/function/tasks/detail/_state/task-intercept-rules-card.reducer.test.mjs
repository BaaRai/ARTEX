import {
  initialScenarioLabelState,
  scenarioLabelGateLoaded,
  scenarioLabelReset,
  scenarioLabelUpdated,
} from "./task-intercept-rules-card.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("a stale gate read does not replace the polled customized label", () => {
  // The gate GET starts and captures the version; the operator extends the
  // timeout and a poll supplies the customized label; the older gate GET
  // then completes with the original label and must be rejected, because
  // later polls carry the same customized string and would not repair it.
  let state = scenarioLabelReset(initialScenarioLabelState);
  const versionAtGateStart = state.version;
  state = scenarioLabelUpdated(state, "Client engagement (customized)");
  state = scenarioLabelGateLoaded(state, versionAtGateStart, "Client engagement");
  assert.equal(state.label, "Client engagement (customized)");
});

test("the gate read fills the label when nothing newer landed", () => {
  let state = scenarioLabelReset(initialScenarioLabelState);
  state = scenarioLabelGateLoaded(state, state.version, "Client engagement");
  assert.equal(state.label, "Client engagement");
});

test("a Turbo response supersedes a gate read in flight, and a reset supersedes both", () => {
  let state = scenarioLabelReset(initialScenarioLabelState);
  const versionAtGateStart = state.version;
  state = scenarioLabelUpdated(state, "Bug bounty (customized)");
  state = scenarioLabelGateLoaded(state, versionAtGateStart, "Bug bounty");
  assert.equal(state.label, "Bug bounty (customized)");

  const versionBeforeReset = state.version;
  state = scenarioLabelReset(state);
  assert.equal(state.label, "");
  state = scenarioLabelGateLoaded(state, versionBeforeReset, "Bug bounty");
  assert.equal(state.label, "");
});
