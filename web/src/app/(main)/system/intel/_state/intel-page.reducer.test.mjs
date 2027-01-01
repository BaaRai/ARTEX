import { initIntelPageState, intelPageReducer } from "./intel-page.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const initial = initIntelPageState();
const reduce = (actions, state = initial) => actions.reduce(intelPageReducer, state);

test("starts on the freshness tab with no expanded fingerprint", () => {
  assert.equal(initial.tab, "freshness");
  assert.equal(initial.expandedFingerprint, null);
  assert.equal(initial.showHints, false);
});

test("tab switching replaces the active tab", () => {
  const next = reduce([
    { type: "tabChanged", tab: "deployment" },
    { type: "tabChanged", tab: "fingerprints" },
    { type: "tabChanged", tab: "attack" },
  ]);
  assert.equal(next.tab, "attack");
});

test("expanded fingerprint toggles per task and collapses the previous one", () => {
  const opened = reduce([{ type: "fingerprintToggled", taskId: "t-1" }]);
  assert.equal(opened.expandedFingerprint, "t-1");
  const switched = reduce([{ type: "fingerprintToggled", taskId: "t-2" }], opened);
  assert.equal(switched.expandedFingerprint, "t-2");
  const closed = reduce([{ type: "fingerprintToggled", taskId: "t-2" }], switched);
  assert.equal(closed.expandedFingerprint, null);
});

test("hints visibility toggles independently of the tab", () => {
  const shown = reduce([{ type: "hintsToggled" }]);
  assert.equal(shown.showHints, true);
  const hidden = reduce([{ type: "hintsToggled" }], shown);
  assert.equal(hidden.showHints, false);
  assert.equal(hidden.tab, "freshness"); // tab untouched
});

test("unknown actions return the same state", () => {
  const state = reduce([{ type: "tabChanged", tab: "deployment" }]);
  assert.equal(reduce([{ type: "mystery" }], state), state);
});
