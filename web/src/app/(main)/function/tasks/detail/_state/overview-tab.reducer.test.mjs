import { initialOverviewTabState, overviewTabReducer } from "./overview-tab.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const reduce = (actions, state = initialOverviewTabState) => actions.reduce(overviewTabReducer, state);

const sampleCell = {
  surface: "https://api.example.com/v1/orders",
  risk_area: "idor_bola",
  actor: "user_a",
  state: "untested",
  updated_at: "2026-12-10T10:00:00Z",
};

test("opening a frontier waiver edits its reason and closing resets the editor", () => {
  const opened = reduce([
    { type: "frontierWaiveOpened", cell: sampleCell },
    { type: "frontierWaiveReasonChanged", reason: "deferred to next engagement" },
  ]);
  assert.equal(opened.frontierWaive.cell?.risk_area, "idor_bola");
  assert.equal(opened.frontierWaive.reason, "deferred to next engagement");

  const closed = reduce([{ type: "frontierWaiveClosed" }], opened);
  assert.equal(closed.frontierWaive.cell, null);
  assert.equal(closed.frontierWaive.reason, "");
});

test("scope form tracks optional port, clears it for non-port kinds, and resets on add", () => {
  const withPort = reduce([
    { type: "scopeFormChanged", patch: { kind: "subdomain", value: "api.example.com", port: "8443" } },
  ]);
  assert.deepEqual(withPort.scope.form, { kind: "subdomain", value: "api.example.com", port: "8443" });

  const switchedToCompany = reduce([{ type: "scopeFormChanged", patch: { kind: "company" } }], withPort);
  assert.equal(switchedToCompany.scope.form.port, "");

  const added = reduce([{ type: "scopeAdded" }], withPort);
  assert.deepEqual(added.scope.form, { kind: "subdomain", value: "", port: "" });
});
