import { approvalRecordsReducer, initialApprovalRecordsState } from "./approval-records.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const reduce = (actions, state = initialApprovalRecordsState) => actions.reduce(approvalRecordsReducer, state);

test("filterChanged returns to page 1", () => {
  const s = reduce([
    { type: "pagination/pageChanged", page: 2 },
    { type: "filterChanged", filter: { status: "denied" } },
  ]);
  assert.deepEqual(s.filter, { status: "denied" });
  assert.equal(s.pagination.page, 1);
});

test("batchDecided keeps only failed ids selected and lists their errors", () => {
  const s = reduce([
    { type: "selection/toggled", id: 1 },
    { type: "selection/toggled", id: 2 },
    { type: "batchChanged", patch: { decision: "denied" } },
    { type: "batchDecided", failed: [{ id: 2, error: "nope" }] },
  ]);
  assert.deepEqual([...s.selection], [2]);
  assert.deepEqual(s.batch.errors, [{ id: 2, error: "nope" }]);
  assert.equal(s.batch.decision, "denied");
  assert.equal(s.revision, 1);
});

test("filterChanged accepts the turbo actor filter", () => {
  const s = reduce([{ type: "filterChanged", filter: { decided_by: "turbo" } }]);
  assert.deepEqual(s.filter, { decided_by: "turbo" });
  assert.equal(s.pagination.page, 1);
});
