import { mockHandle } from "@/lib/mock/handler.ts";

import assert from "node:assert/strict";
import test from "node:test";

const task = "t-acme-web";

test("mock reassessment GET starts empty and returns a valid ReassessmentPlan", async () => {
  const plan = await mockHandle("GET", `/tasks/${task}/reassessment`);
  assert.equal(plan.task_id, 1);
  assert.deepEqual(plan.items, []);
});

test("mock reassessment rejects an invalid limit without replacing the plan", async () => {
  for (const limit of [0.5, 51, -1, "abc"]) {
    await assert.rejects(
      mockHandle("POST", `/tasks/${task}/reassessment`, JSON.stringify({ limit })),
      /limit must be between 1 and 50/,
    );
  }
  const afterReject = await mockHandle("GET", `/tasks/${task}/reassessment`);
  assert.equal(afterReject.requested_at, undefined);
  assert.deepEqual(afterReject.items, []);
});

test("mock reassessment retains omitted new assets across bounded passes", async () => {
  const first = await mockHandle(
    "POST",
    `/tasks/${task}/reassessment`,
    JSON.stringify({ reason: "first bounded pass", limit: 1 }),
  );
  assert.equal(first.items.length, 1);
  assert.ok(first.candidates > 1);
  assert.equal(first.omitted, first.candidates - 1);
  assert.ok(first.omitted_new_asset_ids.length > 0);
  assert.ok(!first.omitted_new_asset_ids.includes(first.items[0].asset_id));

  // The default next pass advances the baseline past every fixture, yet the new
  // assets omitted from the first pass stay new and become selectable.
  const second = await mockHandle("POST", `/tasks/${task}/reassessment`, JSON.stringify({ reason: "second pass" }));
  assert.equal(second.items.length <= 20, true);
  const selectedIDs = new Set(second.items.map((item) => item.asset_id));
  for (const id of first.omitted_new_asset_ids) {
    assert.ok(selectedIDs.has(id), `omitted new asset #${id} was not selected in the next pass`);
  }
  // IP-backed services are eligible and surface with their host:port label.
  const service = second.items.find((item) => item.asset_id === 10);
  assert.equal(service?.surface, "203.0.113.10:443");
});

test("mock reassessment POST persists a plan that a later GET returns", async () => {
  const posted = await mockHandle("POST", `/tasks/${task}/reassessment`, JSON.stringify({ reason: "token refresh" }));
  assert.equal(posted.task_id, 1);
  assert.equal(posted.reason, "token refresh");
  assert.equal(posted.mode, "goal");
  assert.ok(Date.parse(posted.requested_at) > 0);
  assert.equal(posted.items.length, posted.candidates - posted.omitted);
  assert.ok(posted.items.length > 0);
  assert.ok(posted.items.length <= 20);

  const polled = await mockHandle("GET", `/tasks/${task}/reassessment`);
  assert.deepEqual(polled, posted);

  const limited = await mockHandle(
    "POST",
    `/tasks/${task}/reassessment`,
    JSON.stringify({ reason: "focused", limit: 2 }),
  );
  assert.equal(limited.reason, "focused");
  assert.equal(limited.items.length, 2);
  assert.equal(limited.omitted, limited.candidates - 2);
  const afterLimit = await mockHandle("GET", `/tasks/${task}/reassessment`);
  assert.deepEqual(afterLimit, limited);
});

test("mock reassessment defaults the reason to operator", async () => {
  const defaulted = await mockHandle("POST", `/tasks/${task}/reassessment`, JSON.stringify({}));
  assert.equal(defaulted.reason, "operator");
  assert.equal(defaulted.items.length <= 20, true);
});

test("mock reassessment is tracked per task and is unknown for a missing task", async () => {
  const other = "t-acme-api";
  const otherPlan = await mockHandle("GET", `/tasks/${other}/reassessment`);
  assert.deepEqual(otherPlan.items, []);
  assert.notEqual(otherPlan.task_id, 1);

  const posted = await mockHandle("POST", `/tasks/${other}/reassessment`, JSON.stringify({ reason: "api pass" }));
  const mainPlan = await mockHandle("GET", `/tasks/${task}/reassessment`);
  assert.notEqual(mainPlan.reason, "api pass");
  assert.equal((await mockHandle("GET", `/tasks/${other}/reassessment`)).reason, posted.reason);

  await assert.rejects(mockHandle("POST", "/tasks/missing/reassessment", JSON.stringify({})), /task not found/);
});

test("mock reassessment plans belong to numeric task IDs, not reused route IDs", async () => {
  const created = await mockHandle(
    "POST",
    "/tasks",
    JSON.stringify({ description: "reassess archive fixture", goal: "x" }),
  );
  assert.equal(created.id, "t-new-1");
  const plan = await mockHandle(
    "POST",
    `/tasks/${created.id}/reassessment`,
    JSON.stringify({ reason: "before archive" }),
  );
  assert.equal(plan.reason, "before archive");

  // Archiving removes the live task and releases the t-new-1 route ID. A new
  // task allocated the same route ID must start with an empty plan.
  await mockHandle("POST", `/tasks/${created.id}/control`, JSON.stringify({ action: "pause" }));
  await mockHandle("POST", `/tasks/${created.id}/archive`, JSON.stringify({}));
  await new Promise((resolve) => setTimeout(resolve, 650));
  const recreated = await mockHandle("POST", "/tasks", JSON.stringify({ description: "replacement", goal: "x" }));
  assert.equal(recreated.id, "t-new-1");
  const freshPlan = await mockHandle("GET", `/tasks/${recreated.id}/reassessment`);
  assert.deepEqual(freshPlan.items, []);
  assert.equal(freshPlan.reason, undefined);
  assert.notEqual(freshPlan.task_id, plan.task_id);
  await mockHandle("DELETE", `/tasks/${recreated.id}`, JSON.stringify({}));
});
