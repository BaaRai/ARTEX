import { bountyAutomationStatus, bountyCredentialsStatus } from "./data.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("bounty demo status uses an inert, typed queue fixture", async () => {
  assert.equal(bountyAutomationStatus.enabled, false);
  assert.equal(bountyAutomationStatus.active_tasks, 0);
  assert.equal(bountyAutomationStatus.reserved_tasks, 0);
  assert.equal(bountyAutomationStatus.max_active_tasks, 3);
  assert.ok(Array.isArray(bountyAutomationStatus.queue));
  assert.ok(bountyAutomationStatus.queue.length > 0);
  assert.ok(bountyAutomationStatus.queue.every((candidate) => candidate.target === undefined));
  assert.ok(bountyAutomationStatus.queue.every((candidate) => ["needs_review", "skipped"].includes(candidate.status)));
});

test("bounty demo credentials stay unconfigured and discovery is inert", async () => {
  assert.deepEqual(bountyCredentialsStatus, {
    hackerone_configured: false,
    bugcrowd_configured: false,
  });
});
