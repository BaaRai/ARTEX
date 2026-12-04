import {
  mockDetectionCoverage,
  mockDetectionMatches,
  mockDetectionRules,
  mockDetectionSummary,
  mockStartDetection,
  mockStopDetection,
} from "./mock/detections.ts";
import assert from "node:assert/strict";
import test from "node:test";

// The mock serves the same numbers from the same state, as the server computes both from detection_rules.
test("mock summaries agree with the rules the mock serves", () => {
  for (let n = 1; n <= 20; n++) {
    const s = mockDetectionSummary(n);
    if (!s) continue;
    const rules = mockDetectionRules(n);
    if (rules.length === 0) continue; // the latest run has none (running or failed)
    assert.equal(rules.length, s.rules_total, `finding ${n}`);
    assert.equal(rules.filter((r) => r.validation === "validated").length, s.validated, `finding ${n}`);
    assert.equal(rules.filter((r) => r.validation === "telemetry_gap").length, s.telemetry_gap, `finding ${n}`);
  }
});

test("mock coverage is the sum of the per-finding summaries", () => {
  const nums = Array.from({ length: 20 }, (_, i) => i + 1);
  const c = mockDetectionCoverage(nums);
  let withDetection = 0;
  let validatedFindings = 0;
  let gapFindings = 0;
  let rules = 0;
  for (const n of nums) {
    const s = mockDetectionSummary(n);
    if (!s) continue;
    withDetection++;
    if (s.validated > 0) validatedFindings++;
    if (s.telemetry_gap > 0) gapFindings++;
    rules += s.rules_total;
  }
  assert.equal(c.findings_total, 20);
  assert.equal(c.with_detection, withDetection);
  assert.equal(c.with_validated, validatedFindings);
  assert.equal(c.telemetry_gaps, gapFindings);
  assert.equal(c.rules_total, rules);
});

test("every badge state is present in the mock data and the filters partition it", () => {
  assert.equal(mockDetectionSummary(1).validated > 0, true); // full coverage
  assert.equal(mockDetectionSummary(2).telemetry_gap > 0, true); // telemetry gap
  assert.equal(mockDetectionSummary(3).status, "running"); // running, and it stays so until stopped
  assert.equal(mockDetectionSummary(4).status, "failed"); // failed
  assert.equal(mockDetectionSummary(5), undefined); // none
  assert.equal(mockDetectionMatches(5, "none"), true);
  assert.equal(mockDetectionMatches(1, "none"), false);
  assert.equal(mockDetectionMatches(3, "running"), true);
  assert.equal(mockDetectionMatches(2, "gap"), true);
  assert.equal(mockDetectionMatches(1, "validated"), true);
  assert.equal(mockDetectionMatches(4, "failed"), true);
});

test("starting a run on a finding that has one active returns that run; stopping ends it", () => {
  const active = mockDetectionSummary(3);
  assert.equal(active.status, "running");
  const again = mockStartDetection(3, "");
  assert.equal(again.finding_id, 3);
  const fresh = mockStartDetection(6, "note");
  assert.equal(fresh.status, "pending");
  assert.equal(mockStartDetection(6, "other").id, fresh.id);
  assert.equal(mockStopDetection(fresh.id), true);
  assert.equal(mockStopDetection(fresh.id), false);
  assert.equal(mockDetectionSummary(6).status, "stopped");
});
