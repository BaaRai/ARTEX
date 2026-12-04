import {
  activeDetectionFingerprint,
  detectionBadge,
  hitsLabel,
  isNativeVariant,
  nestRules,
  parseDetectionFilter,
} from "./finding-detections.ts";
import assert from "node:assert/strict";
import test from "node:test";

const sum = (over) => ({ status: "completed", outcome: "", rules_total: 0, validated: 0, telemetry_gap: 0, ...over });

test("detectionBadge covers every state of the latest run", () => {
  assert.equal(detectionBadge(undefined).state, "none");
  assert.equal(detectionBadge(null).label, "None");
  assert.equal(detectionBadge(sum({ status: "pending" })).state, "running");
  assert.equal(detectionBadge(sum({ status: "running" })).label, "Running");
  assert.equal(detectionBadge(sum({ status: "failed" })).state, "failed");
  assert.equal(detectionBadge(sum({ status: "stopped" })).label, "Stopped");
  assert.equal(detectionBadge(sum({ validated: 3, rules_total: 4, outcome: "partial" })).label, "3 validated");
  assert.equal(detectionBadge(sum({ telemetry_gap: 1, rules_total: 1 })).state, "telemetry_gap");
  assert.equal(detectionBadge(sum({ outcome: "telemetry_gap", rules_total: 2 })).state, "telemetry_gap");
  assert.equal(detectionBadge(sum({ outcome: "no_rules" })).state, "no_rules");
  assert.equal(detectionBadge(sum({ rules_total: 2, outcome: "unvalidated" })).state, "unvalidated");
});

test("a running run is never reported as validated even with rules of an earlier summary", () => {
  assert.equal(detectionBadge(sum({ status: "running", validated: 2, rules_total: 2 })).state, "running");
});

test("nestRules nests variants under their parent and keeps orphans at the top level", () => {
  const rules = [
    { id: 1, parent_id: null },
    { id: 2, parent_id: 1 },
    { id: 3, parent_id: null },
    { id: 4, parent_id: 99 }, // parent missing: must not disappear
    { id: 5, parent_id: 5 }, // own parent: must not disappear
  ];
  const nodes = nestRules(rules);
  assert.deepEqual(
    nodes.map((n) => [n.rule.id, n.children.map((c) => c.id)]),
    [
      [1, [2]],
      [3, []],
      [4, []],
      [5, []],
    ],
  );
  const shown = nodes.flatMap((n) => [n.rule.id, ...n.children.map((c) => c.id)]).sort();
  assert.deepEqual(shown, [1, 2, 3, 4, 5]);
});

test("parseDetectionFilter falls back to all for anything unknown", () => {
  assert.equal(parseDetectionFilter("gap"), "gap");
  assert.equal(parseDetectionFilter("nonsense"), "all");
  assert.equal(parseDetectionFilter(undefined), "all");
});

test("activeDetectionFingerprint is order independent and changes with the status", () => {
  const a = activeDetectionFingerprint([
    { id: 2, status: "running" },
    { id: 1, status: "pending" },
  ]);
  const b = activeDetectionFingerprint([
    { id: 1, status: "pending" },
    { id: 2, status: "running" },
  ]);
  assert.equal(a, b);
  assert.notEqual(
    a,
    activeDetectionFingerprint([
      { id: 1, status: "running" },
      { id: 2, status: "running" },
    ]),
  );
  assert.equal(activeDetectionFingerprint([]), "");
});

test("hitsLabel shows n/a for a window that was not queried", () => {
  assert.equal(hitsLabel(3, 0), "attack 3 / baseline 0");
  assert.equal(hitsLabel(null, undefined), "attack n/a / baseline n/a");
});

test("isNativeVariant marks a non-Sigma rule under a parent, and nothing else", () => {
  assert.equal(isNativeVariant({ parent_id: 1, format: "waf_imperva" }), true);
  assert.equal(isNativeVariant({ parent_id: 1, format: "kql" }), true);
  assert.equal(isNativeVariant({ parent_id: null, format: "sigma" }), false);
  assert.equal(isNativeVariant({ parent_id: null, format: "suricata" }), false); // an orphan is not nested, not a variant of anything
  assert.equal(isNativeVariant({ parent_id: 1, format: "sigma" }), false);
});
