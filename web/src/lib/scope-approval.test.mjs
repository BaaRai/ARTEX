import { pendingScopeApprovals, scopeApprovalTarget } from "@/lib/scope-approval";

import assert from "node:assert/strict";
import test from "node:test";

function row(overrides) {
  return {
    id: 1,
    task_id: 7,
    kind: "keyword",
    source: "agent",
    approved_by_operator: false,
    ...overrides,
  };
}

test("approved rows are excluded", () => {
  const pending = pendingScopeApprovals(
    [
      row({ id: 1, value: "acme", approved_by_operator: true }),
      row({ id: 2, value: "globex", approved_by_operator: false }),
    ],
    "7",
  );
  assert.deepEqual(
    pending.map((p) => p.value),
    ["globex"],
  );
});

test("every kind maps to its approval target", () => {
  const cases = [
    [
      { kind: "company", company_id: 42 },
      { kind: "company", value: "42" },
    ],
    [
      { kind: "root_domain", domain: "example.com" },
      { kind: "root_domain", value: "example.com" },
    ],
    [
      { kind: "subdomain", domain: "api.example.com" },
      { kind: "subdomain", value: "api.example.com" },
    ],
    [
      { kind: "ip", net: "203.0.113.7" },
      { kind: "ip", value: "203.0.113.7" },
    ],
    [
      { kind: "cidr", net: "10.0.0.0/8" },
      { kind: "cidr", value: "10.0.0.0/8" },
    ],
    [
      { kind: "icp", value: "ICP-123" },
      { kind: "icp", value: "ICP-123" },
    ],
    [
      { kind: "keyword", value: "portal" },
      { kind: "keyword", value: "portal" },
    ],
  ];
  for (const [overrides, expected] of cases) {
    assert.deepEqual(scopeApprovalTarget(row(overrides)), expected);
  }
});

test("a company row without a positive id is skipped", () => {
  assert.equal(scopeApprovalTarget(row({ kind: "company" })), null);
  assert.equal(scopeApprovalTarget(row({ kind: "company", company_id: 0 })), null);
  assert.deepEqual(pendingScopeApprovals([row({ kind: "company" })], "7"), []);
});

test("rows with an empty value are skipped", () => {
  assert.equal(scopeApprovalTarget(row({ domain: "" })), null);
  assert.equal(scopeApprovalTarget(row({ kind: "ip" })), null);
  assert.deepEqual(pendingScopeApprovals([row({ value: "" }), row({ kind: "ip" })], "7"), []);
});

test("an inherited duplicate keeps the first row and is marked inherited", () => {
  const pending = pendingScopeApprovals(
    [
      row({ id: 1, task_id: 7, kind: "cidr", net: "10.0.0.0/8" }),
      row({ id: 2, task_id: 3, kind: "cidr", net: "10.0.0.0/8" }),
    ],
    "7",
  );
  assert.equal(pending.length, 1);
  assert.equal(pending[0].key, "cidr:10.0.0.0/8");
  assert.equal(pending[0].inherited, false);

  const inheritedOnly = pendingScopeApprovals([row({ task_id: 3, kind: "keyword", value: "vpn" })], "7");
  assert.equal(inheritedOnly[0].inherited, true);
});

test("an approved inherited row does not mask the same key in this task", () => {
  const pending = pendingScopeApprovals(
    [
      row({ task_id: 3, kind: "subdomain", domain: "a", approved_by_operator: true }),
      row({ task_id: 7, kind: "subdomain", domain: "a", approved_by_operator: false }),
    ],
    "7",
  );
  assert.deepEqual(
    pending.map((p) => ({ value: p.value, inherited: p.inherited })),
    [{ value: "a", inherited: false }],
  );
});

test("an approved expanded row still grants no egress and stays pending", () => {
  const pending = pendingScopeApprovals(
    [
      row({ task_id: 7, kind: "subdomain", domain: "a", approved_by_operator: true, expanded: true }),
      row({ task_id: 7, kind: "subdomain", domain: "a", approved_by_operator: false }),
    ],
    "7",
  );
  assert.deepEqual(
    pending.map((p) => p.value),
    ["a"],
  );
});

test("an approved row clears the same key from an inherited task", () => {
  assert.deepEqual(
    pendingScopeApprovals(
      [
        row({ task_id: 7, kind: "subdomain", domain: "a", approved_by_operator: true }),
        row({ task_id: 3, kind: "subdomain", domain: "a", approved_by_operator: false }),
      ],
      "7",
    ),
    [],
  );
});

test("expanded has no effect on the approval list", () => {
  const base = pendingScopeApprovals([row({ value: "vpn" })], "7");
  const expanded = pendingScopeApprovals([row({ value: "vpn", expanded: true })], "7");
  assert.deepEqual(expanded, base);
});

test("label prefers the kind's own field", () => {
  const labels = pendingScopeApprovals(
    [
      row({ id: 1, kind: "company", company_id: 9, company_name: "Acme", value: "acme manual" }),
      row({ id: 2, kind: "subdomain", domain: "api.example.com", value: "ignored" }),
      row({ id: 3, kind: "ip", net: "203.0.113.7" }),
      row({ id: 4, kind: "keyword", value: "portal" }),
      row({ id: 5, kind: "company", company_id: 10, company_name: "Globex" }),
    ],
    "7",
  );
  assert.deepEqual(
    labels.map((p) => p.label),
    ["acme manual", "api.example.com", "203.0.113.7", "portal", "Globex"],
  );
});
