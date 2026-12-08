import { pendingScopeApprovals, scopeApprovalTarget } from "@/lib/scope-approval";

import assert from "node:assert/strict";
import test from "node:test";

function row(overrides) {
  return {
    id: 1,
    task_id: 7,
    kind: "cidr",
    source: "agent",
    approved_by_operator: false,
    ...overrides,
  };
}

test("approved rows are excluded", () => {
  const pending = pendingScopeApprovals(
    [
      row({ id: 1, kind: "subdomain", domain: "acme.test", approved_by_operator: true }),
      row({ id: 2, kind: "subdomain", domain: "globex.test", approved_by_operator: false }),
    ],
    "7",
  );
  assert.deepEqual(
    pending.map((p) => p.value),
    ["globex.test"],
  );
});

test("only kinds that can open egress map to an approval target", () => {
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
    [{ kind: "icp", value: "ICP-123" }, null],
    [{ kind: "keyword", value: "portal" }, null],
  ];
  for (const [overrides, expected] of cases) {
    assert.deepEqual(scopeApprovalTarget(row(overrides)), expected);
  }
});

test("an ip row is approved by its bare address, as the API returns its net with a prefix length", () => {
  assert.deepEqual(scopeApprovalTarget(row({ kind: "ip", net: "192.0.2.9/32" })), { kind: "ip", value: "192.0.2.9" });
  assert.deepEqual(scopeApprovalTarget(row({ kind: "ip", net: "2001:db8::1/128" })), {
    kind: "ip",
    value: "2001:db8::1",
  });
  assert.deepEqual(scopeApprovalTarget(row({ kind: "cidr", net: "192.0.2.0/24" })), {
    kind: "cidr",
    value: "192.0.2.0/24",
  });
});

test("an approved ip row of this task clears the same pending ip row", () => {
  assert.deepEqual(
    pendingScopeApprovals(
      [
        row({ id: 1, task_id: 7, kind: "ip", net: "192.0.2.9/32", approved_by_operator: true }),
        row({ id: 2, task_id: 3, kind: "ip", net: "192.0.2.9/32" }),
      ],
      "7",
    ),
    [],
  );
  const pending = pendingScopeApprovals([row({ kind: "ip", net: "192.0.2.9/32" })], "7");
  assert.deepEqual(
    pending.map((p) => ({ key: p.key, value: p.value, label: p.label })),
    [{ key: "ip:192.0.2.9", value: "192.0.2.9", label: "192.0.2.9/32" }],
  );
});

test("a company row without a positive id is skipped", () => {
  assert.equal(scopeApprovalTarget(row({ kind: "company" })), null);
  assert.equal(scopeApprovalTarget(row({ kind: "company", company_id: 0 })), null);
  assert.deepEqual(pendingScopeApprovals([row({ kind: "company" })], "7"), []);
});

test("rows with an empty value are skipped", () => {
  assert.equal(scopeApprovalTarget(row({ kind: "root_domain", domain: "" })), null);
  assert.equal(scopeApprovalTarget(row({ kind: "ip", net: "" })), null);
  assert.deepEqual(
    pendingScopeApprovals([row({ kind: "root_domain", domain: "" }), row({ kind: "ip", net: "" })], "7"),
    [],
  );
});

test("icp and keyword rows never become pending approvals", () => {
  assert.deepEqual(
    pendingScopeApprovals([row({ kind: "icp", value: "ICP-123" }), row({ kind: "keyword", value: "portal" })], "7"),
    [],
  );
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

  const inheritedOnly = pendingScopeApprovals([row({ task_id: 3, kind: "subdomain", domain: "vpn.test" })], "7");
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

test("an approved own row clears the same key from an inherited task", () => {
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
  const base = pendingScopeApprovals([row({ kind: "ip", net: "203.0.113.7" })], "7");
  const expanded = pendingScopeApprovals([row({ kind: "ip", net: "203.0.113.7", expanded: true })], "7");
  assert.deepEqual(expanded, base);
});

test("label prefers the kind's own field", () => {
  const labels = pendingScopeApprovals(
    [
      row({ id: 1, kind: "company", company_id: 9, company_name: "Acme", value: "acme manual" }),
      row({ id: 2, kind: "subdomain", domain: "api.example.com", value: "ignored" }),
      row({ id: 3, kind: "ip", net: "203.0.113.7" }),
      row({ id: 4, kind: "cidr", net: "10.0.0.0/8" }),
      row({ id: 5, kind: "company", company_id: 10, company_name: "Globex" }),
    ],
    "7",
  );
  assert.deepEqual(
    labels.map((p) => p.label),
    ["acme manual", "api.example.com", "203.0.113.7", "10.0.0.0/8", "Globex"],
  );
});
