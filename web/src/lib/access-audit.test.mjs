import { accessAuditQuery, nextAccessAuditQuery } from "./access-audit.ts";
import assert from "node:assert/strict";
import test from "node:test";

const filters = {
  from: "2026-11-01T00:00:00+08:00",
  to: "2026-11-02T00:00:00+08:00",
  url: "https://example.test/a%_?target=a&token=fixture#fragment",
  host: "example.test",
  task: "81",
  source: "all",
};

test("search serializes local dates to UTC and preserves literal filters for API redaction", () => {
  const query = new URLSearchParams(accessAuditQuery(filters));
  assert.equal(query.get("from"), "2026-10-31T16:00:00.000Z");
  assert.equal(query.get("to"), "2026-11-01T16:00:00.000Z");
  assert.equal(query.get("url"), filters.url);
  assert.equal(query.get("host"), filters.host);
  assert.equal(query.get("task"), "81");
  assert.equal(query.get("source"), "");
  assert.equal(query.get("token"), null);
  assert.equal(query.get("limit"), "100");
});

test("invalid, reversed, empty and overlong intervals cannot issue a search", () => {
  for (const to of ["", "not-a-date", filters.from, "2026-10-31T00:00:00+08:00", "2026-12-02T00:00:01+08:00"]) {
    assert.equal(accessAuditQuery({ ...filters, to }), null);
  }
  assert.equal(accessAuditQuery({ ...filters, from: "" }), null);
  assert.notEqual(accessAuditQuery({ ...filters, to: "2026-12-02T00:00:00+08:00" }), null);
});

test("cursor navigation freezes time bounds and filters and replaces the previous cursor", () => {
  const original = accessAuditQuery({ ...filters, source: "native_http" });
  const next = nextAccessAuditQuery(nextAccessAuditQuery(original, 120), 20);
  const params = new URLSearchParams(next);
  assert.deepEqual(params.getAll("before"), ["20"]);
  params.delete("before");
  assert.equal(params.toString(), original);
});
