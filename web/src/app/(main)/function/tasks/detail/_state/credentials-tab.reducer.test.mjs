import { credentialsTabReducer, initialCredentialsTabState } from "./credentials-tab.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("an unchanged poll keeps the same state; a changed one or a recovery does not", () => {
  const items = [{ id: 1, domain: "a.example", username: "u" }];
  const s = credentialsTabReducer(initialCredentialsTabState, { type: "listLoaded", items });
  assert.equal(credentialsTabReducer(s, { type: "listLoaded", items: structuredClone(items) }), s);
  assert.equal(credentialsTabReducer(s, { type: "listLoaded", items: [] }).items.length, 0);
  const failed = credentialsTabReducer(s, { type: "failed", error: "offline" });
  assert.equal(credentialsTabReducer(failed, { type: "listLoaded", items }).error, "");
});
