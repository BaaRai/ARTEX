import { formatBacklog } from "./stat-tile.tsx";
import assert from "node:assert/strict";
import test from "node:test";

test("formatBacklog picks seconds, minutes or hours by magnitude", () => {
  assert.equal(formatBacklog(42_000), "42s");
  assert.equal(formatBacklog(5 * 60_000), "5min");
  assert.equal(formatBacklog(90 * 60_000), "1.5h");
});
