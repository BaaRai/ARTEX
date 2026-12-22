import { parseIDs } from "./channel-fields.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("parseIDs reads ids separated by commas or whitespace", () => {
  assert.deepEqual(parseIDs("1, 2 3\n4"), [1, 2, 3, 4]);
});

test("parseIDs refuses a list that holds anything but ids", () => {
  assert.equal(parseIDs("12;13"), null);
  assert.equal(parseIDs("#12"), null);
  assert.equal(parseIDs("12, abc"), null);
});
