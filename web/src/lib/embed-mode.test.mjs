import { isEmbeddedQuery, isEmbeddedTaskPath, isEmbedValue } from "./embed-mode.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("embed value accepts only the explicit truthy spellings", () => {
  assert.equal(isEmbedValue("1"), true);
  assert.equal(isEmbedValue("true"), true);
  assert.equal(isEmbedValue("0"), false);
  assert.equal(isEmbedValue("false"), false);
  assert.equal(isEmbedValue(""), false);
  assert.equal(isEmbedValue(null), false);
  assert.equal(isEmbedValue("yes"), false);
});

test("embedded query only through the embed search parameter", () => {
  assert.equal(isEmbeddedQuery("?embed=1&tab=findings"), true);
  assert.equal(isEmbeddedQuery("?tab=findings&embed=true"), true);
  assert.equal(isEmbeddedQuery("?embed=0"), false);
  assert.equal(isEmbeddedQuery("?embedded=1"), false);
  assert.equal(isEmbeddedQuery(""), false);
});

test("embed switch is scoped to the task detail route", () => {
  assert.equal(isEmbeddedTaskPath("/function/tasks/detail"), true);
  assert.equal(isEmbeddedTaskPath("/function/tasks/detail/"), true);
  assert.equal(isEmbeddedTaskPath("/function/tasks"), false);
  assert.equal(isEmbeddedTaskPath("/function/tasks/detail-two"), false);
  assert.equal(isEmbeddedTaskPath("/"), false);
});
