import { hoursFromMinutes, minutesFromHours, quietMinutesForSave } from "./stagnation-form.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("a stored minute threshold renders as hours, and zero renders empty", () => {
  assert.equal(hoursFromMinutes(0), "");
  assert.equal(hoursFromMinutes(undefined), "");
  assert.equal(hoursFromMinutes(90), "1.5");
  assert.equal(hoursFromMinutes(600), "10");
});

test("hours are turned into whole minutes, and junk or negatives mean off", () => {
  assert.equal(minutesFromHours("1.5"), 90);
  assert.equal(minutesFromHours(""), 0);
  assert.equal(minutesFromHours("abc"), 0);
  assert.equal(minutesFromHours("-2"), 0);
});

test("saving an untouched field keeps the stored minutes exactly", () => {
  // 100 minutes renders as 1.7 hours; converting that back would store 102.
  assert.equal(hoursFromMinutes(100), "1.7");
  assert.equal(quietMinutesForSave(100, "1.7"), 100);
  assert.equal(quietMinutesForSave(90, "1.5"), 90);
});

test("an edited field is converted, and clearing it turns the threshold off", () => {
  assert.equal(quietMinutesForSave(100, "2"), 120);
  assert.equal(quietMinutesForSave(100, ""), 0);
  assert.equal(quietMinutesForSave(0, "1.5"), 90);
});
