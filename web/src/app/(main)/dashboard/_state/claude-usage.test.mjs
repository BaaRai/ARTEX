import { claudeUsageRows, lastObserved } from "./claude-usage.ts";
import assert from "node:assert/strict";
import test from "node:test";

const reading = (window, extra = {}) => ({
  window,
  utilization: null,
  resets_at: null,
  reset: false,
  using_overage: false,
  observed_at: "2026-12-08T10:00:00Z",
  ...extra,
});

test("five_hour and seven_day are always listed, without data until reported", () => {
  const rows = claudeUsageRows([], 0.9);
  assert.deepEqual(
    rows.map((r) => [r.window, r.noData, r.pct]),
    [
      ["five_hour", true, null],
      ["seven_day", true, null],
    ],
  );
});

test("other windows appear once reported, in panel order", () => {
  const rows = claudeUsageRows(
    [reading("seven_day_sonnet", { utilization: 0.2 }), reading("five_hour", { utilization: 0.5 }), reading("zeta")],
    0.9,
  );
  assert.deepEqual(
    rows.map((r) => r.window),
    ["five_hour", "seven_day", "seven_day_sonnet", "zeta"],
  );
  assert.equal(rows[0].pct, 50);
  assert.equal(rows[1].noData, true);
});

test("rows at or past the stop threshold, or refused, are high", () => {
  const rows = claudeUsageRows(
    [
      reading("five_hour", { utilization: 0.9, resets_at: "2026-12-08T12:00:00Z" }),
      reading("seven_day", { utilization: 0.89 }),
      reading("seven_day_opus", { status: "rejected" }),
    ],
    0.9,
  );
  assert.deepEqual(
    rows.map((r) => r.high),
    [true, false, true],
  );
  assert.equal(rows[0].resetsAt, "2026-12-08T12:00:00Z");
});

test("a reset window shows no figure and is not high", () => {
  const [five] = claudeUsageRows([reading("five_hour", { reset: true, using_overage: true })], 0.9);
  assert.equal(five.reset, true);
  assert.equal(five.pct, null);
  assert.equal(five.high, false);
  assert.equal(five.usingOverage, false);
  assert.equal(five.noData, false);
});

test("lastObserved picks the newest reading", () => {
  assert.equal(lastObserved([]), null);
  assert.equal(
    lastObserved([
      reading("five_hour", { observed_at: "2026-12-08T10:00:00Z" }),
      reading("seven_day", { observed_at: "2026-12-08T11:30:00Z" }),
    ]),
    "2026-12-08T11:30:00Z",
  );
});
