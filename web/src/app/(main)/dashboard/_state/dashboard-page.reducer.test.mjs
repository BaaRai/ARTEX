import { dashboardPageReducer, initialDashboardPageState } from "./dashboard-page.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("tokenViewChanged updates only the given token view fields", () => {
  const s = dashboardPageReducer(initialDashboardPageState, { type: "tokenViewChanged", patch: { days: 90 } });
  assert.deepEqual(s.tokenView, { version: "old", tab: "all", days: 90 });
  const tab = dashboardPageReducer(s, { type: "tokenViewChanged", patch: { tab: null, version: "new" } });
  assert.deepEqual(tab.tokenView, { version: "new", tab: null, days: 90 });
});

test("an unchanged token view keeps the same state", () => {
  const s = dashboardPageReducer(initialDashboardPageState, { type: "tokenViewChanged", patch: { days: 30 } });
  assert.equal(s, initialDashboardPageState);
});
