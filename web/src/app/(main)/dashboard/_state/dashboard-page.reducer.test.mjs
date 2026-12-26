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

test("a profile refresh keeps the selected ID across renames and falls back to All when it disappears", () => {
  const refresh = (state, profiles) => dashboardPageReducer(state, { type: "profilesLoaded", profiles });
  const profile = { id: "2", name: "Beta" };
  const selected = dashboardPageReducer(refresh(initialDashboardPageState, [profile]), {
    type: "tokenViewChanged",
    patch: { tab: 2, version: "new", days: 7 },
  });
  const renamed = refresh(selected, [{ ...profile, name: "Renamed" }]);
  assert.equal(renamed.tokenView, selected.tokenView);
  const defaultBucket = dashboardPageReducer(selected, { type: "tokenViewChanged", patch: { tab: null } });
  assert.equal(refresh(defaultBucket, []).tokenView.tab, null);

  for (const profiles of [[], [{ id: "3", name: "Renamed" }]]) {
    const next = refresh(renamed, profiles);
    assert.deepEqual(next.tokenView, { tab: "all", version: "new", days: 7 });
    assert.equal(refresh(next, [profile]).tokenView.tab, "all");
  }
});
