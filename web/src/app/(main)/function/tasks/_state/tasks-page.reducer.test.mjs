import { initTasksPageState, tasksPageReducer } from "./tasks-page.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const initial = initTasksPageState(1000);
const reduce = (actions, state = initial) => actions.reduce(tasksPageReducer, state);

test("hydration applies only the saved filters it is given and marks hydrated", () => {
  const s = reduce([{ type: "filtersHydrated", status: "running" }]);
  assert.deepEqual(s.filters, { query: "", status: "running", category: "all", hydrated: true });
  const none = reduce([{ type: "filtersHydrated" }]);
  assert.deepEqual(none.filters, { query: "", status: "all", category: "all", hydrated: true });
});
