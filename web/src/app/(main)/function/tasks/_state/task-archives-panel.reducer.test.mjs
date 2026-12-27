import { initialTaskArchivesPanelState as initial, taskArchivesPanelReducer } from "./task-archives-panel.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const reduce = (actions, state = initial) => actions.reduce(taskArchivesPanelReducer, state);

test("pruning keeps only selections that are still in the response", () => {
  const s = reduce([
    { type: "archiveSelectionToggled", id: 1, checked: true },
    { type: "archiveSelectionToggled", id: 2, checked: true },
    { type: "selection/pruned", keep: [2, 3] },
  ]);
  assert.deepEqual([...s.selected], [2]);
  assert.equal(taskArchivesPanelReducer(s, { type: "selection/pruned", keep: [2] }), s);
});

test("a filter change returns to the first page; an unchanged filter keeps the state", () => {
  const paged = reduce([{ type: "pagination/pageChanged", page: 3 }]);
  const searched = reduce([{ type: "queryChanged", query: "acme" }], paged);
  assert.equal(searched.filters.query, "acme");
  assert.equal(searched.pagination.page, initial.pagination.page);
  assert.equal(reduce([{ type: "queryChanged", query: "acme" }], searched), searched);
  const filtered = reduce([{ type: "stateFilterChanged", state: "ready" }], paged);
  assert.equal(filtered.filters.state, "ready");
  assert.equal(filtered.pagination.page, initial.pagination.page);
  assert.equal(reduce([{ type: "stateFilterChanged", state: "ready" }], filtered), filtered);
});

test("an open archive overview survives list and pagination changes", () => {
  const s = reduce([
    { type: "overviewOpened", id: 2, taskID: 42 },
    { type: "selection/pruned", keep: [3, 1] },
    { type: "queryChanged", query: "different task" },
    { type: "pagination/pageChanged", page: 2 },
  ]);
  assert.deepEqual(s.overview, { id: 2, taskID: 42 });
  assert.equal(reduce([{ type: "overviewClosed" }], s).overview, null);
});
