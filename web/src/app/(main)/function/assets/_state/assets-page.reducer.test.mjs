import { assetsPageReducer, initialAssetsPageState } from "./assets-page.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const reduce = (actions, state = initialAssetsPageState) => actions.reduce(assetsPageReducer, state);

const ipTab = () =>
  reduce([
    { type: "tabChanged", tab: "ip" },
    { type: "queryChanged", query: "port=443" },
    { type: "pageChanged", page: 2 },
    { type: "selection/toggled", id: 1 },
  ]);

test("switching tabs resets query, page and selection", () => {
  const s = assetsPageReducer(ipTab(), { type: "tabChanged", tab: "app" });
  assert.deepEqual(s.filters, { tab: "app", query: "" });
  assert.equal(s.pagination.page, 0);
  assert.equal(s.selection.size, 0);
});

test("page and size accept values and updater functions", () => {
  const s = reduce([
    { type: "pageChanged", page: 3 },
    { type: "pageChanged", page: (p) => p + 1 },
  ]);
  assert.equal(s.pagination.page, 4);
  const sized = assetsPageReducer(s, { type: "pageSizeChanged", size: (n) => n * 2 });
  assert.deepEqual(sized.pagination, { page: 0, size: 100, firstPage: 0 });
  assert.equal(assetsPageReducer(sized, { type: "pageSizeChanged", size: 100 }), sized);
  assert.equal(assetsPageReducer(sized, { type: "pageChanged", page: (p) => p - 1 }), sized, "clamped to page 0");
});

test("toggling a page selects all rows, then deselects only that page", () => {
  const s = reduce([
    { type: "selection/toggled", id: 9 },
    { type: "selection/toggled", id: 1 },
    { type: "pageRowsToggled", ids: [1, 2] },
  ]);
  assert.deepEqual([...s.selection].sort(), [1, 2, 9]);
  const off = assetsPageReducer(s, { type: "pageRowsToggled", ids: [1, 2] });
  assert.deepEqual([...off.selection], [9]);
  assert.deepEqual([...s.selection].sort(), [1, 2, 9], "previous state not mutated");
});
