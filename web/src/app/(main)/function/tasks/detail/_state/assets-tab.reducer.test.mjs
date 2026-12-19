import { assetsTabReducer, initialAssetsTabState } from "./assets-tab.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const reduce = (actions, state = initialAssetsTabState) => actions.reduce(assetsTabReducer, state);

test("tab change returns to the first page and clears the search", () => {
  const s = reduce([
    { type: "queryChanged", query: "host=x" },
    { type: "queryDebounced" },
    { type: "pagination/pageChanged", page: 3 },
    { type: "tabChanged", tab: "ip" },
  ]);
  assert.equal(s.filters.query, "");
  assert.equal(s.filters.dsl, "");
  assert.equal(s.pagination.page, 0);
});
