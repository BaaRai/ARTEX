import { initialOASMWorkbenchState, oasmWorkbenchReducer } from "./oasm-workbench.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const reduce = (actions, state = initialOASMWorkbenchState) => actions.reduce(oasmWorkbenchReducer, state);
const rows = [
  { id: "a", name: "A", detail: "1" },
  { id: "b", name: "B", detail: "2" },
];

test("cursor paging goes forward by the served token and back by the tokens already seen", () => {
  const third = reduce([
    { type: "listLoaded", rows, next: "c1" },
    { type: "nextPage" },
    { type: "listLoaded", rows, next: "c2" },
    { type: "nextPage" },
  ]);
  assert.deepEqual(third.pages, ["", "c1", "c2"]);
  // The next token is unknown until the page arrives: a second click cannot skip a page.
  assert.equal(oasmWorkbenchReducer(third, { type: "nextPage" }), third);
  assert.deepEqual(reduce([{ type: "previousPage" }], third).pages, ["", "c1"]);
  assert.deepEqual(reduce([{ type: "previousPage" }]).pages, [""]);
});

test("a search applies on submit and starts from the first page", () => {
  const paged = reduce([{ type: "listLoaded", rows, next: "c1" }, { type: "nextPage" }]);
  const typed = oasmWorkbenchReducer(paged, { type: "draftChanged", draft: " shop " });
  assert.equal(typed.search, "");
  const submitted = oasmWorkbenchReducer(typed, { type: "searchSubmitted" });
  assert.equal(submitted.search, "shop");
  // The same search on page 1 loads nothing, so it must keep the next page reachable.
  const loaded = oasmWorkbenchReducer(submitted, { type: "listLoaded", rows, next: "c9" });
  assert.equal(oasmWorkbenchReducer(loaded, { type: "searchSubmitted" }).next, "c9");
  assert.deepEqual(submitted.pages, [""]);
});

test("switching the dimension or reloading drops the selection", () => {
  const all = reduce([{ type: "listLoaded", rows, next: "" }, { type: "allRowsToggled" }]);
  assert.deepEqual([...all.selection], ["a", "b"]);
  assert.equal(oasmWorkbenchReducer(all, { type: "allRowsToggled" }).selection.size, 0);
  assert.equal(oasmWorkbenchReducer(all, { type: "listLoadStarted" }).selection.size, 0);
  const targets = oasmWorkbenchReducer(all, { type: "dimensionChanged", dimension: "target" });
  assert.equal(targets.selection.size, 0);
  assert.equal(targets.rows.length, 0);
});

test("no company is created unless asked for", () => {
  assert.equal(initialOASMWorkbenchState.createCompany, false);
});
