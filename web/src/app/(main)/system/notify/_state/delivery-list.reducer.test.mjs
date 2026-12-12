import { deliveryListReducer, initialDeliveryListState, PAGE_SIZE } from "./delivery-list.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const reduce = (actions, state = initialDeliveryListState) => actions.reduce(deliveryListReducer, state);

test("a filter change returns to page 1, even when the value is picked again", () => {
  const onPage3 = reduce([{ type: "pagination/pageChanged", page: 3 }]);
  const changed = reduce([{ type: "filtersChanged", patch: { state: "failed" } }], onPage3);
  assert.equal(changed.filters.state, "failed");
  assert.equal(changed.pagination.page, 1);
  const repicked = reduce(
    [
      { type: "pagination/pageChanged", page: 2 },
      { type: "filtersChanged", patch: { state: "failed" } },
    ],
    changed,
  );
  assert.equal(repicked.pagination.page, 1);
  assert.equal(repicked.filters, changed.filters);
});

test("picking the current filter on page 1 keeps the same state", () => {
  const s = reduce([{ type: "filtersChanged", patch: { channelID: 7 } }]);
  assert.equal(reduce([{ type: "filtersChanged", patch: { channelID: 7 } }], s), s);
});

const loaded = (state, items, total = items.length) => ({
  type: "pageLoaded",
  requestId: state.requestId,
  items,
  total,
});
const failed = (state) => ({ type: "pageFailed", requestId: state.requestId, error: "offline" });

test("a stale completion cannot stop loading, overwrite newer rows or report an error", () => {
  const first = initialDeliveryListState;
  const pending = reduce([{ type: "filtersChanged", patch: { state: "failed" } }], first);
  const stale = [loaded(first, [{ id: 1 }]), failed(first)];
  assert.equal(reduce(stale, pending), pending);
  assert.equal(pending.loading, true);
  const current = reduce([loaded(pending, [{ id: 2 }])], pending);
  assert.equal(reduce(stale, current), current);
  assert.equal(current.loading, false);
  assert.equal(current.error, null);
  assert.deepEqual(current.items, [{ id: 2 }]);
});

test("refresh uses the current filter and a failed filter change never presents old results", () => {
  const original = reduce([loaded(initialDeliveryListState, [{ id: 1 }])]);
  const filtered = reduce([{ type: "filtersChanged", patch: { channelID: 7 } }], original);
  const refreshed = reduce([{ type: "refreshRequested" }], filtered);
  assert.equal(refreshed.filters.channelID, 7);
  assert.equal(reduce([loaded(filtered, [{ id: 2 }])], refreshed), refreshed);
  const error = reduce([failed(refreshed)], refreshed);
  assert.equal(error.loading, false);
  assert.equal(error.error, "offline");
  assert.equal(error.total, 0);
  assert.deepEqual(error.items, []);
  assert.equal(reduce([{ type: "refreshRequested" }], error).error, null);
});

test("when the last page disappears, request the new last page once", () => {
  const onSecond = reduce([
    loaded(initialDeliveryListState, [{ id: 1 }], PAGE_SIZE + 1),
    { type: "pageStepped", delta: 1 },
  ]);
  const shrinking = reduce([loaded(onSecond, [], PAGE_SIZE)], onSecond);
  assert.equal(shrinking.pagination.page, 1);
  assert.equal(shrinking.loading, true);
  assert.notEqual(shrinking.requestId, onSecond.requestId);
  const current = reduce([loaded(shrinking, [{ id: 1 }], PAGE_SIZE)], shrinking);
  assert.equal(current.loading, false);
  assert.equal(current.total, PAGE_SIZE);
  assert.deepEqual(current.items, [{ id: 1 }]);
});
