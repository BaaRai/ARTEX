import { createRecordHistoryCache } from "@/hooks/record-history-cache.ts";

import { initialLLMRecordsPageState, llmRecordsPageReducer } from "./llm-records-page.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const reduce = (actions, state = initialLLMRecordsPageState) => actions.reduce(llmRecordsPageReducer, state);

test("debounced session trims and resets to the first page", () => {
  const s = reduce([
    { type: "pagination/pageChanged", page: 3 },
    { type: "sessionChanged", session: "  abc " },
    { type: "sessionDebounced" },
  ]);
  assert.equal(s.filters.debouncedSession, "abc");
  assert.equal(s.pagination.page, 0);
});

test("recording toggle is optimistic, takes the server value, and reverts on failure", () => {
  const loaded = reduce([{ type: "recordingLoaded", enabled: false }]);
  assert.deepEqual(loaded.recording, { enabled: false, known: true, busy: false });
  const started = llmRecordsPageReducer(loaded, { type: "recordingToggleStarted", on: true });
  assert.deepEqual(started.recording, { enabled: true, known: true, busy: true });
  const failed = reduce([{ type: "recordingSaveFailed", on: true }, { type: "recordingToggleFinished" }], started);
  assert.deepEqual(failed.recording, { enabled: false, known: true, busy: false });
  const saved = reduce([{ type: "recordingSaved", enabled: false }], started);
  assert.equal(saved.recording.enabled, false);
});

test("detail load clears old data; clearing keeps the loading flag", () => {
  const rec = { id: 1 };
  const s = reduce([
    { type: "recordSelected", record: rec },
    { type: "detailLoadStarted" },
    { type: "detailLoaded", detail: { id: 1 } },
    { type: "detailLoadFinished" },
  ]);
  assert.deepEqual(s.detail.data, { id: 1 });
  const next = llmRecordsPageReducer(s, { type: "detailLoadStarted" });
  assert.deepEqual([next.detail.data, next.detail.loading], [null, true]);
  const cleared = reduce([{ type: "recordSelected", record: null }, { type: "detailCleared" }], next);
  assert.deepEqual([cleared.detail.selected, cleared.detail.data, cleared.detail.loading], [null, null, true]);
});

test("deleting a task's records resets the view and bumps the reload tick", () => {
  const s = reduce([
    { type: "taskFilterChanged", task: "7" },
    { type: "pagination/pageChanged", page: 2 },
    { type: "recordSelected", record: { id: 1 } },
    { type: "detailLoaded", detail: { id: 1 } },
    { type: "deleteDialogOpenChanged", open: true },
    { type: "request/started", key: "deleteTask" },
    { type: "taskRecordsDeleted" },
    { type: "request/finished", key: "deleteTask" },
  ]);
  assert.equal(s.filters.task, "");
  assert.equal(s.pagination.page, 0);
  assert.equal(s.reloadTick, 1);
  assert.deepEqual([s.detail.selected, s.detail.data], [null, null]);
  assert.equal(s.deleteDialogOpen, false);
  assert.deepEqual(s.requests.deleteTask, { pending: false, error: "" });
});

test("filter change clears stale rows and listLoadFailed keeps list empty with error", () => {
  const loaded = reduce([
    { type: "taskFilterChanged", task: "task-a" },
    { type: "list/loadStarted" },
    { type: "list/loaded", items: [{ id: 1, task_id: "task-a" }], total: 1 },
    { type: "list/loadFinished" },
  ]);
  assert.equal(loaded.list.items.length, 1);

  const switched = llmRecordsPageReducer(loaded, { type: "taskFilterChanged", task: "task-b" });
  assert.deepEqual(switched.list, { items: [], total: 0, loading: false, loaded: false });
  assert.equal(switched.listError, "");

  const failed = reduce([{ type: "list/loadStarted" }, { type: "listLoadFailed", error: "502 bad gateway" }], switched);
  assert.deepEqual(failed.list, { items: [], total: 0, loading: false, loaded: false });
  assert.equal(failed.listError, "502 bad gateway");

  const retried = llmRecordsPageReducer(failed, { type: "reloadRequested" });
  assert.equal(retried.listError, "");
  assert.equal(retried.reloadTick, 1);
});

test("late recordingLoaded does not overwrite a user toggle", () => {
  const toggled = reduce([
    { type: "recordingToggleStarted", on: true },
    { type: "recordingSaved", enabled: true },
    { type: "recordingToggleFinished" },
  ]);
  assert.deepEqual(toggled.recording, { enabled: true, known: true, busy: false });

  const afterLateRead = llmRecordsPageReducer(toggled, { type: "recordingLoaded", enabled: false });
  assert.deepEqual(afterLateRead.recording, { enabled: true, known: true, busy: false });

  const inFlight = llmRecordsPageReducer(initialLLMRecordsPageState, { type: "recordingToggleStarted", on: true });
  const lateDuringFlight = llmRecordsPageReducer(inFlight, { type: "recordingLoaded", enabled: false });
  assert.deepEqual(lateDuringFlight.recording, { enabled: true, known: true, busy: true });
});

test("detailLoadFailed records error and clears stale payload", () => {
  const failed = reduce([
    { type: "recordSelected", record: { id: 9 } },
    { type: "detailLoadStarted" },
    { type: "detailLoadFailed", error: "404 not found" },
  ]);
  assert.equal(failed.detail.loading, false);
  assert.equal(failed.detail.data, null);
  assert.equal(failed.detail.error, "404 not found");

  const reloaded = llmRecordsPageReducer(failed, { type: "detailLoadStarted" });
  assert.equal(reloaded.detail.error, "");
  assert.equal(reloaded.detail.loading, true);
});

test("recordHistoryCache evicts deleted task rows without touching other tasks or routes", () => {
  const cache = createRecordHistoryCache(3);
  cache.remember("/function/llm-records:record:1", { id: 1, task_id: "task-a" });
  cache.remember("/function/llm-records:record:2", { id: 2, task_id: "task-b" });
  cache.remember("/function/commands:command:1", { id: 1, task_id: "task-a" });

  cache.evict("/function/llm-records:record:", (row) => row.task_id === "task-a");

  assert.equal(cache.get("/function/llm-records:record:1"), undefined);
  assert.deepEqual(cache.get("/function/llm-records:record:2"), { id: 2, task_id: "task-b" });
  assert.deepEqual(cache.get("/function/commands:command:1"), { id: 1, task_id: "task-a" });

  // Bounded LRU eviction still drops the oldest entry once over limit.
  cache.remember("/function/llm-records:record:3", { id: 3, task_id: "task-c" });
  cache.remember("/function/llm-records:record:4", { id: 4, task_id: "task-d" });
  assert.equal(cache.get("/function/llm-records:record:2"), undefined);
  assert.deepEqual(cache.get("/function/llm-records:record:4"), { id: 4, task_id: "task-d" });
});
