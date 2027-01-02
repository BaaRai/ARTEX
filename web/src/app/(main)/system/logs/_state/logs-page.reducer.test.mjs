import {
  HISTORY_LINES_MAX,
  initialLogsPageState,
  LIVE_LINES_MAX,
  logRowKey,
  logsPageReducer,
} from "./logs-page.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const reduce = (actions, state = initialLogsPageState) => actions.reduce(logsPageReducer, state);
const line = (seq, extra = {}) => ({ seq, ts: "", level: "info", tag: "t", text: `line ${seq}`, ...extra });
const rows = (first, count) => Array.from({ length: count }, (_, i) => line(first + i, { db_id: first + i }));
const live = (...lines) => ({ type: "linesReceived", lines });

test("live lines are deduplicated by seq across replays and within a batch", () => {
  const first = live(line(1));
  const start = reduce([first]);
  assert.equal(logsPageReducer(start, first), start);
  const s = logsPageReducer(start, live(line(1), line(2), line(2), line(3)));
  assert.deepEqual(
    s.lines.map((l) => l.seq),
    [1, 2, 3],
  );
  assert.equal(logsPageReducer(s, live(line(2), line(3))), s);
  assert.equal(s.hasMore, false);
});

test("live tail keeps only the newest lines", () => {
  const first = reduce([live(...rows(1, LIVE_LINES_MAX))]);
  assert.equal(first.hasMore, false);
  const s = logsPageReducer(first, live(...rows(LIVE_LINES_MAX + 1, 5)));
  assert.equal(s.lines.length, LIVE_LINES_MAX);
  assert.equal(s.lines[0].seq, 6);
  assert.equal(s.beforeId, 6);
  assert.equal(s.hasMore, true);
});

test("older history is prepended with seq numbers below the minimum and deduped by db_id", () => {
  const s = reduce([
    live(line(5, { db_id: 10 })),
    {
      type: "olderLoaded",
      items: [line(1, { db_id: 8 }), line(2, { db_id: 9 }), line(3, { db_id: 10 })],
      hasMore: true,
    },
  ]);
  assert.deepEqual(
    s.lines.map((l) => [l.seq, l.db_id]),
    [
      [-3, 8],
      [-2, 9],
      [-1, 10],
    ],
  );
  assert.equal(s.hasMore, true);
});

test("an exhausted page stays exhausted on live updates, even if the first ID exceeds one", () => {
  const s = reduce([
    live(...rows(50, 2)),
    { type: "olderLoaded", items: rows(20, 30), hasMore: false },
    live(...rows(52, 4)),
  ]);
  assert.equal(s.beforeId, 20);
  assert.equal(s.hasMore, false);
});

test("loading history at the live cap keeps it across both single and batched arrivals until reset", () => {
  const expanded = reduce([
    live(...rows(201, LIVE_LINES_MAX - 200)),
    { type: "olderLoaded", items: rows(1, 200), hasMore: false },
    { type: "lineReceived", line: line(LIVE_LINES_MAX + 1, { db_id: LIVE_LINES_MAX + 1 }) },
    live(...rows(LIVE_LINES_MAX + 2, 2)),
  ]);
  assert.equal(expanded.lines.length, LIVE_LINES_MAX + 3);
  assert.equal(expanded.beforeId, 1);
  assert.equal(expanded.hasMore, false);
  for (const reset of [{ type: "cleared" }, { type: "linesReplaced", lines: [] }]) {
    const tail = reduce([reset, live(...rows(1, LIVE_LINES_MAX + 1))], expanded);
    assert.equal(tail.lines.length, LIVE_LINES_MAX);
    assert.equal(tail.beforeId, 2);
  }
});

test("history pagination stops when the window is full and the next live line displaces just one row", () => {
  const s = reduce([
    live(...rows(3001, LIVE_LINES_MAX)),
    { type: "olderLoaded", items: rows(1001, HISTORY_LINES_MAX - LIVE_LINES_MAX), hasMore: true },
  ]);
  assert.equal(s.lines.length, HISTORY_LINES_MAX);
  assert.equal(s.beforeId, 1001);
  assert.equal(s.hasMore, false);
  assert.equal(logsPageReducer(s, { type: "olderLoaded", items: rows(801, 200), hasMore: true }), s);
  const next = logsPageReducer(s, live(...rows(6001, 1)));
  assert.equal(next.lines.length, HISTORY_LINES_MAX);
  assert.equal(next.beforeId, 1002);
  assert.equal(next.hasMore, false);
});

test("clear resets history and its pending state, preserving filters and pause", () => {
  const s = reduce([
    live(...rows(25, 2)),
    { type: "queryChanged", q: "test" },
    { type: "pauseToggled" },
    { type: "request/started", key: "history" },
    { type: "cleared" },
    live(line(27)),
  ]);
  assert.deepEqual(s.lines, []);
  assert.equal(s.beforeId, 0);
  assert.equal(s.hasMore, false);
  assert.equal(s.requests.history.pending, false);
  assert.equal(s.filters.q, "test");
  assert.equal(s.paused, true);
});

test("live replay does not duplicate already loaded persisted history", () => {
  const withHistory = reduce([
    live(line(20, { db_id: 20 })),
    { type: "olderLoaded", items: rows(18, 2), hasMore: true },
  ]);
  assert.equal(logsPageReducer(withHistory, { type: "lineReceived", line: line(18, { db_id: 18 }) }), withHistory);

  const replayed = logsPageReducer(
    withHistory,
    live(line(18, { db_id: 18 }), line(19, { db_id: 19 }), line(21, { db_id: 21 }), line(22, { db_id: 21 })),
  );
  assert.deepEqual(
    replayed.lines.map((entry) => entry.db_id),
    [18, 19, 20, 21],
  );
});

test("lines from a restarted server are kept, and the rows it replays are not repeated", () => {
  const at = (seq, second, text, extra = {}) => line(seq, { ts: `2026-12-25T10:00:${second}Z`, text, ...extra });
  const s = reduce([
    live(at(101, "01.000001", "old a"), at(102, "02.5", "old b")),
    // The new process numbers the rows again. Their time does not change.
    live(
      at(99, "01.000001", "old a", { db_id: 7 }),
      at(100, "02.5", "old b", { db_id: 8 }),
      at(101, "30.1", "started"),
      at(102, "31.2", "ready"),
    ),
  ]);
  assert.deepEqual(
    s.lines.map((l) => l.text),
    ["old a", "old b", "started", "ready"],
  );
  // The rows on screen take the ID of their replay, so older logs can be loaded.
  assert.equal(s.beforeId, 7);
  assert.equal(s.hasMore, true);
});

test("the same text at another time is another line, also when it arrives saved", () => {
  const retrying = (seq, ts, extra) => line(seq, { ts, text: "retrying", ...extra });
  const s = reduce([
    live(retrying(101, "2026-12-25T10:00:01Z")),
    live(retrying(100, "2026-12-25T10:00:04Z", { db_id: 9 })),
    live(retrying(102, "2026-12-25T10:00:04.000001Z")),
  ]);
  assert.deepEqual(
    s.lines.map((l) => l.db_id),
    [undefined, 9, undefined],
  );
});

test("a line replayed after it was saved gives its ID to the row on screen", () => {
  const s = reduce([live(line(101)), live(line(101, { db_id: 7 }), line(102))]);
  assert.deepEqual(
    s.lines.map((l) => [l.seq, l.db_id]),
    [
      [101, 7],
      [102, undefined],
    ],
  );
  assert.equal(s.beforeId, 7);
  assert.equal(s.hasMore, true);
});

test("a line and its saved copy in one batch are shown once", () => {
  const s = reduce([live(line(101), line(100, { text: "line 101", db_id: 7 }))]);
  assert.equal(s.lines.length, 1);
  assert.equal(s.beforeId, 7);
});

test("older history does not repeat a shown line that has no ID yet", () => {
  const s = reduce([
    live(line(1), line(2, { db_id: 9 })),
    { type: "olderLoaded", items: [line(0, { db_id: 7 }), line(1, { db_id: 8 })], hasMore: false },
  ]);
  assert.deepEqual(
    s.lines.map((l) => l.db_id),
    [7, 8, 9],
  );
});

test("saved lines with the same time and text stay separate lines", () => {
  const twin = (seq, extra) => line(seq, { ts: "2026-12-25T10:00:01Z", text: "retrying", ...extra });
  const ids = (s) => s.lines.map((l) => l.db_id);
  const both = [twin(99, { db_id: 101 }), twin(100, { db_id: 102 })];

  const one = reduce([live(...both)]);
  assert.deepEqual(ids(one), [101, 102]);
  // A reconnect replays the same rows, saved or not yet.
  assert.deepEqual(ids(reduce([live(...both), live(twin(101))], one)), [101, 102]);
  // The rows need separate keys on the page.
  assert.equal(new Set(one.lines.map(logRowKey)).size, 2);

  // Only one of them can be the line that was on screen without an ID.
  assert.deepEqual(ids(reduce([live(twin(101)), live(...both)])), [101, 102]);
  assert.deepEqual(ids(reduce([live(twin(101), ...both)])), [101, 102]);

  const older = reduce([live(twin(100, { db_id: 103 })), { type: "olderLoaded", items: both, hasMore: false }]);
  assert.deepEqual(ids(older), [101, 102, 103]);
});
