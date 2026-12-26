import {
  createRequests,
  isRequestAction,
  type RequestAction,
  type Requests,
  requestReducer,
} from "@/lib/reducers/request";
import { setSlice } from "@/lib/reducers/slice";
import type { LogLine } from "@/lib/types";

/** Live tail keeps the newest lines only. */
export const LIVE_LINES_MAX = 3000;
/** Upper bound once older history has been prepended. */
export const HISTORY_LINES_MAX = 5000;

export type LogsFilters = {
  q: string;
  level: "all" | LogLine["level"];
};

export type LogsPageState = {
  lines: LogLine[];
  filters: LogsFilters;
  /** Paused: incoming live lines are dropped and the view stops auto-scrolling. */
  paused: boolean;
  /** Smallest persisted ID in the current window, or 0 for an unpersisted stream. */
  beforeId: number;
  hasMore: boolean;
  historyLoaded: boolean;
  requests: Requests<"history">;
};

export type LogsPageAction =
  | RequestAction<"history">
  | { type: "linesReplaced"; lines: LogLine[] }
  | { type: "lineReceived"; line: LogLine }
  | { type: "linesReceived"; lines: LogLine[] }
  | { type: "olderLoaded"; items: LogLine[]; hasMore: boolean }
  | { type: "queryChanged"; q: string }
  | { type: "levelChanged"; level: LogsFilters["level"] }
  | { type: "pauseToggled" }
  | { type: "cleared" };

export const initialLogsPageState: LogsPageState = {
  lines: [],
  filters: { q: "", level: "all" },
  paused: false,
  beforeId: 0,
  hasMore: false,
  historyLoaded: false,
  requests: createRequests(["history"]),
};

function withLines(state: LogsPageState, lines: LogLine[], historyHasMore?: boolean): LogsPageState {
  let beforeId = 0;
  for (const line of lines) {
    if (line.db_id && (!beforeId || line.db_id < beforeId)) beforeId = line.db_id;
  }
  // Keep the server's answer for this cursor until old rows leave the window.
  const canPage = historyHasMore ?? (beforeId !== state.beforeId || state.hasMore);
  const hasMore = canPage && beforeId > 1 && lines.length < HISTORY_LINES_MAX;
  return { ...state, lines, beforeId, hasMore };
}

/**
 * The server numbers lines from the start again after a restart, so its boot ID is part of the key.
 * A row restored from the database has no boot ID and gets a new seq each time: its own ID is the key.
 */
export function logLineKey(line: LogLine): string {
  if (!line.boot && line.db_id) return `db${line.db_id}`;
  return `${line.boot ?? ""}|${line.seq}|${line.ts}|${line.text}`;
}

/** Largest gap between printing a line and the time its database row carries. */
const PERSIST_DELAY_MS = 5000;

function appendLive(state: LogsPageState, incoming: LogLine[]): LogsPageState {
  if (state.paused || !incoming.length) return state;
  const seenKeys = new Map<string, number>();
  const seenIds = new Set<number>();
  // Rows received before they had a database ID, by text.
  const unsaved = new Map<string, number[]>();
  const track = (line: LogLine, i: number) => {
    seenKeys.set(logLineKey(line), i);
    if (line.db_id) {
      seenIds.add(line.db_id);
      return;
    }
    const rows = unsaved.get(line.text);
    if (rows) rows.push(i);
    else unsaved.set(line.text, [i]);
  };
  state.lines.forEach(track);
  let lines = state.lines;
  const fresh: LogLine[] = [];
  // i counts the shown lines first, then the fresh ones.
  const rowAt = (i: number) => (i < lines.length ? lines[i] : fresh[i - lines.length]);
  const setId = (i: number, id: number) => {
    if (i >= lines.length) {
      const j = i - lines.length;
      fresh[j] = { ...fresh[j], db_id: id };
      return;
    }
    if (lines === state.lines) lines = [...lines];
    lines[i] = { ...lines[i], db_id: id };
  };
  // A restarted server replays its last saved rows with seq values below any
  // live line. Give the row already on screen its ID instead of repeating it.
  const matchRestored = (line: LogLine): boolean => {
    const rows = !line.boot && line.db_id ? unsaved.get(line.text) : undefined;
    const at = rows?.findIndex((i) => {
      const shown = rowAt(i);
      return (
        !shown.db_id &&
        shown.level === line.level &&
        shown.tag === line.tag &&
        line.seq < shown.seq &&
        Math.abs(Date.parse(line.ts) - Date.parse(shown.ts)) <= PERSIST_DELAY_MS
      );
    });
    if (!rows || at === undefined || at < 0) return false;
    const [i] = rows.splice(at, 1);
    if (line.db_id) setId(i, line.db_id);
    return true;
  };
  for (const line of incoming) {
    // Persisted history uses synthetic seq values. A replay can carry the same
    // row with its original seq, so compare persisted IDs as well.
    const key = logLineKey(line);
    if (line.db_id && seenIds.has(line.db_id)) continue;
    const shown = seenKeys.get(key);
    if (shown !== undefined) {
      // The same line again, now saved: keep the row and take its ID.
      if (line.db_id && !rowAt(shown).db_id) {
        seenIds.add(line.db_id);
        setId(shown, line.db_id);
      }
      continue;
    }
    if (matchRestored(line)) {
      if (line.db_id) seenIds.add(line.db_id);
      continue;
    }
    track(line, lines.length + fresh.length);
    fresh.push(line);
  }
  if (!fresh.length && lines === state.lines) return state;

  // A user can load older rows before the live tail reaches its limit.
  const limit = state.historyLoaded ? HISTORY_LINES_MAX : LIVE_LINES_MAX;
  const merged = lines.concat(fresh);
  return withLines(state, merged.length > limit ? merged.slice(-limit) : merged);
}

/** Prepends older history lines, giving them synthetic seq numbers below the current minimum so keys stay unique. */
function prependOlder(lines: LogLine[], items: LogLine[]): LogLine[] {
  const minSeq = lines.reduce((m, l) => Math.min(m, l.seq ?? 0), 0);
  const older = items.map((l, i) => ({ ...l, seq: minSeq - items.length + i }));
  // Prepend, dedup by db_id, cap.
  const merged = [...older, ...lines];
  const seen = new Set<number>();
  const deduped = merged.filter((l) => {
    if (!l.db_id) return true;
    if (seen.has(l.db_id)) return false;
    seen.add(l.db_id);
    return true;
  });
  return deduped.slice(-HISTORY_LINES_MAX);
}

export function logsPageReducer(state: LogsPageState, action: LogsPageAction): LogsPageState {
  if (isRequestAction<"history">(action)) return setSlice(state, "requests", requestReducer(state.requests, action));
  switch (action.type) {
    case "linesReplaced":
      return withLines({ ...state, historyLoaded: false }, action.lines, true);
    case "lineReceived":
      return appendLive(state, [action.line]);
    case "linesReceived":
      return appendLive(state, action.lines);
    case "olderLoaded": {
      if (!action.items.length || state.lines.length >= HISTORY_LINES_MAX) return setSlice(state, "hasMore", false);
      return withLines({ ...state, historyLoaded: true }, prependOlder(state.lines, action.items), action.hasMore);
    }
    case "queryChanged":
      return { ...state, filters: { ...state.filters, q: action.q } };
    case "levelChanged":
      if (action.level === state.filters.level) return state;
      return { ...state, filters: { ...state.filters, level: action.level } };
    case "pauseToggled":
      return { ...state, paused: !state.paused };
    case "cleared":
      return { ...initialLogsPageState, filters: state.filters, paused: state.paused };
  }
}
