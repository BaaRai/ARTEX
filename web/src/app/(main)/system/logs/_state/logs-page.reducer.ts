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
 * Identifies a line that has no ID yet, also across server restarts, which number lines from the start
 * again: the server stores each line with the exact time it sent.
 */
function logLineKey(line: LogLine): string {
  return `${line.ts}|${line.level}|${line.tag}|${line.text}`;
}

/** Key of a shown line. Saved lines can share their time and text, so the ID comes first. */
export function logRowKey(line: LogLine): string {
  return line.db_id ? `#${line.db_id}` : logLineKey(line);
}

function appendLive(state: LogsPageState, incoming: LogLine[]): LogsPageState {
  if (state.paused || !incoming.length) return state;
  let lines = state.lines;
  const fresh: LogLine[] = [];
  const seenIds = new Set<number>();
  const seenKeys = new Set<string>();
  // Row of each line without an ID. It counts the shown lines first, then the fresh ones.
  const unsaved = new Map<string, number>();
  const track = (line: LogLine, row: number) => {
    const key = logLineKey(line);
    seenKeys.add(key);
    if (line.db_id) seenIds.add(line.db_id);
    else unsaved.set(key, row);
  };
  lines.forEach(track);
  for (const line of incoming) {
    const key = logLineKey(line);
    if (line.db_id ? seenIds.has(line.db_id) : seenKeys.has(key)) continue;
    const i = line.db_id ? unsaved.get(key) : undefined;
    if (i === undefined) {
      track(line, lines.length + fresh.length);
      fresh.push(line);
      continue;
    }
    // The same line, saved by now: the row takes its ID.
    unsaved.delete(key);
    seenIds.add(line.db_id as number);
    if (i >= lines.length) {
      fresh[i - lines.length] = { ...fresh[i - lines.length], db_id: line.db_id };
    } else {
      if (lines === state.lines) lines = [...lines];
      lines[i] = { ...lines[i], db_id: line.db_id };
    }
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
  // Prepend, dedup, cap. A shown line may not have its db_id yet.
  const merged = [...older, ...lines];
  const seen = new Set<number | string>();
  const deduped = merged.filter((l) => {
    const key = logLineKey(l);
    if (seen.has(l.db_id || key)) return false;
    seen.add(key);
    if (l.db_id) seen.add(l.db_id);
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
