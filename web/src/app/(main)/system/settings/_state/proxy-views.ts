import * as React from "react";

import {
  hashKey,
  type QueryClient,
  type QueryKey,
  useIsMutating,
  useQuery,
  useQueryClient,
} from "@tanstack/react-query";

import { queryKeys } from "@/lib/query/keys";
import type { ProxyPoolEntry, Settings } from "@/lib/types";

// The Global proxy card and the proxy pool card show one state: the global
// proxy and which pool entry it came from. Both read it from the same cached
// settings (global_proxy and global_proxy_pool_entry, which the server reads
// together under one lock), so they can't disagree. The pool list supplies
// the entries themselves; its own active flag is not used for display.

/**
 * Mutation key shared by every write that can change the global proxy: the
 * manual save in the Global proxy card and every proxy pool write. The UI
 * starts none of them while another runs, so writes reach the server one at a
 * time.
 */
export const globalProxyMutationKey = ["globalProxy"] as const;

/**
 * Whether the cached proxy state can be trusted: "unknown" after a write
 * whose follow-up reads failed. The write may have changed the route, so the
 * cached route is shown as unknown and the actions that depend on it are
 * suspended until a fresh read of both views succeeds.
 */
export type ProxyRoute = "known" | "unknown";
export const proxyRouteKey = ["proxyRoute"] as const;

/**
 * True when the settings and the pool list name different active entries.
 * The server answers the settings with no active entry when it cannot look
 * one up, so a list that names one means the settings can't be trusted.
 * Unknown data is no evidence either way.
 */
export function viewsDisagree(settings: Settings | undefined, pool: ProxyPoolEntry[] | undefined): boolean {
  if (!settings || !pool) return false;
  const listed = pool.find((e) => e.active)?.id ?? null;
  return listed !== (settings.global_proxy_pool_entry?.id ?? null);
}

// The route as shown: unknown when the last refresh failed, or when the two
// views disagree. A disagreement is ignored only while a proxy write is
// pending, when one view can briefly be newer than the other; a read in
// progress does not lift it, so Refresh can't re-enable writes before the
// views agree.
function routeOf(stored: ProxyRoute, busy: boolean, settings?: Settings, pool?: ProxyPoolEntry[]): ProxyRoute {
  if (stored === "unknown") return "unknown";
  return !busy && viewsDisagree(settings, pool) ? "unknown" : "known";
}

/** The proxy route state, "known" until a refresh fails or the views disagree. */
export function proxyRoute(client: QueryClient): ProxyRoute {
  const busy = client.isMutating({ mutationKey: globalProxyMutationKey }) > 0;
  return routeOf(
    client.getQueryData<ProxyRoute>(proxyRouteKey) ?? "known",
    busy,
    client.getQueryData<Settings>(queryKeys.settings()),
    client.getQueryData<ProxyPoolEntry[]>(queryKeys.proxyPool()),
  );
}

/** The same, as a hook: re-renders when the state changes. */
export function useProxyRoute(): ProxyRoute {
  // Watch the views' fetches from the first render, so a disagreement on the
  // first load is recorded too. Idempotent: one tracker per client.
  watchProxyViews(useQueryClient());
  const stored = useQuery<ProxyRoute>({
    queryKey: proxyRouteKey,
    queryFn: () => "known",
    enabled: false,
    initialData: "known",
    staleTime: Number.POSITIVE_INFINITY,
    gcTime: Number.POSITIVE_INFINITY,
  }).data;
  const settings = useCachedData<Settings>(queryKeys.settings());
  const pool = useCachedData<ProxyPoolEntry[]>(queryKeys.proxyPool());
  const mutating = useIsMutating({ mutationKey: globalProxyMutationKey }) > 0;
  return routeOf(stored, mutating, settings, pool);
}

// A query's cached data, read without an observer: an observer would bring
// its own options (an observer without a queryFn leaves the query unable to
// fetch). The cards that show these views own their reads.
function useCachedData<T>(queryKey: QueryKey): T | undefined {
  const client = useQueryClient();
  const hash = hashKey(queryKey);
  const subscribe = React.useCallback(
    (onChange: () => void) =>
      client.getQueryCache().subscribe((event) => {
        if (event.query.queryHash === hash) onChange();
      }),
    [client, hash],
  );
  const read = () => client.getQueryCache().get<T>(hash)?.state.data;
  return React.useSyncExternalStore(subscribe, read, read);
}

const viewKeys = (): QueryKey[] => [queryKeys.settings(), queryKeys.proxyPool()];

// Network outcomes of the two views, read from the query cache's events. Only
// a fetch counts: a fetch that succeeds dispatches "success" without manual,
// setQueryData dispatches it with manual (a save's response, whose proxy
// fields may be stale), and a cancelled fetch that reverts dispatches neither.
type Outcome = { ok: boolean; seq: number };
type Tracker = {
  seq: number;
  last: Map<string, Outcome>;
  run: number; // the latest refresh: only it decides the state
  refreshing: number; // refreshes in progress
  unknownSince: number | null;
};
const trackers = new WeakMap<QueryClient, Tracker>();

// since: the event seq after which fresh reads of both views end "unknown".
function setRoute(client: QueryClient, t: Tracker, route: ProxyRoute, since: number) {
  t.unknownSince = route === "unknown" ? since : null;
  if ((client.getQueryData<ProxyRoute>(proxyRouteKey) ?? "known") !== route)
    client.setQueryData<ProxyRoute>(proxyRouteKey, route);
}

/** True when the last fetch of every view after seq succeeded. */
function fetchedAfter(t: Tracker, seq: number): boolean {
  return viewKeys().every((key) => {
    const o = t.last.get(hashKey(key));
    return !!o && o.ok && o.seq > seq;
  });
}

/** viewsDisagree on the cached views. */
function viewsDisagreeIn(client: QueryClient): boolean {
  return viewsDisagree(
    client.getQueryData<Settings>(queryKeys.settings()),
    client.getQueryData<ProxyPoolEntry[]>(queryKeys.proxyPool()),
  );
}

/** Starts watching the views fetches for client (once; later calls do nothing). */
export function watchProxyViews(client: QueryClient) {
  tracker(client);
}

function tracker(client: QueryClient): Tracker {
  let t = trackers.get(client);
  if (t) return t;
  const created: Tracker = { seq: 0, last: new Map(), run: 0, refreshing: 0, unknownSince: null };
  t = created;
  trackers.set(client, created);
  const watched = new Set(viewKeys().map((key) => hashKey(key)));
  client.getQueryCache().subscribe((event) => {
    if (event.type !== "updated" || !watched.has(event.query.queryHash)) return;
    const { action } = event;
    let ok: boolean;
    if (action.type === "success" && !action.manual) ok = true;
    else if (action.type === "error") ok = false;
    else return;
    created.seq++;
    created.last.set(event.query.queryHash, { ok, seq: created.seq });
    // While a refresh runs it decides, and while a proxy write is pending a
    // read may predate it: its own refresh decides after it.
    if (created.refreshing > 0 || client.isMutating({ mutationKey: globalProxyMutationKey }) > 0) return;
    if (ok && viewsDisagreeIn(client)) {
      // Sticky: it ends only when both views have been read since and agree,
      // so one read landing first can't unlock the paused actions. The read
      // that revealed it counts; an unknown state already running keeps its
      // starting point.
      if (created.unknownSince === null) setRoute(client, created, "unknown", created.seq - 1);
    } else if (
      created.unknownSince !== null &&
      fetchedAfter(created, created.unknownSince) &&
      !viewsDisagreeIn(client)
    ) {
      // Any later successful read of both views that agree, a Refresh, a
      // Retry or a reload, ends an unknown state.
      setRoute(client, created, "known", created.seq);
    }
  });
  return created;
}

/**
 * Marks the start of a proxy write (onMutate of every write under
 * globalProxyMutationKey). A refresh already running, such as a Retry, may
 * read the state from before the write, so it no longer decides the route:
 * the write's own refresh, started when it settles, does.
 */
export function beginProxyWrite(client: QueryClient) {
  tracker(client).run++;
}

/** Rejects when promise takes longer than ms: a read that hangs counts as failed. */
export function withDeadline<T>(read: (signal: AbortSignal) => Promise<T>, ms: number): Promise<T> {
  // The read gets a signal that aborts at the deadline, so a hung request is
  // cancelled, not left running after the caller has given up on it.
  const controller = new AbortController();
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(new Error("the read timed out"));
      controller.abort();
    }, ms);
    read(controller.signal).then(
      (v) => {
        clearTimeout(timer);
        resolve(v);
      },
      (e) => {
        clearTimeout(timer);
        reject(e);
      },
    );
  });
}

/** A read slower than this counts as failed, so a hung read can't hold the write lock. */
export const proxyRefreshTimeoutMs = 20_000;

/** Resolves when no fetch of key is running (another save may have restarted it), or at the deadline. */
function settled(client: QueryClient, key: QueryKey, deadline: number): Promise<void> {
  return new Promise((resolve) => {
    let unsubscribe: () => void = () => undefined;
    const timer = setTimeout(() => done(), Math.max(0, deadline - Date.now()));
    const done = () => {
      clearTimeout(timer);
      unsubscribe();
      resolve();
    };
    const check = () => {
      if (client.getQueryState(key)?.fetchStatus !== "fetching") done();
    };
    unsubscribe = client.getQueryCache().subscribe((event) => {
      if (event.query.queryHash === hashKey(key)) check();
    });
    check();
  });
}

/**
 * Reads the settings and the pool list again after a write, or on Refresh or
 * Retry. Reads in flight are cancelled first, so a response from before the
 * write can't overwrite the state after it. Then sets the route state:
 * "known" only when the last fetch of both views since this call started
 * succeeded, "unknown" otherwise. Returns that state.
 */
export async function refreshProxyViews(client: QueryClient, timeoutMs = proxyRefreshTimeoutMs): Promise<ProxyRoute> {
  const t = tracker(client);
  const run = ++t.run;
  const start = t.seq;
  const deadline = Date.now() + timeoutMs;
  t.refreshing++;
  try {
    const keys = viewKeys();
    await Promise.all(keys.map((queryKey) => client.cancelQueries({ queryKey, exact: true })));
    // Outcomes are read from the cache events below, not from this promise: a
    // fetch cancelled by another save resolves with the cached data.
    void client.refetchQueries({ predicate: (q) => keys.some((k) => hashKey(k) === q.queryHash) });
    await Promise.all(keys.map((key) => settled(client, key, deadline)));
    // Past the deadline, a read still running is given up, so it does not
    // keep the views loading.
    if (Date.now() >= deadline) {
      await Promise.all(keys.map((queryKey) => client.cancelQueries({ queryKey, exact: true })));
    }
  } finally {
    t.refreshing--;
  }
  if (t.run !== run) return proxyRoute(client);
  const route: ProxyRoute = fetchedAfter(t, start) && !viewsDisagreeIn(client) ? "known" : "unknown";
  // Reads after start are after the write: one that lands later (a read
  // another save restarted) still counts toward recovery.
  setRoute(client, t, route, start);
  return route;
}

/**
 * Refresh and Retry: refreshProxyViews, refused while a proxy write is
 * pending. Its reads could predate the write, and the write's own refresh
 * decides when it settles. Checked synchronously, so a click that lands before
 * the buttons render as disabled is refused too. Returns null when refused.
 */
export function retryProxyViews(client: QueryClient): Promise<ProxyRoute> | null {
  if (client.isMutating({ mutationKey: globalProxyMutationKey }) > 0) return null;
  return refreshProxyViews(client);
}

/**
 * The cached settings with the proxy fields of a proxy save's response: that
 * response is newer than the cache for those fields, so an unrelated save
 * (keepProxyFields) can't put the previous proxy back.
 */
export function takeProxyFields(cached: Settings | undefined, saved: Settings): Settings | undefined {
  if (!cached) return cached;
  return { ...cached, ...Object.fromEntries(proxyFields.map((k) => [k, saved[k]])) };
}

/** The settings fields that describe the global proxy and the pool. */
const proxyFields = ["global_proxy", "global_proxy_pool_entry", "proxy_check_url", "proxy_check_url_set"] as const;

/**
 * Settings to cache from a save of something else: the proxy fields keep
 * their cached values, since the save's response may predate the last proxy
 * change. They are refreshed by reading the settings again.
 */
export function keepProxyFields(saved: Settings, cached: Settings | undefined): Settings {
  if (!cached) return saved;
  return { ...saved, ...Object.fromEntries(proxyFields.map((k) => [k, cached[k]])) };
}

/**
 * The entries with active taken from the settings: the entry named by
 * global_proxy_pool_entry, or none. Entries whose flag already matches are
 * returned as they are.
 */
export function withActiveFromSettings(entries: ProxyPoolEntry[], settings: Settings): ProxyPoolEntry[] {
  const activeId = settings.global_proxy_pool_entry?.id ?? null;
  return entries.map((e) => (e.active === (e.id === activeId) ? e : { ...e, active: e.id === activeId }));
}
