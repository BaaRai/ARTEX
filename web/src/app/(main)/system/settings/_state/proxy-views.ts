import { hashKey, type QueryClient, type QueryKey, useQuery } from "@tanstack/react-query";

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

/** The cached proxy route state, "known" until a refresh fails. */
export function proxyRoute(client: QueryClient): ProxyRoute {
  return client.getQueryData<ProxyRoute>(proxyRouteKey) ?? "known";
}

/** The same, as a hook: re-renders when the state changes. */
export function useProxyRoute(): ProxyRoute {
  return useQuery<ProxyRoute>({
    queryKey: proxyRouteKey,
    queryFn: () => "known",
    enabled: false,
    initialData: "known",
    staleTime: Number.POSITIVE_INFINITY,
    gcTime: Number.POSITIVE_INFINITY,
  }).data;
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
  if (proxyRoute(client) !== route) client.setQueryData<ProxyRoute>(proxyRouteKey, route);
}

/** True when the last fetch of every view after seq succeeded. */
function fetchedAfter(t: Tracker, seq: number): boolean {
  return viewKeys().every((key) => {
    const o = t.last.get(hashKey(key));
    return !!o && o.ok && o.seq > seq;
  });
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
    // Any later successful read of both views, a Refresh, a Retry or a
    // reload, ends an unknown state. While a refresh runs it decides, and
    // while a proxy write is pending a read may predate it: its own refresh
    // decides after it.
    if (
      created.unknownSince !== null &&
      created.refreshing === 0 &&
      client.isMutating({ mutationKey: globalProxyMutationKey }) === 0 &&
      fetchedAfter(created, created.unknownSince)
    ) {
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
  const route: ProxyRoute = fetchedAfter(t, start) ? "known" : "unknown";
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
