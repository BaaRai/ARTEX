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
