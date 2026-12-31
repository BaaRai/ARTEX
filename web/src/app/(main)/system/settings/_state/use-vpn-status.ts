import * as React from "react";

import { type QueryClient, queryOptions, useQuery } from "@tanstack/react-query";

import { api } from "@/lib/api";
import { loadWithDeadline } from "@/lib/polling";
import { POLL, refreshQueries } from "@/lib/query/client";
import { queryKeys } from "@/lib/query/keys";
import type { VPNStatus } from "@/lib/types";

import { mergeStatus, type StatusRead, statusRead } from "./vpn";

/** The server answers from memory, so a slower answer means that something is wrong. */
const deadlineMs = 5_000;
/** Pace after a failed poll. */
const retryMs = 5_000;

const cached = (client: QueryClient) => client.getQueryData<VPNStatus>(queryKeys.vpnStatus());

const statusQuery = queryOptions({
  queryKey: queryKeys.vpnStatus(),
  queryFn: async ({ client, signal }) => {
    const since = cached(client)?.samples.at(-1)?.t;
    const next = await loadWithDeadline((s) => api.vpnStatus(since, s), deadlineMs, signal);
    return mergeStatus(cached(client), next);
  },
  ...POLL,
});

/**
 * Reads the status and the profiles again: after a change of the VPN that failed,
 * because it can have taken effect all the same, and after every write of a proxy,
 * because that can end the VPN.
 */
export function refreshVPNViews(client: QueryClient) {
  void refreshQueries(client, { queryKey: queryKeys.vpnStatus() });
  void refreshQueries(client, { queryKey: queryKeys.vpnProfiles() });
}

/**
 * The VPN status, shared by the card and the header badge: one query, asked at the
 * pace of the faster of the two, and not while the browser tab is hidden.
 *
 * status is the last answer. read tells whether it is still true (statusRead).
 */
export function useVPNStatus(pollMs: number | false): { status: VPNStatus | undefined; read: StatusRead } {
  const { data, dataUpdatedAt, errorUpdatedAt, isError } = useQuery({
    ...statusQuery,
    refetchInterval: ({ state }) => (pollMs && state.status === "error" ? Math.max(pollMs, retryMs) : pollMs),
  });
  const [now, setNow] = React.useState(Date.now);
  React.useEffect(() => {
    const tick = () => setNow(Date.now());
    const timer = setInterval(tick, 1_000);
    // Timers stand still in a hidden tab and in a sleeping computer.
    document.addEventListener("visibilitychange", tick);
    return () => {
      clearInterval(timer);
      document.removeEventListener("visibilitychange", tick);
    };
  }, []);
  return { status: data, read: statusRead({ dataUpdatedAt, errorUpdatedAt, isError }, now) };
}
