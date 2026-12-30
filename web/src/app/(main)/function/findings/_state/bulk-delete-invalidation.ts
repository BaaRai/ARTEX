import type { QueryClient } from "@tanstack/react-query";

import { refreshQueries } from "@/lib/query/client";
import { queryKeys } from "@/lib/query/keys";

export type BulkDeleteFindingVariables = {
  ids: string[];
  companyId?: string;
};

export function invalidateBulkDeleteQueries(
  queryClient: QueryClient,
  { ids, companyId }: BulkDeleteFindingVariables,
  currentCompanyId?: string,
) {
  const statsKey = queryKeys.findingStats(companyId);
  const refreshStats = companyId === currentCompanyId;
  if (!refreshStats) queryClient.removeQueries({ queryKey: statsKey, exact: true });

  return Promise.all([
    refreshQueries(queryClient, { queryKey: queryKeys.findingsPageAll() }),
    refreshQueries(queryClient, { queryKey: queryKeys.findingGroupsAll() }),
    refreshQueries(queryClient, { queryKey: queryKeys.findingAssetTreeAll() }),
    ...(refreshStats ? [refreshQueries(queryClient, { queryKey: statsKey })] : []),
    ...ids.map((id) => refreshQueries(queryClient, { queryKey: queryKeys.getFindingAll(id) })),
  ]);
}
