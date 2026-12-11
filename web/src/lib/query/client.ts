import { QueryCache, QueryClient, type QueryFilters, type QueryKey, type Updater } from "@tanstack/react-query";

export function createQueryClient() {
  return new QueryClient({
    queryCache: new QueryCache({
      onError: (error, query) => console.error(`Failed to load ${JSON.stringify(query.queryKey)}:`, error),
    }),
    defaultOptions: {
      queries: {
        retry: false,
        refetchOnWindowFocus: false,
      },
      mutations: {
        retry: false,
      },
    },
  });
}

export const POLL = {
  refetchOnWindowFocus: true,
} as const;

export async function writeQueryData<T>(
  client: QueryClient,
  queryKey: QueryKey,
  updater: Updater<T | undefined, T | undefined>,
) {
  await client.cancelQueries({ queryKey, exact: true });
  client.setQueryData<T>(queryKey, updater);
}

export async function writeQueriesData<T>(
  client: QueryClient,
  filters: QueryFilters,
  updater: Updater<T | undefined, T | undefined>,
) {
  await client.cancelQueries(filters);
  client.setQueriesData<T>(filters, updater);
}
