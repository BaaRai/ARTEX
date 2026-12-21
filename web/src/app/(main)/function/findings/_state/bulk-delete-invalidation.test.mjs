import { QueryClient, QueryObserver } from "@tanstack/react-query";

import { queryKeys } from "@/lib/query/keys";

import { invalidateBulkDeleteQueries } from "./bulk-delete-invalidation.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("bulk delete removes the originating company's inactive stats after switching companies", async () => {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const companyAKey = queryKeys.findingStats("company-a");
  const companyBKey = queryKeys.findingStats("company-b");
  client.setQueryData(companyAKey, { total: 2 });
  client.setQueryData(companyBKey, { total: 7 });

  await invalidateBulkDeleteQueries(client, { ids: ["1"], companyId: "company-a" }, "company-b");

  assert.equal(client.getQueryState(companyAKey), undefined);
  assert.equal(client.getQueryData(companyAKey), undefined);
  assert.equal(client.getQueryState(companyBKey)?.isInvalidated, false);
  assert.deepEqual(client.getQueryData(companyBKey), { total: 7 });
});

test("bulk delete keeps and refreshes stats when the originating company remains active", async () => {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false, staleTime: Number.POSITIVE_INFINITY } },
  });
  const companyAKey = queryKeys.findingStats("company-a");
  client.setQueryData(companyAKey, { total: 2 });

  let resolveStats;
  const refreshedStats = new Promise((resolve) => {
    resolveStats = resolve;
  });
  let markStarted;
  const refreshStarted = new Promise((resolve) => {
    markStarted = resolve;
  });
  let calls = 0;
  const observer = new QueryObserver(client, {
    queryKey: companyAKey,
    queryFn: async () => {
      calls++;
      markStarted();
      return refreshedStats;
    },
  });
  const unsubscribe = observer.subscribe(() => undefined);

  const invalidation = invalidateBulkDeleteQueries(client, { ids: ["1"], companyId: "company-a" }, "company-a");
  await refreshStarted;
  assert.deepEqual(client.getQueryData(companyAKey), { total: 2 });
  assert.equal(client.getQueryState(companyAKey)?.isInvalidated, true);
  assert.equal(calls, 1);

  resolveStats({ total: 1 });
  await invalidation;

  assert.deepEqual(client.getQueryData(companyAKey), { total: 1 });
  unsubscribe();
});
