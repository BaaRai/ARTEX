import * as React from "react";

import { hashKey, type QueryKey, useQueryClient } from "@tanstack/react-query";

export function useFreshRead(queryKey: QueryKey, { enabled = true }: { enabled?: boolean } = {}) {
  const queryClient = useQueryClient();
  const keyHash = hashKey(queryKey);
  const keyRef = React.useRef(queryKey);
  keyRef.current = queryKey;
  const [freshFor, setFreshFor] = React.useState<string | null>(null);
  React.useEffect(() => {
    if (!enabled) return;
    const queryKey = keyRef.current;
    let started = false;
    const unsubscribe = queryClient.getQueryCache().subscribe((event) => {
      if (event.type !== "updated" || event.query.queryHash !== keyHash) return;
      if (event.action.type === "fetch") started = true;
      else if (event.action.type === "success" && !event.action.manual && started) setFreshFor(keyHash);
    });
    void queryClient
      .cancelQueries({ queryKey, exact: true })
      .then(() => queryClient.refetchQueries({ queryKey, exact: true }));
    return unsubscribe;
  }, [queryClient, keyHash, enabled]);
  return enabled && freshFor === keyHash;
}
