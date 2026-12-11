import * as React from "react";

import { hashKey, isCancelledError, type QueryKey, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";

import { t } from "@/i18n";

export function useFreshRead(
  queryKey: QueryKey,
  { enabled = true, keepAfterError = false }: { enabled?: boolean; keepAfterError?: boolean } = {},
) {
  const queryClient = useQueryClient();
  const keyHash = hashKey(queryKey);
  const keyRef = React.useRef(queryKey);
  keyRef.current = queryKey;
  const [freshFor, setFreshFor] = React.useState<string | null>(null);
  React.useEffect(() => {
    setFreshFor(null);
    if (!enabled) return;
    const queryKey = keyRef.current;
    const read = () =>
      queryClient
        .cancelQueries({ queryKey, exact: true })
        .then(() => queryClient.refetchQueries({ queryKey, exact: true }));
    let started = false;
    let fresh = false;
    const unsubscribe = queryClient.getQueryCache().subscribe((event) => {
      if (event.type !== "updated" || event.query.queryHash !== keyHash) return;
      const { action } = event;
      if (action.type === "fetch") started = true;
      else if (action.type === "success" && !action.manual && started) {
        fresh = true;
        toast.dismiss(keyHash);
        setFreshFor(keyHash);
      } else if (action.type === "error" && started && !isCancelledError(action.error)) {
        if (fresh && keepAfterError) return;
        fresh = false;
        setFreshFor(null);
        toast.error(t("Load failed: {error}", { error: action.error.message }), {
          id: keyHash,
          duration: Number.POSITIVE_INFINITY,
          action: { label: t("Retry"), onClick: () => void read() },
        });
      }
    });
    void read();
    return () => {
      unsubscribe();
      toast.dismiss(keyHash);
    };
  }, [queryClient, keyHash, enabled, keepAfterError]);
  return enabled && freshFor === keyHash;
}
