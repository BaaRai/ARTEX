import * as React from "react";

import { hashKey, type QueryKey, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";

import { t } from "@/i18n";

import { watchFreshRead } from "./fresh-read";

export function useFreshRead(queryKey: QueryKey, { enabled = true }: { enabled?: boolean } = {}) {
  const queryClient = useQueryClient();
  const keyHash = hashKey(queryKey);
  const keyRef = React.useRef(queryKey);
  keyRef.current = queryKey;
  const [freshFor, setFreshFor] = React.useState<string | null>(null);
  React.useEffect(() => {
    setFreshFor(null);
    if (!enabled) return;
    const watch = watchFreshRead(queryClient, keyRef.current, {
      onChange: (fresh) => {
        setFreshFor(fresh ? keyHash : null);
        if (fresh) toast.dismiss(keyHash);
      },
      onFailed: (error, retry) =>
        toast.error(t("Load failed: {error}", { error: error.message }), {
          id: keyHash,
          duration: Number.POSITIVE_INFINITY,
          action: {
            label: t("Retry"),
            onClick: (event) => {
              event.preventDefault();
              void retry();
            },
          },
        }),
    });
    return () => {
      watch.stop();
      toast.dismiss(keyHash);
    };
  }, [queryClient, keyHash, enabled]);
  return enabled && freshFor === keyHash;
}
