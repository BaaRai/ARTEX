import * as React from "react";

type Refetchable = {
  refetch: (options?: { cancelRefetch?: boolean }) => Promise<{ isSuccess: boolean; dataUpdatedAt: number }>;
};

export function useFreshRead(query: Refetchable, { enabled = true, key }: { enabled?: boolean; key?: unknown } = {}) {
  const keyText = JSON.stringify(key ?? null);
  const [freshFor, setFreshFor] = React.useState<string | null>(null);
  const { refetch } = query;
  React.useEffect(() => {
    if (!enabled) return;
    let live = true;
    const startedAt = Date.now();
    void refetch({ cancelRefetch: true }).then((result) => {
      if (live && result.isSuccess && result.dataUpdatedAt >= startedAt) setFreshFor(keyText);
    });
    return () => {
      live = false;
    };
  }, [refetch, enabled, keyText]);
  return enabled && freshFor === keyText;
}
