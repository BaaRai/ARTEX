import { hashKey, isCancelledError, type QueryClient, type QueryKey } from "@tanstack/react-query";

export type FreshReadHandlers = {
  onChange: (fresh: boolean) => void;
  onFailed: (error: Error, retry: () => Promise<void>) => void;
};

export function watchFreshRead(client: QueryClient, queryKey: QueryKey, { onChange, onFailed }: FreshReadHandlers) {
  const keyHash = hashKey(queryKey);
  const read = () =>
    client.cancelQueries({ queryKey, exact: true }).then(() => client.refetchQueries({ queryKey, exact: true }));
  let started = false;
  let fresh = false;
  const stop = client.getQueryCache().subscribe((event) => {
    if (event.type !== "updated" || event.query.queryHash !== keyHash) return;
    const { action } = event;
    if (action.type === "fetch") {
      started = true;
    } else if (action.type === "success" && !action.manual && started) {
      fresh = true;
      onChange(true);
    } else if (action.type === "error" && started && !isCancelledError(action.error)) {
      if (fresh) onChange(false);
      fresh = false;
      onFailed(action.error as Error, read);
    }
  });
  void read();
  return { read, stop };
}
