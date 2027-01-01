"use client";

import { Button } from "@/components/ui/button";
import { t } from "@/i18n";

/**
 * A cancellation is not a failure: a second subscriber on the same key
 * cancels the in-flight read, and that CancelledError lands in query.error
 * after the successful read it replaced. Rendering it leaves an empty
 * "Load failed: " banner with a Retry that reproduces it forever, so an
 * empty message — every CancelledError carries none — renders nothing.
 */
export function ReadErrorNotice({ error, onRetry }: { error: Error | null; onRetry: () => void }) {
  if (!error?.message) return null;
  return (
    <div className="flex items-center justify-between gap-3 text-destructive text-sm">
      <span role="alert" className="wrap-anywhere">
        {t("Load failed: {error}", { error: error.message })}
      </span>
      <Button variant="outline" size="sm" onClick={onRetry}>
        {t("Retry")}
      </Button>
    </div>
  );
}
