import { AlertCircleIcon, CheckCircle2Icon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { t } from "@/i18n";
import type { AssetSyncResult, AssetSyncStatus } from "@/lib/types";

/** Connection state of a data source. */
export function StatusBadge({ status, loading }: { status: AssetSyncStatus | null; loading: boolean }) {
  if (loading || !status) return <Badge variant="secondary">{t("Checking…")}</Badge>;
  if (!status.exists) return <Badge variant="destructive">{t("Not created")}</Badge>;
  if (!status.configured) return <Badge variant="outline">{t("Not configured")}</Badge>;
  if (!status.enabled) return <Badge variant="outline">{t("Not enabled")}</Badge>;
  if (status.reachable)
    return (
      <Badge className="bg-emerald-600 hover:bg-emerald-600">
        <CheckCircle2Icon className="me-1 size-3" /> {t("Connected")}
      </Badge>
    );
  return (
    <Badge variant="destructive">
      <AlertCircleIcon className="me-1 size-3" /> {t("Unreachable")}
    </Badge>
  );
}

/** Counts, companies, warnings and errors of a finished sync. */
export function SyncResult({ result }: { result: AssetSyncResult }) {
  const synced = result.synced ?? {};
  const labels: Record<string, string> = { subdomain: t("Subdomain"), service: t("Service"), app: t("App"), ip: "IP" };
  return (
    <div className="space-y-2 rounded-md border bg-muted/40 p-3 text-sm">
      <div className="flex flex-wrap gap-3">
        {Object.entries(synced).map(([k, v]) => (
          <Badge key={k} variant="secondary">
            {labels[k] ?? k}: {v}
          </Badge>
        ))}
      </div>
      {result.companies && result.companies.length > 0 && (
        <p className="text-muted-foreground">
          {t("Companies created/updated: {names}", { names: result.companies.join(", ") })}
        </p>
      )}
      {result.warnings && result.warnings.length > 0 && (
        <ul className="list-inside list-disc text-amber-600 dark:text-amber-500">
          {result.warnings.map((wm) => (
            <li key={wm}>{wm}</li>
          ))}
        </ul>
      )}
      {result.errors && result.errors.length > 0 && (
        <ul className="list-inside list-disc text-destructive">
          {result.errors.slice(0, 20).map((em) => (
            <li key={em}>{em}</li>
          ))}
          {result.errors.length > 20 && <li>{t("… {count} errors in total", { count: result.errors.length })}</li>}
        </ul>
      )}
    </div>
  );
}
