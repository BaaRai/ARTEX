"use client";

import * as React from "react";

import { RefreshCwIcon, TargetIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { formatShortDateTime } from "@/lib/format";
import { setVisibleInterval } from "@/lib/polling";
import type { ReassessmentItem, ReassessmentPlan } from "@/lib/types";

function itemActionLabel(item: ReassessmentItem): string {
  return item.action === "reopen_cell" ? t("Reopened cell") : t("Target asset");
}

function ItemRow({ item }: { item: ReassessmentItem }) {
  return (
    <div className="flex flex-col gap-1 rounded-md border px-2.5 py-1.5 text-xs">
      <div className="flex flex-wrap items-center gap-2">
        <Badge variant="outline" className="text-[11px]">
          {itemActionLabel(item)}
        </Badge>
        {item.new ? (
          <Badge variant="secondary" className="text-[11px]">
            {t("New")}
          </Badge>
        ) : null}
        {item.asset_id ? <span className="text-muted-foreground font-mono">#{item.asset_id}</span> : null}
        <code className="min-w-0 flex-1 truncate font-mono" title={item.surface}>
          {item.surface}
        </code>
        <span className="text-muted-foreground tabular-nums">
          {t("Priority {priority}", { priority: item.priority })}
        </span>
      </div>
      <div className="text-muted-foreground flex flex-wrap gap-2">
        {item.type ? <span>{item.type}</span> : null}
        {item.risk_area ? <span className="font-mono">{item.risk_area}</span> : null}
        {item.previous_state ? <span>{t("Previous state: {state}", { state: item.previous_state })}</span> : null}
        {item.reason ? <span>{t("Why: {reason}", { reason: item.reason })}</span> : null}
      </div>
    </div>
  );
}

// TaskReassessmentCard requests a bounded re-check of the target: newly
// recognized subdomains/endpoints and priority endpoints already in scope. It
// shows the last persisted plan and lets the operator request another sweep.
export function TaskReassessmentCard({ taskId }: { taskId: string }) {
  const [plan, setPlan] = React.useState<ReassessmentPlan | null>(null);
  const [busy, setBusy] = React.useState(false);
  const [err, setErr] = React.useState("");
  const taskIdRef = React.useRef(taskId);
  const requestGen = React.useRef(0);
  const mutationGen = React.useRef(0);
  taskIdRef.current = taskId;

  const load = React.useCallback(() => {
    const gen = requestGen.current;
    return api
      .taskReassessment(taskId)
      .then((next) => {
        if (taskIdRef.current === taskId && requestGen.current === gen) setPlan(next);
      })
      .catch(() => {
        // Degrade gracefully: an unavailable asset store or transient failure
        // leaves the card empty until the next poll or manual request.
      });
  }, [taskId]);

  React.useEffect(() => {
    requestGen.current += 1;
    mutationGen.current += 1;
    setPlan(null);
    setBusy(false);
    setErr("");
    void load();
    return setVisibleInterval(load, 15000);
  }, [load]);

  const request = async () => {
    const mutation = ++mutationGen.current;
    requestGen.current += 1;
    setBusy(true);
    setErr("");
    try {
      const next = await api.requestTaskReassessment(taskId, {});
      if (taskIdRef.current === taskId && mutationGen.current === mutation) {
        // Invalidate any GET that started before the POST response was applied.
        requestGen.current += 1;
        setPlan(next);
      }
    } catch (e) {
      if (taskIdRef.current === taskId && mutationGen.current === mutation) setErr((e as Error).message);
    } finally {
      if (taskIdRef.current === taskId && mutationGen.current === mutation) setBusy(false);
    }
  };

  const hasPlan = plan != null && Boolean(plan.requested_at) && !plan.requested_at?.startsWith("0001-01-01");

  return (
    <Card>
      <CardHeader className="flex-row items-center justify-between gap-2 space-y-0">
        <CardTitle className="flex items-center gap-2 text-base">
          <TargetIcon className="size-4 text-sky-500" /> {t("Target reassessment")}
        </CardTitle>
        <Button size="sm" variant="outline" disabled={busy} onClick={() => void request()}>
          <RefreshCwIcon className={busy ? "size-3.5 animate-spin" : "size-3.5"} />
          {busy ? t("Requesting…") : t("Reassess now")}
        </Button>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {err ? <p className="text-xs text-red-500">{err}</p> : null}
        {!hasPlan ? (
          <p className="text-muted-foreground text-xs">{t("No reassessment requested yet.")}</p>
        ) : (
          <>
            <div className="text-muted-foreground flex flex-wrap items-center gap-2 text-xs">
              <span>{t("Last requested {time}", { time: formatShortDateTime(plan.requested_at) })}</span>
              {plan.reason ? <Badge variant="outline">{plan.reason}</Badge> : null}
              {plan.mode ? <Badge variant="secondary">{plan.mode}</Badge> : null}
            </div>
            <div className="flex flex-wrap gap-1.5 text-xs">
              <span className="bg-muted rounded px-1.5 py-0.5">
                {t("New assets {count}", { count: plan.new_assets })}
              </span>
              <span className="bg-muted rounded px-1.5 py-0.5">
                {t("Important endpoints {count}", { count: plan.important_endpoints })}
              </span>
              <span className="bg-muted rounded px-1.5 py-0.5">
                {t("Reopened cells {count}", { count: plan.reopened })}
              </span>
              <span className="bg-muted rounded px-1.5 py-0.5">
                {t("Selected {count}", { count: plan.items.length })}
              </span>
            </div>
            {plan.items.length > 0 ? (
              <div className="flex flex-col gap-1.5">
                {plan.items.map((item, index) => (
                  <ItemRow
                    key={`${item.action}-${item.surface}-${item.risk_area ?? ""}-${item.actor ?? ""}-${index}`}
                    item={item}
                  />
                ))}
              </div>
            ) : (
              <p className="text-muted-foreground text-xs">{t("No targets selected.")}</p>
            )}
            {plan.omitted > 0 ? (
              <p className="text-muted-foreground text-xs">
                {t("{count} more candidate(s) were left out of this bounded pass.", { count: plan.omitted })}
              </p>
            ) : null}
          </>
        )}
      </CardContent>
    </Card>
  );
}
