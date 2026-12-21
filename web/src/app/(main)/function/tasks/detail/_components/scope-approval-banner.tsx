"use client";

import { useCallback, useEffect, useRef, useState } from "react";

import { ChevronDownIcon, ShieldAlertIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { setVisibleInterval } from "@/lib/polling";
import { pendingScopeApprovals, type ScopeApproval } from "@/lib/scope-approval";
import type { TaskEgressGrant, TaskScopeRow } from "@/lib/types";
import { cn } from "@/lib/utils";

const SCOPE_BANNER_INLINE_LIMIT = 6;
// The bulk approve endpoint rejects more ids than this in one request.
const SCOPE_APPROVE_BATCH = 200;

// Agent-added scope rows only cover the task until an operator promotes them;
// without this banner the worker just 403s.
export function ScopeApprovalBanner({ taskId, onAddScope }: { taskId: string; onAddScope: () => void }) {
  const [rows, setRows] = useState<TaskScopeRow[] | null>(null);
  const [egress, setEgress] = useState<TaskEgressGrant[]>([]);
  const [busy, setBusy] = useState(false);
  const [expanded, setExpanded] = useState(false);
  const [loadError, setLoadError] = useState("");
  const loadedTaskID = useRef<string | null>(null);
  const requestSeq = useRef(0);

  const load = useCallback(() => {
    const seq = ++requestSeq.current;
    return (
      api
        .taskScope(taskId)
        .then((result) => {
          if (seq !== requestSeq.current) return;
          setRows(Array.isArray(result.scope) ? result.scope : []);
          setEgress(Array.isArray(result.egress) ? result.egress : []);
          setLoadError("");
        })
        // A transient read error must not hide a known pending list: keep the
        // last rows and offer a retry instead of rendering nothing.
        .catch((e: unknown) => {
          if (seq === requestSeq.current) {
            setLoadError(e instanceof Error ? e.message : t("Scope refresh failed"));
          }
        })
    );
  }, [taskId]);

  useEffect(() => {
    if (loadedTaskID.current !== taskId) {
      loadedTaskID.current = taskId;
      setRows(null);
      setEgress([]);
      setLoadError("");
    }
    void load();
    const stop = setVisibleInterval(load, 15_000);
    return stop;
  }, [taskId, load]);

  const pending = rows ? pendingScopeApprovals(rows, taskId, egress) : [];
  if (!rows && !loadError) return null;
  if (rows && pending.length === 0 && !loadError) return null;
  // A long list (an agent can add hundreds of hosts) stays folded: the banner sits in
  // the sticky page header, and every row it takes comes out of the tab below it.
  const collapsible = pending.length > SCOPE_BANNER_INLINE_LIMIT;

  const approve = async (targets: ScopeApproval[]) => {
    const ids = [...new Set(targets.flatMap((target) => target.ids))];
    // Inherited-only targets carry no row id in this task: approving them
    // here means promoting the validated target into this task's own scope
    // (the server re-validates the single add), because a grant in the
    // source task opens no egress here.
    const inheritedOnly = targets.filter((target) => target.ids.length === 0);
    setBusy(true);
    try {
      // The server re-reads every row and re-derives its target, so a stale
      // banner cannot create an ip/cidr twin. It also rejects more than 200
      // ids per request, so a long pending list is sent in batches.
      let approved = 0;
      const failed: string[] = [];
      let warning = "";
      for (let i = 0; i < ids.length; i += SCOPE_APPROVE_BATCH) {
        const result = await api.approveTaskScopeBulk(taskId, ids.slice(i, i + SCOPE_APPROVE_BATCH));
        approved += result.approved;
        failed.push(...result.failed.map((entry) => entry.error));
        // Grants saved but the blocked intents could not be reopened: the
        // success stands, the operator still needs to know a rerun may help.
        if (result.warning) warning = result.warning;
      }
      // Another operator may have removed an inherited entry since the banner
      // loaded: re-read and promote only the targets still pending.
      let stillInherited = inheritedOnly;
      if (inheritedOnly.length > 0) {
        try {
          const fresh = await api.taskScope(taskId);
          const stillPending = new Set(
            pendingScopeApprovals(
              Array.isArray(fresh.scope) ? fresh.scope : [],
              taskId,
              Array.isArray(fresh.egress) ? fresh.egress : [],
            ).map((target) => target.key),
          );
          stillInherited = inheritedOnly.filter((target) => stillPending.has(target.key));
        } catch {
          stillInherited = [];
          failed.push(t("Scope refresh failed"));
        }
      }
      for (const target of stillInherited) {
        try {
          await api.addTaskScope(taskId, target.kind, target.value, "Approved inherited scope");
          approved++;
        } catch (e) {
          failed.push(e instanceof Error ? e.message : t("Failed to approve scope."));
        }
      }
      if (approved > 0) {
        toast.success(t("Scope approved. Worker egress opens on the task's next command."));
      } else if (ids.length === 0 && inheritedOnly.length === 0) {
        toast.info(t("These entries are inherited from a source task; approve them in that task."));
      } else {
        toast.info(t("Scope was already approved or is no longer pending."));
      }
      if (warning) {
        toast.warning(warning);
      }
      if (failed.length > 0) {
        toast.error(t("Some entries could not be approved: {error}", { error: failed[0] }));
      }
    } catch {
      toast.error(t("Failed to approve scope."));
    } finally {
      // A failed refresh must not turn a successful approval into an error toast.
      const seq = ++requestSeq.current;
      await api.taskScope(taskId).then(
        (result) => {
          if (seq !== requestSeq.current) return;
          setRows(Array.isArray(result.scope) ? result.scope : []);
          setEgress(Array.isArray(result.egress) ? result.egress : []);
          setLoadError("");
        },
        () => undefined,
      );
      setBusy(false);
    }
  };

  return (
    <div
      role="alert"
      className="fade-in slide-in-from-top-1 flex shrink-0 animate-in flex-wrap items-center gap-x-2 gap-y-1 border-amber-500/40 border-b bg-amber-500/10 px-4 py-1.5 text-amber-900 text-xs duration-200 dark:text-amber-200"
    >
      <ShieldAlertIcon className="size-3.5 shrink-0" />
      {rows ? (
        <>
          <span className="font-semibold">{t("Scope approval needed")}</span>
          <span>
            {t(
              "Unapproved scope entries: {count}. Worker egress is deny-by-default, and an unapproved entry grants nothing until an operator approves it.",
              { count: pending.length },
            )}
          </span>
        </>
      ) : null}
      {loadError && (
        <span className="inline-flex items-center gap-1">
          {t("Scope refresh failed: {error}", { error: loadError })}
          <Button size="xs" variant="outline" onClick={() => void load()}>
            {t("Retry")}
          </Button>
        </span>
      )}
      {rows && (
        <>
          <button type="button" className="underline underline-offset-2" onClick={onAddScope}>
            {t("Add scope")}
          </button>
          {collapsible && (
            <Button size="xs" variant="outline" aria-expanded={expanded} onClick={() => setExpanded((open) => !open)}>
              <ChevronDownIcon className={cn("transition-transform", expanded && "rotate-180")} />
              {expanded ? t("Collapse") : t("Expand")}
            </Button>
          )}
          {pending.length > 1 && (
            <Button size="xs" disabled={busy} onClick={() => void approve(pending)}>
              {t("Approve all")}
            </Button>
          )}
          <div
            className={cn(
              "flex max-h-24 min-w-0 basis-full flex-wrap items-center gap-1 overflow-y-auto",
              collapsible && !expanded && "hidden",
            )}
          >
            {pending.map((target) => (
              <span
                key={target.key}
                className="inline-flex items-center gap-1 rounded-md border border-amber-500/40 bg-background/60 py-0.5 pr-0.5 pl-1.5"
              >
                <span className="font-mono">{target.label}</span>
                <Button
                  size="xs"
                  variant="outline"
                  disabled={busy}
                  aria-label={t("Approve {value}", { value: target.label })}
                  onClick={() => void approve([target])}
                >
                  {t("Approve")}
                </Button>
              </span>
            ))}
          </div>
        </>
      )}
    </div>
  );
}
