"use client";

import { useEffect, useRef, useState } from "react";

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

// Agent-added scope rows only cover the task until an operator promotes them;
// without this banner the worker just 403s.
export function ScopeApprovalBanner({ taskId }: { taskId: string }) {
  const [rows, setRows] = useState<TaskScopeRow[] | null>(null);
  const [egress, setEgress] = useState<TaskEgressGrant[]>([]);
  const [busy, setBusy] = useState(false);
  const [expanded, setExpanded] = useState(false);
  const [loadError, setLoadError] = useState("");
  const [retry, setRetry] = useState(0);
  const loadedTaskID = useRef<string | null>(null);
  const requestSeq = useRef(0);

  useEffect(() => {
    let live = true;
    if (loadedTaskID.current !== taskId) {
      loadedTaskID.current = taskId;
      setRows(null);
      setEgress([]);
      setLoadError("");
    }
    const load = () => {
      const seq = ++requestSeq.current;
      return (
        api
          .taskScope(taskId)
          .then((result) => {
            if (!live || seq !== requestSeq.current) return;
            setRows(Array.isArray(result.scope) ? result.scope : []);
            setEgress(Array.isArray(result.egress) ? result.egress : []);
            setLoadError("");
          })
          // A transient read error must not hide a known pending list: keep the
          // last rows and offer a retry instead of rendering nothing.
          .catch((e: unknown) => {
            if (live && seq === requestSeq.current) {
              setLoadError(e instanceof Error ? e.message : t("Scope refresh failed"));
            }
          })
      );
    };
    void load();
    const stop = setVisibleInterval(load, 15_000);
    return () => {
      live = false;
      stop();
    };
  }, [taskId, retry]);

  const pending = rows ? pendingScopeApprovals(rows, taskId, egress) : [];
  if (!rows && !loadError) return null;
  if (rows && pending.length === 0 && !loadError) return null;
  // A long list (an agent can add hundreds of hosts) stays folded: the banner sits in
  // the sticky page header, and every row it takes comes out of the tab below it.
  const collapsible = pending.length > SCOPE_BANNER_INLINE_LIMIT;

  const approve = async (targets: ScopeApproval[]) => {
    const ids = [...new Set(targets.flatMap((target) => target.ids))];
    if (ids.length === 0) {
      toast.info(t("These entries are inherited from a source task; approve them in that task."));
      return;
    }
    setBusy(true);
    try {
      // One request: the server re-reads every row and re-derives its target,
      // so a stale banner cannot create an ip/cidr twin.
      const result = await api.approveTaskScopeBulk(taskId, ids);
      if (result.approved > 0) {
        toast.success(t("Scope approved. Worker egress opens on the task's next command."));
      } else {
        toast.info(t("Scope was already approved or is no longer pending."));
      }
      if (result.failed.length > 0) {
        toast.error(t("Some entries could not be approved: {error}", { error: result.failed[0].error }));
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
      <span className="font-semibold">{t("Scope approval needed")}</span>
      <span>
        {t(
          "Unapproved scope entries: {count}. Worker egress is deny-by-default, and an unapproved entry grants nothing until an operator approves it.",
          { count: pending.length },
        )}
      </span>
      {loadError && (
        <span className="inline-flex items-center gap-1">
          {t("Scope refresh failed: {error}", { error: loadError })}
          <Button size="xs" variant="outline" onClick={() => setRetry((n) => n + 1)}>
            {t("Retry")}
          </Button>
        </span>
      )}
      <a href="#test-scope-add" className="underline underline-offset-2">
        {t("Add scope")}
      </a>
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
    </div>
  );
}
