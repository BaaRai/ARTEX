"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ShieldAlertIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { POLL, refreshQueries } from "@/lib/query/client";
import { queryKeys } from "@/lib/query/keys";
import { pendingScopeApprovals, type ScopeApproval } from "@/lib/scope-approval";

// Agent-added scope rows only cover the task until an operator promotes them;
// without this banner the worker just 403s.
export function ScopeApprovalBanner({ taskId }: { taskId: string }) {
  const queryClient = useQueryClient();
  const scope = useQuery({
    queryKey: queryKeys.taskScope(taskId),
    queryFn: () => api.taskScope(taskId),
    select: (result) => (Array.isArray(result.scope) ? result.scope : []),
    refetchInterval: 15_000,
    ...POLL,
  });
  // A 503 without an asset store is expected; an unknown list renders nothing.
  const rows = scope.isError ? [] : (scope.data ?? null);

  const approve = useMutation({
    mutationFn: async ({ task, targets }: { task: string; targets: ScopeApproval[] }) => {
      for (const target of targets) await api.addTaskScope(task, target.kind, target.value);
    },
    onSuccess: () => toast.success(t("Scope approved. Worker egress opens on the task's next command.")),
    onError: () => toast.error(t("Failed to approve scope.")),
    // Approve all can fail part way; always show what the server now holds, and a
    // failed refresh must not turn a successful approval into an error toast.
    onSettled: (_data, _error, { task }) => refreshQueries(queryClient, { queryKey: queryKeys.taskScope(task) }),
  });
  const busy = approve.isPending;

  const pending = rows ? pendingScopeApprovals(rows, taskId) : [];
  if (!rows || pending.length === 0) return null;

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
      <div className="flex max-h-24 min-w-0 flex-wrap items-center gap-1 overflow-y-auto">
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
              onClick={() => approve.mutate({ task: taskId, targets: [target] })}
            >
              {t("Approve")}
            </Button>
          </span>
        ))}
      </div>
      {pending.length > 1 && (
        <Button size="xs" disabled={busy} onClick={() => approve.mutate({ task: taskId, targets: pending })}>
          {t("Approve all")}
        </Button>
      )}
    </div>
  );
}
