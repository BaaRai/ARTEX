"use client";

import * as React from "react";

import Link from "next/link";

import {
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  ExternalLink,
  Loader2,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";

import { ScopeApprovalBanner } from "@/app/(main)/function/tasks/detail/_components/scope-approval-banner";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { api } from "@/lib/api";
import { setVisibleInterval } from "@/lib/polling";
import { toneClasses } from "@/lib/status";
import type { Finding, Task } from "@/lib/types";
import { cn } from "@/lib/utils";

import {
  elapsedLabel,
  friendlyTaskStatus,
  isActiveStatus,
  plainAdvice,
  severityLabel,
  sortFindings,
} from "../_lib/checks";

const SEVERITY_BADGE: Record<string, string> = {
  critical: "border-rose-600 bg-rose-600 text-white",
  high: toneClasses.red,
  medium: toneClasses.amber,
  low: toneClasses.slate,
};

function shownFindings(items: Finding[]): Finding[] {
  return sortFindings(items.filter((finding) => finding.status !== "false_positive"));
}

function findingsSummary(items: Finding[]): {
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
} {
  const counts = { total: items.length, critical: 0, high: 0, medium: 0, low: 0 };
  for (const finding of items) {
    if (finding.severity === "critical") counts.critical += 1;
    else if (finding.severity === "high") counts.high += 1;
    else if (finding.severity === "medium") counts.medium += 1;
    else if (finding.severity === "low") counts.low += 1;
  }
  return counts;
}

function Verdict({ counts, active }: { counts: ReturnType<typeof findingsSummary>; active: boolean }) {
  if (counts.total === 0) {
    if (active) {
      return (
        <div className="rounded-xl border bg-card p-5">
          <p className="font-medium">No problems confirmed yet</p>
          <p className="mt-1 text-muted-foreground text-sm">
            This is normal while the check is still running. Results will appear here automatically.
          </p>
        </div>
      );
    }
    return (
      <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-5">
        <div className="flex items-center gap-2 font-medium text-emerald-700 dark:text-emerald-300">
          <CheckCircle2 className="size-5" />
          No confirmed problems were found
        </div>
        <p className="mt-1 text-muted-foreground text-sm">
          This is good news, but no automated check can prove a system is completely safe. Keep software updated and ask
          for a new check after big changes.
        </p>
      </div>
    );
  }
  if (counts.critical > 0 || counts.high > 0) {
    return (
      <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 p-5">
        <div className="flex items-center gap-2 font-medium text-rose-700 dark:text-rose-300">
          <ShieldAlert className="size-5" />
          Important problems were found
        </div>
        <p className="mt-1 text-muted-foreground text-sm">
          Fix the items marked "Fix immediately" or "Fix soon" first. If you are not technical, send the full report to
          your developer or hosting provider.
        </p>
      </div>
    );
  }
  return (
    <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-5">
      <div className="flex items-center gap-2 font-medium text-amber-800 dark:text-amber-200">
        <AlertTriangle className="size-5" />
        Some smaller problems were found
      </div>
      <p className="mt-1 text-muted-foreground text-sm">
        These are worth fixing, but they are not usually an emergency. Share the full report with whoever maintains the
        site.
      </p>
    </div>
  );
}

export function SimpleRun({ taskId, onNew }: { taskId: string; onNew: () => void }) {
  const [task, setTask] = React.useState<Task | null>(null);
  const [findings, setFindings] = React.useState<Finding[]>([]);
  const [error, setError] = React.useState("");
  const [reloadKey, setReloadKey] = React.useState(0);
  const active = task ? isActiveStatus(task.status) : true;

  // biome-ignore lint/correctness/useExhaustiveDependencies: reloadKey forces a fresh load after a retry.
  React.useEffect(() => {
    let live = true;
    const load = async () => {
      try {
        const next = await api.task(taskId);
        if (!live) return;
        setTask(next);
        setError("");
        api
          .findings(taskId)
          .then((items) => {
            if (live) setFindings(items);
          })
          .catch(() => undefined);
      } catch (e) {
        if (live) setError((e as Error).message || "Could not load this check.");
      }
    };
    void load();
    if (!active) {
      return () => {
        live = false;
      };
    }
    const stop = setVisibleInterval(load, 6_000);
    return () => {
      live = false;
      stop();
    };
  }, [taskId, active, reloadKey]);

  const items = shownFindings(findings);
  const counts = findingsSummary(items);
  const status = friendlyTaskStatus(task?.status ?? "created");
  const reportHref = `/function/tasks/detail?id=${encodeURIComponent(taskId)}&tab=report`;
  const consoleHref = `/function/tasks/detail?id=${encodeURIComponent(taskId)}`;

  return (
    <div className="space-y-5">
      <Button variant="ghost" size="sm" className="-ml-2" onClick={onNew}>
        <ArrowLeft className="size-4" />
        Start another check
      </Button>

      <div className="space-y-2">
        <div className="flex flex-wrap items-center gap-2">
          <Badge
            variant="outline"
            className={active ? "border-blue-500/30 bg-blue-500/10 text-blue-700 dark:text-blue-300" : ""}
          >
            {active ? <Loader2 className="size-3 animate-spin" /> : null}
            {status.label}
          </Badge>
          {task?.created_unix ? (
            <span className="text-muted-foreground text-xs">Started {elapsedLabel(task.created_unix)} ago</span>
          ) : null}
        </div>
        <h1 className="font-semibold text-2xl tracking-tight sm:text-3xl">{task?.name?.trim() || "Security check"}</h1>
        <p className="text-muted-foreground text-sm">{status.hint}</p>
      </div>

      <ScopeApprovalBanner taskId={taskId} />

      {error ? (
        <Card className="border-destructive/40">
          <CardContent className="flex flex-wrap items-center justify-between gap-3 py-4">
            <p className="text-sm">{error}</p>
            <Button variant="outline" size="sm" onClick={() => setReloadKey((value) => value + 1)}>
              <RefreshCw className="size-4" />
              Try again
            </Button>
          </CardContent>
        </Card>
      ) : null}

      <Verdict counts={counts} active={active} />

      {counts.total > 0 ? (
        <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
          {(["critical", "high", "medium", "low"] as const).map((severity) => (
            <div key={severity} className="rounded-lg border bg-card px-3 py-2">
              <p className="text-muted-foreground text-xs capitalize">{severity}</p>
              <p className="font-semibold text-lg">{counts[severity]}</p>
            </div>
          ))}
        </div>
      ) : null}

      {items.length > 0 ? (
        <div className="space-y-3">
          <h2 className="font-medium text-lg">What was found</h2>
          {items.map((finding) => {
            const advice = plainAdvice(finding);
            return (
              <Card key={finding.id}>
                <CardHeader>
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <CardTitle className="text-base leading-snug">{advice.title}</CardTitle>
                    <Badge className={cn("shrink-0", SEVERITY_BADGE[finding.severity] ?? "")}>
                      {severityLabel(finding.severity)}
                    </Badge>
                  </div>
                  <CardDescription>
                    {finding.name?.trim() || finding.vulnclass}
                    {finding.ts ? ` - found ${new Date(finding.ts).toLocaleString()}` : ""}
                  </CardDescription>
                </CardHeader>
                <CardContent className="space-y-2 text-sm">
                  <p>
                    <span className="font-medium">What this means: </span>
                    {advice.what}
                  </p>
                  <p>
                    <span className="font-medium">What to do: </span>
                    {advice.todo}
                  </p>
                  {finding.summary?.trim() ? (
                    <details className="pt-1">
                      <summary className="cursor-pointer text-muted-foreground text-xs hover:text-foreground">
                        Technical details
                      </summary>
                      <pre className="mt-2 max-h-64 overflow-auto whitespace-pre-wrap break-words rounded-md bg-muted p-3 text-xs">
                        {finding.summary}
                      </pre>
                    </details>
                  ) : null}
                </CardContent>
              </Card>
            );
          })}
        </div>
      ) : null}

      {active ? (
        <Card>
          <CardContent className="flex items-start gap-3 py-4 text-sm">
            <Loader2 className="mt-0.5 size-4 shrink-0 animate-spin text-muted-foreground" />
            <div>
              <p className="font-medium">The check is still working</p>
              <p className="text-muted-foreground">
                This can take 10-30 minutes. You can close this page; the check keeps running and you can find it again
                under "Recent checks".
              </p>
            </div>
          </CardContent>
        </Card>
      ) : null}

      <Card>
        <CardHeader>
          <CardTitle className="text-base">What to do next</CardTitle>
          <CardDescription>Share the technical report with whoever fixes your website or server.</CardDescription>
        </CardHeader>
        <CardContent className="flex flex-wrap gap-2">
          <Button asChild>
            <Link href={reportHref} prefetch={false}>
              <ShieldCheck className="size-4" />
              Open the full report
            </Link>
          </Button>
          <Button asChild variant="outline">
            <Link href={consoleHref} prefetch={false}>
              <ExternalLink className="size-4" />
              Open the advanced console
            </Link>
          </Button>
        </CardContent>
      </Card>
    </div>
  );
}
