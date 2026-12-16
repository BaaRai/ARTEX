"use client";

import * as React from "react";

import Link from "next/link";
import { useSearchParams } from "next/navigation";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowLeftIcon, ArrowUpRightIcon, ShieldAlertIcon } from "lucide-react";
import { toast } from "sonner";

import { CopyButton } from "@/components/copy-button";
import { FindingRetestPanel } from "@/components/finding-retest-panel";
import { FindingTrafficPanel } from "@/components/finding-traffic-panel";
import { Markdown } from "@/components/markdown";
import { ReadErrorNotice } from "@/components/read-error-notice";
import { ScrollToEndArea } from "@/components/scroll-to-bottom-button";
import { StatusBadge } from "@/components/status-badge";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger } from "@/components/ui/select";
import { Separator } from "@/components/ui/separator";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useQueryState } from "@/hooks/use-query-state";
import { intlLocale, t } from "@/i18n";
import { ApiError, api } from "@/lib/api";
import { findingReportMarkdown } from "@/lib/finding-report";
import { findingReturnHref } from "@/lib/navigation";
import { OPENED_RECORD, refreshQueries, writeQueryData } from "@/lib/query/client";
import { queryKeys } from "@/lib/query/keys";
import { usePendingVariables } from "@/lib/query/use-pending";
import { statusMeta } from "@/lib/status";
import type { Finding, FindingReportState, FindingStatus, Severity } from "@/lib/types";

import {
  FINDING_PATCH_KEY,
  FINDING_REPORT_STATES,
  type FindingPatch,
  REPORT_STATE_META,
  ReportStateBadge,
  VerificationBadge,
  withPendingPatches,
} from "../_components/findings-table";
import { FindingLineageView } from "./lineage";

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];
const FINDING_STATUSES: FindingStatus[] = [
  "pending",
  "in_progress",
  "confirmed",
  "resolved",
  "fixed",
  "false_positive",
  "ignored",
  "duplicate",
  "risk_accepted",
];

function fmtTime(ts: string) {
  return new Date(ts).toLocaleString(intlLocale);
}

// FieldRow is one label/value line in the right-hand status panel.
function FieldRow({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-start justify-between gap-3 py-2.5">
      <span className="shrink-0 pt-0.5 text-xs text-muted-foreground">{label}</span>
      <div className="flex min-w-0 flex-col items-end gap-1 text-right text-sm">{children}</div>
    </div>
  );
}

function FindingDetailInner() {
  const searchParams = useSearchParams();
  const id = searchParams.get("id") ?? "";
  const backHref = findingReturnHref(searchParams.get("from_task") ?? searchParams.get("context_task"));
  const contextTaskId = searchParams.get("context_task") ?? "";
  const [tab, setTab] = useQueryState("tab", "overview", ["overview", "lineage"]);

  const queryClient = useQueryClient();
  const findingKey = React.useMemo(() => queryKeys.getFinding(id, contextTaskId || undefined), [contextTaskId, id]);
  const findingQuery = useQuery({
    queryKey: findingKey,
    queryFn: () => api.getFinding(id, contextTaskId || undefined),
    enabled: !!id,
    ...OPENED_RECORD,
  });
  const missing = findingQuery.error instanceof ApiError && findingQuery.error.status === 404;
  const pendingPatches = usePendingVariables<{ finding: Finding; patch: FindingPatch }>(FINDING_PATCH_KEY);
  const finding = missing || !findingQuery.data ? null : withPendingPatches(findingQuery.data, pendingPatches);
  const loaded = !id || !findingQuery.isPending;
  const load = React.useCallback(
    () => void refreshQueries(queryClient, { queryKey: findingKey }),
    [findingKey, queryClient],
  );

  const patchFinding = useMutation({
    mutationKey: FINDING_PATCH_KEY,
    scope: { id: "patch-finding" },
    mutationFn: ({ finding: f, patch }: { finding: Finding; patch: FindingPatch; key: typeof findingKey }) => {
      const findingId = f.finding_id as string;
      if ("severity" in patch) return api.setFindingSeverity(findingId, patch.severity);
      if ("status" in patch) return api.setFindingStatus(findingId, patch.status);
      return api.setFindingReportState(findingId, patch.report_state);
    },
    onSuccess: async (updated, { patch, key }) => {
      await writeQueryData<Finding>(queryClient, key, (current) => current && updated);
      for (const queryKey of [
        queryKeys.findingsPageAll(),
        queryKeys.findingGroupsAll(),
        queryKeys.findingAssetTreeAll(),
      ])
        queryClient.removeQueries({ queryKey, type: "inactive" });
      if ("severity" in patch)
        toast.success(t('Severity changed to "{label}"', { label: statusMeta("severity", patch.severity).label }));
      else if ("status" in patch)
        toast.success(t('Status changed to "{label}"', { label: statusMeta("finding", patch.status).label }));
      else
        toast.success(t('Report stage changed to "{label}"', { label: REPORT_STATE_META[patch.report_state].label }));
    },
    onError: (e, { key }) => {
      toast.error(t("Update failed: {error}", { error: e.message }));
      void refreshQueries(queryClient, { queryKey: key });
    },
  });
  const change = (patch: FindingPatch) => {
    if (finding && !finding.inherited)
      patchFinding.mutate({ finding: { ...finding, finding_id: finding.finding_id ?? id }, patch, key: findingKey });
  };
  const changeSeverity = (next: Severity) => next !== finding?.severity && change({ severity: next });
  const changeStatus = (next: FindingStatus) => next !== finding?.status && change({ status: next });
  const changeReportState = (next: FindingReportState) =>
    next !== (finding?.report_state ?? "none") && change({ report_state: next });

  const readError = findingQuery.isError && (
    <ReadErrorNotice error={findingQuery.error} onRetry={() => void findingQuery.refetch()} />
  );

  if (!finding) {
    return (
      <div className="flex flex-1 flex-col items-center justify-center gap-3 p-10 text-center">
        {(!missing && readError) || (
          <p className="text-muted-foreground">{loaded ? t("Finding {id} not found", { id }) : t("Loading…")}</p>
        )}
        {loaded && (
          <Button asChild variant="outline">
            <Link href={backHref}>
              <ArrowLeftIcon /> {t("Back to findings")}
            </Link>
          </Button>
        )}
      </div>
    );
  }

  const title = finding.name || finding.vulnclass || t("Uncategorized");
  const report = findingReportMarkdown(finding);

  return (
    <Tabs value={tab} onValueChange={setTab} className="flex flex-1 flex-col gap-0">
      {/* Sticky header */}
      <header className="sticky top-0 z-10 flex flex-col gap-2 border-b bg-background/95 px-4 py-2.5 backdrop-blur lg:px-6">
        <div className="flex flex-wrap items-center gap-2">
          <SidebarTrigger className="-ml-1" />
          <Button asChild variant="ghost" size="icon" className="size-7">
            <Link href={backHref}>
              <ArrowLeftIcon />
            </Link>
          </Button>
          <ShieldAlertIcon className="size-4 text-muted-foreground" />
          <h1 className="max-w-md truncate text-sm font-semibold" title={title}>
            {title}
          </h1>
          <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs text-muted-foreground">#{finding.id}</code>
          <Separator orientation="vertical" className="mx-1 h-4" />
          <StatusBadge domain="severity" value={finding.severity} dot />
          <StatusBadge domain="finding" value={finding.status} dot />
          <ReportStateBadge state={finding.report_state} />
          <VerificationBadge finding={finding} />
          {finding.inherited && finding.source_task_id && (
            <Badge variant="outline">{t("Source task #{id} · read-only", { id: finding.source_task_id })}</Badge>
          )}
        </div>
        <TabsList>
          <TabsTrigger value="overview">{t("Overview")}</TabsTrigger>
          <TabsTrigger value="lineage">{t("Exploration graph")}</TabsTrigger>
        </TabsList>
      </header>

      {/* Tab content */}
      <div className="flex-1 p-4 lg:p-6">
        {readError && <div className="mb-4">{readError}</div>}
        {/* Overview: left (digest + evidence) / right (status panel) */}
        <TabsContent value="overview" className="mt-0">
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
            {/* Left column */}
            <div className="flex flex-col gap-4 lg:col-span-2">
              <Card>
                <CardHeader>
                  <CardTitle className="text-sm">{t("Digest")}</CardTitle>
                </CardHeader>
                <CardContent>
                  <p className="text-sm leading-relaxed whitespace-pre-wrap">{finding.summary || t("(no digest)")}</p>
                </CardContent>
              </Card>
              <FindingRetestPanel key={id} findingId={id} readOnly={finding.inherited} onCompleted={load} />
              <Card>
                <CardHeader>
                  <CardTitle className="text-sm">{t("Evidence / PoC")}</CardTitle>
                </CardHeader>
                <CardContent>
                  {finding.evidence ? (
                    <ScrollToEndArea
                      contentKey={finding.evidence}
                      viewportClassName="max-h-[46vh] rounded-md bg-muted px-3 py-2"
                    >
                      <pre className="font-mono text-xs whitespace-pre-wrap">{finding.evidence}</pre>
                    </ScrollToEndArea>
                  ) : (
                    <p className="text-sm text-muted-foreground">{t("(no evidence)")}</p>
                  )}
                </CardContent>
              </Card>
              {finding.counterevidence?.trim() && (
                <Card>
                  <CardHeader>
                    <CardTitle className="text-sm">{t("Counterevidence")}</CardTitle>
                  </CardHeader>
                  <CardContent>
                    <p className="text-sm leading-relaxed whitespace-pre-wrap">{finding.counterevidence}</p>
                  </CardContent>
                </Card>
              )}
              {finding.confidence_rationale?.trim() && (
                <Card>
                  <CardHeader>
                    <CardTitle className="text-sm">{t("Confidence rationale")}</CardTitle>
                  </CardHeader>
                  <CardContent>
                    <p className="text-sm leading-relaxed whitespace-pre-wrap">{finding.confidence_rationale}</p>
                  </CardContent>
                </Card>
              )}
              <FindingTrafficPanel
                key={id}
                findingId={id}
                contextTask={contextTaskId || undefined}
                readOnly={finding.inherited}
                onChanged={load}
              />
              {/* Below evidence: detailed report (rendered Markdown) */}
              <Card>
                <CardHeader className="flex-row items-center justify-between">
                  <CardTitle className="text-sm">{t("Detailed report")}</CardTitle>
                  {report && <CopyButton text={report} successMessage={t("Detailed report copied")} />}
                </CardHeader>
                <CardContent>
                  {readError && <div className="mb-4">{readError}</div>}
                  {finding.report_stale ? (
                    <Alert>
                      <AlertDescription>
                        {t("Traffic evidence has changed; the detailed report is pending an update.")}
                      </AlertDescription>
                    </Alert>
                  ) : null}
                  {report ? (
                    <ScrollToEndArea
                      contentKey={report}
                      viewportClassName="max-h-[60vh] rounded-md border bg-muted/20 p-4"
                    >
                      <Markdown text={report} />
                    </ScrollToEndArea>
                  ) : (
                    <p className="text-sm text-muted-foreground">{t("No detailed report yet.")}</p>
                  )}
                </CardContent>
              </Card>
            </div>

            {/* Right column: status panel */}
            <Card className="h-fit lg:sticky lg:top-24">
              <CardHeader>
                <CardTitle className="text-sm">{t("Status")}</CardTitle>
              </CardHeader>
              <CardContent className="divide-y">
                {/* Vulnerability ID */}
                <FieldRow label={t("Vulnerability ID")}>
                  <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs text-muted-foreground">
                    #{finding.id}
                  </code>
                </FieldRow>

                {/* Severity */}
                <FieldRow label={t("Severity")}>
                  {finding.inherited ? (
                    <StatusBadge domain="severity" value={finding.severity} dot />
                  ) : (
                    <Select value={finding.severity} onValueChange={(v) => changeSeverity(v as Severity)}>
                      <SelectTrigger size="sm" className="h-7 w-auto border-none px-1 shadow-none focus-visible:ring-0">
                        <StatusBadge domain="severity" value={finding.severity} dot />
                      </SelectTrigger>
                      <SelectContent position="popper" align="end">
                        <SelectGroup>
                          {SEVERITIES.map((sv) => (
                            <SelectItem key={sv} value={sv}>
                              {statusMeta("severity", sv).label}
                            </SelectItem>
                          ))}
                        </SelectGroup>
                      </SelectContent>
                    </Select>
                  )}
                </FieldRow>

                {/* Triage status */}
                <FieldRow label={t("Triage status")}>
                  {finding.inherited ? (
                    <StatusBadge domain="finding" value={finding.status} dot />
                  ) : (
                    <Select value={finding.status} onValueChange={(v) => changeStatus(v as FindingStatus)}>
                      <SelectTrigger size="sm" className="h-7 w-auto border-none px-1 shadow-none focus-visible:ring-0">
                        <StatusBadge domain="finding" value={finding.status} dot />
                      </SelectTrigger>
                      <SelectContent position="popper" align="end">
                        <SelectGroup>
                          {FINDING_STATUSES.map((st) => (
                            <SelectItem key={st} value={st}>
                              {statusMeta("finding", st).label}
                            </SelectItem>
                          ))}
                        </SelectGroup>
                      </SelectContent>
                    </Select>
                  )}
                </FieldRow>

                <FieldRow label={t("Report stage")}>
                  {finding.inherited ? (
                    <ReportStateBadge state={finding.report_state} />
                  ) : (
                    <Select
                      value={finding.report_state ?? "none"}
                      onValueChange={(v) => changeReportState(v as FindingReportState)}
                    >
                      <SelectTrigger size="sm" className="h-7 w-auto border-none px-1 shadow-none focus-visible:ring-0">
                        <ReportStateBadge state={finding.report_state} />
                      </SelectTrigger>
                      <SelectContent position="popper" align="end">
                        <SelectGroup>
                          {FINDING_REPORT_STATES.map((st) => (
                            <SelectItem key={st} value={st}>
                              {REPORT_STATE_META[st].label}
                            </SelectItem>
                          ))}
                        </SelectGroup>
                      </SelectContent>
                    </Select>
                  )}
                </FieldRow>

                {/* Verification: automated outcome; the note explains any state other than verified */}
                {finding.verification_status && (
                  <FieldRow label={t("Verification")}>
                    <VerificationBadge finding={finding} />
                    {finding.verification_status !== "verified" && finding.verification_note?.trim() && (
                      <p className="whitespace-pre-wrap break-words text-muted-foreground text-xs">
                        {finding.verification_note}
                      </p>
                    )}
                  </FieldRow>
                )}

                {/* Vulnerability type */}
                <FieldRow label={t("Vulnerability type")}>
                  {finding.vulnclass ? (
                    <code className="wrap-anywhere rounded bg-muted px-1.5 py-0.5 font-mono text-xs">
                      {finding.vulnclass}
                    </code>
                  ) : (
                    <span className="text-muted-foreground">—</span>
                  )}
                </FieldRow>

                {/* Assets */}
                <FieldRow label={t("Assets")}>
                  {finding.assets && finding.assets.length > 0 ? (
                    <div className="flex flex-wrap justify-end gap-1">
                      {finding.assets.map((a) => (
                        <code
                          key={a.id}
                          className="max-w-full truncate rounded bg-muted px-1.5 py-0.5 font-mono text-xs sm:max-w-[16rem]"
                          title={`${a.type} · ${a.label}`}
                        >
                          {a.label}
                        </code>
                      ))}
                    </div>
                  ) : (
                    <span className="text-muted-foreground">—</span>
                  )}
                </FieldRow>

                {/* Task */}
                <FieldRow label={t("Task")}>
                  {finding.task_id ? (
                    <Link
                      href={`/function/tasks/detail?id=${finding.task_id}`}
                      className="inline-flex max-w-full items-center gap-1 text-primary hover:underline sm:max-w-[16rem]"
                      title={finding.task_description}
                    >
                      <span className="truncate">{finding.task_description || `#${finding.task_id}`}</span>
                      <ArrowUpRightIcon className="size-3 shrink-0" />
                    </Link>
                  ) : (
                    <span className="text-muted-foreground">{t("— (task deleted)")}</span>
                  )}
                </FieldRow>

                {/* Found at */}
                <FieldRow label={t("Found at")}>
                  <span className="tabular-nums">{fmtTime(finding.ts)}</span>
                </FieldRow>
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* Exploration graph: the attack chain traced back from the task's initial node to this finding's node */}
        <TabsContent value="lineage" className="mt-0">
          <FindingLineageView findingId={finding.id} />
        </TabsContent>
      </div>
    </Tabs>
  );
}

// useSearchParams must sit under a Suspense boundary for static export.
export default function FindingDetailPage() {
  return (
    <React.Suspense fallback={null}>
      <FindingDetailInner />
    </React.Suspense>
  );
}
