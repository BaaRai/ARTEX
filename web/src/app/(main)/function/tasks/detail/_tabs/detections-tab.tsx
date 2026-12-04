"use client";

import * as React from "react";

import { ChevronLeftIcon, ChevronRightIcon } from "lucide-react";

import { DetectionBadge } from "@/components/detection-badge";
import { FindingDetectionPanel } from "@/components/finding-detection-panel";
import { StatusBadge } from "@/components/status-badge";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card";
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty";
import { Separator } from "@/components/ui/separator";
import { Skeleton } from "@/components/ui/skeleton";
import { api } from "@/lib/api";
import type { DetectionCoverage, DetectionFilter, Finding, FindingsPage } from "@/lib/types";

const PAGE_SIZE = 20;

function findingLabel(finding: Finding) {
  return finding.name?.trim() || finding.vulnclass.trim() || "Uncategorized";
}

export function DetectionsTab({ taskId }: { taskId: string }) {
  const [page, setPage] = React.useState(1);
  const [data, setData] = React.useState<FindingsPage | null>(null);
  const [selectedId, setSelectedId] = React.useState("");
  const [error, setError] = React.useState("");
  const [filter, setFilter] = React.useState<DetectionFilter>("all");
  const [coverage, setCoverage] = React.useState<DetectionCoverage | null>(null);
  const [refreshVersion, setRefreshVersion] = React.useState(0);
  const refresh = React.useCallback(() => setRefreshVersion((version) => version + 1), []);

  // Only this task's own findings, including those without graph nodes. The summaries come with the page, so the
  // badges need no per-row requests; the coverage line is one more request. Wait for each poll to finish.
  React.useEffect(() => {
    let disposed = false;
    let timer: ReturnType<typeof setTimeout>;
    async function load() {
      try {
        const [result, cov] = await Promise.all([
          api.findingsPage({ task: taskId, page, pageSize: PAGE_SIZE, sort: "time", detection: filter }),
          api.taskDetectionCoverage(taskId),
        ]);
        if (disposed) return;
        setCoverage(cov);
        const lastPage = Math.max(1, Math.ceil(result.total / PAGE_SIZE));
        if (page > lastPage) {
          setPage(lastPage);
          return;
        }
        setData(result);
        setSelectedId((current) =>
          result.items.some((finding) => finding.id === current) ? current : (result.items[0]?.id ?? ""),
        );
        setError("");
      } catch (e) {
        if (!disposed) setError((e as Error).message);
      } finally {
        if (!disposed) timer = setTimeout(() => void load(), 3000);
      }
    }
    void refreshVersion; // Refresh the badges and the coverage immediately after a run completes.
    void load();
    return () => {
      disposed = true;
      clearTimeout(timer);
    };
  }, [taskId, page, filter, refreshVersion]);

  const loaded = data?.page === page;
  const findings = loaded ? data.items : [];
  const selected = findings.find((finding) => finding.id === selectedId);

  return (
    <div className="flex flex-col gap-4">
      {error ? (
        <Alert variant="destructive">
          <AlertDescription>
            Failed to load task detections: {error}
            <Button variant="outline" size="sm" onClick={refresh}>
              Retry
            </Button>
          </AlertDescription>
        </Alert>
      ) : null}
      <Card>
        <CardHeader>
          <CardTitle>Detection coverage</CardTitle>
          <CardDescription>
            Counts the vulnerabilities this task found itself, by the latest detection run of each. Vulnerabilities
            inherited from related tasks are not counted.
          </CardDescription>
        </CardHeader>
        <CardContent className="grid grid-cols-2 gap-3 sm:grid-cols-4">
          {[
            ["Vulnerabilities", coverage?.findings_total],
            ["With a validated rule", coverage?.with_validated],
            ["Telemetry gaps", coverage?.telemetry_gaps],
            ["Rules (validated)", coverage ? `${coverage.rules_total} (${coverage.validated_rules})` : undefined],
          ].map(([label, value]) => (
            <div key={String(label)} className="flex flex-col gap-1">
              <span className="text-muted-foreground text-xs">{label}</span>
              <span className="font-medium text-2xl tabular-nums">{value ?? "–"}</span>
            </div>
          ))}
        </CardContent>
      </Card>
      <div className="grid items-start gap-4 lg:grid-cols-[minmax(16rem,22rem)_minmax(0,1fr)]">
        <Card className="min-w-0">
          <CardHeader>
            <CardTitle>Select a vulnerability{data ? ` · ${data.total}` : ""}</CardTitle>
            <CardDescription>
              View the detection rules of this task's vulnerabilities, or generate them.
            </CardDescription>
            <div className="flex flex-wrap gap-2 pt-1">
              {(
                [
                  ["none", "No detection"],
                  ["gap", "Telemetry gap"],
                ] as const
              ).map(([value, label]) => (
                <Button
                  key={value}
                  size="sm"
                  variant={filter === value ? "secondary" : "outline"}
                  aria-pressed={filter === value}
                  onClick={() => {
                    setFilter(filter === value ? "all" : value);
                    setPage(1);
                  }}
                >
                  {label}
                </Button>
              ))}
            </div>
          </CardHeader>
          <CardContent className="flex max-h-[32rem] flex-col overflow-y-auto">
            {!loaded && !error ? <Skeleton className="h-24 w-full" /> : null}
            {findings.map((finding, index) => (
              <React.Fragment key={finding.id}>
                {index > 0 ? <Separator className="my-1" /> : null}
                <Button
                  variant={finding.id === selectedId ? "secondary" : "ghost"}
                  className="h-auto w-full shrink-0 flex-col items-start gap-2 whitespace-normal py-3 text-left"
                  aria-label={`Select vulnerability: ${findingLabel(finding)}`}
                  aria-pressed={finding.id === selectedId}
                  onClick={() => setSelectedId(finding.id)}
                >
                  <span className="line-clamp-2 break-words">{findingLabel(finding)}</span>
                  <span className="flex flex-wrap items-center gap-2">
                    <StatusBadge domain="severity" value={finding.severity} dot />
                    <StatusBadge domain="finding" value={finding.status} dot />
                    <DetectionBadge summary={finding.detection_summary} />
                  </span>
                </Button>
              </React.Fragment>
            ))}
            {loaded && findings.length === 0 ? (
              <Empty>
                <EmptyHeader>
                  <EmptyTitle>
                    {filter === "all" ? "No vulnerabilities yet" : "No vulnerabilities in this state"}
                  </EmptyTitle>
                  <EmptyDescription>
                    {filter === "all"
                      ? "Once this task discovers vulnerabilities, you can generate detections for them here."
                      : "Clear the filter to see every vulnerability of this task."}
                  </EmptyDescription>
                </EmptyHeader>
              </Empty>
            ) : null}
          </CardContent>
          {data && data.total > PAGE_SIZE ? (
            <CardFooter className="justify-between gap-2">
              <Button
                variant="outline"
                size="icon-sm"
                aria-label="Previous page of vulnerabilities"
                disabled={page === 1}
                onClick={() => setPage(page - 1)}
              >
                <ChevronLeftIcon />
              </Button>
              <span className="text-muted-foreground text-xs">
                Page {page} / {Math.ceil(data.total / PAGE_SIZE)}
              </span>
              <Button
                variant="outline"
                size="icon-sm"
                aria-label="Next page of vulnerabilities"
                disabled={page * PAGE_SIZE >= data.total}
                onClick={() => setPage(page + 1)}
              >
                <ChevronRightIcon />
              </Button>
            </CardFooter>
          ) : null}
        </Card>
        {selected ? (
          <div className="flex min-w-0 flex-col gap-4">
            <h2 className="min-w-0 break-words font-medium">{findingLabel(selected)}</h2>
            <p className="line-clamp-3 break-words text-muted-foreground text-sm">{selected.summary}</p>
            <FindingDetectionPanel
              key={selected.id}
              findingId={selected.finding_id || selected.id}
              findingName={findingLabel(selected)}
              readOnly={selected.inherited}
              onCompleted={refresh}
            />
          </div>
        ) : null}
      </div>
    </div>
  );
}
