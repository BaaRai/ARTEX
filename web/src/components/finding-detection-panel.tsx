"use client";

import * as React from "react";

import Link from "next/link";

import { ArrowUpRightIcon, ShieldCheckIcon, SquareIcon } from "lucide-react";
import { toast } from "sonner";

import { CopyButton } from "@/components/copy-button";
import { FindingDetectionDialog } from "@/components/finding-detection-dialog";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty";
import { Skeleton } from "@/components/ui/skeleton";
import { Spinner } from "@/components/ui/spinner";
import { api } from "@/lib/api";
import {
  hitsLabel,
  isNativeVariant,
  nestRules,
  RULE_BODY_PREVIEW_LINES,
  ruleFormatLabels,
  ruleStageLabels,
  ruleValidationLabels,
} from "@/lib/finding-detections";
import type { DetectionRule, FindingDetection } from "@/lib/types";
import { useDetectionEnabled } from "@/lib/use-detection-enabled";

const statusLabels: Record<FindingDetection["status"], string> = {
  pending: "Waiting to start",
  running: "Running",
  completed: "Completed",
  failed: "Failed",
  stopped: "Stopped",
};
const outcomeLabels: Record<string, string> = {
  validated: "Validated",
  partial: "Partly validated",
  telemetry_gap: "Telemetry gap",
  unvalidated: "Unvalidated",
  no_rules: "No rules",
};

function active(r: FindingDetection) {
  return r.status === "pending" || r.status === "running";
}

function validationVariant(v: DetectionRule["validation"]) {
  if (v === "validated") return "default" as const;
  if (v === "noisy" || v === "syntax_error") return "destructive" as const;
  return "secondary" as const;
}

// One rule. Every text it shows (title, coverage, techniques, body) is model output derived from target data:
// it is rendered as plain text, never as HTML or Markdown, and the copy button copies the plain body.
function RuleCard({ rule, nested = false }: { rule: DetectionRule; nested?: boolean }) {
  const lines = rule.body.split("\n").length;
  return (
    <div className={`flex min-w-0 flex-col gap-2 rounded-lg border p-3 ${nested ? "ml-4 border-dashed" : ""}`}>
      <div className="flex flex-wrap items-center gap-2">
        <Badge variant="outline">{ruleStageLabels[rule.stage] ?? rule.stage}</Badge>
        <Badge variant="outline">{ruleFormatLabels[rule.format] ?? rule.format}</Badge>
        <Badge variant={validationVariant(rule.validation)}>
          {ruleValidationLabels[rule.validation] ?? rule.validation}
        </Badge>
        {rule.format !== "sigma" || rule.positive_hits != null || rule.baseline_hits != null ? (
          <span className="text-muted-foreground text-xs">{hitsLabel(rule.positive_hits, rule.baseline_hits)}</span>
        ) : null}
      </div>
      {isNativeVariant(rule) ? (
        <p className="text-muted-foreground text-xs">
          Native variant of the rule above, written by the model from that Sigma rule. It is not validated: no server
          compiler or workspace query checks it.
        </p>
      ) : null}
      {rule.title ? <p className="whitespace-pre-wrap break-words font-medium text-sm">{rule.title}</p> : null}
      <p className="break-words text-muted-foreground text-xs">
        {[rule.data_source && `source ${rule.data_source}`, rule.technology && `technology ${rule.technology}`]
          .filter(Boolean)
          .join(" · ")}
      </p>
      {rule.attack_techniques.length > 0 ? (
        <div className="flex flex-wrap gap-1">
          {rule.attack_techniques.map((t) => (
            <Badge key={t} variant="secondary" className="font-mono">
              {t}
            </Badge>
          ))}
        </div>
      ) : null}
      {rule.coverage ? <p className="whitespace-pre-wrap break-words text-sm">{rule.coverage}</p> : null}
      <details className="min-w-0" open={lines <= RULE_BODY_PREVIEW_LINES}>
        <summary className="cursor-pointer text-sm">
          Rule body ({lines} {lines === 1 ? "line" : "lines"})
        </summary>
        <div className="mt-2 flex flex-col gap-2">
          <div>
            <CopyButton text={rule.body} successMessage="Rule copied" label="Copy rule" />
          </div>
          <pre className="max-h-96 overflow-auto whitespace-pre rounded-md bg-muted p-3 font-mono text-xs">
            {rule.body}
          </pre>
        </div>
      </details>
    </div>
  );
}

export function FindingDetectionPanel({
  findingId,
  findingName,
  readOnly = false,
  linkToFinding = true,
  onCompleted,
}: {
  findingId: string;
  findingName?: string;
  readOnly?: boolean;
  linkToFinding?: boolean; // the details page is the finding; the task tab links to it
  onCompleted?: () => void;
}) {
  const enabled = useDetectionEnabled();
  const [items, setItems] = React.useState<FindingDetection[] | null>(null);
  const [rules, setRules] = React.useState<DetectionRule[]>([]);
  const [error, setError] = React.useState("");
  const [open, setOpen] = React.useState(false);
  const [stopping, setStopping] = React.useState(false);
  const requestSeq = React.useRef(0);
  const previousItems = React.useRef<FindingDetection[]>([]);

  const load = React.useCallback(async () => {
    const seq = ++requestSeq.current;
    try {
      const [runs, ruleRows] = await Promise.all([
        api.findingDetections(findingId),
        api.findingDetectionRules(findingId),
      ]);
      if (seq !== requestSeq.current) return;
      const completed = previousItems.current.some(
        (item) => active(item) && runs.some((row) => row.id === item.id && !active(row)),
      );
      previousItems.current = runs;
      setItems(runs);
      setRules(ruleRows);
      setError("");
      if (completed) onCompleted?.();
    } catch (e) {
      if (seq === requestSeq.current) setError((e as Error).message);
    }
  }, [findingId, onCompleted]);

  React.useEffect(() => {
    if (!enabled) return;
    void load();
    return () => {
      requestSeq.current++;
    };
  }, [enabled, load]);

  React.useEffect(() => {
    if (error || !items?.some(active)) return;
    const timer = setTimeout(() => void load(), 3000);
    return () => clearTimeout(timer);
  }, [error, items, load]);

  if (!enabled) return null; // switched off (or unknown): nothing of the feature is shown

  const running = items?.find(active);
  const nodes = nestRules(rules);
  const rulesRun = rules[0]?.detection_id;

  async function stop(run: FindingDetection) {
    setStopping(true);
    try {
      await api.stopFindingDetection(run.id);
      void load();
    } catch (e) {
      toast.error(`Failed to stop the run: ${(e as Error).message}`);
    } finally {
      setStopping(false);
    }
  }

  return (
    <Card>
      <CardHeader className="flex flex-row flex-wrap items-start justify-between gap-3">
        <div className="flex min-w-0 flex-col gap-1.5">
          <CardTitle>Detections</CardTitle>
          <CardDescription>
            Detection rules for this vulnerability, validated against lab telemetry. Never shown to the planner or the
            workers.
          </CardDescription>
          {linkToFinding ? (
            <Button asChild variant="link" size="sm" className="h-auto justify-start p-0">
              <Link href={`/function/findings/detail?id=${encodeURIComponent(findingId)}`}>
                <span className="break-words text-left">
                  Vulnerability #{findingId}
                  {findingName ? ` · ${findingName}` : ""}
                </span>
                <ArrowUpRightIcon data-icon="inline-end" />
              </Link>
            </Button>
          ) : null}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {running ? (
            <>
              <Badge variant="secondary">
                <Spinner data-icon="inline-start" aria-hidden="true" />
                {statusLabels[running.status]}
              </Badge>
              {running.conversation_id != null ? (
                <Button asChild variant="outline" size="sm">
                  <Link href={`/chat?c=${encodeURIComponent(String(running.conversation_id))}`}>View session</Link>
                </Button>
              ) : null}
              {!readOnly ? (
                <Button variant="outline" size="sm" disabled={stopping} onClick={() => void stop(running)}>
                  <SquareIcon data-icon="inline-start" />
                  Stop
                </Button>
              ) : null}
            </>
          ) : null}
          {!running && !readOnly ? (
            <Button size="sm" onClick={() => setOpen(true)} disabled={items === null || !!error}>
              <ShieldCheckIcon data-icon="inline-start" />
              Generate detections
            </Button>
          ) : null}
        </div>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {error ? (
          <Alert variant="destructive">
            <AlertDescription>
              Failed to load detections: {error}
              <Button variant="outline" size="sm" onClick={() => void load()}>
                Retry
              </Button>
            </AlertDescription>
          </Alert>
        ) : null}
        {!error && items === null ? <Skeleton className="h-16 w-full" /> : null}
        {!error && items?.length === 0 ? (
          <Empty>
            <EmptyHeader>
              <EmptyTitle>No detection generated</EmptyTitle>
              <EmptyDescription>
                Generate detections to get validated rules, and a list of the telemetry this attack left no trace in.
              </EmptyDescription>
            </EmptyHeader>
          </Empty>
        ) : null}
        {!error && nodes.length > 0 ? (
          <div className="flex flex-col gap-2">
            <h3 className="font-medium text-sm">Rules{rulesRun != null ? ` from run #${rulesRun}` : ""}</h3>
            {nodes.map(({ rule, children }) => (
              <div key={rule.id} className="flex min-w-0 flex-col gap-2">
                <RuleCard rule={rule} />
                {children.map((child) => (
                  <RuleCard key={child.id} rule={child} nested />
                ))}
              </div>
            ))}
          </div>
        ) : null}
        {!error && items && items.length > 0 ? (
          <div className="flex flex-col gap-2">
            <h3 className="font-medium text-sm">Run history</h3>
            {items.map((item) => (
              <div key={item.id} className="flex min-w-0 flex-col gap-2 rounded-lg border p-3">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge variant={item.status === "failed" || item.status === "stopped" ? "destructive" : "secondary"}>
                    {item.status === "completed" && item.outcome
                      ? (outcomeLabels[item.outcome] ?? item.outcome)
                      : statusLabels[item.status]}
                  </Badge>
                  <span className="text-muted-foreground text-xs">
                    #{item.id} · {item.trigger_kind === "auto" ? "automatic · " : ""}
                    {new Date(item.created_at).toLocaleString()}
                  </span>
                  {item.conversation_id != null ? (
                    <Button asChild variant="ghost" size="sm" className="ml-auto">
                      <Link href={`/chat?c=${encodeURIComponent(String(item.conversation_id))}`}>View session</Link>
                    </Button>
                  ) : null}
                </div>
                {item.status === "completed" && item.summary ? (
                  <p className="whitespace-pre-wrap break-words text-sm">{item.summary}</p>
                ) : null}
                {item.error ? (
                  <p className="whitespace-pre-wrap break-words text-destructive text-sm">{item.error}</p>
                ) : null}
                {item.notes ? (
                  <p className="whitespace-pre-wrap break-words text-muted-foreground text-xs">Notes: {item.notes}</p>
                ) : null}
              </div>
            ))}
          </div>
        ) : null}
      </CardContent>
      {open ? (
        <FindingDetectionDialog
          findingId={findingId}
          findingName={findingName}
          onClose={() => setOpen(false)}
          onStarted={(run) => {
            requestSeq.current++;
            const rows = [run, ...previousItems.current.filter((item) => item.id !== run.id)];
            previousItems.current = rows;
            setItems(rows);
            setError("");
            void load();
          }}
        />
      ) : null}
    </Card>
  );
}
