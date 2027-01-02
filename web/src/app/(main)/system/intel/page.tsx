"use client";

import * as React from "react";

import { useQuery } from "@tanstack/react-query";
import {
  ActivityIcon,
  AlertTriangleIcon,
  CheckCircle2Icon,
  ChevronDownIcon,
  ChevronRightIcon,
  DownloadCloudIcon,
  FingerprintIcon,
  GitBranchIcon,
  PackageIcon,
  ScrollTextIcon,
  ShieldCheckIcon,
} from "lucide-react";

import { ReadErrorNotice } from "@/components/read-error-notice";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Progress } from "@/components/ui/progress";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { queryKeys } from "@/lib/query/keys";
import { useReadState } from "@/lib/query/use-fresh-read";
import type { IntelDeployState, IntelFingerprint, IntelOverview, IntelSourceInfo } from "@/lib/types";
import { cn } from "@/lib/utils";

import { initIntelPageState, intelPageReducer } from "./_state/intel-page.reducer";

const TABS = ["freshness", "fingerprints", "attack", "deployment"] as const;

const fmtDateTime = (ts?: string) => (ts ? ts.replace("T", " ").replace(/Z$/, " UTC") : "—");

function VerdictBadge({ verdict }: { verdict: string }) {
  const variant = verdict.startsWith("PASSED") ? "default" : verdict === "BLOCKED" ? "destructive" : "secondary";
  return (
    <Badge variant={variant}>
      {verdict === "PASSED" || verdict.startsWith("PASSED") ? (
        <CheckCircle2Icon />
      ) : verdict === "BLOCKED" ? (
        <AlertTriangleIcon />
      ) : null}
      {verdict}
    </Badge>
  );
}

function Stat({ label, value, tone }: { label: string; value?: string | null; tone?: "warn" | "ok" }) {
  // Blank means "the record does not say": a missing or whitespace-only value
  // renders the placeholder instead of an empty cell.
  const shown = value && value.trim() ? value : "—";
  return (
    <div className="flex flex-col gap-0.5 rounded-lg border border-border/60 bg-muted/30 px-3 py-2">
      <span className="text-muted-foreground text-xs">{label}</span>
      <span
        className={cn(
          "font-mono font-semibold text-sm",
          tone === "warn" && "text-amber-600 dark:text-amber-400",
          tone === "ok" && "text-emerald-600 dark:text-emerald-400",
        )}
      >
        {shown}
      </span>
    </div>
  );
}

function FreshnessPanel({
  overview,
  showHints,
  onToggleHints,
}: {
  overview: IntelOverview;
  showHints: boolean;
  onToggleHints: () => void;
}) {
  const f = overview.freshness;
  const kevAge = f.kev.date_released ? fmtDateTime(f.kev.date_released) : "—";
  return (
    <div className="space-y-4">
      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="flex items-center gap-2 text-base">
            <DownloadCloudIcon className="size-4" />
            {t("Threat intel sync")}
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          {!f.available ? (
            <p className="text-muted-foreground text-sm">
              {t("No hints pack on this deployment — run scripts/kev_sync_stub.py to populate.")}
            </p>
          ) : (
            <>
              <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
                <Stat label={t("Pack generated")} value={f.generated_at} tone={f.stale ? "warn" : "ok"} />
                <Stat
                  label={t("Pack age")}
                  value={`${f.pack_age_days}d / ${f.max_pack_age_days}d`}
                  tone={f.stale ? "warn" : "ok"}
                />
                <Stat label="KEV" value={f.kev.catalog_version} tone="ok" />
                <Stat label="KEV count" value={String(f.kev.count)} />
              </div>
              <p className="text-muted-foreground text-xs">
                {t("KEV released: {ts}", { ts: kevAge })} ·{" "}
                {t("attack pack: {ts} ({n} entries)", {
                  ts: f.attack_pack.generated_at || "—",
                  n: f.attack_pack.entries,
                })}
              </p>
              <div>
                <div className="mb-1 flex items-center justify-between text-muted-foreground text-xs">
                  <span>{t("Freshness budget")}</span>
                  <span>
                    {f.pack_age_days} / {f.max_pack_age_days} {t("days")}
                  </span>
                </div>
                <Progress value={f.pack_age_days} max={Math.max(f.max_pack_age_days, 1)} />
              </div>
            </>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="flex items-center gap-2 text-base">
            <PackageIcon className="size-4" />
            {t("Knowledge packs")}
          </CardTitle>
        </CardHeader>
        <CardContent>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t("Source")}</TableHead>
                <TableHead>{t("Title")}</TableHead>
                <TableHead className="text-end">{t("Entries")}</TableHead>
                <TableHead>{t("License")}</TableHead>
                <TableHead>{t("Retrieved")}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {f.sources.map((s: IntelSourceInfo) => (
                <TableRow key={s.source}>
                  <TableCell className="font-mono">{s.source}</TableCell>
                  <TableCell>
                    {s.source_url ? (
                      <a
                        className="underline underline-offset-2 hover:text-primary"
                        href={s.source_url}
                        rel="noreferrer"
                        target="_blank"
                      >
                        {s.title}
                      </a>
                    ) : (
                      s.title
                    )}
                  </TableCell>
                  <TableCell className="text-end font-mono">{s.entries}</TableCell>
                  <TableCell className="text-muted-foreground text-xs">{s.license}</TableCell>
                  <TableCell className="font-mono text-xs">{s.retrieved_at}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="flex items-center gap-2 text-base">
            <ShieldCheckIcon className="size-4" />
            {t("CVE hints ({n})", { n: f.hints.length })}
            <Button
              aria-label={t("Toggle hints")}
              aria-pressed={showHints}
              className="ms-auto size-7"
              onClick={onToggleHints}
              size="icon"
              variant="ghost"
            >
              {showHints ? <ChevronDownIcon className="size-4" /> : <ChevronRightIcon className="size-4" />}
            </Button>
          </CardTitle>
        </CardHeader>
        <CardContent className={showHints ? "" : "hidden"}>
          {f.hints.length === 0 ? (
            <p className="text-muted-foreground text-sm">{t("No CVE hints in this pack.")}</p>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>CVE</TableHead>
                  <TableHead>{t("Vendor product")}</TableHead>
                  <TableHead>{t("Target")}</TableHead>
                  <TableHead>{t("Required action")}</TableHead>
                  <TableHead>{t("Date added")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {f.hints.map((h) => (
                  <TableRow key={`${h.cve_id}-${h.target}`}>
                    <TableCell className="font-mono text-xs">{h.cve_id}</TableCell>
                    <TableCell>{h.vendor_product}</TableCell>
                    <TableCell className="font-mono text-xs">{h.target}</TableCell>
                    <TableCell className="text-xs">{h.required_action}</TableCell>
                    <TableCell className="font-mono text-xs">{h.date_added}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

function FingerprintRow({ fp, expanded }: { fp: IntelFingerprint; expanded: boolean }) {
  const probes = Object.entries(fp.probe_paths ?? {});
  return (
    <div className="rounded-lg border border-border/60">
      <div className="flex flex-wrap items-center gap-2 px-3 py-2 text-sm">
        <FingerprintIcon className="size-4 text-muted-foreground" />
        <span className="font-mono">{fp.url}</span>
        <Badge variant={fp.status >= 200 && fp.status < 300 ? "secondary" : "outline"}>{fp.status}</Badge>
        <span className="text-muted-foreground text-xs">{fp.title || fp.server || fp.content_type}</span>
        {fp.warnings?.length ? (
          <Badge variant="destructive">
            <AlertTriangleIcon />
            {t("{n} warnings", { n: fp.warnings.length })}
          </Badge>
        ) : null}
        <span className="ms-auto font-mono text-muted-foreground text-xs">{fp.created_at}</span>
      </div>
      {expanded ? (
        <div className="space-y-2 border-border/60 border-t px-3 py-2 text-xs">
          <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
            <Stat label="Final URL" value={fp.final_url} />
            <Stat label="Canonical host" value={fp.canonical_host} />
            <Stat label="Server" value={fp.server} />
            <Stat label="Content type" value={fp.content_type} />
          </div>
          {probes.length > 0 ? (
            <div>
              <p className="mb-1 text-muted-foreground">{t("Probe paths")}</p>
              <div className="flex flex-wrap gap-1">
                {probes.map(([path, code]) => (
                  <Badge key={path} variant={fp.probe_exists?.[path] ? "default" : "outline"}>
                    {path} → {code}
                  </Badge>
                ))}
              </div>
            </div>
          ) : null}
          {fp.warnings?.length ? (
            <ul className="list-disc space-y-0.5 ps-4 text-amber-600 dark:text-amber-400">
              {fp.warnings.map((w) => (
                <li key={w}>{w}</li>
              ))}
            </ul>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}

function FingerprintsPanel({ overview }: { overview: IntelOverview }) {
  const [expanded, setExpanded] = React.useState<string | null>(null);
  return (
    <div className="space-y-3">
      {overview.fingerprints.length === 0 ? (
        <Card>
          <CardContent className="py-6 text-muted-foreground text-sm">
            {t("No target fingerprints recorded yet — they appear after the first fingerprint run on a task.")}
          </CardContent>
        </Card>
      ) : (
        overview.fingerprints.map((group) =>
          group.facts.map((fp) => (
            <div key={`${group.task_id}-${fp.fact_id}`}>
              <button
                className="mb-1 flex items-center gap-1 font-medium text-sm hover:text-primary"
                onClick={() => setExpanded(expanded === group.task_id ? null : group.task_id)}
                type="button"
              >
                {expanded === group.task_id ? (
                  <ChevronDownIcon className="size-4" />
                ) : (
                  <ChevronRightIcon className="size-4" />
                )}
                {t("Task {id}", { id: group.task_id })}
              </button>
              <FingerprintRow fp={fp} expanded={expanded === group.task_id} />
            </div>
          )),
        )
      )}
    </div>
  );
}

function AttackPanel({ overview }: { overview: IntelOverview }) {
  const c = overview.cwe_mapping;
  const coverage = c.findings_total > 0 ? Math.round((c.findings_mapped / c.findings_total) * 100) : 0;
  const entries = Object.entries(c.mapped_cwes ?? {}).sort((a, b) => b[1] - a[1]);
  return (
    <div className="space-y-4">
      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="flex items-center gap-2 text-base">
            <GitBranchIcon className="size-4" />
            {t("ATT&CK / CWE mapping coverage")}
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
            <Stat label={t("Findings")} value={String(c.findings_total)} />
            <Stat label={t("Mapped")} value={String(c.findings_mapped)} tone="ok" />
            <Stat label={t("Coverage")} value={`${coverage}%`} tone={coverage >= 80 ? "ok" : "warn"} />
          </div>
          <Progress value={coverage} />
          {c.unmapped_vulnclasses.length > 0 ? (
            <div>
              <p className="mb-1 text-muted-foreground text-xs">{t("Unmapped vulnclasses")}</p>
              <div className="flex flex-wrap gap-1">
                {c.unmapped_vulnclasses.map((vc) => (
                  <Badge key={vc} variant="destructive">
                    {vc}
                  </Badge>
                ))}
              </div>
            </div>
          ) : null}
        </CardContent>
      </Card>
      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-base">{t("Findings per CWE")}</CardTitle>
        </CardHeader>
        <CardContent>
          {entries.length === 0 ? (
            <p className="text-muted-foreground text-sm">{t("No CWE-mapped findings yet.")}</p>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>CWE</TableHead>
                  <TableHead className="text-end">{t("Findings")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {entries.map(([cwe, n]) => (
                  <TableRow key={cwe}>
                    <TableCell className="font-mono">{cwe}</TableCell>
                    <TableCell className="text-end font-mono">{n}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

const STAGE_ORDER = [
  "idle",
  "checking",
  "downloading",
  "verifying_sha256",
  "auditing",
  "awaiting_approval",
  "deploying",
  "healthy",
] as const;

/**
 * SKILL.md §一.2's progress card: the persisted deployment state, its five
 * container health checks and the binding fields a deploy is judged by (§七.1).
 * An absent or unreadable record is shown as such — never as a blank stage.
 */
function DeployStateCard({ state }: { state: IntelDeployState }) {
  const stage = state.current_stage;
  const stageIndex = STAGE_ORDER.indexOf(stage as (typeof STAGE_ORDER)[number]);
  const health = Object.entries(state.health_checks ?? {});
  return (
    <Card>
      <CardHeader className="pb-2">
        <CardTitle className="flex items-center gap-2 text-base">
          <ActivityIcon className="size-4" />
          {t("Deployment state")}
          <Badge
            className="ms-auto"
            variant={state.available ? (state.unsettled ? "outline" : "secondary") : "destructive"}
          >
            {state.available ? stage || t("Unconfirmed") : t("No record")}
          </Badge>
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-3">
        {!state.available ? (
          <p className="text-muted-foreground text-sm">{t("No deploy_state.json yet — run the gate to start one.")}</p>
        ) : (
          <>
            {stageIndex >= 0 ? (
              <div>
                <div className="mb-1 flex items-center justify-between text-muted-foreground text-xs">
                  <span>
                    {t("Stage")} {stageIndex + 1} / {STAGE_ORDER.length}
                  </span>
                  <span className="font-mono">{stage}</span>
                </div>
                <Progress value={stageIndex + 1} max={STAGE_ORDER.length} />
              </div>
            ) : null}
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
              <Stat label={t("Run")} value={state.run_id} />
              <Stat label={t("Updated")} value={fmtDateTime(state.updated_at)} />
              <Stat label={t("Source commit")} value={state.source_commit?.slice(0, 12)} />
              <Stat label={t("Approval")} value={state.approval_id} />
            </div>
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
              <Stat label={t("Target digest")} value={state.target_image_digest?.slice(0, 19)} />
              <Stat label={t("Previous digest")} value={state.previous_image_digest?.slice(0, 19)} />
              <Stat label={t("Report sha256")} value={state.report_sha256?.slice(0, 12)} />
              <Stat label={t("Rollback")} value={state.rollback_status} />
            </div>
            {health.length > 0 ? (
              <div>
                <p className="mb-1 text-muted-foreground text-xs">{t("Container health checks")}</p>
                <div className="flex flex-wrap gap-1">
                  {health.map(([name, row]) => (
                    <Badge key={name} variant={row.status === "healthy" ? "secondary" : "destructive"}>
                      {name} → {row.status}
                    </Badge>
                  ))}
                </div>
              </div>
            ) : null}
            {state.problems?.length ? (
              <div className="space-y-0.5">
                {state.problems.map((problem) => (
                  <p key={problem} className="text-amber-600 text-xs dark:text-amber-400">
                    {problem}
                  </p>
                ))}
              </div>
            ) : null}
            {state.stage_history?.length ? (
              <details className="text-xs">
                <summary className="cursor-pointer text-muted-foreground">
                  {t("Stage history ({n})", { n: state.stage_history.length })}
                </summary>
                <ul className="mt-1 space-y-0.5 font-mono text-muted-foreground">
                  {state.stage_history.map((rec) => (
                    <li key={`${rec.at}-${rec.to}`}>
                      {rec.from || "—"} → {rec.to || "—"} @ {fmtDateTime(rec.at)}
                    </li>
                  ))}
                </ul>
              </details>
            ) : null}
          </>
        )}
      </CardContent>
    </Card>
  );
}

function DeploymentPanel({ overview }: { overview: IntelOverview }) {
  const d = overview.deployment;
  return (
    <div className="space-y-4">
      <DeployStateCard state={d.deploy_state} />

      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="flex items-center gap-2 text-base">
            <PackageIcon className="size-4" />
            {t("Build identity")}
          </CardTitle>
        </CardHeader>
        <CardContent>
          <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
            <Stat label={t("Version")} value={d.version} />
            <Stat label="Commit" value={d.commit} />
            <Stat label="Go" value={d.go_version} />
            <Stat label={t("Build time")} value={fmtDateTime(d.build_time)} />
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="flex items-center gap-2 text-base">
            <ScrollTextIcon className="size-4" />
            {t("Latest gate run")}
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-2">
          {d.latest ? (
            <>
              <div className="flex items-center gap-2">
                <VerdictBadge verdict={d.latest.verdict} />
                <span className="font-mono text-sm">{d.latest.timestamp}</span>
                <span className="text-muted-foreground text-xs">
                  {t("blocked: {n}", { n: d.latest.blocked })} · {d.latest_file}
                </span>
              </div>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t("Level")}</TableHead>
                    <TableHead>{t("Check")}</TableHead>
                    <TableHead>{t("Detail")}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {(d.latest.findings ?? []).map((f, i) => (
                    <TableRow key={i}>
                      <TableCell>
                        <Badge
                          variant={f.level === "INFO" ? "secondary" : f.level === "WARN" ? "outline" : "destructive"}
                        >
                          {f.level}
                        </Badge>
                      </TableCell>
                      <TableCell className="font-mono text-xs">{f.check}</TableCell>
                      <TableCell className="text-xs">{f.detail}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </>
          ) : (
            <p className="text-muted-foreground text-sm">{t("No gate run recorded yet.")}</p>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-base">{t("Gate events")}</CardTitle>
        </CardHeader>
        <CardContent>
          {d.gate_events.length === 0 ? (
            <p className="text-muted-foreground text-sm">{t("No gate events recorded yet.")}</p>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t("Run")}</TableHead>
                  <TableHead>{t("Verdict")}</TableHead>
                  <TableHead className="text-end">{t("Blocked")}</TableHead>
                  <TableHead>{t("Report")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {d.gate_events.map((e) => (
                  <TableRow key={e.ts}>
                    <TableCell className="font-mono text-xs">{e.ts}</TableCell>
                    <TableCell>
                      <VerdictBadge verdict={e.verdict} />
                    </TableCell>
                    <TableCell className="text-end font-mono">{e.blocked}</TableCell>
                    <TableCell className="font-mono text-muted-foreground text-xs">{e.report}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-base">{t("Approvals")}</CardTitle>
        </CardHeader>
        <CardContent>
          {d.approvals.length === 0 ? (
            <p className="text-muted-foreground text-sm">{t("No approvals recorded yet.")}</p>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t("Run")}</TableHead>
                  <TableHead>{t("Decision")}</TableHead>
                  <TableHead>{t("By")}</TableHead>
                  <TableHead>SHA256</TableHead>
                  <TableHead>{t("Note")}</TableHead>
                  <TableHead>{t("When")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {d.approvals.map((a) => (
                  <TableRow key={`${a.run}-${a.ts}`}>
                    <TableCell className="font-mono text-xs">{a.run}</TableCell>
                    <TableCell>
                      <Badge variant={a.decision === "APPROVE" ? "default" : "destructive"}>{a.decision}</Badge>
                    </TableCell>
                    <TableCell>{a.by}</TableCell>
                    <TableCell className="max-w-40 truncate font-mono text-xs" title={a.content_sha256}>
                      {a.content_sha256.slice(0, 12)}…
                    </TableCell>
                    <TableCell className="max-w-56 truncate text-muted-foreground text-xs" title={a.note}>
                      {a.note ?? "—"}
                    </TableCell>
                    <TableCell className="font-mono text-xs">{a.ts}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

export default function IntelPage() {
  const query = useQuery({ queryKey: queryKeys.intelOverview(), queryFn: api.intelOverview });
  // One watcher for this key. useFreshRead would subscribe a second one to the
  // same key, and two watchers cancel each other's in-flight read — the
  // CancelledError that lands afterwards is what used to surface as the empty
  // "Load failed: " banner. The guard in ReadErrorNotice swallows it now; this
  // removes the cause.
  const read = useReadState(queryKeys.intelOverview());
  const [state, dispatch] = React.useReducer(intelPageReducer, undefined, initIntelPageState);

  return (
    <div className="space-y-4 p-4">
      <div className="flex items-center gap-2">
        <h1 className="font-semibold text-lg">{t("System Intel")}</h1>
        {query.data ? (
          <Badge variant={query.data.freshness.stale ? "destructive" : "secondary"}>
            {query.data.freshness.stale ? t("Stale") : t("Fresh")}
          </Badge>
        ) : null}
        {read.fresh ? (
          <Badge variant="outline" className="text-xs">
            {t("Auto-refreshed")}
          </Badge>
        ) : null}
      </div>

      <ReadErrorNotice error={query.error} onRetry={() => void query.refetch()} />

      {query.data ? (
        <Tabs
          onValueChange={(tab) => dispatch({ type: "tabChanged", tab: tab as (typeof TABS)[number] })}
          value={state.tab}
        >
          <TabsList>
            <TabsTrigger value="freshness">{t("Threat intel sync")}</TabsTrigger>
            <TabsTrigger value="fingerprints">{t("Asset fingerprints")}</TabsTrigger>
            <TabsTrigger value="attack">{t("ATT&CK mapping")}</TabsTrigger>
            <TabsTrigger value="deployment">{t("Deployment & audit")}</TabsTrigger>
          </TabsList>
          <TabsContent value="freshness">
            <FreshnessPanel
              onToggleHints={() => dispatch({ type: "hintsToggled" })}
              overview={query.data}
              showHints={state.showHints}
            />
          </TabsContent>
          <TabsContent value="fingerprints">
            <FingerprintsPanel overview={query.data} />
          </TabsContent>
          <TabsContent value="attack">
            <AttackPanel overview={query.data} />
          </TabsContent>
          <TabsContent value="deployment">
            <DeploymentPanel overview={query.data} />
          </TabsContent>
        </Tabs>
      ) : null}

      {read.seen && query.isFetching ? (
        <p className="text-muted-foreground text-xs">{t("Refreshing intel overview…")}</p>
      ) : null}
    </div>
  );
}
