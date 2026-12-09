"use client";

import * as React from "react";

import { toast } from "sonner";

import { Markdown } from "@/components/markdown";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { DynamicRun, QDTRun, QRTGraph, QRTObservation, QRTRun } from "@/lib/types";

const SAMPLE = `[
  {
    "kind": "tls",
    "text": "TLS_RSA_WITH_AES_128_CBC_SHA; TLS 1.2",
    "target": "example.com:443",
    "source": "captured tls handshake",
    "asset_ids": [],
    "traffic_ids": [],
    "public": true,
    "long_lived": true
  }
]`;

export function QRTab({ taskId }: { taskId: string }) {
  const numericTask = Number(taskId);
  const [observations, setObservations] = React.useState(SAMPLE);
  const [scope, setScope] = React.useState("");
  const [graph, setGraph] = React.useState<QRTGraph | null>(null);
  const [run, setRun] = React.useState<QRTRun | null>(null);
  const [report, setReport] = React.useState("");
  const [mode, setMode] = React.useState<"sa" | "qubo" | "qaoa">("sa");
  const [budget, setBudget] = React.useState("3");
  const [vendor, setVendor] = React.useState("");
  const [retention, setRetention] = React.useState("7");
  const [migrationMonths, setMigrationMonths] = React.useState("6");
  const [qdtRun, setQdtRun] = React.useState<QDTRun | null>(null);
  const [qdtReport, setQdtReport] = React.useState("");
  const [dynamicRun, setDynamicRun] = React.useState<DynamicRun | null>(null);
  const [dynamicReport, setDynamicReport] = React.useState("");
  const [dynPeriods, setDynPeriods] = React.useState("4");
  const [dynBudget, setDynBudget] = React.useState("60");
  const [dynRisk, setDynRisk] = React.useState("0.12");
  const [dynDiscount, setDynDiscount] = React.useState("0");
  const [busy, setBusy] = React.useState(false);

  const scopeIDs = React.useMemo(
    () =>
      scope
        .split(/[,\s]+/)
        .map((v) => Number(v.trim()))
        .filter((v) => Number.isFinite(v) && v > 0),
    [scope],
  );

  async function build() {
    let parsed: QRTObservation[];
    try {
      parsed = JSON.parse(observations) as QRTObservation[];
      if (!Array.isArray(parsed)) throw new Error("array expected");
    } catch (e) {
      toast.error(t("Invalid QRT observations JSON: {error}", { error: String(e) }));
      return;
    }
    if (!Number.isFinite(numericTask) || numericTask <= 0) {
      toast.error(t("Invalid task id"));
      return;
    }
    setBusy(true);
    try {
      const res = await api.qrtBuild({
        task_id: numericTask,
        scope_asset_ids: scopeIDs,
        observations: parsed,
        mirror: true,
      });
      setGraph(res.graph);
      setRun(null);
      setReport("");
      setQdtRun(null);
      setQdtReport("");
      setDynamicRun(null);
      setDynamicReport("");
      toast.success(t("QRT graph built"));
    } catch (e) {
      toast.error(String(e));
    } finally {
      setBusy(false);
    }
  }

  async function optimize() {
    if (!graph) return;
    setBusy(true);
    try {
      const res = await api.qrtOptimize({
        task_id: numericTask,
        graph_id: graph.id,
        mode,
        budget: Number(budget) || 0,
        vendor: vendor || undefined,
      });
      setRun(res.run);
      setReport("");
      setQdtRun(null);
      setQdtReport("");
      setDynamicRun(null);
      setDynamicReport("");
      toast.success(t("QRT optimization finished"));
      if (res.run.warning) toast.message(res.run.warning);
    } catch (e) {
      toast.error(String(e));
    } finally {
      setBusy(false);
    }
  }

  async function showReport() {
    if (!run) return;
    setBusy(true);
    try {
      const text = await api.qrtReport(run.id, taskId);
      setReport(text);
    } catch (e) {
      toast.error(String(e));
    } finally {
      setBusy(false);
    }
  }

  async function createIntent(candidateKey: string) {
    if (!run) return;
    setBusy(true);
    try {
      const res = await api.qrtIntent({
        task_id: numericTask,
        run_id: run.id,
        candidate_key: candidateKey,
        confirm: true,
      });
      toast.success(t("Planner intent created: {id}", { id: res.intent_id }));
    } catch (e) {
      toast.error(String(e));
    } finally {
      setBusy(false);
    }
  }

  async function downloadCBOM() {
    if (!graph) return;
    setBusy(true);
    try {
      const text = await api.qrtCBOM(graph.id, taskId, run?.id, qdtRun?.id);
      const url = URL.createObjectURL(new Blob([text], { type: "application/json" }));
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = `qrt-${graph.id}-cbom.json`;
      anchor.click();
      URL.revokeObjectURL(url);
      toast.success(t("CBOM exported"));
    } catch (e) {
      toast.error(String(e));
    } finally {
      setBusy(false);
    }
  }

  async function computeQDT() {
    if (!graph) return;
    setBusy(true);
    try {
      const res = await api.qdtCompute({
        task_id: numericTask,
        graph_id: graph.id,
        qrt_run_id: run?.id,
        default_retention_years: Number(retention) || 7,
        budget_months: Number(migrationMonths) || 0,
      });
      setQdtRun(res.qdt_run);
      setQdtReport("");
      toast.success(t("QDT timeline computed"));
      if (res.qdt_run.warning) toast.message(res.qdt_run.warning);
    } catch (e) {
      toast.error(String(e));
    } finally {
      setBusy(false);
    }
  }

  async function showQDTReport() {
    if (!qdtRun) return;
    setBusy(true);
    try {
      setQdtReport(await api.qdtReport(qdtRun.id, taskId));
    } catch (e) {
      toast.error(String(e));
    } finally {
      setBusy(false);
    }
  }

  async function computeDynamic() {
    if (!graph) return;
    setBusy(true);
    try {
      const res = await api.dynamicCompute({
        task_id: numericTask,
        graph_id: graph.id,
        qrt_run_id: run?.id,
        qdt_run_id: qdtRun?.id,
        periods: Number(dynPeriods) || 4,
        budget_per_period: Number(dynBudget) || 0,
        risk_growth: Number(dynRisk) || 0.12,
        discount: Number(dynDiscount) || 0,
        mode: "sa",
      });
      setDynamicRun(res.dynamic_run);
      setDynamicReport("");
      toast.success(t("Dynamic migration plan computed"));
      if (res.dynamic_run.warning) toast.message(res.dynamic_run.warning);
    } catch (e) {
      toast.error(String(e));
    } finally {
      setBusy(false);
    }
  }

  async function showDynamicReport() {
    if (!dynamicRun) return;
    setBusy(true);
    try {
      setDynamicReport(await api.dynamicReport(dynamicRun.id, taskId));
    } catch (e) {
      toast.error(String(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <CardTitle>{t("QRT crypto dependency graph")}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="grid gap-3 md:grid-cols-[1fr_240px]">
            <div className="space-y-1">
              <label htmlFor="qrt-observations" className="text-sm font-medium">
                {t("Captured crypto observations (JSON array)")}
              </label>
              <Textarea
                id="qrt-observations"
                value={observations}
                onChange={(e) => setObservations(e.target.value)}
                rows={10}
                className="font-mono text-xs"
              />
            </div>
            <div className="space-y-3">
              <div className="space-y-1">
                <label htmlFor="qrt-scope" className="text-sm font-medium">
                  {t("Scope asset IDs")}
                </label>
                <Input
                  id="qrt-scope"
                  value={scope}
                  onChange={(e) => setScope(e.target.value)}
                  placeholder="12, 34, 56"
                />
                <p className="text-xs text-muted-foreground">
                  {t("Empty means all observations in the payload are in scope.")}
                </p>
              </div>
              <Button onClick={build} disabled={busy} className="w-full">
                {t("Build QRT graph")}
              </Button>
            </div>
          </div>
          {graph && (
            <div className="rounded-md border p-3 text-sm">
              <div className="flex flex-wrap gap-2">
                <Badge>{t("{n} nodes", { n: Object.keys(graph.nodes).length })}</Badge>
                <Badge>{t("{n} edges", { n: graph.edges.length })}</Badge>
                <Badge>{t("Score {n}", { n: graph.summary.score })}</Badge>
                <Badge variant="destructive">{t("{n} critical", { n: graph.summary.critical })}</Badge>
                <Button size="sm" variant="outline" onClick={downloadCBOM} disabled={busy}>
                  {t("Export CBOM")}
                </Button>
              </div>
            </div>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t("Quantum prioritization")}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="grid gap-3 md:grid-cols-3">
            <div className="space-y-1">
              <label htmlFor="qrt-mode" className="text-sm font-medium">
                {t("Mode")}
              </label>
              <select
                id="qrt-mode"
                className="flex h-9 w-full rounded-md border border-input bg-transparent px-3 text-sm"
                value={mode}
                onChange={(e) => setMode(e.target.value as "sa" | "qubo" | "qaoa")}
              >
                <option value="sa">Simulated Annealing (local, recommended)</option>
                <option value="qubo">QUBO / annealing</option>
                <option value="qaoa">QAOA / gate-based</option>
              </select>
            </div>
            <div className="space-y-1">
              <label htmlFor="qrt-budget" className="text-sm font-medium">
                {t("Budget")}
              </label>
              <Input id="qrt-budget" value={budget} onChange={(e) => setBudget(e.target.value)} inputMode="numeric" />
            </div>
            <div className="space-y-1">
              <label htmlFor="qrt-vendor" className="text-sm font-medium">
                {t("Vendor override")}
              </label>
              <Input id="qrt-vendor" value={vendor} onChange={(e) => setVendor(e.target.value)} placeholder="dwave" />
            </div>
          </div>
          <div className="flex flex-wrap gap-2">
            <Button onClick={optimize} disabled={!graph || busy}>
              {t("Run QRT optimization")}
            </Button>
            <Button variant="outline" onClick={showReport} disabled={!run || busy}>
              {t("Generate NIST report")}
            </Button>
          </div>
          {run && (
            <div className="space-y-2">
              <div className="flex flex-wrap gap-2 text-sm">
                <Badge>{run.mode.toUpperCase()}</Badge>
                <Badge variant="secondary">{run.solver}</Badge>
                <Badge>{t("{n} selected", { n: run.selected.length })}</Badge>
              </div>
              {run.warning && <p className="text-xs text-muted-foreground">{run.warning}</p>}
              <div className="space-y-2">
                {run.candidates.map((c) => (
                  <div key={c.key} className="rounded-md border p-3 text-sm">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="font-medium">{c.title}</div>
                      <div className="flex gap-2">
                        <Badge variant={c.selected ? "default" : "secondary"}>
                          {c.selected ? t("Selected") : t("Deferred")}
                        </Badge>
                        <Badge variant="outline">{t("Priority {n}", { n: c.priority })}</Badge>
                      </div>
                    </div>
                    <p className="mt-1 text-muted-foreground">{c.summary}</p>
                    <p className="mt-1 text-xs">
                      {t("Score {n}", { n: c.score })} · {(c.nist ?? []).join(" · ")}
                    </p>
                    <div className="mt-2">
                      <Button
                        size="sm"
                        variant="outline"
                        onClick={() => createIntent(c.key)}
                        disabled={!c.selected || busy}
                      >
                        {t("Create planner intent")}
                      </Button>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t("QDT crypto decryption twin")}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="grid gap-3 md:grid-cols-3">
            <div className="space-y-1">
              <label htmlFor="qdt-retention" className="text-sm font-medium">
                {t("Default retention (years)")}
              </label>
              <Input
                id="qdt-retention"
                value={retention}
                onChange={(e) => setRetention(e.target.value)}
                inputMode="numeric"
              />
            </div>
            <div className="space-y-1">
              <label htmlFor="qdt-months" className="text-sm font-medium">
                {t("Migration lead time (months)")}
              </label>
              <Input
                id="qdt-months"
                value={migrationMonths}
                onChange={(e) => setMigrationMonths(e.target.value)}
                inputMode="numeric"
              />
            </div>
            <div className="flex items-end gap-2">
              <Button onClick={computeQDT} disabled={!graph || busy} className="w-full">
                {t("Compute QDT timeline")}
              </Button>
              <Button variant="outline" onClick={showQDTReport} disabled={!qdtRun || busy}>
                {t("QDT report")}
              </Button>
            </div>
          </div>
          {qdtRun && (
            <div className="space-y-3">
              <div className="flex flex-wrap gap-2 text-sm">
                <Badge>{t("Avg risk {n}", { n: qdtRun.summary.avg_risk ?? 0 })}</Badge>
                <Badge>{t("Urgent {n}", { n: qdtRun.summary.urgent ?? 0 })}</Badge>
                <Badge variant="destructive">{t("Closed {n}", { n: qdtRun.summary.closed ?? 0 })}</Badge>
                <Badge variant="secondary">{t("CRQC {year}", { year: qdtRun.summary.expected_crqc_year ?? 0 })}</Badge>
                <Badge variant="outline">{t("Exposed {n}", { n: qdtRun.summary.exposed ?? 0 })}</Badge>
                <Badge variant="outline">{t("Wave 1 {n}", { n: qdtRun.summary.wave1 ?? 0 })}</Badge>
              </div>
              {qdtRun.warning && <p className="text-xs text-muted-foreground">{qdtRun.warning}</p>}
              <div className="space-y-2">
                {qdtRun.entries.map((e) => (
                  <div key={e.key} className="rounded-md border p-3 text-sm">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="font-medium">{e.algorithm}</div>
                      <Badge variant={e.window_status === "closed" ? "destructive" : "outline"}>
                        {e.window_status}
                      </Badge>
                    </div>
                    <p className="mt-1 text-xs text-muted-foreground">
                      {t("Half-life {n}y", { n: e.crypto_half_life_years })} ·{" "}
                      {t("Decrypt by {year}", { year: Math.round(e.decrypt_by_year) })} ·{" "}
                      {t("Deadline {year}", { year: Math.round(e.migration_deadline_year) })}
                    </p>
                    <p className="mt-1 text-xs">
                      {t("Wave {n}", { n: e.migration_wave })} · {t("Exposure {status}", { status: e.exposure_status })}{" "}
                      · {t("Confidence {level}", { level: e.evidence_confidence })} ·{" "}
                      {t("Owner {name}", { name: e.owner })}
                      {e.third_party ? ` · ${t("Third party")}` : ""}
                    </p>
                    <p className="mt-1 text-xs">
                      {t("Priority {n}", { n: e.priority_score })} · {t("Risk {n}", { n: e.risk_at_retention })} ·{" "}
                      {e.replacement}
                    </p>
                  </div>
                ))}
              </div>
            </div>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t("Dynamic migration waves")}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="grid gap-3 md:grid-cols-5">
            <div className="space-y-1">
              <label htmlFor="dyn-periods" className="text-sm font-medium">
                {t("Periods")}
              </label>
              <Input
                id="dyn-periods"
                value={dynPeriods}
                onChange={(e) => setDynPeriods(e.target.value)}
                inputMode="numeric"
              />
            </div>
            <div className="space-y-1">
              <label htmlFor="dyn-budget" className="text-sm font-medium">
                {t("Budget / period")}
              </label>
              <Input
                id="dyn-budget"
                value={dynBudget}
                onChange={(e) => setDynBudget(e.target.value)}
                inputMode="decimal"
              />
            </div>
            <div className="space-y-1">
              <label htmlFor="dyn-risk" className="text-sm font-medium">
                {t("Risk growth")}
              </label>
              <Input id="dyn-risk" value={dynRisk} onChange={(e) => setDynRisk(e.target.value)} inputMode="decimal" />
            </div>
            <div className="space-y-1">
              <label htmlFor="dyn-discount" className="text-sm font-medium">
                {t("Discount")}
              </label>
              <Input
                id="dyn-discount"
                value={dynDiscount}
                onChange={(e) => setDynDiscount(e.target.value)}
                inputMode="decimal"
              />
            </div>
            <div className="flex items-end gap-2">
              <Button onClick={computeDynamic} disabled={!graph || busy} className="w-full">
                {t("Compute dynamic plan")}
              </Button>
              <Button variant="outline" onClick={showDynamicReport} disabled={!dynamicRun || busy}>
                {t("Dynamic report")}
              </Button>
            </div>
          </div>
          {dynamicRun && (
            <div className="space-y-3">
              <div className="flex flex-wrap gap-2 text-sm">
                <Badge>{t("Value {n}", { n: dynamicRun.score.value ?? 0 })}</Badge>
                <Badge>{t("Migrated {n}", { n: dynamicRun.score.migrated ?? 0 })}</Badge>
                <Badge variant="destructive">
                  {t("Remaining risk {n}", { n: dynamicRun.score.remaining_risk ?? 0 })}
                </Badge>
                <Badge variant="outline">{dynamicRun.solver}</Badge>
              </div>
              {dynamicRun.warning && <p className="text-xs text-muted-foreground">{dynamicRun.warning}</p>}
              {Object.entries(dynamicRun.periods).map(([period, keys]) => (
                <div key={period} className="rounded-md border p-3 text-sm">
                  <div className="font-medium">
                    {t("Period {n}", { n: Number(period.replace("p", "")) })} ·{" "}
                    {t("Spent {n}", { n: dynamicRun.budget_used[period] ?? 0 })}
                  </div>
                  <ul className="mt-1 list-disc space-y-1 pl-5 text-xs">
                    {keys.map((key) => (
                      <li key={key}>{key}</li>
                    ))}
                  </ul>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      {report && (
        <Card>
          <CardHeader>
            <CardTitle>{t("NIST migration report")}</CardTitle>
          </CardHeader>
          <CardContent>
            <Markdown text={report} />
          </CardContent>
        </Card>
      )}

      {qdtReport && (
        <Card>
          <CardHeader>
            <CardTitle>{t("QDT decryption timeline report")}</CardTitle>
          </CardHeader>
          <CardContent>
            <Markdown text={qdtReport} />
          </CardContent>
        </Card>
      )}

      {dynamicReport && (
        <Card>
          <CardHeader>
            <CardTitle>{t("Dynamic migration plan report")}</CardTitle>
          </CardHeader>
          <CardContent>
            <Markdown text={dynamicReport} />
          </CardContent>
        </Card>
      )}
    </div>
  );
}
