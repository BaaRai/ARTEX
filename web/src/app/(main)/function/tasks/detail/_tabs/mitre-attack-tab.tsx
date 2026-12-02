"use client";

import * as React from "react";

import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type {
  AttackCapability,
  AttackCoverageReport,
  AttackDomain,
  AttackMapping,
  AttackNavigatorLayer,
  AttackObject,
} from "@/lib/types";

const DOMAINS: (AttackDomain | "")[] = ["", "enterprise", "mobile", "ics"];
const ENTITY_TYPES = ["finding", "fact", "goal", "intent", "asset", "task", "traffic", "qrt"];
const STATUSES = ["observed", "planned", "mitigated", "false-positive"];

function selectClass() {
  return "flex h-9 w-full rounded-md border border-input bg-transparent px-3 text-sm";
}

export function AttackTab({ taskId }: { taskId: string }) {
  const numericTask = Number(taskId);
  const [catalog, setCatalog] = React.useState<{
    domains: Record<string, string | number>[];
    stats: Record<string, number>;
  } | null>(null);
  const [query, setQuery] = React.useState({
    text: "",
    domain: "" as AttackDomain | "",
    kind: "",
    tactic: "",
    external_id: "",
    limit: 25,
  });
  const [results, setResults] = React.useState<AttackObject[]>([]);
  const [detail, setDetail] = React.useState<{ object: AttackObject; related: AttackObject[] } | null>(null);
  const [coverage, setCoverage] = React.useState<AttackCoverageReport | null>(null);
  const [layer, setLayer] = React.useState<AttackNavigatorLayer | null>(null);
  const [caps, setCaps] = React.useState<AttackCapability[]>([]);
  const [capDomain, setCapDomain] = React.useState<AttackDomain | "">("");
  const [capTechnique, setCapTechnique] = React.useState("");
  const [mappings, setMappings] = React.useState<AttackMapping[]>([]);
  const [draft, setDraft] = React.useState({
    entity_type: "finding",
    entity_id: "0",
    technique_id: "",
    source: "manual",
    confidence: "0.8",
    evidence: "",
    status: "observed",
  });
  const [busy, setBusy] = React.useState(false);

  const loadMappings = React.useCallback(async () => {
    if (!Number.isFinite(numericTask) || numericTask <= 0) return;
    try {
      const res = await api.attackMappings(taskId);
      setMappings(res.mappings);
    } catch (e) {
      toast.error(String(e));
    }
  }, [numericTask, taskId]);

  const loadCoverage = React.useCallback(async () => {
    if (!Number.isFinite(numericTask) || numericTask <= 0) return;
    try {
      const [report, nav] = await Promise.all([
        api.attackCoverage(taskId),
        api.attackNavigator(taskId, "", "ARTEX ATT&CK coverage"),
      ]);
      setCoverage(report);
      setLayer(nav);
    } catch (e) {
      toast.error(String(e));
    }
  }, [numericTask, taskId]);

  React.useEffect(() => {
    api
      .attackCatalog()
      .then(setCatalog)
      .catch((e) => toast.error(String(e)));
  }, []);

  React.useEffect(() => {
    void loadMappings();
    void loadCoverage();
  }, [loadMappings, loadCoverage]);

  async function search() {
    setBusy(true);
    try {
      const res = await api.attackSearch(query);
      setResults(res.objects);
    } catch (e) {
      toast.error(String(e));
    } finally {
      setBusy(false);
    }
  }

  async function showObject(id: string) {
    setBusy(true);
    try {
      const res = await api.attackObject(id);
      setDetail({ object: res.object, related: res.related });
    } catch (e) {
      toast.error(String(e));
    } finally {
      setBusy(false);
    }
  }

  async function loadCapabilities() {
    setBusy(true);
    try {
      const res = await api.attackCapabilities({ domain: capDomain, technique_id: capTechnique, limit: 200 });
      setCaps(res.capabilities);
    } catch (e) {
      toast.error(String(e));
    } finally {
      setBusy(false);
    }
  }

  async function saveMapping() {
    if (!Number.isFinite(numericTask) || numericTask <= 0 || !draft.technique_id.trim()) {
      toast.error(t("Task ID and technique ID are required"));
      return;
    }
    setBusy(true);
    try {
      await api.attackCreateMapping({
        task_id: numericTask,
        entity_type: draft.entity_type,
        entity_id: Number(draft.entity_id) || 0,
        technique_id: draft.technique_id.trim(),
        source: draft.source,
        confidence: Number(draft.confidence) || 0,
        evidence: draft.evidence,
        status: draft.status,
        confirm: true,
      });
      toast.success(t("Mapping saved"));
      await Promise.all([loadMappings(), loadCoverage()]);
    } catch (e) {
      toast.error(String(e));
    } finally {
      setBusy(false);
    }
  }

  async function deleteMapping(id: number) {
    setBusy(true);
    try {
      await api.attackDeleteMapping(id, taskId);
      toast.success(t("Mapping deleted"));
      await Promise.all([loadMappings(), loadCoverage()]);
    } catch (e) {
      toast.error(String(e));
    } finally {
      setBusy(false);
    }
  }

  function downloadLayer() {
    if (!layer) return;
    const blob = new Blob([JSON.stringify(layer, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "artex-attack-navigator.json";
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <CardTitle>{t("Embedded ATT&CK catalog")}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          {catalog && (
            <div className="flex flex-wrap gap-2">
              {catalog.domains.map((row) => (
                <Badge key={String(row.domain)}>
                  {String(row.domain)} · {String(row.technique ?? 0)} {t("techniques")}
                </Badge>
              ))}
            </div>
          )}
          <div className="grid gap-3 md:grid-cols-3 lg:grid-cols-5">
            <Input
              aria-label={t("Text")}
              placeholder={t("Text")}
              value={query.text}
              onChange={(e) => setQuery({ ...query, text: e.target.value })}
            />
            <select
              aria-label={t("Domain")}
              className={selectClass()}
              value={query.domain}
              onChange={(e) => setQuery({ ...query, domain: e.target.value as AttackDomain | "" })}
            >
              <option value="">{t("All domains")}</option>
              {DOMAINS.filter(Boolean).map((d) => (
                <option key={d} value={d}>
                  {d}
                </option>
              ))}
            </select>
            <Input
              aria-label={t("Kind")}
              placeholder={t("Kind")}
              value={query.kind}
              onChange={(e) => setQuery({ ...query, kind: e.target.value })}
            />
            <Input
              aria-label={t("Tactic")}
              placeholder={t("Tactic")}
              value={query.tactic}
              onChange={(e) => setQuery({ ...query, tactic: e.target.value })}
            />
            <Input
              aria-label={t("External ID")}
              placeholder={t("External ID")}
              value={query.external_id}
              onChange={(e) => setQuery({ ...query, external_id: e.target.value })}
            />
          </div>
          <Button onClick={search} disabled={busy}>
            {t("Search catalog")}
          </Button>
          {results.length === 0 ? (
            <p className="text-muted-foreground text-sm">{t("No objects found")}</p>
          ) : (
            <div className="space-y-1">
              {results.map((o) => (
                <div
                  key={o.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-md border px-3 py-2 text-sm"
                >
                  <div>
                    <span className="font-medium">{o.external_id || o.id}</span> {o.name}
                    <div className="text-muted-foreground text-xs">
                      {o.domain} · {o.kind}
                    </div>
                  </div>
                  <Button size="sm" variant="outline" onClick={() => showObject(o.external_id || o.id)}>
                    {t("Details")}
                  </Button>
                </div>
              ))}
            </div>
          )}
          {detail && (
            <div className="space-y-2 rounded-md border p-3">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-medium">{detail.object.external_id}</span>
                <span>{detail.object.name}</span>
                <Badge>{detail.object.domain}</Badge>
                {detail.object.url && (
                  <a className="text-sm underline" href={detail.object.url} target="_blank" rel="noreferrer">
                    {t("Open on attack.mitre.org")}
                  </a>
                )}
              </div>
              <p className="text-muted-foreground text-sm">{detail.object.description}</p>
              {detail.related.length > 0 && (
                <div className="flex flex-wrap gap-1">
                  {detail.related.map((o) => (
                    <Badge key={o.id} variant="outline">
                      {o.external_id || o.name}
                    </Badge>
                  ))}
                </div>
              )}
            </div>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t("Coverage and Navigator")}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="flex flex-wrap gap-2">
            <Button onClick={loadCoverage} disabled={busy}>
              {t("Refresh coverage")}
            </Button>
            <Button variant="outline" onClick={downloadLayer} disabled={!layer}>
              {t("Download Navigator layer")}
            </Button>
            {layer && <Badge>{t("Navigator techniques: {n}", { n: String(layer.techniques.length) })}</Badge>}
          </div>
          {coverage && coverage.rows.length === 0 ? (
            <p className="text-muted-foreground text-sm">{t("No mappings yet")}</p>
          ) : (
            <div className="max-h-72 space-y-1 overflow-auto">
              {coverage?.rows.slice(0, 100).map((row) => (
                <div
                  key={`${row.domain}-${row.tactic_id}-${row.technique_id}`}
                  className="flex flex-wrap justify-between gap-2 border-b py-1 text-sm"
                >
                  <span>
                    {row.technique_id} · {row.technique_name}
                  </span>
                  <span className="text-muted-foreground">
                    {row.tactic_name || row.tactic_id} · {row.mappings}
                  </span>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t("Capability registry")}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <p className="text-muted-foreground text-sm">
            {t("Map captured evidence or planner intent to an ATT&CK technique; confirm is required.")}{" "}
            {t("No turnkey offensive module is enabled by default.")}
          </p>
          <div className="grid gap-3 md:grid-cols-3">
            <select
              aria-label={t("Domain")}
              className={selectClass()}
              value={capDomain}
              onChange={(e) => setCapDomain(e.target.value as AttackDomain | "")}
            >
              <option value="">{t("All domains")}</option>
              {DOMAINS.filter(Boolean).map((d) => (
                <option key={d} value={d}>
                  {d}
                </option>
              ))}
            </select>
            <Input
              aria-label={t("Technique ID")}
              placeholder={t("Technique ID")}
              value={capTechnique}
              onChange={(e) => setCapTechnique(e.target.value)}
            />
            <Button onClick={loadCapabilities} disabled={busy}>
              {t("Load capabilities")}
            </Button>
          </div>
          {caps.length > 0 && (
            <div className="max-h-72 space-y-1 overflow-auto">
              {caps.map((c) => (
                <div key={`${c.domain}-${c.technique_id}`} className="rounded-md border p-2 text-sm">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-medium">{c.technique_id}</span>
                    <span>{c.name}</span>
                    <Badge>{c.mode}</Badge>
                    <Badge variant="outline">{c.status}</Badge>
                  </div>
                  <div className="mt-1 text-muted-foreground text-xs">{c.guardrails.join(" · ")}</div>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t("Record mapping")}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="grid gap-3 md:grid-cols-3">
            <select
              aria-label={t("Entity type")}
              className={selectClass()}
              value={draft.entity_type}
              onChange={(e) => setDraft({ ...draft, entity_type: e.target.value })}
            >
              {ENTITY_TYPES.map((v) => (
                <option key={v} value={v}>
                  {v}
                </option>
              ))}
            </select>
            <Input
              aria-label={t("Entity ID")}
              placeholder={t("Entity ID")}
              value={draft.entity_id}
              onChange={(e) => setDraft({ ...draft, entity_id: e.target.value })}
              inputMode="numeric"
            />
            <Input
              aria-label={t("Technique ID")}
              placeholder="T1059.001"
              value={draft.technique_id}
              onChange={(e) => setDraft({ ...draft, technique_id: e.target.value })}
            />
            <Input
              aria-label={t("Source")}
              placeholder={t("Source")}
              value={draft.source}
              onChange={(e) => setDraft({ ...draft, source: e.target.value })}
            />
            <Input
              aria-label={t("Confidence")}
              placeholder={t("Confidence")}
              value={draft.confidence}
              onChange={(e) => setDraft({ ...draft, confidence: e.target.value })}
              inputMode="decimal"
            />
            <select
              aria-label={t("Status")}
              className={selectClass()}
              value={draft.status}
              onChange={(e) => setDraft({ ...draft, status: e.target.value })}
            >
              {STATUSES.map((v) => (
                <option key={v} value={v}>
                  {v}
                </option>
              ))}
            </select>
          </div>
          <Textarea
            aria-label={t("Evidence")}
            placeholder={t("Evidence")}
            value={draft.evidence}
            onChange={(e) => setDraft({ ...draft, evidence: e.target.value })}
          />
          <Button onClick={saveMapping} disabled={busy}>
            {t("Save mapping")}
          </Button>
          <div className="space-y-1">
            <div className="font-medium text-sm">{t("Mappings")}</div>
            {mappings.length === 0 ? (
              <p className="text-muted-foreground text-sm">{t("No mappings yet")}</p>
            ) : (
              mappings.map((m) => (
                <div
                  key={m.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-md border px-3 py-2 text-sm"
                >
                  <span>
                    {m.technique_id} {m.technique_name} · {m.entity_type}:{m.entity_id} · {m.status}
                  </span>
                  <Button size="sm" variant="outline" onClick={() => deleteMapping(m.id)} disabled={busy}>
                    {t("Delete")}
                  </Button>
                </div>
              ))
            )}
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
