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
  CapecCapability,
  CapecCoverageRow,
  CapecKind,
  CapecMapping,
  CapecObject,
  CapecRelationship,
} from "@/lib/types";

const KINDS: (CapecKind | "")[] = ["", "pattern", "category", "view"];
const ENTITY_TYPES = ["finding", "fact", "goal", "intent", "asset", "task", "traffic", "qrt"];
const STATUSES = ["observed", "planned", "mitigated", "false-positive"];

function selectClass() {
  return "flex h-9 w-full rounded-md border border-input bg-transparent px-3 text-sm";
}

export function CapecTab({ taskId }: { taskId: string }) {
  const numericTask = Number(taskId);
  const [version, setVersion] = React.useState("");
  const [stats, setStats] = React.useState<Record<string, unknown>>({});
  const [query, setQuery] = React.useState({
    text: "",
    kind: "" as CapecKind | "",
    status: "",
    abstraction: "",
    weakness: "",
    attack_id: "",
    external_id: "",
    limit: 25,
  });
  const [results, setResults] = React.useState<CapecObject[]>([]);
  const [detail, setDetail] = React.useState<{
    object: CapecObject;
    relationships: CapecRelationship[];
  } | null>(null);
  const [capPatternID, setCapPatternID] = React.useState("");
  const [caps, setCaps] = React.useState<CapecCapability[]>([]);
  const [coverage, setCoverage] = React.useState<CapecCoverageRow[]>([]);
  const [mappings, setMappings] = React.useState<CapecMapping[]>([]);
  const [draft, setDraft] = React.useState({
    entity_type: "finding",
    entity_id: "0",
    pattern_id: "CAPEC-66",
    source: "manual",
    confidence: "0.8",
    evidence: "",
    status: "observed",
  });
  const [busy, setBusy] = React.useState(false);

  const loadMappings = React.useCallback(async () => {
    if (!Number.isFinite(numericTask) || numericTask <= 0) return;
    try {
      const [list, cov] = await Promise.all([api.capecMappings(taskId), api.capecCoverage(taskId)]);
      setMappings(list.mappings);
      setCoverage(cov.rows);
    } catch (e) {
      toast.error(String(e));
    }
  }, [numericTask, taskId]);

  React.useEffect(() => {
    api
      .capecCatalog()
      .then((res) => {
        setVersion(res.version);
        setStats(res.stats);
      })
      .catch((e) => toast.error(String(e)));
    void loadMappings();
  }, [loadMappings]);

  async function search() {
    setBusy(true);
    try {
      const res = await api.capecSearch(query);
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
      setDetail(await api.capecObject(id));
    } catch (e) {
      toast.error(String(e));
    } finally {
      setBusy(false);
    }
  }

  async function loadCapabilities() {
    setBusy(true);
    try {
      const res = await api.capecCapabilities({ pattern_id: capPatternID, limit: 200 });
      setCaps(res.capabilities);
    } catch (e) {
      toast.error(String(e));
    } finally {
      setBusy(false);
    }
  }

  async function saveMapping() {
    if (!Number.isFinite(numericTask) || numericTask <= 0 || !draft.pattern_id.trim()) {
      toast.error(t("Task ID and pattern ID are required"));
      return;
    }
    setBusy(true);
    try {
      await api.capecCreateMapping({
        task_id: numericTask,
        entity_type: draft.entity_type,
        entity_id: Number(draft.entity_id) || 0,
        pattern_id: draft.pattern_id.trim(),
        source: draft.source,
        confidence: Number(draft.confidence) || 0,
        evidence: draft.evidence,
        status: draft.status,
        confirm: true,
      });
      toast.success(t("Mapping saved"));
      await loadMappings();
    } catch (e) {
      toast.error(String(e));
    } finally {
      setBusy(false);
    }
  }

  async function deleteMapping(id: number) {
    setBusy(true);
    try {
      await api.capecDeleteMapping(id, taskId);
      toast.success(t("Mapping deleted"));
      await loadMappings();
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
          <CardTitle>{t("Embedded CAPEC catalog")}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          {version && <p className="text-muted-foreground text-xs">MITRE CAPEC {version}</p>}
          <div className="flex flex-wrap gap-2">
            {Object.entries(stats)
              .filter(([, value]) => typeof value === "number")
              .map(([key, value]) => (
                <Badge key={key}>
                  {key}: {String(value)}
                </Badge>
              ))}
          </div>
          <div className="grid gap-3 md:grid-cols-4">
            <Input
              aria-label={t("Text")}
              placeholder={t("Text")}
              value={query.text}
              onChange={(e) => setQuery({ ...query, text: e.target.value })}
            />
            <select
              aria-label={t("Kind")}
              className={selectClass()}
              value={query.kind}
              onChange={(e) => setQuery({ ...query, kind: e.target.value as CapecKind | "" })}
            >
              <option value="">{t("All kinds")}</option>
              {KINDS.filter(Boolean).map((kind) => (
                <option key={kind} value={kind}>
                  {kind}
                </option>
              ))}
            </select>
            <Input
              aria-label={t("Status")}
              placeholder={t("Status")}
              value={query.status}
              onChange={(e) => setQuery({ ...query, status: e.target.value })}
            />
            <Input
              aria-label={t("Abstraction")}
              placeholder={t("Abstraction")}
              value={query.abstraction}
              onChange={(e) => setQuery({ ...query, abstraction: e.target.value })}
            />
            <Input
              aria-label={t("CWE")}
              placeholder="CWE-89"
              value={query.weakness}
              onChange={(e) => setQuery({ ...query, weakness: e.target.value })}
            />
            <Input
              aria-label={t("Attack ID")}
              placeholder="T1574.010"
              value={query.attack_id}
              onChange={(e) => setQuery({ ...query, attack_id: e.target.value })}
            />
            <Input
              aria-label={t("CAPEC ID")}
              placeholder="CAPEC-66"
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
            <div className="max-h-72 space-y-1 overflow-auto">
              {results.map((o) => (
                <div
                  key={o.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-md border px-3 py-2 text-sm"
                >
                  <div>
                    <span className="font-medium">{o.external_id || o.id}</span> {o.name}
                    <div className="text-muted-foreground text-xs">
                      {o.kind} · {o.abstraction || ""} · {o.status || ""}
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
                <span className="font-medium">{detail.object.external_id || detail.object.id}</span>
                <span>{detail.object.name}</span>
                <Badge>{detail.object.kind}</Badge>
                {detail.object.abstraction && <Badge variant="outline">{detail.object.abstraction}</Badge>}
                {detail.object.status && <Badge variant="outline">{detail.object.status}</Badge>}
                <a
                  className="text-sm underline"
                  href={detail.object.url || "https://capec.mitre.org/"}
                  target="_blank"
                  rel="noreferrer"
                >
                  {t("Open on capec.mitre.org")}
                </a>
              </div>
              <p className="text-muted-foreground text-sm">{detail.object.description}</p>
              <div className="text-muted-foreground text-xs">
                {(detail.object.weaknesses || []).join(" · ")} ·{" "}
                {(detail.object.taxonomy || [])
                  .map((item) => item.entry_id)
                  .filter(Boolean)
                  .join(" · ")}
              </div>
              <div className="flex flex-wrap gap-1">
                {detail.relationships.map((rel) => (
                  <Badge key={rel.id} variant="outline">
                    {rel.kind}: {rel.target}
                  </Badge>
                ))}
              </div>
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
            {t("Map evidence to a CAPEC pattern; confirm is required.")}{" "}
            {t("No offensive automation is enabled by default.")}
          </p>
          <div className="grid gap-3 md:grid-cols-3">
            <Input
              aria-label={t("CAPEC ID")}
              placeholder="CAPEC-66"
              value={capPatternID}
              onChange={(e) => setCapPatternID(e.target.value)}
            />
            <Button onClick={loadCapabilities} disabled={busy}>
              {t("Load capabilities")}
            </Button>
          </div>
          {caps.length === 0 ? (
            <p className="text-muted-foreground text-sm">{t("No capabilities loaded")}</p>
          ) : (
            <div className="max-h-72 space-y-1 overflow-auto">
              {caps.map((cap) => (
                <div key={cap.pattern_id} className="rounded-md border px-3 py-2 text-sm">
                  <div className="font-medium">
                    {cap.pattern_id} · {cap.name}
                  </div>
                  <div className="text-muted-foreground text-xs">{cap.description}</div>
                  <div className="text-muted-foreground text-xs">{cap.guardrails.join(" · ")}</div>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t("CAPEC evidence mappings")}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="grid gap-3 md:grid-cols-4">
            <select
              aria-label={t("Entity type")}
              className={selectClass()}
              value={draft.entity_type}
              onChange={(e) => setDraft({ ...draft, entity_type: e.target.value })}
            >
              {ENTITY_TYPES.map((value) => (
                <option key={value} value={value}>
                  {value}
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
              aria-label={t("CAPEC ID")}
              placeholder="CAPEC-66"
              value={draft.pattern_id}
              onChange={(e) => setDraft({ ...draft, pattern_id: e.target.value })}
            />
            <Input
              aria-label={t("Confidence")}
              placeholder="0.8"
              value={draft.confidence}
              onChange={(e) => setDraft({ ...draft, confidence: e.target.value })}
              inputMode="decimal"
            />
            <Input
              aria-label={t("Source")}
              placeholder={t("Source")}
              value={draft.source}
              onChange={(e) => setDraft({ ...draft, source: e.target.value })}
            />
            <select
              aria-label={t("Status")}
              className={selectClass()}
              value={draft.status}
              onChange={(e) => setDraft({ ...draft, status: e.target.value })}
            >
              {STATUSES.map((value) => (
                <option key={value} value={value}>
                  {value}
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
          {mappings.length === 0 ? (
            <p className="text-muted-foreground text-sm">{t("No mappings yet")}</p>
          ) : (
            <div className="max-h-72 space-y-1 overflow-auto">
              {mappings.map((m) => (
                <div
                  key={m.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-md border px-3 py-2 text-sm"
                >
                  <span>
                    {m.pattern_id} · {m.pattern_name} · {m.entity_type}:{m.entity_id} · {m.status}
                  </span>
                  <Button size="sm" variant="outline" onClick={() => deleteMapping(m.id)} disabled={busy}>
                    {t("Delete")}
                  </Button>
                </div>
              ))}
            </div>
          )}
          {coverage.length > 0 && (
            <div className="max-h-48 space-y-1 overflow-auto">
              {coverage.map((row) => (
                <div key={row.pattern_id} className="text-muted-foreground text-xs">
                  {row.pattern_id}: {row.mappings}
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
