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
  EngageAttackMapping,
  EngageCapability,
  EngageCoverageRow,
  EngageKind,
  EngageLayer,
  EngageMapping,
  EngageObject,
  EngageProfile,
  EngageRelationship,
} from "@/lib/types";

const KINDS: (EngageKind | "")[] = [
  "",
  "goal",
  "approach",
  "activity",
  "vulnerability",
  "attack-technique",
  "attack-tactic",
  "reference",
  "other",
];
const ENTITY_TYPES = ["finding", "fact", "goal", "intent", "asset", "task", "traffic", "qrt"];
const STATUSES = ["observed", "planned", "mitigated", "false-positive"];

function selectClass() {
  return "flex h-9 w-full rounded-md border border-input bg-transparent px-3 text-sm";
}

function splitIDs(raw: string): string[] {
  return raw
    .split(/[,\s;]+/)
    .map((id) => id.trim())
    .filter(Boolean);
}

export function EngageTab({ taskId }: { taskId: string }) {
  const numericTask = Number(taskId);
  const [version, setVersion] = React.useState("");
  const [stats, setStats] = React.useState<Record<string, unknown>>({});
  const [query, setQuery] = React.useState({
    text: "",
    kind: "" as EngageKind | "",
    goal: "",
    approach: "",
    attack_id: "",
    eav_id: "",
    limit: 25,
  });
  const [results, setResults] = React.useState<EngageObject[]>([]);
  const [detail, setDetail] = React.useState<{
    object: EngageObject;
    related: EngageObject[];
    relationships: EngageRelationship[];
  } | null>(null);
  const [selectedText, setSelectedText] = React.useState("");
  const [profiles, setProfiles] = React.useState<EngageProfile[]>([]);
  const [profileName, setProfileName] = React.useState("Engage profile");
  const [profileAssetID, setProfileAssetID] = React.useState("0");
  const [capActivityID, setCapActivityID] = React.useState("");
  const [caps, setCaps] = React.useState<EngageCapability[]>([]);
  const [matrix, setMatrix] = React.useState<Record<string, unknown> | null>(null);
  const [attackQuery, setAttackQuery] = React.useState("");
  const [attackMappings, setAttackMappings] = React.useState<EngageAttackMapping[]>([]);
  const [coverage, setCoverage] = React.useState<EngageCoverageRow[]>([]);
  const [mappings, setMappings] = React.useState<EngageMapping[]>([]);
  const [layer, setLayer] = React.useState<EngageLayer | null>(null);
  const [draft, setDraft] = React.useState({
    entity_type: "finding",
    entity_id: "0",
    activity_id: "",
    source: "manual",
    confidence: "0.8",
    evidence: "",
    status: "observed",
  });
  const [busy, setBusy] = React.useState(false);

  const loadProfiles = React.useCallback(async () => {
    if (!Number.isFinite(numericTask) || numericTask <= 0) return;
    try {
      const res = await api.engageProfiles(taskId);
      setProfiles(res.profiles);
    } catch (e) {
      toast.error(String(e));
    }
  }, [numericTask, taskId]);

  const loadMappings = React.useCallback(async () => {
    if (!Number.isFinite(numericTask) || numericTask <= 0) return;
    try {
      const [list, cov] = await Promise.all([api.engageMappings(taskId), api.engageCoverage(taskId)]);
      setMappings(list.mappings);
      setCoverage(cov.rows);
    } catch (e) {
      toast.error(String(e));
    }
  }, [numericTask, taskId]);

  React.useEffect(() => {
    api
      .engageCatalog()
      .then((res) => {
        setVersion(res.version);
        setStats(res.stats);
      })
      .catch((e) => toast.error(String(e)));
    api
      .engageMatrix()
      .then(setMatrix)
      .catch((e) => toast.error(String(e)));
  }, []);

  React.useEffect(() => {
    void loadProfiles();
    void loadMappings();
  }, [loadProfiles, loadMappings]);

  async function search() {
    setBusy(true);
    try {
      const res = await api.engageSearch(query);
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
      setDetail(await api.engageObject(id));
    } catch (e) {
      toast.error(String(e));
    } finally {
      setBusy(false);
    }
  }

  async function saveProfile() {
    const objects = splitIDs(selectedText);
    if (objects.length === 0) {
      toast.error(t("Task ID and object ID are required"));
      return;
    }
    setBusy(true);
    try {
      await api.engageSaveProfile({
        task_id: numericTask,
        asset_id: Number(profileAssetID) || 0,
        name: profileName,
        objects,
        confirm: true,
      });
      toast.success(t("Profile saved"));
      await loadProfiles();
    } catch (e) {
      toast.error(String(e));
    } finally {
      setBusy(false);
    }
  }

  async function deleteProfile(id: number) {
    setBusy(true);
    try {
      await api.engageDeleteProfile(id, taskId);
      toast.success(t("Profile deleted"));
      await loadProfiles();
    } catch (e) {
      toast.error(String(e));
    } finally {
      setBusy(false);
    }
  }

  async function loadCapabilities() {
    setBusy(true);
    try {
      const res = await api.engageCapabilities({ activity_id: capActivityID, limit: 200 });
      setCaps(res.capabilities);
    } catch (e) {
      toast.error(String(e));
    } finally {
      setBusy(false);
    }
  }

  async function loadAttackMappings() {
    setBusy(true);
    try {
      const res = await api.engageAttackMappings({ id: attackQuery, limit: 200 });
      setAttackMappings(res.mappings);
    } catch (e) {
      toast.error(String(e));
    } finally {
      setBusy(false);
    }
  }

  async function generateLayer() {
    setBusy(true);
    try {
      setLayer(await api.engageLayer(taskId, "ARTEX Engage coverage"));
    } catch (e) {
      toast.error(String(e));
    } finally {
      setBusy(false);
    }
  }

  async function saveMapping() {
    if (!Number.isFinite(numericTask) || numericTask <= 0 || !draft.activity_id.trim()) {
      toast.error(t("Task ID and activity ID are required"));
      return;
    }
    setBusy(true);
    try {
      await api.engageCreateMapping({
        task_id: numericTask,
        entity_type: draft.entity_type,
        entity_id: Number(draft.entity_id) || 0,
        activity_id: draft.activity_id.trim(),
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
      await api.engageDeleteMapping(id, taskId);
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
          <CardTitle>{t("Embedded Engage catalog")}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          {version && <p className="text-muted-foreground text-xs">MITRE Engage {version}</p>}
          <div className="flex flex-wrap gap-2">
            {Object.entries(stats)
              .filter(([, value]) => typeof value === "number")
              .map(([key, value]) => (
                <Badge key={key}>
                  {key}: {String(value)}
                </Badge>
              ))}
          </div>
          <div className="grid gap-3 md:grid-cols-6">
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
              onChange={(e) => setQuery({ ...query, kind: e.target.value as EngageKind | "" })}
            >
              <option value="">{t("All kinds")}</option>
              {KINDS.filter(Boolean).map((kind) => (
                <option key={kind} value={kind}>
                  {kind}
                </option>
              ))}
            </select>
            <Input
              aria-label={t("Goal")}
              placeholder={t("Goal")}
              value={query.goal}
              onChange={(e) => setQuery({ ...query, goal: e.target.value })}
            />
            <Input
              aria-label={t("Approach")}
              placeholder={t("Approach")}
              value={query.approach}
              onChange={(e) => setQuery({ ...query, approach: e.target.value })}
            />
            <Input
              aria-label={t("Attack ID")}
              placeholder="T1003"
              value={query.attack_id}
              onChange={(e) => setQuery({ ...query, attack_id: e.target.value })}
            />
            <Input
              aria-label={t("Engage ID")}
              placeholder="EAC0005"
              value={query.eav_id}
              onChange={(e) => setQuery({ ...query, eav_id: e.target.value })}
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
                      {o.kind} · {(o.goals || []).join(", ")} · {(o.approaches || []).join(", ")}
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
                {detail.object.type && <Badge variant="outline">{detail.object.type}</Badge>}
                <a
                  className="text-sm underline"
                  href={detail.object.url || "https://engage.mitre.org/"}
                  target="_blank"
                  rel="noreferrer"
                >
                  {t("Open on engage.mitre.org")}
                </a>
              </div>
              <p className="text-muted-foreground text-sm">
                {detail.object.long_description || detail.object.description}
              </p>
              <div className="text-muted-foreground text-xs">
                {(detail.object.goals || []).join(" · ")} {(detail.object.approaches || []).join(" · ")}
              </div>
              <div className="flex flex-wrap gap-1">
                {detail.related.map((o) => (
                  <Badge key={o.id} variant="outline">
                    {o.external_id || o.name}
                  </Badge>
                ))}
              </div>
              <div className="text-muted-foreground text-xs">
                {detail.relationships.map((rel) => rel.kind).join(" · ")}
              </div>
            </div>
          )}
          {matrix && (
            <pre className="max-h-48 overflow-auto bg-muted p-2 text-xs">{JSON.stringify(matrix, null, 2)}</pre>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t("Engage object profiles")}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <Textarea
            aria-label={t("Selected Engage object IDs")}
            placeholder="EAC0005, EAP0001"
            value={selectedText}
            onChange={(e) => setSelectedText(e.target.value)}
          />
          <div className="grid gap-3 md:grid-cols-3">
            <Input
              aria-label={t("Profile name")}
              placeholder={t("Profile name")}
              value={profileName}
              onChange={(e) => setProfileName(e.target.value)}
            />
            <Input
              aria-label={t("Asset ID")}
              placeholder={t("Asset ID")}
              value={profileAssetID}
              onChange={(e) => setProfileAssetID(e.target.value)}
              inputMode="numeric"
            />
            <Button onClick={saveProfile} disabled={busy}>
              {t("Save profile")}
            </Button>
          </div>
          {profiles.length === 0 ? (
            <p className="text-muted-foreground text-sm">{t("No profiles yet")}</p>
          ) : (
            profiles.map((p) => (
              <div
                key={p.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-md border px-3 py-2 text-sm"
              >
                <span>
                  {p.name} · {p.objects.join(", ")}
                </span>
                <Button size="sm" variant="outline" onClick={() => deleteProfile(p.id)} disabled={busy}>
                  {t("Delete")}
                </Button>
              </div>
            ))
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t("Capability registry")}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <p className="text-muted-foreground text-sm">
            {t("Map evidence to an Engage activity; confirm is required.")}{" "}
            {t("No offensive automation is enabled by default.")}
          </p>
          <div className="grid gap-3 md:grid-cols-3">
            <Input
              aria-label={t("Engage activity ID")}
              placeholder="EAC0005"
              value={capActivityID}
              onChange={(e) => setCapActivityID(e.target.value)}
            />
            <Button onClick={loadCapabilities} disabled={busy}>
              {t("Load capabilities")}
            </Button>
            <Button variant="outline" onClick={generateLayer} disabled={busy}>
              {t("Generate layer")}
            </Button>
          </div>
          {caps.map((c) => (
            <div key={c.activity_id} className="rounded-md border p-2 text-sm">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-medium">{c.activity_id}</span>
                <span>{c.name}</span>
                <Badge>{c.mode}</Badge>
                <Badge variant="outline">{c.status}</Badge>
              </div>
              <div className="text-muted-foreground text-xs">
                {(c.goals || []).join(", ")} · {(c.approaches || []).join(", ")}
              </div>
              <div className="text-muted-foreground text-xs">{c.guardrails.join(" · ")}</div>
            </div>
          ))}
          {layer && (
            <div className="space-y-2 rounded-md border p-3">
              <div className="flex flex-wrap items-center gap-2">
                <Badge>{layer.domain}</Badge>
                <span className="text-sm">{layer.name}</span>
                <Badge variant="outline">{layer.goals.length}</Badge>
              </div>
              <pre className="max-h-48 overflow-auto bg-muted p-2 text-xs">{JSON.stringify(layer, null, 2)}</pre>
            </div>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t("ATT&CK bridge")}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="grid gap-3 md:grid-cols-2">
            <Input
              aria-label={t("Attack ID")}
              placeholder="T1003"
              value={attackQuery}
              onChange={(e) => setAttackQuery(e.target.value)}
            />
            <Button onClick={loadAttackMappings} disabled={busy}>
              {t("Load mappings")}
            </Button>
          </div>
          {attackMappings.length === 0 ? (
            <p className="text-muted-foreground text-sm">{t("No mappings yet")}</p>
          ) : (
            <div className="max-h-48 space-y-1 overflow-auto">
              {attackMappings.map((row, index) => (
                <div
                  key={`${row.attack_id}-${row.eav_id}-${row.eac_id}-${index}`}
                  className="rounded-md border px-3 py-2 text-xs"
                >
                  {row.attack_id} {row.attack_technique} · {row.eav_id} {row.eav} · {row.eac_id} {row.eac}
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
              aria-label={t("Engage activity ID")}
              placeholder="EAC0005"
              value={draft.activity_id}
              onChange={(e) => setDraft({ ...draft, activity_id: e.target.value })}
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
          <div className="flex flex-wrap gap-2">
            <Button onClick={saveMapping} disabled={busy}>
              {t("Save mapping")}
            </Button>
            <Button variant="outline" onClick={() => void loadMappings()} disabled={busy}>
              {t("Refresh coverage")}
            </Button>
          </div>
          {coverage.length === 0 ? (
            <p className="text-muted-foreground text-sm">{t("No coverage yet")}</p>
          ) : (
            <div className="flex flex-wrap gap-2">
              {coverage.slice(0, 50).map((row) => (
                <Badge key={row.activity_id} variant="outline">
                  {row.activity_id} · {row.mappings}
                </Badge>
              ))}
            </div>
          )}
          {mappings.length === 0 ? (
            <p className="text-muted-foreground text-sm">{t("No mappings yet")}</p>
          ) : (
            mappings.map((m) => (
              <div
                key={m.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-md border px-3 py-2 text-sm"
              >
                <span>
                  {m.activity_id} {m.activity_name} · {m.entity_type}:{m.entity_id} · {m.status}
                </span>
                <Button size="sm" variant="outline" onClick={() => deleteMapping(m.id)} disabled={busy}>
                  {t("Delete")}
                </Button>
              </div>
            ))
          )}
        </CardContent>
      </Card>
    </div>
  );
}
