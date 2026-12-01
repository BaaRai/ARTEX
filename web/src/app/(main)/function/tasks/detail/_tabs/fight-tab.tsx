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
  FightCapability,
  FightCoverageRow,
  FightKind,
  FightMapping,
  FightNavigatorLayer,
  FightObject,
  FightProfile,
  FightRelationship,
} from "@/lib/types";

const KINDS: (FightKind | "")[] = [
  "",
  "technique",
  "tactic",
  "mitigation",
  "data-source",
  "software",
  "group",
  "campaign",
  "case-study",
  "matrix",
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

export function FightTab({ taskId }: { taskId: string }) {
  const numericTask = Number(taskId);
  const [version, setVersion] = React.useState("");
  const [stats, setStats] = React.useState<Record<string, unknown>>({});
  const [query, setQuery] = React.useState({
    text: "",
    kind: "" as FightKind | "",
    tactic: "",
    external_id: "",
    attack_id: "",
    limit: 25,
  });
  const [results, setResults] = React.useState<FightObject[]>([]);
  const [detail, setDetail] = React.useState<{
    object: FightObject;
    related: FightObject[];
    relationships: FightRelationship[];
  } | null>(null);
  const [selectedText, setSelectedText] = React.useState("");
  const [profiles, setProfiles] = React.useState<FightProfile[]>([]);
  const [profileName, setProfileName] = React.useState("FiGHT profile");
  const [profileAssetID, setProfileAssetID] = React.useState("0");
  const [capTechniqueID, setCapTechniqueID] = React.useState("");
  const [caps, setCaps] = React.useState<FightCapability[]>([]);
  const [coverage, setCoverage] = React.useState<FightCoverageRow[]>([]);
  const [mappings, setMappings] = React.useState<FightMapping[]>([]);
  const [navigator, setNavigator] = React.useState<FightNavigatorLayer | null>(null);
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

  const loadProfiles = React.useCallback(async () => {
    if (!Number.isFinite(numericTask) || numericTask <= 0) return;
    try {
      const res = await api.fightProfiles(taskId);
      setProfiles(res.profiles);
    } catch (e) {
      toast.error(String(e));
    }
  }, [numericTask, taskId]);

  const loadMappings = React.useCallback(async () => {
    if (!Number.isFinite(numericTask) || numericTask <= 0) return;
    try {
      const [list, cov] = await Promise.all([api.fightMappings(taskId), api.fightCoverage(taskId)]);
      setMappings(list.mappings);
      setCoverage(cov.rows);
    } catch (e) {
      toast.error(String(e));
    }
  }, [numericTask, taskId]);

  React.useEffect(() => {
    api
      .fightCatalog()
      .then((res) => {
        setVersion(res.version);
        setStats(res.stats);
      })
      .catch((e) => toast.error(String(e)));
  }, []);

  React.useEffect(() => {
    void loadProfiles();
    void loadMappings();
  }, [loadProfiles, loadMappings]);

  async function search() {
    setBusy(true);
    try {
      const res = await api.fightSearch(query);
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
      setDetail(await api.fightObject(id));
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
      await api.fightSaveProfile({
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
      await api.fightDeleteProfile(id, taskId);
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
      const res = await api.fightCapabilities({ technique_id: capTechniqueID, limit: 200 });
      setCaps(res.capabilities);
    } catch (e) {
      toast.error(String(e));
    } finally {
      setBusy(false);
    }
  }

  async function generateNavigator() {
    setBusy(true);
    try {
      setNavigator(await api.fightNavigator(taskId, "ARTEX FiGHT coverage"));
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
      await api.fightCreateMapping({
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
      await api.fightDeleteMapping(id, taskId);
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
          <CardTitle>{t("Embedded FiGHT catalog")}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          {version && <p className="text-muted-foreground text-xs">MITRE FiGHT {version}</p>}
          <div className="flex flex-wrap gap-2">
            {Object.entries(stats)
              .filter(([, value]) => typeof value === "number")
              .map(([key, value]) => (
                <Badge key={key}>
                  {key}: {String(value)}
                </Badge>
              ))}
          </div>
          <div className="grid gap-3 md:grid-cols-5">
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
              onChange={(e) => setQuery({ ...query, kind: e.target.value as FightKind | "" })}
            >
              <option value="">{t("All kinds")}</option>
              {KINDS.filter(Boolean).map((kind) => (
                <option key={kind} value={kind}>
                  {kind}
                </option>
              ))}
            </select>
            <Input
              aria-label={t("Tactic")}
              placeholder={t("Tactic")}
              value={query.tactic}
              onChange={(e) => setQuery({ ...query, tactic: e.target.value })}
            />
            <Input
              aria-label={t("FiGHT ID")}
              placeholder="FGT5004"
              value={query.external_id}
              onChange={(e) => setQuery({ ...query, external_id: e.target.value })}
            />
            <Input
              aria-label={t("Attack ID")}
              placeholder="T1059"
              value={query.attack_id}
              onChange={(e) => setQuery({ ...query, attack_id: e.target.value })}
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
                      {o.kind} · {(o.tactics || []).join(", ")}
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
                {detail.object.attack_id && <Badge variant="outline">{detail.object.attack_id}</Badge>}
                <a className="text-sm underline" href="https://fight.mitre.org/" target="_blank" rel="noreferrer">
                  {t("Open on fight.mitre.org")}
                </a>
              </div>
              <p className="text-muted-foreground text-sm">{detail.object.bluf || detail.object.description}</p>
              <div className="text-muted-foreground text-xs">
                {[
                  detail.object.type_code,
                  detail.object.architecture_segment,
                  (detail.object.platforms || []).join(", "),
                ]
                  .filter(Boolean)
                  .join(" · ")}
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
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t("FiGHT object profiles")}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <Textarea
            aria-label={t("Selected FiGHT object IDs")}
            placeholder="FGT5004, FGM5091"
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
            {t("Map evidence to a FiGHT technique; confirm is required.")}{" "}
            {t("No offensive automation is enabled by default.")}
          </p>
          <div className="grid gap-3 md:grid-cols-3">
            <Input
              aria-label={t("FiGHT technique ID")}
              placeholder="FGT5004"
              value={capTechniqueID}
              onChange={(e) => setCapTechniqueID(e.target.value)}
            />
            <Button onClick={loadCapabilities} disabled={busy}>
              {t("Load capabilities")}
            </Button>
            <Button variant="outline" onClick={generateNavigator} disabled={busy}>
              {t("Generate layer")}
            </Button>
          </div>
          {caps.map((c) => (
            <div key={c.technique_id} className="rounded-md border p-2 text-sm">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-medium">{c.technique_id}</span>
                <span>{c.name}</span>
                <Badge>{c.mode}</Badge>
                <Badge variant="outline">{c.status}</Badge>
              </div>
              <div className="text-muted-foreground text-xs">{(c.tactics || []).join(", ")}</div>
              <div className="text-muted-foreground text-xs">{c.guardrails.join(" · ")}</div>
            </div>
          ))}
          {navigator && (
            <div className="space-y-2 rounded-md border p-3">
              <div className="flex flex-wrap items-center gap-2">
                <Badge>{navigator.domain}</Badge>
                <span className="text-sm">{navigator.name}</span>
                <Badge variant="outline">{navigator.techniques.length}</Badge>
              </div>
              <pre className="max-h-48 overflow-auto bg-muted p-2 text-xs">{JSON.stringify(navigator, null, 2)}</pre>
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
              placeholder="FGT5004"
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
                <Badge key={`${row.tactic_id}-${row.technique_id}`} variant="outline">
                  {row.technique_id} · {row.mappings}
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
                  {m.technique_id} {m.technique_name} · {m.entity_type}:{m.entity_id} · {m.status}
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
