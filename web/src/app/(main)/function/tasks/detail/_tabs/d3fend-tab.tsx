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
  D3fendAssessment,
  D3fendCapability,
  D3fendCoverageRow,
  D3fendKind,
  D3fendMapping,
  D3fendObject,
  D3fendProfile,
  D3fendRelation,
} from "@/lib/types";

const KINDS: (D3fendKind | "")[] = [
  "",
  "tactic",
  "technique",
  "artifact",
  "offensive-technique",
  "control",
  "reference",
  "procedure",
  "object-property",
  "other",
];
const ENTITY_TYPES = ["finding", "fact", "goal", "intent", "asset", "task", "traffic", "qrt"];
const STATUSES = ["observed", "planned", "mitigated", "false-positive", "accepted-risk"];

function selectClass() {
  return "flex h-9 w-full rounded-md border border-input bg-transparent px-3 text-sm";
}

function splitIDs(raw: string): string[] {
  return raw
    .split(/[,\s;]+/)
    .map((id) => id.trim())
    .filter(Boolean);
}

export function D3fendTab({ taskId }: { taskId: string }) {
  const numericTask = Number(taskId);
  const [version, setVersion] = React.useState("");
  const [stats, setStats] = React.useState<Record<string, unknown>>({});
  const [query, setQuery] = React.useState({
    text: "",
    kind: "" as D3fendKind | "",
    tactic: "",
    external_id: "",
    limit: 25,
  });
  const [results, setResults] = React.useState<D3fendObject[]>([]);
  const [detail, setDetail] = React.useState<{
    object: D3fendObject;
    related: D3fendObject[];
    relationships: D3fendRelation[];
  } | null>(null);
  const [assessmentInput, setAssessmentInput] = React.useState({
    attack_id: "",
    tactic: "",
    artifact: "",
    text: "",
  });
  const [selectedText, setSelectedText] = React.useState("");
  const [report, setReport] = React.useState<D3fendAssessment | null>(null);
  const [profiles, setProfiles] = React.useState<D3fendProfile[]>([]);
  const [profileID, setProfileID] = React.useState("0");
  const [profileName, setProfileName] = React.useState("D3FEND countermeasure profile");
  const [profileAssetID, setProfileAssetID] = React.useState("0");
  const [caps, setCaps] = React.useState<D3fendCapability[]>([]);
  const [capKind, setCapKind] = React.useState<D3fendKind | "">("technique");
  const [coverage, setCoverage] = React.useState<D3fendCoverageRow[]>([]);
  const [mappings, setMappings] = React.useState<D3fendMapping[]>([]);
  const [draft, setDraft] = React.useState({
    entity_type: "finding",
    entity_id: "0",
    object_id: "",
    source: "manual",
    confidence: "0.8",
    evidence: "",
    status: "observed",
  });
  const [busy, setBusy] = React.useState(false);

  const loadProfiles = React.useCallback(async () => {
    if (!Number.isFinite(numericTask) || numericTask <= 0) return;
    try {
      const res = await api.d3fendProfiles(taskId);
      setProfiles(res.profiles);
    } catch (e) {
      toast.error(String(e));
    }
  }, [numericTask, taskId]);

  const loadMappings = React.useCallback(async () => {
    if (!Number.isFinite(numericTask) || numericTask <= 0) return;
    try {
      const [list, cov] = await Promise.all([api.d3fendMappings(taskId), api.d3fendCoverage(taskId)]);
      setMappings(list.mappings);
      setCoverage(cov.rows);
    } catch (e) {
      toast.error(String(e));
    }
  }, [numericTask, taskId]);

  React.useEffect(() => {
    api
      .d3fendCatalog()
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
      const res = await api.d3fendSearch(query);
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
      setDetail(await api.d3fendObject(id));
    } catch (e) {
      toast.error(String(e));
    } finally {
      setBusy(false);
    }
  }

  async function assess() {
    const objects = splitIDs(selectedText);
    const hasEvidence = Boolean(
      assessmentInput.attack_id ||
        assessmentInput.tactic ||
        assessmentInput.artifact ||
        assessmentInput.text ||
        objects.length ||
        Number(profileID) > 0,
    );
    if (!hasEvidence) {
      toast.error(t("Task ID and evidence are required"));
      return;
    }
    setBusy(true);
    try {
      setReport(
        await api.d3fendAssess({
          ...assessmentInput,
          objects,
          limit: 25,
          ...(Number(profileID) > 0 ? { profile_id: Number(profileID) } : {}),
        }),
      );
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
      await api.d3fendSaveProfile({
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
      await api.d3fendDeleteProfile(id, taskId);
      toast.success(t("Profile deleted"));
      if (Number(profileID) === id) setProfileID("0");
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
      const res = await api.d3fendCapabilities({ kind: capKind, limit: 200 });
      setCaps(res.capabilities);
    } catch (e) {
      toast.error(String(e));
    } finally {
      setBusy(false);
    }
  }

  async function saveMapping() {
    if (!Number.isFinite(numericTask) || numericTask <= 0 || !draft.object_id.trim()) {
      toast.error(t("Task ID and object ID are required"));
      return;
    }
    setBusy(true);
    try {
      await api.d3fendCreateMapping({
        task_id: numericTask,
        entity_type: draft.entity_type,
        entity_id: Number(draft.entity_id) || 0,
        object_id: draft.object_id.trim(),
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
      await api.d3fendDeleteMapping(id, taskId);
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
          <CardTitle>{t("Embedded D3FEND catalog")}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          {version && <p className="text-muted-foreground text-xs">D3FEND {version}</p>}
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
              onChange={(e) => setQuery({ ...query, kind: e.target.value as D3fendKind | "" })}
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
            <div className="max-h-72 space-y-1 overflow-auto">
              {results.map((o) => (
                <div
                  key={o.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-md border px-3 py-2 text-sm"
                >
                  <div>
                    <span className="font-medium">{o.external_id || o.id}</span> {o.name}
                    <div className="text-muted-foreground text-xs">
                      {o.kind} · {o.tactic || o.level0}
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
                <a className="text-sm underline" href="https://d3fend.mitre.org/" target="_blank" rel="noreferrer">
                  {t("Open on d3fend.mitre.org")}
                </a>
              </div>
              <p className="text-muted-foreground text-sm">{detail.object.description}</p>
              <div className="flex flex-wrap gap-1">
                {detail.related.map((o) => (
                  <Badge key={o.id} variant="outline">
                    {o.external_id || o.name}
                  </Badge>
                ))}
              </div>
              <div className="text-muted-foreground text-xs">
                {detail.relationships.map((rel) => rel.predicate).join(" · ")}
              </div>
            </div>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t("Countermeasure assessment")}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="grid gap-3 md:grid-cols-4">
            <Input
              aria-label={t("Attack ID")}
              placeholder="T1003.005"
              value={assessmentInput.attack_id}
              onChange={(e) => setAssessmentInput({ ...assessmentInput, attack_id: e.target.value })}
            />
            <Input
              aria-label={t("Tactic")}
              placeholder={t("Tactic")}
              value={assessmentInput.tactic}
              onChange={(e) => setAssessmentInput({ ...assessmentInput, tactic: e.target.value })}
            />
            <Input
              aria-label={t("Artifact")}
              placeholder={t("Artifact")}
              value={assessmentInput.artifact}
              onChange={(e) => setAssessmentInput({ ...assessmentInput, artifact: e.target.value })}
            />
            <select
              aria-label={t("Profile")}
              className={selectClass()}
              value={profileID}
              onChange={(e) => setProfileID(e.target.value)}
            >
              <option value="0">{t("No profile")}</option>
              {profiles.map((p) => (
                <option key={p.id} value={String(p.id)}>
                  {p.name} (#{p.id})
                </option>
              ))}
            </select>
          </div>
          <Input
            aria-label={t("Text")}
            placeholder={t("Text")}
            value={assessmentInput.text}
            onChange={(e) => setAssessmentInput({ ...assessmentInput, text: e.target.value })}
          />
          <Textarea
            aria-label={t("Selected D3FEND object IDs")}
            placeholder="D3-CH, D3-PLM"
            value={selectedText}
            onChange={(e) => setSelectedText(e.target.value)}
          />
          <div className="flex flex-wrap gap-2">
            <Button onClick={assess} disabled={busy}>
              {t("Assess evidence")}
            </Button>
            {report && (
              <Badge>
                {t("Candidates")}: {String(report.summary.candidates ?? 0)}
              </Badge>
            )}
            {report && (
              <Badge variant="outline">
                {t("Selected objects")}: {String(report.summary.selected ?? 0)}
              </Badge>
            )}
          </div>
          {report && (
            <div className="max-h-80 space-y-2 overflow-auto">
              {report.candidates.map((c) => (
                <div key={c.object.id} className="rounded-md border p-3 text-sm">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-medium">{c.object.external_id || c.object.id}</span>
                    <span>{c.object.name}</span>
                    <Badge variant="outline">{c.object.kind}</Badge>
                    <Badge>{Math.round(c.confidence * 100)}%</Badge>
                  </div>
                  <div className="text-muted-foreground text-xs">{c.evidence}</div>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t("D3FEND object profiles")}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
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
                <div className="flex gap-2">
                  <Button size="sm" variant="outline" onClick={() => setProfileID(String(p.id))}>
                    {t("Use")}
                  </Button>
                  <Button size="sm" variant="outline" onClick={() => deleteProfile(p.id)} disabled={busy}>
                    {t("Delete")}
                  </Button>
                </div>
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
            {t("Map evidence to a D3FEND object; confirm is required.")}{" "}
            {t("No turnkey offensive module is enabled by default.")}
          </p>
          <div className="grid gap-3 md:grid-cols-3">
            <select
              aria-label={t("Kind")}
              className={selectClass()}
              value={capKind}
              onChange={(e) => setCapKind(e.target.value as D3fendKind | "")}
            >
              {KINDS.map((kind) => (
                <option key={kind || "all"} value={kind}>
                  {kind || t("All kinds")}
                </option>
              ))}
            </select>
            <Button onClick={loadCapabilities} disabled={busy}>
              {t("Load capabilities")}
            </Button>
          </div>
          {caps.map((c) => (
            <div key={c.object_id} className="rounded-md border p-2 text-sm">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-medium">{c.object_id}</span>
                <span>{c.name}</span>
                <Badge>{c.mode}</Badge>
                <Badge variant="outline">{c.status}</Badge>
              </div>
              <div className="text-muted-foreground text-xs">{c.guardrails.join(" · ")}</div>
            </div>
          ))}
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
              aria-label={t("Object ID")}
              placeholder="D3-CH"
              value={draft.object_id}
              onChange={(e) => setDraft({ ...draft, object_id: e.target.value })}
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
                <Badge key={row.object_id} variant="outline">
                  {row.object_id} · {row.mappings}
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
                  {m.object_id} {m.object_name} · {m.entity_type}:{m.entity_id} · {m.status}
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
