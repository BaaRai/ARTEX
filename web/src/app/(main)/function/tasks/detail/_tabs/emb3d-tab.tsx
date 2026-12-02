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
  Emb3dCapability,
  Emb3dCoverageRow,
  Emb3dKind,
  Emb3dMapping,
  Emb3dObject,
  Emb3dProfile,
  Emb3dPropertyInference,
  Emb3dRelationship,
  Emb3dReport,
} from "@/lib/types";

const KINDS: (Emb3dKind | "")[] = ["", "property", "threat", "mitigation"];
const ENTITY_TYPES = ["finding", "fact", "goal", "intent", "asset", "task", "traffic", "qrt"];
const STATUSES = ["observed", "planned", "mitigated", "false-positive", "accepted-risk"];

function selectClass() {
  return "flex h-9 w-full rounded-md border border-input bg-transparent px-3 text-sm";
}

function splitIDs(raw: string): string[] {
  return raw
    .split(/[,\s;]+/)
    .map((id) => id.trim().toUpperCase())
    .filter(Boolean);
}

export function Emb3dTab({ taskId }: { taskId: string }) {
  const numericTask = Number(taskId);
  const [bundle, setBundle] = React.useState("");
  const [stats, setStats] = React.useState<Record<string, string | number>>({});
  const [query, setQuery] = React.useState({
    text: "",
    kind: "" as Emb3dKind | "",
    category: "",
    maturity: "",
    external_id: "",
    limit: 25,
  });
  const [results, setResults] = React.useState<Emb3dObject[]>([]);
  const [detail, setDetail] = React.useState<{
    object: Emb3dObject;
    related: Emb3dObject[];
    relationships: Emb3dRelationship[];
  } | null>(null);
  const [assetID, setAssetID] = React.useState("");
  const [inferences, setInferences] = React.useState<Emb3dPropertyInference[]>([]);
  const [selectedText, setSelectedText] = React.useState("");
  const [profiles, setProfiles] = React.useState<Emb3dProfile[]>([]);
  const [profileID, setProfileID] = React.useState("0");
  const [profileName, setProfileName] = React.useState("Device property profile");
  const [profileAssetID, setProfileAssetID] = React.useState("0");
  const [report, setReport] = React.useState<Emb3dReport | null>(null);
  const [caps, setCaps] = React.useState<Emb3dCapability[]>([]);
  const [capCategory, setCapCategory] = React.useState("");
  const [capMaturity, setCapMaturity] = React.useState("");
  const [coverage, setCoverage] = React.useState<Emb3dCoverageRow[]>([]);
  const [mappings, setMappings] = React.useState<Emb3dMapping[]>([]);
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
      const res = await api.emb3dProfiles(taskId);
      setProfiles(res.profiles);
    } catch (e) {
      toast.error(String(e));
    }
  }, [numericTask, taskId]);

  const loadMappings = React.useCallback(async () => {
    if (!Number.isFinite(numericTask) || numericTask <= 0) return;
    try {
      const [list, cov] = await Promise.all([api.emb3dMappings(taskId), api.emb3dCoverage(taskId)]);
      setMappings(list.mappings);
      setCoverage(cov.rows);
    } catch (e) {
      toast.error(String(e));
    }
  }, [numericTask, taskId]);

  React.useEffect(() => {
    api
      .emb3dCatalog()
      .then((res) => {
        setBundle(res.bundle_id);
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
      const res = await api.emb3dSearch(query);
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
      setDetail(await api.emb3dObject(id));
    } catch (e) {
      toast.error(String(e));
    } finally {
      setBusy(false);
    }
  }

  async function infer() {
    const id = Number(assetID) || 0;
    if (id <= 0) {
      toast.error(t("Asset ID is required"));
      return;
    }
    setBusy(true);
    try {
      const res = await api.emb3dInfer(id, taskId);
      setInferences(res.properties);
      if (res.suggested_ids.length > 0) {
        const merged = splitIDs(`${selectedText},${res.suggested_ids.join(",")}`);
        setSelectedText(merged.join(", "));
        setProfileAssetID(String(id));
      }
    } catch (e) {
      toast.error(String(e));
    } finally {
      setBusy(false);
    }
  }

  async function assess() {
    const properties = splitIDs(selectedText);
    const id = Number(profileID) || 0;
    if (properties.length === 0 && id <= 0) {
      toast.error(t("Task ID and property IDs are required"));
      return;
    }
    setBusy(true);
    try {
      setReport(await api.emb3dAssess(id > 0 ? { profile_id: id } : { properties }));
    } catch (e) {
      toast.error(String(e));
    } finally {
      setBusy(false);
    }
  }

  async function saveProfile() {
    const properties = splitIDs(selectedText);
    if (properties.length === 0) {
      toast.error(t("Task ID and property IDs are required"));
      return;
    }
    setBusy(true);
    try {
      await api.emb3dSaveProfile({
        task_id: numericTask,
        asset_id: Number(profileAssetID) || 0,
        name: profileName,
        properties,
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
      await api.emb3dDeleteProfile(id, taskId);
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
      const res = await api.emb3dCapabilities({ category: capCategory, maturity: capMaturity, limit: 200 });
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
      await api.emb3dCreateMapping({
        task_id: numericTask,
        entity_type: draft.entity_type,
        entity_id: Number(draft.entity_id) || 0,
        object_id: draft.object_id.trim().toUpperCase(),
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
      await api.emb3dDeleteMapping(id, taskId);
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
          <CardTitle>{t("Embedded EMB3D catalog")}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          {bundle && <p className="text-muted-foreground text-xs">{bundle}</p>}
          <div className="flex flex-wrap gap-2">
            {Object.entries(stats)
              .filter(([, value]) => typeof value === "number")
              .map(([key, value]) => (
                <Badge key={key}>
                  {key}: {String(value)}
                </Badge>
              ))}
          </div>
          <div className="grid gap-3 md:grid-cols-3 lg:grid-cols-5">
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
              onChange={(e) => setQuery({ ...query, kind: e.target.value as Emb3dKind | "" })}
            >
              <option value="">{t("All kinds")}</option>
              {KINDS.filter(Boolean).map((kind) => (
                <option key={kind} value={kind}>
                  {kind}
                </option>
              ))}
            </select>
            <Input
              aria-label={t("Category")}
              placeholder={t("Category")}
              value={query.category}
              onChange={(e) => setQuery({ ...query, category: e.target.value })}
            />
            <Input
              aria-label={t("Maturity")}
              placeholder={t("Maturity")}
              value={query.maturity}
              onChange={(e) => setQuery({ ...query, maturity: e.target.value })}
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
                    <span className="font-medium">{o.external_id}</span> {o.name}
                    <div className="text-muted-foreground text-xs">
                      {o.kind} · {o.category || o.maturity}
                    </div>
                  </div>
                  <Button size="sm" variant="outline" onClick={() => showObject(o.external_id)}>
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
                <Badge>{detail.object.kind}</Badge>
                {detail.object.url && (
                  <a className="text-sm underline" href={detail.object.url} target="_blank" rel="noreferrer">
                    {t("Open on emb3d.mitre.org")}
                  </a>
                )}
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
                {detail.relationships.map((rel) => rel.kind).join(" · ")}
              </div>
            </div>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t("Asset inference and assessment")}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <p className="text-muted-foreground text-sm">
            {t("Asset inference suggests device properties; writes still require confirm.")}
          </p>
          <div className="grid gap-3 md:grid-cols-3">
            <Input
              aria-label={t("Asset ID")}
              placeholder={t("Asset ID")}
              value={assetID}
              onChange={(e) => setAssetID(e.target.value)}
              inputMode="numeric"
            />
            <Button onClick={infer} disabled={busy}>
              {t("Infer properties")}
            </Button>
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
          {inferences.length > 0 && (
            <div className="max-h-56 space-y-1 overflow-auto">
              {inferences.map((item) => (
                <div
                  key={item.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-md border px-3 py-2 text-sm"
                >
                  <span>
                    {item.id} · {item.name} · {Math.round(item.confidence * 100)}%
                  </span>
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() => setSelectedText(splitIDs(`${selectedText},${item.id}`).join(", "))}
                  >
                    {t("Add")}
                  </Button>
                </div>
              ))}
            </div>
          )}
          <Textarea
            aria-label={t("Selected property IDs")}
            placeholder="PID-311, PID-312"
            value={selectedText}
            onChange={(e) => setSelectedText(e.target.value)}
          />
          <div className="flex flex-wrap gap-2">
            <Button onClick={assess} disabled={busy}>
              {t("Assess properties")}
            </Button>
            {report && (
              <Badge>{t("Unmitigated threats: {n}", { n: String(report.summary.unmitigated_threats ?? 0) })}</Badge>
            )}
          </div>
          {report && (
            <div className="max-h-80 space-y-2 overflow-auto">
              {report.threats.map((a) => (
                <div key={a.threat.external_id} className="rounded-md border p-3 text-sm">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-medium">{a.threat.external_id}</span>
                    <span>{a.threat.name}</span>
                    <Badge variant="outline">{a.threat.maturity || a.threat.category}</Badge>
                  </div>
                  <div className="text-muted-foreground text-xs">
                    {t("Properties")}: {a.properties.map((p) => p.external_id).join(", ") || "-"} · {t("Mitigations")}:{" "}
                    {a.mitigations.map((m) => m.external_id).join(", ") || "-"}
                  </div>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t("Device property profiles")}</CardTitle>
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
                  {p.name} · {p.properties.join(", ")}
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
            {t("Map device properties or evidence to an EMB3D object; confirm is required.")}{" "}
            {t("No turnkey offensive module is enabled by default.")}
          </p>
          <div className="grid gap-3 md:grid-cols-3">
            <Input
              aria-label={t("Category")}
              placeholder={t("Category")}
              value={capCategory}
              onChange={(e) => setCapCategory(e.target.value)}
            />
            <Input
              aria-label={t("Maturity")}
              placeholder={t("Maturity")}
              value={capMaturity}
              onChange={(e) => setCapMaturity(e.target.value)}
            />
            <Button onClick={loadCapabilities} disabled={busy}>
              {t("Load capabilities")}
            </Button>
          </div>
          {caps.map((c) => (
            <div key={c.threat_id} className="rounded-md border p-2 text-sm">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-medium">{c.threat_id}</span>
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
              placeholder="PID-311"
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
