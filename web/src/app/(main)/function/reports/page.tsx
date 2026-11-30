"use client";

import * as React from "react";

import {
  BadgeCheckIcon,
  CopyIcon,
  DownloadIcon,
  FileTextIcon,
  PlusIcon,
  RefreshCwIcon,
  Trash2Icon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { api, type ReportDocument, type ReportFinding, type ReportModel } from "@/lib/api";

type FormFinding = ReportFinding & { key: string };

const SEVERITIES = ["critical", "high", "medium", "low", "informational", "unrated"];

const SEVERITY_LABELS: Record<string, string> = {
  critical: t("Critical"),
  high: t("High"),
  medium: t("Medium"),
  low: t("Low"),
  informational: t("Informational"),
  unrated: t("Unrated"),
};

function newFinding(): FormFinding {
  return {
    key: Math.random().toString(36).slice(2),
    title: "",
    severity: "medium",
    description: "",
    impact: "",
    evidence: "",
    remediation: "",
    references: [],
  };
}

export default function ReportsPage() {
  const [tab, setTab] = React.useState("models");
  const [models, setModels] = React.useState<ReportModel[]>([]);
  const [documents, setDocuments] = React.useState<ReportDocument[]>([]);
  const [selectedModelKey, setSelectedModelKey] = React.useState("");
  const [preview, setPreview] = React.useState<ReportDocument | null>(null);
  const [loadingModels, setLoadingModels] = React.useState(true);
  const [loadingDocuments, setLoadingDocuments] = React.useState(false);
  const [generating, setGenerating] = React.useState(false);

  const [title, setTitle] = React.useState(t("Security Assessment Report"));
  const [taskID, setTaskID] = React.useState("");
  const [objectives, setObjectives] = React.useState("");
  const [scopeText, setScopeText] = React.useState("");
  const [findings, setFindings] = React.useState<FormFinding[]>([newFinding()]);

  const loadModels = React.useCallback(() => {
    setLoadingModels(true);
    api
      .reportModels()
      .then((data) => {
        const list = data.models ?? [];
        setModels(list);
        if (list.length > 0 && !list.some((m) => m.key === selectedModelKey)) {
          setSelectedModelKey(list[0].key);
        }
      })
      .catch((e) => toast.error(t("Unable to load report models: {error}", { error: e.message })))
      .finally(() => setLoadingModels(false));
  }, [selectedModelKey]);

  const loadDocuments = React.useCallback(() => {
    setLoadingDocuments(true);
    api
      .reportDocuments()
      .then((data) => setDocuments(data.documents ?? []))
      .catch((e) => toast.error(t("Unable to load reports: {error}", { error: e.message })))
      .finally(() => setLoadingDocuments(false));
  }, []);

  React.useEffect(() => {
    loadModels();
    loadDocuments();
  }, [loadModels, loadDocuments]);

  const selectedModel = models.find((m) => m.key === selectedModelKey) ?? models[0] ?? null;

  const updateFinding = (key: string, field: keyof ReportFinding, value: string | string[]) => {
    setFindings((current) => current.map((f) => (f.key === key ? { ...f, [field]: value } : f)));
  };

  const generate = async () => {
    if (!selectedModel) {
      toast.error(t("Select a report model first"));
      return;
    }
    setGenerating(true);
    try {
      const payload = {
        model_key: selectedModel.key,
        title: title.trim() || t("Security Assessment Report"),
        task_id: taskID.trim() ? Number.parseInt(taskID.trim(), 10) : undefined,
        objectives,
        scope: scopeText
          .split("\n")
          .map((v) => v.trim())
          .filter(Boolean),
        findings: findings.map(({ key: _key, ...finding }) => ({
          ...finding,
          title: finding.title.trim() || t("Finding"),
          references: finding.references.filter(Boolean),
        })),
      };
      const doc = await api.reportGenerate(payload);
      setPreview(doc);
      toast.success(t("Report generated and saved"));
      loadDocuments();
    } catch (e) {
      toast.error(t("Report generation failed: {error}", { error: (e as Error).message }));
    } finally {
      setGenerating(false);
    }
  };

  const copyMarkdown = async () => {
    if (!preview) return;
    try {
      await navigator.clipboard.writeText(preview.markdown);
      toast.success(t("Report markdown copied"));
    } catch (e) {
      toast.error(t("Copy failed: {error}", { error: (e as Error).message }));
    }
  };

  const downloadMarkdown = () => {
    if (!preview) return;
    const blob = new Blob([preview.markdown], { type: "text/markdown;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `${preview.title.replace(/[^a-z0-9]+/gi, "-").toLowerCase() || "report"}.md`;
    link.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="p-4 md:p-6">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="font-semibold text-xl">{t("Reports")}</h1>
          <p className="text-muted-foreground text-sm">
            {t("Professional pentest reporting models and generated reports")}
          </p>
        </div>
        <Badge variant="outline">
          <FileTextIcon className="mr-1 size-3" />
          {models.length} {t("models")}
        </Badge>
      </div>

      <Tabs value={tab} onValueChange={setTab}>
        <TabsList>
          <TabsTrigger value="models">{t("Models")}</TabsTrigger>
          <TabsTrigger value="generate">{t("Generate")}</TabsTrigger>
          <TabsTrigger value="documents">{t("Documents")}</TabsTrigger>
        </TabsList>

        <TabsContent value="models" className="mt-4">
          <div className="mb-3 flex items-center justify-between">
            <p className="text-muted-foreground text-sm">
              {t("Models are seeded from public Bishop Fox and Julio Cesar Fort reports")}
            </p>
            <Button variant="ghost" size="sm" onClick={loadModels} disabled={loadingModels}>
              <RefreshCwIcon className={loadingModels ? "size-4 animate-spin" : "size-4"} /> {t("Refresh")}
            </Button>
          </div>
          <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
            {models.map((model) => (
              <Card key={model.key} className={selectedModelKey === model.key ? "border-primary" : ""}>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2 text-base">
                    <BadgeCheckIcon className="size-4" /> {model.name}
                  </CardTitle>
                  <CardDescription>{model.provider}</CardDescription>
                </CardHeader>
                <CardContent className="space-y-3 text-sm">
                  <div className="flex flex-wrap gap-2">
                    <Badge variant="secondary">{model.report_type}</Badge>
                    <Badge variant="outline">{model.industry}</Badge>
                  </div>
                  <p className="text-muted-foreground">{model.description}</p>
                  <p className="text-muted-foreground text-xs">{model.sample_report}</p>
                  <Button
                    size="sm"
                    variant={selectedModelKey === model.key ? "default" : "outline"}
                    onClick={() => {
                      setSelectedModelKey(model.key);
                      setTab("generate");
                    }}
                  >
                    {selectedModelKey === model.key ? t("Selected") : t("Use model")}
                  </Button>
                </CardContent>
              </Card>
            ))}
          </div>
          {!loadingModels && models.length === 0 ? (
            <Card>
              <CardContent className="py-8 text-center text-muted-foreground text-sm">
                {t("No report models found. Apply migration 0056_reports.sql.")}
              </CardContent>
            </Card>
          ) : null}
        </TabsContent>

        <TabsContent value="generate" className="mt-4">
          <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
            <Card>
              <CardHeader>
                <CardTitle className="text-base">{t("Report workbench")}</CardTitle>
                <CardDescription>{selectedModel ? selectedModel.name : t("No model selected")}</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="grid gap-3 md:grid-cols-2">
                  <div className="space-y-1">
                    <Label>{t("Report model")}</Label>
                    <select
                      className="flex h-9 w-full rounded-md border border-input bg-transparent px-3 py-1 text-sm"
                      value={selectedModelKey}
                      onChange={(e) => setSelectedModelKey(e.target.value)}
                    >
                      {models.map((model) => (
                        <option key={model.key} value={model.key}>
                          {model.name}
                        </option>
                      ))}
                    </select>
                  </div>
                  <div className="space-y-1">
                    <Label>{t("Task ID")}</Label>
                    <Input
                      inputMode="numeric"
                      value={taskID}
                      onChange={(e) => setTaskID(e.target.value)}
                      placeholder="0"
                    />
                  </div>
                </div>
                <div className="space-y-1">
                  <Label>{t("Report title")}</Label>
                  <Input value={title} onChange={(e) => setTitle(e.target.value)} />
                </div>
                <div className="space-y-1">
                  <Label>{t("Objectives")}</Label>
                  <Textarea
                    value={objectives}
                    onChange={(e) => setObjectives(e.target.value)}
                    placeholder={t("Describe the assessment objectives")}
                  />
                </div>
                <div className="space-y-1">
                  <Label>{t("Scope, one target per line")}</Label>
                  <Textarea
                    value={scopeText}
                    onChange={(e) => setScopeText(e.target.value)}
                    placeholder={"app.example.test\napi.example.test"}
                  />
                </div>

                <div className="space-y-3">
                  <div className="flex items-center justify-between">
                    <Label>{t("Findings")}</Label>
                    <Button size="sm" variant="outline" onClick={() => setFindings((v) => [...v, newFinding()])}>
                      <PlusIcon className="size-4" /> {t("Add finding")}
                    </Button>
                  </div>
                  {findings.map((finding, index) => (
                    <Card key={finding.key} className="p-3">
                      <div className="mb-3 flex items-center justify-between">
                        <Badge variant="outline">F-{index + 1}</Badge>
                        <Button
                          size="icon"
                          variant="ghost"
                          onClick={() => setFindings((v) => v.filter((f) => f.key !== finding.key))}
                          disabled={findings.length === 1}
                        >
                          <Trash2Icon className="size-4" />
                        </Button>
                      </div>
                      <div className="grid gap-3 md:grid-cols-2">
                        <div className="space-y-1">
                          <Label>{t("Finding title")}</Label>
                          <Input
                            value={finding.title}
                            onChange={(e) => updateFinding(finding.key, "title", e.target.value)}
                          />
                        </div>
                        <div className="space-y-1">
                          <Label>{t("Severity")}</Label>
                          <select
                            className="flex h-9 w-full rounded-md border border-input bg-transparent px-3 py-1 text-sm"
                            value={finding.severity}
                            onChange={(e) => updateFinding(finding.key, "severity", e.target.value)}
                          >
                            {SEVERITIES.map((severity) => (
                              <option key={severity} value={severity}>
                                {SEVERITY_LABELS[severity]}
                              </option>
                            ))}
                          </select>
                        </div>
                      </div>
                      <div className="mt-3 grid gap-3 md:grid-cols-2">
                        <div className="space-y-1">
                          <Label>{t("Description")}</Label>
                          <Textarea
                            value={finding.description}
                            onChange={(e) => updateFinding(finding.key, "description", e.target.value)}
                          />
                        </div>
                        <div className="space-y-1">
                          <Label>{t("Impact")}</Label>
                          <Textarea
                            value={finding.impact}
                            onChange={(e) => updateFinding(finding.key, "impact", e.target.value)}
                          />
                        </div>
                        <div className="space-y-1">
                          <Label>{t("Evidence")}</Label>
                          <Textarea
                            value={finding.evidence}
                            onChange={(e) => updateFinding(finding.key, "evidence", e.target.value)}
                          />
                        </div>
                        <div className="space-y-1">
                          <Label>{t("Remediation")}</Label>
                          <Textarea
                            value={finding.remediation}
                            onChange={(e) => updateFinding(finding.key, "remediation", e.target.value)}
                          />
                        </div>
                      </div>
                      <div className="mt-3 space-y-1">
                        <Label>{t("References, comma separated")}</Label>
                        <Input
                          value={finding.references.join(", ")}
                          onChange={(e) =>
                            updateFinding(
                              finding.key,
                              "references",
                              e.target.value
                                .split(",")
                                .map((v) => v.trim())
                                .filter(Boolean),
                            )
                          }
                        />
                      </div>
                    </Card>
                  ))}
                </div>

                <Button onClick={generate} disabled={generating || !selectedModel}>
                  <FileTextIcon className="size-4" /> {generating ? t("Generating") : t("Generate report")}
                </Button>
              </CardContent>
            </Card>

            <Card>
              <CardHeader className="flex flex-row items-center justify-between">
                <CardTitle className="text-base">{t("Markdown preview")}</CardTitle>
                <div className="flex gap-2">
                  <Button size="sm" variant="outline" onClick={copyMarkdown} disabled={!preview}>
                    <CopyIcon className="size-4" /> {t("Copy")}
                  </Button>
                  <Button size="sm" variant="outline" onClick={downloadMarkdown} disabled={!preview}>
                    <DownloadIcon className="size-4" /> {t("Download")}
                  </Button>
                </div>
              </CardHeader>
              <CardContent>
                {preview ? (
                  <div className="space-y-3">
                    <div className="flex flex-wrap items-center gap-2 text-sm">
                      <Badge>{preview.model_key}</Badge>
                      <Badge variant="secondary">{preview.status}</Badge>
                      <span className="text-muted-foreground">#{preview.id}</span>
                    </div>
                    <pre className="max-h-[70vh] overflow-auto whitespace-pre-wrap rounded-md bg-muted p-3 text-xs">
                      {preview.markdown}
                    </pre>
                  </div>
                ) : (
                  <p className="py-8 text-center text-muted-foreground text-sm">
                    {t("Generate a report to see the professional Markdown output")}
                  </p>
                )}
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        <TabsContent value="documents" className="mt-4">
          <Card>
            <CardHeader className="flex flex-row items-center justify-between">
              <CardTitle className="text-base">{t("Saved reports")}</CardTitle>
              <Button variant="ghost" size="sm" onClick={loadDocuments} disabled={loadingDocuments}>
                <RefreshCwIcon className={loadingDocuments ? "size-4 animate-spin" : "size-4"} /> {t("Refresh")}
              </Button>
            </CardHeader>
            <CardContent>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t("Title")}</TableHead>
                    <TableHead>{t("Model")}</TableHead>
                    <TableHead>{t("Status")}</TableHead>
                    <TableHead>{t("Created")}</TableHead>
                    <TableHead className="text-right">{t("Actions")}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {documents.map((doc) => (
                    <TableRow key={doc.id}>
                      <TableCell className="font-medium">{doc.title}</TableCell>
                      <TableCell>{doc.model_key}</TableCell>
                      <TableCell>
                        <Badge variant="secondary">{doc.status}</Badge>
                      </TableCell>
                      <TableCell>{doc.created_at}</TableCell>
                      <TableCell className="text-right">
                        <Button
                          size="sm"
                          variant="outline"
                          onClick={() => {
                            api
                              .reportDocument(doc.id)
                              .then((full) => {
                                setPreview(full);
                                setTab("generate");
                              })
                              .catch((e) => toast.error(t("Unable to load report: {error}", { error: e.message })));
                          }}
                        >
                          {t("View")}
                        </Button>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
              {!loadingDocuments && documents.length === 0 ? (
                <p className="py-8 text-center text-muted-foreground text-sm">{t("No reports saved yet")}</p>
              ) : null}
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  );
}
