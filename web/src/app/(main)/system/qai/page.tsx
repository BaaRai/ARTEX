"use client";

import * as React from "react";

import {
  AtomIcon,
  CheckCircle2Icon,
  DownloadIcon,
  Loader2Icon,
  PlayIcon,
  RefreshCwIcon,
  SaveIcon,
  ShieldCheckIcon,
  StarIcon,
  Trash2Icon,
  ZapIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Separator } from "@/components/ui/separator";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type {
  QAIJob,
  QAIProvider,
  QAISDKStatus,
  QAIStatus,
  QAITestPreset,
  QAITestPresetResult,
  QAITLSProbeResult,
  QAIVendor,
} from "@/lib/types";
import { cn } from "@/lib/utils";

const NONE = "__none__";
const emptyProvider = {
  name: "",
  vendor: "qai-gateway",
  base_url: "",
  api_key: "",
  clear_key: false,
  region: "",
  project: "",
  backend: "",
  model: "qai-inference",
  proxy: "",
  options: "{}",
  enabled: true,
  priority: 0,
  active: false,
};

type ProviderForm = typeof emptyProvider;

function stateClass(state: string) {
  if (state === "completed") return "bg-emerald-500/10 text-emerald-500 border-emerald-500/20";
  if (state === "failed") return "bg-red-500/10 text-red-500 border-red-500/20";
  if (state === "running" || state === "queued") return "bg-amber-500/10 text-amber-500 border-amber-500/20";
  return "bg-muted text-muted-foreground";
}

function sdkStatusBadge(sdk: QAISDKStatus) {
  if (sdk.built_in) {
    return (
      <Badge variant="outline" className="text-emerald-500">
        {t("Built-in")}
      </Badge>
    );
  }
  if (sdk.installed) {
    return (
      <Badge variant="outline" className="text-emerald-500">
        {t("Installed")}
      </Badge>
    );
  }
  return (
    <Badge variant="outline" className="text-muted-foreground">
      {t("Not installed")}
    </Badge>
  );
}

export default function QUARTEXPage() {
  const [vendors, setVendors] = React.useState<QAIVendor[]>([]);
  const [providers, setProviders] = React.useState<QAIProvider[]>([]);
  const [status, setStatus] = React.useState<QAIStatus | null>(null);
  const [jobs, setJobs] = React.useState<QAIJob[]>([]);
  const [form, setForm] = React.useState<ProviderForm>(emptyProvider);
  const [editing, setEditing] = React.useState<number | null>(null);
  const [run, setRun] = React.useState({
    kind: "circuit",
    vendor: NONE,
    program: "",
    prompt: "",
    backend: "",
    shots: 100,
    params: "{}",
  });
  const [runResult, setRunResult] = React.useState<unknown>(null);
  const [pqcText, setPqcText] = React.useState("");
  const [pqcResult, setPqcResult] = React.useState<unknown>(null);
  const [sdks, setSdks] = React.useState<QAISDKStatus[]>([]);
  const [presets, setPresets] = React.useState<QAITestPreset[]>([]);
  const [presetResult, setPresetResult] = React.useState<QAITestPresetResult | null>(null);
  const [tlsTarget, setTlsTarget] = React.useState("");
  const [tlsInsecure, setTlsInsecure] = React.useState(false);
  const [tlsResult, setTlsResult] = React.useState<QAITLSProbeResult | null>(null);
  const [activeTab, setActiveTab] = React.useState("providers");
  const [busy, setBusy] = React.useState(false);

  const load = React.useCallback(async () => {
    try {
      const [v, p, s, j, sdkRes, preRes] = await Promise.all([
        api.qaiVendors(),
        api.qaiProviders(),
        api.qaiStatus(),
        api.qaiJobs(100),
        api.qaiSDKs(),
        api.qaiPresets(),
      ]);
      setVendors(v.vendors ?? []);
      setProviders(p.providers ?? []);
      setStatus(s);
      setJobs(j.jobs ?? []);
      setSdks(sdkRes.sdks ?? []);
      setPresets(preRes.presets ?? []);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : t("Failed to load QUARTEX"));
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  const set = <K extends keyof ProviderForm>(key: K, value: ProviderForm[K]) =>
    setForm((f) => ({ ...f, [key]: value }));

  const save = async () => {
    let options: Record<string, string>;
    try {
      options = JSON.parse(form.options || "{}") as Record<string, string>;
    } catch {
      toast.error(t("Options must be a JSON object"));
      return;
    }
    setBusy(true);
    try {
      await api.qaiSaveProvider({
        ...(editing ? { id: editing } : {}),
        name: form.name,
        vendor: form.vendor as QAIProvider["vendor"],
        base_url: form.base_url,
        api_key: form.api_key,
        ...(editing ? { clear_api_key: form.clear_key } : {}),
        region: form.region,
        project: form.project,
        backend: form.backend,
        model: form.model,
        proxy: form.proxy,
        options,
        enabled: form.enabled,
        priority: form.priority,
        active: form.active,
      });
      toast.success(t("QUARTEX provider saved"));
      setForm(emptyProvider);
      setEditing(null);
      await load();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : t("Failed to save provider"));
    } finally {
      setBusy(false);
    }
  };

  const edit = (p: QAIProvider) => {
    setEditing(p.id);
    setForm({
      name: p.name,
      vendor: p.vendor,
      base_url: p.base_url,
      api_key: "",
      clear_key: false,
      region: p.region ?? "",
      project: p.project ?? "",
      backend: p.backend ?? "",
      model: p.model ?? "",
      proxy: p.proxy ?? "",
      options: JSON.stringify(p.options ?? {}, null, 2),
      enabled: p.enabled,
      priority: p.priority,
      active: p.active,
    });
  };

  const testProvider = async (id: number) => {
    try {
      const r = await api.qaiTestProvider(id);
      if (r.ok) toast.success(`${t("Endpoint reachable")}: ${r.vendor ?? ""}`);
      else toast.error(`${t("Endpoint check failed")}: ${r.error ?? ""}`);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : t("Endpoint check failed"));
    }
  };

  const runJob = async () => {
    let params: Record<string, unknown>;
    try {
      params = JSON.parse(run.params || "{}") as Record<string, unknown>;
    } catch {
      toast.error(t("Params must be a JSON object"));
      return;
    }
    setBusy(true);
    try {
      const r = await api.qaiRun({
        kind: run.kind,
        vendor: run.vendor === NONE ? undefined : run.vendor,
        program: run.program,
        prompt: run.prompt,
        backend: run.backend,
        shots: run.shots,
        params,
      });
      setRunResult(r.hex ? { hex: r.hex, bytes: r.bytes } : { job: r.job, result: r.result });
      toast.success(t("QUARTEX job finished"));
      await load();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : t("QUARTEX job failed"));
    } finally {
      setBusy(false);
    }
  };

  const scanPQC = async () => {
    setBusy(true);
    try {
      const r = await api.qaiPQC(pqcText, true);
      setPqcResult(r);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : t("PQC scan failed"));
    } finally {
      setBusy(false);
    }
  };

  const autoConfigureLocal = async () => {
    setBusy(true);
    try {
      await api.qaiAutoConfigureLocal();
      toast.success(t("Local simulator configured and activated"));
      await load();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : t("Failed to configure local simulator"));
    } finally {
      setBusy(false);
    }
  };

  const installSDK = async (id: string) => {
    setBusy(true);
    try {
      const r = await api.qaiInstallSDK(id, true);
      if (!r.ok) {
        toast.error(`${t("SDK install failed")}: ${r.error ?? r.output ?? ""}`);
      } else if (r.requires_credential) {
        toast.success(t("SDK installed; enter vendor credentials in Providers tab"));
      } else {
        toast.success(t("SDK installed"));
      }
      await load();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : t("SDK install failed"));
    } finally {
      setBusy(false);
    }
  };

  const runPreset = async (id: string) => {
    setBusy(true);
    try {
      const r = await api.qaiRunPreset(id);
      setPresetResult(r);
      toast.success(t("Preset test completed"));
      await load();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : t("Preset test failed"));
    } finally {
      setBusy(false);
    }
  };

  const loadPresetInPQC = (preset: QAITestPreset) => {
    setPqcText(preset.sample);
    setActiveTab("pqc");
    toast.success(t("Preset loaded into Post-quantum scanner"));
  };

  const runTLSProbe = async () => {
    setBusy(true);
    try {
      const r = await api.qaiTLSProbe(tlsTarget, tlsInsecure);
      setTlsResult(r);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : t("TLS probe failed"));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6 p-6">
      <div className="flex items-center justify-between gap-4">
        <div>
          <h1 className="flex items-center gap-2 text-2xl font-semibold">
            <AtomIcon className="size-6" /> {t("QUARTEX · Quantum AI")}
          </h1>
          <p className="text-muted-foreground text-sm">
            {t("Multi-vendor quantum compute, quantum ML, QRNG and post-quantum migration analysis.")}
          </p>
        </div>
        <Button variant="outline" onClick={() => void load()} disabled={busy}>
          <RefreshCwIcon className="size-4" /> {t("Refresh")}
        </Button>
      </div>

      <div className="grid gap-3 md:grid-cols-4">
        <Card>
          <CardContent className="p-4">
            <div className="text-muted-foreground text-xs">{t("Providers")}</div>
            <div className="text-2xl font-semibold">{status?.providers ?? 0}</div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <div className="text-muted-foreground text-xs">{t("Active")}</div>
            <div className="truncate text-lg font-semibold">{status?.active ? status.active_name : t("none")}</div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <div className="text-muted-foreground text-xs">{t("Jobs")}</div>
            <div className="text-2xl font-semibold">{status?.jobs ?? 0}</div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <div className="text-muted-foreground text-xs">{t("Vendors")}</div>
            <div className="text-2xl font-semibold">{vendors.length}</div>
          </CardContent>
        </Card>
      </div>

      <Tabs value={activeTab} onValueChange={setActiveTab}>
        <TabsList className="flex-wrap">
          <TabsTrigger value="providers">{t("Providers")}</TabsTrigger>
          <TabsTrigger value="sdk-lab">{t("SDKs & Test Lab")}</TabsTrigger>
          <TabsTrigger value="run">{t("Run a job")}</TabsTrigger>
          <TabsTrigger value="jobs">{t("Job ledger")}</TabsTrigger>
          <TabsTrigger value="pqc">{t("Post-quantum")}</TabsTrigger>
          <TabsTrigger value="vendors">{t("Vendor catalogue")}</TabsTrigger>
        </TabsList>

        <TabsContent value="providers" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle>{editing ? t("Edit provider") : t("New provider")}</CardTitle>
            </CardHeader>
            <CardContent className="grid gap-3 md:grid-cols-2">
              <div className="space-y-1">
                <Label htmlFor="qai-name">{t("Name")}</Label>
                <Input id="qai-name" value={form.name} onChange={(e) => set("name", e.target.value)} />
              </div>
              <div className="space-y-1">
                <Label htmlFor="qai-vendor">{t("Vendor")}</Label>
                <Select value={form.vendor} onValueChange={(v) => set("vendor", v)}>
                  <SelectTrigger id="qai-vendor">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {vendors.map((v) => (
                      <SelectItem key={v.id} value={v.id}>
                        {v.name}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-1 md:col-span-2">
                <Label htmlFor="qai-url">{t("Base URL")}</Label>
                <Input
                  id="qai-url"
                  value={form.base_url}
                  placeholder="https://api.example.com"
                  onChange={(e) => set("base_url", e.target.value)}
                />
              </div>
              <div className="space-y-1 md:col-span-2">
                <Label htmlFor="qai-key">{t("Credential / API key")}</Label>
                <Input
                  id="qai-key"
                  type="password"
                  value={form.api_key}
                  placeholder={editing ? t("leave blank to keep") : ""}
                  onChange={(e) => set("api_key", e.target.value)}
                />
              </div>
              {editing ? (
                <div className="flex items-center justify-between rounded-md border p-3">
                  <Label htmlFor="qai-clear">{t("Clear saved credential")}</Label>
                  <Switch id="qai-clear" checked={form.clear_key} onCheckedChange={(v) => set("clear_key", v)} />
                </div>
              ) : null}
              <div className="space-y-1">
                <Label htmlFor="qai-region">{t("Region")}</Label>
                <Input id="qai-region" value={form.region} onChange={(e) => set("region", e.target.value)} />
              </div>
              <div className="space-y-1">
                <Label htmlFor="qai-project">{t("Project / resource")}</Label>
                <Input id="qai-project" value={form.project} onChange={(e) => set("project", e.target.value)} />
              </div>
              <div className="space-y-1">
                <Label htmlFor="qai-backend">{t("Backend / target")}</Label>
                <Input id="qai-backend" value={form.backend} onChange={(e) => set("backend", e.target.value)} />
              </div>
              <div className="space-y-1">
                <Label htmlFor="qai-model">{t("Model")}</Label>
                <Input id="qai-model" value={form.model} onChange={(e) => set("model", e.target.value)} />
              </div>
              <div className="space-y-1 md:col-span-2">
                <Label htmlFor="qai-options">{t("Vendor options (JSON)")}</Label>
                <Textarea
                  id="qai-options"
                  value={form.options}
                  onChange={(e) => set("options", e.target.value)}
                  rows={3}
                />
              </div>
              <div className="flex items-center justify-between rounded-md border p-3">
                <Label htmlFor="qai-enabled">{t("Enabled")}</Label>
                <Switch id="qai-enabled" checked={form.enabled} onCheckedChange={(v) => set("enabled", v)} />
              </div>
              <div className="flex items-center justify-between rounded-md border p-3">
                <Label htmlFor="qai-active">{t("Make active")}</Label>
                <Switch id="qai-active" checked={form.active} onCheckedChange={(v) => set("active", v)} />
              </div>
              <div className="space-y-1">
                <Label htmlFor="qai-priority">{t("Priority")}</Label>
                <Input
                  id="qai-priority"
                  type="number"
                  value={form.priority}
                  onChange={(e) => set("priority", Number(e.target.value))}
                />
              </div>
              <div className="flex items-end gap-2">
                <Button onClick={() => void save()} disabled={busy || !form.name}>
                  <SaveIcon className="size-4" /> {t("Save")}
                </Button>
                {editing ? (
                  <Button
                    variant="ghost"
                    onClick={() => {
                      setEditing(null);
                      setForm(emptyProvider);
                    }}
                  >
                    {t("Cancel")}
                  </Button>
                ) : null}
              </div>
            </CardContent>
          </Card>

          <div className="space-y-2">
            {providers.map((p) => (
              <Card key={p.id}>
                <CardContent className="flex flex-wrap items-center justify-between gap-3 p-4">
                  <div className="flex items-center gap-3">
                    <div>
                      <div className="flex items-center gap-2 font-medium">
                        {p.name}
                        {p.active ? (
                          <Badge variant="secondary">
                            <StarIcon className="size-3" /> {t("active")}
                          </Badge>
                        ) : null}
                      </div>
                      <div className="text-muted-foreground font-mono text-xs">
                        {p.vendor} · {p.base_url || t("no URL")} · {p.api_key_hint || t("no credential")}
                      </div>
                    </div>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <Badge variant="outline" className={cn(p.enabled ? "text-emerald-500" : "text-muted-foreground")}>
                      {p.enabled ? t("enabled") : t("disabled")}
                    </Badge>
                    <Button size="sm" variant="outline" onClick={() => void api.qaiActivateProvider(p.id).then(load)}>
                      {t("Activate")}
                    </Button>
                    <Button size="sm" variant="outline" onClick={() => void testProvider(p.id)}>
                      <ZapIcon className="size-3" /> {t("Test")}
                    </Button>
                    <Button size="sm" variant="outline" onClick={() => edit(p)}>
                      {t("Edit")}
                    </Button>
                    <Button size="sm" variant="destructive" onClick={() => void api.qaiDeleteProvider(p.id).then(load)}>
                      <Trash2Icon className="size-3" />
                    </Button>
                  </div>
                </CardContent>
              </Card>
            ))}
            {providers.length === 0 ? (
              <div className="text-muted-foreground text-sm">
                {t("No providers configured. Add one above or set ARTEX_QAI_* in the environment.")}
              </div>
            ) : null}
          </div>
        </TabsContent>

        <TabsContent value="sdk-lab" className="space-y-4">
          <Card>
            <CardContent className="flex flex-wrap items-center justify-between gap-4 p-4">
              <div>
                <div className="font-medium">{t("Quick local setup")}</div>
                <div className="text-muted-foreground text-sm">
                  {t("Run in-process OpenQASM 3, QUBO annealing, and QRNG tests with zero external setup.")}
                </div>
              </div>
              <Button onClick={() => void autoConfigureLocal()} disabled={busy}>
                <ZapIcon className="size-4" /> {t("Auto-configure Local Simulator")}
              </Button>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>{t("Live TLS 1.3 X25519MLKEM768 Probe")}</CardTitle>
            </CardHeader>
            <CardContent className="space-y-3">
              <div className="flex flex-wrap items-end gap-3">
                <div className="min-w-64 flex-1 space-y-1">
                  <Label htmlFor="tls-probe-target">{t("Target host or URL")}</Label>
                  <Input
                    id="tls-probe-target"
                    value={tlsTarget}
                    placeholder="example.com:443"
                    onChange={(e) => setTlsTarget(e.target.value)}
                  />
                </div>
                <div className="flex items-center gap-2 rounded-md border px-3 py-2">
                  <Switch id="tls-probe-insecure" checked={tlsInsecure} onCheckedChange={setTlsInsecure} />
                  <Label htmlFor="tls-probe-insecure">{t("Allow self-signed certificate")}</Label>
                </div>
                <Button onClick={() => void runTLSProbe()} disabled={busy || !tlsTarget.trim()}>
                  <ZapIcon className="size-4" /> {t("Probe TLS")}
                </Button>
              </div>
              {tlsResult ? (
                <div className="space-y-2 rounded-md border p-3 text-xs">
                  <div className="flex flex-wrap items-center gap-2">
                    <Badge
                      variant="outline"
                      className={tlsResult.post_quantum_ready ? "text-emerald-500" : "text-amber-500"}
                    >
                      {tlsResult.post_quantum_ready ? t("Post-quantum ready") : t("Classical only")}
                    </Badge>
                    {tlsResult.tls_version ? (
                      <Badge variant="secondary">
                        {t("TLS Version")}: {tlsResult.tls_version}
                      </Badge>
                    ) : null}
                    {tlsResult.key_exchange_group ? (
                      <Badge variant="outline">
                        {t("Key Exchange")}: {tlsResult.key_exchange_group}
                      </Badge>
                    ) : null}
                    {tlsResult.cert_algorithm ? (
                      <Badge variant="outline">
                        {t("Certificate")}: {tlsResult.cert_algorithm} {tlsResult.cert_key_bits || ""}
                      </Badge>
                    ) : null}
                  </div>
                  <div className="text-sm">{tlsResult.verdict}</div>
                  {tlsResult.cipher_suite ? (
                    <div className="text-muted-foreground font-mono">
                      {t("Cipher Suite")}: {tlsResult.cipher_suite}
                    </div>
                  ) : null}
                  {tlsResult.error ? <div className="text-red-500">{tlsResult.error}</div> : null}
                </div>
              ) : null}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <ShieldCheckIcon className="size-5" /> {t("Automated PQC & Quantum Test Presets")}
              </CardTitle>
            </CardHeader>
            <CardContent className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
              {presets.map((preset) => (
                <Card key={preset.id} className="flex flex-col justify-between">
                  <CardHeader className="pb-2">
                    <div className="flex items-center justify-between gap-2">
                      <Badge variant="outline">{preset.id.toUpperCase()}</Badge>
                      <span className="text-muted-foreground font-mono text-xs">{preset.standard}</span>
                    </div>
                    <CardTitle className="text-base">{preset.title}</CardTitle>
                  </CardHeader>
                  <CardContent className="space-y-3 text-xs">
                    <p className="text-muted-foreground">{preset.summary}</p>
                    <div>
                      <span className="font-medium">{t("Target")}: </span>
                      <span className="font-mono">{preset.recommended_pq}</span>
                    </div>
                    <div className="flex flex-wrap gap-2 pt-1">
                      <Button size="sm" onClick={() => void runPreset(preset.id)} disabled={busy}>
                        <PlayIcon className="size-3" /> {t("Run test")}
                      </Button>
                      <Button size="sm" variant="outline" onClick={() => loadPresetInPQC(preset)} disabled={busy}>
                        {t("Load in PQC scanner")}
                      </Button>
                    </div>
                  </CardContent>
                </Card>
              ))}
            </CardContent>
          </Card>

          {presetResult ? (
            <Card>
              <CardHeader>
                <CardTitle className="flex flex-wrap items-center justify-between gap-2">
                  <span>
                    {t("Test result")}: {presetResult.preset.title}
                  </span>
                  <Badge variant="outline" className="text-emerald-500">
                    <CheckCircle2Icon className="mr-1 size-3" /> {presetResult.simulator_used ?? t("Simulator")}
                  </Badge>
                </CardTitle>
              </CardHeader>
              <CardContent className="space-y-3">
                <div className="text-sm">{presetResult.finding_note}</div>
                <pre className="bg-muted overflow-auto rounded-md p-3 text-xs">
                  {JSON.stringify(presetResult, null, 2)}
                </pre>
              </CardContent>
            </Card>
          ) : null}

          <Card>
            <CardHeader>
              <CardTitle>{t("SDK Manager")}</CardTitle>
            </CardHeader>
            <CardContent>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t("SDK")}</TableHead>
                    <TableHead>{t("Vendor")}</TableHead>
                    <TableHead>{t("Status")}</TableHead>
                    <TableHead>{t("Install command")}</TableHead>
                    <TableHead />
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {sdks.map((sdk) => (
                    <TableRow key={sdk.id}>
                      <TableCell>
                        <div className="font-medium">{sdk.name}</div>
                        <div className="text-muted-foreground max-w-md text-xs">{sdk.description}</div>
                      </TableCell>
                      <TableCell className="font-mono text-xs">{sdk.vendor}</TableCell>
                      <TableCell>{sdkStatusBadge(sdk)}</TableCell>
                      <TableCell className="max-w-xs truncate font-mono text-xs">{sdk.install_cmd}</TableCell>
                      <TableCell className="text-right">
                        <Button size="sm" variant="outline" onClick={() => void installSDK(sdk.id)} disabled={busy}>
                          <DownloadIcon className="size-3" /> {t("Install & Configure")}
                        </Button>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="run" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle>{t("Submit QUARTEX job")}</CardTitle>
            </CardHeader>
            <CardContent className="grid gap-3 md:grid-cols-2">
              <div className="space-y-1">
                <Label htmlFor="run-kind">{t("Operation")}</Label>
                <Select value={run.kind} onValueChange={(v) => setRun({ ...run, kind: v })}>
                  <SelectTrigger id="run-kind">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="circuit">{t("Circuit (sampling)")}</SelectItem>
                    <SelectItem value="qubo">{t("QUBO / annealing")}</SelectItem>
                    <SelectItem value="inference">{t("Inference (QAI as LLM)")}</SelectItem>
                    <SelectItem value="sample">{t("Generic sampling")}</SelectItem>
                    <SelectItem value="qrng">{t("Quantum randomness")}</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-1">
                <Label htmlFor="run-vendor">{t("Vendor")}</Label>
                <Select value={run.vendor} onValueChange={(v) => setRun({ ...run, vendor: v })}>
                  <SelectTrigger id="run-vendor">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value={NONE}>{t("Active provider")}</SelectItem>
                    {vendors.map((v) => (
                      <SelectItem key={v.id} value={v.id}>
                        {v.name}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-1">
                <Label htmlFor="run-backend">{t("Backend override")}</Label>
                <Input
                  id="run-backend"
                  value={run.backend}
                  onChange={(e) => setRun({ ...run, backend: e.target.value })}
                />
              </div>
              <div className="space-y-1">
                <Label htmlFor="run-shots">{t("Shots")}</Label>
                <Input
                  id="run-shots"
                  type="number"
                  value={run.shots}
                  onChange={(e) => setRun({ ...run, shots: Number(e.target.value) })}
                />
              </div>
              <div className="space-y-1 md:col-span-2">
                <Label htmlFor="run-program">{t("Program / QUBO JSON")}</Label>
                <Textarea
                  id="run-program"
                  value={run.program}
                  rows={5}
                  onChange={(e) => setRun({ ...run, program: e.target.value })}
                />
              </div>
              <div className="space-y-1 md:col-span-2">
                <Label htmlFor="run-prompt">{t("Prompt (inference only)")}</Label>
                <Textarea
                  id="run-prompt"
                  value={run.prompt}
                  rows={3}
                  onChange={(e) => setRun({ ...run, prompt: e.target.value })}
                />
              </div>
              <div className="space-y-1 md:col-span-2">
                <Label htmlFor="run-params">{t("Extra params (JSON)")}</Label>
                <Textarea
                  id="run-params"
                  value={run.params}
                  rows={2}
                  onChange={(e) => setRun({ ...run, params: e.target.value })}
                />
              </div>
              <div className="md:col-span-2">
                <Button onClick={() => void runJob()} disabled={busy}>
                  <PlayIcon className="size-4" /> {t("Run")}
                </Button>
              </div>
            </CardContent>
          </Card>
          {runResult ? (
            <Card>
              <CardHeader>
                <CardTitle>{t("Result")}</CardTitle>
              </CardHeader>
              <CardContent>
                <pre className="bg-muted overflow-auto rounded-md p-3 text-xs">
                  {JSON.stringify(runResult, null, 2)}
                </pre>
              </CardContent>
            </Card>
          ) : null}
        </TabsContent>

        <TabsContent value="jobs">
          <Card>
            <CardHeader>
              <CardTitle>{t("Recent quantum jobs")}</CardTitle>
            </CardHeader>
            <CardContent>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>ID</TableHead>
                    <TableHead>{t("Vendor")}</TableHead>
                    <TableHead>{t("Kind")}</TableHead>
                    <TableHead>{t("State")}</TableHead>
                    <TableHead>{t("External ID")}</TableHead>
                    <TableHead>{t("Created")}</TableHead>
                    <TableHead />
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {jobs.map((j) => (
                    <TableRow key={j.id}>
                      <TableCell className="font-mono text-xs">{j.id}</TableCell>
                      <TableCell>{j.vendor}</TableCell>
                      <TableCell>{j.kind}</TableCell>
                      <TableCell>
                        <Badge variant="outline" className={stateClass(j.state)}>
                          {j.state}
                        </Badge>
                      </TableCell>
                      <TableCell className="max-w-48 truncate font-mono text-xs">{j.external_id}</TableCell>
                      <TableCell className="text-xs">{new Date(j.created_at).toLocaleString()}</TableCell>
                      <TableCell>
                        {j.state === "queued" || j.state === "running" ? (
                          <Button size="sm" variant="ghost" onClick={() => void api.qaiCancelJob(j.id).then(load)}>
                            {t("Cancel")}
                          </Button>
                        ) : null}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
              {jobs.length === 0 ? (
                <div className="text-muted-foreground py-4 text-sm">{t("No QAI jobs yet.")}</div>
              ) : null}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="pqc" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle>{t("Post-quantum readiness")}</CardTitle>
            </CardHeader>
            <CardContent className="space-y-3">
              <Label htmlFor="pqc-text">{t("Paste a finding, TLS/cipher output or config snippet")}</Label>
              <Textarea id="pqc-text" value={pqcText} rows={6} onChange={(e) => setPqcText(e.target.value)} />
              <Button onClick={() => void scanPQC()} disabled={busy || !pqcText}>
                {busy ? <Loader2Icon className="size-4 animate-spin" /> : <ZapIcon className="size-4" />} {t("Scan")}
              </Button>
              {pqcResult ? (
                <pre className="bg-muted overflow-auto rounded-md p-3 text-xs">
                  {JSON.stringify(pqcResult, null, 2)}
                </pre>
              ) : null}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="vendors">
          <Card>
            <CardHeader>
              <CardTitle>{t("Built-in vendor catalogue")}</CardTitle>
            </CardHeader>
            <CardContent>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t("Vendor")}</TableHead>
                    <TableHead>{t("Family")}</TableHead>
                    <TableHead>{t("Auth")}</TableHead>
                    <TableHead>{t("Capabilities")}</TableHead>
                    <TableHead>{t("Note")}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {vendors.map((v) => (
                    <TableRow key={v.id}>
                      <TableCell>
                        <div className="font-medium">{v.name}</div>
                        <div className="text-muted-foreground font-mono text-xs">{v.id}</div>
                      </TableCell>
                      <TableCell>{v.family}</TableCell>
                      <TableCell className="font-mono text-xs">{v.auth}</TableCell>
                      <TableCell>
                        <div className="flex flex-wrap gap-1">
                          {v.capabilities.map((c) => (
                            <Badge key={c} variant="outline">
                              {c}
                            </Badge>
                          ))}
                        </div>
                      </TableCell>
                      <TableCell className="text-muted-foreground max-w-md text-xs">{v.note}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
              <Separator className="my-4" />
              <div className="text-muted-foreground text-xs">
                {t(
                  "Every vendor is reached through operator-configured endpoints. ARTEX never selects targets or bypasses the existing scope/approval guards.",
                )}
              </div>
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  );
}
