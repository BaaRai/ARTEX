"use client";

import * as React from "react";

import {
  DownloadIcon,
  FileTextIcon,
  Loader2Icon,
  PlayIcon,
  RadarIcon,
  RefreshCwIcon,
  TriangleAlertIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { bbotIsTerminal, type BbotHealth, type BbotScan, formatBytes } from "@/lib/bbot";

function when(v?: string): string {
  if (!v) return "—";
  const d = new Date(v);
  return Number.isNaN(d.getTime()) ? v : d.toLocaleString();
}

function statusVariant(status: string): "default" | "secondary" | "destructive" | "outline" {
  switch (status.toLowerCase()) {
    case "done":
      return "secondary";
    case "failed":
    case "cancelled":
      return "destructive";
    case "running":
    case "queued":
      return "default";
    default:
      return "outline";
  }
}

export default function ReconPage() {
  const [health, setHealth] = React.useState<BbotHealth | null>(null);
  const [healthError, setHealthError] = React.useState<string | null>(null);
  const [scans, setScans] = React.useState<BbotScan[]>([]);
  const [seeds, setSeeds] = React.useState("");
  const [scanName, setScanName] = React.useState("");
  const [starting, setStarting] = React.useState(false);
  const [selectedId, setSelectedId] = React.useState<string | null>(null);
  const [selected, setSelected] = React.useState<BbotScan | null>(null);
  const [output, setOutput] = React.useState<string | null>(null);
  const [loadingOutput, setLoadingOutput] = React.useState(false);

  const refresh = React.useCallback(async () => {
    try {
      const [h, list] = await Promise.all([api.bbotHealth(), api.bbotScans(25)]);
      setHealth(h.health);
      setHealthError(null);
      setScans(list.scans);
      if (selectedId) {
        setSelected(await api.bbotScan(selectedId));
      }
    } catch (e) {
      setHealthError((e as Error).message);
    }
  }, [selectedId]);

  React.useEffect(() => {
    void refresh();
  }, [refresh]);

  const busy = (health?.busy ?? false) || scans.some((s) => !bbotIsTerminal(s));
  React.useEffect(() => {
    if (!busy) return;
    const id = window.setInterval(() => void refresh(), 4000);
    return () => window.clearInterval(id);
  }, [busy, refresh]);

  const start = async () => {
    const list = seeds
      .split(/[\n,]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    if (list.length === 0) {
      toast.error(t("Add at least one seed (domain, IP or CIDR)"));
      return;
    }
    setStarting(true);
    try {
      const scan = await api.bbotStart({
        seeds: list,
        scan_name: scanName.trim() || undefined,
        timeout_seconds: 1800,
      });
      toast.success(t("Passive scan started: {name}", { name: scan.scan_name }));
      setSeeds("");
      setScanName("");
      setSelectedId(scan.id);
      await refresh();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setStarting(false);
    }
  };

  const select = async (id: string) => {
    setSelectedId(id);
    setOutput(null);
    try {
      setSelected(await api.bbotScan(id));
    } catch (e) {
      toast.error((e as Error).message);
    }
  };

  const loadOutput = async (id: string) => {
    setLoadingOutput(true);
    try {
      setOutput(await api.bbotOutput(id));
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setLoadingOutput(false);
    }
  };

  const download = async (scan: BbotScan) => {
    try {
      const text = output ?? (await api.bbotOutput(scan.id));
      const blob = new Blob([text], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `${scan.scan_name}-output.json`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (e) {
      toast.error((e as Error).message);
    }
  };

  return (
    <div className="p-4 md:p-6">
      <div className="mb-4 flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="flex items-center gap-2 font-semibold text-xl">
            <RadarIcon className="size-5" />
            {t("Recon")}
          </h1>
          <p className="text-muted-foreground text-sm">
            {t("Passive bbot recon on the optional sidecar (DNS and third-party sources, no target contact).")}
          </p>
        </div>
        <Button variant="outline" size="sm" onClick={() => void refresh()} disabled={busy && starting}>
          <RefreshCwIcon className={busy ? "size-4 animate-spin" : "size-4"} />
          {t("Refresh")}
        </Button>
      </div>

      {healthError ? (
        <Card className="mb-4 border-destructive/40">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <TriangleAlertIcon className="size-4 text-destructive" />
              {t("bbot sidecar unavailable")}
            </CardTitle>
            <CardDescription>{healthError}</CardDescription>
          </CardHeader>
          <CardContent className="text-muted-foreground text-sm">
            {t(
              "Start the sidecar with docker-compose.bbot.yml (and ARTEX_BBOT_URL in .env), or run bbot outside ARTEX and ingest its output.json manually.",
            )}
          </CardContent>
        </Card>
      ) : (
        <div className="mb-4 flex flex-wrap items-center gap-2 text-muted-foreground text-sm">
          <Badge variant="secondary">{t("bbot {version}", { version: health?.bbot_version || "?" })}</Badge>
          <Badge variant="outline">{t("sidecar {version}", { version: health?.version || "?" })}</Badge>
          {health?.busy ? <Badge>{t("scan running")}</Badge> : <Badge variant="outline">{t("idle")}</Badge>}
        </div>
      )}

      <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_360px]">
        <Card>
          <CardHeader>
            <CardTitle className="text-base">{t("Scans")}</CardTitle>
            <CardDescription>
              {t("One passive scan at a time. Output is downloaded here; agents write it into a task with bbot_recon_fetch.")}
            </CardDescription>
          </CardHeader>
          <CardContent>
            {scans.length === 0 ? (
              <p className="py-6 text-center text-muted-foreground text-sm">{t("No scans yet.")}</p>
            ) : (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t("Scan")}</TableHead>
                    <TableHead>{t("Status")}</TableHead>
                    <TableHead>{t("Seeds")}</TableHead>
                    <TableHead>{t("Started")}</TableHead>
                    <TableHead className="text-right">{t("Output")}</TableHead>
                    <TableHead />
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {scans.map((s) => (
                    <TableRow key={s.id} className={selectedId === s.id ? "bg-muted/50" : undefined}>
                      <TableCell className="font-medium">
                        <button type="button" className="text-left hover:underline" onClick={() => void select(s.id)}>
                          {s.scan_name}
                        </button>
                      </TableCell>
                      <TableCell>
                        <Badge variant={statusVariant(s.status)}>{s.status}</Badge>
                      </TableCell>
                      <TableCell className="max-w-48 truncate text-muted-foreground text-xs" title={s.seeds.join(", ")}>
                        {s.seeds.join(", ")}
                      </TableCell>
                      <TableCell className="whitespace-nowrap text-muted-foreground text-xs">{when(s.started_at)}</TableCell>
                      <TableCell className="text-right text-muted-foreground text-xs">{formatBytes(s.bytes)}</TableCell>
                      <TableCell>
                        <div className="flex justify-end gap-1">
                          <Button
                            variant="ghost"
                            size="icon"
                            aria-label={t("Log")}
                            onClick={() => void select(s.id)}
                            disabled={!s.log_tail && s.status === "queued"}
                          >
                            <FileTextIcon className="size-4" />
                          </Button>
                          <Button
                            variant="ghost"
                            size="icon"
                            aria-label={t("Download output")}
                            onClick={() => void download(s)}
                            disabled={s.status !== "done"}
                          >
                            <DownloadIcon className="size-4" />
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
          </CardContent>
        </Card>

        <Card className="h-fit">
          <CardHeader>
            <CardTitle className="text-base">{t("New passive scan")}</CardTitle>
            <CardDescription>
              {t("Seeds only (Mode P): subdomains, archived URLs and other source intel; no packets to the target.")}
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="space-y-1.5">
              <Label htmlFor="bbot-seeds">{t("Seeds")}</Label>
              <Textarea
                id="bbot-seeds"
                value={seeds}
                onChange={(e) => setSeeds(e.target.value)}
                placeholder={"example.com\n203.0.113.0/24"}
                className="min-h-24 font-mono text-sm"
                disabled={starting || busy}
              />
              <p className="text-muted-foreground text-xs">{t("One per line or comma-separated, at most 50.")}</p>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="bbot-name">{t("Scan name (optional)")}</Label>
              <Input
                id="bbot-name"
                value={scanName}
                onChange={(e) => setScanName(e.target.value)}
                placeholder="passive-subdoms"
                disabled={starting || busy}
              />
            </div>
            <Button className="w-full" onClick={() => void start()} disabled={starting || busy}>
              {starting ? <Loader2Icon className="size-4 animate-spin" /> : <PlayIcon className="size-4" />}
              {busy ? t("A scan is already running") : t("Start passive scan")}
            </Button>
            <p className="text-muted-foreground text-xs">
              {t("Operator scans here are not task-scoped; agents must use bbot_recon, which checks Task Scope first.")}
            </p>
          </CardContent>
        </Card>
      </div>

      {selected ? (
        <Card className="mt-4">
          <CardHeader className="flex flex-row items-start justify-between gap-3">
            <div>
              <CardTitle className="text-base">{selected.scan_name}</CardTitle>
              <CardDescription>
                {selected.seeds.join(", ")} · {t("exit code {code}", { code: selected.exit_code })}
                {selected.error ? ` · ${selected.error}` : ""}
              </CardDescription>
            </div>
            <div className="flex gap-2">
              <Button
                variant="outline"
                size="sm"
                onClick={() => void loadOutput(selected.id)}
                disabled={selected.status !== "done" || loadingOutput}
              >
                {loadingOutput ? <Loader2Icon className="size-4 animate-spin" /> : <FileTextIcon className="size-4" />}
                {t("Preview output")}
              </Button>
              <Button size="sm" onClick={() => void download(selected)} disabled={selected.status !== "done"}>
                <DownloadIcon className="size-4" />
                {t("Download")}
              </Button>
            </div>
          </CardHeader>
          <CardContent className="grid gap-3">
            <div>
              <p className="mb-1 font-medium text-sm">{t("scan.log (tail)")}</p>
              <pre className="max-h-64 overflow-auto rounded-md border bg-muted/40 p-3 text-xs">
                {selected.log_tail || t("No log yet.")}
              </pre>
            </div>
            {output ? (
              <div>
                <p className="mb-1 font-medium text-sm">{t("output.json")}</p>
                <pre className="max-h-80 overflow-auto rounded-md border bg-muted/40 p-3 text-xs">{output}</pre>
              </div>
            ) : null}
          </CardContent>
        </Card>
      ) : null}
    </div>
  );
}
