"use client";

import * as React from "react";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  DownloadIcon,
  FileUpIcon,
  ImageDownIcon,
  Loader2Icon,
  PlusIcon,
  RadioTowerIcon,
  RefreshCwIcon,
  RotateCwIcon,
  SendIcon,
  ShieldCheckIcon,
  Trash2Icon,
} from "lucide-react";
import { toast } from "sonner";

import { ReadErrorNotice } from "@/components/read-error-notice";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { formatBytes, formatShortDateTime } from "@/lib/format";
import type { C2File, C2Implant, C2Job, C2Listener } from "@/lib/types";

// C2 Manager: build implants (exe/elf/dll/deb/msi/ps1/vbs/jar/js/apk/sh/raw),
// run beacon listeners, transfer files, generate droppers, apply the malleable
// profile (sleep/jitter/user-agent/expiry) and watch checkins come in.

const KINDS = ["elf", "pe", "dll", "macho", "deb", "msi", "ps1", "vbs", "jar", "js", "apk", "sh", "raw"];
const OSES = ["linux", "windows", "darwin", "android", "any"];
const ARCHES = ["amd64", "arm64", "386", "arm"];
const JOB_KINDS = ["exec", "get_file", "put_file", "sleep", "die", "relay_add", "relay_del"];
const DROPPERS = ["cradle", "hta", "macro", "lnk", "vbsrun"];

const STATUS_VARIANT: Record<string, "default" | "secondary" | "outline" | "destructive"> = {
  online: "default",
  built: "secondary",
  stale: "destructive",
  dead: "destructive",
};

function toBase64(s: string): string {
  try {
    return btoa(unescape(encodeURIComponent(s)));
  } catch {
    return "";
  }
}

export default function C2Page() {
  const qc = useQueryClient();
  const listQuery = useQuery({
    queryKey: ["c2", "implants"],
    queryFn: () => api.c2Implants(),
    refetchInterval: 15000,
  });
  const listenersQuery = useQuery({
    queryKey: ["c2", "listeners"],
    queryFn: () => api.c2Listeners(),
    refetchInterval: 15000,
  });
  // Reachability hint: addresses a target can use to reach this host (LAN,
  // public hint, panel host, loopback) — built from the running listeners.
  const reachQuery = useQuery({
    queryKey: ["c2", "reach", listenersQuery.data?.length ?? 0],
    queryFn: async () => {
      const full = await api.c2ListenersFull();
      const first = full.listeners[0];
      const port = first?.port ?? 8443;
      const tls = first?.tls ?? false;
      return api.c2Reach(port, tls);
    },
    refetchInterval: 30000,
  });

  const [kind, setKind] = React.useState("pe");
  const [os, setOS] = React.useState("windows");
  const [arch, setArch] = React.useState("amd64");
  const [name, setName] = React.useState("");
  const [callback, setCallback] = React.useState(
    typeof window !== "undefined" ? `${window.location.origin}/api` : "",
  );
  const [fallbackUrl, setFallbackUrl] = React.useState("");
  const [sleep, setSleep] = React.useState("60");
  const [jitter, setJitter] = React.useState("20");
  const [userAgent, setUserAgent] = React.useState("");
  const [expires, setExpires] = React.useState("");
  const [authorized, setAuthorized] = React.useState(false);

  // Listener form
  const [lName, setLName] = React.useState("");
  const [lBind, setLBind] = React.useState("0.0.0.0");
  const [lPort, setLPort] = React.useState("8443");
  const [lTLS, setLTLS] = React.useState(true);

  const createMut = useMutation({
    mutationFn: () =>
      api.createC2Implant({
        kind,
        os,
        arch,
        name: name || undefined,
        callback_url: callback.trim(),
        fallback_url: fallbackUrl.trim() || undefined,
        sleep_seconds: Math.max(1, Math.floor(Number(sleep) || 60)),
      }),
    onSuccess: async (implant) => {
      // Apply the malleable profile right after the row exists.
      await api.patchC2Implant(implant.id, {
        jitter_seconds: Math.max(0, Math.min(90, Math.floor(Number(jitter) || 0))),
        user_agent: userAgent.trim(),
        sleep_seconds: Math.max(1, Math.floor(Number(sleep) || 60)),
        expires_at: expires ? new Date(expires).toISOString() : "",
      });
      toast.success(t("Implant built: {id}", { id: implant.implant_id }));
      await qc.invalidateQueries({ queryKey: ["c2", "implants"] });
    },
    onError: (e: Error) => toast.error(e.message),
  });

  const listenerMut = useMutation({
    mutationFn: () =>
      api.createC2Listener({
        name: lName || undefined,
        bind: lBind || undefined,
        port: Math.floor(Number(lPort) || 8443),
        tls: lTLS,
      }),
    onSuccess: async (l) => {
      toast.success(t("Listener running on {addr}", { addr: `${l.bind}:${l.port}` }));
      setLName("");
      await qc.invalidateQueries({ queryKey: ["c2", "listeners"] });
    },
    onError: (e: Error) => toast.error(e.message),
  });

  const cleanupMut = useMutation({
    mutationFn: () => api.c2Cleanup(),
    onSuccess: async (r) => {
      toast.success(t("Cleanup queued: {i} implants, {s} shells marked dead", { i: r.implants_died, s: r.shells_dead }));
      await Promise.all([
        qc.invalidateQueries({ queryKey: ["c2", "implants"] }),
        qc.invalidateQueries({ queryKey: ["webshells"] }),
      ]);
    },
    onError: (e: Error) => toast.error(e.message),
  });

  const canCreate = authorized && callback.trim() !== "" && !createMut.isPending;

  return (
    <div className="flex flex-col gap-4 md:gap-6">
      <div className="flex items-start justify-between gap-3">
        <div>
          <h1 className="flex items-center gap-2 font-semibold text-xl">
            <RadioTowerIcon className="size-5" />
            {t("C2 Manager")}
          </h1>
          <p className="text-muted-foreground text-sm">
            {t(
              "Build beacon implants for authorized targets, run listeners, transfer files, queue typed jobs and watch checkins come in.",
            )}
          </p>
        </div>
        <Button
          variant="outline"
          size="sm"
          onClick={() => {
            if (confirm(t("Queue die to every live implant and mark every shell dead?"))) cleanupMut.mutate();
          }}
        >
          <ShieldCheckIcon className="size-4" />
          {t("Engagement cleanup")}
        </Button>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>{t("Listeners")}</CardTitle>
          <CardDescription>
            {t(
              "Beacon endpoints the server runs itself: /checkin, /result and /files/<implant_id>.<ext> on the bound port (HTTPS with a generated self-signed cert when TLS is on).",
            )}
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          {listenersQuery.error && (
            <ReadErrorNotice error={listenersQuery.error} onRetry={() => void listenersQuery.refetch()} />
          )}
          <div className="grid gap-2 sm:grid-cols-5">
            <Input placeholder={t("Name (optional)")} value={lName} onChange={(e) => setLName(e.target.value)} />
            <Input placeholder="0.0.0.0" value={lBind} onChange={(e) => setLBind(e.target.value)} className="font-mono" />
            <Input type="number" placeholder="8443" value={lPort} onChange={(e) => setLPort(e.target.value)} className="font-mono" />
            <Select value={lTLS ? "tls" : "plain"} onValueChange={(v) => setLTLS(v === "tls")}>
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="tls">HTTPS (self-signed)</SelectItem>
                <SelectItem value="plain">HTTP</SelectItem>
              </SelectContent>
            </Select>
            <Button disabled={listenerMut.isPending} onClick={() => listenerMut.mutate()}>
              <PlusIcon className="size-4" />
              {t("Start listener")}
            </Button>
          </div>
          {listenersQuery.data && listenersQuery.data.length === 0 && (
            <p className="text-muted-foreground text-sm">{t("No listeners yet.")}</p>
          )}
          {listenersQuery.data && listenersQuery.data.length > 0 && (
            <ul className="divide-y">
              {listenersQuery.data.map((l) => (
                <ListenerRow key={l.id} listener={l} />
              ))}
            </ul>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t("New implant")}</CardTitle>
          <CardDescription>
            {t(
              "Text payloads (ps1, vbs, js, sh) download ready to run; native kinds (elf, pe, dll, macho, deb, msi, jar, apk) download the exact build script. Every implant installs its own persistence and accepts -uninstall.",
            )}
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <div className="flex flex-col gap-2">
              <Label htmlFor="c2-kind">{t("Payload kind")}</Label>
              <Select value={kind} onValueChange={setKind}>
                <SelectTrigger id="c2-kind">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {KINDS.map((k) => (
                    <SelectItem key={k} value={k}>
                      {k}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="flex flex-col gap-2">
              <Label htmlFor="c2-os">{t("OS")}</Label>
              <Select value={os} onValueChange={setOS}>
                <SelectTrigger id="c2-os">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {OSES.map((o) => (
                    <SelectItem key={o} value={o}>
                      {o}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="flex flex-col gap-2">
              <Label htmlFor="c2-arch">{t("Arch")}</Label>
              <Select value={arch} onValueChange={setArch}>
                <SelectTrigger id="c2-arch">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {ARCHES.map((a) => (
                    <SelectItem key={a} value={a}>
                      {a}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="flex flex-col gap-2">
              <Label htmlFor="c2-name">{t("Label (optional)")}</Label>
              <Input id="c2-name" value={name} onChange={(e) => setName(e.target.value)} placeholder="jump host 01" />
            </div>
            <div className="flex flex-col gap-2 sm:col-span-2">
              <Label htmlFor="c2-callback">{t("Callback URL (this platform's beacon endpoint)")}</Label>
              <Input
                id="c2-callback"
                value={callback}
                onChange={(e) => setCallback(e.target.value)}
                className="font-mono"
                placeholder="https://c2.example.com/api"
              />
              <Select value="" onValueChange={(v) => setCallback(v)}>
                <SelectTrigger className="w-fit">
                  <SelectValue placeholder={t("Pick a reachable address...")} />
                </SelectTrigger>
                <SelectContent>
                  {(reachQuery.data ?? []).map((c) => (
                    <SelectItem key={c.url} value={c.url}>
                      {c.kind}: {c.url}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <p className="text-muted-foreground text-xs">
                {t(
                  "The implant appends /checkin and /result to this base. Without a public IP pick the LAN address (same segment), the panel host, or a tunnel/port-forward URL; set ARTEX_C2_PUBLIC_IP on the server to see the public address here.",
                )}
              </p>
            </div>
            <div className="flex flex-col gap-2 sm:col-span-2">
              <Label htmlFor="c2-fallback">{t("Fallback callback (optional)")}</Label>
              <Input
                id="c2-fallback"
                value={fallbackUrl}
                onChange={(e) => setFallbackUrl(e.target.value)}
                className="font-mono"
                placeholder="http://192.168.1.10:8443"
              />
              <p className="text-muted-foreground text-xs">
                {t("The implant tries this base when the callback above is unreachable (e.g. a LAN address next to a tunnel URL).")}
              </p>
            </div>
            <div className="flex flex-col gap-2">
              <Label htmlFor="c2-sleep">{t("Sleep (seconds)")}</Label>
              <Input id="c2-sleep" type="number" min={1} value={sleep} onChange={(e) => setSleep(e.target.value)} />
            </div>
            <div className="flex flex-col gap-2">
              <Label htmlFor="c2-jitter">{t("Jitter (%)")}</Label>
              <Input id="c2-jitter" type="number" min={0} max={90} value={jitter} onChange={(e) => setJitter(e.target.value)} />
            </div>
            <div className="flex flex-col gap-2 sm:col-span-2">
              <Label htmlFor="c2-ua">{t("User-Agent (optional)")}</Label>
              <Input
                id="c2-ua"
                value={userAgent}
                onChange={(e) => setUserAgent(e.target.value)}
                className="font-mono"
                placeholder="Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
              />
            </div>
            <div className="flex flex-col gap-2">
              <Label htmlFor="c2-exp">{t("Expires (optional)")}</Label>
              <Input id="c2-exp" type="datetime-local" value={expires} onChange={(e) => setExpires(e.target.value)} />
            </div>
          </div>
          <label htmlFor="c2-auth" className="flex items-start gap-2 text-sm">
            <input
              id="c2-auth"
              type="checkbox"
              className="mt-0.5"
              checked={authorized}
              onChange={(e) => setAuthorized(e.target.checked)}
            />
            {t("I am authorized to run this implant on the target, within the engagement scope only.")}
          </label>
          <Button className="w-fit" disabled={!canCreate} onClick={() => createMut.mutate()}>
            {createMut.isPending ? <Loader2Icon className="size-4 animate-spin" /> : <PlusIcon className="size-4" />}
            {t("Build implant")}
          </Button>
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="flex-row items-center justify-between space-y-0">
          <CardTitle>{t("Implants")}</CardTitle>
          <Button variant="ghost" size="sm" onClick={() => void qc.invalidateQueries({ queryKey: ["c2", "implants"] })}>
            <RefreshCwIcon className="size-4" />
          </Button>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          {listQuery.error && <ReadErrorNotice error={listQuery.error} onRetry={() => void listQuery.refetch()} />}
          {listQuery.data && listQuery.data.implants.length === 0 && (
            <p className="text-muted-foreground text-sm">{t("No implants built yet.")}</p>
          )}
          {listQuery.data?.implants.map((implant) => (
            <ImplantRow key={implant.id} implant={implant} />
          ))}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t("Activity")}</CardTitle>
          <CardDescription>{t("Checkins, job results and builds, newest first.")}</CardDescription>
        </CardHeader>
        <CardContent>
          {listQuery.data?.events.length === 0 && (
            <p className="text-muted-foreground text-sm">{t("No beacon activity yet.")}</p>
          )}
          {listQuery.data && listQuery.data.events.length > 0 && (
            <ul className="divide-y">
              {listQuery.data.events.map((e) => (
                <li key={e.id} className="flex items-center justify-between gap-3 py-2 text-sm">
                  <span className="min-w-0 truncate">
                    <Badge variant="outline" className="mr-2 font-mono">
                      {e.kind}
                    </Badge>
                    {e.summary}
                  </span>
                  <span className="text-muted-foreground shrink-0 text-xs">{formatShortDateTime(e.created_at)}</span>
                </li>
              ))}
            </ul>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

function ListenerRow({ listener }: { listener: C2Listener }) {
  const qc = useQueryClient();
  const delMut = useMutation({
    mutationFn: () => api.deleteC2Listener(listener.id),
    onSuccess: async () => {
      toast.success(t("Listener stopped."));
      await qc.invalidateQueries({ queryKey: ["c2", "listeners"] });
    },
    onError: (e: Error) => toast.error(e.message),
  });
  const restartMut = useMutation({
    mutationFn: () => api.restartC2Listener(listener.id),
    onSuccess: async () => {
      toast.success(t("Listener restarted."));
      await qc.invalidateQueries({ queryKey: ["c2", "listeners"] });
    },
    onError: (e: Error) => toast.error(e.message),
  });
  const scheme = listener.tls ? "https" : "http";
  return (
    <li className="flex flex-wrap items-center justify-between gap-2 py-2 text-sm">
      <div className="min-w-0">
        <span className="font-mono">
          {scheme}://{listener.bind}:{listener.port}
        </span>
        {listener.name && <span className="ml-2 text-muted-foreground">{listener.name}</span>}
        <span className="ml-2">
          <Badge variant={listener.status === "running" ? "default" : listener.status === "error" ? "destructive" : "outline"}>
            {listener.status}
          </Badge>
        </span>
        {listener.checkins > 0 && (
          <span className="ml-2 text-muted-foreground text-xs">{t("{n} checkins", { n: listener.checkins })}</span>
        )}
        {listener.error && <div className="text-destructive text-xs">{listener.error}</div>}
      </div>
      <div className="flex shrink-0 items-center gap-1">
        <Button variant="ghost" size="sm" disabled={restartMut.isPending} onClick={() => restartMut.mutate()}>
          <RotateCwIcon className="size-4" />
        </Button>
        <Button variant="ghost" size="sm" onClick={() => delMut.mutate()}>
          <Trash2Icon className="size-4" />
        </Button>
      </div>
    </li>
  );
}

function ImplantRow({ implant }: { implant: C2Implant }) {
  const qc = useQueryClient();
  const [jobKind, setJobKind] = React.useState("exec");
  const [command, setCommand] = React.useState("");
  const [path, setPath] = React.useState("");
  const [data, setData] = React.useState("");
  const [jobs, setJobs] = React.useState<C2Job[]>([]);
  const [files, setFiles] = React.useState<C2File[]>([]);
  const [relayChild, setRelayChild] = React.useState("");
  const [dropperKind, setDropperKind] = React.useState("cradle");
  const [dropper, setDropper] = React.useState("");
  const [profileSleep, setProfileSleep] = React.useState(String(implant.sleep_seconds));
  const [profileJitter, setProfileJitter] = React.useState(String(implant.jitter_seconds ?? 0));
  const [profileUA, setProfileUA] = React.useState(implant.user_agent ?? "");

  const refresh = React.useCallback(async () => {
    try {
      const d = await api.getC2Implant(implant.id);
      setJobs(d.jobs);
      const f = await api.c2Files(implant.id);
      setFiles(f);
    } catch {
      /* panel refresh only */
    }
  }, [implant.id]);

  React.useEffect(() => {
    void refresh();
  }, [refresh, implant.updated_at]);

  const jobMut = useMutation({
    mutationFn: () =>
      api.addC2Job(implant.id, {
        kind: jobKind,
        command: jobKind === "exec" || jobKind === "sleep" ? command : "",
        path: jobKind === "get_file" || jobKind === "put_file" ? path : "",
        data: jobKind === "put_file" ? data : "",
      }),
    onSuccess: async () => {
      toast.success(t("Job queued; the beacon takes it on its next checkin."));
      setCommand("");
      setPath("");
      setData("");
      await refresh();
      await qc.invalidateQueries({ queryKey: ["c2", "implants"] });
    },
    onError: (e: Error) => toast.error(e.message),
  });
  const delMut = useMutation({
    mutationFn: () => api.deleteC2Implant(implant.id),
    onSuccess: async () => {
      toast.success(t("Implant removed."));
      await qc.invalidateQueries({ queryKey: ["c2", "implants"] });
    },
    onError: (e: Error) => toast.error(e.message),
  });
  const profileMut = useMutation({
    mutationFn: () =>
      api.patchC2Implant(implant.id, {
        sleep_seconds: Math.max(1, Math.floor(Number(profileSleep) || 60)),
        jitter_seconds: Math.max(0, Math.min(90, Math.floor(Number(profileJitter) || 0))),
        user_agent: profileUA,
      }),
    onSuccess: async () => {
      toast.success(t("Profile saved."));
      await qc.invalidateQueries({ queryKey: ["c2", "implants"] });
    },
    onError: (e: Error) => toast.error(e.message),
  });
  const dropperMut = useMutation({
    mutationFn: () => api.c2Dropper(implant.id, dropperKind),
    onSuccess: (r) => setDropper(r.content),
    onError: (e: Error) => toast.error(e.message),
  });
  const fetchFileMut = useMutation({
    mutationFn: () => api.c2FetchFile(implant.id, path),
    onSuccess: async () => {
      toast.success(t("File fetch queued; it lands here after the next checkin."));
      await refresh();
    },
    onError: (e: Error) => toast.error(e.message),
  });

  return (
    <div className="flex flex-col gap-3 rounded-lg border p-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <span className="truncate font-semibold">{implant.name || implant.filename}</span>
            <Badge variant={STATUS_VARIANT[implant.status] ?? "outline"}>{implant.status}</Badge>
            <Badge variant="secondary">
              {implant.kind} · {implant.os}/{implant.arch}
            </Badge>
            {implant.owner === "agent" && <Badge variant="outline">{t("agent")}</Badge>}
          </div>
          <div className="truncate font-mono text-muted-foreground text-xs">
            id: {implant.implant_id} · key: {implant.implant_key} · {implant.callback_url}
            {implant.fallback_url ? ` (fallback ${implant.fallback_url})` : ""} · {implant.sleep_seconds}s
            {implant.jitter_seconds ? ` ±${implant.jitter_seconds}%` : ""}
            {implant.expires_at ? ` · exp ${formatShortDateTime(implant.expires_at)}` : ""}
          </div>
          {implant.hostname && (
            <div className="truncate font-mono text-muted-foreground text-xs">
              {implant.hostname} · {implant.username} · {implant.remote_os}/{implant.remote_arch} · {implant.remote_ip}
              {implant.last_checkin_at ? ` · ${formatShortDateTime(implant.last_checkin_at)}` : ""}
            </div>
          )}
        </div>
        <div className="flex shrink-0 items-center gap-2">
          <Button variant="outline" size="sm" onClick={() => void api.downloadC2ImplantArtifact(implant)}>
            <DownloadIcon className="size-4" />
            {t("Artifact")}
          </Button>
          <Button
            variant="ghost"
            size="sm"
            onClick={() => {
              if (confirm(t("Remove this implant and its job history?"))) delMut.mutate();
            }}
          >
            <Trash2Icon className="size-4" />
          </Button>
        </div>
      </div>

      {implant.status === "online" || implant.status === "stale" || implant.status === "dead" ? (
        <div className="flex flex-col gap-3">
          <div className="flex flex-wrap items-end gap-2">
            <div className="flex flex-col gap-1">
              <Label>{t("Job kind")}</Label>
              <Select value={jobKind} onValueChange={setJobKind}>
                <SelectTrigger className="w-32">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {JOB_KINDS.map((k) => (
                    <SelectItem key={k} value={k}>
                      {k}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            {(jobKind === "exec" || jobKind === "sleep") && (
              <div className="flex min-w-0 flex-1 flex-col gap-1">
                <Label>{jobKind === "sleep" ? t("New interval (seconds)") : t("Command")}</Label>
                <Input value={command} onChange={(e) => setCommand(e.target.value)} className="font-mono" placeholder="whoami" />
              </div>
            )}
            {(jobKind === "get_file" || jobKind === "put_file") && (
              <div className="flex min-w-0 flex-1 flex-col gap-1">
                <Label>{t("Path on target")}</Label>
                <Input value={path} onChange={(e) => setPath(e.target.value)} className="font-mono" placeholder="C:\\Users\\Public\\out.txt" />
              </div>
            )}
            <Button
              className="shrink-0"
              disabled={jobMut.isPending || (jobKind === "exec" && !command.trim())}
              onClick={() => jobMut.mutate()}
            >
              <SendIcon className="size-4" />
              {t("Queue")}
            </Button>
          </div>
          {jobKind === "put_file" && (
            <div className="flex flex-col gap-1">
              <Label>{t("File content")}</Label>
              <Textarea value={data} onChange={(e) => setData(e.target.value)} rows={2} className="font-mono text-xs" />
              <Button
                variant="outline"
                size="sm"
                className="w-fit"
                disabled={!path.trim() || !data}
                onClick={() => {
                  const b64 = toBase64(data);
                  api
                    .c2PushFile(implant.id, path, b64)
                    .then(async () => {
                      toast.success(t("File push queued."));
                      setData("");
                      await refresh();
                    })
                    .catch((e: Error) => toast.error(e.message));
                }}
              >
                <FileUpIcon className="size-4" />
                {t("Push file (queued)")}
              </Button>
            </div>
          )}
          {jobKind === "get_file" && path.trim() && (
            <Button
              variant="outline"
              size="sm"
              className="w-fit"
              disabled={fetchFileMut.isPending}
              onClick={() => fetchFileMut.mutate()}
            >
              <ImageDownIcon className="size-4" />
              {t("Fetch file (queued)")}
            </Button>
          )}

          {jobs.length > 0 && (
            <ul className="divide-y rounded-md border">
              {jobs.slice(0, 10).map((j) => (
                <li key={j.id} className="flex flex-col gap-1 p-2 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <span className="min-w-0 truncate font-mono">
                      <Badge variant="outline" className="mr-1">
                        {j.kind || "exec"}
                      </Badge>
                      {j.command || j.path}
                    </span>
                    <Badge variant={j.state === "done" ? "default" : j.state === "error" ? "destructive" : "outline"}>
                      {j.state}
                    </Badge>
                  </div>
                  {j.output && (
                    <pre className="max-h-32 overflow-auto rounded bg-muted p-1.5 font-mono whitespace-pre-wrap">{j.output}</pre>
                  )}
                  {j.error && <span className="text-destructive">{j.error}</span>}
                </li>
              ))}
            </ul>
          )}

          {files.length > 0 && (
            <div className="flex flex-col gap-1">
              <span className="text-muted-foreground text-xs">{t("Transferred files")}</span>
              <ul className="divide-y rounded-md border">
                {files.slice(0, 10).map((f) => (
                  <li key={f.id} className="flex items-center justify-between gap-2 p-2 text-xs">
                    <span className="min-w-0 truncate font-mono">
                      {f.direction === "in" ? "↓" : "↑"} {f.path} · {formatBytes(f.bytes)}
                    </span>
                    <Button variant="ghost" size="sm" onClick={() => void api.c2FileDownload(f)}>
                      <DownloadIcon className="size-3" />
                    </Button>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      ) : (
        <Alert>
          <RadioTowerIcon />
          <AlertTitle>{t("No checkin yet")}</AlertTitle>
          <AlertDescription>
            {t(
              "Deploy the artifact on the target. Once the beacon reaches the callback URL, its host summary appears here and queued commands start flowing.",
            )}
          </AlertDescription>
        </Alert>
      )}

      <details className="rounded-md border p-3">
        <summary className="cursor-pointer text-sm font-medium">{t("Malleable profile")}</summary>
        <div className="mt-3 flex flex-wrap items-end gap-2">
          <div className="flex flex-col gap-1">
            <Label>{t("Sleep (s)")}</Label>
            <Input value={profileSleep} onChange={(e) => setProfileSleep(e.target.value)} className="w-24" />
          </div>
          <div className="flex flex-col gap-1">
            <Label>{t("Jitter (%)")}</Label>
            <Input value={profileJitter} onChange={(e) => setProfileJitter(e.target.value)} className="w-24" />
          </div>
          <div className="flex min-w-0 flex-1 flex-col gap-1">
            <Label>{t("User-Agent")}</Label>
            <Input value={profileUA} onChange={(e) => setProfileUA(e.target.value)} className="font-mono" />
          </div>
          <Button size="sm" disabled={profileMut.isPending} onClick={() => profileMut.mutate()}>
            {t("Save profile")}
          </Button>
        </div>
      </details>

      <details className="rounded-md border p-3">
        <summary className="cursor-pointer text-sm font-medium">{t("P2P relay (parent -> children)")}</summary>
        <div className="mt-3 flex flex-col gap-2">
          <p className="text-muted-foreground text-xs">
            {t(
              "Make this implant the parent of child beacons behind it: it pulls their queued jobs from /relay/pull and forwards their results. Add the child's beacon id (cmd of a relay_add job on the parent also works).",
            )}
          </p>
          <div className="flex items-end gap-2">
            <div className="flex min-w-0 flex-1 flex-col gap-1">
              <Label>{t("Child beacon id")}</Label>
              <Input value={relayChild} onChange={(e) => setRelayChild(e.target.value)} className="font-mono" placeholder="beacon id" />
            </div>
            <Button
              size="sm"
              disabled={!relayChild.trim()}
              onClick={() => {
                api
                  .c2Relay(implant.id, "add", relayChild.trim())
                  .then(async (r) => {
                    toast.success(t("Relay added ({n} children)", { n: r.children.length }));
                    setRelayChild("");
                    await qc.invalidateQueries({ queryKey: ["c2", "implants"] });
                  })
                  .catch((e: Error) => toast.error(e.message));
              }}
            >
              {t("Add relay")}
            </Button>
            <Button
              size="sm"
              variant="outline"
              disabled={!relayChild.trim()}
              onClick={() => {
                api
                  .c2Relay(implant.id, "del", relayChild.trim())
                  .then(async (r) => {
                    toast.success(t("Relay removed ({n} children)", { n: r.children.length }));
                    setRelayChild("");
                    await qc.invalidateQueries({ queryKey: ["c2", "implants"] });
                  })
                  .catch((e: Error) => toast.error(e.message));
              }}
            >
              {t("Remove")}
            </Button>
          </div>
        </div>
      </details>

      <details className="rounded-md border p-3">
        <summary className="cursor-pointer text-sm font-medium">{t("Dropper generator")}</summary>
        <div className="mt-3 flex flex-col gap-2">
          <div className="flex items-end gap-2">
            <div className="flex flex-col gap-1">
              <Label>{t("Kind")}</Label>
              <Select value={dropperKind} onValueChange={setDropperKind}>
                <SelectTrigger className="w-36">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {DROPPERS.map((d) => (
                    <SelectItem key={d} value={d}>
                      {d}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <Button size="sm" disabled={dropperMut.isPending} onClick={() => dropperMut.mutate()}>
              {t("Generate")}
            </Button>
          </div>
          {dropper && (
            <Textarea readOnly value={dropper} rows={5} className="font-mono text-xs" onFocus={(e) => e.currentTarget.select()} />
          )}
        </div>
      </details>
    </div>
  );
}
