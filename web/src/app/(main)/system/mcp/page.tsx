"use client";

import * as React from "react";

import { type Query, useMutation, useQueries, useQuery, useQueryClient } from "@tanstack/react-query";
import { PlusIcon, RefreshCwIcon, ServerIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { intlLocale, t } from "@/i18n";
import { api } from "@/lib/api";
import { refreshQueries, writeQueryData } from "@/lib/query/client";
import { type ReadState, watchFreshRead } from "@/lib/query/fresh-read";
import { queryKeys } from "@/lib/query/keys";
import { retryToast, useReadState } from "@/lib/query/use-fresh-read";
import { useQueryErrorToast } from "@/lib/query/use-query-error-toast";
import type { MCPServer, MCPToolOverride } from "@/lib/types";

import { argsToText, parseArgsText } from "./_state/args-text";
import {
  type FormState,
  initialMCPPageState,
  type MCPEditorTab,
  mcpConnectionState,
  mcpPageReducer,
  runningSandboxMode,
  setHeader,
} from "./_state/mcp-page.reducer";

const VISIBILITY_TOAST = "mcp-visibility-failed";

export default function MCPPage() {
  const [state, dispatch] = React.useReducer(mcpPageReducer, initialMCPPageState);
  const { open, editing, tab, form } = state.editor; // editing null = add mode

  const queryClient = useQueryClient();
  const agentsQuery = useQuery({ queryKey: queryKeys.agents(), queryFn: api.agents });
  const agents = agentsQuery.data ?? [];
  useQueryErrorToast(agentsQuery, (message) => t("Load failed: {error}", { error: message }));
  const serversQuery = useQuery({ queryKey: queryKeys.mcpServers(), queryFn: api.mcpServers });
  const servers = serversQuery.data ?? [];
  const serversRead = useReadState(queryKeys.mcpServers());
  const serversFresh = serversRead.fresh;
  // The sandbox mode decides what the browser/stdio MCP health badge means: in
  // required mode the panel never connects them (agents do, through the runner).
  const settingsQuery = useQuery({ queryKey: queryKeys.settings(), queryFn: api.settings });
  const sandboxRequired = runningSandboxMode(settingsQuery.data ?? {}) === "required";
  const visibilityQueries = useQueries({
    queries: servers.map((s) => ({
      queryKey: queryKeys.resourceVisibility("mcp", s.id),
      queryFn: () => api.resourceVisibility("mcp", s.id),
    })),
  });
  const visibility: Record<number, string[]> = {};
  // null = the override read did not complete; the per-tool controls stay off
  // until it does, because the default "enabled" would be a guess.
  const toolOverrides: Record<number, MCPToolOverride[] | null> = {};
  servers.forEach((s, i) => {
    visibility[s.id] = visibilityQueries[i]?.data?.agents ?? [];
    toolOverrides[s.id] = visibilityQueries[i]?.data?.toolVisibility ?? null;
  });
  const [visibilityRead, setVisibilityRead] = React.useState<Record<number, ReadState>>({});
  const [visibilityFailed, setVisibilityFailed] = React.useState<Record<number, string>>({});
  // Two-step delete: the first click arms the row, the second deletes it.
  const [confirmDelete, setConfirmDelete] = React.useState<number | null>(null);
  React.useEffect(() => {
    const watch = watchFreshRead(
      queryClient,
      queryKeys.resourceVisibilityOf("mcp"),
      {
        onChange: (key, read) => {
          const id = Number(key[2]);
          setVisibilityRead((current) => ({ ...current, [id]: read }));
          if (read.fresh) {
            setVisibilityFailed((current) =>
              Object.fromEntries(Object.entries(current).filter(([k]) => Number(k) !== id)),
            );
          }
        },
        onFailed: (key, error) => setVisibilityFailed((current) => ({ ...current, [Number(key[2])]: error.message })),
      },
      { exact: false },
    );
    return () => {
      watch.stop();
      toast.dismiss(VISIBILITY_TOAST);
    };
  }, [queryClient]);
  const failedServers = servers.filter((s) => visibilityFailed[s.id] !== undefined);
  const failedIds = failedServers.map((s) => s.id).join(",");
  const visibilityFailure = failedServers.map((s) => `${s.name}: ${visibilityFailed[s.id]}`).join("; ");
  React.useEffect(() => {
    if (!visibilityFailure) {
      toast.dismiss(VISIBILITY_TOAST);
      return;
    }
    const failed = {
      queryKey: queryKeys.resourceVisibilityOf("mcp"),
      predicate: (query: Query) => failedIds.split(",").includes(String(query.queryKey[2])),
    };
    retryToast(VISIBILITY_TOAST, visibilityFailure, async () => {
      await queryClient.cancelQueries(failed);
      await queryClient.refetchQueries(failed);
    });
  }, [visibilityFailure, failedIds, queryClient]);
  const toolsQuery = useQuery({
    queryKey: queryKeys.mcpTools(editing?.id ?? 0),
    queryFn: () => api.mcpTools(editing?.id ?? 0),
    enabled: open && editing !== null,
  });
  useQueryErrorToast(toolsQuery, (message) => t("Load failed: {error}", { error: message }));
  const tools = editing ? (toolsQuery.data ?? []) : [];
  const toolsLoading = editing !== null && toolsQuery.isPending;
  // Per-tool call counts/latency for this server from the tool_usage ledger
  // (the commands stats endpoint keys MCP tools by their full mcp__server__tool name).
  const toolStatsQuery = useQuery({
    queryKey: ["mcp-tool-stats", editing?.id, editing?.name],
    queryFn: () => api.commandStats({ q: `mcp__${editing?.name}__` }),
    enabled: open && editing !== null && editing.name !== "",
  });
  const toolStat = (name: string) => (toolStatsQuery.data?.stats ?? []).find((s) => s.tool === name);

  const reload = () => {
    void refreshQueries(queryClient, { queryKey: queryKeys.agents() });
    void refreshQueries(queryClient, { queryKey: queryKeys.mcpServers() });
    void refreshQueries(queryClient, { queryKey: queryKeys.resourceVisibilityOf("mcp") });
  };

  const draft = React.useRef<FormState | null>(null);
  React.useEffect(() => {
    if (open && !editing) draft.current = form;
  }, [open, editing, form]);

  function setF(patch: Partial<FormState>) {
    if (!editing) draft.current = { ...form, ...patch };
    dispatch({ type: "formFieldChanged", patch });
  }

  function parseEnv(text: string): Record<string, string> {
    const out: Record<string, string> = {};
    for (const line of text.split("\n")) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      const idx = trimmed.indexOf("=");
      if (idx > 0) {
        const key = trimmed.slice(0, idx).trim();
        if (key) out[key] = trimmed.slice(idx + 1).trim();
      }
    }
    return out;
  }
  function envToText(env: Record<string, string> | undefined): string {
    return Object.entries(env ?? {})
      .map(([k, v]) => `${k}=${v}`)
      .join("\n");
  }

  function openAdd() {
    dispatch({ type: "newServerOpened" });
    if (draft.current) dispatch({ type: "formFieldChanged", patch: draft.current });
  }

  function openEdit(s: MCPServer) {
    if (!serversFresh) return;
    // Structured auth view over the stored header map: a bearer token or an
    // API-key header is edited as its own field instead of raw text.
    // The credential itself is masked on read, so the mode comes from the
    // non-secret scheme/header metadata. A masked value must never enter the
    // structured field: it would overwrite an edit made in the raw header text.
    const headers = s.env ?? {};
    const isMasked = (v: string) => v.startsWith("__masked__");
    let authMode: FormState["authMode"] =
      s.auth_scheme === "bearer" || s.auth_scheme === "apikey" ? s.auth_scheme : "none";
    let authHeader = s.auth_header ?? "X-API-Key";
    let authValue = "";
    if (authMode === "none") {
      // Older server without metadata: infer only from cleartext values.
      const auth = Object.entries(headers).find(([k]) => k.toLowerCase() === "authorization");
      if (auth && auth[1].toLowerCase().startsWith("bearer ")) {
        authMode = "bearer";
        authValue = auth[1].slice(7);
      } else {
        // A masked custom credential header still round-trips its name: the
        // value stays empty so it is never overwritten by a placeholder.
        const key = Object.entries(headers).find(
          ([k]) => k.toLowerCase() !== "authorization" && /api[-_]?key|token|auth|secret/i.test(k),
        );
        if (key) {
          authMode = "apikey";
          authHeader = key[0];
          authValue = isMasked(String(key[1])) ? "" : String(key[1]);
        }
      }
    }
    dispatch({
      type: "editServerOpened",
      server: s,
      form: {
        name: s.name,
        transport: s.transport,
        command: s.command ?? "",
        args: argsToText(s.args ?? []),
        url: s.url ?? "",
        env: envToText(s.env),
        insecure: s.insecure ?? false,
        timeoutSeconds: s.timeout_seconds ? String(s.timeout_seconds) : "",
        caCert: s.ca_cert ?? "",
        eagerSchema: s.eager_schema ?? false,
        authMode,
        authHeader,
        authValue,
      },
    });
  }

  // Inline validation: the same rules the save path enforces, shown next to the
  // field instead of only as a toast.
  const nameError =
    form.name.trim() && !/^[A-Za-z0-9_-]{1,64}$/.test(form.name.trim())
      ? t("1-64 characters: letters, digits, - or _")
      : "";
  const urlError =
    form.transport !== "stdio" && form.url.trim() && !/^https?:\/\//i.test(form.url.trim())
      ? t("The URL must start with http:// or https://")
      : "";
  const caError =
    form.transport !== "stdio" && form.caCert.trim() && !form.caCert.includes("-----BEGIN CERTIFICATE-----")
      ? t("Paste a PEM certificate (BEGIN CERTIFICATE)")
      : "";
  const commandError = form.transport === "stdio" && !form.command.trim() ? t("Command is required") : "";

  // A new MCP is discovered in the background for up to 90 s, while the list
  // query has no polling: watch every pending row briefly so its tools and
  // health outcome appear without a manual reload. Bounded and stopped per row
  // as soon as that row reports a connect outcome or expires.
  const [discoveries, setDiscoveries] = React.useState<Record<number, number>>({});
  const serversRef = React.useRef(servers);
  React.useEffect(() => {
    serversRef.current = servers;
  }, [servers]);
  const hasDiscoveries = Object.keys(discoveries).length > 0;
  React.useEffect(() => {
    if (!hasDiscoveries) return;
    const sweep = () => {
      const now = Date.now();
      const settledIDs: number[] = [];
      for (const [rawID, until] of Object.entries(discoveries)) {
        const id = Number(rawID);
        const row = serversRef.current.find((s) => s.id === id);
        const hasCachedTools = (row?.tools?.length ?? 0) > 0;
        const failed = row?.last_connect_ok === false;
        if (hasCachedTools || failed || now > until) {
          settledIDs.push(id);
        }
      }
      if (settledIDs.length > 0) {
        for (const id of settledIDs) {
          void refreshQueries(queryClient, { queryKey: queryKeys.mcpTools(id) });
        }
        setDiscoveries((prev) => {
          const next = { ...prev };
          for (const id of settledIDs) delete next[id];
          return next;
        });
      }
      return settledIDs;
    };
    sweep();
    const timer = window.setInterval(() => {
      sweep();
      void refreshQueries(queryClient, { queryKey: queryKeys.mcpServers() });
    }, 5000);
    return () => window.clearInterval(timer);
  }, [discoveries, hasDiscoveries, queryClient]);

  const save = useMutation({
    mutationFn: (server: Parameters<typeof api.saveMcpServer>[0]) => api.saveMcpServer(server),
    gcTime: 0,
    onSettled: () => {
      save.reset();
    },
    onSuccess: (data, server) => {
      toast.success(server.id !== undefined ? t("Saved") : t("MCP server added"));
      if (server.id === undefined) draft.current = null;
      if (server.id === undefined) dispatch({ type: "editorChanged", patch: { open: false } });
      reload();
      if (server.id === undefined && data.id) {
        const addedID = data.id;
        setDiscoveries((prev) => ({ ...prev, [addedID]: Date.now() + 95_000 }));
      }
    },
    onError: (e) => toast.error(t("Save failed: {error}", { error: e.message })),
  });

  function saveForm() {
    if (!form.name.trim()) {
      toast.error(t("Please fill in the name"));
      return;
    }
    if (form.transport === "stdio" && !form.command.trim()) {
      toast.error(t("Please fill in the command"));
      return;
    }
    if (form.transport !== "stdio" && !form.url.trim()) {
      toast.error(t("Please fill in the remote URL"));
      return;
    }
    if (nameError || urlError || caError) {
      toast.error(t("Fix the highlighted fields"));
      return;
    }
    const current = editing ? servers.find((s) => s.id === editing.id) : undefined;
    if (editing && (!serversFresh || !current)) return;
    // The structured auth fields are applied on top of the raw header text.
    let headers = parseEnv(form.env);
    if (form.transport !== "stdio") {
      // The previously managed header belongs to the old auth mode/name: when
      // the operator changes it (or selects None), drop it first so the masked
      // stored credential is not restored on save. Unrelated headers stay.
      const previous =
        editing?.auth_scheme === "bearer"
          ? "Authorization"
          : editing?.auth_scheme === "apikey"
            ? (editing.auth_header ?? "")
            : "";
      if (form.authMode === "apikey" && !form.authHeader.trim()) {
        toast.error(t("Header name is required"));
        return;
      }
      const nextHeader =
        form.authMode === "bearer" ? "Authorization" : form.authMode === "apikey" ? form.authHeader.trim() : "";
      const rawEntry = Object.entries(headers).find(([k]) => k.toLowerCase() === nextHeader.toLowerCase());
      const rawValue = rawEntry?.[1]?.trim() ?? "";
      const isMaskedPlaceholder =
        rawValue !== "" &&
        (rawValue.includes("••") ||
          rawValue.includes("***") ||
          (editing?.env !== undefined &&
            Object.entries(editing.env).some(
              ([k, v]) => k.toLowerCase() === nextHeader.toLowerCase() && v.trim() === rawValue,
            )));
      const hasCleartextReplacement = rawValue !== "" && !isMaskedPlaceholder;
      const hasExistingAuthValue = rawValue !== "";
      const previousMode = editing?.auth_scheme || "none";
      const authTargetChanged = previousMode !== form.authMode || previous.toLowerCase() !== nextHeader.toLowerCase();
      if (
        form.authMode !== "none" &&
        !form.authValue.trim() &&
        !hasCleartextReplacement &&
        (authTargetChanged || !hasExistingAuthValue)
      ) {
        toast.error(t("Enter a credential value when changing authentication mode or header"));
        return;
      }
      if (previous && previous.toLowerCase() !== nextHeader.toLowerCase()) {
        const kept: Record<string, string> = {};
        for (const [k, v] of Object.entries(headers)) {
          if (k.toLowerCase() !== previous.toLowerCase()) kept[k] = v;
        }
        headers = kept;
      }
      if (form.authMode === "bearer" && form.authValue.trim()) {
        headers = setHeader(headers, "Authorization", `Bearer ${form.authValue.trim()}`);
      } else if (form.authMode === "apikey" && form.authValue.trim() && form.authHeader.trim()) {
        headers = setHeader(headers, form.authHeader.trim(), form.authValue.trim());
      }
    }
    const base =
      form.transport !== "stdio"
        ? {
            transport: form.transport,
            url: form.url.trim(),
            command: "",
            args: [] as string[],
            env: headers, // in remote mode env holds request headers
            insecure: form.insecure,
            eager_schema: form.eagerSchema,
            ...(form.caCert.trim() ? { ca_cert: form.caCert.trim() } : {}),
            ...(Number.isFinite(Number(form.timeoutSeconds)) && Number(form.timeoutSeconds) > 0
              ? { timeout_seconds: Number(form.timeoutSeconds) }
              : {}),
            auth_scheme: (form.authMode === "bearer" || form.authMode === "apikey" ? form.authMode : "") as
              | ""
              | "bearer"
              | "apikey",
            auth_header:
              form.authMode === "bearer" ? "Authorization" : form.authMode === "apikey" ? form.authHeader.trim() : "",
          }
        : {
            transport: "stdio" as const,
            command: form.command.trim(),
            args: parseArgsText(form.args),
            env: parseEnv(form.env),
            insecure: false,
            eager_schema: form.eagerSchema,
          };
    save.mutate({
      ...(editing ? { id: editing.id } : {}),
      name: form.name.trim(),
      enabled: current ? current.enabled : true,
      ...base,
    });
  }

  const refresh = useMutation({
    mutationFn: (id: number) => api.refreshMcpServer(id),
    onSuccess: (found, id) => {
      void writeQueryData(queryClient, queryKeys.mcpTools(id), found);
      toast.success(t("Found {count} tools", { count: found.length }));
      reload();
    },
    onError: (e) => toast.error(t("Refresh failed: {error}", { error: e.message })),
  });

  const testConnection = useMutation({
    mutationFn: (id: number) => api.testMcpServer(id),
    onSuccess: (r) =>
      toast.success(t("Connected in {ms}ms: {count} tools", { ms: r.latency_ms, count: r.tools.length })),
    onError: (e) => toast.error(t("Test failed: {error}", { error: e.message })),
  });

  async function removeServer(s: MCPServer) {
    if (!serversRead.seen) return;
    try {
      await api.deleteMcpServer(s.id);
      toast.success(t("Deleted: {name}", { name: s.name }));
      dispatch({ type: "editorChanged", patch: { open: false } });
      reload();
    } catch (e) {
      toast.error(t("Delete failed: {error}", { error: (e as Error).message }));
    }
  }

  async function toggleEnabled(s: MCPServer) {
    if (!serversFresh) return;
    try {
      await api.saveMcpServer({ ...s, enabled: !s.enabled });
      reload();
    } catch (e) {
      toast.error(t("Operation failed: {error}", { error: (e as Error).message }));
    }
  }

  const canToggleVisibility = (serverId: number, on: boolean) =>
    on ? !!visibilityRead[serverId]?.seen : !!visibilityRead[serverId]?.fresh && serversFresh;
  async function toggleVisibility(serverId: number, agentId: string, agentName: string) {
    const on = (visibility[serverId] ?? []).includes(agentId);
    if (!canToggleVisibility(serverId, on)) return;
    try {
      await api.toggleVisibility(agentId, "mcp", serverId, !on);
      toast.success(
        on
          ? t('Revoked visibility from "{agent}"', { agent: agentName })
          : t('Granted visibility to "{agent}"', { agent: agentName }),
      );
      reload();
    } catch (e) {
      toast.error(t("Operation failed: {error}", { error: (e as Error).message }));
    }
  }

  const toolEnabled = (serverId: number, toolName: string, agentId: string): boolean | "indeterminate" => {
    const overrides = toolOverrides[serverId];
    if (overrides == null) return "indeterminate"; // read incomplete: unknown, not enabled
    const row = overrides.find((o) => o.tool_name === toolName && String(o.agent_id) === agentId);
    return row ? row.enabled : true; // no row = allowed (default all tools)
  };
  async function toggleToolVisibility(serverId: number, toolName: string, agentId: string, agentName: string) {
    if (!serversFresh) return;
    const on = toolEnabled(serverId, toolName, agentId);
    if (on === "indeterminate") return;
    try {
      await api.toggleMCPToolVisibility(agentId, serverId, toolName, !on);
      toast.success(
        on
          ? t('Disabled "{tool}" for "{agent}"', { tool: toolName, agent: agentName })
          : t('Enabled "{tool}" for "{agent}"', { tool: toolName, agent: agentName }),
      );
      reload();
    } catch (e) {
      toast.error(t("Operation failed: {error}", { error: (e as Error).message }));
    }
  }

  function renderForm() {
    return (
      <div className="grid gap-4 py-4">
        <div className="grid gap-2">
          <Label>{t("Transport")}</Label>
          <div className="flex gap-2">
            <Button
              type="button"
              variant={form.transport === "stdio" ? "default" : "outline"}
              onClick={() => setF({ transport: "stdio" })}
            >
              {t("stdio (local)")}
            </Button>
            <Button
              type="button"
              variant={form.transport === "http" ? "default" : "outline"}
              onClick={() => setF({ transport: "http" })}
            >
              {t("http (remote)")}
            </Button>
            <Button
              type="button"
              variant={form.transport === "sse" ? "default" : "outline"}
              onClick={() => setF({ transport: "sse" })}
            >
              {t("sse (legacy)")}
            </Button>
          </div>
        </div>
        <div className="grid gap-2">
          <Label htmlFor="m-name">{t("Name")}</Label>
          <Input
            id="m-name"
            placeholder="filesystem"
            value={form.name}
            onChange={(e) => setF({ name: e.target.value })}
          />
          {nameError && <span className="text-xs text-red-500">{nameError}</span>}
        </div>
        {form.transport === "stdio" ? (
          <>
            <div className="grid gap-2">
              <Label htmlFor="m-cmd">{t("Command")}</Label>
              <Input
                id="m-cmd"
                className="font-mono"
                placeholder="npx"
                value={form.command}
                onChange={(e) => setF({ command: e.target.value })}
              />
              {commandError && <span className="text-xs text-red-500">{commandError}</span>}
            </div>
            <div className="grid gap-2">
              <Label htmlFor="m-args">{t("Arguments (space-separated)")}</Label>
              <Input
                id="m-args"
                className="font-mono"
                placeholder="-y @modelcontextprotocol/server-filesystem /data"
                value={form.args}
                onChange={(e) => setF({ args: e.target.value })}
              />
            </div>
          </>
        ) : (
          <div className="grid gap-2">
            <Label htmlFor="m-url">{t("Remote URL")}</Label>
            <Input
              id="m-url"
              className="font-mono"
              placeholder="https://mcp.example.com/mcp"
              value={form.url}
              onChange={(e) => setF({ url: e.target.value })}
            />
            {urlError && <span className="text-xs text-red-500">{urlError}</span>}
            <div className="flex items-center gap-2 text-sm">
              <Checkbox
                aria-label={t("Skip TLS certificate verification (self-signed certs)")}
                checked={form.insecure}
                onCheckedChange={(v) => setF({ insecure: v === true })}
              />
              {t("Skip TLS certificate verification (self-signed certs)")}
            </div>
            <Label htmlFor="m-timeout">{t("Request timeout (seconds, default 120)")}</Label>
            <Input
              id="m-timeout"
              type="number"
              min={5}
              placeholder="120"
              value={form.timeoutSeconds}
              onChange={(e) => setF({ timeoutSeconds: e.target.value })}
            />
            <Label htmlFor="m-ca">{t("Custom CA certificate (PEM, optional)")}</Label>
            <Textarea
              id="m-ca"
              className="font-mono"
              placeholder={"-----BEGIN CERTIFICATE-----\n..."}
              value={form.caCert}
              onChange={(e) => setF({ caCert: e.target.value })}
            />
            {caError && <span className="text-xs text-red-500">{caError}</span>}
            <Label>{t("Authentication")}</Label>
            <div className="flex flex-wrap gap-2">
              {(["none", "bearer", "apikey"] as const).map((mode) => (
                <Button
                  key={mode}
                  type="button"
                  size="sm"
                  variant={form.authMode === mode ? "default" : "outline"}
                  onClick={() => setF({ authMode: mode })}
                >
                  {mode === "none" ? t("None") : mode === "bearer" ? t("Bearer token") : t("API key")}
                </Button>
              ))}
            </div>
            {form.authMode !== "none" && (
              <div className="grid gap-2">
                {form.authMode === "apikey" && (
                  <Input
                    aria-label={t("Header name")}
                    className="font-mono"
                    placeholder="X-API-Key"
                    value={form.authHeader}
                    onChange={(e) => setF({ authHeader: e.target.value })}
                  />
                )}
                <Input
                  aria-label={t("Credential value")}
                  type="password"
                  className="font-mono"
                  placeholder={form.authMode === "bearer" ? "eyJ..." : "key"}
                  value={form.authValue}
                  onChange={(e) => setF({ authValue: e.target.value })}
                />
              </div>
            )}
            <p className="text-muted-foreground text-xs">
              {t(
                "Panel MCP connections go directly to the configured URL; they are not routed through the task egress proxy or its scope.",
              )}
            </p>
          </div>
        )}
        <div className="grid gap-2">
          <Label htmlFor="m-env">
            {form.transport !== "stdio"
              ? t("Request headers (one KEY=VALUE per line, e.g. Authorization=Bearer xxx)")
              : t("Environment variables (one KEY=VALUE per line)")}
          </Label>
          <Textarea
            id="m-env"
            className="font-mono"
            placeholder={form.transport !== "stdio" ? "Authorization=Bearer xxxx" : "API_KEY=xxxx\nFOO=bar"}
            value={form.env}
            onChange={(e) => setF({ env: e.target.value })}
          />
        </div>
        <div className="flex items-center gap-2 text-sm">
          <Checkbox
            id="m-eager-schema"
            aria-label={t("Load tool schemas eagerly (larger prompt)")}
            checked={form.eagerSchema}
            onCheckedChange={(v) => setF({ eagerSchema: v === true })}
          />
          <Label htmlFor="m-eager-schema" className="cursor-pointer font-normal">
            {t("Load tool schemas eagerly (larger prompt)")}
          </Label>
        </div>
      </div>
    );
  }

  function renderTools() {
    return (
      <div className="flex flex-col gap-3 py-4">
        <div className="flex items-center justify-between">
          <span className="text-muted-foreground text-sm">{t("{count} tools", { count: tools.length })}</span>
          <div className="flex gap-2">
            <Button
              size="sm"
              variant="outline"
              disabled={!editing || testConnection.isPending}
              onClick={() => editing && testConnection.mutate(editing.id)}
            >
              {t("Test connection")}
            </Button>
            <Button
              size="sm"
              variant="outline"
              disabled={refresh.isPending}
              onClick={() => editing && refresh.mutate(editing.id)}
            >
              <RefreshCwIcon className={refresh.isPending ? "animate-spin" : ""} /> {t("Refresh")}
            </Button>
          </div>
        </div>
        {toolsLoading ? (
          <p className="text-muted-foreground text-sm">{t("Loading…")}</p>
        ) : tools.length === 0 ? (
          <p className="text-muted-foreground text-sm">{t("No tools discovered yet; click refresh to fetch again.")}</p>
        ) : (
          <div className="flex flex-col divide-y">
            {tools.map((tool) => (
              <div key={tool.name} className="py-2.5">
                <code className="font-mono text-sm">{tool.name}</code>
                {(() => {
                  const stat = toolStat(tool.name);
                  if (!stat) return null;
                  return (
                    <div className="text-muted-foreground mt-1 flex flex-wrap gap-2 text-[11px] tabular-nums">
                      <span>{t("{count} calls", { count: stat.total })}</span>
                      {stat.errors > 0 && (
                        <span className="text-red-600 dark:text-red-400">
                          {t("Failed {count}", { count: stat.errors })}
                        </span>
                      )}
                      {stat.p50_ms !== undefined && (
                        <span>
                          p50 {stat.p50_ms}ms · p95 {stat.p95_ms ?? stat.p50_ms}ms
                        </span>
                      )}
                    </div>
                  );
                })()}
                {tool.description && (
                  <p className="text-muted-foreground mt-0.5 text-xs leading-relaxed">{tool.description}</p>
                )}
                {tool.schema && (
                  <details className="mt-1">
                    <summary className="text-muted-foreground cursor-pointer text-xs">{t("Input schema")}</summary>
                    <pre className="bg-muted mt-1 max-h-64 overflow-auto rounded-md p-2 text-[11px]">
                      {JSON.stringify(tool.schema, null, 2)}
                    </pre>
                  </details>
                )}
              </div>
            ))}
          </div>
        )}
      </div>
    );
  }

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">MCP</h1>
        <p className="text-muted-foreground text-sm">{t("External MCP tool servers · visibility granted per agent")}</p>
      </div>

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <button
          type="button"
          onClick={openAdd}
          className="text-foreground/70 border-foreground/70 hover:bg-muted/60 hover:shadow-sm flex min-h-[116px] flex-col items-center justify-center gap-2 rounded-xl border border-dashed transition"
        >
          <PlusIcon className="size-6" />
          <span className="text-sm">{t("Add MCP")}</span>
        </button>

        {servers.map((s) => (
          <Card
            key={s.id}
            onClick={(e) => {
              if (e.target instanceof Element && e.target.closest("[data-card-click-ignore]")) return;
              openEdit(s);
            }}
            className="hover:border-primary/60 cursor-pointer gap-3 transition hover:shadow-sm"
          >
            <CardHeader className="gap-2">
              <div className="flex min-w-0 items-center gap-2">
                <ServerIcon className="text-muted-foreground size-4 shrink-0" />
                <CardTitle className="truncate text-base">{s.name}</CardTitle>
                <div className="ms-auto flex shrink-0 items-center gap-2" data-card-click-ignore>
                  <Switch
                    checked={s.enabled}
                    disabled={!serversFresh}
                    onCheckedChange={() => toggleEnabled(s)}
                    aria-label={t("Enable")}
                  />
                  <Button
                    size="icon"
                    variant={confirmDelete === s.id ? "destructive" : "outline"}
                    aria-label={confirmDelete === s.id ? t("Confirm delete") : t("Delete")}
                    title={confirmDelete === s.id ? t("Click again to delete {name}", { name: s.name }) : t("Delete")}
                    disabled={!serversRead.seen}
                    onClick={() => {
                      if (confirmDelete === s.id) {
                        setConfirmDelete(null);
                        void removeServer(s);
                      } else {
                        setConfirmDelete(s.id);
                      }
                    }}
                  >
                    <Trash2Icon className={confirmDelete === s.id ? "" : "text-destructive"} />
                  </Button>
                </div>
              </div>
              <div className="flex min-w-0 flex-wrap items-center gap-2">
                <Badge variant="outline" className="uppercase" lang="en">
                  {s.transport}
                </Badge>
                {(() => {
                  const conn = mcpConnectionState(s, sandboxRequired);
                  if (conn === "agent_access") {
                    return (
                      <Badge
                        variant="secondary"
                        className="font-normal"
                        title={t(
                          "The panel does not start this stdio MCP while the sandbox is required; agents use it inside tasks through artex-runner.",
                        )}
                      >
                        {t("agent access")}
                      </Badge>
                    );
                  }
                  if (conn === "down") {
                    return (
                      <Badge
                        variant="destructive"
                        className="max-w-full truncate font-normal"
                        title={s.last_connect_err ?? t("connect failed")}
                      >
                        {t("down: {error}", {
                          error: s.last_connect_err ? s.last_connect_err.slice(0, 60) : t("connect failed"),
                        })}
                      </Badge>
                    );
                  }
                  if (conn === "ok") {
                    return (
                      <Badge variant="secondary" className="font-normal">
                        {t("ok {time}", {
                          time: s.last_connect_at ? new Date(s.last_connect_at).toLocaleTimeString(intlLocale) : "",
                        })}
                      </Badge>
                    );
                  }
                  return (
                    <Badge variant="outline" className="text-muted-foreground font-normal">
                      {t("not connected yet")}
                    </Badge>
                  );
                })()}
              </div>
            </CardHeader>
            <CardContent className="grid gap-3">
              <p className="text-muted-foreground text-sm">
                {s.tools && s.tools.length > 0
                  ? t("{count} tools", { count: s.tools.length })
                  : t("No tools discovered yet")}
              </p>
              <div className="grid gap-2" data-card-click-ignore>
                <span className="text-muted-foreground text-xs">{t("Visibility (granted per agent)")}</span>
                <div className="flex flex-wrap gap-x-4 gap-y-2">
                  {agents.map((a) => (
                    <div key={a.key} className="flex items-center gap-2 text-sm">
                      <Checkbox
                        aria-label={a.name}
                        checked={(visibility[s.id] ?? []).includes(a.id)}
                        disabled={!canToggleVisibility(s.id, (visibility[s.id] ?? []).includes(a.id))}
                        onCheckedChange={() => toggleVisibility(s.id, a.id, a.name)}
                      />
                      {a.name}
                    </div>
                  ))}
                </div>
              </div>
              {s.tools && s.tools.length > 0 && (
                <details className="grid gap-2" data-card-click-ignore>
                  <summary className="text-muted-foreground cursor-pointer text-xs">{t("Per-tool visibility")}</summary>
                  {toolOverrides[s.id] == null && (
                    <div className="mt-1 flex items-center gap-2 text-muted-foreground text-xs">
                      <span>{t("Failed to load tool visibility overrides")}</span>
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        className="h-6 px-2 text-xs"
                        onClick={() =>
                          void queryClient.refetchQueries({ queryKey: queryKeys.resourceVisibility("mcp", s.id) })
                        }
                      >
                        {t("Retry")}
                      </Button>
                    </div>
                  )}
                  <div className="mt-2 grid gap-2">
                    {s.tools.map((tool) => (
                      <div key={tool} className="grid gap-1">
                        <code className="font-mono text-xs">{tool}</code>
                        <div className="flex flex-wrap gap-x-4 gap-y-1">
                          {agents.map((a) => (
                            <div key={a.key} className="flex items-center gap-1 text-xs">
                              <Checkbox
                                aria-label={`${tool} ${a.name}`}
                                checked={toolEnabled(s.id, tool, a.id)}
                                disabled={!serversFresh || !visibilityRead[s.id]?.fresh || toolOverrides[s.id] == null}
                                onCheckedChange={() => toggleToolVisibility(s.id, tool, a.id, a.name)}
                              />
                              {a.name}
                            </div>
                          ))}
                        </div>
                      </div>
                    ))}
                  </div>
                </details>
              )}
            </CardContent>
          </Card>
        ))}
      </div>

      <Sheet open={open} onOpenChange={(next) => dispatch({ type: "editorChanged", patch: { open: next } })}>
        <SheetContent side="right" className="w-full data-[side=right]:sm:max-w-lg">
          <SheetHeader>
            <SheetTitle>{editing ? editing.name : t("Add MCP server")}</SheetTitle>
            <SheetDescription>{t("stdio (local process) or http (remote Streamable HTTP)")}</SheetDescription>
          </SheetHeader>

          {editing ? (
            <Tabs
              value={tab}
              onValueChange={(v) => dispatch({ type: "editorChanged", patch: { tab: v as MCPEditorTab } })}
              className="flex min-h-0 flex-1 flex-col px-4"
            >
              <TabsList>
                <TabsTrigger value="config">{t("Config")}</TabsTrigger>
                <TabsTrigger value="tools">
                  {tools.length ? t("Tools ({count})", { count: tools.length }) : t("Tools")}
                </TabsTrigger>
              </TabsList>
              <TabsContent value="config" className="min-h-0 flex-1 overflow-y-auto">
                {renderForm()}
                <div className="flex gap-2 pt-2 pb-6">
                  <Button onClick={saveForm} disabled={save.isPending || (editing !== null && !serversFresh)}>
                    {t("Save")}
                  </Button>
                </div>
              </TabsContent>
              <TabsContent value="tools" className="min-h-0 flex-1 overflow-y-auto">
                {renderTools()}
              </TabsContent>
            </Tabs>
          ) : (
            <div className="flex min-h-0 flex-1 flex-col overflow-y-auto px-4">
              {renderForm()}
              <div className="pt-2 pb-6">
                <Button onClick={saveForm} disabled={save.isPending || (editing !== null && !serversFresh)}>
                  <PlusIcon /> {t("Add")}
                </Button>
              </div>
            </div>
          )}
        </SheetContent>
      </Sheet>
    </div>
  );
}
