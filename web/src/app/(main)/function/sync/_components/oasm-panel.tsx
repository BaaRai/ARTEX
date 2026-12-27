"use client";

import * as React from "react";

import { DownloadIcon, PlugZapIcon, RefreshCwIcon, SearchIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { AssetSyncStatus } from "@/lib/types";

import {
  initialOASMWorkbenchState,
  type OASMDimension,
  type OASMRow,
  oasmWorkbenchReducer,
} from "../_state/oasm-workbench.reducer";
import { StatusBadge, SyncResult } from "./sync-shared";

const ASSET_TYPES: { key: string; label: string }[] = [
  { key: "subdomain", label: `${t("Subdomain")} / IP` },
  { key: "service", label: t("Service") },
];

/** One page of the list; `page` is "" for the first one, else the `next` of the page before. */
async function loadPage(
  dimension: OASMDimension,
  page: string,
  search: string,
): Promise<{ rows: OASMRow[]; next: string }> {
  if (dimension === "target") {
    const r = await api.oasmTargets(page, search);
    return { rows: r.targets.map((x) => ({ id: x.id, name: x.value, detail: x.type })), next: r.next_cursor };
  }
  const number = Number(page) || 1;
  const r = await api.oasmProjects(number, search);
  return {
    rows: r.projects.map((x) => ({ id: x.id, name: x.name, detail: String(x.asset_count) })),
    next: r.has_next ? String(number + 1) : "",
  };
}

export function OASMPanel() {
  const [status, setStatus] = React.useState<AssetSyncStatus | null>(null);
  const [loading, setLoading] = React.useState(true);
  // Stays true when a later check fails, so that the workbench keeps its sync result.
  const [connected, setConnected] = React.useState(false);

  // Only the newest check counts: one of a dead URL can end after that of its replacement.
  const latest = React.useRef(0);
  const loadStatus = React.useCallback(() => {
    latest.current += 1;
    const request = latest.current;
    setLoading(true);
    api
      .oasmStatus()
      .then((s) => {
        if (request !== latest.current) return;
        setStatus(s);
        if (s.reachable) setConnected(true);
      })
      .catch((e) => {
        if (request !== latest.current) return;
        toast.error(t("Failed to read data source status: {error}", { error: e.message }));
      })
      .finally(() => {
        if (request === latest.current) setLoading(false);
      });
  }, []);

  React.useEffect(() => {
    loadStatus();
  }, [loadStatus]);

  // Another key can mean another workspace: its list and selection start over.
  const reconnect = () => {
    setConnected(false);
    loadStatus();
  };

  return (
    <div className="space-y-4">
      <DataSourceCard status={status} loading={loading} onRefresh={loadStatus} onSaved={reconnect} />
      {connected ? (
        <Workbench />
      ) : (
        <Card>
          <CardContent className="py-8 text-center text-muted-foreground text-sm">
            {t("Once the data source is connected, you can pick projects / targets to sync.")}
          </CardContent>
        </Card>
      )}
    </div>
  );
}

function DataSourceCard({
  status,
  loading,
  onRefresh,
  onSaved,
}: {
  status: AssetSyncStatus | null;
  loading: boolean;
  onRefresh: () => void;
  onSaved: () => void;
}) {
  const [url, setUrl] = React.useState("");
  const [apiKey, setApiKey] = React.useState("");
  const [busy, setBusy] = React.useState(false);

  React.useEffect(() => {
    if (status?.url) setUrl(status.url);
  }, [status?.url]);

  const save = async () => {
    if (!url.trim()) return toast.error(t("Please enter the MCP URL"));
    if (!status?.configured && !apiKey.trim()) return toast.error(t("Please enter the API key"));
    setBusy(true);
    try {
      await api.oasmDatasource({ url: url.trim(), api_key: apiKey.trim() });
      toast.success(t("Data source saved and enabled"));
      setApiKey("");
      onSaved();
    } catch (e) {
      toast.error(t("Save failed: {error}", { error: (e as Error).message }));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card>
      <CardHeader className="flex flex-row items-center justify-between">
        <CardTitle className="flex items-center gap-2 text-base">
          <PlugZapIcon className="size-4" /> {t("Data source status")}
          <StatusBadge status={status} loading={loading} />
        </CardTitle>
        <Button variant="ghost" size="sm" onClick={onRefresh} disabled={loading}>
          <RefreshCwIcon className={loading ? "size-4 animate-spin" : "size-4"} /> {t("Refresh")}
        </Button>
      </CardHeader>
      <CardContent className="space-y-3">
        <p className="text-muted-foreground text-sm">
          {t(
            "Create an API key with the read preset in OASM. A key sees one workspace. When OASM runs on the same machine as the ARTEX container, use host.docker.internal instead of localhost.",
          )}
        </p>
        {status?.error && <p className="break-words text-destructive text-sm">{status.error}</p>}
        <div className="grid gap-3 md:grid-cols-2">
          <div className="space-y-1.5">
            <Label htmlFor="oasm-url">MCP URL</Label>
            <Input
              id="oasm-url"
              placeholder="http://host.docker.internal:6276/api/mcp"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
            />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="oasm-key">
              {status?.configured ? t("API Key (leave empty to keep the current value)") : "API Key"}
            </Label>
            <Input
              id="oasm-key"
              type="password"
              autoComplete="off"
              placeholder="oasm_..."
              value={apiKey}
              onChange={(e) => setApiKey(e.target.value)}
            />
          </div>
        </div>
        <Button onClick={save} disabled={busy || !status}>
          {t("Save & enable")}
        </Button>
      </CardContent>
    </Card>
  );
}

function Workbench() {
  const [state, dispatch] = React.useReducer(oasmWorkbenchReducer, initialOASMWorkbenchState);
  const { dimension, search, pages, rows, loading, selection, assetTypes, createCompany } = state;
  const page = pages[pages.length - 1];
  const byProject = dimension === "project";
  const syncing = state.requests.sync.pending;

  // Only the newest request may fill the list: answers can arrive out of order.
  const latest = React.useRef(0);
  const load = React.useCallback(() => {
    latest.current += 1;
    const request = latest.current;
    dispatch({ type: "listLoadStarted" });
    loadPage(dimension, page, search)
      .then((r) => {
        if (request === latest.current) dispatch({ type: "listLoaded", ...r });
      })
      .catch((e) => {
        if (request !== latest.current) return;
        dispatch({ type: "listLoadFailed" });
        toast.error(t("Failed to load the list: {error}", { error: e.message }));
      });
  }, [dimension, page, search]);

  React.useEffect(() => {
    load();
    return () => {
      latest.current += 1;
    };
  }, [load]);

  const runSync = async () => {
    const chosen = ASSET_TYPES.filter((a) => assetTypes[a.key]).map((a) => a.key);
    if (chosen.length === 0) return toast.error(t("Select at least one asset type"));
    dispatch({ type: "syncStarted" });
    try {
      const result = await api.oasmSync({
        dimension,
        targets: [...selection],
        asset_types: chosen,
        create_company: byProject && createCompany,
      });
      dispatch({ type: "syncSucceeded", result });
      const count = Object.values(result.synced ?? {}).reduce((a, b) => a + b, 0);
      if (result.errors?.length) {
        toast.warning(t("Sync finished with errors; {count} assets ingested in total", { count }));
      } else {
        toast.success(t("Sync finished; {count} assets ingested in total", { count }));
      }
    } catch (e) {
      toast.error(t("Sync failed: {error}", { error: (e as Error).message }));
    } finally {
      dispatch({ type: "request/finished", key: "sync" });
    }
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">{t("Pick data to sync")}</CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">
        <Tabs
          value={dimension}
          onValueChange={(v) => dispatch({ type: "dimensionChanged", dimension: v as OASMDimension })}
        >
          <TabsList>
            <TabsTrigger value="project">{t("By project")}</TabsTrigger>
            <TabsTrigger value="target">{t("By target")}</TabsTrigger>
          </TabsList>
        </Tabs>

        <div className="flex flex-wrap items-center gap-4">
          <span className="font-medium text-sm">{t("Assets to sync:")}</span>
          {ASSET_TYPES.map((a) => (
            <label key={a.key} htmlFor={`oasm-at-${a.key}`} className="flex items-center gap-1.5 text-sm">
              <Checkbox
                id={`oasm-at-${a.key}`}
                checked={!!assetTypes[a.key]}
                onCheckedChange={(c) => dispatch({ type: "assetTypeToggled", key: a.key, checked: !!c })}
              />
              {a.label}
            </label>
          ))}
          {byProject && (
            <label htmlFor="oasm-create-company" className="flex items-center gap-1.5 text-sm">
              <Checkbox
                id="oasm-create-company"
                checked={createCompany}
                onCheckedChange={(c) => dispatch({ type: "createCompanyChanged", checked: !!c })}
              />
              {t("Create a company per project and write its asset scope")}
            </label>
          )}
        </div>
        {byProject && createCompany && (
          <p className="text-amber-600 text-sm dark:text-amber-500">
            {t(
              "The company scope is every target of the project, which can be wider than its assets in OASM. Assets join the company only after you save that scope yourself.",
            )}
          </p>
        )}

        <div className="flex items-center gap-2">
          <form
            className="relative max-w-xs flex-1"
            onSubmit={(e) => {
              e.preventDefault();
              dispatch({ type: "searchSubmitted" });
            }}
          >
            <SearchIcon className="absolute start-2 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" />
            <Input
              className="ps-8"
              placeholder={byProject ? t("Search project names") : t("Search targets")}
              value={state.draft}
              onChange={(e) => dispatch({ type: "draftChanged", draft: e.target.value })}
            />
          </form>
          <Button variant="outline" size="sm" onClick={load} disabled={loading} aria-label={t("Refresh")}>
            <RefreshCwIcon className={loading ? "size-4 animate-spin" : "size-4"} />
          </Button>
          <div className="flex-1" />
          <span className="text-muted-foreground text-xs">{t("{count} selected", { count: selection.size })}</span>
          <Button onClick={runSync} disabled={syncing || selection.size === 0}>
            <DownloadIcon className={syncing ? "size-4 animate-pulse" : "size-4"} /> {t("Sync selected")}
          </Button>
        </div>

        <div className="rounded-md border">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className="w-10">
                  <Checkbox
                    checked={rows.length > 0 && selection.size === rows.length}
                    disabled={loading}
                    aria-label={t("Select all on this page")}
                    onCheckedChange={() => dispatch({ type: "allRowsToggled" })}
                  />
                </TableHead>
                <TableHead>{byProject ? t("Project name") : t("Target")}</TableHead>
                <TableHead className="text-end">{byProject ? t("Assets") : t("Type")}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {loading || rows.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={3} className="py-8 text-center text-muted-foreground text-sm">
                    {loading ? t("Loading…") : t("No data")}
                  </TableCell>
                </TableRow>
              ) : (
                rows.map((row) => (
                  <TableRow
                    key={row.id}
                    className="cursor-pointer"
                    onClick={() => dispatch({ type: "selection/toggled", id: row.id })}
                  >
                    <TableCell onClick={(e) => e.stopPropagation()}>
                      <Checkbox
                        checked={selection.has(row.id)}
                        aria-label={row.name}
                        onCheckedChange={() => dispatch({ type: "selection/toggled", id: row.id })}
                      />
                    </TableCell>
                    <TableCell className="font-medium">{row.name}</TableCell>
                    <TableCell className="text-end">{row.detail}</TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
        </div>

        <div className="flex items-center justify-end gap-2">
          <Button
            variant="outline"
            size="sm"
            disabled={pages.length <= 1 || loading}
            onClick={() => dispatch({ type: "previousPage" })}
          >
            {t("Previous")}
          </Button>
          <span className="text-muted-foreground text-xs">{t("Page {page}", { page: pages.length })}</span>
          <Button
            variant="outline"
            size="sm"
            disabled={!state.next || loading}
            onClick={() => dispatch({ type: "nextPage" })}
          >
            {t("Next")}
          </Button>
        </div>

        {state.syncResult && <SyncResult result={state.syncResult} />}
        {!!state.syncResult?.companies?.length && (
          <p className="text-amber-600 text-sm dark:text-amber-500">
            {t(
              "Assets are not in these companies yet. To add them, open Assets → Companies → Edit, check the scope and save it. Only assets that match the scope are added: IP addresses need an IP or CIDR rule, and assets of another company may stay there.",
            )}
          </p>
        )}
      </CardContent>
    </Card>
  );
}
