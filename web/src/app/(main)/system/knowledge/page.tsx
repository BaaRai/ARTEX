"use client";

import * as React from "react";

import { Background, Controls, type Edge, type Node, ReactFlow } from "@xyflow/react";
import { Database, ExternalLink, RefreshCw, Search } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { api, type KnowledgeGraph, type KnowledgeSearchResult, type KnowledgeSource } from "@/lib/api";

import "@xyflow/react/dist/style.css";

const EMPTY_GRAPH: KnowledgeGraph = { nodes: [], edges: [] };
const COLORS: Record<string, string> = {
  cve: "#f97316",
  cwe: "#8b5cf6",
  attack: "#ef4444",
  wstg: "#3b82f6",
  product: "#14b8a6",
  package: "#10b981",
};
const _queryKeys = { sources: ["knowledge", "sources"], graph: ["knowledge", "graph"] } as const;
const MATCH_LABELS: Record<KnowledgeSearchResult["match"], string> = {
  exact_id: "Exact ID",
  vector: "Vector neighbor",
  hilbert: "Hilbert profile",
  hyperbolic: "CWE hierarchy",
  full_text: "Full text",
  hybrid: "Hybrid",
};

function sourceStateLabel(kind: string): string {
  return kind === "embedded" ? "loading" : "not imported";
}

export default function KnowledgePage() {
  const [sources, setSources] = React.useState<KnowledgeSource[]>([]);
  const [graph, setGraph] = React.useState<KnowledgeGraph>(EMPTY_GRAPH);
  const [query, setQuery] = React.useState("");
  const [searchQuery, setSearchQuery] = React.useState("");
  const [results, setResults] = React.useState<KnowledgeSearchResult[]>([]);
  const [hasSearched, setHasSearched] = React.useState(false);
  const searchOperation = React.useRef(0);
  const [busy, setBusy] = React.useState(false);
  const [selected, setSelected] = React.useState<KnowledgeGraph["nodes"][number] | null>(null);
  const refresh = React.useCallback(async () => {
    setBusy(true);
    try {
      const [s, g] = await Promise.all([api.knowledgeSources(), api.knowledgeGraph()]);
      setSources(s.sources ?? []);
      setGraph(g ?? EMPTY_GRAPH);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Could not load knowledge");
    } finally {
      setBusy(false);
    }
  }, []);
  React.useEffect(() => {
    void refresh();
  }, [refresh]);
  React.useEffect(() => {
    const pending =
      sources.length === 0 ||
      sources.some(
        (s) =>
          s.last_sync_state === "running" ||
          (s.kind === "embedded" &&
            !s.active_generation &&
            s.last_sync_state !== "failed" &&
            s.last_sync_state !== "partial"),
      );
    if (!pending) return;
    const timer = window.setInterval(() => void refresh(), 3000);
    return () => window.clearInterval(timer);
  }, [refresh, sources]);

  const nodes = React.useMemo<Node[]>(
    () =>
      graph.nodes.map((n, i) => {
        const angle = i * 2.39996;
        const radius = 55 + 22 * Math.sqrt(i);
        return {
          id: n.id,
          position: { x: 500 + Math.cos(angle) * radius, y: 360 + Math.sin(angle) * radius },
          data: { label: n.label || n.key },
          style: {
            width: Math.max(14, Math.min(28, 14 + Math.log2((n.label || n.key).length + 1))),
            height: Math.max(14, Math.min(28, 14 + Math.log2((n.label || n.key).length + 1))),
            borderRadius: 100,
            background: COLORS[n.kind] || "#64748b",
            border: "2px solid rgba(255,255,255,.8)",
            color: "transparent",
            boxShadow: "0 2px 12px rgba(15,23,42,.28)",
            cursor: "pointer",
          },
          title: `${n.kind}: ${n.key}\n${n.label}`,
        };
      }),
    [graph.nodes],
  );
  const edges = React.useMemo<Edge[]>(
    () =>
      graph.edges.map((e) => ({
        id: e.id,
        source: e.source,
        target: e.target,
        label: e.relation,
        animated: false,
        style: { stroke: "#94a3b8", strokeWidth: 1.2 },
        labelStyle: { fill: "#64748b", fontSize: 10 },
      })),
    [graph.edges],
  );

  async function search(event: React.FormEvent) {
    event.preventDefault();
    const q = query.trim();
    const operation = ++searchOperation.current;
    setSearchQuery(q);
    setSelected(null);
    setResults([]);
    setHasSearched(false);
    if (!q) {
      await refresh();
      return;
    }
    setBusy(true);
    try {
      const r = await api.knowledgeSearch(q);
      if (operation !== searchOperation.current) return;
      setResults(r.results ?? []);
      setHasSearched(true);
      const g = await api.knowledgeGraph(q);
      if (operation === searchOperation.current) setGraph(g);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Knowledge search failed");
    } finally {
      setBusy(false);
    }
  }
  async function sync(name: string) {
    try {
      await api.knowledgeSync(name);
      toast.success(`Sync queued for ${name}`);
      window.setTimeout(() => void refresh(), 2500);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Could not start sync");
    }
  }

  async function syncAll() {
    try {
      const result = await api.knowledgeSyncAll();
      toast.success(`Queued all ${result.sources} downloadable knowledge sources`);
      window.setTimeout(() => void refresh(), 1500);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Could not start full knowledge sync");
    }
  }

  async function toggle(source: KnowledgeSource, enabled: boolean) {
    try {
      await api.knowledgeSetSourceEnabled(source.name, enabled);
      setSources((current) => current.map((item) => (item.name === source.name ? { ...item, enabled } : item)));
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Could not update source");
    }
  }

  return (
    <div className="space-y-5 p-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="font-semibold text-2xl">Knowledge</h1>
          <p className="mt-1 text-muted-foreground text-sm">
            Searchable, attributed security references used by ARTEX agents. Search combines exact IDs and PostgreSQL
            text with structural neighbors and optional local embeddings.
          </p>
        </div>
        <div className="flex gap-2">
          <Button onClick={() => void syncAll()} disabled={busy}>
            <RefreshCw className="me-2 size-4" />
            Sync all sources
          </Button>
          <Button variant="outline" onClick={() => void refresh()} disabled={busy}>
            <RefreshCw className={`me-2 size-4 ${busy ? "animate-spin" : ""}`} />
            Refresh
          </Button>
        </div>
      </div>
      <form onSubmit={(e) => void search(e)} className="flex gap-2">
        <div className="relative max-w-2xl flex-1">
          <Search className="absolute start-3 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" />
          <Input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="CVE-2021-44228, CWE-79, T1190, package or security question"
            className="ps-9"
          />
        </div>
        <Button type="submit" disabled={busy}>
          Search
        </Button>
        {searchQuery && (
          <Button
            type="button"
            variant="ghost"
            onClick={() => {
              searchOperation.current++;
              setQuery("");
              setSearchQuery("");
              setResults([]);
              setHasSearched(false);
              void refresh();
            }}
          >
            Clear
          </Button>
        )}
      </form>
      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_330px]">
        <Card className="overflow-hidden">
          <CardHeader className="pb-2">
            <CardTitle className="text-base">Knowledge graph</CardTitle>
            <CardDescription>
              {graph.nodes.length.toLocaleString()} nodes · {graph.edges.length.toLocaleString()} relationships · click
              a dot for its source
            </CardDescription>
          </CardHeader>
          <CardContent className="p-0">
            <div className="h-[560px] bg-muted/20">
              <ReactFlow
                nodes={nodes}
                edges={edges}
                fitView
                minZoom={0.08}
                maxZoom={2.2}
                onNodeClick={(_, n) => setSelected(graph.nodes.find((x) => x.id === n.id) ?? null)}
              >
                <Background gap={24} size={1} color="#94a3b8" />
                <Controls />
              </ReactFlow>
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle className="text-base">Sources</CardTitle>
            <CardDescription>
              Sync all enables and imports the registered vulnerability, exploit, IOC and guidance sources. Large
              archives run one at a time and can take a while.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-2">
            {sources.map((s) => (
              <div key={s.name} className="rounded-lg border p-3">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex min-w-0 items-center gap-2">
                    <Database className="size-4 shrink-0 text-muted-foreground" />
                    <span className="font-medium">{s.name}</span>
                  </div>
                  <Badge variant={s.active_generation ? "secondary" : "outline"}>
                    {s.last_sync_state || (s.active_generation ? "ready" : sourceStateLabel(s.kind))}
                  </Badge>
                  <Switch
                    checked={s.enabled}
                    aria-label={`${s.enabled ? "Disable" : "Enable"} ${s.name}`}
                    onCheckedChange={(checked) => void toggle(s, checked)}
                  />
                </div>
                <div className="mt-1 text-muted-foreground text-xs">
                  {(s.document_count + s.enrichment_count).toLocaleString()} records ·{" "}
                  {s.enrichment_count.toLocaleString()} scores · {s.chunk_count.toLocaleString()} searchable chunks
                </div>
                <div className="mt-3 flex items-center justify-between">
                  <span className="truncate pe-2 text-muted-foreground text-xs">
                    {s.schedule || (s.kind === "embedded" ? "Bundled taxonomy" : "Manual or full sync")}
                  </span>
                  {s.kind !== "embedded" && (
                    <Button size="sm" variant="outline" disabled={!s.enabled} onClick={() => void sync(s.name)}>
                      <RefreshCw className="me-1.5 size-3.5" />
                      Sync
                    </Button>
                  )}
                </div>
              </div>
            ))}
            {sources.length === 0 && (
              <p className="text-muted-foreground text-sm">Knowledge sources are initializing.</p>
            )}
          </CardContent>
        </Card>
      </div>
      {(selected || hasSearched || results.length > 0) && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">
              {selected ? selected.label : `Search results for “${searchQuery}”`}
            </CardTitle>
            {selected && (
              <CardDescription>
                {selected.kind}: {selected.key} · {selected.source}
              </CardDescription>
            )}
          </CardHeader>
          <CardContent className="space-y-3">
            {selected?.url && (
              <a
                className="inline-flex items-center gap-1 text-primary text-sm hover:underline"
                href={selected.url}
                target="_blank"
                rel="noreferrer"
              >
                Open source <ExternalLink className="size-3.5" />
              </a>
            )}
            {results.map((r) => (
              <div key={`${r.source}-${r.document_id}`} className="rounded-lg border p-3">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-medium">{r.title}</span>
                  <Badge variant="outline">{r.source}</Badge>
                  <Badge variant="secondary">{MATCH_LABELS[r.match]}</Badge>
                </div>
                <p className="mt-2 whitespace-pre-wrap text-muted-foreground text-sm">{r.snippet}</p>
                {r.url && (
                  <a
                    className="mt-2 inline-flex items-center gap-1 text-primary text-xs hover:underline"
                    href={r.url}
                    target="_blank"
                    rel="noreferrer"
                  >
                    Source <ExternalLink className="size-3" />
                  </a>
                )}
              </div>
            ))}
            {results.length === 0 && !selected && <p className="text-muted-foreground text-sm">No matches.</p>}
          </CardContent>
        </Card>
      )}
    </div>
  );
}
