"use client";

import * as React from "react";

import { Background, Controls, type Edge, type Node, type NodeChangeset, ReactFlow } from "@xyflow/react";
import { Database, ExternalLink, FileText, Network, RefreshCw, Search, Settings2 } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api, type KnowledgeGraph, type KnowledgeSearchResult, type KnowledgeSource } from "@/lib/api";
import type { LogLine } from "@/lib/types";

import "@xyflow/react/dist/style.css";

const EMPTY_GRAPH: KnowledgeGraph = { nodes: [], edges: [] };
const COLORS: Record<string, string> = {
  cve: "#c2410c",
  cwe: "#6d28d9",
  attack: "#b91c1c",
  wstg: "#1d4ed8",
  product: "#0f766e",
  package: "#047857",
};
const MATCH_LABELS: Record<KnowledgeSearchResult["match"], string> = {
  exact_id: "Exact ID",
  vector: "Vector neighbor",
  hilbert: "Hilbert profile",
  hyperbolic: "CWE hierarchy",
  full_text: "Full text",
  hybrid: "Hybrid",
};
const GRAPH_LIMIT_KEY = "artex-knowledge-graph-limit";
const GRAPH_LABEL_KEY = "artex-knowledge-graph-label";
const SOURCE_FILTER_KEY = "artex-knowledge-source-filter";

function sourceStateLabel(kind: string): string {
  return kind === "embedded" ? "bundled" : "not imported";
}

function graphPosition(index: number) {
  const angle = index * 2.39996;
  const radius = 55 + 26 * Math.sqrt(index);
  return { x: 530 + Math.cos(angle) * radius, y: 390 + Math.sin(angle) * radius };
}

function logLevelClass(level: LogLine["level"]): string {
  if (level === "error") return "text-destructive";
  if (level === "warn") return "text-amber-600";
  return "text-muted-foreground";
}

export default function KnowledgePage() {
  const [sources, setSources] = React.useState<KnowledgeSource[]>([]);
  const [graph, setGraph] = React.useState<KnowledgeGraph>(EMPTY_GRAPH);
  const [focusedGraph, setFocusedGraph] = React.useState<KnowledgeGraph | null>(null);
  const [positions, setPositions] = React.useState<Record<string, { x: number; y: number }>>({});
  const [query, setQuery] = React.useState("");
  const [searchQuery, setSearchQuery] = React.useState("");
  const [results, setResults] = React.useState<KnowledgeSearchResult[]>([]);
  const [hasSearched, setHasSearched] = React.useState(false);
  const searchOperation = React.useRef(0);
  const [busy, setBusy] = React.useState(false);
  const [tab, setTab] = React.useState("sources");
  const [selected, setSelected] = React.useState<KnowledgeGraph["nodes"][number] | null>(null);
  const [graphLimit, setGraphLimit] = React.useState(120);
  const [labelMode, setLabelMode] = React.useState<"name" | "key" | "both">("both");
  const [sourceFilter, setSourceFilter] = React.useState("all");
  const [knowledgeLogs, setKnowledgeLogs] = React.useState<LogLine[]>([]);
  const logsCursor = React.useRef(0);

  React.useEffect(() => {
    const savedLimit = Number(window.localStorage.getItem(GRAPH_LIMIT_KEY));
    if ([80, 120, 200, 250].includes(savedLimit)) setGraphLimit(savedLimit);
    const savedLabel = window.localStorage.getItem(GRAPH_LABEL_KEY);
    if (savedLabel === "name" || savedLabel === "key" || savedLabel === "both") setLabelMode(savedLabel);
    const savedSource = window.localStorage.getItem(SOURCE_FILTER_KEY);
    if (savedSource) setSourceFilter(savedSource);
  }, []);

  const refresh = React.useCallback(async () => {
    setBusy(true);
    try {
      const [s, g] = await Promise.all([api.knowledgeSources(), api.knowledgeGraph("", graphLimit)]);
      setSources(s.sources ?? []);
      setGraph(g ?? EMPTY_GRAPH);
      setFocusedGraph(null);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Could not load knowledge");
    } finally {
      setBusy(false);
    }
  }, [graphLimit]);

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

  const graphView = focusedGraph ?? graph;
  const nodes = React.useMemo<Node[]>(
    () =>
      graphView.nodes.map((n, i) => {
        const title = n.label || n.key;
        let label = `${title}\n${n.key}`;
        if (labelMode === "key") label = n.key;
        if (labelMode === "name") label = title;
        const selectedNode = selected?.id === n.id;
        return {
          id: n.id,
          position: positions[n.id] ?? graphPosition(i),
          data: { label },
          style: {
            width: 230,
            minHeight: 62,
            padding: "9px 12px",
            borderRadius: 14,
            background: COLORS[n.kind] || "#475569",
            border: selectedNode ? "3px solid #f59e0b" : "2px solid rgba(255,255,255,.9)",
            color: "#fff",
            fontSize: 12,
            fontWeight: 600,
            lineHeight: 1.35,
            textAlign: "center",
            whiteSpace: "pre-wrap",
            boxShadow: "0 4px 14px rgba(15,23,42,.2)",
            cursor: "grab",
          },
          title: `${n.kind}: ${n.key}\n${n.label}`,
        };
      }),
    [graphView.nodes, labelMode, positions, selected?.id],
  );
  const edges = React.useMemo<Edge[]>(
    () =>
      graphView.edges.map((e) => ({
        id: e.id,
        source: e.source,
        target: e.target,
        label: e.relation,
        style: { stroke: "#64748b", strokeWidth: 1.5 },
        labelStyle: { fill: "#334155", fontSize: 10, fontWeight: 600 },
        labelBgStyle: { fill: "#f8fafc", fillOpacity: 0.9 },
      })),
    [graphView.edges],
  );

  const onNodesChange = React.useCallback((changes: NodeChangeset) => {
    setPositions((current) => {
      let next = current;
      for (const change of changes) {
        if (change.type !== "position" || !change.position) continue;
        if (next === current) next = { ...current };
        next[change.id] = change.position;
      }
      return next;
    });
  }, []);

  async function selectGraphNode(id: string) {
    const node = graphView.nodes.find((item) => item.id === id);
    if (!node) return;
    setSelected(node);
    try {
      const focused = await api.knowledgeGraph(node.key, graphLimit);
      setFocusedGraph(focused);
      setPositions({});
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Could not load node relationships");
    }
  }

  async function search(event: React.FormEvent) {
    event.preventDefault();
    const q = query.trim();
    const operation = ++searchOperation.current;
    setSearchQuery(q);
    setSelected(null);
    setFocusedGraph(null);
    setResults([]);
    setHasSearched(false);
    if (!q) {
      await refresh();
      return;
    }
    setBusy(true);
    try {
      const r = await api.knowledgeSearch(q, sourceFilter === "all" ? "" : sourceFilter);
      if (operation !== searchOperation.current) return;
      setResults(r.results ?? []);
      setHasSearched(true);
      const g = await api.knowledgeGraph(q, graphLimit);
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
      window.setTimeout(() => void refresh(), 1500);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Could not start sync");
    }
  }

  async function syncAll() {
    try {
      const result = await api.knowledgeSyncAll();
      toast.success(`Queued all ${result.sources} downloadable knowledge sources`);
      window.setTimeout(() => void refresh(), 1000);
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

  const refreshKnowledgeLogs = React.useCallback(async () => {
    try {
      const response = await api.knowledgeLogs(logsCursor.current);
      logsCursor.current = response.cursor;
      const matching = (response.items ?? []).filter((line) => line.tag.toLowerCase() === "knowledge");
      if (matching.length) {
        setKnowledgeLogs((current) => [...current, ...matching].slice(-500));
      }
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Could not load Knowledge logs");
    }
  }, []);

  React.useEffect(() => {
    if (tab !== "logs") return;
    logsCursor.current = 0;
    setKnowledgeLogs([]);
    void refreshKnowledgeLogs();
    const timer = window.setInterval(() => void refreshKnowledgeLogs(), 2000);
    return () => window.clearInterval(timer);
  }, [refreshKnowledgeLogs, tab]);

  function saveGraphLimit(value: number) {
    setGraphLimit(value);
    window.localStorage.setItem(GRAPH_LIMIT_KEY, String(value));
    setSelected(null);
    setFocusedGraph(null);
    setPositions({});
  }

  function saveLabelMode(value: "name" | "key" | "both") {
    setLabelMode(value);
    window.localStorage.setItem(GRAPH_LABEL_KEY, value);
  }

  function saveSourceFilter(value: string) {
    setSourceFilter(value);
    window.localStorage.setItem(SOURCE_FILTER_KEY, value);
  }

  const selectedRelationships = selected
    ? graphView.edges
        .filter((edge) => edge.source === selected.id || edge.target === selected.id)
        .map((edge) => {
          const neighborID = edge.source === selected.id ? edge.target : edge.source;
          return { edge, neighbor: graphView.nodes.find((node) => node.id === neighborID) };
        })
    : [];

  return (
    <div className="space-y-5 p-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="font-semibold text-2xl">Knowledge</h1>
          <p className="mt-1 text-muted-foreground text-sm">
            Search and inspect attributed security references used by ARTEX agents.
          </p>
        </div>
        <Button variant="outline" onClick={() => void refresh()} disabled={busy}>
          <RefreshCw className={`me-2 size-4 ${busy ? "animate-spin" : ""}`} />
          Refresh
        </Button>
      </div>

      <Tabs value={tab} onValueChange={setTab}>
        <TabsList className="w-full justify-start sm:w-auto">
          <TabsTrigger value="sources">
            <Database className="size-4" /> Sources
          </TabsTrigger>
          <TabsTrigger value="graph">
            <Network className="size-4" /> Graph
          </TabsTrigger>
          <TabsTrigger value="settings">
            <Settings2 className="size-4" /> Settings
          </TabsTrigger>
          <TabsTrigger value="logs">
            <FileText className="size-4" /> Logs
          </TabsTrigger>
        </TabsList>

        <TabsContent value="sources" className="mt-4 space-y-4">
          <Card>
            <CardHeader className="flex flex-row items-center justify-between gap-4">
              <div>
                <CardTitle className="text-base">Knowledge sources</CardTitle>
                <CardDescription>
                  Enabled sources refresh daily. The full sync queues large archives one at a time.
                </CardDescription>
              </div>
              <Button onClick={() => void syncAll()} disabled={busy}>
                <RefreshCw className="me-2 size-4" /> Sync all sources
              </Button>
            </CardHeader>
            <CardContent className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
              {sources.map((source) => (
                <div key={source.name} className="rounded-lg border p-3">
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex min-w-0 items-center gap-2">
                      <Database className="size-4 shrink-0 text-muted-foreground" />
                      <span className="truncate font-medium">{source.name}</span>
                    </div>
                    <Badge variant={source.last_sync_state === "failed" ? "destructive" : "secondary"}>
                      {source.last_sync_state || (source.active_generation ? "ready" : sourceStateLabel(source.kind))}
                    </Badge>
                  </div>
                  <div className="mt-2 text-muted-foreground text-xs">
                    {(source.document_count + source.enrichment_count).toLocaleString()} records ·{" "}
                    {source.enrichment_count.toLocaleString()} scores · {source.chunk_count.toLocaleString()} chunks
                  </div>
                  <div className="mt-3 flex items-center justify-between gap-2">
                    <span className="truncate text-muted-foreground text-xs">
                      {source.schedule || (source.kind === "embedded" ? "Bundled taxonomy" : "Full corpus")}
                    </span>
                    <div className="flex items-center gap-2">
                      {source.kind !== "embedded" && (
                        <Button
                          size="sm"
                          variant="outline"
                          disabled={!source.enabled}
                          onClick={() => void sync(source.name)}
                        >
                          <RefreshCw className="me-1.5 size-3.5" /> Sync
                        </Button>
                      )}
                      <Switch
                        checked={source.enabled}
                        aria-label={`${source.enabled ? "Disable" : "Enable"} ${source.name}`}
                        onCheckedChange={(checked) => void toggle(source, checked)}
                      />
                    </div>
                  </div>
                </div>
              ))}
              {sources.length === 0 && (
                <p className="text-muted-foreground text-sm">Knowledge sources are initializing.</p>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="graph" className="mt-4 space-y-4">
          <form onSubmit={(event) => void search(event)} className="flex flex-wrap gap-2">
            <div className="relative min-w-64 max-w-2xl flex-1">
              <Search className="absolute start-3 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" />
              <Input
                value={query}
                onChange={(event) => setQuery(event.target.value)}
                placeholder="CVE-2021-44228, CWE-79, T1190, package or security question"
                className="ps-9"
              />
            </div>
            <Button type="submit" disabled={busy}>
              Search
            </Button>
            {selected && (
              <Button
                type="button"
                variant="outline"
                onClick={() => {
                  setSelected(null);
                  setFocusedGraph(null);
                  setPositions({});
                }}
              >
                Clear focus
              </Button>
            )}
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
                  setSelected(null);
                  setFocusedGraph(null);
                  void refresh();
                }}
              >
                Clear search
              </Button>
            )}
          </form>

          <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_320px]">
            <Card className="overflow-hidden">
              <CardHeader className="pb-2">
                <CardTitle className="text-base">Knowledge graph</CardTitle>
                <CardDescription>
                  {graphView.nodes.length.toLocaleString()} nodes · {graphView.edges.length.toLocaleString()}{" "}
                  relationships · drag a node, then click it to inspect its neighbors
                </CardDescription>
              </CardHeader>
              <CardContent className="p-0">
                <div className="h-[650px] bg-muted/20">
                  <ReactFlow
                    nodes={nodes}
                    edges={edges}
                    onNodesChange={onNodesChange}
                    onNodeClick={(_, node) => void selectGraphNode(node.id)}
                    fitView
                    minZoom={0.06}
                    maxZoom={2.2}
                    nodesDraggable
                    nodesConnectable={false}
                    elementsSelectable
                  >
                    <Background gap={24} size={1} color="#94a3b8" />
                    <Controls />
                  </ReactFlow>
                </div>
              </CardContent>
            </Card>

            <div className="space-y-4">
              {selected ? (
                <Card>
                  <CardHeader>
                    <CardTitle className="text-base">{selected.label || selected.key}</CardTitle>
                    <CardDescription>
                      {selected.kind} · <span className="font-mono">{selected.key}</span> · {selected.source}
                    </CardDescription>
                  </CardHeader>
                  <CardContent className="space-y-3">
                    {selected.url && (
                      <a
                        className="inline-flex items-center gap-1 text-primary text-sm hover:underline"
                        href={selected.url}
                        target="_blank"
                        rel="noreferrer"
                      >
                        Open source <ExternalLink className="size-3.5" />
                      </a>
                    )}
                    <div className="space-y-2">
                      <p className="font-medium text-sm">Connected relationships</p>
                      {selectedRelationships.length ? (
                        selectedRelationships.map(({ edge, neighbor }) => (
                          <button
                            key={edge.id}
                            type="button"
                            className="block w-full rounded-md border p-2 text-start hover:bg-muted/50"
                            onClick={() => neighbor && void selectGraphNode(neighbor.id)}
                          >
                            <span className="block font-semibold text-primary text-xs">{edge.relation}</span>
                            <span className="block truncate text-sm">
                              {neighbor?.label || neighbor?.key || edge.target}
                            </span>
                          </button>
                        ))
                      ) : (
                        <p className="text-muted-foreground text-sm">No stored relationship edges for this node yet.</p>
                      )}
                    </div>
                  </CardContent>
                </Card>
              ) : (
                <Card>
                  <CardHeader>
                    <CardTitle className="text-base">Explore the graph</CardTitle>
                    <CardDescription>
                      Click a labeled node to load its connected records and relationship types.
                    </CardDescription>
                  </CardHeader>
                </Card>
              )}

              {(hasSearched || results.length > 0) && (
                <Card>
                  <CardHeader>
                    <CardTitle className="text-base">Search results for “{searchQuery}”</CardTitle>
                  </CardHeader>
                  <CardContent className="max-h-[450px] space-y-3 overflow-y-auto">
                    {results.length ? (
                      results.map((result) => (
                        <div key={`${result.source}-${result.document_id}`} className="rounded-lg border p-3">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="font-medium text-sm">{result.title}</span>
                            <Badge variant="outline">{result.source}</Badge>
                            <Badge variant="secondary">{MATCH_LABELS[result.match]}</Badge>
                          </div>
                          <p className="mt-2 whitespace-pre-wrap text-muted-foreground text-xs">{result.snippet}</p>
                          {result.url && (
                            <a
                              className="mt-2 inline-flex items-center gap-1 text-primary text-xs hover:underline"
                              href={result.url}
                              target="_blank"
                              rel="noreferrer"
                            >
                              Source <ExternalLink className="size-3" />
                            </a>
                          )}
                        </div>
                      ))
                    ) : (
                      <p className="text-muted-foreground text-sm">No matches.</p>
                    )}
                  </CardContent>
                </Card>
              )}
            </div>
          </div>
        </TabsContent>

        <TabsContent value="settings" className="mt-4 grid gap-4 lg:grid-cols-2">
          <Card>
            <CardHeader>
              <CardTitle className="text-base">Graph display</CardTitle>
              <CardDescription>These choices are saved in this browser.</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <label className="flex flex-col gap-1.5 text-sm">
                <span>Nodes to request</span>
                <select
                  className="h-9 rounded-md border bg-background px-3"
                  value={graphLimit}
                  onChange={(event) => saveGraphLimit(Number(event.target.value))}
                >
                  {[80, 120, 200, 250].map((limit) => (
                    <option key={limit} value={limit}>
                      {limit} nodes
                    </option>
                  ))}
                </select>
              </label>
              <label className="flex flex-col gap-1.5 text-sm">
                <span>Node label</span>
                <select
                  className="h-9 rounded-md border bg-background px-3"
                  value={labelMode}
                  onChange={(event) => saveLabelMode(event.target.value as "name" | "key" | "both")}
                >
                  <option value="both">Name and ID</option>
                  <option value="name">Name</option>
                  <option value="key">ID</option>
                </select>
              </label>
            </CardContent>
          </Card>
          <Card>
            <CardHeader>
              <CardTitle className="text-base">Search defaults</CardTitle>
              <CardDescription>Choose a source scope for searches from the Graph tab.</CardDescription>
            </CardHeader>
            <CardContent>
              <label className="flex flex-col gap-1.5 text-sm">
                <span>Default source</span>
                <select
                  className="h-9 rounded-md border bg-background px-3"
                  value={sourceFilter}
                  onChange={(event) => saveSourceFilter(event.target.value)}
                >
                  <option value="all">All sources</option>
                  {sources.map((source) => (
                    <option key={source.name} value={source.name}>
                      {source.name}
                    </option>
                  ))}
                </select>
              </label>
            </CardContent>
          </Card>
          <Card>
            <CardHeader>
              <CardTitle className="text-base">Sync behavior</CardTitle>
            </CardHeader>
            <CardContent className="space-y-2 text-muted-foreground text-sm">
              <p>
                Enabled sources sync at startup and refresh daily. Use the Sources tab to enable or disable a source and
                to queue a full sync.
              </p>
              <p>
                Large archives are processed one source at a time. Stored exploit and template records are provenance
                only and are never executed.
              </p>
            </CardContent>
          </Card>
          <Card>
            <CardHeader>
              <CardTitle className="text-base">Embeddings</CardTitle>
            </CardHeader>
            <CardContent className="space-y-2 text-muted-foreground text-sm">
              <p>
                Embeddings are optional. Without a local embedding endpoint, exact IDs, full text and structural
                knowledge lookups remain available.
              </p>
              <p>
                Configure an OpenAI-compatible endpoint with <code>ARTEX_KNOWLEDGE_EMBEDDING_URL</code> and{" "}
                <code>ARTEX_KNOWLEDGE_EMBEDDING_MODEL</code>.
              </p>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="logs" className="mt-4">
          <Card>
            <CardHeader className="flex flex-row items-center justify-between gap-4">
              <div>
                <CardTitle className="text-base">Knowledge logs</CardTitle>
                <CardDescription>Live source sync starts, retries, completions and failures.</CardDescription>
              </div>
              <Button size="sm" variant="outline" onClick={() => void refreshKnowledgeLogs()}>
                <RefreshCw className="me-2 size-3.5" /> Refresh logs
              </Button>
            </CardHeader>
            <CardContent className="max-h-[680px] space-y-1 overflow-y-auto rounded-md bg-muted/30 p-3 font-mono text-xs">
              {knowledgeLogs.length ? (
                knowledgeLogs.map((line) => (
                  <div
                    key={line.seq}
                    className="grid grid-cols-[150px_48px_1fr] gap-2 border-border/50 border-b py-1 last:border-0"
                  >
                    <span className="text-muted-foreground">{new Date(line.ts).toLocaleString()}</span>
                    <span className={logLevelClass(line.level)}>{line.level}</span>
                    <span className="break-words">{line.text}</span>
                  </div>
                ))
              ) : (
                <p className="py-8 text-center text-muted-foreground">Waiting for Knowledge log entries.</p>
              )}
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  );
}
