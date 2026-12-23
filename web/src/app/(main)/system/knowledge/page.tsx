"use client";

import * as React from "react";

import {
  Background,
  Controls,
  type Edge,
  Handle,
  MarkerType,
  type Node,
  type NodeChangeset,
  type NodeProps,
  Position,
  ReactFlow,
} from "@xyflow/react";
import { Database, ExternalLink, Network, RefreshCw, Search, Settings2 } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  api,
  type KnowledgeEmbeddingSettings,
  type KnowledgeGraph,
  type KnowledgeSearchResult,
  type KnowledgeSource,
} from "@/lib/api";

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
const GRAPH_LABEL_KEY = "artex-knowledge-graph-label-v2";
const SOURCE_FILTER_KEY = "artex-knowledge-source-filter";

function sourceStateLabel(kind: string): string {
  return kind === "embedded" ? "bundled" : "not imported";
}

function graphPosition(index: number) {
  const angle = index * 2.39996;
  const radius = 125 + 42 * Math.sqrt(index);
  return { x: 530 + Math.cos(angle) * radius, y: 390 + Math.sin(angle) * radius };
}

function canonicalKnowledgeNodeID(kind: string, key: string): string {
  const normalizedKind = kind.trim().toLowerCase();
  const normalizedKey = ["cve", "cwe", "ghsa", "attack"].includes(normalizedKind)
    ? key.trim().toUpperCase()
    : key.trim();
  return `${normalizedKind}:${normalizedKey}`;
}

function canonicalKnowledgeEndpoint(value: string): string {
  const separator = value.indexOf(":");
  return separator < 0 ? value : canonicalKnowledgeNodeID(value.slice(0, separator), value.slice(separator + 1));
}

function normalizeKnowledgeGraph(graph: KnowledgeGraph): KnowledgeGraph {
  const idMap = new Map<string, string>();
  const nodes = new Map<string, KnowledgeGraph["nodes"][number]>();
  for (const node of graph.nodes) {
    const kind = node.kind.trim().toLowerCase();
    const id = canonicalKnowledgeNodeID(kind, node.key);
    idMap.set(node.id, id);
    const normalized = { ...node, id, kind, key: id.slice(kind.length + 1) };
    const prior = nodes.get(id);
    nodes.set(
      id,
      prior
        ? { ...prior, ...normalized, label: normalized.label || prior.label, url: normalized.url || prior.url }
        : normalized,
    );
  }

  const edges = new Map<string, KnowledgeGraph["edges"][number]>();
  for (const edge of graph.edges) {
    const source = idMap.get(edge.source) ?? canonicalKnowledgeEndpoint(edge.source);
    const target = idMap.get(edge.target) ?? canonicalKnowledgeEndpoint(edge.target);
    const relation = edge.relation.trim().toLowerCase();
    const id = `${source}\u0000${relation}\u0000${target}`;
    edges.set(id, { id, source, target, relation });
  }
  return { nodes: [...nodes.values()], edges: [...edges.values()] };
}

function mergeKnowledgeGraphs(base: KnowledgeGraph, additions: KnowledgeGraph): KnowledgeGraph {
  const left = normalizeKnowledgeGraph(base);
  const right = normalizeKnowledgeGraph(additions);
  const nodes = new Map(left.nodes.map((node) => [node.id, node]));
  for (const node of right.nodes) {
    const prior = nodes.get(node.id);
    if (!prior || (!prior.label && node.label) || (!prior.url && node.url)) nodes.set(node.id, { ...prior, ...node });
  }
  const edges = new Map(left.edges.map((edge) => [edge.id, edge]));
  for (const edge of right.edges) edges.set(edge.id, edge);
  return { nodes: [...nodes.values()].slice(0, 400), edges: [...edges.values()].slice(0, 800) };
}

function mergeGraphExpansions(base: KnowledgeGraph, expansions: Map<string, KnowledgeGraph>, expanded: Set<string>) {
  let result = base;
  for (const id of expanded) {
    const addition = expansions.get(id);
    if (addition) result = mergeKnowledgeGraphs(result, addition);
  }
  return result;
}

function hierarchyGraphPositions(graph: KnowledgeGraph): Map<string, { x: number; y: number }> {
  const sorted = [...graph.nodes].sort((a, b) => a.key.localeCompare(b.key));
  return new Map(
    sorted.map((node, index) => {
      const angle = index * 2.39996;
      const radius = 36 + 13 * Math.sqrt(index);
      return [node.id, { x: 530 + Math.cos(angle) * radius, y: 390 + Math.sin(angle) * radius }];
    }),
  );
}

type KnowledgeFlowNode = Node<{ label: string; color: string }, "knowledge">;

function KnowledgeCircleNode({ data, selected }: NodeProps<KnowledgeFlowNode>) {
  return (
    <div
      className="fade-in zoom-in-95 relative size-4 animate-in rounded-full border-2 border-background shadow-sm transition-shadow duration-500 ease-out"
      style={{ background: data.color }}
    >
      <Handle type="target" position={Position.Top} className="!size-1 !border-0 !bg-transparent" />
      <Handle type="source" position={Position.Bottom} className="!size-1 !border-0 !bg-transparent" />
      <span
        className={`pointer-events-none absolute bottom-[calc(100%+5px)] left-1/2 w-max max-w-48 -translate-x-1/2 truncate rounded-sm bg-background/90 px-1 text-[10px] text-foreground leading-4 ${selected ? "font-semibold" : ""}`}
      >
        {data.label}
      </span>
      <span
        className={`pointer-events-none absolute -inset-1 rounded-full border border-primary transition-opacity duration-200 ease-out ${selected ? "opacity-100" : "opacity-0"}`}
      />
    </div>
  );
}

const KNOWLEDGE_NODE_TYPES = { knowledge: KnowledgeCircleNode };

export default function KnowledgePage() {
  const [sources, setSources] = React.useState<KnowledgeSource[]>([]);
  const [graph, setGraph] = React.useState<KnowledgeGraph>(EMPTY_GRAPH);
  const [graphExpansions, setGraphExpansions] = React.useState<Map<string, KnowledgeGraph>>(new Map());
  const [expandedNodeIDs, setExpandedNodeIDs] = React.useState<Set<string>>(new Set());
  const revealedByRef = React.useRef(new Map<string, string>());
  const [flowNodes, setFlowNodes] = React.useState<KnowledgeFlowNode[]>([]);
  const positionsRef = React.useRef(new Map<string, { x: number; y: number }>());
  const dragSampleRef = React.useRef<{ id: string; x: number; y: number } | null>(null);
  const driftRef = React.useRef(new Map<string, { x: number; y: number }>());
  const driftFrameRef = React.useRef<number | null>(null);
  const [query, setQuery] = React.useState("");
  const [searchQuery, setSearchQuery] = React.useState("");
  const [results, setResults] = React.useState<KnowledgeSearchResult[]>([]);
  const [hasSearched, setHasSearched] = React.useState(false);
  const searchOperation = React.useRef(0);
  const [busy, setBusy] = React.useState(false);
  const [tab, setTab] = React.useState("sources");
  const [selected, setSelected] = React.useState<KnowledgeGraph["nodes"][number] | null>(null);
  const [graphLimit, setGraphLimit] = React.useState(120);
  const [labelMode, setLabelMode] = React.useState<"name" | "key" | "both">("key");
  const [sourceFilter, setSourceFilter] = React.useState("all");
  const [embeddingSettings, setEmbeddingSettings] = React.useState<KnowledgeEmbeddingSettings | null>(null);
  const [embeddingSettingsError, setEmbeddingSettingsError] = React.useState("");
  const [embeddingURL, setEmbeddingURL] = React.useState("");
  const [embeddingModel, setEmbeddingModel] = React.useState("");
  const [embeddingAPIKey, setEmbeddingAPIKey] = React.useState("");
  const [clearEmbeddingAPIKey, setClearEmbeddingAPIKey] = React.useState(false);
  const [embeddingBusy, setEmbeddingBusy] = React.useState(false);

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
      const [sourcesResult, graphResult, embeddingResult] = await Promise.allSettled([
        api.knowledgeSources(),
        api.knowledgeGraph("", graphLimit, "cwe"),
        api.knowledgeEmbeddingSettings(),
      ]);
      if (sourcesResult.status === "rejected") throw sourcesResult.reason;
      if (graphResult.status === "rejected") throw graphResult.reason;
      const s = sourcesResult.value;
      const g = graphResult.value;
      setSources(s.sources ?? []);
      setGraph(normalizeKnowledgeGraph(g ?? EMPTY_GRAPH));
      setGraphExpansions(new Map());
      setExpandedNodeIDs(new Set());
      revealedByRef.current.clear();
      positionsRef.current.clear();
      if (embeddingResult.status === "fulfilled") {
        setEmbeddingSettings(embeddingResult.value);
        setEmbeddingSettingsError("");
        setEmbeddingURL(embeddingResult.value.url);
        setEmbeddingModel(embeddingResult.value.model);
      } else {
        setEmbeddingSettings(null);
        setEmbeddingSettingsError(
          "Embedding settings need the current ARTEX backend. Sources and graph remain available.",
        );
      }
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Could not load knowledge");
    } finally {
      setBusy(false);
    }
  }, [graphLimit]);

  React.useEffect(() => {
    void refresh();
  }, [refresh]);

  const refreshSources = React.useCallback(async () => {
    try {
      const result = await api.knowledgeSources();
      setSources(result.sources ?? []);
      if (!searchQuery.trim()) {
        const overview = await api.knowledgeGraph("", graphLimit, "cwe");
        setGraph(normalizeKnowledgeGraph(overview ?? EMPTY_GRAPH));
      }
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Could not refresh knowledge sources");
    }
  }, [graphLimit, searchQuery]);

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
    const timer = window.setInterval(() => void refreshSources(), 3000);
    return () => window.clearInterval(timer);
  }, [refreshSources, sources]);

  const graphView = React.useMemo(
    () => mergeGraphExpansions(graph, graphExpansions, expandedNodeIDs),
    [expandedNodeIDs, graph, graphExpansions],
  );
  const graphNodes = React.useMemo<KnowledgeFlowNode[]>(() => {
    const seededPositions = positionsRef.current;
    const layoutPositions = seededPositions.size
      ? new Map(graphView.nodes.map((node, i) => [node.id, seededPositions.get(node.id) ?? graphPosition(i)]))
      : hierarchyGraphPositions(graphView);
    return graphView.nodes.map((n, i) => {
      const position = layoutPositions.get(n.id) ?? graphPosition(i);
      const title = n.label || n.key;
      let label = `${title}\n${n.key}`;
      if (labelMode === "key") label = n.key;
      if (labelMode === "name") label = title;
      return {
        id: n.id,
        type: "knowledge",
        position,
        data: { label, color: COLORS[n.kind] || "#475569" },
        title: `${n.kind}: ${n.key}\n${n.label}`,
      };
    });
  }, [graphView, labelMode]);

  React.useEffect(() => {
    setFlowNodes(graphNodes);
  }, [graphNodes]);
  React.useEffect(() => {
    positionsRef.current = new Map(flowNodes.map((node) => [node.id, node.position]));
  }, [flowNodes]);
  const edges = React.useMemo<Edge[]>(() => {
    const nodesByID = new Map(graphView.nodes.map((node) => [node.id, node]));
    return graphView.edges
      .filter((edge) => {
        return nodesByID.get(edge.source)?.kind !== "cwe" || nodesByID.get(edge.target)?.kind !== "cwe";
      })
      .map((e) => ({
        id: e.id,
        source:
          nodesByID.get(e.target)?.kind === "cwe" && nodesByID.get(e.source)?.kind !== "cwe" ? e.target : e.source,
        target:
          nodesByID.get(e.target)?.kind === "cwe" && nodesByID.get(e.source)?.kind !== "cwe" ? e.source : e.target,
        type: "bezier",
        markerEnd: { type: MarkerType.ArrowClosed, color: "#7b8492" },
        style: { stroke: "#7b8492", strokeWidth: 1.2, opacity: 0.7 },
      }));
  }, [graphView.edges, graphView.nodes]);

  const onNodesChange = React.useCallback((changes: NodeChangeset) => {
    setFlowNodes((current) => changes.applyTo(current) as KnowledgeFlowNode[]);
  }, []);

  const onNodeDragStart = React.useCallback((_: MouseEvent | TouchEvent, node: KnowledgeFlowNode) => {
    if (driftFrameRef.current !== null) window.cancelAnimationFrame(driftFrameRef.current);
    driftFrameRef.current = null;
    driftRef.current.clear();
    dragSampleRef.current = { id: node.id, x: node.position.x, y: node.position.y };
  }, []);

  const onNodeDrag = React.useCallback((_: MouseEvent | TouchEvent, node: KnowledgeFlowNode) => {
    const last = dragSampleRef.current;
    dragSampleRef.current = { id: node.id, x: node.position.x, y: node.position.y };
    if (!last || last.id !== node.id || (last.x === node.position.x && last.y === node.position.y)) return;
    const dx = node.position.x - last.x;
    const dy = node.position.y - last.y;
    setFlowNodes((current) =>
      current.map((other) => {
        if (other.id === node.id) return other;
        const distance = Math.hypot(other.position.x - node.position.x, other.position.y - node.position.y);
        const falloff = Math.max(0, 1 - distance / 300);
        if (falloff < 0.03) return other;
        const push = { x: dx * 0.07 * falloff, y: dy * 0.07 * falloff };
        const prior = driftRef.current.get(other.id) ?? { x: 0, y: 0 };
        driftRef.current.set(other.id, { x: prior.x * 0.35 + push.x, y: prior.y * 0.35 + push.y });
        return { ...other, position: { x: other.position.x + push.x, y: other.position.y + push.y } };
      }),
    );
  }, []);

  const onNodeDragStop = React.useCallback(() => {
    dragSampleRef.current = null;
    if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
      driftRef.current.clear();
      return;
    }
    const drift = () => {
      const pushes = new Map<string, { x: number; y: number }>();
      for (const [id, velocity] of driftRef.current) {
        const x = velocity.x * 0.88;
        const y = velocity.y * 0.88;
        if (Math.hypot(x, y) < 0.08) {
          driftRef.current.delete(id);
          continue;
        }
        driftRef.current.set(id, { x, y });
        pushes.set(id, { x, y });
      }
      setFlowNodes((current) =>
        current.map((node) => {
          const velocity = pushes.get(node.id);
          if (!velocity) return node;
          const { x, y } = velocity;
          return { ...node, position: { x: node.position.x + x, y: node.position.y + y } };
        }),
      );
      if (driftRef.current.size > 0) driftFrameRef.current = window.requestAnimationFrame(drift);
      else driftFrameRef.current = null;
    };
    if (driftRef.current.size > 0) driftFrameRef.current = window.requestAnimationFrame(drift);
  }, []);

  React.useEffect(
    () => () => {
      if (driftFrameRef.current !== null) window.cancelAnimationFrame(driftFrameRef.current);
    },
    [],
  );

  let storageDescription = "PostgreSQL full-text and exact identifier search; no vectors are stored.";
  if (embeddingSettings?.enabled && embeddingSettings.vector_available) {
    storageDescription = `pgvector halfvec · ${embeddingSettings.dimensions} dimensions · combined with PostgreSQL full-text search`;
  } else if (embeddingSettings?.enabled) {
    storageDescription = "Embeddings are configured, but pgvector is unavailable. Full-text search is still active.";
  }

  async function selectGraphNode(id: string) {
    const node = graphView.nodes.find((item) => item.id === id);
    if (!node) return;
    setSelected(node);

    if (expandedNodeIDs.has(id)) {
      const collapsing = new Set([id]);
      let changed = true;
      while (changed) {
        changed = false;
        for (const expandedID of expandedNodeIDs) {
          let parent = revealedByRef.current.get(expandedID);
          while (parent) {
            if (collapsing.has(parent)) {
              if (!collapsing.has(expandedID)) {
                collapsing.add(expandedID);
                changed = true;
              }
              break;
            }
            parent = revealedByRef.current.get(parent);
          }
        }
      }
      setExpandedNodeIDs((current) => new Set([...current].filter((expandedID) => !collapsing.has(expandedID))));
      setGraphExpansions((current) => new Map([...current].filter(([expandedID]) => !collapsing.has(expandedID))));
      for (const [revealedID, parentID] of revealedByRef.current) {
        if (collapsing.has(parentID) || collapsing.has(revealedID)) revealedByRef.current.delete(revealedID);
      }
      return;
    }

    try {
      const focused = normalizeKnowledgeGraph(await api.knowledgeGraph(node.key, graphLimit));
      const existing = new Set(graphView.nodes.map((item) => item.id));
      const neighbors = new Set(
        focused.edges.flatMap((edge) => {
          if (edge.source === node.id) return [edge.target];
          if (edge.target === node.id) return [edge.source];
          return [];
        }),
      );
      const center =
        positionsRef.current.get(node.id) ??
        graphPosition(
          Math.max(
            0,
            graphView.nodes.findIndex((item) => item.id === node.id),
          ),
        );
      const unseenNeighbors = [...neighbors]
        .filter(
          (neighbor) => !existing.has(neighbor) && focused.nodes.find((item) => item.id === neighbor)?.kind !== "cwe",
        )
        .sort((a, b) => a.localeCompare(b));
      const outward = Math.atan2(center.y - 390, center.x - 530);
      for (const [index, neighbor] of unseenNeighbors.entries()) {
        let ring = 0;
        let slot = index;
        let ringCapacity = 7;
        while (slot >= ringCapacity) {
          slot -= ringCapacity;
          ring += 1;
          ringCapacity += 6;
        }
        const span = 1.8;
        const itemsInRing = Math.min(ringCapacity, unseenNeighbors.length - index + slot);
        const offset = itemsInRing > 1 ? -span / 2 + (span * slot) / (itemsInRing - 1) : 0;
        const angle = outward + offset;
        const radius = 70 + ring * 34;
        positionsRef.current.set(neighbor, {
          x: center.x + Math.cos(angle) * radius,
          y: center.y + Math.sin(angle) * radius,
        });
        if (!graph.nodes.some((baseNode) => baseNode.id === neighbor) && !revealedByRef.current.has(neighbor)) {
          revealedByRef.current.set(neighbor, id);
        }
      }
      setGraphExpansions((current) => new Map(current).set(id, focused));
      setExpandedNodeIDs((current) => new Set(current).add(id));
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
    setGraphExpansions(new Map());
    setExpandedNodeIDs(new Set());
    revealedByRef.current.clear();
    positionsRef.current.clear();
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
      if (operation === searchOperation.current) {
        setGraph(normalizeKnowledgeGraph(g));
        setGraphExpansions(new Map());
        setExpandedNodeIDs(new Set());
        revealedByRef.current.clear();
        positionsRef.current.clear();
      }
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

  async function testEmbedding() {
    setEmbeddingBusy(true);
    try {
      const result = await api.testKnowledgeEmbedding({
        url: embeddingURL.trim(),
        model: embeddingModel.trim(),
        ...(embeddingAPIKey ? { api_key: embeddingAPIKey } : {}),
      });
      toast.success(`Embedding endpoint works (${result.dimensions} dimensions)`);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Embedding endpoint test failed");
    } finally {
      setEmbeddingBusy(false);
    }
  }

  async function saveEmbeddingSettings() {
    setEmbeddingBusy(true);
    try {
      const next = await api.saveKnowledgeEmbeddingSettings({
        enabled: embeddingSettings?.enabled ?? false,
        url: embeddingURL.trim(),
        model: embeddingModel.trim(),
        ...(embeddingAPIKey ? { api_key: embeddingAPIKey } : {}),
        ...(clearEmbeddingAPIKey ? { clear_api_key: true } : {}),
      });
      setEmbeddingSettings(next);
      setEmbeddingURL(next.url);
      setEmbeddingModel(next.model);
      setEmbeddingAPIKey("");
      setClearEmbeddingAPIKey(false);
      toast.success("Embedding settings saved");
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Could not save embedding settings");
    } finally {
      setEmbeddingBusy(false);
    }
  }

  async function setEmbeddingEnabled(enabled: boolean) {
    setEmbeddingBusy(true);
    try {
      const next = await api.saveKnowledgeEmbeddingSettings({
        enabled,
        url: embeddingURL.trim(),
        model: embeddingModel.trim(),
        ...(embeddingAPIKey ? { api_key: embeddingAPIKey } : {}),
        ...(clearEmbeddingAPIKey ? { clear_api_key: true } : {}),
      });
      setEmbeddingSettings(next);
      setEmbeddingAPIKey("");
      setClearEmbeddingAPIKey(false);
      toast.success(enabled ? "Vector search enabled" : "Vector search disabled; full-text search remains active");
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Could not update embedding mode");
    } finally {
      setEmbeddingBusy(false);
    }
  }

  async function backfillEmbeddings() {
    setEmbeddingBusy(true);
    try {
      await api.backfillKnowledgeEmbeddings();
      toast.success("Vector backfill queued; progress is recorded in Logs");
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Could not queue vector backfill");
    } finally {
      setEmbeddingBusy(false);
    }
  }

  function saveGraphLimit(value: number) {
    setGraphLimit(value);
    window.localStorage.setItem(GRAPH_LIMIT_KEY, String(value));
    setSelected(null);
    collapseGraphExpansions();
  }

  function collapseGraphExpansions() {
    setGraphExpansions(new Map());
    setExpandedNodeIDs(new Set());
    revealedByRef.current.clear();
    positionsRef.current.clear();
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
        .filter((edge) => {
          if (edge.source !== selected.id && edge.target !== selected.id) return false;
          const source = graphView.nodes.find((node) => node.id === edge.source);
          const target = graphView.nodes.find((node) => node.id === edge.target);
          return source?.kind !== "cwe" || target?.kind !== "cwe";
        })
        .map((edge) => {
          const neighborID = edge.source === selected.id ? edge.target : edge.source;
          return { edge, neighbor: graphView.nodes.find((node) => node.id === neighborID) };
        })
    : [];

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-4 p-4 md:p-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="font-semibold text-xl tracking-tight">Knowledge</h1>
          <p className="mt-1 text-muted-foreground text-sm">
            Search and inspect attributed security references used by ARTEX agents.
          </p>
        </div>
        <Button size="sm" variant="outline" onClick={() => void refresh()} disabled={busy}>
          <RefreshCw className={`me-2 size-4 ${busy ? "animate-spin" : ""}`} />
          Refresh
        </Button>
      </div>

      <Tabs value={tab} onValueChange={setTab} className="flex min-h-0 flex-1 flex-col gap-4">
        <div className="overflow-x-auto overflow-y-hidden">
          <TabsList variant="default">
            <TabsTrigger value="sources">
              <Database className="size-3.5" /> Sources
            </TabsTrigger>
            <TabsTrigger value="graph">
              <Network className="size-3.5" /> Graph
            </TabsTrigger>
            <TabsTrigger value="settings">
              <Settings2 className="size-3.5" /> Settings
            </TabsTrigger>
          </TabsList>
        </div>

        <TabsContent value="sources" className="mt-0 space-y-4">
          <Card>
            <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-3 space-y-0">
              <div>
                <CardTitle className="text-base">Knowledge sources</CardTitle>
                <CardDescription>
                  Enabled sources refresh daily. The full sync queues large archives one at a time.
                </CardDescription>
              </div>
              <Button size="sm" onClick={() => void syncAll()} disabled={busy}>
                <RefreshCw className="me-2 size-4" /> Sync all sources
              </Button>
            </CardHeader>
            <CardContent className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
              {sources.map((source) => (
                <Card key={source.name} size="sm" className="gap-3 p-3">
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex min-w-0 items-center gap-2">
                      <Database className="size-4 shrink-0 text-muted-foreground" />
                      <span className="truncate font-medium">{source.name}</span>
                    </div>
                    <Badge variant={source.last_sync_state === "failed" ? "destructive" : "secondary"}>
                      {source.last_sync_state || (source.active_generation ? "ready" : sourceStateLabel(source.kind))}
                    </Badge>
                  </div>
                  <div className="text-muted-foreground text-xs">
                    {(source.document_count + source.enrichment_count).toLocaleString()} records ·{" "}
                    {source.enrichment_count.toLocaleString()} scores · {source.chunk_count.toLocaleString()} chunks
                  </div>
                  {source.last_sync_error && (
                    <p
                      className="line-clamp-3 rounded-md bg-destructive/10 p-2 text-destructive text-xs"
                      title={source.last_sync_error}
                    >
                      {source.last_sync_error}
                    </p>
                  )}
                  <div className="flex items-center justify-between gap-2">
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
                </Card>
              ))}
              {sources.length === 0 && (
                <p className="py-8 text-center text-muted-foreground text-sm">Knowledge sources are initializing.</p>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="graph" className="mt-0 space-y-4">
          <form onSubmit={(event) => void search(event)} className="flex flex-wrap gap-2">
            <div className="relative w-full max-w-2xl flex-1">
              <Search className="absolute start-3 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" />
              <Input
                value={query}
                onChange={(event) => setQuery(event.target.value)}
                placeholder="CVE-2021-44228, CWE-79, T1190, package or security question"
                className="ps-9"
              />
            </div>
            <Button type="submit" size="sm" disabled={busy}>
              Search
            </Button>
            {selected && (
              <Button
                type="button"
                size="sm"
                variant="outline"
                onClick={() => {
                  setSelected(null);
                  collapseGraphExpansions();
                }}
              >
                Clear focus
              </Button>
            )}
            {searchQuery && (
              <Button
                type="button"
                size="sm"
                variant="ghost"
                onClick={() => {
                  searchOperation.current++;
                  setQuery("");
                  setSearchQuery("");
                  setResults([]);
                  setHasSearched(false);
                  setSelected(null);
                  collapseGraphExpansions();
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
                  {graphView.nodes.length.toLocaleString()} nodes · {edges.length.toLocaleString()} relationships · CWE
                  nodes are parent anchors; click a node to reveal children outward
                </CardDescription>
              </CardHeader>
              <CardContent className="p-0">
                <div className="h-[min(68vh,650px)] min-h-[420px] bg-muted/20">
                  <ReactFlow
                    nodes={flowNodes}
                    edges={edges}
                    nodeTypes={KNOWLEDGE_NODE_TYPES}
                    onNodesChange={onNodesChange}
                    onNodeDragStart={onNodeDragStart}
                    onNodeDrag={onNodeDrag}
                    onNodeDragStop={onNodeDragStop}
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
                            className="flex w-full items-baseline gap-2 py-1 text-start text-xs hover:text-primary"
                            onClick={() => neighbor && void selectGraphNode(neighbor.id)}
                          >
                            <span className="truncate text-sm">{neighbor?.label || neighbor?.key || edge.target}</span>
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

        <TabsContent value="settings" className="mt-0 grid gap-4 lg:grid-cols-2">
          <Card>
            <CardHeader>
              <CardTitle className="text-base">Graph display</CardTitle>
              <CardDescription>These choices are saved in this browser.</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="grid gap-1.5">
                <Label>Nodes to request</Label>
                <Select value={String(graphLimit)} onValueChange={(value) => saveGraphLimit(Number(value))}>
                  <SelectTrigger className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {[80, 120, 200, 250].map((limit) => (
                      <SelectItem key={limit} value={String(limit)}>
                        {limit} nodes
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="grid gap-1.5">
                <Label>Node label</Label>
                <Select value={labelMode} onValueChange={(value) => saveLabelMode(value as "name" | "key" | "both")}>
                  <SelectTrigger className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="both">Name and ID</SelectItem>
                    <SelectItem value="name">Name</SelectItem>
                    <SelectItem value="key">ID</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardHeader>
              <CardTitle className="text-base">Search defaults</CardTitle>
              <CardDescription>Choose a source scope for searches from the Graph tab.</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="grid gap-1.5">
                <Label>Default source</Label>
                <Select value={sourceFilter} onValueChange={saveSourceFilter}>
                  <SelectTrigger className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">All sources</SelectItem>
                    {sources.map((source) => (
                      <SelectItem key={source.name} value={source.name}>
                        {source.name}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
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
          <Card className="lg:col-span-2">
            <CardHeader className="flex flex-row items-start justify-between gap-4">
              <div>
                <CardTitle className="text-base">Embedding and vector storage</CardTitle>
                <CardDescription>
                  Optional OpenAI compatible embeddings improve semantic matches. IDs, full text and graph search work
                  without an embedding service.
                </CardDescription>
                {embeddingSettingsError && <p className="mt-2 text-destructive text-xs">{embeddingSettingsError}</p>}
              </div>
              <Switch
                checked={embeddingSettings?.enabled ?? false}
                disabled={!embeddingSettings || embeddingBusy}
                aria-label="Enable vector search"
                onCheckedChange={(checked) => void setEmbeddingEnabled(checked)}
              />
            </CardHeader>
            <CardContent className="grid gap-4 lg:grid-cols-2">
              <div className="space-y-3">
                <div className="grid gap-1.5">
                  <Label htmlFor="knowledge-embedding-url">Embedding endpoint</Label>
                  <Input
                    id="knowledge-embedding-url"
                    value={embeddingURL}
                    onChange={(event) => setEmbeddingURL(event.target.value)}
                    placeholder="http://localhost:11434/v1"
                    autoComplete="url"
                  />
                </div>
                <div className="grid gap-1.5">
                  <Label htmlFor="knowledge-embedding-model">Model name</Label>
                  <Input
                    id="knowledge-embedding-model"
                    value={embeddingModel}
                    onChange={(event) => setEmbeddingModel(event.target.value)}
                    placeholder="nomic-embed-text"
                    autoComplete="off"
                  />
                </div>
                <div className="grid gap-1.5">
                  <Label htmlFor="knowledge-embedding-key">API key</Label>
                  <Input
                    id="knowledge-embedding-key"
                    type="password"
                    value={embeddingAPIKey}
                    onChange={(event) => setEmbeddingAPIKey(event.target.value)}
                    placeholder={embeddingSettings?.api_key_configured ? "Saved key; leave blank to keep" : "Optional"}
                    autoComplete="new-password"
                  />
                  {embeddingSettings?.api_key_configured && (
                    <label className="flex items-center gap-2 text-muted-foreground text-xs">
                      <input
                        type="checkbox"
                        checked={clearEmbeddingAPIKey}
                        onChange={(event) => setClearEmbeddingAPIKey(event.target.checked)}
                      />
                      Clear the saved API key when saving
                    </label>
                  )}
                </div>
                <div className="flex flex-wrap gap-2 pt-1">
                  <Button size="sm" variant="outline" onClick={() => void testEmbedding()} disabled={embeddingBusy}>
                    Test endpoint
                  </Button>
                  <Button size="sm" onClick={() => void saveEmbeddingSettings()} disabled={embeddingBusy}>
                    Save settings
                  </Button>
                </div>
              </div>
              <div className="space-y-3 rounded-lg border bg-muted/20 p-4 text-sm">
                <div>
                  <p className="font-medium">Storage mode</p>
                  <p className="mt-1 text-muted-foreground">{storageDescription}</p>
                </div>
                {embeddingSettings?.enabled && embeddingSettings.vector_available && (
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() => void backfillEmbeddings()}
                    disabled={embeddingBusy}
                  >
                    Backfill vectors for imported sources
                  </Button>
                )}
                <p className="text-muted-foreground text-xs">
                  The model must return {embeddingSettings?.dimensions ?? 384} values per text. Endpoint credentials are
                  stored encrypted by ARTEX and are never returned to the browser.
                </p>
              </div>
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  );
}
