"use client";

import * as React from "react";

import {
  Background,
  type Edge,
  Handle,
  MarkerType,
  type Node,
  type NodeProps,
  Panel,
  Position,
  ReactFlow,
  type ReactFlowInstance,
} from "@xyflow/react";
import {
  Ban,
  Check,
  Container,
  Globe,
  type LucideIcon,
  Maximize,
  MonitorCog,
  Server,
  ShieldCheck,
  ZoomIn,
  ZoomOut,
} from "lucide-react";

import "@xyflow/react/dist/style.css";

import { Button } from "@/components/ui/button";
import { t } from "@/i18n";
import {
  buildGraph,
  type GraphEdge,
  type GraphNode,
  type GraphNodeKind,
  type TaskModel,
  type Tone,
  type TopologyModel,
} from "@/lib/sandbox-topology";
import { cn } from "@/lib/utils";
import { usePreferencesStore } from "@/stores/preferences/preferences-provider";

import { HealthBadge, healthLabel, StatusDot, stateLabel, toneBorder, toneText, unitWords } from "./shared";

/** What a click on the graph opens in the details drawer. */
export interface Selection {
  kind: GraphNodeKind;
  taskId?: string;
}

type BoxData = {
  g: GraphNode;
  model: TopologyModel;
  task?: TaskModel;
  onOpen: (s: Selection) => void;
  /** Tells the graph which task the pointer or the keyboard focus is on; null when it leaves. */
  onFocusTask: (taskId: string | null) => void;
};
type BoxNode = Node<BoxData, "box" | "taskGroup">;

// Stroke colours per tone; the same four work on the light and the dark canvas.
const toneStroke: Record<Tone, string> = { ok: "#10b981", pending: "#f59e0b", error: "#ef4444", missing: "#9ca3af" };

const kindIcon: Record<GraphNodeKind, LucideIcon> = {
  panel: MonitorCog,
  runner: Server,
  task: Container,
  worker: Container,
  proxy: ShieldCheck,
  internet: Globe,
  blocked: Ban,
};

function kindTitle(kind: GraphNodeKind): string {
  switch (kind) {
    case "panel":
      return t("Panel");
    case "runner":
      return t("Runner");
    case "worker":
      return t("Worker");
    case "proxy":
      return t("Egress proxy");
    case "internet":
      return t("Internet");
    case "blocked":
      return t("Blocked");
    default:
      return t("Task");
  }
}

/** The two short lines under a node's title, and what a screen reader hears. */
function describe({ g, model, task }: BoxData): { line1: string; line2: string; mono: boolean } {
  switch (g.kind) {
    case "panel":
      return { line1: t("API, UI and database"), line2: t("No cluster credentials"), mono: false };
    case "runner":
      return {
        line1: [model.backend, model.namespace].filter(Boolean).join(" · ") || t("Sandbox runner"),
        // An unreachable runner reports nothing: say that, not "0 with pods".
        line2: model.runner.tone === "ok" ? unitWords(model.docker).withUnits(model.runner.workers) : t("Unavailable"),
        mono: false,
      };
    case "internet":
      return {
        line1: t("in scope only"),
        line2: known(model) ? t("{count} allowed", { count: model.totals.allow }) : t("not available"),
        mono: false,
      };
    case "blocked":
      return {
        line1: t("Refused by the proxy"),
        line2: t("{count} denied", { count: model.totals.deny }),
        mono: false,
      };
    default: {
      const c = g.kind === "proxy" ? task?.proxy : task?.worker;
      if (!c) return { line1: "", line2: "", mono: false };
      return { line1: c.name, line2: stateLabel(c, g.ghost), mono: true };
    }
  }
}

/** Without a task list from the runner the counts are unknown, not zero. */
function known(model: TopologyModel): boolean {
  return model.condition === "ok" || model.tasks.length > 0;
}

const hiddenHandle = "!size-1 !min-h-0 !min-w-0 !border-0 !bg-transparent";

function BoxNodeView({ data }: NodeProps<BoxNode>) {
  const { g, task, onOpen, onFocusTask } = data;
  const Icon = kindIcon[g.kind];
  const title = kindTitle(g.kind);
  const { line1, line2, mono } = describe(data);
  const label = [task ? t("Task #{id}", { id: task.id }) : "", title, line1, line2].filter(Boolean).join(", ");
  return (
    <>
      <Handle type="target" position={Position.Left} isConnectable={false} className={hiddenHandle} />
      <button
        type="button"
        onClick={() => onOpen({ kind: g.kind, taskId: g.taskId })}
        onFocus={() => onFocusTask(g.taskId ?? null)}
        onBlur={() => onFocusTask(null)}
        aria-label={t("{what}. Show details", { what: label })}
        className={cn(
          "nopan pointer-events-auto flex size-full cursor-pointer flex-col justify-center gap-0.5 rounded-lg border bg-card px-3 text-left shadow-xs outline-none transition-colors hover:bg-accent focus-visible:ring-2 focus-visible:ring-ring",
          toneBorder[g.tone],
          // A ghost recedes through its dashed outline and grey ink; fading it would cost legibility.
          g.ghost && "border-dashed text-muted-foreground shadow-none",
        )}
      >
        <span className="flex items-center gap-2">
          <Icon className={cn("size-4 shrink-0", toneText[g.tone])} />
          <span className="truncate font-medium text-sm">{title}</span>
          <span className="ml-auto">
            <StatusDot tone={g.tone} pulse={g.tone === "pending"} />
          </span>
        </span>
        <span className={cn("truncate text-[11px] text-muted-foreground", mono && "font-mono")}>{line1}</span>
        <span className={cn("truncate text-xs", g.kind === "blocked" ? toneText.error : toneText[g.tone])}>
          {line2}
        </span>
      </button>
      <Handle type="source" position={Position.Right} isConnectable={false} className={hiddenHandle} />
    </>
  );
}

function TaskGroupView({ data }: NodeProps<BoxNode>) {
  const { g, task, onOpen, onFocusTask } = data;
  if (!task) return null;
  const { allow, deny } = task.egress;
  const label = [
    `${t("Task #{id}", { id: task.id })} ${task.name}`.trim(),
    healthLabel(task.health),
    t("{count} allowed", { count: allow }),
    t("{count} denied", { count: deny }),
  ].join(", ");
  return (
    <div
      className={cn(
        "size-full rounded-xl border bg-muted/30",
        toneBorder[g.ghost ? "missing" : g.tone],
        g.ghost && "border-dashed",
      )}
    >
      <button
        type="button"
        onClick={() => onOpen({ kind: "task", taskId: task.id })}
        onFocus={() => onFocusTask(task.id)}
        onBlur={() => onFocusTask(null)}
        aria-label={t("{what}. Show details", { what: label })}
        className="nopan pointer-events-auto flex h-[34px] w-full cursor-pointer items-center gap-2 rounded-t-xl px-3.5 text-left outline-none hover:bg-accent/60 focus-visible:ring-2 focus-visible:ring-ring"
      >
        <span className="shrink-0 font-semibold text-xs">{t("Task #{id}", { id: task.id })}</span>
        {task.name && <span className="min-w-0 truncate text-muted-foreground text-xs">{task.name}</span>}
        <span className="ml-auto flex shrink-0 items-center gap-2 text-[11px] tabular-nums">
          {task.scaling.inFlight > 0 && (
            <span className="flex items-center gap-1">
              <StatusDot tone={task.scaling.state === "queued" ? "pending" : "ok"} pulse />
              {task.scaling.state === "queued"
                ? t("{count} waiting", { count: task.scaling.inFlight })
                : t("{count} running", { count: task.scaling.inFlight })}
            </span>
          )}
          {/* Per-task egress lives here: on the edges it piled up where they meet the sinks. */}
          {allow + deny > 0 && (
            <span className="flex items-center gap-1.5">
              <span className="flex items-center gap-0.5">
                <Check className={cn("size-3", toneText.ok)} />
                {allow}
              </span>
              <span className="flex items-center gap-0.5">
                <Ban className={cn("size-3", toneText.error)} />
                {deny}
              </span>
            </span>
          )}
          <HealthBadge health={task.health} className="h-4 px-1.5 text-[10px]" />
        </span>
      </button>
    </div>
  );
}

const nodeTypes = { box: BoxNodeView, taskGroup: TaskGroupView };

function edgeLabel(e: GraphEdge): string | undefined {
  if (e.kind === "denied") return t("{count} denied", { count: e.count });
  if (e.kind === "egress" && e.count > 0) return t("{count} allowed", { count: e.count });
  return undefined;
}

function toFlow(
  model: TopologyModel,
  onOpen: (s: Selection) => void,
  onFocusTask: (taskId: string | null) => void,
  focusTask: string | null,
): { nodes: BoxNode[]; edges: Edge[]; width: number; height: number } {
  const graph = buildGraph(model);
  const tasks = new Map(model.tasks.map((task) => [task.id, task]));
  const nodes: BoxNode[] = graph.nodes.map((g) => ({
    id: g.id,
    type: g.kind === "task" ? "taskGroup" : "box",
    position: { x: g.x, y: g.y },
    width: g.width,
    height: g.height,
    parentId: g.parent,
    extent: g.parent ? "parent" : undefined,
    draggable: false,
    selectable: false,
    focusable: false,
    // The buttons inside carry the names; "node" as a role description on a plain div is noise.
    domAttributes: { "aria-roledescription": undefined },
    data: { g, model, task: g.taskId ? tasks.get(g.taskId) : undefined, onOpen, onFocusTask },
  }));
  const edges: Edge[] = graph.edges.map((e) => {
    const stroke = toneStroke[e.tone];
    // Refused traffic is always dashed and red; a ghost's links are faint.
    const dashed = e.kind === "denied" || e.ghost || e.tone === "missing";
    // Edge counts show for one task at a time: with every label drawn they stack up at the sinks.
    const mine = focusTask !== null && e.taskId === focusTask;
    const dimmed = focusTask !== null && e.taskId !== undefined && !mine;
    let opacity = e.ghost ? 0.35 : 1;
    if (dimmed) opacity = 0.15;
    else if (mine) opacity = 1;
    return {
      id: e.id,
      source: e.source,
      target: e.target,
      animated: e.animated,
      focusable: false,
      selectable: false,
      // Links are drawing only: the nodes' names and the description say what connects to what.
      domAttributes: { "aria-hidden": true, "aria-label": undefined, "aria-roledescription": undefined },
      label: mine ? edgeLabel(e) : undefined,
      labelStyle: { fontSize: 11, fontWeight: 500, fill: "var(--foreground)" },
      labelBgStyle: { fill: "var(--background)", stroke: "var(--border)" },
      labelBgPadding: [6, 3],
      labelBgBorderRadius: 6,
      zIndex: mine ? 10 : 0,
      style: {
        stroke,
        strokeWidth: e.animated || mine ? 2 : 1.5,
        strokeDasharray: dashed && !e.animated ? "5 4" : undefined,
        opacity,
      },
      markerEnd: { type: MarkerType.ArrowClosed, color: stroke, width: 16, height: 16 },
    };
  });
  return { nodes, edges, width: graph.width, height: graph.height };
}

const FIT = { padding: 0.08, maxZoom: 1 } as const;

/** The graph in words, for a reader who cannot see it. */
function describeGraph(model: TopologyModel): string {
  const runner = model.runner.tone === "ok" ? t("Healthy") : t("Unavailable");
  const head = t("The panel drives the sandbox runner ({state}), which runs {count} task sandboxes.", {
    state: runner,
    count: model.tasks.length,
  });
  const tasks = model.tasks.map((task) =>
    t("Task #{id} {name}: {state}, {allow} allowed and {deny} denied connections.", {
      id: task.id,
      name: task.name,
      state: healthLabel(task.health),
      allow: task.egress.allow,
      deny: task.egress.deny,
    }),
  );
  return [
    head,
    ...tasks,
    t("Each sandbox is a worker that reaches the Internet only through its egress proxy."),
    t("The List view shows the same data as tables."),
  ].join(" ");
}

/**
 * The live topology as a pannable, zoomable graph. Every node is a button that
 * opens the details drawer; the list view carries the same data as plain HTML.
 */
export function TopologyGraph({ model, onOpen }: { model: TopologyModel; onOpen: (s: Selection) => void }) {
  const resolvedTheme = usePreferencesStore((s) => s.resolvedThemeMode);
  const [hoverTask, setHoverTask] = React.useState<string | null>(null);
  const [focusTask, setFocusTask] = React.useState<string | null>(null);
  const active = focusTask ?? hoverTask;
  const { nodes, edges, width, height } = React.useMemo(
    () => toFlow(model, onOpen, setFocusTask, active),
    [model, onOpen, active],
  );
  const descriptionId = React.useId();
  // The container takes its height from its width, so it settles after the first fit and changes
  // with the window: fit again on every resize, until the user has panned or zoomed themselves.
  const sectionRef = React.useRef<HTMLElement>(null);
  const flowRef = React.useRef<ReactFlowInstance<BoxNode> | null>(null);
  const moved = React.useRef(false);
  React.useEffect(() => {
    const el = sectionRef.current;
    if (!el || typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(() => {
      if (!moved.current) void flowRef.current?.fitView(FIT);
    });
    observer.observe(el);
    return () => observer.disconnect();
  }, []);
  const zoom = (closer: boolean) => {
    // A chosen zoom is the user's: stop refitting over it.
    moved.current = true;
    void (closer ? flowRef.current?.zoomIn({ duration: 150 }) : flowRef.current?.zoomOut({ duration: 150 }));
  };
  const refit = () => {
    moved.current = false;
    void flowRef.current?.fitView({ ...FIT, duration: 150 });
  };
  // Refit only when the set of nodes changes, so a poll never resets the user's pan and zoom.
  const shape = nodes.map((n) => n.id).join(",");
  return (
    <section
      ref={sectionRef}
      aria-label={t("Sandbox topology graph")}
      aria-describedby={descriptionId}
      className="rounded-xl border bg-card/40 [&_.react-flow__attribution]:hidden motion-reduce:[&_.react-flow__edge.animated_path]:[animation:none]"
      // As wide as the column and as tall as the graph needs at that width.
      // Past the cap the graph shrinks to fit; the zoom controls and dragging take it from there.
      style={{ aspectRatio: `${width + 96} / ${height + 72}`, minHeight: 260, maxHeight: 1100 }}
    >
      <p id={descriptionId} className="sr-only">
        {describeGraph(model)}
      </p>
      <ReactFlow
        key={shape}
        nodes={nodes}
        edges={edges}
        nodeTypes={nodeTypes}
        colorMode={resolvedTheme === "dark" ? "dark" : "light"}
        fitView
        fitViewOptions={FIT}
        onInit={(instance) => {
          flowRef.current = instance;
          moved.current = false;
        }}
        onMoveStart={(event) => {
          // Only a gesture carries an event; a programmatic fit does not.
          if (event) moved.current = true;
        }}
        minZoom={0.25}
        maxZoom={1.75}
        nodesDraggable={false}
        nodesConnectable={false}
        nodesFocusable={false}
        edgesFocusable={false}
        elementsSelectable={false}
        zoomOnScroll={false}
        zoomOnDoubleClick={false}
        preventScrolling={false}
        proOptions={{ hideAttribution: true }}
        // The canvas rounds its own corners: clipping it from the outside leaves unpainted pixels in dark mode.
        className="rounded-xl"
        style={{ background: "transparent" }}
        onNodeMouseEnter={(_, node) => setHoverTask(node.data.g.taskId ?? null)}
        onNodeMouseLeave={() => setHoverTask(null)}
      >
        <Background gap={20} size={1} />
        {/* Our own controls: the library's are labelled in English and are not a named group. */}
        <Panel position="bottom-right">
          <fieldset className="flex flex-col rounded-md border bg-card shadow-xs">
            <legend className="sr-only">{t("Graph controls")}</legend>
            {(
              [
                [t("Zoom in"), ZoomIn, () => zoom(true)],
                [t("Zoom out"), ZoomOut, () => zoom(false)],
                [t("Fit the graph to the view"), Maximize, refit],
              ] as const
            ).map(([label, Icon, run]) => (
              <Button
                key={label}
                size="icon"
                variant="ghost"
                className="nopan size-8 rounded-none first:rounded-t-md last:rounded-b-md"
                aria-label={label}
                title={label}
                onClick={run}
              >
                <Icon />
              </Button>
            ))}
          </fieldset>
        </Panel>
      </ReactFlow>
    </section>
  );
}

export function GraphLegend({ scaling = true }: { scaling?: boolean }) {
  const item = (swatch: React.ReactNode, label: string) => (
    <span className="flex items-center gap-1.5">
      {swatch}
      {label}
    </span>
  );
  const line = (color: string, dashed = false) => (
    <svg width="22" height="6" aria-hidden="true">
      <line x1="0" y1="3" x2="22" y2="3" stroke={color} strokeWidth="2" strokeDasharray={dashed ? "5 4" : undefined} />
    </svg>
  );
  return (
    <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-muted-foreground text-xs">
      {item(line(toneStroke.ok), t("healthy link"))}
      {item(line(toneStroke.pending), t("starting"))}
      {item(line(toneStroke.error, true), t("denied egress"))}
      {scaling && item(line(toneStroke.missing, true), t("scaled to zero"))}
      <span>{t("Moving dashes: a command is running or traffic just passed.")}</span>
      <span>{t("Point at a task, or focus it, to see its counts on the links.")}</span>
    </div>
  );
}
