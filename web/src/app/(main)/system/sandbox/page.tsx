"use client";

import * as React from "react";

import { Boxes, List, Network, Pause, Play, RefreshCw, Server, ShieldOff, TriangleAlert } from "lucide-react";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Empty, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Skeleton } from "@/components/ui/skeleton";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { formatShortDateTime } from "@/lib/format";
import { getLocalStorageValue, setLocalStorageValue } from "@/lib/local-storage.client";
import { setVisibleInterval } from "@/lib/polling";
import { buildTopology, type SandboxOverview, type Tone, type TopologyModel } from "@/lib/sandbox-topology";
import { cn } from "@/lib/utils";

import { DetailsSheet } from "./_components/details-sheet";
import { EgressTable } from "./_components/egress-table";
import { ScalingPanel } from "./_components/scaling-panel";
import { Segmented, StatusDot } from "./_components/shared";
import { SummaryStrip } from "./_components/summary-strip";
import { TaskTable } from "./_components/task-table";
import { GraphLegend, type Selection, TopologyGraph } from "./_components/topology-graph";

const POLL_MS = 3000;
const VIEW_KEY = "artex.sandbox.view";
type View = "graph" | "list";
// Below these content widths a table turns into cards, and the graph is too small to read.
const GRAPH_MIN_WIDTH = 720;
const TASK_TABLE_MIN_WIDTH = 820;
const EGRESS_TABLE_MIN_WIDTH = 620;

function conditionNotice(model: TopologyModel): { title: string; body: string } | null {
  switch (model.condition) {
    case "runner_down":
      return model.errorCode === "unauthorized"
        ? {
            title: t("The sandbox runner rejected the panel"),
            body: t(
              "artex-runner did not accept the panel's runner token. Tasks are refused until both use the same token.",
            ),
          }
        : {
            title: t("The sandbox runner is unreachable"),
            body: t(
              "The panel cannot reach artex-runner. Tasks are refused until it is back; nothing runs on the panel instead.",
            ),
          };
    case "backend_down":
      return {
        title: t("The runner cannot reach its container backend"),
        body: t(
          "artex-runner is up but its Docker or Kubernetes API is not answering, so it cannot start or inspect sandboxes.",
        ),
      };
    case "status_unsupported":
      return {
        title: t("This runner cannot list its sandboxes"),
        body: t("The running artex-runner has no status endpoint. Update it to see workers, proxies and egress here."),
      };
    case "status_error":
      return {
        title: t("Could not load the sandbox list from the runner"),
        body: t("The runner is healthy but its task list failed. This page retries automatically."),
      };
    default:
      return null;
  }
}

export default function SandboxPage() {
  const [data, setData] = React.useState<SandboxOverview | null>(null);
  const [error, setError] = React.useState<string | null>(null);
  const [loadedAt, setLoadedAt] = React.useState<number | null>(null);
  const [paused, setPaused] = React.useState(false);
  const [refreshing, setRefreshing] = React.useState(false);
  const seq = React.useRef(0);
  const [view, setViewState] = React.useState<View>("graph");
  // The egress table's task filter lives here: an expanded task row can set it.
  const [egressTask, setEgressTask] = React.useState("");
  const egressRef = React.useRef<HTMLDivElement>(null);
  React.useEffect(() => {
    if (getLocalStorageValue(VIEW_KEY) === "list") setViewState("list");
  }, []);
  const setView = React.useCallback((next: View) => {
    setViewState(next);
    setLocalStorageValue(VIEW_KEY, next);
  }, []);
  const filterEgressTo = React.useCallback((taskId: string) => {
    setEgressTask(taskId);
    egressRef.current?.scrollIntoView({ block: "start", behavior: "smooth" });
  }, []);
  const [selection, setSelection] = React.useState<Selection | null>(null);
  // What fits is decided by the room the page has, not by the window: the sidebar takes its share.
  const [width, setWidth] = React.useState<number | null>(null);
  const rootRef = React.useRef<HTMLDivElement>(null);
  React.useLayoutEffect(() => {
    const el = rootRef.current;
    if (!el) return;
    setWidth(el.clientWidth);
    if (typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(() => setWidth(el.clientWidth));
    observer.observe(el);
    return () => observer.disconnect();
  }, []);
  const fits = (min: number) => width === null || width >= min;
  const opener = React.useRef<HTMLElement | null>(null);
  const open = React.useCallback((s: Selection) => {
    opener.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    setSelection(s);
  }, []);
  // A one-second clock for the idle countdowns between polls.
  const [tick, setTick] = React.useState(() => Date.now());
  React.useEffect(() => {
    const id = window.setInterval(() => setTick(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, []);

  const load = React.useCallback(async () => {
    const mine = ++seq.current;
    try {
      const next = await api.sandboxOverview();
      if (mine !== seq.current) return;
      setData(next);
      setError(null);
      setLoadedAt(Date.now());
    } catch (e) {
      if (mine !== seq.current) return;
      setError(e instanceof Error ? e.message : String(e));
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  React.useEffect(() => {
    if (paused) return;
    return setVisibleInterval(load, POLL_MS);
  }, [paused, load]);

  async function refresh() {
    setRefreshing(true);
    try {
      await load();
    } finally {
      setRefreshing(false);
    }
  }

  const model = React.useMemo(() => (data ? buildTopology(data, loadedAt ?? Date.now()) : null), [data, loadedAt]);
  const live = !paused && !error;
  let feed: { tone: Tone; label: string } = { tone: "ok", label: t("Live") };
  if (error) feed = { tone: "error", label: t("Update failed") };
  else if (paused) feed = { tone: "missing", label: t("Paused") };
  const notice = model ? conditionNotice(model) : null;
  const showTopology = model && model.condition !== "off" && model.condition !== "unconfigured";
  // While paused the countdowns freeze with the data they belong to.
  const elapsedMs = loadedAt !== null && !paused ? Math.max(tick - loadedAt, 0) : 0;
  // The graph needs room to be read; a phone gets the stacked list.
  const graphFits = fits(GRAPH_MIN_WIDTH);
  const graph = view === "graph" && graphFits;

  return (
    <div ref={rootRef} className="flex min-w-0 flex-1 flex-col gap-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h1 className="font-semibold text-xl tracking-tight">{t("Sandbox")}</h1>
          <p className="text-muted-foreground text-sm">
            {t(
              "Live view of the per-task execution sandbox: runner, workers, egress proxies, scaling and egress decisions",
            )}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
          <span className="flex items-center gap-1.5 text-muted-foreground text-xs">
            <StatusDot tone={feed.tone} pulse={live} />
            {/* Only the state is announced: the timestamp changes on every poll. */}
            <span role="status">{feed.label}</span>
            {loadedAt !== null && <span>· {t("updated {time}", { time: formatShortDateTime(loadedAt) })}</span>}
          </span>
          <div className="flex items-center gap-2">
            <Button size="sm" variant="outline" className="h-8" onClick={() => setPaused((p) => !p)}>
              {paused ? <Play /> : <Pause />}
              {paused ? t("Resume") : t("Pause")}
            </Button>
            <Button size="sm" variant="outline" className="h-8" onClick={() => void refresh()} disabled={refreshing}>
              <RefreshCw className={cn(refreshing && "animate-spin")} />
              {t("Refresh")}
            </Button>
          </div>
        </div>
      </div>

      {error && (
        <Alert variant="destructive">
          <TriangleAlert />
          <AlertTitle>{t("Could not load the sandbox overview")}</AlertTitle>
          <AlertDescription>
            {error}
            {". "}
            {data ? t("Showing the last data received.") : t("This page retries automatically.")}
          </AlertDescription>
        </Alert>
      )}

      {!model && !error && (
        <div className="space-y-3" role="status" aria-label={t("Loading…")}>
          <Skeleton className="h-20 w-full max-w-xl" />
          <Skeleton className="h-64 w-full" />
        </div>
      )}

      {model && model.condition === "off" && (
        <Empty className="border">
          <EmptyHeader>
            <EmptyMedia variant="icon">
              <ShieldOff />
            </EmptyMedia>
            <EmptyTitle>{t("The sandbox is off")}</EmptyTitle>
            <EmptyDescription>
              {t(
                "ARTEX_SANDBOX=off: agent commands run on the panel host itself, so there is no per-task sandbox to show.",
              )}
            </EmptyDescription>
          </EmptyHeader>
        </Empty>
      )}

      {model && model.condition === "unconfigured" && (
        <Empty className="border">
          <EmptyHeader>
            <EmptyMedia variant="icon">
              <Server />
            </EmptyMedia>
            <EmptyTitle>{t("No sandbox runner is configured")}</EmptyTitle>
            <EmptyDescription>
              {t(
                "The sandbox is required but the panel has no runner client. Set ARTEX_RUNNER_URL and ARTEX_RUNNER_TOKEN.",
              )}
            </EmptyDescription>
          </EmptyHeader>
        </Empty>
      )}

      {notice && (
        <Alert variant={model?.condition === "status_unsupported" ? "default" : "destructive"}>
          <TriangleAlert />
          <AlertTitle>{notice.title}</AlertTitle>
          <AlertDescription>{notice.body}</AlertDescription>
        </Alert>
      )}

      {showTopology && model && (
        <div className="flex min-w-0 flex-col gap-6">
          <SummaryStrip model={model} onOpen={open} />

          {(graph || model.tasks.length > 0 || model.condition === "ok") && (
            <section aria-labelledby="sandbox-tasks" className="flex min-w-0 flex-col gap-3">
              <div className="flex flex-wrap items-end justify-between gap-2">
                <div className="min-w-0">
                  <h2 id="sandbox-tasks" className="font-semibold text-base">
                    {t("Task sandboxes")}
                  </h2>
                  <p className="text-muted-foreground text-xs">
                    {t(
                      "Each task runs its commands in its own worker, which reaches the network only through its own egress proxy.",
                    )}
                  </p>
                </div>
                {graphFits && (
                  <Segmented
                    legend={t("Topology view")}
                    value={view}
                    onChange={setView}
                    options={[
                      { id: "graph", label: t("Graph"), icon: Network },
                      { id: "list", label: t("List"), icon: List },
                    ]}
                  />
                )}
              </div>

              {graph && (
                <>
                  <TopologyGraph model={model} onOpen={open} />
                  <GraphLegend scaling={model.scaling.supported} />
                </>
              )}

              {model.tasks.length === 0 && model.condition === "ok" && (
                <Empty className="border">
                  <EmptyHeader>
                    <EmptyMedia variant="icon">
                      <Boxes />
                    </EmptyMedia>
                    <EmptyTitle>{t("No active sandboxes")}</EmptyTitle>
                    <EmptyDescription>
                      {t("A worker and an egress proxy appear here when a task runs its first command.")}
                    </EmptyDescription>
                  </EmptyHeader>
                </Empty>
              )}

              {!graph && model.tasks.length > 0 && (
                <TaskTable
                  model={model}
                  elapsedMs={elapsedMs}
                  compact={!fits(TASK_TABLE_MIN_WIDTH)}
                  onOpen={open}
                  onFilterEgress={filterEgressTo}
                />
              )}

              {model.tasksTruncated && (
                <p className="text-muted-foreground text-xs">{t("Only the first sandboxes are shown.")}</p>
              )}
            </section>
          )}

          {model.tasks.length > 0 && (
            <div ref={egressRef} className="min-w-0 scroll-mt-4">
              <EgressTable
                model={model}
                elapsedMs={elapsedMs}
                compact={!fits(EGRESS_TABLE_MIN_WIDTH)}
                taskId={model.tasks.some((task) => task.id === egressTask) ? egressTask : ""}
                onTaskId={setEgressTask}
              />
            </div>
          )}

          <ScalingPanel model={model} elapsedMs={elapsedMs} showStates={graph} onOpen={open} />
        </div>
      )}

      {model && (
        <DetailsSheet
          selection={selection}
          model={model}
          elapsedMs={elapsedMs}
          opener={opener}
          onClose={() => setSelection(null)}
        />
      )}
    </div>
  );
}
