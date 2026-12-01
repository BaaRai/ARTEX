"use client";

import * as React from "react";

import { ChevronRight, Filter, PanelRightOpen } from "lucide-react";

import { Button } from "@/components/ui/button";
import { SortableHead } from "@/components/ui/sortable-head";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { t } from "@/i18n";
import { formatDurationMs } from "@/lib/format";
import {
  type ComponentModel,
  egressRows,
  groupDestinations,
  lastActivityAt,
  sortTasks,
  TASK_SORT_FIELDS,
  type TaskModel,
  type TaskSortField,
  type TopologyModel,
} from "@/lib/sandbox-topology";
import { useStoredSortPreference } from "@/lib/sort-preference";
import { cn } from "@/lib/utils";

import {
  DestinationList,
  EgressSplit,
  HealthBadge,
  IdleCell,
  RelativeTime,
  ScopeChips,
  SplitBar,
  StatusDot,
  stateLabel,
  TaskStatusBadge,
  toneText,
  unitWords,
} from "./shared";
import type { Selection } from "./topology-graph";

const TOP_DESTINATIONS = 6;

/** "2/2 ready", or what the half that is not ready is doing. */
function podsSummary(task: TaskModel): { label: string; detail: string } {
  if (task.ghost) return { label: "–", detail: t("No pods while scaled to zero") };
  const parts = [task.worker, task.proxy];
  const ready = parts.filter((c) => c.ready).length;
  const label = t("{ready}/{count} ready", { ready, count: parts.length });
  const names = [t("Worker"), t("Egress proxy")];
  // A queued sandbox has no pods yet and that is expected: only say what a pod that exists is doing.
  const detail = parts
    .map((c, i) =>
      c.ready || (task.health === "queued" && c.tone === "missing") ? "" : `${names[i]}: ${stateLabel(c)}`,
    )
    .filter(Boolean)
    .join(" · ");
  return { label, detail };
}

/** The scope on one line: the first entries and how many more there are. */
function scopeText(task: TaskModel): string {
  const { scope } = task;
  if (scope.state === "empty") return t("empty: all egress is denied");
  if (scope.state === "unknown") return t("scope not reported");
  const shown = scope.chips.slice(0, 3).map((chip) => chip.value);
  const more = scope.total - shown.length;
  return more > 0 ? `${shown.join(", ")} ${t("+{count} more", { count: more })}` : shown.join(", ");
}

function TaskName({ task }: { task: TaskModel }) {
  return (
    <span className="flex min-w-0 items-baseline gap-1.5">
      <span className="shrink-0 font-medium tabular-nums">#{task.id}</span>
      {task.name && (
        <span className="min-w-0 truncate text-muted-foreground" title={task.name}>
          {task.name}
        </span>
      )}
    </span>
  );
}

function Pod({ title, c, ghost }: { title: string; c: ComponentModel; ghost: boolean }) {
  const facts: [string, React.ReactNode, boolean][] = [];
  if (c.tone !== "missing") {
    if (c.ageMs !== null) facts.push([t("Age"), formatDurationMs(c.ageMs), false]);
    if (c.node) facts.push([t("Node"), c.node, true]);
    if (c.ip) facts.push([t("IP"), c.ip, true]);
  }
  return (
    <div className="min-w-0">
      <div className="flex items-center gap-1.5">
        <StatusDot tone={c.tone} pulse={c.tone === "pending"} />
        <span className="font-medium">{title}</span>
        <span className={cn("truncate", toneText[c.tone])}>{stateLabel(c, ghost)}</span>
      </div>
      <div className="mt-0.5 truncate font-mono text-[11px] text-muted-foreground" title={c.name}>
        {c.name || "–"}
      </div>
      {facts.length > 0 && (
        <dl className="mt-1 flex flex-wrap gap-x-3 gap-y-0.5 text-muted-foreground">
          {facts.map(([label, value, mono]) => (
            <div key={label} className="flex items-baseline gap-1">
              <dt>{label}</dt>
              <dd className={cn("text-foreground", mono && "font-mono")}>{value}</dd>
            </div>
          ))}
        </dl>
      )}
    </div>
  );
}

function Block({ title, children, className }: { title: string; children: React.ReactNode; className?: string }) {
  return (
    <div className={cn("min-w-0", className)}>
      <h3 className="mb-1.5 font-medium text-[11px] text-muted-foreground uppercase tracking-wide">{title}</h3>
      {children}
    </div>
  );
}

/** What an expanded row (or a phone card) adds: pods, scope and isolation, busiest destinations. */
function TaskExpansion({
  task,
  docker,
  now,
  onOpen,
  onFilterEgress,
}: {
  task: TaskModel;
  docker: boolean;
  now: number;
  onOpen: (s: Selection) => void;
  onFilterEgress: (taskId: string) => void;
}) {
  const destinations = React.useMemo(() => groupDestinations(egressRows([task])), [task]);
  const top = destinations.slice(0, TOP_DESTINATIONS);
  return (
    <div className="grid min-w-0 gap-x-8 gap-y-4 whitespace-normal text-xs lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_minmax(0,1.3fr)]">
      <Block title={unitWords(docker).many}>
        <div className="space-y-3">
          <Pod title={t("Worker")} c={task.worker} ghost={task.ghost} />
          <Pod title={t("Egress proxy")} c={task.proxy} ghost={task.ghost} />
        </div>
      </Block>
      <Block title={t("Scope and isolation")}>
        <ScopeChips task={task} />
        {task.scope.stale && (
          <p className="mt-1.5 text-muted-foreground">
            {t("Last applied scope; no proxy is running to enforce it now.")}
          </p>
        )}
        <dl className="mt-2 space-y-0.5 text-muted-foreground">
          {task.proxyAddr && (
            <div className="flex items-baseline gap-1.5">
              <dt>{docker ? t("Proxy address") : t("Service address")}</dt>
              <dd className="font-mono text-foreground">{task.proxyAddr}</dd>
            </div>
          )}
          {task.policies.length > 0 && (
            <div className="flex items-baseline gap-1.5">
              <dt>{t("Network policies")}</dt>
              <dd className="text-foreground tabular-nums" title={task.policies.join(", ")}>
                {task.policies.length}
              </dd>
            </div>
          )}
          {task.network && (
            <div className="flex items-baseline gap-1.5">
              <dt>{t("Network")}</dt>
              <dd className="truncate font-mono text-foreground">{task.network}</dd>
            </div>
          )}
          {task.scaling.inFlight > 0 && (
            <div className="flex items-baseline gap-1.5">
              <dt>{task.scaling.state === "queued" ? t("Commands waiting") : t("Commands running")}</dt>
              <dd className="text-foreground tabular-nums">{task.scaling.inFlight}</dd>
            </div>
          )}
        </dl>
        {!task.tracked && <p className="mt-1 text-muted-foreground">{t("Not tracked by the runner")}</p>}
      </Block>
      <Block title={t("Recent destinations")}>
        {top.length === 0 ? (
          <p className="text-muted-foreground">
            {task.egress.available ? t("No connections recorded yet") : t("No egress log for this task yet")}
          </p>
        ) : (
          <DestinationList destinations={top} now={now} />
        )}
        <div className="mt-2 flex flex-wrap gap-2">
          {destinations.length > 0 && (
            <Button size="sm" variant="outline" className="h-7 px-2 text-xs" onClick={() => onFilterEgress(task.id)}>
              <Filter />
              {destinations.length > top.length
                ? t("All {count} destinations", { count: destinations.length })
                : t("Show in egress table")}
            </Button>
          )}
          <Button
            size="sm"
            variant="outline"
            className="h-7 px-2 text-xs"
            onClick={() => onOpen({ kind: "task", taskId: task.id })}
          >
            <PanelRightOpen />
            {t("Details")}
          </Button>
        </div>
      </Block>
    </div>
  );
}

interface Props {
  model: TopologyModel;
  elapsedMs: number;
  compact: boolean;
  onOpen: (s: Selection) => void;
  onFilterEgress: (taskId: string) => void;
}

function useExpanded() {
  const [expanded, setExpanded] = React.useState<ReadonlySet<string>>(() => new Set());
  const toggle = React.useCallback((id: string) => {
    setExpanded((prev) => {
      const next = new Set(prev);
      if (!next.delete(id)) next.add(id);
      return next;
    });
  }, []);
  return [expanded, toggle] as const;
}

/** A phone gets one card per task: the same facts, stacked. */
function TaskCards({ model, elapsedMs, onOpen, onFilterEgress }: Props) {
  const now = model.ref + elapsedMs;
  const [expanded, toggle] = useExpanded();
  return (
    <ul className="flex flex-col gap-2">
      {model.tasks.map((task) => {
        const open = expanded.has(task.id);
        const pods = podsSummary(task);
        const panel = `sandbox-task-${task.id}`;
        return (
          <li key={task.id} className="rounded-xl border bg-card text-xs">
            <button
              type="button"
              className="flex w-full cursor-pointer flex-col gap-2 rounded-xl p-3 text-left outline-none focus-visible:ring-2 focus-visible:ring-ring"
              aria-expanded={open}
              aria-controls={panel}
              onClick={() => toggle(task.id)}
            >
              <span className="flex w-full items-center gap-2">
                <ChevronRight
                  className={cn("size-4 shrink-0 text-muted-foreground transition-transform", open && "rotate-90")}
                  aria-hidden="true"
                />
                <span className="min-w-0 flex-1 text-sm">
                  <TaskName task={task} />
                </span>
                <HealthBadge health={task.health} />
              </span>
              <span className="grid w-full grid-cols-2 gap-x-4 gap-y-2 pl-6">
                {model.scaling.supported && (
                  <span className="min-w-0">
                    <span className="block text-muted-foreground">{t("Scales to zero in")}</span>
                    <IdleCell task={task} s={model.scaling} elapsedMs={elapsedMs} />
                  </span>
                )}
                <span className="min-w-0">
                  <span className="block text-muted-foreground">{t("Last activity")}</span>
                  <RelativeTime at={lastActivityAt(task, model.ref)} now={now} />
                </span>
                <span className="min-w-0">
                  <span className="block text-muted-foreground">{t("Egress")}</span>
                  <EgressSplit allow={task.egress.allow} deny={task.egress.deny} />
                </span>
                <span className="min-w-0">
                  <span className="block text-muted-foreground">{unitWords(model.docker).many}</span>
                  <span title={pods.detail}>{pods.label}</span>
                  {pods.detail && !task.ghost && <span className="block text-muted-foreground">{pods.detail}</span>}
                </span>
              </span>
            </button>
            {open && (
              <div id={panel} className="border-t p-3">
                <TaskExpansion
                  task={task}
                  docker={model.docker}
                  now={now}
                  onOpen={onOpen}
                  onFilterEgress={onFilterEgress}
                />
              </div>
            )}
          </li>
        );
      })}
    </ul>
  );
}

/** One row per task sandbox; a row expands to its pods, scope and busiest destinations. */
export function TaskTable(props: Props) {
  const { model, elapsedMs, compact, onOpen, onFilterEgress } = props;
  const [sort, setSort] = useStoredSortPreference<TaskSortField>(
    "artex.sandbox.task-sort",
    TASK_SORT_FIELDS,
    "task",
    "asc",
  );
  const [expanded, toggle] = useExpanded();
  // Countdowns move every second, but the order only follows the data: sorting on the
  // ticking clock would shuffle rows under the pointer.
  const tasks = React.useMemo(
    () => sortTasks(model.tasks, sort.field, sort.direction, model.ref),
    [model.tasks, model.ref, sort],
  );
  if (compact) return <TaskCards {...props} model={{ ...model, tasks }} />;
  const now = model.ref + elapsedMs;
  const onSort = (field: TaskSortField) =>
    setSort((prev) =>
      prev.field === field
        ? { field, direction: prev.direction === "asc" ? "desc" : "asc" }
        : { field, direction: field === "task" ? "asc" : "desc" },
    );
  const head = { activeField: sort.field, direction: sort.direction, onSort };
  // Only a backend that scales sandboxes down has a countdown to show.
  const scales = model.scaling.supported;
  return (
    <div className="@container overflow-hidden rounded-xl border bg-card">
      <Table className="text-xs">
        <caption className="sr-only">
          {t("Task sandboxes: state, scale-down, scope, pods, egress decisions and last activity")}
        </caption>
        <TableHeader>
          <TableRow className="hover:bg-transparent">
            <TableHead className="w-8 pl-3">
              <span className="sr-only">{t("Expand")}</span>
            </TableHead>
            <SortableHead field="task" label={t("Task")} {...head} />
            <SortableHead field="state" label={t("Sandbox")} {...head} />
            {scales && <SortableHead field="idle" label={t("To zero in")} {...head} />}
            <TableHead className="@7xl:table-cell hidden">{t("Allowed scope")}</TableHead>
            <TableHead className="@5xl:table-cell hidden">{unitWords(model.docker).many}</TableHead>
            <SortableHead field="allowed" label={t("Allowed")} align="right" {...head} />
            <SortableHead field="denied" label={t("Denied")} align="right" {...head} />
            <TableHead className="@4xl:table-cell hidden">
              <span className="sr-only">{t("Allowed against denied")}</span>
            </TableHead>
            <SortableHead field="activity" label={t("Last activity")} className="pr-4" {...head} />
          </TableRow>
        </TableHeader>
        <TableBody>
          {tasks.map((task) => {
            const open = expanded.has(task.id);
            const pods = podsSummary(task);
            const panel = `sandbox-task-${task.id}`;
            return (
              <React.Fragment key={task.id}>
                <TableRow
                  className={cn("cursor-pointer", open && "border-b-0 bg-muted/40")}
                  onClick={() => toggle(task.id)}
                >
                  <TableCell className="w-8 pl-3">
                    <button
                      type="button"
                      className="flex size-6 cursor-pointer items-center justify-center rounded text-muted-foreground outline-none hover:bg-accent focus-visible:ring-2 focus-visible:ring-ring"
                      aria-expanded={open}
                      aria-controls={panel}
                      aria-label={t("Task #{id}: show pods, scope and destinations", { id: task.id })}
                      onClick={(e) => {
                        e.stopPropagation();
                        toggle(task.id);
                      }}
                    >
                      <ChevronRight className={cn("size-4 transition-transform", open && "rotate-90")} />
                    </button>
                  </TableCell>
                  <TableCell className="w-full min-w-32 max-w-0">
                    <div className="flex min-w-0 items-center gap-2">
                      <TaskName task={task} />
                      {task.status && <TaskStatusBadge status={task.status} className="px-1.5 py-0" />}
                    </div>
                    {/* Without room for a scope column the scope rides under the name. */}
                    <div
                      className={cn(
                        "mt-0.5 @7xl:hidden truncate text-[11px] text-muted-foreground",
                        task.scope.state === "listed" && "font-mono",
                      )}
                    >
                      <span className="sr-only">{t("Allowed scope")}: </span>
                      {scopeText(task)}
                    </div>
                  </TableCell>
                  <TableCell>
                    <HealthBadge health={task.health} />
                  </TableCell>
                  {scales && (
                    <TableCell>
                      <IdleCell task={task} s={model.scaling} elapsedMs={elapsedMs} barClassName="@5xl:block hidden" />
                    </TableCell>
                  )}
                  <TableCell className="@7xl:table-cell hidden max-w-96">
                    <ScopeChips task={task} max={2} className="flex-nowrap overflow-hidden" />
                  </TableCell>
                  <TableCell className="@5xl:table-cell hidden">
                    <span title={pods.detail || undefined} className={cn(task.ghost && "text-muted-foreground")}>
                      {pods.label}
                    </span>
                    {pods.detail && !task.ghost && (
                      <span className="block max-w-36 truncate text-muted-foreground" title={pods.detail}>
                        {pods.detail}
                      </span>
                    )}
                  </TableCell>
                  <TableCell className="text-right tabular-nums">{task.egress.allow}</TableCell>
                  <TableCell className="text-right tabular-nums">{task.egress.deny}</TableCell>
                  <TableCell className="@4xl:table-cell hidden">
                    <div className="w-14">
                      <SplitBar allow={task.egress.allow} deny={task.egress.deny} />
                    </div>
                  </TableCell>
                  <TableCell className="pr-4">
                    <RelativeTime at={lastActivityAt(task, model.ref)} now={now} />
                  </TableCell>
                </TableRow>
                {open && (
                  <TableRow id={panel} className="bg-muted/40 hover:bg-muted/40">
                    <TableCell colSpan={scales ? 10 : 9} className="px-4 pt-1 pb-4 pl-11">
                      <TaskExpansion
                        task={task}
                        docker={model.docker}
                        now={now}
                        onOpen={onOpen}
                        onFilterEgress={onFilterEgress}
                      />
                    </TableCell>
                  </TableRow>
                )}
              </React.Fragment>
            );
          })}
        </TableBody>
      </Table>
    </div>
  );
}
