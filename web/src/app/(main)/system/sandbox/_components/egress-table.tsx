"use client";

import * as React from "react";

import { ChevronRight, Search, X } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { SortableHead } from "@/components/ui/sortable-head";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { t } from "@/i18n";
import { formatShortDateTime } from "@/lib/format";
import {
  DESTINATION_SORT_FIELDS,
  type DecisionFilter,
  type DestinationModel,
  type DestinationSortField,
  destinationTotals,
  egressRows,
  filterEgress,
  groupDestinations,
  sortDestinations,
  type TopologyModel,
} from "@/lib/sandbox-topology";
import { useStoredSortPreference } from "@/lib/sort-preference";
import { cn } from "@/lib/utils";

import { bytesLabel, CountBar, DecisionMark, RelativeTime, Segmented } from "./shared";

const PAGE = 15;
const MAX_CONNECTIONS = 12;
const ALL_TASKS = "__all__";

function Destination({ d }: { d: DestinationModel }) {
  return (
    <span className="block min-w-0 truncate font-mono" title={`${d.host}:${d.port}`}>
      {d.host}
      <span className="text-muted-foreground">:{d.port}</span>
    </span>
  );
}

function Tasks({ d, names }: { d: DestinationModel; names: Map<string, string> }) {
  const title = d.taskIds.map((id) => `#${id} ${names.get(id) ?? ""}`.trim()).join(", ");
  const shown = d.taskIds.slice(0, 3);
  return (
    <span className="tabular-nums" title={title}>
      {shown.map((id) => `#${id}`).join(" ")}
      {d.taskIds.length > shown.length && (
        <span className="text-muted-foreground"> +{d.taskIds.length - shown.length}</span>
      )}
    </span>
  );
}

/** The individual decisions behind one destination row. */
function Connections({ d, names }: { d: DestinationModel; names: Map<string, string> }) {
  const shown = d.entries.slice(0, MAX_CONNECTIONS);
  return (
    <div className="whitespace-normal text-xs">
      <ul className="grid gap-x-8 gap-y-1 font-mono text-[11px] sm:grid-cols-2 2xl:grid-cols-3">
        {shown.map((e) => (
          <li key={e.key} className="flex min-w-0 items-baseline gap-2">
            <time dateTime={e.ts} className="shrink-0 tabular-nums">
              {formatShortDateTime(e.ts)}
            </time>
            <span className="shrink-0 text-muted-foreground" title={names.get(e.taskId) || undefined}>
              #{e.taskId}
            </span>
            <span className="min-w-0 truncate text-muted-foreground">
              {[e.resolvedIp, e.protocol, e.bytes > 0 ? bytesLabel(e.bytes) : ""].filter(Boolean).join(" · ")}
            </span>
          </li>
        ))}
      </ul>
      {d.entries.length > shown.length && (
        <p className="mt-1.5 text-muted-foreground">
          {t("and {count} earlier connections", { count: d.entries.length - shown.length })}
        </p>
      )}
    </div>
  );
}

/**
 * Egress decisions of every sandbox, folded into one row per destination and outcome,
 * with filters for the outcome, the task and free text.
 */
export function EgressTable({
  model,
  elapsedMs,
  compact,
  taskId,
  onTaskId,
}: {
  model: TopologyModel;
  elapsedMs: number;
  compact: boolean;
  /** The task filter lives with the page: a task row can set it. Empty for every task. */
  taskId: string;
  onTaskId: (taskId: string) => void;
}) {
  const [decision, setDecision] = React.useState<DecisionFilter>("all");
  const [query, setQuery] = React.useState("");
  const [limit, setLimit] = React.useState(PAGE);
  const [expanded, setExpanded] = React.useState<ReadonlySet<string>>(() => new Set());
  const [sort, setSort] = useStoredSortPreference<DestinationSortField>(
    "artex.sandbox.egress-sort",
    DESTINATION_SORT_FIELDS,
    "last",
    "desc",
  );
  const now = model.ref + elapsedMs;
  const names = React.useMemo(() => new Map(model.tasks.map((task) => [task.id, task.name])), [model.tasks]);
  const rows = React.useMemo(() => egressRows(model.tasks), [model.tasks]);
  // The outcome counts ignore the outcome filter itself, so each button says what it would show.
  const scoped = React.useMemo(() => groupDestinations(filterEgress(rows, { taskId, query })), [rows, taskId, query]);
  const counts = React.useMemo(
    () => ({
      all: scoped.length,
      allow: scoped.filter((d) => d.allowed).length,
      deny: scoped.filter((d) => !d.allowed).length,
    }),
    [scoped],
  );
  const list = React.useMemo(() => {
    const filtered = decision === "all" ? scoped : scoped.filter((d) => d.allowed === (decision === "allow"));
    return sortDestinations(filtered, sort.field, sort.direction);
  }, [scoped, decision, sort]);
  const totals = React.useMemo(() => destinationTotals(list), [list]);
  const shown = list.slice(0, limit);
  const filtered = decision !== "all" || taskId !== "" || query.trim() !== "";
  const tailed = model.tasks.some(
    (task) => task.egress.truncated || task.egress.entries.length < task.egress.allow + task.egress.deny,
  );

  const onSort = (field: DestinationSortField) =>
    setSort((prev) =>
      prev.field === field
        ? { field, direction: prev.direction === "asc" ? "desc" : "asc" }
        : { field, direction: field === "destination" || field === "decision" ? "asc" : "desc" },
    );
  const toggle = (key: string) =>
    setExpanded((prev) => {
      const next = new Set(prev);
      if (!next.delete(key)) next.add(key);
      return next;
    });
  const reset = () => {
    setDecision("all");
    setQuery("");
    onTaskId("");
  };
  const head = { activeField: sort.field, direction: sort.direction, onSort };

  const emptyMessage =
    rows.length === 0
      ? t("No connections recorded yet. Decisions appear here when a sandbox reaches for the network.")
      : t("No destination matches these filters.");

  return (
    <section aria-labelledby="sandbox-egress" className="flex min-w-0 flex-col gap-3">
      <div>
        <h2 id="sandbox-egress" className="font-semibold text-base">
          {t("Egress")}
        </h2>
        <p className="text-muted-foreground text-xs">
          {t("Where sandboxes tried to connect, one row per destination and outcome.")}
          {tailed &&
            ` ${t("Rows cover the most recent decisions of each task; the totals above cover its whole log.")}`}
        </p>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <div className="relative min-w-40 max-w-sm flex-1">
          <Search className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
          <Input
            type="search"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setLimit(PAGE);
            }}
            placeholder={t("Search host, port, address…")}
            aria-label={t("Search destinations")}
            className="h-8 pl-8"
          />
        </div>
        <Segmented
          legend={t("Outcome")}
          value={decision}
          onChange={(v) => {
            setDecision(v);
            setLimit(PAGE);
          }}
          options={[
            { id: "all", label: t("All"), count: counts.all },
            { id: "allow", label: t("Allowed"), count: counts.allow },
            { id: "deny", label: t("Denied"), count: counts.deny },
          ]}
        />
        <Select
          value={taskId || ALL_TASKS}
          onValueChange={(v) => {
            onTaskId(v === ALL_TASKS ? "" : v);
            setLimit(PAGE);
          }}
        >
          <SelectTrigger className="max-w-56" aria-label={t("Task")}>
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value={ALL_TASKS}>{t("All tasks")}</SelectItem>
            {model.tasks.map((task) => (
              <SelectItem key={task.id} value={task.id}>
                #{task.id} {task.name}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        {filtered && (
          <Button size="sm" variant="ghost" className="h-8 px-2 text-xs" onClick={reset}>
            <X />
            {t("Clear filters")}
          </Button>
        )}
        <span className="ml-auto text-muted-foreground text-xs tabular-nums">
          {/* The result count is announced when a filter changes it; the connection count moves with every poll. */}
          <span role="status">{t("{count} destinations", { count: totals.destinations })}</span>
          {" · "}
          {t("{count} connections", { count: totals.allow + totals.deny })}
        </span>
      </div>

      {list.length === 0 && (
        <div className="rounded-xl border border-dashed px-4 py-8 text-center text-muted-foreground text-sm">
          <p>{emptyMessage}</p>
          {rows.length > 0 && (
            <Button size="sm" variant="outline" className="mt-3 h-7 text-xs" onClick={reset}>
              {t("Clear filters")}
            </Button>
          )}
        </div>
      )}
      {list.length > 0 && compact && (
        <ul className="divide-y overflow-hidden rounded-xl border bg-card text-xs">
          {shown.map((d) => (
            <li key={d.key} className="flex flex-col gap-1 px-3 py-2">
              <div className="flex items-center gap-2">
                <DecisionMark allowed={d.allowed} label={false} />
                <span className="min-w-0 flex-1">
                  <Destination d={d} />
                </span>
                <span className="shrink-0 font-medium tabular-nums">×{d.count}</span>
              </div>
              <div className="flex flex-wrap items-center gap-x-2 pl-5 text-muted-foreground">
                <Tasks d={d} names={names} />
                {d.bytes > 0 && <span className="tabular-nums">{bytesLabel(d.bytes)}</span>}
                {d.protocols.length > 0 && <span>{d.protocols.join(", ")}</span>}
                <RelativeTime at={d.lastAt} now={now} className="ml-auto" />
              </div>
            </li>
          ))}
        </ul>
      )}
      {list.length > 0 && !compact && (
        <div className="@container overflow-hidden rounded-xl border bg-card">
          <Table className="text-xs">
            <caption className="sr-only">
              {t("Egress destinations with their outcome, connection count and last use")}
            </caption>
            <TableHeader>
              <TableRow className="hover:bg-transparent">
                <TableHead className="w-8 pl-3">
                  <span className="sr-only">{t("Expand")}</span>
                </TableHead>
                <SortableHead field="decision" label={t("Outcome")} {...head} />
                <SortableHead field="destination" label={t("Destination")} {...head} />
                <TableHead>{t("Tasks")}</TableHead>
                <SortableHead field="count" label={t("Connections")} {...head} />
                <SortableHead field="bytes" label={t("Data")} align="right" {...head} />
                <TableHead className="@4xl:table-cell hidden">{t("Protocol")}</TableHead>
                <TableHead className="@5xl:table-cell hidden">{t("Resolved address")}</TableHead>
                <SortableHead field="last" label={t("Last seen")} className="pr-4" {...head} />
              </TableRow>
            </TableHeader>
            <TableBody>
              {shown.map((d) => {
                const open = expanded.has(d.key);
                const panel = `sandbox-destination-${d.key.replace(/[^a-z0-9]+/gi, "-")}`;
                return (
                  <React.Fragment key={d.key}>
                    <TableRow
                      className={cn("cursor-pointer", open && "border-b-0 bg-muted/40")}
                      onClick={() => toggle(d.key)}
                    >
                      <TableCell className="w-8 pl-3">
                        <button
                          type="button"
                          className="flex size-6 cursor-pointer items-center justify-center rounded text-muted-foreground outline-none hover:bg-accent focus-visible:ring-2 focus-visible:ring-ring"
                          aria-expanded={open}
                          aria-controls={panel}
                          aria-label={t("{what}: show connections", { what: `${d.host}:${d.port}` })}
                          onClick={(e) => {
                            e.stopPropagation();
                            toggle(d.key);
                          }}
                        >
                          <ChevronRight className={cn("size-4 transition-transform", open && "rotate-90")} />
                        </button>
                      </TableCell>
                      <TableCell>
                        <DecisionMark allowed={d.allowed} />
                      </TableCell>
                      <TableCell className="w-full max-w-0">
                        <Destination d={d} />
                      </TableCell>
                      <TableCell>
                        <Tasks d={d} names={names} />
                      </TableCell>
                      <TableCell>
                        <CountBar count={d.count} max={totals.maxCount} allowed={d.allowed} />
                      </TableCell>
                      <TableCell className={cn("text-right tabular-nums", d.bytes === 0 && "text-muted-foreground")}>
                        {bytesLabel(d.bytes)}
                      </TableCell>
                      <TableCell className="@4xl:table-cell hidden text-muted-foreground">
                        {d.protocols.join(", ") || "–"}
                      </TableCell>
                      <TableCell className="@5xl:table-cell hidden font-mono text-muted-foreground">
                        {d.resolvedIps[0] ?? "–"}
                        {d.resolvedIps.length > 1 && ` +${d.resolvedIps.length - 1}`}
                      </TableCell>
                      <TableCell className="pr-4">
                        <RelativeTime at={d.lastAt} now={now} />
                      </TableCell>
                    </TableRow>
                    {open && (
                      <TableRow id={panel} className="bg-muted/40 hover:bg-muted/40">
                        <TableCell colSpan={9} className="px-4 pt-0 pb-3 pl-11">
                          <Connections d={d} names={names} />
                        </TableCell>
                      </TableRow>
                    )}
                  </React.Fragment>
                );
              })}
            </TableBody>
          </Table>
        </div>
      )}
      {list.length > shown.length && (
        <div>
          <Button size="sm" variant="outline" className="h-7 text-xs" onClick={() => setLimit(list.length)}>
            {t("Show all {count} destinations", { count: list.length })}
          </Button>
        </div>
      )}
    </section>
  );
}
