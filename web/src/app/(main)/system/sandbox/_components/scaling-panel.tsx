"use client";

import * as React from "react";

import {
  ArrowDownToLine,
  ArrowUpFromLine,
  CircleAlert,
  Gauge,
  Hourglass,
  Info,
  Loader,
  Moon,
  Timer,
} from "lucide-react";

import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { t } from "@/i18n";
import { formatDurationMs, formatShortDateTime } from "@/lib/format";
import { type CapacityLevel, type ScalingModel, sparkline, type TopologyModel } from "@/lib/sandbox-topology";
import { cn } from "@/lib/utils";

import { formatMs, HealthBadge, IdleCell, RelativeTime, reasonLabel } from "./shared";
import type { Selection } from "./topology-graph";

function Card({ title, icon: Icon, children, className }: React.ComponentProps<"section"> & { icon: typeof Gauge }) {
  return (
    <section className={cn("min-w-0 rounded-xl border bg-card p-4", className)}>
      <h3 className="mb-3 flex items-center gap-2 font-medium text-sm">
        <Icon className="size-4 text-muted-foreground" />
        {title}
      </h3>
      {children}
    </section>
  );
}

// The fill carries severity; the track is a lighter step of the same hue.
const meterFill: Record<CapacityLevel, string> = {
  ok: "bg-sky-600 dark:bg-sky-500",
  high: "bg-amber-500",
  full: "bg-red-500",
};
const meterTrack: Record<CapacityLevel, string> = {
  ok: "bg-sky-500/15",
  high: "bg-amber-500/20",
  full: "bg-red-500/20",
};

function levelNote(s: ScalingModel): string {
  if (s.capacity.max === null) return t("No cap: every task that runs a command gets pods.");
  if (s.queued > 0) return t("Full and every sandbox is busy: new commands wait for a free slot.");
  if (s.capacity.level === "full")
    return t("Full: the next task takes the slot of the least recently used idle sandbox.");
  if (s.capacity.level === "high") return t("Close to the cap.");
  return t("Room for more sandboxes.");
}

function Count({ icon: Icon, value, label }: { icon: typeof Gauge; value: number; label: string }) {
  return (
    <div className="flex items-center gap-1.5 text-xs">
      <Icon className="size-3.5 text-muted-foreground" />
      <span className="font-medium text-foreground">{value}</span>
      <span className="text-muted-foreground">{label}</span>
    </div>
  );
}

function CapacityCard({ s }: { s: ScalingModel }) {
  const { used, max, ratio, level } = s.capacity;
  return (
    <Card title={t("Capacity")} icon={Gauge}>
      <div className="flex items-baseline gap-2">
        <span className="font-semibold text-4xl tracking-tight">{used}</span>
        <span className="text-muted-foreground text-sm">
          {max === null ? t("sandboxes with pods") : t("of {max} sandboxes with pods", { max })}
        </span>
      </div>
      {ratio !== null && max !== null && (
        <>
          {/* The native meter is the accessible value; the bar below is its drawing. */}
          <meter className="sr-only" min={0} max={max} value={Math.min(used, max)}>
            {t("Sandbox capacity in use")}
          </meter>
          <div aria-hidden="true" className={cn("mt-3 h-2 w-full overflow-hidden rounded-full", meterTrack[level])}>
            <div
              className={cn("h-full rounded-full transition-[width] duration-500", meterFill[level])}
              style={{ width: `${Math.max(ratio * 100, used > 0 ? 3 : 0)}%` }}
            />
          </div>
        </>
      )}
      <p className="mt-2 text-muted-foreground text-xs">{levelNote(s)}</p>
      <div className="mt-3 flex flex-wrap gap-x-4 gap-y-1.5">
        <Count icon={Loader} value={s.starting} label={t("starting")} />
        <Count icon={Hourglass} value={s.queued} label={t("queued")} />
        <Count icon={Moon} value={s.scaledToZero} label={t("scaled to zero")} />
      </div>
      <dl className="mt-3 grid grid-cols-2 gap-x-4 gap-y-1 border-t pt-3 text-xs">
        <div>
          <dt className="text-muted-foreground">{t("Idle timeout")}</dt>
          <dd className="font-medium">
            {s.idleTimeoutMs > 0 ? formatDurationMs(s.idleTimeoutMs) : t("never scales down")}
          </dd>
        </div>
        <div>
          <dt className="text-muted-foreground">{t("Queue timeout")}</dt>
          <dd className="font-medium">{formatDurationMs(s.queueTimeoutMs)}</dd>
        </div>
      </dl>
    </Card>
  );
}

const SPARK_W = 320;
const SPARK_H = 64;

/** One series, so no legend: the card title names it. Hover or arrow keys read a sample. */
function ColdStartSpark({ samples }: { samples: number[] }) {
  const { points, path, max } = React.useMemo(() => sparkline(samples, SPARK_W, SPARK_H, 6), [samples]);
  const [active, setActive] = React.useState<number | null>(null);
  if (points.length === 0) return null;
  const last = points[points.length - 1];
  const at = active !== null && active < points.length ? points[active] : null;
  const area = `${path} L${last.x.toFixed(1)} ${SPARK_H - 6} L${points[0].x.toFixed(1)} ${SPARK_H - 6} Z`;
  function nearest(e: React.PointerEvent<SVGSVGElement>) {
    const box = e.currentTarget.getBoundingClientRect();
    const x = ((e.clientX - box.left) / box.width) * SPARK_W;
    let best = 0;
    for (let i = 1; i < points.length; i++) if (Math.abs(points[i].x - x) < Math.abs(points[best].x - x)) best = i;
    setActive(best);
  }
  function onKey(e: React.KeyboardEvent) {
    if (e.key !== "ArrowLeft" && e.key !== "ArrowRight") return;
    e.preventDefault();
    const from = active ?? points.length - 1;
    setActive(Math.min(Math.max(from + (e.key === "ArrowLeft" ? -1 : 1), 0), points.length - 1));
  }
  return (
    <div className="relative mt-3 text-sky-600 dark:text-sky-500">
      <svg
        viewBox={`0 0 ${SPARK_W} ${SPARK_H}`}
        preserveAspectRatio="none"
        className="h-16 w-full touch-none rounded outline-none focus-visible:ring-2 focus-visible:ring-ring"
        role="img"
        aria-label={t("Last {count} cold starts, longest {max}", { count: points.length, max: formatMs(max) })}
        // biome-ignore lint/a11y/noNoninteractiveTabindex: arrow keys step through the samples
        tabIndex={0}
        onPointerMove={nearest}
        onPointerLeave={() => setActive(null)}
        onFocus={() => setActive((a) => a ?? points.length - 1)}
        onBlur={() => setActive(null)}
        onKeyDown={onKey}
      >
        <line
          x1="0"
          x2={SPARK_W}
          y1={SPARK_H - 6}
          y2={SPARK_H - 6}
          className="stroke-border"
          strokeWidth="1"
          vectorEffect="non-scaling-stroke"
        />
        {points.length > 1 && <path d={area} fill="currentColor" opacity="0.1" />}
        {points.length > 1 && (
          <path
            d={path}
            fill="none"
            stroke="currentColor"
            strokeWidth="2"
            strokeLinejoin="round"
            strokeLinecap="round"
            vectorEffect="non-scaling-stroke"
          />
        )}
        {at && (
          <line
            x1={at.x}
            x2={at.x}
            y1="0"
            y2={SPARK_H}
            className="stroke-muted-foreground/60"
            strokeWidth="1"
            vectorEffect="non-scaling-stroke"
          />
        )}
      </svg>
      {/* Dots are HTML so they stay round while the SVG stretches. */}
      {[at ?? last].map((p) => (
        <span
          key="dot"
          aria-hidden="true"
          className="pointer-events-none absolute size-2.5 -translate-x-1/2 -translate-y-1/2 rounded-full bg-current ring-2 ring-card"
          style={{ left: `${(p.x / SPARK_W) * 100}%`, top: `${(p.y / SPARK_H) * 100}%` }}
        />
      ))}
      {at && active !== null && (
        <div
          role="status"
          className="pointer-events-none absolute -top-1 z-10 whitespace-nowrap rounded-md border bg-popover px-2 py-1 text-popover-foreground text-xs shadow-sm"
          style={{
            left: `${(at.x / SPARK_W) * 100}%`,
            transform: `translate(${at.x > SPARK_W / 2 ? "-100%" : "0"}, -100%)`,
          }}
        >
          <span className="font-semibold">{formatMs(at.value)}</span>{" "}
          <span className="text-muted-foreground">
            {t("cold start {n} of {count}", { n: active + 1, count: points.length })}
          </span>
        </div>
      )}
    </div>
  );
}

function Stat({ label, value }: { label: string; value: string }) {
  return (
    <div className="min-w-0">
      <div className="text-muted-foreground text-xs">{label}</div>
      <div className="truncate font-semibold text-xl">{value}</div>
    </div>
  );
}

function ColdStartCard({ s }: { s: ScalingModel }) {
  const c = s.coldStart;
  return (
    <Card title={t("Cold start")} icon={Timer}>
      {c.count === 0 ? (
        <p className="text-muted-foreground text-xs">
          {t("No sandbox has started since the runner did. Times appear after the first command of a task.")}
        </p>
      ) : (
        <>
          <div className="grid grid-cols-3 gap-3">
            <Stat label={t("Median (p50)")} value={formatMs(c.p50Ms)} />
            <Stat label={t("p95")} value={formatMs(c.p95Ms)} />
            <Stat label={t("Last")} value={formatMs(c.lastMs)} />
          </div>
          <ColdStartSpark samples={c.samples} />
          <p className="mt-2 text-muted-foreground text-xs">
            {t("From creating the pods to open network paths, over the last {count} starts from zero.", {
              count: c.count,
            })}
          </p>
        </>
      )}
    </Card>
  );
}

function TaskStates({
  model,
  elapsedMs,
  onOpen,
}: {
  model: TopologyModel;
  elapsedMs: number;
  onOpen: (s: Selection) => void;
}) {
  return (
    <Card title={t("Sandbox states")} icon={Moon} className="overflow-hidden">
      {model.tasks.length === 0 ? (
        <p className="text-muted-foreground text-xs">{t("No active sandboxes")}</p>
      ) : (
        <div className="-mx-4 -mb-4 max-h-80 overflow-auto">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className="pl-4">{t("Task")}</TableHead>
                <TableHead>{t("State")}</TableHead>
                <TableHead className="hidden text-right sm:table-cell">{t("Running")}</TableHead>
                <TableHead className="pr-4">{t("Scales to zero in")}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {model.tasks.map((task) => (
                <TableRow key={task.id} className={cn("text-xs", task.ghost && "text-muted-foreground")}>
                  <TableCell className="max-w-28 pl-4 sm:max-w-48">
                    <button
                      type="button"
                      className="flex max-w-full cursor-pointer items-baseline gap-1.5 rounded text-left outline-none hover:underline focus-visible:ring-2 focus-visible:ring-ring"
                      onClick={() => onOpen({ kind: "task", taskId: task.id })}
                    >
                      <span className="shrink-0 font-medium">#{task.id}</span>
                      {task.name && <span className="truncate text-muted-foreground">{task.name}</span>}
                    </button>
                  </TableCell>
                  <TableCell>
                    <HealthBadge health={task.health} />
                  </TableCell>
                  <TableCell className="hidden text-right font-mono tabular-nums sm:table-cell">
                    {task.scaling.inFlight}
                  </TableCell>
                  <TableCell className="pr-4">
                    <IdleCell task={task} s={model.scaling} elapsedMs={elapsedMs} />
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
    </Card>
  );
}

function Events({ s, refMs, elapsedMs }: { s: ScalingModel; refMs: number; elapsedMs: number }) {
  return (
    <Card title={t("Scale events")} icon={ArrowUpFromLine}>
      {s.totals && (
        <p className="-mt-1 mb-3 flex flex-wrap gap-x-1.5 text-muted-foreground text-xs">
          <span>{t("{count} scale-ups", { count: s.totals.scaleUps })}</span>
          <span>· {t("{count} to zero", { count: s.totals.scaleDowns })}</span>
          {s.totals.failures > 0 && (
            <span className="text-red-700 dark:text-red-400">
              · {t("{count} failed", { count: s.totals.failures })}
            </span>
          )}
          {s.totals.sinceAt !== null && (
            <span>
              · {t("counted since")}{" "}
              <time dateTime={new Date(s.totals.sinceAt).toISOString()}>
                {formatShortDateTime(s.totals.sinceAt, { seconds: false })}
              </time>
            </span>
          )}
          <span>· {s.persisted ? t("kept across runner restarts") : t("resets when the runner restarts")}</span>
        </p>
      )}
      {s.events.length === 0 ? (
        <p className="text-muted-foreground text-xs">{t("Nothing has scaled up or down since the runner started.")}</p>
      ) : (
        <ol
          className="-mr-2 max-h-80 space-y-0 overflow-y-auto rounded pr-2 outline-none focus-visible:ring-2 focus-visible:ring-ring"
          aria-label={t("Scale events")}
          // biome-ignore lint/a11y/noNoninteractiveTabindex: a scrolling list must be reachable to scroll it by keyboard
          tabIndex={0}
        >
          {s.events.map((e, i) => {
            let Icon = e.up ? ArrowUpFromLine : ArrowDownToLine;
            if (e.failed) Icon = CircleAlert;
            let ring = e.up
              ? "border-emerald-500/50 text-emerald-700 dark:text-emerald-400"
              : "border-muted-foreground/40 text-muted-foreground";
            if (e.failed) ring = "border-red-500/50 text-red-700 dark:text-red-400";
            let title = e.up
              ? t("Task #{id} scaled up", { id: e.taskId })
              : t("Task #{id} scaled to zero", { id: e.taskId });
            if (e.failed) title = t("Task #{id} failed to scale up", { id: e.taskId });
            return (
              <li key={e.key} className="relative flex gap-3 pb-3 last:pb-0">
                {/* The rail joins consecutive events into one timeline. */}
                {i < s.events.length - 1 && (
                  <span className="absolute top-6 bottom-0 left-3 w-px bg-border" aria-hidden="true" />
                )}
                <span
                  className={cn(
                    "z-[1] flex size-6 shrink-0 items-center justify-center rounded-full border bg-card",
                    ring,
                  )}
                >
                  <Icon className="size-3.5" />
                </span>
                <div className="min-w-0 flex-1 text-xs">
                  <div className="flex flex-wrap items-baseline gap-x-1.5">
                    <span className="font-medium">{title}</span>
                    {e.taskName && <span className="truncate text-muted-foreground">{e.taskName}</span>}
                  </div>
                  <div className="flex flex-wrap gap-x-2 text-muted-foreground">
                    <span>{reasonLabel(e.reason)}</span>
                    {e.up && !e.failed && e.durationMs > 0 && (
                      <span>· {t("ready in {time}", { time: formatMs(e.durationMs) })}</span>
                    )}
                    {e.failed && e.durationMs > 0 && (
                      <span>· {t("gave up after {time}", { time: formatMs(e.durationMs) })}</span>
                    )}
                    {e.queueMs > 0 && <span>· {t("waited {time} for a slot", { time: formatMs(e.queueMs) })}</span>}
                  </div>
                  {e.error && <div className="break-words text-red-700 dark:text-red-400">{e.error}</div>}
                </div>
                <RelativeTime
                  at={e.agoMs === null ? null : refMs - e.agoMs}
                  now={refMs + elapsedMs}
                  className="shrink-0 text-muted-foreground text-xs"
                  empty=""
                />
              </li>
            );
          })}
        </ol>
      )}
    </Card>
  );
}

/** Capacity, cold start, per-sandbox scaling state and the scale-event timeline. */
export function ScalingPanel({
  model,
  elapsedMs,
  showStates,
  onOpen,
}: {
  model: TopologyModel;
  elapsedMs: number;
  /** The per-sandbox state table; left out where the task table already shows it. */
  showStates: boolean;
  onOpen: (s: Selection) => void;
}) {
  const s = model.scaling;
  if (!s.available) return null;
  // Nothing scales on this backend: one honest line instead of an empty section.
  if (!s.supported)
    return (
      <p className="flex items-start gap-2 rounded-xl border border-dashed px-4 py-3 text-muted-foreground text-xs">
        <Info className="mt-px size-3.5 shrink-0" aria-hidden="true" />
        {model.docker
          ? t(
              "Docker backend: every sandbox keeps its worker and proxy containers until its task is deleted. Idle scale-down and the capacity cap are features of the Kubernetes backend.",
            )
          : t("This backend keeps every sandbox running until its task is deleted, so there is nothing to scale.")}
      </p>
    );
  return (
    <section aria-labelledby="sandbox-scaling" className="flex flex-col gap-3">
      <div>
        <h2 id="sandbox-scaling" className="font-semibold text-base">
          {t("Scaling")}
        </h2>
        <p className="text-muted-foreground text-xs">
          {t(
            "Idle sandboxes are scaled to zero and come back on the next command; the cap bounds how many have pods at once.",
          )}
        </p>
      </div>
      {s.supported && (
        <>
          <div className="grid min-w-0 grid-cols-1 gap-3 lg:grid-cols-2">
            <CapacityCard s={s} />
            <ColdStartCard s={s} />
          </div>
          <div className={cn("grid min-w-0 grid-cols-1 gap-3", showStates && "lg:grid-cols-2")}>
            {showStates && <TaskStates model={model} elapsedMs={elapsedMs} onOpen={onOpen} />}
            <Events s={s} refMs={model.ref} elapsedMs={elapsedMs} />
          </div>
        </>
      )}
    </section>
  );
}
