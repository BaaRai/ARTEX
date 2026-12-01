"use client";

import type * as React from "react";

import {
  Ban,
  Check,
  CircleAlert,
  CircleCheck,
  CircleDashed,
  Hourglass,
  Loader,
  type LucideIcon,
  Moon,
  Play,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { t } from "@/i18n";
import { formatBytes, formatShortDateTime } from "@/lib/format";
import {
  type ComponentModel,
  compactAge,
  type DestinationModel,
  idleRemaining,
  type ScalingState,
  type TaskHealth,
  type TaskModel,
  type Tone,
} from "@/lib/sandbox-topology";
import { type Tone as StatusTone, statusMeta } from "@/lib/status";
import { cn } from "@/lib/utils";

export const toneDot: Record<Tone, string> = {
  ok: "bg-emerald-500",
  pending: "bg-amber-500",
  error: "bg-red-500",
  missing: "bg-muted-foreground/40",
};
export const toneText: Record<Tone, string> = {
  ok: "text-emerald-700 dark:text-emerald-400",
  pending: "text-amber-700 dark:text-amber-400",
  error: "text-red-700 dark:text-red-400",
  missing: "text-muted-foreground",
};
export const toneBorder: Record<Tone, string> = {
  ok: "border-emerald-500/40",
  pending: "border-amber-500/50",
  error: "border-red-500/50",
  missing: "border-dashed border-muted-foreground/40",
};
export const toneLine: Record<Tone, string> = {
  ok: "bg-emerald-500/60",
  pending: "bg-amber-500/60",
  error: "bg-red-500/60",
  missing: "bg-muted-foreground/30",
};

export function StatusDot({ tone, pulse = false }: { tone: Tone; pulse?: boolean }) {
  return (
    <span className="relative inline-flex size-2 shrink-0">
      {pulse && (
        <span
          className={cn(
            "absolute inline-flex size-full animate-ping rounded-full opacity-60 motion-reduce:hidden",
            toneDot[tone],
          )}
        />
      )}
      <span className={cn("relative inline-flex size-2 rounded-full", toneDot[tone])} />
    </span>
  );
}

export function Fact({ label, value, mono = false }: { label: string; value: React.ReactNode; mono?: boolean }) {
  return (
    <div className="flex min-w-0 items-baseline gap-1.5">
      <span className="shrink-0">{label}</span>
      <span className={cn("min-w-0 truncate text-foreground", mono && "font-mono")}>{value}</span>
    </div>
  );
}

export function stateLabel(c: ComponentModel, ghost = false): string {
  if (c.tone === "missing") return ghost ? t("Scaled to zero") : t("Not created");
  return c.reason ? `${c.state} · ${c.reason}` : c.state;
}

/** Durations that are usually seconds: 850 ms, 2.9 s, 1m05s. */
export function formatMs(ms: number): string {
  if (ms < 1000) return `${Math.round(ms)} ms`;
  if (ms < 60_000) return `${(ms / 1000).toFixed(1)} s`;
  const s = Math.round(ms / 1000);
  return `${Math.floor(s / 60)}m${String(s % 60).padStart(2, "0")}s`;
}

/** A countdown: 14:59, or 1:02:03 past an hour. */
export function formatCountdown(ms: number): string {
  const s = Math.ceil(ms / 1000);
  const mm = String(Math.floor((s % 3600) / 60)).padStart(s >= 3600 ? 2 : 1, "0");
  const ss = String(s % 60).padStart(2, "0");
  return s >= 3600 ? `${Math.floor(s / 3600)}:${mm}:${ss}` : `${mm}:${ss}`;
}

// Scaling states carry an icon and a label; colour only reinforces them.
const scalingMeta: Record<ScalingState, { icon: LucideIcon; className: string }> = {
  active: {
    icon: Play,
    className: "border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
  },
  starting: {
    icon: Loader,
    className: "border-amber-500/50 bg-amber-500/10 text-amber-700 dark:text-amber-300",
  },
  queued: {
    icon: Hourglass,
    className: "border-violet-500/50 bg-violet-500/10 text-violet-700 dark:text-violet-300",
  },
  scaled_to_zero: { icon: Moon, className: "border-dashed text-muted-foreground" },
  unknown: { icon: CircleDashed, className: "text-muted-foreground" },
};

export function scalingLabel(state: ScalingState): string {
  switch (state) {
    case "active":
      return t("Active");
    case "starting":
      return t("Starting");
    case "queued":
      return t("Queued");
    case "scaled_to_zero":
      return t("Scaled to zero");
    default:
      return t("Unknown");
  }
}

export function ScalingBadge({ state, className }: { state: ScalingState; className?: string }) {
  const meta = scalingMeta[state];
  const Icon = meta.icon;
  return (
    <Badge variant="outline" className={cn("gap-1", meta.className, className)}>
      <Icon className={cn("size-3", state === "starting" && "animate-spin motion-reduce:animate-none")} />
      {scalingLabel(state)}
    </Badge>
  );
}

export function reasonLabel(reason: string): string {
  switch (reason) {
    case "first_exec":
      return t("first command");
    case "resume":
      return t("resumed");
    case "recreate":
      return t("pods recreated");
    case "idle":
      return t("idle");
    case "evicted":
      return t("evicted for another task");
    case "deleted":
      return t("task deleted");
    default:
      return reason;
  }
}

// One badge for the state of a task's sandbox: icon and label first, colour second.
const healthMeta: Record<TaskHealth, { icon: LucideIcon; className: string }> = {
  healthy: {
    icon: CircleCheck,
    className: "border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
  },
  starting: {
    icon: Loader,
    className: "border-amber-500/50 bg-amber-500/10 text-amber-700 dark:text-amber-300",
  },
  queued: {
    icon: Hourglass,
    className: "border-violet-500/50 bg-violet-500/10 text-violet-700 dark:text-violet-300",
  },
  failed: { icon: CircleAlert, className: "border-red-500/50 bg-red-500/10 text-red-700 dark:text-red-300" },
  not_created: { icon: CircleDashed, className: "border-dashed text-muted-foreground" },
  scaled_to_zero: { icon: Moon, className: "border-dashed text-muted-foreground" },
};

export function healthLabel(health: TaskHealth): string {
  switch (health) {
    case "healthy":
      return t("Healthy");
    case "starting":
      return t("Starting");
    case "queued":
      return t("Queued");
    case "failed":
      return t("Failing");
    case "not_created":
      return t("Not created");
    default:
      return t("Scaled to zero");
  }
}

export function HealthBadge({ health, className }: { health: TaskHealth; className?: string }) {
  const meta = healthMeta[health];
  const Icon = meta.icon;
  return (
    <Badge variant="outline" className={cn("gap-1", meta.className, className)}>
      <Icon className={cn("size-3", health === "starting" && "animate-spin motion-reduce:animate-none")} />
      {healthLabel(health)}
    </Badge>
  );
}

/** "12m ago", or "just now" within a few seconds; null when the age is unknown. */
export function agoLabel(ms: number | null): string | null {
  const age = compactAge(ms);
  if (age === null) return null;
  return ms !== null && ms < 5000 ? t("just now") : t("{time} ago", { time: age });
}

/** A relative time that carries the absolute one: as its tooltip and as machine-readable `dateTime`. */
export function RelativeTime({
  at,
  now,
  className,
  empty = "–",
}: {
  at: number | null;
  now: number;
  className?: string;
  empty?: string;
}) {
  if (at === null) return <span className={cn("text-muted-foreground", className)}>{empty}</span>;
  const absolute = formatShortDateTime(at, { year: true });
  return (
    <time dateTime={new Date(at).toISOString()} title={absolute} className={cn("whitespace-nowrap", className)}>
      {agoLabel(Math.max(now - at, 0))}
    </time>
  );
}

/** A segmented two-button (or more) switch; the pressed button is the current choice. */
export function Segmented<T extends string>({
  legend,
  value,
  options,
  onChange,
  className,
}: {
  legend: string;
  value: T;
  options: readonly { id: T; label: string; icon?: LucideIcon; count?: number }[];
  onChange: (value: T) => void;
  className?: string;
}) {
  return (
    <fieldset className={cn("flex min-w-0 rounded-md border p-0.5", className)}>
      <legend className="sr-only">{legend}</legend>
      {options.map(({ id, label, icon: Icon, count }) => (
        <Button
          key={id}
          size="sm"
          variant={value === id ? "secondary" : "ghost"}
          className="h-7 px-2.5 text-xs"
          aria-pressed={value === id}
          onClick={() => onChange(id)}
        >
          {Icon && <Icon />}
          {label}
          {count !== undefined && (
            <span className={cn("tabular-nums", value !== id && "text-muted-foreground")}>{count}</span>
          )}
        </Button>
      ))}
    </fieldset>
  );
}

const ALLOW_FILL = "bg-emerald-600 dark:bg-emerald-500";
const DENY_FILL = "bg-red-600 dark:bg-red-500";

/** The outcome of an egress decision: an icon and a word, never colour alone. */
export function DecisionMark({ allowed, label = true }: { allowed: boolean; label?: boolean }) {
  const Icon = allowed ? Check : Ban;
  return (
    <span className="inline-flex items-center gap-1 whitespace-nowrap">
      <Icon className={cn("size-3.5 shrink-0", allowed ? toneText.ok : toneText.error)} aria-hidden="true" />
      {label ? (
        <span>{allowed ? t("Allowed") : t("Denied")}</span>
      ) : (
        <span className="sr-only">{allowed ? t("Allowed") : t("Denied")}</span>
      )}
    </span>
  );
}

/**
 * Allowed against denied connections of one task: the two figures, and a thin
 * split bar when there is anything to split. The figures carry the values.
 */
export function EgressSplit({ allow, deny, className }: { allow: number; deny: number; className?: string }) {
  const total = allow + deny;
  if (total === 0) return <span className={cn("text-muted-foreground", className)}>{t("no connections")}</span>;
  return (
    <div className={cn("flex min-w-0 flex-col gap-1", className)}>
      <div className="flex items-center gap-3 tabular-nums">
        <span className="inline-flex items-center gap-1" title={t("{count} allowed", { count: allow })}>
          <Check className={cn("size-3.5", toneText.ok)} aria-hidden="true" />
          <span className="sr-only">{t("Allowed")}</span>
          {allow}
        </span>
        <span className="inline-flex items-center gap-1" title={t("{count} denied", { count: deny })}>
          <Ban className={cn("size-3.5", toneText.error)} aria-hidden="true" />
          <span className="sr-only">{t("Denied")}</span>
          {deny}
        </span>
      </div>
      <SplitBar allow={allow} deny={deny} />
    </div>
  );
}

/** The drawing of allowed against denied; the figures beside it carry the values. */
export function SplitBar({ allow, deny }: { allow: number; deny: number }) {
  if (allow + deny === 0) return null;
  return (
    <div
      className="flex h-1.5 w-full max-w-32 gap-0.5"
      aria-hidden="true"
      title={`${t("{count} allowed", { count: allow })} · ${t("{count} denied", { count: deny })}`}
    >
      {allow > 0 && <span className={cn("min-w-1 rounded-full", ALLOW_FILL)} style={{ flexGrow: allow }} />}
      {deny > 0 && <span className={cn("min-w-1 rounded-full", DENY_FILL)} style={{ flexGrow: deny }} />}
    </div>
  );
}

/** A count with a bar against the largest count in the same list. */
export function CountBar({ count, max, allowed }: { count: number; max: number; allowed: boolean }) {
  return (
    <div className="flex items-center gap-2">
      <span className="w-8 shrink-0 text-right tabular-nums">{count}</span>
      <span className="@3xl:block hidden h-1.5 w-20" aria-hidden="true">
        <span
          className={cn("block h-full min-w-1 rounded-full", allowed ? ALLOW_FILL : DENY_FILL)}
          style={{ width: `${max > 0 ? (count / max) * 100 : 0}%` }}
        />
      </span>
    </div>
  );
}

/** The scope a task's proxy enforces, as chips; says so when it is empty or was not reported. */
export function ScopeChips({ task, max, className }: { task: TaskModel; max?: number; className?: string }) {
  const { scope } = task;
  if (scope.state === "empty") {
    return <span className={cn("text-muted-foreground", className)}>{t("empty: all egress is denied")}</span>;
  }
  if (scope.state === "unknown") {
    return (
      <span
        className={cn("text-muted-foreground", className)}
        title={t("The runner reports the scope of a running egress proxy. This sandbox has none right now.")}
      >
        {t("not reported")}
      </span>
    );
  }
  const chips = max === undefined ? scope.chips : scope.chips.slice(0, max);
  const hidden = scope.total - chips.length;
  return (
    <span className={cn("flex min-w-0 flex-wrap items-center gap-1", className)}>
      {chips.map((chip) => (
        <Badge key={`${chip.kind}:${chip.value}`} variant="secondary" className="max-w-full font-mono font-normal">
          <span className="truncate">{chip.value}</span>
        </Badge>
      ))}
      {hidden > 0 && (
        <span className="whitespace-nowrap text-muted-foreground">{t("+{count} more", { count: hidden })}</span>
      )}
    </span>
  );
}

/** "443 B", or a dash for nothing: a refused or still-open connection moved no data. */
export function bytesLabel(bytes: number): string {
  return formatBytes(bytes, { empty: "–" });
}

/** Destinations as a compact list: for the details drawer and an expanded task row. */
export function DestinationList({
  destinations,
  now,
  showTasks = false,
  className,
}: {
  destinations: DestinationModel[];
  now: number;
  showTasks?: boolean;
  className?: string;
}) {
  return (
    <ul className={cn("divide-y text-xs", className)}>
      {destinations.map((d) => (
        <li key={d.key} className="flex items-center gap-2 py-1.5">
          <DecisionMark allowed={d.allowed} label={false} />
          <span className="min-w-0 flex-1 truncate font-mono" title={`${d.host}:${d.port}`}>
            {d.host}
            <span className="text-muted-foreground">:{d.port}</span>
          </span>
          {showTasks && (
            <span className="shrink-0 text-muted-foreground">{d.taskIds.map((id) => `#${id}`).join(" ")}</span>
          )}
          <span className="shrink-0 tabular-nums" title={t("{count} connections", { count: d.count })}>
            ×{d.count}
          </span>
          {d.bytes > 0 && <span className="shrink-0 text-muted-foreground tabular-nums">{formatBytes(d.bytes)}</span>}
          <RelativeTime at={d.lastAt} now={now} className="min-w-16 shrink-0 text-right text-muted-foreground" />
        </li>
      ))}
    </ul>
  );
}

/** When an idle sandbox scales to zero: a countdown with its share of the idle timeout left. */
export function IdleCell({
  task,
  s,
  elapsedMs,
  barClassName = "hidden sm:block",
}: {
  task: TaskModel;
  s: { idleTimeoutMs: number };
  elapsedMs: number;
  /** When the share-left bar shows; the countdown itself always does. */
  barClassName?: string;
}) {
  if (task.scaling.state === "queued") return <span className="text-muted-foreground">{t("waiting for a slot")}</span>;
  if (task.scaling.inFlight > 0) return <span className="text-muted-foreground">{t("running a command")}</span>;
  const remaining = idleRemaining(task, elapsedMs);
  if (remaining === null) {
    if (task.scaling.state === "active" && s.idleTimeoutMs === 0)
      return <span className="text-muted-foreground">{t("never scales down")}</span>;
    return <span className="text-muted-foreground">–</span>;
  }
  const share = s.idleTimeoutMs > 0 ? Math.min(remaining / s.idleTimeoutMs, 1) : 0;
  return (
    <div className="flex items-center gap-2">
      <span className="w-12 font-mono tabular-nums">{remaining > 0 ? formatCountdown(remaining) : t("now")}</span>
      <span className={cn("h-1 w-16 overflow-hidden rounded-full bg-sky-500/15", barClassName)} aria-hidden="true">
        <span className="block h-full rounded-full bg-sky-600 dark:bg-sky-500" style={{ width: `${share * 100}%` }} />
      </span>
    </div>
  );
}

// The app's task-status tones, with ink one step darker on a light surface: at this size
// the shared 600 step falls short of 4.5:1 on its own tint.
const statusInk: Record<StatusTone, string> = {
  neutral: "bg-muted text-muted-foreground border-transparent",
  blue: "bg-blue-500/10 text-blue-700 dark:text-blue-400 border-blue-500/25",
  green: "bg-emerald-500/10 text-emerald-800 dark:text-emerald-400 border-emerald-500/25",
  amber: "bg-amber-500/10 text-amber-800 dark:text-amber-400 border-amber-500/30",
  red: "bg-red-500/10 text-red-700 dark:text-red-400 border-red-500/25",
  rose: "bg-rose-600 text-white border-rose-600",
  violet: "bg-violet-500/10 text-violet-700 dark:text-violet-400 border-violet-500/25",
  slate: "bg-slate-500/10 text-slate-700 dark:text-slate-400 border-slate-500/25",
};

/** The task's own status (running, paused, done…), as on the Tasks page. */
export function TaskStatusBadge({ status, className }: { status: string; className?: string }) {
  const meta = statusMeta("task", status);
  return (
    <span
      className={cn(
        "inline-flex shrink-0 items-center whitespace-nowrap rounded-md border px-2 py-0.5 font-medium text-xs",
        statusInk[meta.tone],
        className,
      )}
    >
      {meta.label}
    </span>
  );
}

/** What a worker or proxy is called on this backend: a pod on Kubernetes, a container on Docker. */
export function unitWords(docker: boolean): { one: string; many: string; withUnits: (count: number) => string } {
  return docker
    ? {
        one: t("Container"),
        many: t("Containers"),
        withUnits: (count) => t("{count} with containers", { count }),
      }
    : { one: t("Pod"), many: t("Pods"), withUnits: (count) => t("{count} with pods", { count }) };
}
