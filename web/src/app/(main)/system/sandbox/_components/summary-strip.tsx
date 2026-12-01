"use client";

import type * as React from "react";

import { Ban, Boxes, Check, type LucideIcon, Server, TriangleAlert } from "lucide-react";

import { t } from "@/i18n";
import type { TopologyModel } from "@/lib/sandbox-topology";
import { cn } from "@/lib/utils";

import { StatusDot, toneText, unitWords } from "./shared";
import type { Selection } from "./topology-graph";

function Tile({
  icon: Icon,
  iconClass,
  label,
  value,
  children,
  onClick,
  actionLabel,
}: {
  icon: LucideIcon;
  iconClass?: string;
  label: string;
  value: React.ReactNode;
  children?: React.ReactNode;
  onClick?: () => void;
  actionLabel?: string;
}) {
  const body = (
    <>
      <span className="flex items-center gap-1.5 text-muted-foreground text-xs">
        <Icon className={cn("size-3.5", iconClass)} aria-hidden="true" />
        {label}
      </span>
      <span className="mt-1 flex min-w-0 items-center gap-2 font-semibold text-2xl tabular-nums tracking-tight">
        {value}
      </span>
      <span className="mt-0.5 block min-w-0 text-muted-foreground text-xs">{children}</span>
    </>
  );
  const box = "flex min-w-0 flex-col items-stretch justify-start rounded-xl border bg-card p-3 text-left sm:p-4";
  if (!onClick) return <div className={box}>{body}</div>;
  return (
    <button
      type="button"
      onClick={onClick}
      title={actionLabel}
      className={cn(
        box,
        "cursor-pointer outline-none transition-colors hover:bg-accent/50 focus-visible:ring-2 focus-visible:ring-ring",
      )}
    >
      {body}
    </button>
  );
}

/** What the sandboxes add up to: the runner's state, how many have pods, and what the proxies decided. */
export function SummaryStrip({ model, onOpen }: { model: TopologyModel; onOpen: (s: Selection) => void }) {
  const { totals, runner } = model;
  const where = [model.backend, model.namespace, model.runner.version].filter(Boolean).join(" · ");
  // Without a task list from the runner the counts are unknown, not zero.
  const known = model.condition === "ok" || totals.tasks > 0;
  const unknown = t("not available");
  const parts: string[] = [];
  if (totals.tasks > 0) {
    parts.push(unitWords(model.docker).withUnits(totals.withPods));
    if (totals.scaledToZero > 0) parts.push(t("{count} scaled to zero", { count: totals.scaledToZero }));
    if (totals.queued > 0) parts.push(t("{count} queued", { count: totals.queued }));
  }
  return (
    <div className="grid min-w-0 grid-cols-2 gap-3 lg:grid-cols-4">
      <Tile
        icon={Server}
        label={t("Runner")}
        value={
          <>
            <StatusDot tone={runner.tone} />
            <span className="truncate text-xl">{runner.tone === "ok" ? t("Healthy") : t("Unavailable")}</span>
          </>
        }
        onClick={() => onOpen({ kind: "runner" })}
        actionLabel={t("Show details")}
      >
        <span className="block truncate" title={where}>
          {where || t("Sandbox runner")}
        </span>
      </Tile>
      <Tile icon={Boxes} label={t("Task sandboxes")} value={known ? totals.tasks : "–"}>
        {known && (totals.tasks === 0 ? t("none yet") : parts.join(" · "))}
        {!known && unknown}
        {totals.attention > 0 && (
          <span className={cn("mt-0.5 flex items-center gap-1 font-medium", toneText.error)}>
            <TriangleAlert className="size-3.5" aria-hidden="true" />
            {t("{count} need attention", { count: totals.attention })}
          </span>
        )}
      </Tile>
      <Tile
        icon={Check}
        iconClass={toneText.ok}
        label={t("Allowed connections")}
        value={known ? totals.allow : "–"}
        onClick={known ? () => onOpen({ kind: "internet" }) : undefined}
        actionLabel={t("Show details")}
      >
        {known ? t("in scope, let through") : unknown}
      </Tile>
      <Tile
        icon={Ban}
        iconClass={toneText.error}
        label={t("Refused connections")}
        value={known ? totals.deny : "–"}
        onClick={known ? () => onOpen({ kind: "blocked" }) : undefined}
        actionLabel={t("Show details")}
      >
        {known ? t("out of scope or private") : unknown}
      </Tile>
    </div>
  );
}
