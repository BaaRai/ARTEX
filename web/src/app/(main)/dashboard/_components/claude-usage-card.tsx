"use client";

import * as React from "react";

import { CirclePauseIcon, GaugeIcon } from "lucide-react";

import { Card } from "@/components/ui/card";
import { intlLocale, t } from "@/i18n";
import { api } from "@/lib/api";
import { setVisibleInterval } from "@/lib/polling";
import type { ClaudeUsage, ClaudeUsageCredential } from "@/lib/types";
import { cn } from "@/lib/utils";

import { type ClaudeUsageRow, claudeUsageRows, lastObserved } from "../_state/claude-usage";

// Readings arrive with Claude responses; the server keeps them in memory.
const POLL_MS = 30_000;
// Re-render the relative times ("updated 3m ago", "resets in 2h 5m").
const TICK_MS = 15_000;

function windowTitle(window: string): string {
  switch (window) {
    case "five_hour":
      return t("5-hour limit");
    case "seven_day":
      return t("Weekly limit");
    case "seven_day_opus":
      return t("Weekly Opus limit");
    case "seven_day_sonnet":
      return t("Weekly Sonnet limit");
    case "seven_day_overage_included":
      return t("Weekly limit with extra usage");
    case "overage":
      return t("Extra usage");
    default:
      return window;
  }
}

function ago(iso: string, now: number): string {
  const s = Math.max(0, Math.floor((now - Date.parse(iso)) / 1000));
  if (s < 60) return t("{n}s ago", { n: s });
  const m = Math.floor(s / 60);
  if (m < 60) return t("{n}m ago", { n: m });
  const h = Math.floor(m / 60);
  if (h < 24) return t("{n}h ago", { n: h });
  return t("{n}d ago", { n: Math.floor(h / 24) });
}

function until(iso: string, now: number): string {
  const mins = Math.max(0, Math.ceil((Date.parse(iso) - now) / 60_000));
  const d = Math.floor(mins / 1440);
  const h = Math.floor((mins % 1440) / 60);
  const m = mins % 60;
  return d > 0 ? t("{d}d {h}h", { d, h }) : t("{h}h {m}m", { h, m });
}

function absolute(iso: string): string {
  return new Date(iso).toLocaleString(intlLocale, {
    weekday: "short",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function barColor(row: ClaudeUsageRow): string {
  if (row.high) return "bg-red-400";
  if (row.pct !== null && row.pct >= 70) return "bg-amber-400";
  return "bg-emerald-500";
}

function UsageRow({ row, now }: { row: ClaudeUsageRow; now: number }) {
  let detail: React.ReactNode = t("No usage figure reported");
  if (row.noData) detail = t("No data yet");
  else if (row.reset) detail = t("Reset since the last reading");
  else if (row.resetsAt) {
    detail = (
      <span title={row.resetsAt}>
        {t("Resets in {time}", { time: until(row.resetsAt, now) })} · {absolute(row.resetsAt)}
      </span>
    );
  }
  return (
    <div
      className={cn(
        "flex flex-col gap-1.5 rounded-lg border bg-muted/20 px-3 py-2.5",
        row.high && "border-red-400/60 bg-red-500/5",
      )}
    >
      <div className="flex items-baseline justify-between gap-2">
        <span className="text-[10px] text-muted-foreground">{windowTitle(row.window)}</span>
        <span
          className={cn(
            "font-semibold text-lg tabular-nums",
            row.pct === null && "text-muted-foreground",
            row.high && "text-red-500",
          )}
        >
          {row.pct === null ? "—" : t("{pct}% used", { pct: Math.round(row.pct) })}
        </span>
      </div>
      <div className="h-1.5 overflow-hidden rounded-full bg-muted">
        {row.pct !== null && (
          <div
            className={cn("h-full rounded-full transition-all", barColor(row))}
            style={{ width: `${Math.min(100, Math.max(0, row.pct))}%` }}
          />
        )}
      </div>
      <div className="text-[10px] text-muted-foreground">
        {detail}
        {row.usingOverage && <span className="text-amber-500"> · {t("Using extra usage")}</span>}
      </div>
    </div>
  );
}

function CredentialUsage({ group, stop, now }: { group: ClaudeUsageCredential; stop: number; now: number }) {
  const rows = claudeUsageRows(group.windows, stop);
  const observed = lastObserved(group.windows);
  const names = group.profiles.join(", ");
  return (
    <div className="flex flex-col gap-2">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="truncate font-medium text-[11px]" title={names}>
          {names}
        </span>
        {group.hold && (
          <span className="flex items-center gap-1 font-medium text-[10px] text-red-500" title={group.hold.until}>
            <CirclePauseIcon className="size-3" />
            {t("Paused until {time}", { time: absolute(group.hold.until) })}
          </span>
        )}
      </div>
      <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
        {rows.map((row) => (
          <UsageRow key={row.window} row={row} now={now} />
        ))}
      </div>
      {observed && (
        <div className="text-[10px] text-muted-foreground" title={observed}>
          {t("Updated {time}", { time: ago(observed, now) })}
        </div>
      )}
    </div>
  );
}

export function ClaudeUsageCard() {
  const [usage, setUsage] = React.useState<ClaudeUsage | null>(null);
  const [failed, setFailed] = React.useState(false);
  const [now, setNow] = React.useState(() => Date.now());

  React.useEffect(() => {
    let alive = true;
    let loading = false;
    const load = async () => {
      if (loading) return;
      loading = true;
      try {
        const u = await api.claudeUsage();
        if (!alive) return;
        setUsage(u);
        setFailed(false);
      } catch {
        if (alive) setFailed(true);
      } finally {
        loading = false;
        if (alive) setNow(Date.now());
      }
    };
    void load();
    const stopPolling = setVisibleInterval(load, POLL_MS);
    const onFocus = () => void load();
    window.addEventListener("focus", onFocus);
    const tick = window.setInterval(() => setNow(Date.now()), TICK_MS);
    return () => {
      alive = false;
      stopPolling();
      window.removeEventListener("focus", onFocus);
      window.clearInterval(tick);
    };
  }, []);

  const groups = usage?.credentials ?? [];

  return (
    <Card className="p-4">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-1.5 font-semibold text-xs">
          <GaugeIcon className="size-3.5 text-muted-foreground" />
          {t("Claude subscription usage")}
        </div>
        {failed && <span className="text-[10px] text-amber-500">{t("Could not reach the ARTEX backend.")}</span>}
      </div>

      {groups.length > 0 ? (
        <div className="flex flex-col gap-4">
          {groups.map((g) => (
            <CredentialUsage key={g.credential} group={g} stop={usage?.stop ?? 0.9} now={now} />
          ))}
        </div>
      ) : (
        usage !== null && (
          <div className="rounded-lg border bg-muted/10 px-3 py-3 text-center text-[10px] text-muted-foreground">
            {t("Usage appears here after the first Claude call through a claude-oauth profile.")}
          </div>
        )
      )}
    </Card>
  );
}
