import type { ClaudeUsageWindow } from "@/lib/types";

const ALWAYS_SHOWN = ["five_hour", "seven_day"];
const ORDER = ["five_hour", "seven_day", "seven_day_opus", "seven_day_sonnet", "seven_day_overage_included", "overage"];

export type ClaudeUsageRow = {
  window: string;
  /** Percent used (0-100), null without a current figure. */
  pct: number | null;
  resetsAt: string | null;
  /** The window has reset since its last reading. */
  reset: boolean;
  /** No reading for this window yet. */
  noData: boolean;
  /** At or past the stop threshold, or refused. */
  high: boolean;
  usingOverage: boolean;
};

function rank(window: string): number {
  const i = ORDER.indexOf(window);
  return i < 0 ? ORDER.length : i;
}

/** One row per window: five_hour and seven_day always, others once reported. */
export function claudeUsageRows(windows: ClaudeUsageWindow[], stop: number): ClaudeUsageRow[] {
  const byWindow = new Map(windows.map((w) => [w.window, w]));
  const names = [...new Set([...ALWAYS_SHOWN, ...windows.map((w) => w.window)])].sort(
    (a, b) => rank(a) - rank(b) || a.localeCompare(b),
  );
  return names.map((name) => {
    const w = byWindow.get(name);
    if (!w) {
      return { window: name, pct: null, resetsAt: null, reset: false, noData: true, high: false, usingOverage: false };
    }
    const pct = !w.reset && typeof w.utilization === "number" ? w.utilization * 100 : null;
    return {
      window: name,
      pct,
      resetsAt: w.reset ? null : w.resets_at,
      reset: w.reset,
      noData: false,
      high: !w.reset && ((pct !== null && pct >= stop * 100) || w.status === "rejected"),
      usingOverage: !w.reset && w.using_overage,
    };
  });
}

/** The newest observed_at among the readings, or null. */
export function lastObserved(windows: ClaudeUsageWindow[]): string | null {
  let best: string | null = null;
  for (const w of windows) {
    if (w.observed_at && (best === null || Date.parse(w.observed_at) > Date.parse(best))) best = w.observed_at;
  }
  return best;
}
