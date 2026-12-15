// Types for the optional bbot recon sidecar (Function → Recon).
// A scan is passive (bbot Mode P, seeds only); authorization for agent-started
// scans lives in the panel tools, not in the sidecar.

export interface BbotHealth {
  ok: boolean;
  version: string;
  bbot_version: string;
  busy: boolean;
}

export interface BbotScan {
  id: string;
  scan_name: string;
  status: "queued" | "running" | "done" | "failed" | "cancelled" | string;
  seeds: string[];
  started_at?: string;
  finished_at?: string;
  exit_code: number;
  error?: string;
  bytes?: number;
  log_tail?: string;
}

export const BBOT_TERMINAL = new Set(["done", "failed", "cancelled"]);

export function bbotIsTerminal(scan: Pick<BbotScan, "status"> | null | undefined): boolean {
  return !!scan && BBOT_TERMINAL.has((scan.status ?? "").toLowerCase());
}

export function formatBytes(n?: number): string {
  if (!n || n <= 0) return "0 B";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MiB`;
}
