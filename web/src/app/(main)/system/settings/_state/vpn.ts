import type { VPNOptions, VPNProfile, VPNSample, VPNStatus } from "@/lib/types";

// Pure logic of the VPN card and the header badge. The server decides the route
// (server/vpn.go); this only reads its answer.

const maxSamples = 600;

/** Limits of the server: vpnconf.MaxConfigBytes and db.MaxVPNProfileLabelRunes. */
export const maxVPNFileBytes = 256 * 1024;
export const maxVPNLabelLength = 100;

/** The samples of both lists in time order, each time once, the newest 600. */
export function mergeSamples(old: VPNSample[], next: VPNSample[]): VPNSample[] {
  const byTime = new Map([...old, ...next].map((s) => [s.t, s]));
  return [...byTime.values()].sort((a, b) => a.t - b.t).slice(-maxSamples);
}

/** next, an answer with only the new samples, with the ones already known. Another profile starts a new graph. */
export function mergeStatus(old: VPNStatus | undefined, next: VPNStatus): VPNStatus {
  const sameTunnel = !!next.profile && old?.profile?.id === next.profile.id;
  return { ...next, samples: mergeSamples(sameTunnel ? old.samples : [], next.samples) };
}

const rateUnits = ["bit/s", "kbit/s", "Mbit/s", "Gbit/s"];

/** Speed in bits per second: 800 bit/s, 1.5 Mbit/s. */
export function formatRate(bps: number): string {
  let value = Number.isFinite(bps) && bps > 0 ? bps : 0;
  let unit = 0;
  // From 999.95 the rounded value would be "1000".
  while (value >= 999.95 && unit < rateUnits.length - 1) {
    value /= 1000;
    unit++;
  }
  return `${Math.round(value * 10) / 10} ${rateUnits[unit]}`;
}

/** Elapsed time as hh:mm:ss. */
export function formatDuration(ms: number): string {
  const s = Number.isFinite(ms) && ms > 0 ? Math.floor(ms / 1000) : 0;
  return [Math.floor(s / 3600), Math.floor(s / 60) % 60, s % 60].map((n) => String(n).padStart(2, "0")).join(":");
}

/**
 * The task runner has not confirmed the VPN route: commands that are already
 * running may still use the old one. That is so during a change and right after the
 * panel starts. An answer without the field counts as not confirmed.
 */
export function awaitsRunner(status: VPNStatus): boolean {
  return status.route === "vpn" && !status.runner_synced;
}

export type VPNBadgeState = "protected" | "blocked" | "unprotected" | "hidden";

/**
 * What to tell the user about the real IP. In doubt it is "unprotected": also
 * while the runner has not confirmed the route, when commands can go around the tunnel (enforced is
 * false), and when the server says that the VPN cannot be used.
 */
export function badgeFor(status: VPNStatus): VPNBadgeState {
  // Without enforcement a command goes out directly even while the rest is blocked.
  if (awaitsRunner(status) || (status.route === "vpn" && !status.enforced)) return "unprotected";
  if (status.blocked) return "blocked";
  if (status.state === "connected" && status.route === "vpn" && status.available) return "protected";
  const inUse = status.route === "vpn" || !!status.profile || status.options.lockdown;
  return status.available || inUse ? "unprotected" : "hidden";
}

/** More than two rounds of the slowest poller: an older answer says nothing about now. */
const maxAgeMs = 25_000;

export type StatusRead = "loading" | "current" | "failed";

/**
 * Whether the last answer tells what is so now. "failed" lasts from a failed poll to
 * the next answer: without data, a retry resets isError while it runs.
 */
export function statusRead(
  { dataUpdatedAt, errorUpdatedAt, isError }: { dataUpdatedAt: number; errorUpdatedAt: number; isError: boolean },
  now: number,
): StatusRead {
  if (isError || errorUpdatedAt > dataUpdatedAt) return "failed";
  if (!dataUpdatedAt) return "loading";
  return now - dataUpdatedAt > maxAgeMs ? "failed" : "current";
}

/**
 * What the user reads about the real IP. "waiting" is the part of "unprotected" that
 * ends by itself; "unknown": there is no current answer.
 */
export type VPNVerdict = Exclude<VPNBadgeState, "hidden"> | "waiting" | "unknown";

export function vpnVerdict(status: VPNStatus | undefined, read: StatusRead): VPNVerdict {
  if (!status || read !== "current") return "unknown";
  if (awaitsRunner(status)) return "waiting";
  const state = badgeFor(status);
  // Where there is no badge, there is no VPN.
  return state === "hidden" ? "unprotected" : state;
}

/**
 * Tells whether the answer to a change may be old. The answers of changes that
 * overlapped can arrive in any order, and a poll that ended meanwhile may be newer:
 * read the status again instead. readAt is when the status was last read.
 */
export function overlapTracker() {
  let running = 0;
  let overlapped = false;
  let startedAt = 0;
  return {
    start(readAt: number) {
      if (running++ > 0) overlapped = true;
      else startedAt = readAt;
    },
    /** Whether the change that ends now overlapped with another one or with a read. */
    end(readAt: number): boolean {
      const result = overlapped || readAt !== startedAt;
      if (--running === 0) overlapped = false;
      return result;
    },
  };
}

/** Whether change ends the route through the VPN at once. The same rule as decideRoute on the server. */
export function exposes(status: VPNStatus, change: Partial<VPNOptions>): boolean {
  const options = { ...status.options, ...change };
  const tunnel = status.state === "connected" || status.state === "connecting";
  return status.route === "vpn" && !options.lockdown && !(status.profile && (options.kill_switch || tunnel));
}

/** Why a chosen file cannot be a VPN file, before it is read. */
export function fileProblem(file: { name: string; size: number }): "type" | "size" | "empty" | null {
  if (!/\.(conf|ovpn)$/i.test(file.name)) return "type";
  if (file.size === 0) return "empty";
  return file.size > maxVPNFileBytes ? "size" : null;
}

/** The label a file name suggests. */
export function labelFromFile(name: string): string {
  return [...name.replace(/\.(conf|ovpn)$/i, "").trim()].slice(0, maxVPNLabelLength).join("");
}

/** Whether the profile cannot connect before a user name and a password are stored. */
export function loginMissing(p: Pick<VPNProfile, "needs_login" | "username_set" | "password_set">): boolean {
  return p.needs_login && !(p.username_set && p.password_set);
}
