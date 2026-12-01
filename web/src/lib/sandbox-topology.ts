// Pure data shaping for the System > Sandbox page: turns the payload of
// GET /api/sandbox/overview into the model the topology view renders. No React,
// no i18n and no clock of its own, so it runs under plain `node --test`.

export interface SandboxComponent {
  name: string;
  state: string;
  ready: boolean;
  reason?: string;
  started_at?: string;
  node?: string;
  ip?: string;
}

export interface SandboxEgressEntry {
  ts: string;
  host: string;
  port: number;
  resolved_ip?: string;
  protocol?: string;
  decision: string;
  bytes: number;
}

export interface SandboxEgress {
  available: boolean;
  allow: number;
  deny: number;
  truncated: boolean;
  entries: SandboxEgressEntry[];
}

export interface SandboxTask {
  task_id: string;
  tracked: boolean;
  worker: SandboxComponent;
  proxy: SandboxComponent;
  proxy_ip?: string;
  scope_domains: string[];
  scope_cidrs: string[];
  scope_hash?: string;
  /**
   * Optional, from newer runners: whether the scope above is known at all, and whether it is
   * the one last applied rather than read from a running proxy.
   */
  scope_known?: boolean;
  scope_source?: string;
  network_policies?: string[];
  network?: string;
  task_name?: string;
  task_status?: string;
  egress: SandboxEgress;
  /** Scaling fields; absent on a runner or backend without scaling. */
  scaling_state?: string;
  in_flight?: number;
  last_activity?: string;
  idle_expires_at?: string;
}

export interface SandboxScaleEvent {
  time: string;
  task_id: string;
  kind: string;
  reason: string;
  duration_ms?: number;
  queue_ms?: number;
  /** Set on a failed scale-up (kind scale_up_failed). */
  error?: string;
}

export interface SandboxScaling {
  supported: boolean;
  idle_timeout_seconds: number;
  max_active: number;
  queue_timeout_seconds: number;
  active: number;
  starting: number;
  queued: number;
  scaled_to_zero: number;
  cold_start: { count: number; last_ms: number; p50_ms: number; p95_ms: number; samples_ms: number[] };
  /** Optional, from newer runners: counts of every scale event since `since`. */
  totals?: { scale_ups: number; scale_downs: number; scale_up_failures: number; since?: string };
  /** Optional: history, totals and cold starts survive a runner restart. */
  persisted?: boolean;
  events: SandboxScaleEvent[];
}

export interface SandboxOverview {
  mode: string;
  runner: {
    configured: boolean;
    ok: boolean;
    backend_ok: boolean;
    workers: number;
    version?: string;
    error?: string;
  };
  backend?: string;
  namespace?: string;
  status_supported: boolean;
  status_error?: string;
  tasks: SandboxTask[];
  tasks_truncated: boolean;
  scaling?: SandboxScaling;
  generated_at: string;
}

/** ok: running and ready. pending: on its way up or down. error: failed. missing: no object. */
export type Tone = "ok" | "pending" | "error" | "missing";

/**
 * Why the view is not (fully) live, most severe first:
 * off: ARTEX_SANDBOX=off. unconfigured: no runner client. runner_down: runner unreachable or
 * rejecting the panel. backend_down: runner up, its Docker/Kubernetes API is not.
 * status_unsupported: the runner cannot list tasks. status_error: listing failed. ok: live.
 */
export type SandboxCondition =
  | "off"
  | "unconfigured"
  | "runner_down"
  | "backend_down"
  | "status_unsupported"
  | "status_error"
  | "ok";

export interface ComponentModel {
  name: string;
  state: string;
  tone: Tone;
  ready: boolean;
  reason: string;
  /** Milliseconds since the component started; null when it has not started or the time is unusable. */
  ageMs: number | null;
  node: string;
  ip: string;
}

export interface EgressEntryModel {
  key: string;
  ts: string;
  host: string;
  port: number;
  resolvedIp: string;
  protocol: string;
  allowed: boolean;
  bytes: number;
}

/** unknown: the runner reported no scaling state for the task. */
export type ScalingState = "active" | "starting" | "queued" | "scaled_to_zero" | "unknown";

export interface TaskScalingModel {
  state: ScalingState;
  inFlight: number;
  /** Milliseconds since the last command started or ended, at the time of the snapshot. */
  idleForMs: number | null;
  /** Milliseconds until the idle scale-down, at the time of the snapshot; null when none is due. */
  idleRemainingMs: number | null;
}

/**
 * One word for the state of a task's sandbox, in the order an operator cares:
 * failed: a pod failed. not_created: pods are absent though nothing scaled them down.
 * starting: pods are coming up. queued: waiting for a capacity slot. healthy: worker and
 * proxy running and ready. scaled_to_zero: no pods on purpose.
 */
export type TaskHealth = "failed" | "not_created" | "starting" | "queued" | "healthy" | "scaled_to_zero";

/**
 * listed: the runner reported what the proxy allows. empty: it reported an empty scope, so
 * the proxy denies everything. unknown: nothing was reported and that cannot be trusted as
 * "empty" (no proxy is running to hold a scope, or the proxy did allow connections).
 */
export type ScopeState = "listed" | "empty" | "unknown";

export interface TaskModel {
  id: string;
  name: string;
  status: string;
  tracked: boolean;
  tone: Tone;
  health: TaskHealth;
  worker: ComponentModel;
  proxy: ComponentModel;
  /** Whether the worker can currently reach its proxy, and the proxy the outside. */
  workerLink: Tone;
  egressLink: Tone;
  proxyAddr: string;
  scope: {
    state: ScopeState;
    /** The scope is the one last applied to a proxy that is not running now. */
    stale: boolean;
    chips: { kind: "domain" | "cidr"; value: string }[];
    hidden: number;
    total: number;
    hash: string;
  };
  policies: string[];
  network: string;
  egress: {
    available: boolean;
    allow: number;
    deny: number;
    truncated: boolean;
    /** Newest first. */
    entries: EgressEntryModel[];
    /** Epoch milliseconds of the newest decision; null without one. */
    lastAt: number | null;
  };
  scaling: TaskScalingModel;
  /** Scaled to zero on purpose: its missing pods are expected, not a fault. */
  ghost: boolean;
  /** What is moving right now: a command in flight, and egress decisions in the last moments. */
  activity: { executing: boolean; recentAllow: boolean; recentDeny: boolean };
}

export interface ScaleEventModel {
  key: string;
  time: string;
  /** Milliseconds before the snapshot; null when the time is unusable. */
  agoMs: number | null;
  taskId: string;
  taskName: string;
  /** A scale-up, also one that failed. */
  up: boolean;
  /** The scale-up gave up; `error` says why when the runner did. */
  failed: boolean;
  error: string;
  reason: string;
  durationMs: number;
  queueMs: number;
}

/** ok: room left. high: at least 80% used. full: at the cap. */
export type CapacityLevel = "ok" | "high" | "full";

export interface ScalingModel {
  /** The runner sent a scaling object at all. */
  available: boolean;
  /** Its backend scales tasks (Kubernetes); false for Docker. */
  supported: boolean;
  idleTimeoutMs: number;
  queueTimeoutMs: number;
  /** max is null without a cap, and then so is ratio. */
  capacity: { used: number; max: number | null; ratio: number | null; level: CapacityLevel };
  starting: number;
  queued: number;
  scaledToZero: number;
  coldStart: { count: number; lastMs: number; p50Ms: number; p95Ms: number; samples: number[] };
  /** Every scale event since `sinceAt` (epoch milliseconds); null from a runner that does not count them. */
  totals: { scaleUps: number; scaleDowns: number; failures: number; sinceAt: number | null } | null;
  /** The history survives a runner restart. */
  persisted: boolean;
  /** Newest first. */
  events: ScaleEventModel[];
}

export interface TopologyModel {
  condition: SandboxCondition;
  errorCode: string;
  mode: string;
  backend: string;
  /** The runner drives plain Docker containers: no pods, nodes, namespace, NetworkPolicies or scaling. */
  docker: boolean;
  namespace: string;
  runner: { tone: Tone; version: string; workers: number };
  tasks: TaskModel[];
  tasksTruncated: boolean;
  /** The server's clock when the snapshot was taken (epoch milliseconds); the browser's without one. */
  ref: number;
  /**
   * tasks counts every listed task. withPods the ones that have at least one pod or container,
   * healthy the ones whose worker and proxy are both ready, attention the ones that are failed or
   * missing pods they should have. running is kept for older callers: tasks not scaled to zero.
   */
  totals: {
    tasks: number;
    running: number;
    withPods: number;
    healthy: number;
    starting: number;
    queued: number;
    scaledToZero: number;
    attention: number;
    allow: number;
    deny: number;
  };
  scaling: ScalingModel;
}

export const MAX_SCOPE_CHIPS = 12;
export const MAX_FEED_ENTRIES = 50;
export const MAX_SCALE_EVENTS = 50;
export const MAX_COLD_START_SAMPLES = 40;
/** An egress decision this recent animates its link. */
export const RECENT_EGRESS_MS = 15_000;

const OK_STATES = new Set(["running"]);
const PENDING_STATES = new Set(["pending", "created", "restarting", "terminating", "removing", "containercreating"]);
const MISSING_STATES = new Set(["missing", ""]);

/** Maps a Kubernetes pod phase or a Docker container state, plus readiness, to a tone. */
export function componentTone(c: Partial<SandboxComponent> | null | undefined): Tone {
  const state = String(c?.state ?? "")
    .trim()
    .toLowerCase();
  if (MISSING_STATES.has(state)) return "missing";
  if (PENDING_STATES.has(state)) return "pending";
  // Running but not ready is still coming up (readiness probe, network policy).
  if (OK_STATES.has(state)) return c?.ready ? "ok" : "pending";
  // failed, succeeded, exited, dead, paused, unknown, and anything unrecognised.
  return "error";
}

const TONE_RANK: Record<Tone, number> = { ok: 0, pending: 1, missing: 2, error: 3 };

export function worstTone(...tones: Tone[]): Tone {
  let worst: Tone = "ok";
  for (const tone of tones) if (TONE_RANK[tone] > TONE_RANK[worst]) worst = tone;
  return worst;
}

/** Milliseconds from an RFC 3339 start time to `now`; null for a missing, invalid or future time. */
export function ageMs(startedAt: string | null | undefined, now: number): number | null {
  if (!startedAt) return null;
  const started = Date.parse(startedAt);
  // Docker reports 0001-01-01T00:00:00Z for a container that never started.
  if (!Number.isFinite(started) || started <= 0) return null;
  const age = now - started;
  return age >= 0 ? age : null;
}

function strings(v: unknown): string[] {
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string" && x.trim() !== "") : [];
}

function count(v: unknown): number {
  return typeof v === "number" && Number.isFinite(v) && v > 0 ? Math.floor(v) : 0;
}

function componentModel(c: Partial<SandboxComponent> | null | undefined, now: number): ComponentModel {
  const tone = componentTone(c);
  return {
    name: String(c?.name ?? ""),
    state: tone === "missing" ? "Missing" : String(c?.state ?? ""),
    tone,
    ready: tone === "ok",
    reason: String(c?.reason ?? ""),
    ageMs: tone === "missing" ? null : ageMs(c?.started_at, now),
    node: String(c?.node ?? ""),
    ip: String(c?.ip ?? ""),
  };
}

/** Newest-first feed. Entries that are not a plain allow/deny decision are dropped. */
export function egressFeed(taskId: string, entries: unknown, limit = MAX_FEED_ENTRIES): EgressEntryModel[] {
  if (!Array.isArray(entries)) return [];
  const out: EgressEntryModel[] = [];
  const seen = new Map<string, number>();
  // The API sends oldest first, in file order: walk backwards. Timestamps have nanosecond
  // resolution, so a key rarely repeats; when it does, a per-key counter keeps keys unique
  // without tying them to the position in a window that moves on every poll.
  for (let i = entries.length - 1; i >= 0 && out.length < limit; i--) {
    const e = entries[i] as Partial<SandboxEgressEntry> | null;
    if (!e || (e.decision !== "allow" && e.decision !== "deny")) continue;
    const ts = String(e.ts ?? "");
    const host = String(e.host ?? "");
    const port = count(e.port);
    const base = `${taskId}|${ts}|${host}|${port}|${e.decision}`;
    const n = seen.get(base) ?? 0;
    seen.set(base, n + 1);
    out.push({
      key: `${base}|${n}`,
      ts,
      host,
      port,
      resolvedIp: String(e.resolved_ip ?? ""),
      protocol: String(e.protocol ?? ""),
      allowed: e.decision === "allow",
      bytes: count(e.bytes),
    });
  }
  return out;
}

/** Task ids are usually numeric: order 2 before 10, and keep non-numeric ids after, alphabetically. */
export function compareTaskIds(a: string, b: string): number {
  const na = /^\d+$/.test(a) ? Number(a) : null;
  const nb = /^\d+$/.test(b) ? Number(b) : null;
  if (na !== null && nb !== null) return na - nb || a.localeCompare(b);
  if (na !== null) return -1;
  if (nb !== null) return 1;
  if (a === b) return 0;
  return a < b ? -1 : 1;
}

const SCALING_STATES = new Set<ScalingState>(["active", "starting", "queued", "scaled_to_zero"]);

function taskScaling(task: Partial<SandboxTask>, ref: number): TaskScalingModel {
  const raw = String(task.scaling_state ?? "") as ScalingState;
  const state = SCALING_STATES.has(raw) ? raw : "unknown";
  const expires = Date.parse(String(task.idle_expires_at ?? ""));
  const last = Date.parse(String(task.last_activity ?? ""));
  return {
    state,
    inFlight: count(task.in_flight),
    idleForMs: Number.isFinite(last) && last > 0 && ref >= last ? ref - last : null,
    // Only an active task with nothing running is on its way to zero.
    idleRemainingMs: state === "active" && Number.isFinite(expires) && expires > 0 ? Math.max(expires - ref, 0) : null,
  };
}

function recent(entries: EgressEntryModel[], allowed: boolean, ref: number): boolean {
  return entries.some((e) => {
    if (e.allowed !== allowed) return false;
    const at = Date.parse(e.ts);
    return Number.isFinite(at) && ref - at >= 0 && ref - at <= RECENT_EGRESS_MS;
  });
}

function taskHealth(tone: Tone, worker: Tone, proxy: Tone, state: ScalingState): TaskHealth {
  if (state === "scaled_to_zero") return "scaled_to_zero";
  if (tone === "error") return "failed";
  if (state === "queued") return "queued";
  if (tone === "ok") return "healthy";
  if (tone === "pending" || state === "starting") return "starting";
  // A pod is absent and nothing says it should be: one half is up, or the runner lost track.
  return worker === "missing" && proxy === "missing" && state === "unknown" ? "not_created" : "failed";
}

function scopeState(task: Partial<SandboxTask>, total: number, proxy: Tone, allow: number): ScopeState {
  if (total > 0) return "listed";
  if (task.scope_known === true) return "empty";
  if (task.scope_known === false) return "unknown";
  // Older runners read the scope off the running proxy: without one there is nothing to read,
  // and a proxy that let connections through evidently had a scope.
  return proxy === "missing" || allow > 0 ? "unknown" : "empty";
}

function taskModel(task: Partial<SandboxTask>, now: number, ref: number): TaskModel {
  const id = String(task.task_id ?? "");
  const worker = componentModel(task.worker, now);
  const proxy = componentModel(task.proxy, now);
  const domains = strings(task.scope_domains);
  const cidrs = strings(task.scope_cidrs);
  const all = [
    ...domains.map((value) => ({ kind: "domain" as const, value })),
    ...cidrs.map((value) => ({ kind: "cidr" as const, value })),
  ];
  const egress = task.egress ?? ({} as Partial<SandboxEgress>);
  // The worker reaches the proxy only when both ends are up; the proxy reaches out only when it is up.
  const workerLink = worstTone(worker.tone, proxy.tone);
  const scaling = taskScaling(task, ref);
  const entries = egressFeed(id, egress.entries);
  const ghost = scaling.state === "scaled_to_zero";
  const allow = count(egress.allow);
  // The feed is in file order, which is time order unless a timestamp is unusable: take the latest valid one.
  const lastAt = entries.reduce((latest, e) => {
    const at = Date.parse(e.ts);
    return Number.isFinite(at) && at > latest ? at : latest;
  }, 0);
  return {
    id,
    name: String(task.task_name ?? ""),
    status: String(task.task_status ?? ""),
    tracked: task.tracked === true,
    tone: workerLink,
    health: taskHealth(workerLink, worker.tone, proxy.tone, scaling.state),
    worker,
    proxy,
    workerLink,
    egressLink: proxy.tone,
    proxyAddr: String(task.proxy_ip ?? ""),
    scope: {
      state: scopeState(task, all.length, proxy.tone, allow),
      stale: all.length > 0 && (task.scope_source === "last_applied" || proxy.tone === "missing"),
      chips: all.slice(0, MAX_SCOPE_CHIPS),
      hidden: Math.max(all.length - MAX_SCOPE_CHIPS, 0),
      total: all.length,
      hash: String(task.scope_hash ?? ""),
    },
    policies: strings(task.network_policies),
    network: String(task.network ?? ""),
    egress: {
      available: egress.available === true,
      allow,
      deny: count(egress.deny),
      truncated: egress.truncated === true,
      entries,
      lastAt: lastAt > 0 ? lastAt : null,
    },
    scaling,
    ghost,
    activity: {
      // A queued command is waiting for a slot, not running.
      executing: scaling.inFlight > 0 && scaling.state !== "queued",
      recentAllow: recent(entries, true, ref),
      recentDeny: recent(entries, false, ref),
    },
  };
}

function scalingModel(raw: unknown, tasks: TaskModel[], ref: number): ScalingModel {
  const s = (raw && typeof raw === "object" ? raw : null) as Partial<SandboxScaling> | null;
  const names = new Map(tasks.map((task) => [task.id, task.name]));
  const max = count(s?.max_active);
  const used = count(s?.active);
  const ratio = max > 0 ? Math.min(used / max, 1) : null;
  let level: CapacityLevel = "ok";
  if (ratio !== null && ratio >= 1) level = "full";
  else if (ratio !== null && ratio >= 0.8) level = "high";
  const cold = (s?.cold_start ?? {}) as Partial<SandboxScaling["cold_start"]>;
  const samples = (Array.isArray(cold.samples_ms) ? cold.samples_ms : [])
    .filter((v): v is number => typeof v === "number" && Number.isFinite(v) && v >= 0)
    .slice(-MAX_COLD_START_SAMPLES);
  const events: ScaleEventModel[] = [];
  const seen = new Map<string, number>();
  const list = Array.isArray(s?.events) ? s.events : [];
  // Oldest first on the wire: walk backwards, with the same stable keys as the egress feed.
  for (let i = list.length - 1; i >= 0 && events.length < MAX_SCALE_EVENTS; i--) {
    const e = list[i] as Partial<SandboxScaleEvent> | null;
    if (!e || !SCALE_KINDS.has(String(e.kind)) || typeof e.task_id !== "string" || !e.task_id) continue;
    const time = String(e.time ?? "");
    const at = Date.parse(time);
    const base = `${e.task_id}|${time}|${e.kind}`;
    const n = seen.get(base) ?? 0;
    seen.set(base, n + 1);
    events.push({
      key: `${base}|${n}`,
      time,
      agoMs: Number.isFinite(at) && at > 0 ? Math.max(ref - at, 0) : null,
      taskId: e.task_id,
      taskName: names.get(e.task_id) ?? "",
      up: e.kind !== "scale_down",
      failed: e.kind === "scale_up_failed",
      error: e.kind === "scale_up_failed" ? String(e.error ?? "") : "",
      reason: String(e.reason ?? ""),
      durationMs: count(e.duration_ms),
      queueMs: count(e.queue_ms),
    });
  }
  return {
    available: s !== null,
    supported: s?.supported === true,
    idleTimeoutMs: count(s?.idle_timeout_seconds) * 1000,
    queueTimeoutMs: count(s?.queue_timeout_seconds) * 1000,
    capacity: { used, max: max > 0 ? max : null, ratio, level },
    starting: count(s?.starting),
    queued: count(s?.queued),
    scaledToZero: count(s?.scaled_to_zero),
    coldStart: {
      count: count(cold.count),
      lastMs: count(cold.last_ms),
      p50Ms: count(cold.p50_ms),
      p95Ms: count(cold.p95_ms),
      samples,
    },
    totals: scaleTotals(s?.totals),
    persisted: s?.persisted === true,
    events,
  };
}

const SCALE_KINDS = new Set(["scale_up", "scale_down", "scale_up_failed"]);

function scaleTotals(raw: unknown): ScalingModel["totals"] {
  if (!raw || typeof raw !== "object") return null;
  const totals = raw as Partial<NonNullable<SandboxScaling["totals"]>>;
  const since = Date.parse(String(totals.since ?? ""));
  return {
    scaleUps: count(totals.scale_ups),
    scaleDowns: count(totals.scale_downs),
    failures: count(totals.scale_up_failures),
    sinceAt: Number.isFinite(since) && since > 0 ? since : null,
  };
}

function conditionOf(o: Partial<SandboxOverview>): { condition: SandboxCondition; errorCode: string } {
  const runner = o.runner ?? ({} as Partial<SandboxOverview["runner"]>);
  if (o.mode !== "required") return { condition: "off", errorCode: "" };
  if (!runner.configured) return { condition: "unconfigured", errorCode: "" };
  if (runner.error === "backend_unavailable") return { condition: "backend_down", errorCode: runner.error };
  if (runner.error) return { condition: "runner_down", errorCode: runner.error };
  if (!runner.ok || !runner.backend_ok) return { condition: "backend_down", errorCode: "" };
  if (o.status_error === "unsupported" || (!o.status_error && !o.status_supported))
    return { condition: "status_unsupported", errorCode: "unsupported" };
  if (o.status_error) return { condition: "status_error", errorCode: o.status_error };
  return { condition: "ok", errorCode: "" };
}

/**
 * Builds the view model. Accepts anything (the mock fallback answers `{}`, an old panel
 * may omit fields) and never throws: what is missing renders as absent, not as healthy.
 */
export function buildTopology(overview: unknown, now: number): TopologyModel {
  const o = (overview && typeof overview === "object" ? overview : {}) as Partial<SandboxOverview>;
  const { condition, errorCode } = conditionOf(o);
  const runner = o.runner ?? ({} as Partial<SandboxOverview["runner"]>);
  // Activity and countdowns compare server timestamps with the server's own clock
  // (generated_at), so a browser clock that is off does not skew them.
  const generated = Date.parse(String(o.generated_at ?? ""));
  const ref = Number.isFinite(generated) && generated > 0 ? generated : now;
  const tasks = (Array.isArray(o.tasks) ? o.tasks : [])
    .filter((task): task is SandboxTask => !!task && typeof task === "object" && typeof task.task_id === "string")
    .filter((task) => task.task_id !== "")
    .map((task) => taskModel(task, now, ref))
    .sort((a, b) => compareTaskIds(a.id, b.id));
  let runnerTone: Tone = "ok";
  if (condition === "off" || condition === "unconfigured") runnerTone = "missing";
  else if (condition === "runner_down" || condition === "backend_down") runnerTone = "error";
  return {
    condition,
    errorCode,
    mode: o.mode === "required" ? "required" : "off",
    backend: String(o.backend ?? ""),
    docker: String(o.backend ?? "").toLowerCase() === "docker",
    namespace: String(o.namespace ?? ""),
    runner: { tone: runnerTone, version: String(runner.version ?? ""), workers: count(runner.workers) },
    tasks,
    tasksTruncated: o.tasks_truncated === true,
    scaling: scalingModel(o.scaling, tasks, ref),
    ref,
    totals: {
      tasks: tasks.length,
      running: tasks.filter((task) => !task.ghost).length,
      withPods: tasks.filter((task) => task.worker.tone !== "missing" || task.proxy.tone !== "missing").length,
      healthy: tasks.filter((task) => task.health === "healthy").length,
      starting: tasks.filter((task) => task.health === "starting").length,
      queued: tasks.filter((task) => task.health === "queued").length,
      scaledToZero: tasks.filter((task) => task.health === "scaled_to_zero").length,
      attention: tasks.filter((task) => task.health === "failed" || task.health === "not_created").length,
      allow: tasks.reduce((n, task) => n + task.egress.allow, 0),
      deny: tasks.reduce((n, task) => n + task.egress.deny, 0),
    },
  };
}

/** Time left before the idle scale-down, `elapsedMs` after the snapshot was taken. */
export function idleRemaining(task: TaskModel, elapsedMs: number): number | null {
  if (task.scaling.idleRemainingMs === null || task.scaling.inFlight > 0) return null;
  return Math.max(task.scaling.idleRemainingMs - Math.max(elapsedMs, 0), 0);
}

export type SortDirection = "asc" | "desc";

export const TASK_SORT_FIELDS = ["task", "state", "idle", "allowed", "denied", "activity"] as const;
export type TaskSortField = (typeof TASK_SORT_FIELDS)[number];

// What needs a look sorts first when the state column is descending.
const HEALTH_RANK: Record<TaskHealth, number> = {
  failed: 5,
  not_created: 4,
  starting: 3,
  queued: 2,
  healthy: 1,
  scaled_to_zero: 0,
};

/** Epoch milliseconds of the last thing a task did: a command or an egress decision. Null when unknown. */
export function lastActivityAt(task: TaskModel, ref: number): number | null {
  const command = task.scaling.idleForMs === null ? null : ref - task.scaling.idleForMs;
  const egress = task.egress.lastAt;
  if (command === null) return egress;
  if (egress === null) return command;
  return Math.max(command, egress);
}

function nullsLast(a: number | null, b: number | null, sign: number): number {
  if (a === null && b === null) return 0;
  // Unknown values stay at the bottom in both directions.
  if (a === null) return 1;
  if (b === null) return -1;
  return (a - b) * sign;
}

/** A sorted copy. Ties, and unknown values in either direction, fall back to the task id. */
export function sortTasks(
  tasks: TaskModel[],
  field: TaskSortField,
  direction: SortDirection,
  ref: number,
  elapsedMs = 0,
): TaskModel[] {
  const sign = direction === "asc" ? 1 : -1;
  const value = (task: TaskModel): number | null => {
    switch (field) {
      case "state":
        return HEALTH_RANK[task.health];
      case "idle":
        return idleRemaining(task, elapsedMs);
      case "allowed":
        return task.egress.allow;
      case "denied":
        return task.egress.deny;
      case "activity":
        return lastActivityAt(task, ref);
      default:
        return null;
    }
  };
  return [...tasks].sort((a, b) => {
    if (field === "task") return compareTaskIds(a.id, b.id) * sign;
    const order = nullsLast(value(a), value(b), sign);
    return order !== 0 ? order : compareTaskIds(a.id, b.id);
  });
}

/** One egress decision with the task it belongs to. */
export interface EgressRow extends EgressEntryModel {
  taskId: string;
  taskName: string;
  /** Epoch milliseconds; null for an unusable timestamp. */
  at: number | null;
}

export type DecisionFilter = "all" | "allow" | "deny";

export interface EgressFilter {
  decision: DecisionFilter;
  /** Empty for every task. */
  taskId: string;
  /** Case-insensitive; matches host, host:port, resolved address, protocol, task id and task name. */
  query: string;
}

/** Every decision in the feeds of the given tasks, newest first. */
export function egressRows(tasks: TaskModel[]): EgressRow[] {
  const rows: EgressRow[] = [];
  for (const task of tasks) {
    for (const e of task.egress.entries) {
      const at = Date.parse(e.ts);
      rows.push({ ...e, taskId: task.id, taskName: task.name, at: Number.isFinite(at) && at > 0 ? at : null });
    }
  }
  return rows.sort((a, b) => (b.at ?? 0) - (a.at ?? 0) || (a.key < b.key ? -1 : 1));
}

export function filterEgress(rows: EgressRow[], filter: Partial<EgressFilter>): EgressRow[] {
  const decision = filter.decision ?? "all";
  const taskId = filter.taskId ?? "";
  const query = (filter.query ?? "").trim().toLowerCase();
  return rows.filter((row) => {
    if (decision !== "all" && row.allowed !== (decision === "allow")) return false;
    if (taskId && row.taskId !== taskId) return false;
    if (!query) return true;
    return [row.host, `${row.host}:${row.port}`, row.resolvedIp, row.protocol, `#${row.taskId}`, row.taskName].some(
      (field) => field.toLowerCase().includes(query),
    );
  });
}

/** Every decision for one destination (host and port) with one outcome. */
export interface DestinationModel {
  key: string;
  host: string;
  port: number;
  allowed: boolean;
  count: number;
  bytes: number;
  /** Newest decision: its timestamp as sent, and as epoch milliseconds. */
  lastTs: string;
  lastAt: number | null;
  /** Sorted task ids that connected there. */
  taskIds: string[];
  protocols: string[];
  resolvedIps: string[];
  /** Newest first. */
  entries: EgressRow[];
}

/**
 * Folds decisions into one row per destination and outcome, so forty requests to one
 * host read as one line. The result is ordered by the newest decision first.
 */
export function groupDestinations(rows: EgressRow[]): DestinationModel[] {
  const groups = new Map<string, DestinationModel>();
  for (const row of rows) {
    const host = row.host.toLowerCase();
    const key = `${row.allowed ? "allow" : "deny"}|${host}|${row.port}`;
    let g = groups.get(key);
    if (!g) {
      g = {
        key,
        host,
        port: row.port,
        allowed: row.allowed,
        count: 0,
        bytes: 0,
        lastTs: "",
        lastAt: null,
        taskIds: [],
        protocols: [],
        resolvedIps: [],
        entries: [],
      };
      groups.set(key, g);
    }
    g.count++;
    g.bytes += row.bytes;
    g.entries.push(row);
    if (row.at !== null && (g.lastAt === null || row.at > g.lastAt)) {
      g.lastAt = row.at;
      g.lastTs = row.ts;
    }
    if (!g.taskIds.includes(row.taskId)) g.taskIds.push(row.taskId);
    if (row.protocol && !g.protocols.includes(row.protocol)) g.protocols.push(row.protocol);
    if (row.resolvedIp && !g.resolvedIps.includes(row.resolvedIp)) g.resolvedIps.push(row.resolvedIp);
  }
  const out = [...groups.values()];
  for (const g of out) {
    g.taskIds.sort(compareTaskIds);
    g.entries.sort((a, b) => (b.at ?? 0) - (a.at ?? 0));
  }
  return sortDestinations(out, "last", "desc");
}

export const DESTINATION_SORT_FIELDS = ["destination", "decision", "count", "bytes", "last"] as const;
export type DestinationSortField = (typeof DESTINATION_SORT_FIELDS)[number];

function compareDestination(a: DestinationModel, b: DestinationModel): number {
  if (a.host !== b.host) return a.host < b.host ? -1 : 1;
  if (a.port !== b.port) return a.port - b.port;
  return Number(a.allowed) - Number(b.allowed);
}

/** A sorted copy. Ties fall back to host, port and outcome, so the order is stable across polls. */
export function sortDestinations(
  list: DestinationModel[],
  field: DestinationSortField,
  direction: SortDirection,
): DestinationModel[] {
  const sign = direction === "asc" ? 1 : -1;
  const order = (a: DestinationModel, b: DestinationModel): number => {
    switch (field) {
      case "destination":
        return compareDestination(a, b) * sign;
      case "decision":
        // Ascending puts refused traffic first: it is what an operator looks for.
        return (Number(a.allowed) - Number(b.allowed)) * sign;
      case "count":
        return (a.count - b.count) * sign;
      case "bytes":
        return (a.bytes - b.bytes) * sign;
      default:
        return nullsLast(a.lastAt, b.lastAt, sign);
    }
  };
  return [...list].sort((a, b) => {
    const primary = order(a, b);
    return primary !== 0 ? primary : compareDestination(a, b);
  });
}

/** Totals of a destination list, for the filter counts and the bar scale. */
export function destinationTotals(list: DestinationModel[]): {
  destinations: number;
  allow: number;
  deny: number;
  maxCount: number;
} {
  let allow = 0;
  let deny = 0;
  let maxCount = 0;
  for (const g of list) {
    if (g.allowed) allow += g.count;
    else deny += g.count;
    if (g.count > maxCount) maxCount = g.count;
  }
  return { destinations: list.length, allow, deny, maxCount };
}

/**
 * A compact age: 8s, 12m, 3h 05m, 2d 4h. Returns the parts so the caller can translate
 * "ago"; null for a negative or unusable duration.
 */
export function compactAge(ms: number | null): string | null {
  if (ms === null || !Number.isFinite(ms) || ms < 0) return null;
  const s = Math.floor(ms / 1000);
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h ${String(m % 60).padStart(2, "0")}m`;
  return `${Math.floor(h / 24)}d ${h % 24}h`;
}

export interface SparkPoint {
  x: number;
  y: number;
  value: number;
}

/**
 * Lays samples out left to right in a width x height box with `pad` on every side.
 * The scale starts at zero so the height of a point is its duration; a single
 * sample sits in the middle.
 */
export function sparkline(
  samples: number[],
  width: number,
  height: number,
  pad = 4,
): { points: SparkPoint[]; path: string; max: number } {
  const values = samples.filter((v) => Number.isFinite(v) && v >= 0);
  const max = values.reduce((m, v) => Math.max(m, v), 0);
  const innerW = Math.max(width - 2 * pad, 0);
  const innerH = Math.max(height - 2 * pad, 0);
  const points = values.map((value, i) => ({
    x: pad + (values.length === 1 ? innerW / 2 : (innerW * i) / (values.length - 1)),
    y: pad + (max > 0 ? innerH * (1 - value / max) : innerH),
    value,
  }));
  const path = points.map((p, i) => `${i === 0 ? "M" : "L"}${p.x.toFixed(1)} ${p.y.toFixed(1)}`).join(" ");
  return { points, path, max };
}

export type GraphNodeKind = "panel" | "runner" | "task" | "worker" | "proxy" | "internet" | "blocked";

export interface GraphNode {
  id: string;
  kind: GraphNodeKind;
  /** Absolute position, or relative to `parent` when that is set. */
  x: number;
  y: number;
  width: number;
  height: number;
  parent?: string;
  taskId?: string;
  tone: Tone;
  ghost: boolean;
}

/** control: panel and runner. link: worker to proxy. egress: allowed traffic. denied: refused traffic. */
export type GraphEdgeKind = "control" | "link" | "egress" | "denied";

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  kind: GraphEdgeKind;
  tone: Tone;
  animated: boolean;
  ghost: boolean;
  /** Denied or allowed connection count on an egress edge. */
  count: number;
  /** The task an edge belongs to; absent on the panel to runner link. */
  taskId?: string;
}

export const GRAPH = { nodeW: 200, nodeH: 76, colGap: 70, rowGap: 16, groupPad: 14, groupHead: 34 } as const;

/**
 * Lays the topology out as a left-to-right graph: panel, runner, one group per task
 * holding its worker and proxy, then the Internet and (when anything was refused)
 * a Blocked sink. Positions are deterministic, so polling never moves a node.
 */
export function buildGraph(model: TopologyModel): {
  nodes: GraphNode[];
  edges: GraphEdge[];
  width: number;
  height: number;
} {
  const { nodeW, nodeH, colGap, rowGap, groupPad, groupHead } = GRAPH;
  const groupW = 2 * nodeW + colGap + 2 * groupPad;
  const groupH = nodeH + groupHead + groupPad;
  const rows = Math.max(model.tasks.length, 1);
  const height = rows * groupH + (rows - 1) * rowGap;
  const mid = (height - nodeH) / 2;
  const xRunner = nodeW + colGap;
  const xGroup = xRunner + nodeW + colGap;
  const xSink = xGroup + groupW + colGap;
  const anyDeny = model.tasks.some((task) => task.egress.deny > 0);
  const anyUp = model.tasks.some((task) => task.egressLink === "ok");

  const nodes: GraphNode[] = [
    { id: "panel", kind: "panel", x: 0, y: mid, width: nodeW, height: nodeH, tone: "ok", ghost: false },
    {
      id: "runner",
      kind: "runner",
      x: xRunner,
      y: mid,
      width: nodeW,
      height: nodeH,
      tone: model.runner.tone,
      ghost: false,
    },
  ];
  const edges: GraphEdge[] = [
    {
      id: "panel>runner",
      source: "panel",
      target: "runner",
      kind: "control",
      tone: model.runner.tone,
      animated: false,
      ghost: false,
      count: 0,
    },
  ];
  model.tasks.forEach((task, i) => {
    const group = `task:${task.id}`;
    const worker = `worker:${task.id}`;
    const proxy = `proxy:${task.id}`;
    const y = i * (groupH + rowGap);
    nodes.push(
      {
        id: group,
        kind: "task",
        x: xGroup,
        y,
        width: groupW,
        height: groupH,
        taskId: task.id,
        tone: task.tone,
        ghost: task.ghost,
      },
      {
        id: worker,
        kind: "worker",
        x: groupPad,
        y: groupHead,
        width: nodeW,
        height: nodeH,
        parent: group,
        taskId: task.id,
        tone: task.worker.tone,
        ghost: task.ghost,
      },
      {
        id: proxy,
        kind: "proxy",
        x: groupPad + nodeW + colGap,
        y: groupHead,
        width: nodeW,
        height: nodeH,
        parent: group,
        taskId: task.id,
        tone: task.proxy.tone,
        ghost: task.ghost,
      },
    );
    const base = { ghost: task.ghost, count: 0, taskId: task.id };
    edges.push(
      // The runner drives the worker: it moves while a command is in flight.
      {
        ...base,
        id: `runner>${worker}`,
        source: "runner",
        target: worker,
        kind: "control",
        tone: task.ghost ? "missing" : worstTone(model.runner.tone, task.worker.tone),
        animated: task.activity.executing,
      },
      {
        ...base,
        id: `${worker}>${proxy}`,
        source: worker,
        target: proxy,
        kind: "link",
        tone: task.workerLink,
        animated: task.activity.executing && task.workerLink === "ok",
      },
      {
        ...base,
        id: `${proxy}>internet`,
        source: proxy,
        target: "internet",
        kind: "egress",
        tone: task.egressLink,
        animated: task.activity.recentAllow,
        count: task.egress.allow,
      },
    );
    if (task.egress.deny > 0)
      edges.push({
        ...base,
        id: `${proxy}>blocked`,
        source: proxy,
        target: "blocked",
        kind: "denied",
        tone: "error",
        animated: task.activity.recentDeny,
        count: task.egress.deny,
      });
  });
  const sinkY = anyDeny ? mid - (nodeH + rowGap) / 2 : mid;
  nodes.push({
    id: "internet",
    kind: "internet",
    x: xSink,
    y: sinkY,
    width: nodeW,
    height: nodeH,
    tone: anyUp ? "ok" : "missing",
    ghost: false,
  });
  if (anyDeny)
    nodes.push({
      id: "blocked",
      kind: "blocked",
      x: xSink,
      y: sinkY + nodeH + rowGap,
      width: nodeW,
      height: nodeH,
      tone: "error",
      ghost: false,
    });
  return { nodes, edges, width: xSink + nodeW, height: Math.max(height, anyDeny ? 2 * nodeH + rowGap : nodeH) };
}
