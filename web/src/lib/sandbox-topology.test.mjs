import { mockSandboxOverview } from "./mock/sandbox.ts";
import {
  ageMs,
  buildGraph,
  buildTopology,
  compactAge,
  compareTaskIds,
  componentTone,
  destinationTotals,
  egressFeed,
  egressRows,
  filterEgress,
  GRAPH,
  groupDestinations,
  idleRemaining,
  lastActivityAt,
  MAX_COLD_START_SAMPLES,
  MAX_FEED_ENTRIES,
  MAX_SCALE_EVENTS,
  MAX_SCOPE_CHIPS,
  RECENT_EGRESS_MS,
  sortDestinations,
  sortTasks,
  sparkline,
  worstTone,
} from "./sandbox-topology.ts";
import assert from "node:assert/strict";
import test from "node:test";

const NOW = Date.parse("2026-12-01T12:00:00Z");

const pod = (over = {}) => ({ name: "artex-w-x", state: "Running", ready: true, ...over });
const entry = (over = {}) => ({
  ts: "2026-12-01T11:59:00.000000001Z",
  host: "example.com",
  port: 443,
  resolved_ip: "93.184.216.34",
  protocol: "connect",
  decision: "deny",
  bytes: 0,
  ...over,
});
const task = (over = {}) => ({
  task_id: "1",
  tracked: true,
  worker: pod({ started_at: "2026-12-01T11:00:00Z", node: "node-1", ip: "10.42.0.5" }),
  proxy: pod({ name: "artex-p-x", started_at: "2026-12-01T11:30:00Z" }),
  proxy_ip: "10.43.0.9",
  scope_domains: ["example.org"],
  scope_cidrs: ["203.0.113.0/24"],
  scope_hash: "abcd1234",
  network_policies: ["artex-w-x", "artex-p-x"],
  egress: { available: true, allow: 0, deny: 0, truncated: false, entries: [] },
  ...over,
});
const overview = (over = {}) => ({
  mode: "required",
  runner: { configured: true, ok: true, backend_ok: true, workers: 1, version: "v1" },
  backend: "kubernetes",
  namespace: "artex",
  status_supported: true,
  tasks: [task()],
  tasks_truncated: false,
  generated_at: "2026-12-01T12:00:00Z",
  ...over,
});

test("componentTone maps Kubernetes phases and readiness", () => {
  assert.equal(componentTone({ state: "Running", ready: true }), "ok");
  assert.equal(componentTone({ state: "Running", ready: false }), "pending");
  assert.equal(componentTone({ state: "Pending", ready: false }), "pending");
  assert.equal(componentTone({ state: "Terminating", ready: false }), "pending");
  assert.equal(componentTone({ state: "Failed", ready: false }), "error");
  assert.equal(componentTone({ state: "Succeeded", ready: false }), "error");
  assert.equal(componentTone({ state: "Unknown", ready: false }), "error");
  assert.equal(componentTone({ state: "Missing", ready: false }), "missing");
});

test("componentTone maps Docker container states", () => {
  assert.equal(componentTone({ state: "running", ready: true }), "ok");
  assert.equal(componentTone({ state: "created", ready: false }), "pending");
  assert.equal(componentTone({ state: "restarting", ready: false }), "pending");
  assert.equal(componentTone({ state: "removing", ready: false }), "pending");
  assert.equal(componentTone({ state: "exited", ready: false }), "error");
  assert.equal(componentTone({ state: "dead", ready: false }), "error");
  assert.equal(componentTone({ state: "paused", ready: false }), "error");
});

test("componentTone never reports a malformed component as healthy", () => {
  assert.equal(componentTone(undefined), "missing");
  assert.equal(componentTone(null), "missing");
  assert.equal(componentTone({}), "missing");
  assert.equal(componentTone({ state: "", ready: true }), "missing");
  assert.equal(componentTone({ state: "  RUNNING  ", ready: true }), "ok");
  assert.equal(componentTone({ state: "Running" }), "pending");
  assert.equal(componentTone({ state: "something-new", ready: true }), "error");
  assert.equal(componentTone({ state: 42, ready: true }), "error");
});

test("worstTone orders ok < pending < missing < error", () => {
  assert.equal(worstTone(), "ok");
  assert.equal(worstTone("ok", "ok"), "ok");
  assert.equal(worstTone("ok", "pending"), "pending");
  assert.equal(worstTone("pending", "missing"), "missing");
  assert.equal(worstTone("missing", "error", "ok"), "error");
});

test("ageMs handles missing, invalid, future and zero-value times", () => {
  assert.equal(ageMs("2026-12-01T11:00:00Z", NOW), 3_600_000);
  assert.equal(ageMs("2026-12-01T12:00:00Z", NOW), 0);
  assert.equal(ageMs("2026-12-01T11:59:59.500Z", NOW), 500);
  assert.equal(ageMs("", NOW), null);
  assert.equal(ageMs(undefined, NOW), null);
  assert.equal(ageMs(null, NOW), null);
  assert.equal(ageMs("not a date", NOW), null);
  assert.equal(ageMs("2026-12-01T12:00:05Z", NOW), null, "a start time in the future (clock skew) has no age");
  assert.equal(ageMs("0001-01-01T00:00:00Z", NOW), null, "Docker's never-started timestamp");
});

test("compareTaskIds sorts numerically, then non-numeric ids", () => {
  const ids = ["10", "2", "beta", "1", "Alpha", "007", "7", "2a"];
  assert.deepEqual([...ids].sort(compareTaskIds), ["1", "2", "007", "7", "10", "2a", "Alpha", "beta"]);
  assert.equal(compareTaskIds("3", "3"), 0);
  assert.equal(compareTaskIds("x", "x"), 0);
});

test("egressFeed is newest first, bounded, and drops non-decisions", () => {
  const entries = [
    entry({ host: "first.test", ts: "2026-12-01T11:00:00Z", decision: "allow", bytes: 2048 }),
    entry({ host: "junk.test", decision: "maybe" }),
    null,
    "garbage",
    entry({ host: "last.test", ts: "2026-12-01T11:05:00Z" }),
  ];
  const feed = egressFeed("7", entries);
  assert.deepEqual(
    feed.map((e) => e.host),
    ["last.test", "first.test"],
  );
  assert.equal(feed[0].allowed, false);
  assert.equal(feed[1].allowed, true);
  assert.equal(feed[1].bytes, 2048);
  assert.equal(feed[1].resolvedIp, "93.184.216.34");
  assert.equal(feed[1].protocol, "connect");

  const many = Array.from({ length: MAX_FEED_ENTRIES + 30 }, (_, i) => entry({ host: `h${i}.test`, ts: `t${i}` }));
  const bounded = egressFeed("7", many);
  assert.equal(bounded.length, MAX_FEED_ENTRIES);
  assert.equal(bounded[0].host, `h${MAX_FEED_ENTRIES + 29}.test`);
  assert.equal(egressFeed("7", many, 3).length, 3);

  for (const bad of [undefined, null, {}, "x", 5]) assert.deepEqual(egressFeed("7", bad), []);
});

test("egressFeed keys are unique and stable when the window moves", () => {
  const a = entry({ host: "a.test", ts: "t1" });
  const dup = entry({ host: "dup.test", ts: "t2" });
  const before = egressFeed("7", [a, dup, dup]);
  assert.equal(new Set(before.map((e) => e.key)).size, 3, "identical lines still get distinct keys");

  // A new line arrives and the oldest falls out of the window.
  const after = egressFeed("7", [dup, dup, entry({ host: "new.test", ts: "t3" })]);
  const keyOf = (feed, host) => feed.filter((e) => e.host === host).map((e) => e.key);
  assert.deepEqual(keyOf(after, "dup.test"), keyOf(before, "dup.test"));
  // Keys are scoped by task so two cards never share one.
  assert.notEqual(egressFeed("7", [a])[0].key, egressFeed("8", [a])[0].key);
});

test("egressFeed sanitises numeric fields", () => {
  const [e] = egressFeed("7", [entry({ port: "443", bytes: -5, resolved_ip: undefined, protocol: null })]);
  assert.equal(e.port, 0);
  assert.equal(e.bytes, 0);
  assert.equal(e.resolvedIp, "");
  assert.equal(e.protocol, "");
  assert.equal(egressFeed("7", [entry({ bytes: 12.9, port: 8080 })])[0].bytes, 12);
});

test("buildTopology: healthy overview", () => {
  const model = buildTopology(
    overview({
      tasks: [
        task({
          task_name: "Acme",
          task_status: "paused",
          egress: {
            available: true,
            allow: 3,
            deny: 2,
            truncated: true,
            entries: [entry({ decision: "allow" }), entry({ ts: "2026-12-01T11:59:30Z" })],
          },
        }),
      ],
    }),
    NOW,
  );
  assert.equal(model.condition, "ok");
  assert.equal(model.errorCode, "");
  assert.equal(model.mode, "required");
  assert.equal(model.backend, "kubernetes");
  assert.equal(model.namespace, "artex");
  assert.deepEqual(model.runner, { tone: "ok", version: "v1", workers: 1 });
  assert.deepEqual(model.totals, {
    tasks: 1,
    running: 1,
    withPods: 1,
    healthy: 1,
    starting: 0,
    queued: 0,
    scaledToZero: 0,
    attention: 0,
    allow: 3,
    deny: 2,
  });

  const [t] = model.tasks;
  assert.equal(t.id, "1");
  assert.equal(t.name, "Acme");
  assert.equal(t.status, "paused");
  assert.equal(t.tone, "ok");
  assert.equal(t.workerLink, "ok");
  assert.equal(t.egressLink, "ok");
  assert.equal(t.proxyAddr, "10.43.0.9");
  assert.deepEqual(t.worker, {
    name: "artex-w-x",
    state: "Running",
    tone: "ok",
    ready: true,
    reason: "",
    ageMs: 3_600_000,
    node: "node-1",
    ip: "10.42.0.5",
  });
  assert.equal(t.proxy.ageMs, 1_800_000);
  assert.deepEqual(t.scope, {
    state: "listed",
    stale: false,
    chips: [
      { kind: "domain", value: "example.org" },
      { kind: "cidr", value: "203.0.113.0/24" },
    ],
    hidden: 0,
    total: 2,
    hash: "abcd1234",
  });
  assert.deepEqual(t.policies, ["artex-w-x", "artex-p-x"]);
  assert.equal(t.egress.truncated, true);
  assert.equal(t.egress.entries.length, 2);
  assert.equal(t.egress.entries[0].ts, "2026-12-01T11:59:30Z");
});

test("buildTopology: link tones follow the weaker end", () => {
  const cases = [
    // worker, proxy -> task, workerLink, egressLink
    [pod(), pod(), "ok", "ok", "ok"],
    [pod({ state: "Pending", ready: false }), pod(), "pending", "pending", "ok"],
    [pod(), pod({ state: "Missing", ready: false }), "missing", "missing", "missing"],
    [pod({ state: "Failed", ready: false }), pod({ state: "Pending", ready: false }), "error", "error", "pending"],
    [pod({ state: "Missing", ready: false }), pod(), "missing", "missing", "ok"],
    [pod({ ready: false }), pod(), "pending", "pending", "ok"],
  ];
  for (const [worker, proxy, tone, workerLink, egressLink] of cases) {
    const [t] = buildTopology(overview({ tasks: [task({ worker, proxy })] }), NOW).tasks;
    assert.deepEqual(
      [t.tone, t.workerLink, t.egressLink],
      [tone, workerLink, egressLink],
      `${worker.state}/${proxy.state}`,
    );
  }
});

test("buildTopology: a missing component has no age and is not ready", () => {
  const [t] = buildTopology(
    overview({
      tasks: [
        task({ proxy: { name: "artex-p-x", state: "Missing", ready: true, started_at: "2026-12-01T11:00:00Z" } }),
      ],
    }),
    NOW,
  ).tasks;
  assert.equal(t.proxy.state, "Missing");
  assert.equal(t.proxy.ready, false);
  assert.equal(t.proxy.ageMs, null);
  assert.equal(t.proxy.name, "artex-p-x");
});

test("buildTopology: a not-ready component is never shown as ready", () => {
  const [t] = buildTopology(overview({ tasks: [task({ worker: pod({ state: "Pending", ready: true }) })] }), NOW).tasks;
  assert.equal(t.worker.ready, false);
  assert.equal(t.worker.tone, "pending");
});

test("buildTopology: conditions, most severe first", () => {
  const cond = (over) => {
    const m = buildTopology(overview(over), NOW);
    return [m.condition, m.errorCode, m.runner.tone];
  };
  const runner = (over) => ({ configured: true, ok: true, backend_ok: true, workers: 0, ...over });

  assert.deepEqual(cond({ mode: "off", runner: runner({ configured: false, ok: false }) }), ["off", "", "missing"]);
  assert.deepEqual(cond({ mode: "weird" }), ["off", "", "missing"]);
  assert.deepEqual(cond({ runner: runner({ configured: false, ok: false, backend_ok: false }) }), [
    "unconfigured",
    "",
    "missing",
  ]);
  assert.deepEqual(cond({ runner: runner({ ok: false, backend_ok: false, error: "unreachable" }) }), [
    "runner_down",
    "unreachable",
    "error",
  ]);
  assert.deepEqual(cond({ runner: runner({ ok: false, backend_ok: false, error: "unauthorized" }) }), [
    "runner_down",
    "unauthorized",
    "error",
  ]);
  assert.deepEqual(cond({ runner: runner({ ok: false, backend_ok: false, error: "backend_unavailable" }) }), [
    "backend_down",
    "backend_unavailable",
    "error",
  ]);
  assert.deepEqual(cond({ runner: runner({ ok: false, backend_ok: false }) }), ["backend_down", "", "error"]);
  assert.deepEqual(cond({ runner: runner({ ok: true, backend_ok: false }) }), ["backend_down", "", "error"]);
  assert.deepEqual(cond({ status_supported: false, status_error: "unsupported" }), [
    "status_unsupported",
    "unsupported",
    "ok",
  ]);
  assert.deepEqual(cond({ status_supported: false }), ["status_unsupported", "unsupported", "ok"]);
  assert.deepEqual(cond({ status_supported: false, status_error: "unreachable" }), [
    "status_error",
    "unreachable",
    "ok",
  ]);
  assert.deepEqual(cond({}), ["ok", "", "ok"]);
  // A runner error outranks a status error.
  assert.deepEqual(
    cond({ runner: runner({ ok: false, error: "unreachable" }), status_error: "unsupported" })[0],
    "runner_down",
  );
});

test("buildTopology: sorts tasks and totals across them", () => {
  const model = buildTopology(
    overview({
      tasks: [
        task({ task_id: "10", egress: { available: true, allow: 1, deny: 4, truncated: false, entries: [] } }),
        task({ task_id: "2", worker: pod({ state: "Pending", ready: false }) }),
        task({ task_id: "1", egress: { available: true, allow: 5, deny: 0, truncated: false, entries: [] } }),
      ],
      tasks_truncated: true,
    }),
    NOW,
  );
  assert.deepEqual(
    model.tasks.map((t) => t.id),
    ["1", "2", "10"],
  );
  assert.deepEqual(
    { ...model.totals },
    {
      tasks: 3,
      running: 3,
      withPods: 3,
      healthy: 2,
      starting: 1,
      queued: 0,
      scaledToZero: 0,
      attention: 0,
      allow: 6,
      deny: 4,
    },
  );
  assert.equal(model.tasksTruncated, true);
});

test("buildTopology: caps scope chips and reports the remainder", () => {
  const domains = Array.from({ length: MAX_SCOPE_CHIPS + 5 }, (_, i) => `d${i}.test`);
  const [t] = buildTopology(
    overview({ tasks: [task({ scope_domains: domains, scope_cidrs: ["10.0.0.0/8"] })] }),
    NOW,
  ).tasks;
  assert.equal(t.scope.chips.length, MAX_SCOPE_CHIPS);
  assert.equal(t.scope.hidden, 6);
  assert.equal(t.scope.total, MAX_SCOPE_CHIPS + 6);
  assert.ok(t.scope.chips.every((c) => c.kind === "domain"));

  const [empty] = buildTopology(overview({ tasks: [task({ scope_domains: [], scope_cidrs: [] })] }), NOW).tasks;
  assert.deepEqual(empty.scope, { state: "empty", stale: false, chips: [], hidden: 0, total: 0, hash: "abcd1234" });
});

test("buildTopology: tolerates malformed payloads without throwing or inventing health", () => {
  for (const bad of [undefined, null, {}, [], "x", 0, { tasks: "nope" }, { runner: null, tasks: null }]) {
    const m = buildTopology(bad, NOW);
    assert.equal(m.condition, "off");
    assert.deepEqual(m.tasks, []);
    assert.deepEqual(
      [m.totals.tasks, m.totals.running, m.totals.withPods, m.totals.healthy, m.totals.attention],
      [0, 0, 0, 0, 0],
    );
    assert.deepEqual([m.totals.allow, m.totals.deny], [0, 0]);
    assert.equal(m.runner.tone, "missing");
  }

  const m = buildTopology(
    overview({
      tasks: [
        null,
        "task",
        { task_id: 5 },
        { task_id: "" },
        { task_id: "sparse" },
        task({
          task_id: "odd",
          scope_domains: [1, "", " ", "ok.test", null],
          scope_cidrs: "10.0.0.0/8",
          network_policies: null,
          egress: { available: "yes", allow: -3, deny: "9", truncated: 1, entries: "x" },
        }),
      ],
    }),
    NOW,
  );
  assert.deepEqual(
    m.tasks.map((t) => t.id),
    ["odd", "sparse"],
  );
  const sparse = m.tasks[1];
  assert.equal(sparse.tone, "missing");
  assert.equal(sparse.worker.tone, "missing");
  assert.equal(sparse.egress.available, false);
  assert.deepEqual(sparse.egress.entries, []);
  assert.deepEqual(sparse.policies, []);
  const odd = m.tasks[0];
  assert.deepEqual(odd.scope.chips, [{ kind: "domain", value: "ok.test" }]);
  assert.deepEqual(odd.egress, {
    available: false,
    allow: 0,
    deny: 0,
    truncated: false,
    entries: [],
    lastAt: null,
  });
  assert.equal(m.totals.healthy, 1);
});

test("buildTopology: does not mutate its input", () => {
  const input = overview({
    tasks: [
      task({ task_id: "2" }),
      task({
        task_id: "1",
        egress: { available: true, allow: 1, deny: 1, truncated: false, entries: [entry(), entry({ host: "b.test" })] },
      }),
    ],
  });
  const snapshot = JSON.stringify(input);
  buildTopology(input, NOW);
  assert.equal(JSON.stringify(input), snapshot);
});

test("buildTopology: runner details survive a degraded state", () => {
  const m = buildTopology(
    overview({
      runner: {
        configured: true,
        ok: false,
        backend_ok: false,
        workers: 3,
        version: "v2",
        error: "backend_unavailable",
      },
      tasks: [],
    }),
    NOW,
  );
  assert.deepEqual(m.runner, { tone: "error", version: "v2", workers: 3 });
  assert.equal(m.mode, "required");
});

// ── scaling ──

const gone = (name) => ({ name, state: "Missing", ready: false });
const scaling = (over = {}) => ({
  supported: true,
  idle_timeout_seconds: 900,
  max_active: 10,
  queue_timeout_seconds: 120,
  active: 2,
  starting: 0,
  queued: 0,
  scaled_to_zero: 1,
  cold_start: { count: 2, last_ms: 9000, p50_ms: 4000, p95_ms: 9000, samples_ms: [4000, 9000] },
  events: [],
  ...over,
});

test("scaling: per-task state, in-flight count and idle countdown", () => {
  const model = buildTopology(
    overview({
      tasks: [
        task({
          task_id: "1",
          scaling_state: "active",
          in_flight: 0,
          last_activity: "2026-12-01T11:50:00Z",
          idle_expires_at: "2026-12-01T12:05:00Z",
        }),
        task({ task_id: "2", scaling_state: "active", in_flight: 2, last_activity: "2026-12-01T11:59:58Z" }),
        task({
          task_id: "3",
          scaling_state: "scaled_to_zero",
          worker: gone("artex-w-3"),
          proxy: gone("artex-p-3"),
          last_activity: "2026-12-01T11:00:00Z",
        }),
        task({ task_id: "4", scaling_state: "queued", in_flight: 1, worker: gone("w"), proxy: gone("p") }),
        task({ task_id: "5", scaling_state: "starting", in_flight: 1 }),
        task({ task_id: "6" }),
        task({ task_id: "7", scaling_state: "exploding", in_flight: -3, idle_expires_at: "garbage" }),
      ],
    }),
    NOW,
  );
  const [t1, t2, t3, t4, t5, t6, t7] = model.tasks;
  assert.deepEqual(t1.scaling, { state: "active", inFlight: 0, idleForMs: 600_000, idleRemainingMs: 300_000 });
  assert.equal(t1.ghost, false);
  assert.deepEqual(t2.scaling, { state: "active", inFlight: 2, idleForMs: 2000, idleRemainingMs: null });
  assert.equal(t2.activity.executing, true);
  assert.equal(t3.scaling.state, "scaled_to_zero");
  assert.equal(t3.ghost, true);
  assert.equal(t3.scaling.idleRemainingMs, null);
  assert.equal(t4.scaling.state, "queued");
  // Its command is waiting for a slot: counted in flight, but nothing is executing.
  assert.equal(t4.scaling.inFlight, 1);
  assert.equal(t4.activity.executing, false);
  assert.equal(t5.activity.executing, true);
  assert.equal(t4.ghost, false);
  assert.equal(t5.scaling.state, "starting");
  // No scaling fields (Docker, old runner) and junk both read as unknown, never as active.
  assert.deepEqual(t6.scaling, { state: "unknown", inFlight: 0, idleForMs: null, idleRemainingMs: null });
  assert.deepEqual(t7.scaling, { state: "unknown", inFlight: 0, idleForMs: null, idleRemainingMs: null });
  // Scaled-to-zero tasks are listed but not counted as running.
  assert.equal(model.totals.tasks, 7);
  assert.equal(model.totals.running, 6);
});

test("scaling: countdown uses the server clock and ticks with elapsed time", () => {
  const o = overview({
    generated_at: "2026-12-01T12:00:00Z",
    tasks: [
      task({ scaling_state: "active", idle_expires_at: "2026-12-01T12:01:00Z", last_activity: "2026-12-01T11:46:00Z" }),
    ],
  });
  // The browser clock is an hour off: the remaining time is still one minute.
  const model = buildTopology(o, NOW + 3_600_000);
  const [t1] = model.tasks;
  assert.equal(t1.scaling.idleRemainingMs, 60_000);
  assert.equal(idleRemaining(t1, 0), 60_000);
  assert.equal(idleRemaining(t1, 45_000), 15_000);
  assert.equal(idleRemaining(t1, 90_000), 0);
  assert.equal(idleRemaining(t1, -5), 60_000);
  // An expiry already in the past clamps to zero; a running command has no countdown.
  const past = buildTopology(
    overview({ tasks: [task({ scaling_state: "active", idle_expires_at: "2026-12-01T11:59:00Z" })] }),
    NOW,
  );
  assert.equal(past.tasks[0].scaling.idleRemainingMs, 0);
  const busy = buildTopology(
    overview({ tasks: [task({ scaling_state: "active", in_flight: 1, idle_expires_at: "2026-12-01T12:01:00Z" })] }),
    NOW,
  );
  assert.equal(idleRemaining(busy.tasks[0], 0), null);
  // Without generated_at the caller's clock is the reference.
  const noGen = buildTopology(
    overview({
      generated_at: undefined,
      tasks: [task({ scaling_state: "active", idle_expires_at: "2026-12-01T12:00:30Z" })],
    }),
    NOW,
  );
  assert.equal(noGen.tasks[0].scaling.idleRemainingMs, 30_000);
});

test("scaling: recent egress marks activity, older or future entries do not", () => {
  const at = (ms) => new Date(NOW - ms).toISOString();
  const egress = (entries) => ({ available: true, allow: 1, deny: 1, truncated: false, entries });
  const model = buildTopology(
    overview({
      tasks: [
        task({
          task_id: "1",
          egress: egress([
            entry({ ts: at(RECENT_EGRESS_MS + 1), decision: "allow" }),
            entry({ ts: at(1000), decision: "deny" }),
          ]),
        }),
        task({
          task_id: "2",
          egress: egress([
            entry({ ts: at(RECENT_EGRESS_MS), decision: "allow" }),
            entry({ ts: at(60_000), decision: "deny" }),
          ]),
        }),
        task({
          task_id: "3",
          egress: egress([entry({ ts: at(-5000), decision: "allow" }), entry({ ts: "nope", decision: "deny" })]),
        }),
      ],
    }),
    NOW,
  );
  assert.deepEqual(model.tasks[0].activity, { executing: false, recentAllow: false, recentDeny: true });
  assert.deepEqual(model.tasks[1].activity, { executing: false, recentAllow: true, recentDeny: false });
  assert.deepEqual(model.tasks[2].activity, { executing: false, recentAllow: false, recentDeny: false });
});

test("scaling: capacity levels and the no-cap case", () => {
  const cap = (s) => buildTopology(overview({ scaling: scaling(s) }), NOW).scaling.capacity;
  assert.deepEqual(cap({ active: 2, max_active: 10 }), { used: 2, max: 10, ratio: 0.2, level: "ok" });
  assert.equal(cap({ active: 8, max_active: 10 }).level, "high");
  assert.equal(cap({ active: 10, max_active: 10 }).level, "full");
  // More active than the cap (the cap was lowered): still full, ratio clamped.
  assert.deepEqual(cap({ active: 12, max_active: 10 }), { used: 12, max: 10, ratio: 1, level: "full" });
  assert.deepEqual(cap({ active: 7, max_active: 0 }), { used: 7, max: null, ratio: null, level: "ok" });
  assert.equal(cap({ active: 1, max_active: 1 }).level, "full");
});

test("scaling: model fields, event order, names and bounds", () => {
  const events = [
    { time: "2026-12-01T11:00:00Z", task_id: "1", kind: "scale_up", reason: "first_exec", duration_ms: 4000 },
    { time: "2026-12-01T11:30:00Z", task_id: "1", kind: "scale_down", reason: "idle" },
    { time: "2026-12-01T11:40:00Z", task_id: "9", kind: "scale_down", reason: "deleted" },
    { time: "2026-12-01T11:41:00Z", task_id: "1", kind: "explode", reason: "x" },
    { time: "2026-12-01T11:42:00Z", task_id: "", kind: "scale_up", reason: "x" },
    null,
    { time: "bad", task_id: "1", kind: "scale_up", reason: "resume", duration_ms: 9000.7, queue_ms: 1500 },
  ];
  const model = buildTopology(
    overview({ tasks: [task({ task_name: "Acme" })], scaling: scaling({ events, starting: 1, queued: 3 }) }),
    NOW,
  );
  const s = model.scaling;
  assert.equal(s.available, true);
  assert.equal(s.supported, true);
  assert.equal(s.idleTimeoutMs, 900_000);
  assert.equal(s.queueTimeoutMs, 120_000);
  assert.equal(s.starting, 1);
  assert.equal(s.queued, 3);
  assert.equal(s.scaledToZero, 1);
  assert.deepEqual(s.coldStart, { count: 2, lastMs: 9000, p50Ms: 4000, p95Ms: 9000, samples: [4000, 9000] });
  // Newest first; malformed entries dropped.
  assert.deepEqual(
    s.events.map((e) => [e.taskId, e.up, e.reason]),
    [
      ["1", true, "resume"],
      ["9", false, "deleted"],
      ["1", false, "idle"],
      ["1", true, "first_exec"],
    ],
  );
  assert.deepEqual(
    { name: s.events[0].taskName, ago: s.events[0].agoMs, d: s.events[0].durationMs, q: s.events[0].queueMs },
    { name: "Acme", ago: null, d: 9000, q: 1500 },
  );
  // A deleted task has no name; ages are relative to the snapshot.
  assert.equal(s.events[1].taskName, "");
  assert.equal(s.events[1].agoMs, 20 * 60_000);
  assert.equal(s.events[3].agoMs, 3_600_000);
  assert.equal(new Set(s.events.map((e) => e.key)).size, s.events.length);

  const many = Array.from({ length: MAX_SCALE_EVENTS + 30 }, (_, i) => ({
    time: "2026-12-01T11:00:00Z",
    task_id: "1",
    kind: "scale_up",
    reason: `r${i}`,
    duration_ms: i,
  }));
  const samples = Array.from({ length: MAX_COLD_START_SAMPLES + 25 }, (_, i) => i);
  const big = buildTopology(
    overview({
      scaling: scaling({
        events: many,
        cold_start: {
          count: 999,
          last_ms: 1,
          p50_ms: 1,
          p95_ms: 1,
          samples_ms: [...samples, -1, "x", null, Number.NaN],
        },
      }),
    }),
    NOW,
  ).scaling;
  assert.equal(big.events.length, MAX_SCALE_EVENTS);
  assert.equal(big.events[0].reason, `r${MAX_SCALE_EVENTS + 29}`);
  assert.equal(new Set(big.events.map((e) => e.key)).size, MAX_SCALE_EVENTS);
  assert.equal(big.coldStart.samples.length, MAX_COLD_START_SAMPLES);
  assert.equal(big.coldStart.samples.at(-1), MAX_COLD_START_SAMPLES + 24);
});

test("scaling: absent, unsupported and malformed scaling objects", () => {
  const none = buildTopology(overview(), NOW).scaling;
  assert.equal(none.available, false);
  assert.equal(none.supported, false);
  assert.deepEqual(none.capacity, { used: 0, max: null, ratio: null, level: "ok" });
  assert.deepEqual(none.events, []);
  assert.deepEqual(none.coldStart, { count: 0, lastMs: 0, p50Ms: 0, p95Ms: 0, samples: [] });
  const docker = buildTopology(
    overview({ scaling: { supported: false, events: [], cold_start: { samples_ms: [] } } }),
    NOW,
  ).scaling;
  assert.equal(docker.available, true);
  assert.equal(docker.supported, false);
  for (const junk of [
    "x",
    5,
    [],
    { supported: "yes", max_active: "10", active: -4, events: "no", cold_start: 7 },
    { events: [1, "a", {}] },
  ]) {
    const s = buildTopology(overview({ scaling: junk }), NOW).scaling;
    assert.equal(s.supported, false);
    assert.deepEqual(s.events, []);
    assert.equal(s.capacity.max, null);
    assert.equal(s.capacity.used, 0);
  }
});

test("sparkline: zero-based scale, single sample, empty and flat series", () => {
  const s = sparkline([0, 50, 100], 104, 24, 2);
  assert.deepEqual(s.points, [
    { x: 2, y: 22, value: 0 },
    { x: 52, y: 12, value: 50 },
    { x: 102, y: 2, value: 100 },
  ]);
  assert.equal(s.path, "M2.0 22.0 L52.0 12.0 L102.0 2.0");
  assert.equal(s.max, 100);
  const one = sparkline([7], 100, 20, 0);
  assert.deepEqual(one.points, [{ x: 50, y: 0, value: 7 }]);
  assert.deepEqual(sparkline([], 100, 20), { points: [], path: "", max: 0 });
  // All zeros sit on the baseline instead of dividing by zero.
  assert.deepEqual(
    sparkline([0, 0], 100, 20, 0).points.map((p) => p.y),
    [20, 20],
  );
  assert.equal(sparkline([5, Number.NaN, -1, 10], 100, 20).points.length, 2);
  for (const p of sparkline([3, 9, 1, 4], 60, 20, 4).points) {
    assert.ok(p.x >= 4 && p.x <= 56 && p.y >= 4 && p.y <= 16, JSON.stringify(p));
  }
});

// ── graph ──

const byId = (list) => new Map(list.map((x) => [x.id, x]));

test("buildGraph: panel, runner, one group per task, internet", () => {
  const g = buildGraph(buildTopology(overview({ tasks: [task({ task_id: "1" }), task({ task_id: "2" })] }), NOW));
  const nodes = byId(g.nodes);
  assert.deepEqual(
    [...nodes.keys()],
    ["panel", "runner", "task:1", "worker:1", "proxy:1", "task:2", "worker:2", "proxy:2", "internet"],
  );
  const edges = byId(g.edges);
  assert.deepEqual(
    [...edges.keys()],
    [
      "panel>runner",
      "runner>worker:1",
      "worker:1>proxy:1",
      "proxy:1>internet",
      "runner>worker:2",
      "worker:2>proxy:2",
      "proxy:2>internet",
    ],
  );
  // Every edge joins two existing nodes; children sit inside their group.
  for (const e of g.edges) assert.ok(nodes.has(e.source) && nodes.has(e.target), e.id);
  for (const n of g.nodes.filter((x) => x.parent)) {
    const parent = nodes.get(n.parent);
    assert.equal(parent.kind, "task");
    assert.ok(n.x >= 0 && n.y >= 0 && n.x + n.width <= parent.width && n.y + n.height <= parent.height, n.id);
    assert.equal(n.taskId, parent.taskId);
  }
  // Columns run left to right and groups do not overlap vertically.
  const [panel, runner, g1, g2, internet] = ["panel", "runner", "task:1", "task:2", "internet"].map((id) =>
    nodes.get(id),
  );
  assert.ok(panel.x + panel.width < runner.x && runner.x + runner.width < g1.x && g1.x + g1.width < internet.x);
  assert.ok(g1.y + g1.height + GRAPH.rowGap <= g2.y);
  assert.equal(g.width, internet.x + internet.width);
  assert.ok(g.height >= g2.y + g2.height);
  assert.equal(nodes.get("worker:1").x + GRAPH.nodeW + GRAPH.colGap, nodes.get("proxy:1").x);
});

test("buildGraph: positions do not depend on status, so polling never moves a node", () => {
  const a = buildGraph(buildTopology(overview({ tasks: [task({ task_id: "1" }), task({ task_id: "2" })] }), NOW));
  const b = buildGraph(
    buildTopology(
      overview({
        tasks: [
          task({ task_id: "1", scaling_state: "active", in_flight: 3, worker: pod({ state: "Failed", ready: false }) }),
          task({ task_id: "2", scaling_state: "scaled_to_zero", worker: gone("w"), proxy: gone("p") }),
        ],
        scaling: scaling(),
      }),
      NOW,
    ),
  );
  const pos = (g) => g.nodes.map((n) => [n.id, n.x, n.y, n.width, n.height]);
  assert.deepEqual(pos(a), pos(b));
});

test("buildGraph: activity animates edges, denied egress gets its own sink", () => {
  const at = (ms) => new Date(NOW - ms).toISOString();
  const model = buildTopology(
    overview({
      tasks: [
        task({
          task_id: "1",
          scaling_state: "active",
          in_flight: 1,
          egress: {
            available: true,
            allow: 4,
            deny: 2,
            truncated: false,
            entries: [entry({ ts: at(2000), decision: "allow" }), entry({ ts: at(120_000), decision: "deny" })],
          },
        }),
        task({
          task_id: "2",
          scaling_state: "active",
          egress: {
            available: true,
            allow: 0,
            deny: 1,
            truncated: false,
            entries: [entry({ ts: at(3000), decision: "deny" })],
          },
        }),
        task({ task_id: "3", scaling_state: "active" }),
      ],
    }),
    NOW,
  );
  const g = buildGraph(model);
  const edges = byId(g.edges);
  const nodes = byId(g.nodes);
  assert.ok(nodes.has("blocked"));
  assert.equal(nodes.get("blocked").tone, "error");
  assert.ok(nodes.get("blocked").y >= nodes.get("internet").y + GRAPH.nodeH);
  // Task 1: a command is running and traffic was just allowed; its old denial is still drawn, at rest.
  assert.equal(edges.get("runner>worker:1").animated, true);
  assert.equal(edges.get("worker:1>proxy:1").animated, true);
  assert.deepEqual(
    { ...edges.get("proxy:1>internet") },
    {
      id: "proxy:1>internet",
      source: "proxy:1",
      target: "internet",
      kind: "egress",
      tone: "ok",
      animated: true,
      ghost: false,
      count: 4,
      taskId: "1",
    },
  );
  assert.deepEqual(
    { ...edges.get("proxy:1>blocked") },
    {
      id: "proxy:1>blocked",
      source: "proxy:1",
      target: "blocked",
      kind: "denied",
      tone: "error",
      animated: false,
      ghost: false,
      count: 2,
      taskId: "1",
    },
  );
  // Task 2: idle, one fresh denial.
  assert.equal(edges.get("runner>worker:2").animated, false);
  assert.equal(edges.get("proxy:2>internet").animated, false);
  assert.equal(edges.get("proxy:2>blocked").animated, true);
  // Task 3: nothing denied, no edge to the sink.
  assert.equal(edges.has("proxy:3>blocked"), false);
  assert.equal(edges.get("worker:3>proxy:3").animated, false);
  // No denials anywhere: no sink node.
  const calm = buildGraph(buildTopology(overview(), NOW));
  assert.equal(
    calm.nodes.some((n) => n.kind === "blocked"),
    false,
  );
});

test("buildGraph: scaled-to-zero tasks are ghosts, broken links never animate", () => {
  const model = buildTopology(
    overview({
      tasks: [
        task({ task_id: "1", scaling_state: "scaled_to_zero", worker: gone("w"), proxy: gone("p") }),
        task({ task_id: "2", scaling_state: "starting", in_flight: 1, proxy: pod({ state: "Pending", ready: false }) }),
      ],
    }),
    NOW,
  );
  const g = buildGraph(model);
  const nodes = byId(g.nodes);
  const edges = byId(g.edges);
  for (const id of ["task:1", "worker:1", "proxy:1"]) assert.equal(nodes.get(id).ghost, true, id);
  for (const id of ["runner>worker:1", "worker:1>proxy:1", "proxy:1>internet"]) {
    assert.equal(edges.get(id).ghost, true, id);
    assert.equal(edges.get(id).animated, false, id);
    assert.equal(edges.get(id).tone, "missing", id);
  }
  assert.equal(nodes.get("task:2").ghost, false);
  // The command is waiting on a proxy that is not up: the worker link is pending and still.
  assert.equal(edges.get("worker:2>proxy:2").tone, "pending");
  assert.equal(edges.get("worker:2>proxy:2").animated, false);
  // Only ghosts and a starting proxy: nothing reaches the Internet yet.
  assert.equal(nodes.get("internet").tone, "missing");
});

test("buildGraph: empty and degraded topologies still lay out", () => {
  const empty = buildGraph(buildTopology(overview({ tasks: [] }), NOW));
  assert.deepEqual(
    empty.nodes.map((n) => n.id),
    ["panel", "runner", "internet"],
  );
  assert.deepEqual(
    empty.edges.map((e) => e.id),
    ["panel>runner"],
  );
  assert.ok(empty.height >= GRAPH.nodeH && empty.width > 0);
  for (const n of empty.nodes) assert.ok(Number.isFinite(n.x) && Number.isFinite(n.y) && n.y >= 0, n.id);
  const down = buildGraph(
    buildTopology(
      overview({
        runner: { configured: true, ok: false, backend_ok: false, workers: 0, error: "unreachable" },
        tasks: [],
      }),
      NOW,
    ),
  );
  assert.equal(byId(down.nodes).get("runner").tone, "error");
  assert.equal(byId(down.edges).get("panel>runner").tone, "error");
  const junk = buildGraph(buildTopology(null, NOW));
  assert.equal(junk.nodes.length, 3);
  // A single task with denials: both sinks fit in the canvas height.
  const one = buildGraph(
    buildTopology(
      overview({ tasks: [task({ egress: { available: true, allow: 0, deny: 1, truncated: false, entries: [] } })] }),
      NOW,
    ),
  );
  const blocked = byId(one.nodes).get("blocked");
  assert.ok(blocked.y + blocked.height <= one.height + GRAPH.nodeH);
});

// ── list view: health, scope, sorting, egress grouping and filtering ──

const missing = (name) => ({ name, state: "Missing", ready: false });
const healthOf = (over) => buildTopology(overview({ tasks: [task(over)] }), NOW).tasks[0].health;

test("task health: one word per sandbox, the worst case first", () => {
  assert.equal(healthOf({}), "healthy");
  assert.equal(healthOf({ scaling_state: "active" }), "healthy");
  assert.equal(healthOf({ proxy: pod({ state: "Pending", ready: false }), scaling_state: "starting" }), "starting");
  assert.equal(healthOf({ worker: pod({ state: "Failed", ready: false }), scaling_state: "active" }), "failed");
  // Scaled to zero on purpose is not a fault, whatever the pods say.
  assert.equal(
    healthOf({ worker: missing("w"), proxy: missing("p"), scaling_state: "scaled_to_zero" }),
    "scaled_to_zero",
  );
  assert.equal(healthOf({ worker: missing("w"), proxy: missing("p"), scaling_state: "queued" }), "queued");
  // Pods gone while the runner says the task is active: that needs a look.
  assert.equal(healthOf({ worker: missing("w"), proxy: missing("p"), scaling_state: "active" }), "failed");
  assert.equal(healthOf({ proxy: missing("p"), scaling_state: "active" }), "failed");
  // An older runner reports no scaling state: absent pods are simply not created.
  assert.equal(healthOf({ worker: missing("w"), proxy: missing("p") }), "not_created");
  assert.equal(healthOf({ worker: missing("w"), proxy: missing("p"), scaling_state: "starting" }), "starting");
});

test("totals: with pods, healthy and attention are counted apart from scaled to zero", () => {
  const zero = { worker: missing("w"), proxy: missing("p"), scaling_state: "scaled_to_zero" };
  const allZero = buildTopology(
    overview({ tasks: [task({ task_id: "1", ...zero }), task({ task_id: "2", ...zero })] }),
    NOW,
  );
  assert.equal(allZero.totals.tasks, 2);
  assert.equal(allZero.totals.withPods, 0);
  assert.equal(allZero.totals.healthy, 0);
  assert.equal(allZero.totals.scaledToZero, 2);
  assert.equal(allZero.totals.attention, 0);
  const mixed = buildTopology(
    overview({
      tasks: [
        task({ task_id: "1", scaling_state: "active" }),
        task({ task_id: "2", ...zero }),
        task({ task_id: "3", worker: pod({ state: "Failed", ready: false }), scaling_state: "active" }),
        task({ task_id: "4", worker: missing("w"), proxy: missing("p"), scaling_state: "queued" }),
      ],
    }),
    NOW,
  );
  assert.deepEqual(
    [
      mixed.totals.withPods,
      mixed.totals.healthy,
      mixed.totals.attention,
      mixed.totals.queued,
      mixed.totals.scaledToZero,
    ],
    [2, 1, 1, 1, 1],
  );
});

test("scope state: an unreported scope is unknown, not empty", () => {
  const scopeOf = (over) => buildTopology(overview({ tasks: [task(over)] }), NOW).tasks[0].scope;
  const none = { scope_domains: [], scope_cidrs: [] };
  assert.equal(scopeOf({}).state, "listed");
  // A running proxy that reports nothing and allowed nothing denies everything.
  assert.equal(scopeOf(none).state, "empty");
  // No proxy to read the scope from.
  assert.equal(scopeOf({ ...none, proxy: missing("p"), scaling_state: "scaled_to_zero" }).state, "unknown");
  // The proxy let connections through, so it had a scope the runner did not report.
  assert.equal(
    scopeOf({ ...none, egress: { available: true, allow: 11, deny: 0, truncated: false, entries: [] } }).state,
    "unknown",
  );
  // A newer runner says so itself.
  assert.equal(scopeOf({ ...none, scope_known: true, proxy: missing("p") }).state, "empty");
  assert.equal(scopeOf({ ...none, scope_known: false }).state, "unknown");
  // A scope listed for a sandbox without a proxy is the last one applied.
  assert.equal(scopeOf({ proxy: missing("p"), scaling_state: "scaled_to_zero" }).stale, true);
  assert.equal(scopeOf({ scope_source: "last_applied" }).stale, true);
  assert.equal(scopeOf({}).stale, false);
});

const at = (ms) => new Date(NOW - ms).toISOString();
const listModel = () =>
  buildTopology(
    overview({
      tasks: [
        task({
          task_id: "1",
          task_name: "Acme",
          scaling_state: "active",
          last_activity: at(60_000),
          idle_expires_at: new Date(NOW + 300_000).toISOString(),
          egress: {
            available: true,
            allow: 3,
            deny: 1,
            truncated: false,
            entries: [
              entry({ ts: at(50_000), host: "API.acme.test", decision: "allow", bytes: 100 }),
              entry({
                ts: at(40_000),
                host: "api.acme.test",
                decision: "allow",
                bytes: 200,
                resolved_ip: "203.0.113.9",
              }),
              entry({ ts: at(30_000), host: "api.acme.test", port: 80, protocol: "http", decision: "allow", bytes: 5 }),
              entry({ ts: at(20_000), host: "169.254.169.254", port: 80, decision: "deny" }),
            ],
          },
        }),
        task({
          task_id: "2",
          task_name: "Shop",
          worker: missing("w"),
          proxy: missing("p"),
          scaling_state: "scaled_to_zero",
          last_activity: at(3_600_000),
          egress: {
            available: true,
            allow: 1,
            deny: 9,
            truncated: false,
            entries: [
              entry({ ts: at(10_000), host: "api.acme.test", decision: "allow", bytes: 1000 }),
              entry({ ts: at(5_000), host: "169.254.169.254", port: 80, decision: "deny" }),
              entry({ ts: "garbage", host: "odd.test", decision: "deny" }),
            ],
          },
        }),
        task({
          task_id: "10",
          task_name: "Portal",
          worker: pod({ state: "Failed", ready: false }),
          scaling_state: "active",
          idle_expires_at: new Date(NOW + 30_000).toISOString(),
        }),
      ],
    }),
    NOW,
  );

test("lastActivityAt: the later of the last command and the last egress decision", () => {
  const m = listModel();
  const [one, two, ten] = m.tasks;
  assert.equal(lastActivityAt(one, m.ref), NOW - 20_000);
  assert.equal(lastActivityAt(two, m.ref), NOW - 5_000);
  // No last_activity and no egress: unknown.
  assert.equal(lastActivityAt(ten, m.ref), null);
  assert.equal(one.egress.lastAt, NOW - 20_000);
});

test("sortTasks: every field, both directions, unknowns last, ids break ties", () => {
  const m = listModel();
  const ids = (field, direction) => sortTasks(m.tasks, field, direction, m.ref).map((t) => t.id);
  assert.deepEqual(ids("task", "asc"), ["1", "2", "10"]);
  assert.deepEqual(ids("task", "desc"), ["10", "2", "1"]);
  // Descending state puts what needs attention on top.
  assert.deepEqual(ids("state", "desc"), ["10", "1", "2"]);
  assert.deepEqual(ids("state", "asc"), ["2", "1", "10"]);
  // The scaled-to-zero task has no countdown: last in both directions.
  assert.deepEqual(ids("idle", "asc"), ["10", "1", "2"]);
  assert.deepEqual(ids("idle", "desc"), ["1", "10", "2"]);
  assert.deepEqual(ids("allowed", "desc"), ["1", "2", "10"]);
  assert.deepEqual(ids("denied", "desc"), ["2", "1", "10"]);
  assert.deepEqual(ids("denied", "asc"), ["10", "1", "2"]);
  assert.deepEqual(ids("activity", "desc"), ["2", "1", "10"]);
  assert.deepEqual(ids("activity", "asc"), ["1", "2", "10"]);
  // The input is not reordered.
  assert.deepEqual(
    m.tasks.map((t) => t.id),
    ["1", "2", "10"],
  );
});

test("egressRows: every decision with its task, newest first", () => {
  const rows = egressRows(listModel().tasks);
  assert.equal(rows.length, 7);
  assert.deepEqual([rows[0].taskId, rows[0].host, rows[0].at], ["2", "169.254.169.254", NOW - 5_000]);
  assert.equal(rows[0].taskName, "Shop");
  // An unusable timestamp sorts last and keeps a null time.
  assert.equal(rows.at(-1).host, "odd.test");
  assert.equal(rows.at(-1).at, null);
});

test("filterEgress: outcome, task and free text combine", () => {
  const rows = egressRows(listModel().tasks);
  assert.equal(filterEgress(rows, {}).length, 7);
  assert.equal(filterEgress(rows, { decision: "allow" }).length, 4);
  assert.equal(filterEgress(rows, { decision: "deny" }).length, 3);
  assert.equal(filterEgress(rows, { taskId: "2" }).length, 3);
  assert.equal(filterEgress(rows, { taskId: "2", decision: "allow" }).length, 1);
  // Every row of the task named Acme, plus the other task's connection to api.acme.test.
  assert.equal(filterEgress(rows, { query: "  ACME " }).length, 5);
  assert.equal(filterEgress(rows, { query: "acme.test:80" }).length, 1);
  assert.equal(filterEgress(rows, { query: "203.0.113.9" }).length, 1);
  assert.equal(filterEgress(rows, { query: "http" }).length, 1);
  // By task: its number with a hash, or its name.
  assert.equal(filterEgress(rows, { query: "#2" }).length, 3);
  assert.equal(filterEgress(rows, { query: "shop" }).length, 3);
  assert.equal(filterEgress(rows, { query: "nothing-matches" }).length, 0);
});

test("groupDestinations: one row per host, port and outcome", () => {
  const groups = groupDestinations(egressRows(listModel().tasks));
  const by = new Map(groups.map((g) => [g.key, g]));
  assert.deepEqual([...by.keys()].sort(), [
    "allow|api.acme.test|443",
    "allow|api.acme.test|80",
    "deny|169.254.169.254|80",
    "deny|odd.test|443",
  ]);
  const api = by.get("allow|api.acme.test|443");
  // Host case is folded; counts and bytes add up across tasks.
  assert.equal(api.count, 3);
  assert.equal(api.bytes, 1300);
  assert.deepEqual(api.taskIds, ["1", "2"]);
  assert.equal(api.lastAt, NOW - 10_000);
  assert.equal(api.lastTs, at(10_000));
  assert.deepEqual(api.resolvedIps, ["93.184.216.34", "203.0.113.9"]);
  assert.deepEqual(api.protocols, ["connect"]);
  assert.deepEqual(
    api.entries.map((e) => e.at),
    [NOW - 10_000, NOW - 40_000, NOW - 50_000],
  );
  const meta = by.get("deny|169.254.169.254|80");
  assert.equal(meta.count, 2);
  assert.equal(meta.bytes, 0);
  assert.equal(meta.allowed, false);
  // Newest first by default, the destination without a usable time last.
  assert.deepEqual(
    groups.map((g) => g.key),
    ["deny|169.254.169.254|80", "allow|api.acme.test|443", "allow|api.acme.test|80", "deny|odd.test|443"],
  );
  assert.equal(by.get("deny|odd.test|443").lastAt, null);
  assert.deepEqual(groupDestinations([]), []);
});

test("sortDestinations and destinationTotals", () => {
  const groups = groupDestinations(egressRows(listModel().tasks));
  const keys = (field, direction) => sortDestinations(groups, field, direction).map((g) => g.key);
  assert.deepEqual(keys("destination", "asc"), [
    "deny|169.254.169.254|80",
    "allow|api.acme.test|80",
    "allow|api.acme.test|443",
    "deny|odd.test|443",
  ]);
  assert.deepEqual(keys("destination", "desc"), keys("destination", "asc").reverse());
  // Ascending outcome lists refused traffic first.
  assert.deepEqual(
    keys("decision", "asc").map((k) => k.split("|")[0]),
    ["deny", "deny", "allow", "allow"],
  );
  assert.equal(keys("count", "desc")[0], "allow|api.acme.test|443");
  assert.equal(keys("count", "asc").at(-1), "allow|api.acme.test|443");
  assert.equal(keys("bytes", "desc")[0], "allow|api.acme.test|443");
  assert.equal(keys("bytes", "desc")[1], "allow|api.acme.test|80");
  // Unknown times stay last in both directions.
  assert.equal(keys("last", "asc").at(-1), "deny|odd.test|443");
  assert.equal(keys("last", "desc").at(-1), "deny|odd.test|443");
  assert.equal(keys("last", "asc")[0], "allow|api.acme.test|80");
  assert.deepEqual(destinationTotals(groups), { destinations: 4, allow: 4, deny: 3, maxCount: 3 });
  assert.deepEqual(destinationTotals([]), { destinations: 0, allow: 0, deny: 0, maxCount: 0 });
});

test("compactAge: seconds, minutes, hours, days", () => {
  assert.equal(compactAge(0), "0s");
  assert.equal(compactAge(59_999), "59s");
  assert.equal(compactAge(60_000), "1m");
  assert.equal(compactAge(59 * 60_000), "59m");
  assert.equal(compactAge(3_600_000 + 5 * 60_000), "1h 05m");
  assert.equal(compactAge(49 * 3_600_000), "2d 1h");
  assert.equal(compactAge(null), null);
  assert.equal(compactAge(-1), null);
  assert.equal(compactAge(Number.NaN), null);
});

test("buildTopology exposes the server clock as ref", () => {
  assert.equal(buildTopology(overview(), NOW + 5000).ref, NOW);
  assert.equal(buildTopology(overview({ generated_at: "nope" }), NOW + 5000).ref, NOW + 5000);
});

test("scaling: failed scale-ups, totals and persistence from newer runners", () => {
  const scaling = {
    supported: true,
    idle_timeout_seconds: 900,
    max_active: 4,
    queue_timeout_seconds: 120,
    active: 0,
    starting: 0,
    queued: 0,
    scaled_to_zero: 1,
    cold_start: { count: 0, last_ms: 0, p50_ms: 0, p95_ms: 0, samples_ms: [] },
    totals: { scale_ups: 7, scale_downs: 5, scale_up_failures: 1, since: "2026-12-01T09:00:00Z" },
    persisted: true,
    events: [
      { time: "2026-12-01T11:00:00Z", task_id: "1", kind: "scale_up", reason: "first_exec", duration_ms: 2000 },
      {
        time: "2026-12-01T11:30:00Z",
        task_id: "1",
        kind: "scale_up_failed",
        reason: "resume",
        duration_ms: 120000,
        error: "pod did not become ready",
      },
      { time: "2026-12-01T11:40:00Z", task_id: "1", kind: "something_new", reason: "x" },
    ],
  };
  const s = buildTopology(overview({ scaling }), NOW).scaling;
  assert.deepEqual(s.totals, { scaleUps: 7, scaleDowns: 5, failures: 1, sinceAt: Date.parse("2026-12-01T09:00:00Z") });
  assert.equal(s.persisted, true);
  // Unknown kinds are dropped; the failed scale-up stays, newest first.
  assert.equal(s.events.length, 2);
  assert.deepEqual(
    [s.events[0].up, s.events[0].failed, s.events[0].error, s.events[0].durationMs],
    [true, true, "pod did not become ready", 120000],
  );
  assert.deepEqual([s.events[1].up, s.events[1].failed, s.events[1].error], [true, false, ""]);
  // An older runner sends neither: no totals rather than zeros.
  const { totals: _t, persisted: _p, ...older } = scaling;
  const old = buildTopology(overview({ scaling: older }), NOW).scaling;
  assert.equal(old.totals, null);
  assert.equal(old.persisted, false);
});

// ── the Docker deployment: containers on a per-task network, nothing scales ──

test("Docker overview: containers, no Kubernetes facts, scaling unsupported", () => {
  const m = buildTopology(mockSandboxOverview(NOW, "docker"), NOW);
  assert.equal(m.condition, "ok");
  assert.equal(m.docker, true);
  assert.equal(m.backend, "docker");
  assert.equal(m.namespace, "");
  assert.equal(m.scaling.available, true);
  assert.equal(m.scaling.supported, false);
  assert.equal(m.scaling.capacity.max, null);
  assert.deepEqual(m.scaling.events, []);
  const [one, two] = m.tasks;
  // No scaling state on the wire: a task with both containers running is healthy, never a "ghost".
  assert.equal(one.scaling.state, "unknown");
  assert.equal(one.ghost, false);
  assert.equal(one.health, "healthy");
  assert.equal(one.scaling.idleRemainingMs, null);
  assert.equal(idleRemaining(one, 0), null);
  assert.deepEqual([one.worker.name, one.worker.tone, one.worker.node], ["artex-worker-1", "ok", ""]);
  assert.equal(one.worker.ageMs, 42 * 60_000);
  assert.deepEqual(one.policies, []);
  assert.equal(one.network, "artex-task-1");
  assert.equal(one.scope.state, "listed");
  assert.equal(one.scope.stale, false);
  // An exited proxy is a failure, with the daemon's reason kept; its scope cannot be read.
  assert.equal(two.health, "failed");
  assert.deepEqual([two.proxy.tone, two.proxy.state, two.proxy.reason], ["error", "exited", "OOMKilled"]);
  assert.equal(two.egressLink, "error");
  assert.equal(two.scope.state, "unknown");
  assert.deepEqual(
    [m.totals.tasks, m.totals.withPods, m.totals.healthy, m.totals.attention, m.totals.scaledToZero],
    [2, 2, 1, 1, 0],
  );
  // Without last_activity the last egress decision is the last activity.
  assert.equal(lastActivityAt(one, m.ref), NOW - 4_000);
  // The graph draws no scaled-to-zero ghosts.
  assert.equal(
    buildGraph(m).nodes.some((n) => n.ghost),
    false,
  );
  assert.equal(
    buildGraph(m).edges.some((e) => e.ghost),
    false,
  );
});

test("Kubernetes mock overview builds a live model with every scaling state", () => {
  const m = buildTopology(mockSandboxOverview(NOW), NOW);
  assert.equal(m.condition, "ok");
  assert.equal(m.docker, false);
  assert.equal(m.scaling.supported, true);
  assert.deepEqual(
    m.tasks.map((t) => t.health),
    ["healthy", "starting", "scaled_to_zero", "healthy"],
  );
  assert.equal(
    m.scaling.events.some((e) => e.failed),
    true,
  );
  assert.equal(m.scaling.persisted, true);
});

test("crowded mock: many tasks with egress lay out without overlapping groups", () => {
  const m = buildTopology(mockSandboxOverview(NOW, "kubernetes", 8), NOW);
  const busy = m.tasks.filter((t) => t.egress.allow > 0 && t.egress.deny > 0);
  assert.ok(busy.length >= 8, `tasks with allowed and denied egress: ${busy.length}`);
  const g = buildGraph(m);
  const groups = g.nodes.filter((n) => n.kind === "task").sort((a, b) => a.y - b.y);
  assert.equal(groups.length, m.tasks.length);
  for (let i = 1; i < groups.length; i++) {
    assert.ok(groups[i].y >= groups[i - 1].y + groups[i - 1].height, `group ${groups[i].id} overlaps the one above`);
  }
  // Every busy task links to both sinks, so its counts have a link to be drawn on when it is pointed at.
  for (const t of busy) {
    const out = g.edges.filter((e) => e.source === `proxy:${t.id}`).map((e) => e.target);
    assert.ok(out.length >= 2, `task ${t.id} links: ${out}`);
  }
});
