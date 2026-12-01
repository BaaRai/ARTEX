// Demo payloads of GET /api/sandbox/overview, shaped like the real ones: the Kubernetes
// backend (pods, NetworkPolicies, scaling) and the Docker one (containers on a per-task
// network, nothing scales). No imports, so it also loads under plain `node --test`.

export type MockSandboxBackend = "kubernetes" | "docker";

export function mockSandboxOverview(now: number, backend: MockSandboxBackend = "kubernetes", extraTasks = 0) {
  if (backend === "docker") return dockerOverview(now);
  const out = kubernetesOverview(now);
  if (extraTasks > 0) {
    const extra = busyTasks(now, Math.min(extraTasks, 40));
    (out.tasks as unknown[]).push(...extra);
    out.runner.workers += extra.length;
    out.scaling.active += extra.length;
    out.scaling.max_active = Math.max(out.scaling.max_active, out.scaling.active);
  }
  return out;
}

/**
 * Extra running tasks that all use the network (?tasks=N on the page in mock mode): the
 * case where per-task link labels used to pile up at the Internet and Blocked nodes.
 */
function busyTasks(now: number, n: number) {
  const ago = (ms: number) => new Date(now - ms).toISOString();
  const egressEntry = egressEntryAt(now);
  return Array.from({ length: n }, (_, i) => {
    const id = String(100 + i);
    const h = (0x1f2e3d4c + i).toString(16).padStart(16, "0");
    const pod = (kind: string, ip: string) => ({
      name: `artex-${kind}-${h}`,
      state: "Running",
      ready: true,
      started_at: ago((20 + i) * 60_000),
      node: i % 2 ? "node-2" : "node-1",
      ip,
    });
    const allow = 3 + i;
    const deny = 1 + (i % 3);
    return {
      task_id: id,
      task_name: `Busy task ${i + 1}`,
      task_status: "running",
      tracked: true,
      worker: pod("w", `10.42.1.${10 + 2 * i}`),
      proxy: pod("p", `10.42.1.${11 + 2 * i}`),
      proxy_ip: `10.43.200.${i + 1}`,
      scope_domains: [`target${i + 1}.example.com`],
      scope_cidrs: [],
      scope_hash: h.slice(0, 8),
      scaling_state: "active",
      in_flight: i % 2,
      last_activity: ago(5_000 * (i + 1)),
      idle_expires_at: i % 2 ? undefined : new Date(now + 600_000).toISOString(),
      network_policies: [`artex-w-${h}`, `artex-p-${h}`],
      egress: {
        available: true,
        allow,
        deny,
        truncated: false,
        entries: [
          ...Array.from({ length: allow }, (_, k) =>
            egressEntry(
              10_000 * (k + 1),
              `www.target${i + 1}.example.com`,
              443,
              "203.0.113.50",
              "allow",
              1000 * (k + 1),
            ),
          ),
          ...Array.from({ length: deny }, (_, k) =>
            egressEntry(15_000 * (k + 1), "169.254.169.254", 80, "169.254.169.254", "deny", 0),
          ),
        ].sort((a, b) => b.ts.localeCompare(a.ts)),
      },
    };
  });
}

function egressEntryAt(now: number) {
  return (ms: number, host: string, port: number, ip: string, decision: string, bytes: number) => ({
    ts: new Date(now - ms).toISOString(),
    host,
    port,
    resolved_ip: ip,
    protocol: port === 80 ? "http" : "https-connect",
    decision,
    bytes,
  });
}

/**
 * What the Docker backend reports (sandbox/status.go, DockerBackend.Status): container
 * names and states, a per-task network instead of NetworkPolicies, no node, no namespace,
 * no per-task scaling fields, and a scaling object whose `supported` is false.
 */
function dockerOverview(now: number) {
  const ago = (ms: number) => new Date(now - ms).toISOString();
  const egressEntry = egressEntryAt(now);
  const container = (name: string, ip: string, startedMs: number) => ({
    name,
    state: "running",
    ready: true,
    started_at: ago(startedMs),
    ip,
  });
  return {
    mode: "required",
    runner: { configured: true, ok: true, backend_ok: true, workers: 2, version: "demo" },
    backend: "docker",
    status_supported: true,
    tasks: [
      {
        task_id: "1",
        task_name: "Acme Corp",
        task_status: "running",
        tracked: true,
        worker: container("artex-worker-1", "172.28.1.3", 42 * 60_000),
        proxy: container("artex-egress-1", "172.28.1.2", 42 * 60_000),
        proxy_ip: "172.28.1.2",
        scope_domains: ["acme.example.com", "cdn.acme.example.com"],
        scope_cidrs: ["203.0.113.0/24"],
        scope_hash: "3f2a9c1e",
        network: "artex-task-1",
        in_flight: 0,
        egress: {
          available: true,
          allow: 6,
          deny: 3,
          truncated: false,
          entries: [
            egressEntry(300_000, "www.acme.example.com", 443, "203.0.113.10", "allow", 51877),
            egressEntry(240_000, "www.acme.example.com", 443, "203.0.113.10", "allow", 20934),
            egressEntry(200_000, "169.254.169.254", 80, "169.254.169.254", "deny", 0),
            egressEntry(150_000, "api.acme.example.com", 443, "203.0.113.12", "allow", 4410),
            egressEntry(90_000, "www.acme.example.com", 443, "203.0.113.10", "allow", 48211),
            egressEntry(61_000, "api.acme.example.com", 443, "203.0.113.12", "allow", 9120),
            egressEntry(40_000, "169.254.169.254", 80, "169.254.169.254", "deny", 0),
            egressEntry(12_000, "cdn.acme.example.com", 443, "203.0.113.40", "allow", 302114),
            egressEntry(4_000, "example.org", 443, "", "deny", 0),
          ],
        },
      },
      {
        task_id: "2",
        task_name: "Staging shop",
        task_status: "paused",
        tracked: true,
        worker: container("artex-worker-2", "172.28.2.3", 3 * 3_600_000),
        // A stopped container keeps its last state and the daemon's reason.
        proxy: { name: "artex-egress-2", state: "exited", ready: false, reason: "OOMKilled" },
        scope_domains: [],
        scope_cidrs: [],
        network: "artex-task-2",
        in_flight: 0,
        egress: {
          available: true,
          allow: 1,
          deny: 0,
          truncated: false,
          entries: [egressEntry(2 * 3_600_000, "shop.staging.example.org", 443, "198.51.100.40", "allow", 18220)],
        },
      },
    ],
    tasks_truncated: false,
    scaling: {
      supported: false,
      idle_timeout_seconds: 0,
      max_active: 0,
      queue_timeout_seconds: 0,
      active: 0,
      starting: 0,
      queued: 0,
      scaled_to_zero: 0,
      cold_start: { count: 0, last_ms: 0, p50_ms: 0, p95_ms: 0, samples_ms: [] },
      totals: { scale_ups: 0, scale_downs: 0, scale_up_failures: 0 },
      persisted: false,
      events: [],
    },
    generated_at: new Date(now).toISOString(),
  };
}

function kubernetesOverview(now: number) {
  const ago = (ms: number) => new Date(now - ms).toISOString();
  const egressEntry = egressEntryAt(now);
  return {
    mode: "required",
    runner: { configured: true, ok: true, backend_ok: true, workers: 3, version: "demo" },
    backend: "kubernetes",
    namespace: "artex",
    status_supported: true,
    tasks: [
      {
        task_id: "1",
        task_name: "Acme Corp",
        task_status: "running",
        tracked: true,
        worker: {
          name: "artex-w-6b86b273ff34fce1",
          state: "Running",
          ready: true,
          started_at: ago(42 * 60_000),
          node: "node-1",
          ip: "10.42.0.21",
        },
        proxy: {
          name: "artex-p-6b86b273ff34fce1",
          state: "Running",
          ready: true,
          started_at: ago(42 * 60_000),
          node: "node-1",
          ip: "10.42.0.20",
        },
        proxy_ip: "10.43.118.4",
        scope_domains: ["acme.example.com", "acme-cdn.example.net"],
        scope_cidrs: ["203.0.113.0/24"],
        scope_hash: "3f2a9c1e",
        scaling_state: "active",
        in_flight: 1,
        last_activity: ago(2_000),
        network_policies: ["artex-w-6b86b273ff34fce1", "artex-p-6b86b273ff34fce1"],
        egress: {
          available: true,
          allow: 9,
          deny: 4,
          truncated: false,
          // Repeats on purpose: the page folds them into one row per destination.
          entries: [
            egressEntry(300_000, "www.acme.example.com", 443, "203.0.113.10", "allow", 51877),
            egressEntry(240_000, "www.acme.example.com", 443, "203.0.113.10", "allow", 20934),
            egressEntry(200_000, "169.254.169.254", 80, "169.254.169.254", "deny", 0),
            egressEntry(150_000, "api.acme.example.com", 443, "203.0.113.12", "allow", 4410),
            egressEntry(120_000, "www.acme.example.com", 443, "203.0.113.10", "allow", 18220),
            egressEntry(90_000, "www.acme.example.com", 443, "203.0.113.10", "allow", 48211),
            egressEntry(75_000, "api.acme.example.com", 443, "203.0.113.12", "allow", 7730),
            egressEntry(61_000, "api.acme.example.com", 443, "203.0.113.12", "allow", 9120),
            egressEntry(40_000, "169.254.169.254", 80, "169.254.169.254", "deny", 0),
            egressEntry(30_000, "telemetry.vendor.example", 443, "", "deny", 0),
            egressEntry(12_000, "static.acme-cdn.example.net", 443, "198.51.100.7", "allow", 302114),
            egressEntry(9_000, "static.acme-cdn.example.net", 443, "198.51.100.7", "allow", 88102),
            egressEntry(4_000, "example.com", 443, "", "deny", 0),
          ],
        },
      },
      {
        task_id: "2",
        task_name: "Internal API",
        task_status: "paused",
        tracked: true,
        worker: {
          name: "artex-w-d4735e3a265e16ee",
          state: "Running",
          ready: true,
          started_at: ago(30_000),
          node: "node-2",
        },
        proxy: {
          name: "artex-p-d4735e3a265e16ee",
          state: "Pending",
          ready: false,
          reason: "ContainerCreating",
          node: "node-2",
        },
        proxy_ip: "10.43.7.90",
        scaling_state: "starting",
        in_flight: 1,
        last_activity: ago(30_000),
        scope_domains: [],
        scope_cidrs: [],
        network_policies: ["artex-w-d4735e3a265e16ee", "artex-p-d4735e3a265e16ee"],
        egress: { available: false, allow: 0, deny: 0, truncated: false, entries: [] },
      },
      {
        task_id: "3",
        task_name: "Staging shop",
        task_status: "running",
        tracked: true,
        worker: { name: "artex-w-4e07408562bedb8b", state: "Missing", ready: false },
        proxy: { name: "artex-p-4e07408562bedb8b", state: "Missing", ready: false },
        proxy_ip: "10.43.51.12",
        scaling_state: "scaled_to_zero",
        in_flight: 0,
        last_activity: ago(21 * 60_000),
        scope_domains: ["shop.staging.example"],
        scope_cidrs: [],
        scope_hash: "9b1d04aa",
        network_policies: ["artex-w-4e07408562bedb8b", "artex-p-4e07408562bedb8b"],
        egress: {
          available: true,
          allow: 1,
          deny: 0,
          truncated: false,
          entries: [egressEntry(22 * 60_000, "shop.staging.example", 443, "198.51.100.40", "allow", 18220)],
        },
      },
      {
        task_id: "4",
        task_name: "Partner portal",
        task_status: "running",
        tracked: true,
        worker: {
          name: "artex-w-4b227777d4dd1fc6",
          state: "Running",
          ready: true,
          started_at: ago(11 * 60_000),
          node: "node-1",
          ip: "10.42.0.31",
        },
        proxy: {
          name: "artex-p-4b227777d4dd1fc6",
          state: "Running",
          ready: true,
          started_at: ago(11 * 60_000),
          node: "node-1",
          ip: "10.42.0.30",
        },
        proxy_ip: "10.43.9.77",
        scaling_state: "active",
        in_flight: 0,
        last_activity: ago(9 * 60_000),
        idle_expires_at: new Date(now + 6 * 60_000).toISOString(),
        scope_domains: ["portal.partner.example"],
        scope_cidrs: [],
        scope_hash: "c41e7702",
        network_policies: ["artex-w-4b227777d4dd1fc6", "artex-p-4b227777d4dd1fc6"],
        egress: { available: true, allow: 0, deny: 0, truncated: false, entries: [] },
      },
    ],
    scaling: {
      supported: true,
      idle_timeout_seconds: 900,
      max_active: 4,
      queue_timeout_seconds: 120,
      active: 3,
      starting: 1,
      queued: 0,
      scaled_to_zero: 1,
      cold_start: {
        count: 9,
        last_ms: 2710,
        p50_ms: 2902,
        p95_ms: 6140,
        samples_ms: [3120, 2902, 2480, 6140, 2650, 3390, 1886, 2975, 2710],
      },
      totals: { scale_ups: 14, scale_downs: 9, scale_up_failures: 1, since: ago(26 * 3_600_000) },
      persisted: true,
      events: [
        {
          time: ago(55 * 60_000),
          task_id: "2",
          kind: "scale_up_failed",
          reason: "first_exec",
          duration_ms: 120_000,
          error: "egress proxy did not become ready",
        },
        { time: ago(42 * 60_000), task_id: "1", kind: "scale_up", reason: "first_exec", duration_ms: 3120 },
        { time: ago(40 * 60_000), task_id: "3", kind: "scale_up", reason: "first_exec", duration_ms: 2902 },
        { time: ago(24 * 60_000), task_id: "3", kind: "scale_down", reason: "idle" },
        { time: ago(23 * 60_000), task_id: "3", kind: "scale_up", reason: "resume", duration_ms: 1886 },
        {
          time: ago(11 * 60_000),
          task_id: "4",
          kind: "scale_up",
          reason: "first_exec",
          duration_ms: 2975,
          queue_ms: 4200,
        },
        { time: ago(6 * 60_000), task_id: "3", kind: "scale_down", reason: "idle" },
        { time: ago(30_000), task_id: "2", kind: "scale_up", reason: "first_exec", duration_ms: 2710 },
      ],
    },
    tasks_truncated: false,
    generated_at: new Date(now).toISOString(),
  };
}
