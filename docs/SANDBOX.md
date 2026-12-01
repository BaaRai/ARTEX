# ARTEX Sandbox MVP (`docker-compose.sandbox.yml`)

The sandbox overlay separates the privileged **panel** (`artex`, holding
PostgreSQL credentials, `jwt.key`, `secret.key`, `config.json`, and LLM keys)
from disposable per-task **worker** containers (`artex-worker:local`).

## Components

1. **`artex` (panel)**: API, UI, DB-only tools (`report_finding`, `insert_assets`,
   `record_fact`). Never mounts `/var/run/docker.sock` and never executes agent
   commands locally when `ARTEX_SANDBOX=required` (default).
2. **`artex-runner` (`:8789` on internal `runner-net`)**: The **only** service
   mounting `/var/run/docker.sock`. Requires `Authorization: Bearer $ARTEX_RUNNER_TOKEN`
   on every endpoint including `GET /v1/health`. Creates and tracks one worker +
   one egress proxy per task by Docker label (`artex.task=<id>`).
   `GET /v1/tasks` is a read-only status listing (worker and proxy state,
   scope, proxy address) that the panel's **System > Sandbox** page polls
   through `GET /api/sandbox/overview`; the panel still holds no Docker or
   Kubernetes credentials. The page's egress feed is read by the panel from
   `ARTEX_AUDIT_ROOT` when that is set in the panel's environment too, else
   from `<data>/egress-audit`. Task IDs are validated exactly as sent (no
   trimming): an ID with surrounding whitespace is rejected with HTTP 400.
3. **`artex-worker-<id>` (`artex-worker:local`)**: Runs as `10001:10001`,
   `--read-only`, `--cap-drop ALL`, `--security-opt no-new-privileges:true`,
   `--pids-limit 512`, `--memory 2g`, `--cpus 2`, bounded `tmpfs` on `/tmp` and
   `/home/exec`, mounted **only** with `/app/data/tasks/<id>:/workspace:rw`, and
   attached **only** to the per-task `internal: true` network `artex-task-<id>`.
4. **`artex-egress-<id>` (`artex-egress-proxy:local`)**: Attached to
   `artex-task-<id>` and `egress-net`. Enforces the task's domain suffix and CIDR
   allowlists (deny by default, blocking RFC1918, loopback, link-local, metadata
   endpoints `169.254.169.254`, `fd00:ec2::254`, `168.63.129.16`, `100.100.100.200`,
   and IPv6 unless explicitly in `ARTEX_SCOPE_CIDRS`) on both HTTP/HTTPS CONNECT
   (`:3128`) and SOCKS5 (`:1080`) with DNS pinning (no rebinding window). Logs
   one JSON line per connection to `/app/data/egress-audit/<id>/egress.jsonl` and stdout.

## Scaling on Kubernetes

With `ARTEX_RUNNER_BACKEND=kubernetes` (the Helm chart) the runner scales each
task's pods. The Docker backend keeps a task's containers until the task is
deleted and reports scaling as unsupported.

| Runner env | Chart value | Default (chart) | |
|---|---|---|---|
| `ARTEX_KUBE_IDLE_TIMEOUT` | `sandbox.scaling.idleTimeout` | `15m` | No command for this long: the worker and proxy pods are deleted. `0` disables it. Unset on a hand-run runner means disabled. |
| `ARTEX_KUBE_MAX_ACTIVE` | `sandbox.scaling.maxActive` | `10` | Tasks with pods at the same time. `0` is unlimited. |
| `ARTEX_KUBE_QUEUE_TIMEOUT` | `sandbox.scaling.queueTimeout` | pod ready timeout | Longest wait for a free slot. |
| `ARTEX_KUBE_WORKER_CPU_REQUEST` / `_MEMORY_REQUEST` | `sandbox.worker.cpuRequest` / `memoryRequest` | `100m` / `128Mi` | Worker pod resource requests. |
| `ARTEX_KUBE_STATE_DIR` | always set: `/app/data/runner-state` (data volume sub path `runner-state`) | unset (history in memory only) | Directory for `scaling.json`: scale history, totals and cold-start samples that survive a runner restart. |

- **Scale to zero** keeps the per-task proxy Service, both NetworkPolicies and the
  workspace. The next `exec` goes through the same path as a first start (pods,
  readiness, network probes) and is recorded as a `resume`. An `exec` that
  arrives during a scale-down waits for it and then resumes the task; it does
  not fail.
- **At the cap** a scale-up evicts the least recently used task that has no
  command in flight. If there is none, it waits first-in first-out and then
  fails with HTTP 429 (`sandbox at capacity`). The panel reports that to the
  agent as a failed command and does not pause the task.
  A deleted task keeps its slot until its pods are confirmed gone, so the cap
  holds while they terminate.
- **Failed scale-up.** When a start fails after creating pods (image pull error,
  pods never ready, network never ready), the runner deletes those pods, frees
  the slot at once and records a `scale_up_failed` event with the error. The
  task keeps its Service and policies (shown as scaled to zero) and the next
  `exec` retries. If the pods cannot be deleted the slot stays taken until the
  idle reaper or a `Delete` removes them. A pod still unschedulable at the ready
  timeout is the exception (see Node autoscaling): its pods keep the slot, the
  next `exec` waits on them, and the idle reaper removes them if none comes.
- **Status.** `GET /v1/tasks` adds per task `scaling_state`, `in_flight`,
  `last_activity` and `idle_expires_at`, and a `scaling` object: configuration,
  `active` / `starting` / `queued` / `scaled_to_zero` counts, `cold_start`
  (`count`, `last_ms`, `p50_ms`, `p95_ms`, `samples_ms`) and the last 100
  `events` (`time`, `task_id`, `kind` (`scale_up`, `scale_down`,
  `scale_up_failed`), `reason`, and for a scale-up `duration_ms` from the first
  API call to open network paths, plus `queue_ms` when it waited for a slot and
  `error` when it failed), `totals` (`scale_ups`, `scale_downs`,
  `scale_up_failures` since `since`) and `persisted`. `active` counts slots in
  use, including deleted tasks whose pods are still terminating.
- **History across restarts.** With `ARTEX_KUBE_STATE_DIR` set the runner keeps
  events, totals and cold-start samples in `scaling.json` there (schema
  `version` 1, at most 100 events and 100 samples). It writes the file at most
  every 2 seconds after an event and on shutdown, through a temporary file and
  a rename, so a crash leaves the previous version. A missing, unreadable,
  corrupt or other-version file is logged and the runner starts with an empty
  history. Live state (which tasks have pods) is never read from the file: it
  is rebuilt from the cluster at startup. No extra RBAC is needed.
- **Node autoscaling.** Worker requests let a cluster autoscaler add nodes for
  pending worker pods when the data volume is `ReadWriteMany`. A `ReadWriteOnce`
  volume pins every task pod to the runner's node, so the autoscaler (correctly)
  adds nothing there. Verified with the official cluster-autoscaler on Cluster
  API (`scripts/capd-autoscaler-e2e.sh`); the chart README's "Cluster
  autoscaler" section has the measured timings and recommended values. In
  short: raise `ARTEX_KUBE_POD_READY_TIMEOUT` (`sandbox.podReadyTimeout`) above
  the node provisioning time; a task pod still unschedulable at that timeout
  fails the command with HTTP 429 (`sandbox at capacity`), the panel does not
  pause the task, and the next command waits for the same pods. Task pods are
  bare pods that the autoscaler never evicts, so nodes drain when their tasks
  scale to zero. `ARTEX_KUBE_NODE_SELECTOR` (`k=v,...`),
  `ARTEX_KUBE_TOLERATIONS` (JSON) and `ARTEX_KUBE_PRIORITY_CLASS`
  (`sandbox.nodeSelector` / `tolerations` / `priorityClassName`) place task
  pods on a dedicated pool.
- **Status fields.** Each task in `GET /v1/tasks` also has `health`
  (`healthy`, `degraded`, `starting`, `queued`, `scaled_to_zero`),
  `scope_known` and `scope_source` (`live` from the running proxy,
  `last_applied` from the proxy NetworkPolicy of a task scaled to zero), and
  the response has a `summary` (`total`, `expected`, `healthy`, `degraded`,
  `starting`, `queued`, `scaled_to_zero`). The panel's
  `/api/sandbox/overview` carries the same.
- **No HPA for the runner.** It is the single writer of task pods and holds task
  and scaling state in memory; run exactly one replica.

## Running with the sandbox

The runner, worker and proxy are part of `docker-compose.yml` and
`docker-compose.ghcr.yml`. `install.sh` and `update.sh` generate
`ARTEX_RUNNER_TOKEN` and build the three images:

```bash
./install.sh   # first install
./update.sh    # existing checkout
```

Manual, from a source checkout (put `ARTEX_RUNNER_TOKEN` in `.env` once):

```bash
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d
```

From the published images:

```bash
docker compose -f docker-compose.ghcr.yml --profile build-only pull
docker compose -f docker-compose.ghcr.yml up -d
```

`docker-compose.sandbox.yml` is kept as a compatibility overlay; it is no longer
required.

## Breaking change: `ARTEX_SANDBOX=required` by default

Starting with this release, `ARTEX_SANDBOX` defaults to **`required`**. If
`artex-runner` is unavailable, ARTEX refuses to start new tasks and pauses
running tasks rather than falling back to local execution on the panel.

To opt out explicitly in development (degraded mode — logs a prominent startup
warning banner and records `sandbox=off` in every task event log):

```bash
ARTEX_SANDBOX=off
```

## Security Hardening Notes

- **Tamper-proof egress audit log**: `artex-egress-<id>` writes JSONL connection logs to a proxy-only bind mount (`/app/data/egress-audit/<id>/egress.jsonl`, mounted at `/audit:rw` inside the proxy) and stdout. The worker container only mounts `/app/data/tasks/<id>:/workspace:rw` and cannot read, truncate, or forge the egress audit log.
- **Kernel-backed kill-switch (no agent-writable state)**: `artex-worker-<id>` runs `/usr/local/bin/artex-exec-wrap --init` as PID 1 (reaping all orphaned children). On `POST /v1/tasks/{id}/kill`, `artex-runner` executes `/usr/local/bin/artex-exec-wrap --kill-uid 10001` as uid `10001` (preserving `--cap-drop ALL`) scanning `/proc` directly (defeating `setsid`, `nohup`, nested double-forked daemons, `trap '' TERM`, and `/tmp` tampering), verifies zero non-PID-1 uid-10001 processes remain, and falls back to force-removing the worker container if any check fails.
- **Browser & `WebFetch` containment**: In `ARTEX_SANDBOX=required` mode, local stdio MCP servers (including the default private browser MCP) are skipped on the panel; `WebFetch` enforces the task's `sandbox.EgressPolicy` on every URL, redirect hop, and pinned dial (with direct retry disabled); and the opt-in panel-hosted shared browser MCP is only attached when `target_gate` is enabled or an explicit egress proxy is configured, with every browser navigation URL gated against the task's `sandbox.EgressPolicy` (execution containment + scope-gated panel fetch/browser; full subresource browser network isolation requires running the shared browser behind `egress-guard` in `EGRESS_MODE=enforce`).

- **No scope drift (`approved_by_operator`)**: Only operator-approved `task_scope` rows (`approved_by_operator = true`, set exclusively via the operator API/UI or `TaskCreateOptions.CompanyIDs`) and operator `task_intercept_rules` grant sandbox egress to Bash, `WebFetch`, and the shared browser. Agent-added (`add_task_scope`), auto-added (`insert_assets`), and expanded rows are coverage-only (`approved_by_operator = false`). Tasks with no approved scope deny all egress by default.

### Operator Scope Writers & Archive Restore Semantics

| Write path | Sets `approved_by_operator` | Notes |
|---|---|---|
| `POST /api/tasks` (`TaskCreateOptions.CompanyIDs`, operator API) | `true` | Operator-selected companies at task creation |
| `POST /api/tasks/{id}/scope` (`AddOperatorScope`) | `true` | Operator API/UI; promotes existing unapproved coverage row if present |
| `POST /api/tasks/{id}/retarget` (`db.RetargetTask`) | `true` | Operator retarget to a newly provisioned target host |
| `add_task_scope` (`AddAgentScope`) | `false` | Agent coverage-only (even if `source="manual"` is passed) |
| `insert_assets` (`AddAutoScope`) | `false` | Auto-discovered coverage-only |
| `spawn_task` (`CompanyScopeByAgent: true`) | `false` | Agent-spawned subtask company links require operator approval before granting sandbox egress |
| Archive restore (`restoreTaskScopes`) | preserved (`false` if absent) | Post-0023 archives preserve `approved_by_operator`; legacy pre-0023 archives default to `false` (fail-closed — operators must re-approve scope rows before sandbox egress is granted) |

### Target-Gate Approval vs. Worker Egress (MVP Behavior)

In `ARTEX_SANDBOX=required` mode, **target-gate approval only clears the tool-call approval gate; worker egress (as well as sandbox `WebFetch` and shared-browser navigation) still requires an operator-approved Task Scope entry (`POST /api/tasks/{id}/scope`) or a task allow rule.**

This behavior is surfaced explicitly rather than failing silently:
- Approving a pending target-gate request via `POST /api/intercept/pending/{id}/decide` or `POST /api/intercept/pending/batch-decide` includes `sandbox_egress_note` in the JSON response when `ARTEX_SANDBOX=required`.
- Every sandbox egress denial from the per-task proxy (`HTTP 403`), `WebFetch`, and the shared browser states verbatim that target-gate approval only clears the tool gate and directs the operator to approve the target in Task Scope.

### Upgrade Notes (Migration `0023`)

- Migration `0023_task_scope_operator_approval.sql` adds `task_scope.approved_by_operator BOOLEAN NOT NULL DEFAULT FALSE` and backfills `approved_by_operator = TRUE` for all existing `source = 'manual'` rows so upgraded operator-scoped tasks retain sandbox egress immediately.
- Goal-derived/agent scopes (`source = 'agent'`, created via `add_task_scope`) and auto-discovered scopes (`source = 'auto'`, created via `insert_assets`) remain `approved_by_operator = FALSE` (coverage-only) and **must be re-approved once via the Task Scope UI (`POST /api/tasks/{id}/scope`)** if sandbox egress is required for those hosts.
