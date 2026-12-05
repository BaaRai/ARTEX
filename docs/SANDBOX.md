# ARTEX per-task sandbox

The sandbox separates the privileged **panel** (`artex`, holding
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
3. **`artex-worker-<id>` (`artex-worker:local`)**: Runs as `30002:30002` (the panel's tool user, so the file tools and the worker share `data/tasks/<id>`),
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

## Scratch space and storage layout

Every location a tool can write must have a bound, so that one scan cannot fill the Docker
storage shared by all containers on the host (issue 175).

| Mode | Location | Bound |
|---|---|---|
| `required` | worker `/tmp`, `/home/exec` | tmpfs 512m / 128m |
| `required` | worker `/workspace` (`data/tasks/<id>`) | the data volume |
| `off` | panel `/tmp` | tmpfs `ARTEX_TMP_SIZE` (default 1g) |
| `off` | panel `/run/artex-tmp` (server TMPDIR) | tmpfs `ARTEX_SERVER_TMP_SIZE` (default 256m) |
| `off` | task workspace `/app/data/tasks/<id>` | the data volume |
| `off` | tool home `/home/artex-tool` (HOME, pip/npm caches, bbot config) | container overlay, not bounded |

Large scratch output (bbot scans, downloads) goes to the task workspace on the data volume: the
bbot-recon skill runs with `TMPDIR` and `-o` under `/app/data/tasks/<id>`. A bbot scan in `required` mode needs
the same, because the worker's `/home/exec` (128m) is too small for it. The tool home in `off`
mode is still in the overlay layer (it holds the preinstalled bbot tools), so keep Docker's storage on
its own filesystem, separate from the database volume. Not covered yet: a free-space check
before heavy tools and a degraded `/api/health` state when the root filesystem is near full.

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

The three services are defined in `docker-compose.yml`; there is no overlay file.

## `ARTEX_SANDBOX=required` is the default

`ARTEX_SANDBOX` defaults to **`required`**. If
`artex-runner` is unavailable, ARTEX refuses to start new tasks and pauses
running tasks rather than falling back to local execution on the panel.

To opt out explicitly in development (degraded mode — logs a prominent startup
warning banner and records `sandbox=off` in every task event log):

```bash
ARTEX_SANDBOX=off
```

## What `required` mode refuses on the panel

Everything that would run an agent-controlled process, or connect out, from the
panel process instead of the task's container is routed, gated or refused:

| Path | In `required` mode |
|---|---|
| `Bash`, command custom tools | run in the task's worker container; with no task context (chat, triggered runs, sub-agents) they fail, never run locally |
| `WebFetch`, `http` custom tools | the task's egress policy applies to the URL, every redirect hop and every connection (pinned IP) |
| `script` custom tools (Python) | refused: the interpreter would run on the panel |
| stdio MCP servers, including the seeded Playwright `browser` MCP | refused: no browser tool in this mode (remote MCP transports work) |
| interactive shell tools (`shell_*`) | not offered |

If the runner is unreachable, new tasks are refused and running tasks are paused
and their containers killed; there is no local fallback. Pausing or deleting a task
kills its worker and egress proxy.

## Egress scope

A task's egress allowlist is built from its own scope domains and CIDRs and its
enabled `allow` intercept rules (`exact_domain`, `domain_suffix`, `cidr`, `ip`,
`exact_ip`). **Company assets grant no egress** in this release: upstream freezes a
company's hosts at operator approval (migrations `0019`-`0025` of the upstream
line), and that record is not ported, so live company assets must not let the
planner widen egress by itself. A task that needs a company's hosts needs explicit
scope entries or allow rules. Porting the approval record is a follow-up.

## Known limits

- `ARTEX_SANDBOX=off` keeps the panel-side exposure (tools run in the panel container).
- The panel's own database tools, the file tools and the file manager still run on the panel
  (tool isolation `artex-tool` applies there), not in the worker.
- **File tools are confined to the task directory.** `Read`, `Write`, `Edit`, `LS`, `Glob` and `Grep` run on the
  panel as the tool user, which owns every `data/tasks/<id>`, and the worker writes the task directory, so a worker
  can plant a link into another task. In `required` mode the helper therefore restricts itself with Landlock to
  the task directory (read and write below it, read and execute of the system paths) before the tool runs, and a
  link that leads out is refused when it is followed. This needs a kernel with Landlock (Linux 5.13+, `landlock`
  in the active LSMs) and tool isolation; without isolation the file tools refuse. A host without Landlock can set
  `ARTEX_SANDBOX_FILETOOLS_UNCONFINED=1` to accept the bridge between tasks. Chat and other sessions that carry no
  task sandbox context are not confined.
- A proxy configured on an `http` custom tool must itself be inside the task scope.
