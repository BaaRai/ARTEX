# bbot passive recon sidecar

ARTEX can run breadth-first passive recon with [bbot](https://github.com/blacklanternsecurity/bbot)
on an optional sidecar, outside the sandbox worker. This fills the one gap the
sandbox cannot: the worker has no DNS and no route to third-party recon sources,
so bbot inside a task produces an empty event graph. The sidecar has DNS and
internet, while every packet to the **target** stays in the sandboxed worker.

The sidecar runs **passive (Mode P) scans only**: seeds, no `-t` targets, so no
module contacts the target. Active bbot modes are deliberately not exposed;
they would bypass the per-task egress proxy, traffic capture and the target
gate.

## Architecture

`N` is the task id. The panel is the only component that talks to the sidecar;
the sandboxed worker keeps using the per-task egress proxy for all target
traffic.

```mermaid
flowchart TB
  Browser["Operator browser"]

  subgraph CONTROL["Control plane (default network)"]
    Panel["artex panel<br/>API + embedded UI :8787<br/>recording proxy :8788"]
    PG[("PostgreSQL<br/>pgdata volume")]
  end

  subgraph EXECUTION["Execution plane"]
    Runner["artex-runner :8789<br/>holds the Docker socket"]
    Worker["artex-worker-N<br/>uid 10001, read-only rootfs<br/>no default route"]
    Egress["artex-egress-N<br/>HTTP CONNECT :3128 / SOCKS5 :1080<br/>operator scope + allow rules"]
  end

  subgraph RECON["Recon plane (bbot-net bridge)"]
    Bbot["artex-bbot sidecar :8090<br/>passive Mode P only<br/>no DB / no Docker socket"]
    BbotData[("bbot-data<br/>jobs + output.json")]
  end

  subgraph STATIC["Static analysis (ghidra-internal)"]
    Ghidra["ghidra sidecar :9090"]
  end

  Internet(("Targets and<br/>third-party sources"))

  Browser -->|"HTTP 127.0.0.1:8787<br/>JWT auth"| Panel
  Panel <-->|"SQL"| PG
  Panel -->|"runner API<br/>runner-net (internal)"| Runner
  Runner -->|"docker create / exec"| Worker
  Worker -->|"only route<br/>artex-task-N (internal)"| Egress
  Egress -->|"allowlisted CONNECT<br/>DNS resolved and pinned"| Internet
  Panel -->|"ARTEX_BBOT_URL<br/>/api/bbot to /v1/scans"| Bbot
  Bbot <--> BbotData
  Bbot -->|"DNS + passive source APIs<br/>no target contact"| Internet
  Panel -->|"ARTEX_GHIDRA_URL"| Ghidra
  Egress -.->|"capture-net (internal)<br/>when traffic capture is on"| Panel
```

### Agent recon and testing flow

```mermaid
sequenceDiagram
  autonumber
  participant Ag as Agent run
  participant Pa as Panel tool host
  participant Sb as bbot sidecar
  participant Wk as Sandbox worker
  participant Eg as Egress proxy
  participant Net as Internet / target

  Ag->>Pa: bbot_recon(seeds)
  Pa->>Pa: seeds vs approved Task Scope + deny rules
  alt seed not approved
    Pa-->>Ag: refused - approve it in Task Scope
  else seed approved
    Pa->>Sb: POST /v1/scans (passive, fixed modules)
    Sb->>Net: third-party source queries (no target contact)
    Net-->>Sb: passive events
    Sb-->>Pa: GET /v1/scans/id - done
    Pa->>Pa: bbot_recon_fetch writes bbot-output/scan/output.json
    Ag->>Pa: ingest_bbot(relative path)
    Pa->>Pa: scope_distance 0 to insert_assets, else intel facts
  end

  Ag->>Wk: Bash / httpx / nuclei / katana (via runner)
  Wk->>Eg: HTTP CONNECT or SOCKS5
  Eg->>Eg: allowlist + DNS pin
  Eg->>Net: allowed target request
  Net-->>Eg: response
  Eg-->>Wk: response
  Wk-->>Ag: tool result
```

The split is deliberate: **discovery** (DNS and third-party sources) runs on the
bbot sidecar; **every packet to the target** still leaves the sandboxed worker
through `artex-egress-N`, so traffic capture, the egress allowlist and the
target gate keep applying to the testing phase.

## Enabling it

The service is part of `docker-compose.bbot.yml`. Start the stack with it:

```bash
docker compose -f docker-compose.yml -f docker-compose.desktop.yml \
  -f docker-compose.ghidra.yml -f docker-compose.bbot.yml up -d
```

On Windows, `start-artex.cmd` already includes it. The overlay builds
`artex-bbot:local` from `Dockerfile.bbot` (on top of `artex:local`, which carries
the pinned bbot venv) and sets `ARTEX_BBOT_URL=http://bbot:8090` on the panel.

| Variable | Meaning |
|---|---|
| `ARTEX_BBOT_URL` | Sidecar base URL. Empty disables the integration; the `bbot_*` tools are dropped and the Recon page reports "not configured". |
| `ARTEX_BBOT_API_KEY` | Optional bearer token when the endpoint sits behind an authenticating proxy. |

Without the overlay, ARTEX runs exactly as before.

## Operator page (Function → Recon)

- Shows the sidecar health, sidecar version and bbot version.
- Starts one passive scan at a time (seeds, optional scan name).
- Lists recent scans with status, seeds, start time and output size.
- Shows the `scan.log` tail and previews/downloads `output.json`.

Operator scans are an explicit operator action: they are not task-scoped. Use
the agent tools when the scan must be tied to a task and its authorization.

## Agent tools

The tools are built-in worker tools; no MCP server is involved. They are dropped
from the catalog when `ARTEX_BBOT_URL` is unset.

| Tool | Kind | What it does |
|---|---|---|
| `bbot_status` | read | Sidecar health, versions and busy state. |
| `bbot_recon` | write | Start a passive scan on in-scope seeds. Returns a scan id. |
| `bbot_recon_status` | read | Wait server-side for the scan (default 60 s, max 300 s) and return status, log tail and error. |
| `bbot_recon_fetch` | write | Write the finished `output.json` into the run directory as `bbot-output/<scan>/output.json` and return the relative path. |

The skill flow is:

1. `bbot_recon` with seeds (domains, IPs or CIDRs; at most 50).
2. `bbot_recon_status` until `done`.
3. `bbot_recon_fetch` to place the file in the run directory.
4. `ingest_bbot` on the returned relative path. It routes `scope_distance == 0`
   assets through `insert_assets` and every other event to `third_party_intel`
   facts; event text is treated as untrusted data.

### Authorization

`bbot_recon` checks **every seed against the task's operator-approved scope**
before it calls the sidecar:

- a domain must be covered by the task's approved scope domains or an allow
  rule (the same allowlist the egress proxy uses, including deny rules);
- an IP must be covered by an approved CIDR;
- a CIDR seed must be fully contained in an approved CIDR.

A refused seed is listed back to the model with the instruction to approve it in
Task Scope. **Target-gate approval alone does not widen recon scope** — the
target gate clears the tool call, not the authorization list. The target gate
also sees the seeds (they are extracted as declared targets), so an agent cannot
silently recon an unapproved asset.

`bbot_recon_fetch` writes with the same `os.Root` confinement as the file
tools: a path outside the run directory, a symlink or a hard link is refused.

## Sidecar API

All endpoints are on the compose network only; there is no host port and no
authentication of its own (like the Ghidra sidecar).

```
GET  /v1/health
GET  /v1/scans?limit=20
POST /v1/scans            {"seeds":["example.com"],"scan_name":"passive","timeout_seconds":1800}
GET  /v1/scans/{id}
GET  /v1/scans/{id}/output
```

One scan runs at a time; a second start answers `409`. The request is typed and
`DisallowUnknownFields` is set: the caller cannot pass bbot flags, modules or
output directories. Seeds are validated as domains/IPs/CIDRs; the module set is
fixed to the keyless Mode P list from the bundled `bbot-recon` skill.

## Trust boundary and security notes

- **Opt-in only.** Without the overlay (or `ARTEX_BBOT_URL`), nothing starts and
  the tools report "not configured".
- **No panel/DB access.** The sidecar is on its own `bbot-net` bridge. It has no
  postgres credentials, no Docker socket and no task networks.
- **Hardened container.** `read_only: true`, writable only `/data` and a bounded
  `/tmp` tmpfs, `cap_drop: ALL`, `no-new-privileges:true`, `pids_limit: 512`,
  `mem_limit: 2g`, `cpus: 2.0` and a pinned build base.
- **Residual egress.** The sidecar has the Docker host's outbound route, which
  passive scans need. It can therefore reach the LAN/host by default; run it
  behind `egress-guard` if that is not acceptable in your deployment.
- **Untrusted data.** bbot processes third-party and target text. Its output is
  ingested through the typed `ingest_bbot` parser, never executed.
- **No traffic capture.** bbot's own HTTP requests are not in ARTEX's traffic
  store; `output.json` is the evidence. All subsequent target testing goes
  through the sandbox proxy and is captured normally.
- **Third-party availability.** Source modules depend on public services that
  may rate-limit or disappear; the scan still finishes with partial output.

## Rebuild after updating ARTEX

```bash
docker compose -f docker-compose.yml -f docker-compose.desktop.yml \
  -f docker-compose.ghidra.yml -f docker-compose.bbot.yml build bbot
```

`update.sh` rebuilds the panel and worker images; the bbot sidecar is derived
from `artex:local`, so rebuild it after the panel so it carries the same bbot
venv and tools.

## Troubleshooting

- **Recon page says "not configured"** — the overlay is not running or
  `ARTEX_BBOT_URL` is empty. Check `docker compose ... ps bbot` and
  `docker compose ... logs bbot`.
- **"a scan is already running"** — one scan at a time; wait or fetch the
  running scan.
- **"seed not in the task's operator-approved scope"** — approve the seed in
  Task Scope (or add an allow rule); do not confuse this with target-gate
  approval.
- **Scan finishes with `dnsresolve: 0` / source errors** — the sidecar has no
  outbound DNS or the source is unavailable. Check the container's network and
  the `scan.log` tail.
