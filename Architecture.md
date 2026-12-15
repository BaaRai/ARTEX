# ARTEX architecture

ARTEX is split into four trust planes:

- **Control plane** — the panel (API + embedded UI) and PostgreSQL.
- **Execution plane** — the runner, one disposable worker per task, and that task's egress proxy.
- **Recon plane** — the optional passive bbot sidecar.
- **Static analysis** — the optional Ghidra sidecar.

`N` is the task id. The panel is the only component that talks to the bbot and
Ghidra sidecars; the sandboxed worker keeps using the per-task egress proxy for
all target traffic.

## Topology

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

## Agent recon and testing flow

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

## Service URLs

Docker service names resolve only **inside the compose networks**. The host
column is what is published on the Docker host; everything else is intentionally
internal.

| Service | Container | URL from the panel / compose network | Host URL | Network | Auth |
|---|---|---|---|---|---|
| Panel UI + API | `artex-artex-1` | `http://artex:8787` | `http://127.0.0.1:8787` (`ARTEX_BIND_ADDR`) | `default`, `runner-net`, `capture-net`, `ghidra-internal`, `bbot-net` | JWT (`/api/*`; `/api/health` public) |
| Recording MITM proxy | `artex-artex-1` | `http://artex:8788` | `http://127.0.0.1:8788` | `default`, `capture-net` | capture CA + token |
| PostgreSQL | `artex-postgres-1` | `postgres:5432` | — | `default` | SCRAM (`ARTEX_PG_*`) |
| Runner API | `artex-artex-runner-1` | `http://artex-runner:8789` | — | `runner-net` (internal) | Bearer `ARTEX_RUNNER_TOKEN` |
| Worker | `artex-worker-N` | not directly addressable | — | `artex-task-N` (internal) | — |
| Egress proxy | `artex-egress-N` | `http://artex-egress-N:3128` (HTTP CONNECT), `socks5h://artex-egress-N:1080` | — | `artex-task-N` + `egress-net` | task scope allowlist |
| bbot recon sidecar | `artex-bbot-1` | `http://bbot:8090` | — | `bbot-net` | none; network-isolated (panel `ARTEX_BBOT_URL`) |
| Ghidra sidecar | `artex-ghidra-1` | `http://ghidra:9090` | — | `ghidra-internal` | none; network-isolated (panel `ARTEX_GHIDRA_URL`) |
| LLM provider (external) | — | `ARTEX_LLM_BASE_URL` (for example `https://openrouter.ai/api/v1`) | — | panel egress | provider API key |

The host publishes only two ports, both bound to `127.0.0.1` by default:
`8787` (panel) and `8788` (recording proxy). `ARTEX_BIND_ADDR=0.0.0.0` widens
`8787` only. PostgreSQL, the runner, the worker, the egress proxy, bbot and
Ghidra have no host port. The two sidecars have no authentication of their own,
so publishing them would expose an unauthenticated API to every process on the
host.

## API surfaces

- **Panel:** `http://127.0.0.1:8787` — embedded UI; `/api/health` is public,
  everything else needs a JWT. The Recon page is
  `http://127.0.0.1:8787/function/recon`.
- **bbot sidecar** (`http://bbot:8090`):
  `GET /v1/health`, `GET /v1/scans`, `POST /v1/scans`,
  `GET /v1/scans/{id}`, `GET /v1/scans/{id}/output`.
  The panel exposes them to the UI as `/api/bbot/*` behind auth.
- **Ghidra sidecar** (`http://ghidra:9090`): the panel's `ghidra_*` tools call
  its REST API; it is never called from the browser.
- **Runner** (`http://artex-runner:8789`): `/v1/health`,
  `/v1/tasks/{id}/exec`, `/v1/tasks/{id}/kill`, `/v1/tasks/{id}/mcp`;
  every endpoint needs the runner bearer token.

Useful checks from the panel container:

```bash
docker compose exec artex curl -sS http://bbot:8090/v1/health
docker compose exec artex curl -sS http://ghidra:9090/openapi.json
docker compose exec artex curl -sS -H "Authorization: Bearer $ARTEX_RUNNER_TOKEN" \
  http://artex-runner:8789/v1/health
```

## Networks and volumes

| Network | Members | Internet | Purpose |
|---|---|---|---|
| `default` | panel, PostgreSQL | panel yes | Panel/DB traffic |
| `runner-net` | panel, runner | no | Runner API |
| `capture-net` | panel, per-task egress proxies | no | Traffic capture chain to `:8788` |
| `egress-net` | per-task egress proxies | yes | Only path to targets |
| `artex-task-N` | worker, that task's egress proxy | no | Per-task isolation |
| `bbot-net` | panel, bbot sidecar | bbot yes | Passive recon |
| `ghidra-internal` | panel, Ghidra sidecar | no | Static analysis |

| Volume | Used by | Contents |
|---|---|---|
| `pgdata` | PostgreSQL | database |
| `data` | panel (Docker Desktop overlay) | tasks, traffic, evidence |
| `keys` | panel | JWT + secret keys |
| `skills` | panel | skills |
| `bbot-data` | bbot sidecar | jobs, `output.json`, bbot home/deps |
| `ghidra-data` | Ghidra sidecar | analysis projects |

On native Linux installs the panel uses the host bind mounts `./data`,
`./keys` and `./skills` instead of the named volumes.
