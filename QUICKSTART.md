# ARTEX quick start

The short path from a fresh stack to a scoped task with bbot recon. For the
topology and service URLs see [Architecture.md](Architecture.md); for the full
install reference see [INSTALL.md](INSTALL.md).

## 1. Start the stack

Requirements: Docker Desktop (Windows/macOS) or Docker Engine (Linux), 4+ CPU
cores, 8 GB+ RAM, and enough disk for the images and task data.

```powershell
cd C:\path\to\ARTEX
.\start-artex.cmd
```

`start-artex.cmd` runs the base compose file plus the desktop, Ghidra and bbot
overlays. The equivalent command is:

```bash
docker compose -f docker-compose.yml -f docker-compose.desktop.yml \
  -f docker-compose.ghidra.yml -f docker-compose.bbot.yml up -d
```

First login:

```powershell
docker logs artex-artex-1 2>&1 | Select-String "Setup token"
```

Open <http://127.0.0.1:8787/setup>, paste the token, set the password. The UI is
then at <http://127.0.0.1:8787>.

## 2. Configure a model

**System → LLM** → add a profile (provider, base URL, key, model) → test → set it
active. A task cannot plan or run without a working model.

`.env` can seed the same values (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`,
`ARTEX_LLM_PROVIDER`, `ARTEX_LLM_MODEL`, `ARTEX_LLM_BASE_URL`). For a local
Ollama/vLLM, add its exact endpoint to `ARTEX_LLM_PRIVATE_ENDPOINTS` (for example
`host.docker.internal:11434`).

## 3. The three concepts that matter

- **Task** — one engagement run: a goal, a test scope, a model chain and a
  planner/worker loop. The planner splits the goal into intents; workers execute
  them with the real tools.
- **Target / Test Scope** — the authorized assets. A row can be a company,
  root domain, subdomain, IP or CIDR. **Operator-approved rows are both the
  coverage denominator and the worker's egress allowlist.** Agent-discovered
  assets are coverage-only until you approve them.
- **Target gate** — a per-call approval of the target a tool call declares. It
  clears the tool call; **it does not widen worker egress**. Task Scope does.

## 4. Create a task and add targets

1. **Function → Tasks → New task**.
2. Write the goal, for example:  
   *"Map example.com and test its public web surface. Stay inside the approved
   test scope and verify every finding with evidence."*
3. Optional: link a **Company** (shared asset inventory), choose a category, a
   model chain, coverage profile, target gate or Turbo mode.
4. Create/start the task.
5. Open the task → **Overview → Test scope** → add the target:
   - `root_domain` → `example.com`
   - `cidr` → `203.0.113.0/24`
   - `ip` / `subdomain` / `company` as needed.
6. A row you add here as the operator is approved immediately; the worker's
   egress allowlist is refreshed without restarting the task.

If the target gate is on, approve its in-run requests in the task. Remember:
those approvals are per call; the scope row is what lets the worker connect.

## 5. Passive recon with bbot

bbot runs on the optional sidecar because the sandboxed worker has no DNS and no
route to third-party sources. It performs **passive (Mode P) scans only**:
seeds, no target contact.

**Check it:** **Function → Recon** should show bbot `3.1.0` and `idle`, or:

```powershell
docker ps --filter "name=artex-bbot-1"
```

**Operator scan (quick intel):** Function → Recon → enter seeds
(`example.com`, one per line) → **Start passive scan** → watch the log, download
`output.json`. Operator scans are not task-scoped; use them for a quick look.

**Task scan (ties results to assets/facts):**

1. Approve the seed in **Test scope** first.
2. Ask the agent, for example:

   > Use `bbot_recon` on example.com (already in Test Scope) with scan name
   > `passive-subdoms`. Poll it with `bbot_recon_status`, fetch it with
   > `bbot_recon_fetch`, then call `ingest_bbot` on the returned path. Summarize
   > the in-scope discoveries before testing them.

The agent's tool chain is:

```
bbot_recon(seeds)
  → bbot_recon_status(scan_id, wait_seconds)
  → bbot_recon_fetch(scan_id)      # writes bbot-output/<scan>/output.json
  → ingest_bbot(path)              # scope_distance 0 → assets; rest → intel facts
```

If a seed is refused, it is not in the operator-approved Task Scope. Approve it
there; target-gate approval alone will not pass.

## 6. Test and verify

With the scope approved, the agent can run `httpx`, `katana`, `nuclei`, `ffuf`,
`sqlmap`, `nmap` and Bash in the sandbox worker. All target traffic leaves
through the per-task egress proxy, so it is allowlisted and recorded.

Review **Function → Findings** (status, severity, proof), **Function → Traffic**
(recorded exchanges) and **Function → Browser** (shared browser). A finding is
only `verified` when its evidence supports it.

## 7. Optional add-ons

| Want | Enable |
|---|---|
| Mobile/APK analysis (JADX, Frida, ADB) | Build the REA MCP image and register the `rea` profile — [MCP-CONTAINERS.md](docs/MCP-CONTAINERS.md) |
| Android device/emulator | `ARTEX_ADB_ENDPOINTS`, `ARTEX_ADB_SERIAL`; `ARTEX_WORKER_KVM=on` on Linux |
| Local model | Ollama on the host + `ARTEX_LLM_PRIVATE_ENDPOINTS=host.docker.internal:11434` |
| Chat control / alerts | System → Chat bot, System → Notifications |
| External tools via MCP | System → MCP (Streamable HTTP or SSE) |
| Outbound allowlist (Linux) | `docker-compose.egress.yml`, `EGRESS_MODE=enforce` |
| Backups | `scripts/backup.sh` — [OPS.md](docs/OPS.md) |

The full list with trade-offs is in [Architecture.md](Architecture.md#optional-services-and-capabilities).

## Common gotchas

- **403 or "no route" from the worker** — the host is not in an approved Test
  Scope row (or is denied by a block rule).
- **bbot seed refused** — approve it in Test Scope, not only the target gate.
- **"bbot/Ghidra is not configured"** — the overlay is not running or
  `ARTEX_BBOT_URL` / `ARTEX_GHIDRA_URL` is empty; start with `start-artex.cmd`.
- **Worker cannot resolve DNS** — expected. The worker has no external DNS; the
  egress proxy resolves for proxied requests, and bbot does discovery on the
  sidecar.
- **First task fails with "No such image"** — build the worker and egress proxy
  images (`docker compose --profile build-only build artex-worker artex-egress-proxy`).
- **Windows/macOS isolation self-test** — use the desktop overlay; `start-artex.cmd`
  includes it.
