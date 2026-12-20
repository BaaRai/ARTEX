# Install Guide

ARTEX is self-hosted. The primary deployment method is Docker Compose, which builds and runs the ARTEX control panel, PostgreSQL, the sandbox runner, and per-task worker/egress-proxy images together. The web console starts without LLM credentials so you can configure either a **Claude subscription profile (`claude-oauth`)** or a standard API key in the UI after logging in.

> **Build from this repository checkout**: Do not use upstream's prebuilt `ghcr.io/baarai/artex` images (`docker-compose.ghcr.yml`) if you want the Claude subscription bridge. Upstream images do not include the `claude-bridge` sidecar or fork database migrations.

| Method | Requirements | Best For |
| --- | --- | --- |
| **Docker Compose (Manual)** | Docker Engine 24+ or Docker Desktop, Compose v2, Buildx | Linux, Windows, and macOS deployments with full control over overlays |
| **Interactive Script (`./install.sh`)** | Native Linux with Docker + Compose v2 | Quick guided setup on a Linux host |
| **Source Build** | Go 1.26+, Node.js 22+, PostgreSQL 16, Linux started as root (the sidecar's `npm ci` installs the Claude Code binary for `claude-oauth`) | Development or environments where the control panel runs outside Docker |

---

## Requirements

- **Container engine**: Docker Engine 24+ with the **Compose v2** and **Buildx** plugins (Docker Desktop on Windows and macOS bundles both). Builds fail with `failed to parse platform` if Buildx is missing.
  - *Rootless Podman*: Supported when its Docker-compatible Unix socket is reachable. `artex-runner` always connects to `/var/run/docker.sock` inside its container, mapped from `ARTEX_DOCKER_SOCK` on the host (`install.sh` and `update.sh` detect rootless Podman via `podman info` and record the path in `.env`). Task networking, cgroup limits, and port publishing under rootless Podman remain experimental.
- **Database**: PostgreSQL 16 (started automatically in Docker Compose deployments; required externally for standalone binary runs).
- **LLM credentials**: Either a Claude subscription token generated with `claude setup-token` (on any machine with Claude Code and a browser; entered in the web UI after startup) or an Anthropic / OpenAI-compatible API key (in the web UI, or as `ANTHROPIC_API_KEY` / `OPENAI_API_KEY` in `.env`).
- **Host ports**: `8787` (web console) and `8788` (traffic recording proxy) free on `127.0.0.1`.

---

## Option 1: Docker Compose (Recommended)

### 1. Clone and Configure `.env`

```bash
git clone https://github.com/cos7/ARTEX-claude-bughunter.git
cd ARTEX-claude-bughunter
[ -f .env ] || cp .env.example .env
```

Edit `.env` and set the required secrets:

- `POSTGRES_PASSWORD`: Choose a strong database password.
- `ARTEX_RUNNER_TOKEN`: Required shared secret between the panel and `artex-runner` (generate one with `openssl rand -hex 32`). Compose refuses to start if this is empty.

> Do **not** put `CLAUDE_CODE_OAUTH_TOKEN` in `.env`. Subscription tokens are stored exclusively inside encrypted LLM profiles in the web UI; any environment variable with that name is ignored and scrubbed at startup.

### 2. Build and Start on Native Linux

```bash
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d
```

`ARTEX_RUNNER_TOKEN` is empty in `.env.example` on purpose: it is a secret shared by the panel and
the runner, so each installation needs its own value. Paste what `openssl rand -hex 32` prints after
`ARTEX_RUNNER_TOKEN=` before the first `docker compose` command. In PowerShell, where `cp` and
`openssl` may be missing, the same two steps are:

```powershell
if (-not (Test-Path .env)) { Copy-Item .env.example .env }   # keeps an existing .env
$b = New-Object byte[] 32
[System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
-join ($b | ForEach-Object { $_.ToString('x2') })   # paste the output after ARTEX_RUNNER_TOKEN=
```

The two build commands are both needed: `artex-worker` and `artex-egress-proxy` are build-only
services the runner instantiates per task, and a plain `docker compose up -d --build` skips them
(the first task then fails with `No such image: artex-egress-proxy:local`, #900).

### 3. Build and Start on Docker Desktop (Windows and macOS)

Docker Desktop bind mounts do not preserve POSIX ownership semantics required by ARTEX's startup isolation self-test, causing `artex` to restart in a loop (`self-test failed`). Layer `docker-compose.desktop.yml` to store `data`, `keys`, and `skills` in named Docker volumes instead:

```bash
# 1. Build main services
docker compose build artex artex-runner

# 2. Build per-task sandbox images
docker compose --profile build-only build artex-worker artex-egress-proxy

# 3. Start the stack with the desktop overlay
docker compose -f docker-compose.yml -f docker-compose.desktop.yml up -d
```

Keep passing `-f docker-compose.yml -f docker-compose.desktop.yml` on subsequent `logs`, `ps`, `up`, and `down` commands. (If you run Docker Engine inside WSL2 with the checkout under `/mnt/c`, either move the checkout to the native WSL2 filesystem or use the desktop overlay above.)

### 4. First Login and Health Check

Retrieve the one-time setup token printed during initialization:

```bash
docker compose logs artex | grep -i "setup token"
```

Open `http://localhost:8787`, paste the setup token at `/setup`, and choose your administrator password.

Verify that the stack is healthy:

```bash
docker compose ps
curl -sS http://127.0.0.1:8787/api/health
```

`/api/health` returns `{"ok":true}` without authentication.

---

## Option 2: Interactive Script (Native Linux)

On native Linux hosts, `./install.sh` automates `.env` creation, random secret generation, version stamping, and image builds:

```bash
git clone https://github.com/cos7/ARTEX-claude-bughunter.git
cd ARTEX-claude-bughunter
./install.sh
```

Select **`1) All-Docker install`**, then grab your setup token with `docker compose logs artex | grep -i "setup token"` and visit `http://localhost:8787`.

*(On Windows or macOS with Docker Desktop, use [Option 1](#3-build-and-start-on-docker-desktop-windows-and-macos) instead so `docker-compose.desktop.yml` is applied.)*

---

## Option 3: Building from Source

Running the `artex` binary directly on the host requires **Go 1.26+**, **Node.js 22+**, an accessible **PostgreSQL 16** instance, and (if using `claude-oauth`) `node` on `PATH`. The Claude Code binary comes from the Agent SDK's platform package (`@anthropic-ai/claude-agent-sdk-<os>-<arch>`), which the sidecar's `npm ci` installs; no host Claude Code install is needed at runtime.

1. **Compile the `claude-bridge` sidecar**:

   ```bash
   cd sidecar/claude-bridge
   npm ci
   npm run build
   cd ../..
   ```

   ARTEX automatically locates `sidecar/claude-bridge/dist/main.js` relative to the binary or working directory. `install.sh`'s "Run locally" mode and `update.sh` do not build the sidecar; without this step `claude-oauth` fails with `sidecar not found`.

2. **Build the frontend and embedded Go binary**:

   ```bash
   cd web && npm ci --ignore-scripts && npm run build:static && cd ..
   rm -rf server/webui/dist && mkdir -p server/webui && cp -r web/out server/webui/dist
   CGO_ENABLED=0 go build -tags embedui -trimpath -o artex ./cmd/artex
   ```

3. **Configure and run**: copy `config.example.json` to `config.json` (or set `ARTEX_PG_DSN`), then start `./artex` as root (for example `sudo ./start.sh`): agent processes run as an unprivileged executor (uid 10001), and startup stops when that isolation cannot be checked. A standalone binary defaults to `ARTEX_SANDBOX=required` and refuses to run tasks unless it can reach an `artex-runner` (`ARTEX_RUNNER_URL`, `ARTEX_RUNNER_TOKEN`); `ARTEX_SANDBOX=off` runs without a sandbox in degraded mode.

   For config.json details, degraded mode, systemd service units and production host configuration, see [docs/local-systemd-deployment.md](docs/local-systemd-deployment.md).

---

## Configuring a Claude Subscription Profile (`claude-oauth`)

1. Run `claude setup-token` on any machine with a browser and copy the printed OAuth token.
2. In the ARTEX web UI, open **LLM** in the sidebar (AI & Tools), go to **Model profiles → Create**, and set **Format** to **Claude OAuth**.
3. Paste the token into `CLAUDE_CODE_OAUTH_TOKEN`.
4. Leave Model and Effort at their defaults (`opus` and `high`) or customize them, click **Test connection** to verify with a live call, save the profile, then click **Set as active** on its card (new profiles are not activated automatically) or bind it to specific agents.

See [docs/claude-oauth.md](docs/claude-oauth.md) for quota hold behavior, usage tracking, and refusal fallback details.

---

## Accessing the Console from Another Machine

By default, ARTEX binds `127.0.0.1:8787`. To access an instance running on a remote Linux host or inside WSL, prefer an SSH tunnel:

```bash
ssh -L 8787:127.0.0.1:8787 user@server
```

Then browse to `http://localhost:8787` locally. If you explicitly need to listen on external interfaces, set `ARTEX_BIND_ADDR=0.0.0.0` in `.env` and recreate the container (`docker compose up -d artex`, adding the `-f` pair on Docker Desktop), placing the service behind a firewall or authenticated reverse proxy. The one-time setup token only guards initial account creation.

---

## Updating and Backups

### Updating

Pull new commits (or merge upstream) and rebuild **both** the main containers and the `build-only` per-task images:

```bash
git pull
# Native Linux: ./update.sh
# Or manually (use -f docker-compose.yml -f docker-compose.desktop.yml on up -d for Docker Desktop):
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d
```

Source builds: re-run `npm ci && npm run build` in `sidecar/claude-bridge` after pulling, then rebuild the binary.

### Backups

Back up three items together (see [docs/OPS.md](docs/OPS.md) for full operational procedures):

1. The PostgreSQL database (`pg_dump`).
2. `./data` (on Docker Desktop: the `<project>_data` volume, e.g. `artex-claude-bughunter_data`, plus the `./data/tasks` and `./data/egress-audit` bind mounts the runner still uses).
3. `./keys/` (`secret.key` and `jwt.key`; or `ARTEX_SECRET_KEY` / the `<project>_keys` volume on Docker Desktop). Encrypted credentials—including `claude-oauth` tokens and API keys—cannot be decrypted from a database dump without `secret.key`.

---

## Troubleshooting

### `required variable ARTEX_RUNNER_TOKEN is missing a value`

Compose stops before building or starting when `.env` is missing or
`ARTEX_RUNNER_TOKEN` is empty. Follow the [configuration steps](#1-clone-and-configure-env)
and paste the generated token itself: Compose does not execute commands in
`.env`, so `ARTEX_RUNNER_TOKEN=$(openssl rand -hex 32)` is refused.

An empty shell variable overrides the value in `.env`. Remove it with
`unset ARTEX_RUNNER_TOKEN` or `Remove-Item Env:ARTEX_RUNNER_TOKEN` in PowerShell.

### `http://localhost:8787` does not respond

1. Run `docker compose ps` and confirm `postgres`, `artex`, and `artex-runner` are `Up` rather than `Restarting`.
2. Check port mappings with `docker compose port artex 8787`. An empty result usually means an incomplete Compose command or conflicting override.
3. Test `curl -sS http://127.0.0.1:8787/api/health` directly on the Docker host.
4. Inspect `docker compose logs --tail=120 artex` (redact setup tokens and secrets before sharing logs).

### `artex` container restarts in a loop (`self-test failed`)

Host bind mounts on Docker Desktop (Windows/macOS) or WSL2 `/mnt/c` directories fail POSIX ownership checks. Bring the stack down and start it with `-f docker-compose.yml -f docker-compose.desktop.yml` as shown in [Docker Desktop setup](#3-build-and-start-on-docker-desktop-windows-and-macos). On native Linux, ensure `./data`, `./keys`, and `./skills` reside on a native POSIX filesystem rather than NTFS/9p.

### First task fails with `No such image: artex-egress-proxy:local` or `artex-worker:local`

`docker compose up -d --build` does not build services behind the `build-only` profile. Run:

```bash
docker compose --profile build-only build artex-worker artex-egress-proxy
```

### `no usable Claude token (401)` or sidecar errors

- Verify that you pasted a `claude setup-token` value directly into the profile's `CLAUDE_CODE_OAUTH_TOKEN` field on its **LLM → Model profiles** card and saved it. Environment variables and host `claude` logins are intentionally ignored.
- On a local source build (non-Docker), make sure `node` (v22+) is on `PATH` and `sidecar/claude-bridge/dist/main.js` has been compiled via `npm ci && npm run build`.

### SELinux denies access to `./data`, `./keys`, or `./skills`

On Fedora, RHEL, Rocky, or AlmaLinux with SELinux enforcing, layer the SELinux overlay so bind mounts receive private `:Z` labels:

```bash
docker compose -f docker-compose.yml -f docker-compose.selinux.yml up -d
```

Never replace `:Z` with shared `:z` labels, which would allow other containers on the host to read `keys/secret.key`.

### `docker buildx version` fails

Install the Buildx plugin for your platform:

- Debian / Ubuntu: `sudo apt-get install docker-buildx-plugin`
- Fedora: `sudo dnf install docker-buildx-plugin`
- macOS (Colima / Homebrew): `brew install docker-buildx`

### A local build stops with `agent isolation self-test failed`

A binary started outside Docker (`./install.sh` option 2, `./start.sh`, `./artex`) runs agent processes as an unprivileged executor (uid 10001), and startup is fail-closed when that isolation cannot be checked:

- `the server is not root` or `the privilege drop is off`: start ARTEX as root, for example `sudo ./start.sh`.
- `the probe did not run through the Bash shim: exit status 126 ... Permission denied`: the key directory is the directory of the `artex` binary, which the server makes 0700, so the executor cannot run the binary. Current builds default to `keys/` next to the binary. With an older build, start it with `ARTEX_JWT_KEY_DIR="$PWD/keys"`, after moving any existing `jwt.key` and `secret.key` into `keys/` (without `secret.key` the stored secrets cannot be decrypted), and `chmod 755` the binary's directory once.

### `fork/exec /usr/bin/bash: no such file or directory`

The Bash execution tool runs `bash` from `PATH`. In minimal custom environments where only `/bin/bash` or `/bin/sh` exists, install `bash` (`apt-get install -y bash` or `apk add bash`) or symlink `ln -s /bin/bash /usr/bin/bash` as root, then restart ARTEX. The repository's Dockerfiles already include `/usr/bin/bash`.

### Version badge in the UI says `dev`

Manual `docker compose build` runs default `ARTEX_VERSION` to `dev` unless `ARTEX_VERSION` and `ARTEX_REVISION` are populated in `.env` (which `install.sh` and `update.sh` stamp automatically from `git describe` and `git rev-parse HEAD`).

### Port `8787` or `8788` is already allocated

Identify and stop the conflicting local process (`ss -ltnp | grep 8787` on Linux, `netstat -ano | findstr :8787` on Windows) or adjust the host-side port binding in `docker-compose.yml` while keeping the container port unchanged.

### Lost the initial setup token

Re-read it from container logs if first-run setup has not been completed yet:

```bash
docker compose logs artex | grep -i "setup token"
```

Once `/setup` has been completed, log in with your console password instead (restarting containers does not reset an existing password; use `./reset-password.sh -m docker`, then `docker compose restart artex`, if needed).
