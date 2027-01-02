# Install ARTEX

[English](INSTALL.md) · [Bahasa Indonesia](docs/i18n/INSTALL.id.md) · [Deutsch](docs/i18n/INSTALL.de.md) · [日本語](docs/i18n/INSTALL.ja.md) · [Русский](docs/i18n/INSTALL.ru.md) · [简体中文](docs/i18n/INSTALL.zh-CN.md)

ARTEX is self-hosted. The supported setup is Docker Compose, which starts ARTEX and PostgreSQL
together. You need an LLM API key for exploration, but the console starts without one and you can
add it later in the UI.

| Path | Needs | Use it when |
| --- | --- | --- |
| One-click script | Docker with Compose v2, or Go 1.26 and Node 22 | You want the script to choose Docker or a local build |
| Docker Compose | Docker Engine 28+ or Docker Desktop, Compose v2, buildx | You want to see and control every step |
| Prebuilt binary or source build | Go 1.26, Node 22, an existing PostgreSQL, Linux started as root | You cannot run Docker or want a single binary |

## Requirements

- Docker Engine with the Compose v2 plugin and the buildx plugin. Docker Desktop includes both.
  The checkout build stops at `failed to parse platform` when buildx is missing.
- Rootless Podman works for the container engine when its API socket is reachable as a Unix socket.
  The runner always dials `/var/run/docker.sock` inside its container, and Compose mounts the host
  side from `ARTEX_DOCKER_SOCK`; `install.sh` and `update.sh` resolve a rootless Podman socket
  (`podman info`), validate it, and write it to `.env`. Set `ARTEX_DOCKER_SOCK` yourself for any other
  engine path. Task networking, cgroup limits, port publishing and workspace ownership under
  rootless Podman are not verified yet (#799; follow-up to #742), so the scripts still warn rather
  than claiming full support.
- PostgreSQL 16 is started by the Compose files. A local binary or a standalone container needs an
  existing database.
- An Anthropic or OpenAI compatible API key for exploration. It can be set in `.env` or later in
  **System, LLM**.
- Ports 8787 (console) and 8788 (recording proxy) free on the host.

## Option 1: one-click script, recommended

```bash
git clone https://github.com/BaaRai/ARTEX.git
cd ARTEX
./install.sh
```

Choose **1) all-Docker**. The script creates `.env`, starts the stack and prints the URL. It can
also install Docker on supported Linux distributions.

Open <http://localhost:8787>. On the first visit, `/setup` asks for the one-time setup token printed
at startup:

```bash
docker compose logs artex 2>&1 | grep -F 'Setup token for the /setup page:' | tail -n 1
```

## Option 2: Docker Compose manual

```bash
git clone https://github.com/BaaRai/ARTEX.git
cd ARTEX
[ -f .env ] || cp .env.example .env   # set POSTGRES_PASSWORD, optionally an LLM key
# set ARTEX_RUNNER_TOKEN too: Compose refuses to start while it is empty
# (openssl rand -hex 32)
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d
docker compose logs artex 2>&1 | grep -F 'Setup token for the /setup page:' | tail -n 1
```

`ARTEX_RUNNER_TOKEN` is empty in `.env.example` on purpose: it is a secret shared by the panel and
the runner, so each installation needs its own value. Paste what `openssl rand -hex 32` prints after
`ARTEX_RUNNER_TOKEN=` before the first `docker compose` command. On Linux without OpenSSL,
use `od -An -v -N32 -tx1 /dev/urandom | tr -d ' \n'` to generate the value.

In PowerShell, where `cp` and `openssl` may be missing, the same two steps are:

```powershell
if (-not (Test-Path .env)) { Copy-Item .env.example .env }   # keeps an existing .env
$b = New-Object byte[] 32
[System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
-join ($b | ForEach-Object { $_.ToString('x2') })   # paste the output after ARTEX_RUNNER_TOKEN=
```

The two build commands are both needed: `artex-worker` and `artex-egress-proxy` are build-only
services the runner instantiates per task, and a plain `docker compose up -d --build` skips them
(the first task then fails with `No such image: artex-egress-proxy:local`, #900).

Open <http://localhost:8787>, paste the setup token, then choose the console password.

Check the stack:

```bash
docker compose ps
docker compose port artex 8787
curl -sS http://127.0.0.1:8787/api/health
```

`/api/health` answers `{"ok":true}` without a session. `docker compose port` should show
`127.0.0.1:8787`.

### Docker Desktop on Windows and macOS

Docker Desktop serves host bind mounts in a way that defeats the agent isolation self-test, so the
`artex` container can restart in a loop with `self-test failed`. Layer the named-volume file:

```bash
# From this checkout — the build-only sandbox images need an explicit build (#900):
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose -f docker-compose.yml -f docker-compose.desktop.yml up -d
```

Use the same `-f` pair for later commands (`logs`, `up -d artex`, `down`). On Windows, `./install.sh`
(Git Bash) layers the overlay itself by setting `COMPOSE_FILE` in `.env`, which later `docker compose`
commands and `./update.sh` pick up. If `./keys` already holds a bind-mount deployment's keys, it
leaves `COMPOSE_FILE` unset: seed the volumes as the README section below describes, then set it. Docker Engine inside WSL2
with the repository under `/mnt/c` has the same problem: use the overlay or move the checkout to the
WSL2 native filesystem. See the README section
[Docker Desktop on Windows and macOS](docs/DEPLOYMENT.md#docker-desktop-on-windows-and-macos) for the
migration of an existing `keys` and `data` directory.

### Access from another machine

The console listens on `127.0.0.1` by default. To reach ARTEX on a NAS, a remote server
or a WSL instance over SSH, run this command on the computer with the browser.
Replace `user@server` with the SSH login for the Docker host.

```bash
ssh -L 8787:127.0.0.1:8787 user@server
```

Open <http://localhost:8787>. If local port 8787 is busy, use
`ssh -L 9999:127.0.0.1:8787 user@server` and open <http://localhost:9999>.
The SSH server must permit local port forwarding.

For direct LAN access, edit the existing `ARTEX_BIND_ADDR` line in `.env` and recreate
the service. Leave `docker-compose.yml` unchanged.

```bash
# .env
ARTEX_BIND_ADDR=0.0.0.0
```

```bash
docker compose up -d artex
```

Only expose it behind a firewall or a reverse proxy. The setup token protects the first-run claim,
not the console afterwards.

## Other installation paths

- Prebuilt binaries and release archives: see [Installation](docs/DEPLOYMENT.md#installation) options 3 and 5.
- Build the binary from source: see option 4 in the same section.
- Prebuilt GHCR images: `0.7.1` and later are published and pull anonymously; see
  [Compose stack from the prebuilt image](docs/DEPLOYMENT.md#compose-stack-from-the-prebuilt-image).
- Kubernetes: the Helm chart in [`deploy/helm/artex`](deploy/helm/artex/README.md) runs the panel,
  PostgreSQL and the sandbox runner with its Kubernetes backend: each task runs in its own pods, and
  no container runtime socket is mounted. It needs Kubernetes 1.31 or later, a CNI that enforces
  NetworkPolicy and images of 0.7.2 or later.

## Troubleshooting

### `mkdir /root/.docker: read-only file system` during a build

If Buildx cannot write to `$HOME/.docker` (for example, on ZimaOS), point `BUILDX_CONFIG`
at a private, writable directory outside the checkout. Replace `/DATA/buildx` with your
own path and run this in the same shell before `./install.sh`, `docker compose build`
or `./update.sh`:

```bash
export BUILDX_CONFIG=/DATA/buildx
```

Check the server version with `docker version`. ZimaOS 1.8.1 ships Docker Engine 27.5.1,
below the documented minimum of Engine 28 for Docker Compose.

### `required variable ARTEX_RUNNER_TOKEN is missing a value`

Compose stops before it builds or starts anything because `.env` is missing or its
`ARTEX_RUNNER_TOKEN=` line is empty. `.env.example` ships no token, and only `install.sh` and
`update.sh` generate one. Run Compose from the checkout, create `.env` if it does not exist, and set
the token as shown in [Option 2](#option-2-docker-compose-manual), which has the PowerShell commands
for Windows. Paste the printed value itself: Compose runs no command it finds in `.env`, so a line
such as `ARTEX_RUNNER_TOKEN=$(openssl rand -hex 32)` is refused at start.

If `.env` holds a token and the message stays, the shell has an empty `ARTEX_RUNNER_TOKEN` of its
own, and Compose reads the shell before `.env`. Remove it with `unset ARTEX_RUNNER_TOKEN`, or
`Remove-Item Env:ARTEX_RUNNER_TOKEN` in PowerShell.

### `http://localhost:8787` does not answer

1. `docker compose ps` must show `postgres` and `artex` as running, not restarting.
2. `docker compose port artex 8787` must show a mapping. If it prints nothing, you started the wrong
   Compose file or an override removed the ports.
3. `curl -sS http://127.0.0.1:8787/api/health` on the Docker host. If it returns `{"ok":true}`, ARTEX
   is up and the problem is networking or the browser.
4. Read the startup log: `docker compose logs --tail=120 artex`. Do not share the setup token.
5. If the browser is not on the Docker host, see [Access from another machine](#access-from-another-machine).

### The `artex` container restarts in a loop

Look for `self-test failed` or `crash` in the logs. On Docker Desktop, or with Docker Engine inside
WSL2 on `/mnt/c`, use the [Desktop overlay](#docker-desktop-on-windows-and-macos). On native Linux,
check that `./data`, `./keys` and `./skills` are on a filesystem that enforces POSIX ownership, not a
Windows or 9p mount.

### SELinux denies access to `./data`, `./keys` or `./skills`

On Fedora, RHEL, Rocky or Alma with SELinux enforcing, a bind mount needs a label. Layer the opt-in
overlay, which applies private `:Z` labels to `./data` and `./keys` so only the ARTEX container can
read the keys, and a shared `:z` label to `./skills`, which the sandbox workers read too:

```bash
docker compose -f docker-compose.yml -f docker-compose.selinux.yml up -d
```

Do not add `:z` to `./data` or `./keys`: a shared label lets other containers on the host read the
encryption keys. Keep secrets out of `./skills` for the same reason. The shared label also lets
processes in other containers write `./skills` where its file permissions allow.

A file in `./skills` can still end up with a label the sandbox workers cannot read. A skill created
in the panel (a new skill, or a new file in one) may get the panel container's private label, and a
file moved into `./skills` on the host keeps the label it had before (`mv` and `cp -a` keep it,
and so does copying over an existing file; only a new file created or copied there gets the shared
label). Restarting a container does not reliably fix this: Podman skips relabeling a volume it has
already relabeled. Relabel the tree on the host (`-H` follows `./skills` if it is a symlink), then
check that the files show `container_file_t:s0`:

```bash
sudo chcon -R -H -t container_file_t -l s0 ./skills
ls -RZ ./skills/
```

### `docker buildx version` fails

Install the buildx plugin:

- Debian/Ubuntu: `sudo apt-get install docker-buildx-plugin`
- Fedora: `sudo dnf install docker-buildx-plugin`
- macOS with Colima: `brew install docker-buildx`

### A local build stops with `agent isolation self-test failed`

A binary started outside Docker (`./install.sh` option 2, `./start.sh`, `./artex`) runs agent
processes as an unprivileged executor (uid 10001), and startup is fail-closed when that isolation
cannot be checked:

- `the server is not root` or `the privilege drop is off`: start ARTEX as root, for example
  `sudo ./start.sh`.
- `the probe did not run through the Bash shim: exit status 126 ... Permission denied`: the key
  directory is the directory of the `artex` binary, which the server makes 0700, so the executor
  cannot run the binary. Builds from this checkout default to `keys/` next to the binary. With an
  older build, start it with `ARTEX_JWT_KEY_DIR="$PWD/keys"`, after moving any existing `jwt.key` and
  `secret.key` into `keys/` (without `secret.key` the stored secrets cannot be decrypted), and
  `chmod 755` the binary's directory once.

### `fork/exec /usr/bin/bash: no such file or directory`

The agent Bash tool starts `bash` before running your command, so your command never ran. This is a
host or image problem, not a command error. Inside the container or on the host:

```bash
ls -l /usr/bin/bash /bin/bash /bin/sh
file /usr/bin/bash
ldd /usr/bin/bash
```

Install bash if it is missing (`apt-get install -y bash` on Debian/Ubuntu, `apk add bash` on Alpine).
If only `/bin/bash` exists, create the expected path with `ln -s /bin/bash /usr/bin/bash` as root, or
use the official Docker image, which includes bash. Restart ARTEX after the fix.

### The top right says `dev`

`dev` means the build carried no version stamp, not a different branch. A checkout built through
`install.sh` or `update.sh` on current main stamps `ARTEX_VERSION` from `git describe` and
`ARTEX_REVISION` from `git rev-parse HEAD`. To identify an older local build, run `git describe
--tags --always --dirty` or `git rev-parse HEAD` in the checkout it was built from. If the checkout is
gone, the image ID and build date are the only remaining identifiers.

### Port 8787 or 8788 is already allocated

Stop the process using the port (`ss -ltnp | grep 8787`) or change the host side of the mapping in
`docker-compose.yml`. The container side stays 8787.

### I lost the setup token

Read the latest setup token from the container logs. If the command prints nothing during
startup, wait for `/api/health` to return `{"ok":true}` and try again.

```bash
docker compose logs artex 2>&1 | grep -F 'Setup token for the /setup page:' | tail -n 1
```

Enter the token at `/setup`. For API clients, `POST /api/auth/init` expects the JSON
fields `setup_token` and `password`. Keep the token out of shared logs and issue reports.

If the first-run setup is already complete, use the console password instead. Restarting the stack
does not reset an existing password.

### The GHCR image cannot be pulled

`ghcr.io/baarai/artex:0.7.3` pulls without GHCR credentials. A `denied` error means the tag is
misspelled or predates the first publish: set `ARTEX_IMAGE_TAG` to a published tag (`0.7.3` or
`latest`), or use the checkout build in [Option 2](#option-2-docker-compose-manual).

## Update and back up

Update a checkout build with `./update.sh`, or after a `git pull` rebuild the images with the two
`docker compose … build` commands from [Option 2](#option-2-docker-compose-manual) (the
`--profile build-only` one rebuilds the per-task sandbox images too) and run `docker compose up -d`.
Back up PostgreSQL, `./data` and `./keys`: see [Backups](docs/DEPLOYMENT.md#backups). A database
dump without `keys/secret.key` cannot restore the encrypted secrets.

## Getting help

Installation issues are public. Include your OS, Docker setup, installation method, the exact
error and only the relevant excerpts from `docker compose ps` and the last 120 log lines.
Replace secrets (including setup and runner tokens, passwords and API keys), private URLs,
personal information and target data with `[REDACTED]` in commands and output. Check screenshots
and attachments too. [Report vulnerabilities privately](SECURITY.md#reporting-a-vulnerability).
