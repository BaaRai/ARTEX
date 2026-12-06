# Docker

Everything needed to run ARTEX with Docker Compose. Run every `docker compose` command from the
**repository root**, where `.env` lives.

| File | Use |
| --- | --- |
| `compose.yml` | The stack built from this checkout: PostgreSQL, the panel and the sandbox runner. |
| `compose.ghcr.yml` | The same stack from the published GHCR images, no build. |
| `compose.bench.yml` | Standalone benchmark image; needs the untracked `Dockerfile.bench` and `bench/`. |
| `Dockerfile` | Panel image (Go binary with the embedded web UI, plus the tool chain). |
| `Dockerfile.runner`, `Dockerfile.worker`, `Dockerfile.egress-proxy` | Sandbox images: the runner, the per-task worker and its egress proxy. |
| `requirements-bbot.lock` | Hash-locked Python dependencies for bbot in the panel image. |
| `overlays/` | Optional overlays, see below. |

## Selecting the files

`.env` selects the compose files, so commands stay plain `docker compose ...`:

```bash
COMPOSE_PATH_SEPARATOR=:
COMPOSE_FILE=docker/compose.yml
```

`.env.example` already contains these lines, and `install.sh` / `update.sh` add them to an older
`.env`. To layer an overlay, append it:

```bash
COMPOSE_FILE=docker/compose.yml:docker/overlays/desktop.yml
```

A one-off command can name the files instead, but must then pass `.env` explicitly: with `-f`,
Compose looks for `.env` next to the first file, not in the current directory.

```bash
docker compose --env-file .env -f docker/compose.yml -f docker/overlays/ghidra.yml config
```

## Paths and the project name

Compose resolves relative paths against the directory of the first compose file, `docker/`. The
files therefore use `..` for the build context and for the `data/`, `keys/` and `skills/` bind
mounts, which stay in the repository root. Overlays use the same `..` paths, because they are
resolved against the base file's directory too.

The project name, which prefixes volumes such as `artex_pgdata`, is fixed to `artex` in the base
files. Before the files moved here Compose took it from the checkout's directory name, so
`install.sh` and `update.sh` record that name as `COMPOSE_PROJECT_NAME` in `.env` and an existing
install keeps its database volume.

## Overlays

| Overlay | Use |
| --- | --- |
| `overlays/desktop.yml` | Docker Desktop (Windows, macOS): named volumes instead of bind mounts for data, keys and skills. |
| `overlays/selinux.yml` | SELinux enforcing hosts: private `:Z` labels on the bind mounts. |
| `overlays/egress.yml` | Linux only: egress allowlist sidecar (`egress-guard/`). |
| `overlays/ghidra.yml` | Ghidra sidecar for static binary analysis (`docs/ghidra.md`). |
| `overlays/sandbox.yml` | Compatibility only: the sandbox runner is part of the base files since 0.7.1. |
