# Platform support matrix

Which Docker environments ARTEX is verified on, what "verified" means for each,
and how to reproduce the checks. A platform is only listed as supported for the
deployment modes that have actually passed the live test — a Compose file that
parses is not a supported platform.

## Verification levels

| Level | Meaning | Command |
|---|---|---|
| Config-validated | `docker compose config` resolves and the resolved topology, mounts, networks and socket placement match the intended security model | `scripts/test-compose-config.sh` |
| Live-verified | Images build for the architecture, the stack becomes healthy, `/api/health` answers, and the runner/panel storage consistency holds at runtime | `scripts/test-docker-live.sh` |

The config test runs in CI on every relevant pull request (`docker-compose`
job). The live test runs in CI on pushes to `main` that touch Docker files
(`docker-platforms` workflow) and can be run by hand on any Docker host.

## Matrix

| Platform | Compose files | Engine / Compose minimum | Config | Live | Notes |
|---|---|---|---|---|---|
| Linux AMD64 | `docker-compose.yml` | Engine 24+, Compose v2 | CI | CI (`ubuntu-latest`) | Bind mounts; full integration incl. per-task sandbox networks |
| Linux ARM64 | `docker-compose.yml` | Engine 24+, Compose v2 | CI | CI (`ubuntu-24.04-arm`) | Images must execute natively, not just build |
| macOS — OrbStack | base + `desktop` + `orbstack` | Engine 26+, Compose 2.26+ | CI | Manual | Named volumes + volume-subpath runner mounts; `host.docker.internal` extra host |
| macOS — Docker Desktop | base + `desktop` | Engine 26+, Compose 2.26+ | CI | Manual | Same named-volume layout; subpath mounts need Engine 26+ |
| Windows — Docker Desktop / WSL2 | base + `desktop` | Engine 26+, Compose 2.26+ | CI | Manual | Same as macOS desktop; WSL2 backend required for bind mounts in the base file |
| Fedora / RHEL — SELinux | base + `selinux` | Engine 24+, Compose v2 | CI | Manual | `:Z`/`:z` relabeling asserted in config; live check on an enforcing host still required |
| Linux — egress allowlist | base + `egress` | Engine 24+, Compose v2, `NET_ADMIN` | CI | Manual | Linux-only (`network_mode: host` guard); opt-in |
| GHCR images | `docker-compose.ghcr.yml` (+ `desktop`, `jepa`) | as above per overlay | CI | Manual | Released images; skills are image-baked unless bind-mounted |
| Linux — JEPA sidecar | base/ghcr + `jepa` | as base | CI | Manual | Optional; needs `ARTEX_JEPA_TOKEN` |
| Linux — Ghidra sidecar | base + `ghidra` | as base | CI | Manual | Optional; image is `linux/amd64` only — arm64 hosts run it under emulation |
| Tencent TSec bench | `docker-compose.bench.yml` | — | **Stale** | — | References `Dockerfile.bench`/`bench/` which are not in this repository; excluded from the matrix until restored |

## Running the checks

```bash
# Config matrix (no daemon needed)
bash scripts/test-compose-config.sh

# Live smoke, native Linux bind-mount layout
bash scripts/test-docker-live.sh

# Live smoke, Docker Desktop layout (named volumes)
LIVE_FILES="docker-compose.yml docker-compose.desktop.yml" bash scripts/test-docker-live.sh

# Live smoke, GHCR released images (no build)
LIVE_FILES="docker-compose.ghcr.yml" LIVE_SKIP_BUILD=1 bash scripts/test-docker-live.sh
```

`ARTEX_COMPOSE` overrides the compose command (for example a standalone
Compose v2 binary newer than the one bundled with an older Docker Desktop).

## Audit findings folded into this matrix

- **Desktop overlay storage divergence (fixed).** `docker-compose.desktop.yml`
  previously swapped the panel's `./data`, `./keys`, `./skills` binds for named
  volumes but left the runner's `./data/tasks` and `./data/egress-audit` as host
  binds. Sandboxed workers would have mounted an empty host directory while the
  panel wrote task state into the `data` volume. The overlay now mounts the
  volume's `tasks`/`egress-audit` subpaths into the runner (the pattern
  `docker-compose.orbstack.yml` introduced) and exports the daemon-side
  `ARTEX_HOST_*_ROOT` paths. `test-compose-config.sh` asserts the runner and
  panel share one backing store for every combo; `test-docker-live.sh` re-checks
  it against real containers.
- **`docker-compose.orbstack.yml` slimmed.** Its runner mounts, `artex-data-init`
  and host-root exports moved into `docker-compose.desktop.yml` (they are not
  OrbStack-specific — the `/var/lib/docker/volumes/...` paths are daemon-side and
  valid on any Linux-VM Docker). The overlay now only adds OrbStack's
  `host.docker.internal` task extra host.
- **Volume subpath floor.** Subpath mounts need Docker Engine 26+ and Compose
  2.26+. Older Docker Desktop releases fail `compose config` on the desktop
  combos; the test skips them explicitly rather than passing silently, and
  `docker-compose.selinux.yml` remains the overlay for enforcing hosts on the
  bind-mount layout.
- **`docker-compose.bench.yml` is stale** (missing `Dockerfile.bench` and
  `bench/`); it is documented here as unsupported rather than silently broken.

## Manual verification checklist

Items the automated tests cannot cover. Record results here or in the PR
before marking a platform live-verified.

- [ ] **Custom Docker data-root.** The desktop overlay defaults
  `ARTEX_HOST_*_ROOT` to `/var/lib/docker/volumes/<project>_<vol>/_data/...`.
  On a daemon with a custom `data-root`, override all three env vars to the
  real volume paths and re-run `test-docker-live.sh` — the defaults must not
  be assumed.
- [ ] **Upgrade migration.** On an existing Docker Desktop install, apply the
  new overlay and verify pre-existing task workspaces, audit records, keys
  and skills remain accessible. Fresh-install tests do not cover this.
- [ ] **Worker storage access.** Automated in `test-docker-live.sh`: probe
  files written through the runner's `/app/data/tasks` and `/app/data/egress-audit`
  must be visible to the panel and vice versa. A health check alone does not
  prove this.

## What is still not covered

- First-task execution (needs LLM credentials) — run manually per
  `docs/SANDBOX.md`.
- gVisor/KVM worker runtimes (`ARTEX_WORKER_KVM`) — hardware/VM dependent.
- Rootless Docker and Podman — `ARTEX_DOCKER_SOCK` exists for rootless socket
  paths, but no CI coverage yet.
