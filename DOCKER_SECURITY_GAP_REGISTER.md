# Docker security gap register (PR-DK-08)

Security-only audit of the container boundary: images, the runner that holds
the engine socket, per-task workers/proxies, networks, mounts and secrets.
No container configuration is changed by this document; it is the baseline for
the DK-08 work packages.

**Verdict:** the boundary is already well defended — digest-pinned bases,
SHA256-verified tool downloads, non-root workers/proxies, `CapDrop ALL`,
`no-new-privileges`, read-only rootfs, pids/memory/CPU limits, internal
per-task networks with Engine-28 gateway isolation, default-deny egress with a
cloud-metadata never-list, DNS pinning, and panel secrets that never reach
workers. The gaps below are specific and mostly medium/low.

Severity: **P0** boundary-breaking · **P1** meaningful weakening ·
**P2** hardening/defense-in-depth.

## DK08-01 — Docker socket and runner privilege

| ID | Sev | Finding | Evidence | Recommendation |
|---|---|---|---|---|
| G-01 | P1 | The runner holds the raw engine socket: compromise = host-level Docker control. Containment today is only the runner's own `cap_drop ALL` + `cap_add CHOWN` + `no-new-privileges`. | `docker-compose.yml:184-190`, `cmd/artex-runner/main.go` | Consider a socket-policy proxy (allowlist of API verbs/paths the runner actually uses: container create/start/stop/remove/inspect, network create/remove, exec) so a compromised runner cannot e.g. `POST /containers/create` with `--privileged` or mount `/`. |
| G-02 | P2 | `Dockerfile.runner` has no `USER`; the runner process runs as root inside its container. Socket access does not strictly require uid 0 (socket is `root:docker 0660`). | `Dockerfile.runner` (no USER directive) | Evaluate running the runner as a non-root user in the `docker` group; verify CHOWN of task dirs still works (it will not for arbitrary host uids — likely why root was chosen; document the decision either way). |
| G-03 | P2 | Runner API surface is unauthenticated at the Docker level — any container that can reach the socket path inside the runner's mount namespace is already inside the runner. | — | Covered by G-01; no separate action. |

## DK08-02 — Worker capability and syscall restrictions

| ID | Sev | Finding | Evidence | Recommendation |
|---|---|---|---|---|
| G-04 | P1 | No custom seccomp profile on worker/proxy/runner — Docker's default seccomp only. Workers run arbitrary agent commands; a tailored profile (or `unconfined`-audit first) could block dangerous syscalls. | `sandbox/docker.go:1853-1859,1954-1977` | Ship a reviewed seccomp profile for workers; measure breakage (agents run compilers, debuggers). |
| G-05 | P1 | No AppArmor/SELinux profile specified; relies on host defaults. | same | Pair with G-04; on SELinux hosts the `selinux.yml` overlay labels binds but no container MAC policy is set. |
| G-06 | P2 | No `ulimits` (noffile/nproc) on worker or proxy specs — only `PidsLimit`. | `sandbox/docker.go:1853-1859,1954-1977` | Add `Ulimits` for `nofile`/`nproc`/`core` (core dumps off). |
| G-07 | P2 | `ARTEX_WORKER_KVM=on` passes `/dev/kvm` into workers — widens the sandbox to allow VM creation. Off by default and documented. | `sandbox/docker.go:1993-2000`, `docs/SANDBOX.md` | Keep opt-in; add an audit log event when enabled (see G-19). |

## DK08-03 — Filesystem and mount isolation

| ID | Sev | Finding | Evidence | Recommendation |
|---|---|---|---|---|
| G-08 | P1 | **Panel image runs as root** (`Dockerfile` has no `USER`). Mitigations: `no-new-privileges`, agent execs drop to uid 10001, setuid bits stripped. Startup chown/chmod of `/app/data`,`/app/keys`,`/app/skills` is the likely reason. | `Dockerfile` (~line 322-350) | Investigate re-exec as non-root after the one-time permission fix, or a tiny privileged init container; at minimum document why root is required. |
| G-09 | P2 | Panel container has no memory/CPU limits in Compose; a leak in the panel affects the whole host. | `docker-compose.yml` artex service | Add `deploy.resources`/`mem_limit`+`cpus` (compose non-swarm keys) with env-tunable defaults. |
| G-10 | P2 | Runner container has no memory/CPU limit either. | `docker-compose.yml` artex-runner | Same as G-09. |
| G-11 | P2 | Panel service has **no Compose healthcheck** (postgres and runner have one); `/api/health` exists but nothing consumes it for restart ordering or monitoring. | `docker-compose.yml` services | Add a healthcheck hitting `/api/health`. |
| G-12 | — | Verified strong: worker/proxy `ReadonlyRootfs`, tmpfs `/tmp` `noexec,nosuid`, skills `:ro`, extra binds `:ro` under `/mnt/extra` with symlink resolution and refused roots (`/proc`,`/sys`,`/dev`,`/etc`,`/var/lib/docker`, keys/data dirs). | `sandbox/docker.go`, `sandbox/extra_binds.go` | Keep; covered by existing tests. |

## DK08-04 — Resource limits

| ID | Sev | Finding | Evidence | Recommendation |
|---|---|---|---|---|
| G-13 | P1 | Worker limits exist (2 GiB/2 CPU default, `ARTEX_WORKER_MEMORY_MIB`) but there is **no cap on concurrent workers per task/host** visible at the compose level — the runner could be driven to spawn unbounded containers. | `sandbox/docker.go`, runner env | Verify/enforce a max-concurrent-workers bound; add host disk-space guard for task dirs. |
| G-14 | P2 | Egress proxy: 256 MiB/0.5 CPU, pids 128 — good. Postgres: no limits — acceptable for a DB but worth a note. | `sandbox/docker.go:1856-1858` | Optional compose limits for postgres. |

## DK08-05 — Egress bypass and network isolation

| ID | Sev | Finding | Evidence | Recommendation |
|---|---|---|---|---|
| G-15 | — | Verified strong: per-task `internal: true` networks; Engine 28+ bridge `gateway_mode isolated` + `inhibit_ipv4`; worker only on task net; proxy is the sole egress path; never-list covers loopback/link-local/RFC1918/CGNAT/metadata IPs (AWS/GCP/Azure/Alibaba/Oracle); DNS pinning prevents rebinding; IPv6 requires explicit scope; NAT64 forms denied. | `sandbox/docker.go:571-736`, `sandbox/policy.go`, `sandbox/never.go` | Keep; extend `test-docker-live.sh` or a dedicated egress test to assert worker→panel/runner/socket unreachability at runtime. |
| G-16 | P2 | UDP: workers sit on an internal network with only the TCP SOCKS5 proxy reachable — UDP has no path today, but nothing *asserts* it. A future proxy feature or misconfiguration could open it silently. | `sandbox/policy.go` | Add an explicit deny/assertion test: worker UDP egress must fail. |
| G-17 | P2 | `ARTEX_TASK_DNS`/`ARTEX_TASK_EXTRA_HOSTS` are operator-controlled escape hatches; extra hosts are fingerprint-checked and workers recreated on change (good), but there is no audit event listing what was added. | `sandbox/docker.go:1653-1660` | Persist extra-hosts and DNS overrides into the task audit record. |

## DK08-06 — Secret and credential exposure

| ID | Sev | Finding | Evidence | Recommendation |
|---|---|---|---|---|
| G-18 | — | Verified strong: `POSTGRES_PASSWORD`, `ARTEX_RUNNER_TOKEN`, LLM keys, `jwt.key`/`secret.key` stay in panel/runner; keys dir is deliberately NOT mounted into the runner; worker env contains only proxy URLs/PATH/HOME (+optional ADB endpoint). | `docker-compose.yml`, `sandbox/docker.go:1921-1940` | Keep; add a CI assertion (extend `test-compose-config.sh`) that worker spec env never contains secret-looking keys — partially covered by G-21. |
| G-19 | P2 | Security-relevant runtime events are not all persisted: denied extra-bind attempts, KVM enablement, Landlock mode changes, and task extra-hosts/DNS overrides are logged or applied but not written to the egress/audit trail. | `sandbox/extra_binds.go`, `sandbox/docker.go` | Emit structured audit records for these events. |
| G-20 | P2 | `docker-compose.egress.yml` runs `egress-guard` as root with `NET_ADMIN`+`NET_RAW` on `network_mode: host` — required for iptables, opt-in only, but it is the largest ambient privilege in the stack. | `docker-compose.egress.yml` | Documented tradeoff; consider rootless iptables/nftables variant long-term. |

## DK08-07 — Image supply chain and SBOM

| ID | Sev | Finding | Evidence | Recommendation |
|---|---|---|---|---|
| G-21 | P1 | `Dockerfile.mcp-rea` downloads `jadx-headless-mcp` from GitHub user `1013503897` — a personal account, not an established org. SHA256-pinned, but repo ownership/hijack risk is real. | `Dockerfile.mcp-rea:87` | Verify upstream provenance or vendor the jar; if unverifiable, gate the MCP-REA image behind an explicit opt-in note. |
| G-22 | P2 | Images are not cosign-signed; provenance attestations + CycloneDX SBOM exist via release.yml. | `.github/workflows/release.yml` | Optional: add `cosign sign` to release for keyless verification. |
| G-23 | — | Verified strong: every `FROM` digest-pinned (enforced by `sandbox/dockerfile_pins_test.go`), every tool download SHA256-verified per-arch, no `latest` tags, `npm ci`/`pip --require-hashes`/`go.sum` throughout. | all Dockerfiles | Keep; the pin tests are the regression gate. |

## DK08-08 — Container vulnerability scanning

| ID | Sev | Finding | Evidence | Recommendation |
|---|---|---|---|---|
| G-24 | P1 | No image vulnerability scanning in CI (no trivy/grype job). Base images are pinned but pins age; tool downloads are verified but not CVE-scanned. | `.github/workflows/` | Add a scheduled/manual trivy scan of the built images (or `trivy fs` on the repo) with a documented severity threshold. |
| G-25 | P2 | SBOM is generated at release time only, not per-PR. | `release.yml` | Optional: emit SBOM artifact on docker-file PRs. |

## DK08-09 — Runtime security monitoring and audit

| ID | Sev | Finding | Evidence | Recommendation |
|---|---|---|---|---|
| G-26 | P2 | Egress decisions are audited per task (`egress.jsonl`); container lifecycle is logged; but there is no aggregated security-event surface (failed isolation self-test history, denied binds, runner restarts). | `sandbox/policy.go`, `server/isolation.go` | Consider a `security_events` table or dedicated audit endpoint for operator review. |
| G-27 | P2 | Isolation self-test runs at startup and reports via `/api/health` — good — but there is no continuous re-verification (a worker escaping later would not be re-checked). | `server/isolation.go` | Optional periodic re-check or per-task pre-flight assertion. |

## DK08-10 — Security regression CI gates

| ID | Sev | Finding | Evidence | Recommendation |
|---|---|---|---|---|
| G-28 | P1 | Existing gates: digest-pin tests, arch tests, ffuf/frida/platform-tools consistency tests, `test-compose-config.sh` (DK-07) asserting socket/network/mount topology. Missing: runtime assertions that workers actually get `CapDrop ALL`/`ReadonlyRootfs`/internal networks (config-level only today), and no egress-bypass test. | `sandbox/*_test.go`, `scripts/test-compose-config.sh` | Extend `test-docker-live.sh` (or a `test-docker-security.sh`) to inspect live worker/proxy containers for the full hardening spec and run an egress-bypass probe. |
| G-29 | P2 | `docker-compose.bench.yml` is stale (missing `Dockerfile.bench`/`bench/`) — dead config in the repo. | `docker-compose.bench.yml` | Remove or restore; tracked from DK-07 audit. |
| G-30 | P2 | Desktop overlay assumes `/var/lib/docker/volumes/...` data-root (DK-07); custom data-root needs env overrides — works, but undocumented at point of use beyond PLATFORMS.md checklist. | `docker-compose.desktop.yml` | Add a comment in `.env.example` near `ARTEX_HOST_*_ROOT` if not already present. |

## Suggested DK-08 PR slicing

1. **This PR:** register only (this file) — no behavior change.
2. **Next:** G-28 runtime hardening assertions + G-16 UDP deny test (test-only, low risk).
3. **Then:** G-11 panel healthcheck, G-09/G-10 compose resource limits, G-06 ulimits, G-19 audit events (small, reviewable).
4. **Larger:** G-01 socket-policy proxy, G-04/G-05 seccomp/AppArmor profiles, G-08 panel non-root, G-21 jadx provenance, G-24 image scanning.
