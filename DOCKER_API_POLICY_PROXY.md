# Docker API Policy Proxy — Design & Threat Model (DK-08 Slice 4)

Status: **design proposal, not implemented.** Addresses gap-register finding
**G-01** (P1): the runner holds the raw engine socket, so compromising the
runner means host-level Docker control.

## 1. Problem

`artex-runner` mounts `/var/run/docker.sock` and speaks the full Engine API
as whatever user the daemon runs (root on standard installs). The runner's
own container hardening (`cap_drop ALL`, `cap_add CHOWN`,
`no-new-privileges`) limits what a *process inside the runner* can do to the
host directly — but the socket bypasses all of it: any code execution in the
runner (memory-corruption exploit, malicious dependency, leaked token →
panel-side SSRF into the runner API) inherits complete Docker authority:

- `POST /containers/create` with `Privileged`, arbitrary binds (`/`, `/etc`),
  `CapAdd SYS_ADMIN`, host network/PID namespaces.
- `GET /containers/{id}/archive` → read any file inside **any** container,
  including the panel's `jwt.key`/`secret.key` and Postgres data.
- `POST /images/create` / `POST /build` → pull or build hostile images.
- `DELETE /containers/{id}?v=true` on **any** container — the panel,
  Postgres, or another tenant's workers.
- `POST /networks/{id}/connect` → bridge an attacker container onto
  `runner-net` or `capture-net`.
- `POST /exec/{id}/start` on an exec created in the panel → arbitrary code
  in the panel container.

The runner legitimately needs only a small, enumerable slice of that API
(§3). Everything else is pure attack surface.

## 2. Threat model

| Actor | Capability today | After proxy |
|---|---|---|
| External attacker → panel → runner API | Needs `ARTEX_RUNNER_TOKEN`; can drive task lifecycle only | Unchanged (still token-gated); cannot exceed runner's legitimate API use |
| Compromised runner process | Full Engine API = host root | Limited to §3 allowlist; stateful scoping (§4.3) further restricts targets |
| Malicious worker container | No socket mount; egress via proxy only | Unchanged |
| Malicious image / supply chain | Runs inside worker sandbox | Unchanged; cannot reach socket |
| Insider with host docker access | Everything | Out of scope — they already have the socket |

The proxy does **not** defend against a fully malicious runner *implementation*
(the runner is the proxy's only client and can ask for anything the policy
permits), but it removes the ability to exceed the permitted envelope:
privileged containers, foreign mounts, cross-tenant container access, image
pulls, and filesystem archive reads/writes.

## 3. Docker API surface the runner actually uses

Inventory of every `dockerDo`/`dockerExecStart` call site in
`sandbox/docker.go` (must be re-verified at implementation time — treat this
table as the contract the proxy must satisfy):

| Method | Path | Purpose |
|---|---|---|
| GET | `/_ping` | Engine liveness / Podman detection |
| GET | `/info` | Engine feature detection (gVisor runtime, etc.) |
| GET | `/containers/json?all=true&filters=…` | Recover/list task containers at startup |
| GET | `/containers/{id}/json` | Inspect worker/proxy/self |
| POST | `/containers/create?name=…` | Create worker + egress proxy |
| POST | `/containers/{id}/start` | Start created containers |
| DELETE | `/containers/{id}?force=true&v=true` | Remove task containers |
| POST | `/containers/{id}/exec` | Create exec (agent command, kill-uid sweep, MCP) |
| POST | `/exec/{id}/start` | Start exec; hijacked stream for stdout/stderr |
| GET | `/exec/{id}/json` | Inspect exec result |
| GET | `/networks` | List networks (Never-list computation) |
| GET | `/networks/{name}` | Inspect task/egress/capture networks |
| POST | `/networks/create` | Per-task internal network |
| POST | `/networks/{name}/connect` | Attach proxy to task net + egress net |
| DELETE | `/networks/{name}` | Remove per-task network |

Notably **absent** (and therefore must stay forbidden): image
pull/build/tag, volume create/mount, `archive` (put/get — container
filesystem read/write), container `update`/`rename`/`commit`/`pause`,
network `disconnect`/`prune`, exec `kill`/`resize`, events, build, plugin,
swarm, and **any operation on containers/networks the proxy did not see
created**.

## 4. Proposed architecture

```
runner ──HTTP──> artex-docker-policy ──HTTP──> /var/run/docker.sock
              (allowlist + scoping)         (engine, unchanged)
```

A small sidecar container (`artex-docker-policy`) owns the only socket
mount. The runner's `DOCKER_SOCK` points at the proxy instead
(`unix:///var/run/artex-docker-policy/docker.sock` or a TCP port on a
dedicated internal network — unix socket preferred: no new network surface).

### 4.1 Request authorization

Deny-by-default. A request passes only if it matches an explicit rule:

1. **Method + path template** from the §3 table (path parameters matched,
   not prefix-globbed).
2. **Target scoping** — the proxy maintains state:
   - Container IDs/names it observed via `POST /containers/create` and
     `GET /containers/json` filtered to ARTEX prefixes
     (`artex-worker-*`, `artex-egress-*`, `artex-mcp-*`, plus the runner's
     own hostname for self-inspect).
   - Network names it observed via `POST /networks/create` plus the
     configured `egress-net`/`capture-net`.
   Operations on any other container or network ID are denied. This blocks
   the highest-value attacks (archive/exec/delete on the panel, Postgres,
   or foreign tasks) even though the runner is trusted to name its own
   resources.
3. **Body policy** on `POST /containers/create`: the proxy re-validates the
   security-relevant `HostConfig` fields it cares about — `Privileged=false`,
   `CapAdd` empty or exactly the runner-documented set, `ReadonlyRootfs`
   preserved where the spec sets it, no `Binds` source outside the
   configured workspace/audit/skills roots, `NetworkMode` not `host`,
   user namespaces not disabled. The runner already builds these specs;
   the proxy enforces them again so a runner bug or compromise cannot
   smuggle a privileged container past review-by-convention.
4. **Query-param scrubbing**: `containers/json` filters must match the
   ARTEX label/name pattern; unknown query parameters on mutating calls are
   rejected rather than forwarded.

### 4.2 Streaming

`POST /exec/{id}/start` returns `101 Switching Protocols` with a hijacked
stream (stdout/stderr multiplexed). The proxy must pass the upgrade through
bidirectionally without buffering — this is the one endpoint where a naive
reverse proxy breaks. Implementation note: use a raw TCP splice after
header validation, or a hijack-aware HTTP proxy (Go `httputil` does **not**
support this; plan for `golang.org/x/net` or manual hijack).

### 4.3 Failure behavior

- Proxy unreachable → runner's `Ping` fails → runner reports unhealthy and
  refuses new execs. **Fail closed**: a missing policy layer must not fall
  back to the raw socket (no `DOCKER_SOCK` fallback env).
- Proxy crash → same path; compose `restart: unless-stopped` + healthcheck.
- Engine API version skew → proxy forwards `/_ping`/`/info` and negotiates
  like the client would; on unparseable requests, deny.

### 4.4 Podman / rootless

`isPodman()` detection exists because the runner supports rootless Podman
sockets (`XDG_RUNTIME_DIR`). The proxy must be engine-agnostic (it is just
an HTTP filter) but its scoping rules assume Docker naming; Podman's
compat API surface is a subset — verify each §3 endpoint exists under
Podman's compat mode before enabling the proxy there, and keep the raw
socket path as an explicit `ARTEX_DOCKER_POLICY=off` escape hatch **only**
for deployments that need it (documented, not default).

## 5. Audit integration

Every allowed **and denied** request is appended to
`security-events.jsonl` (Slice-3 sink): `type:"docker.api"`,
`action` = `METHOD path-template`, `resource` = target container/network,
`outcome` = `allowed|denied`, plus a hash of the request body (not the body
itself — create specs can embed mount paths worth recording as a digest for
forensics without storing secrets). Denied requests are the high-signal
events: they indicate runner compromise or a runner bug.

## 6. Rollout

1. **Phase 0 (this doc):** freeze the §3 inventory; add a CI test asserting
   the inventory matches `dockerDo` call sites (grep-level contract test) so
   the allowlist cannot silently drift.
2. **Phase 1:** proxy in `log-only` mode — forwards everything, records what
   *would* be denied. Run one release cycle; the denied-set must be empty.
3. **Phase 2:** enforce mode; runtime-hardening suite gains negative tests
   (direct socket calls for `archive`, privileged create, foreign-container
   delete must all be refused).
4. **Phase 3:** optional hardening — per-task container scoping (proxy maps
   task→allowed container IDs so even a confused runner cannot touch
   sibling tasks' workers).

## 7. Open questions

- **Implementation language:** Go (shares `sandbox` package, hijack control)
  vs. a small dedicated binary. Go preferred — reuse of the audit sink and
  existing HTTP plumbing.
- **Socket vs. TCP:** unix socket inside a shared volume is simplest; a
  TCP listener on a dedicated `docker-policy-net` is more portable for
  rootless Podman where bind-mounting sockets between containers is awkward.
- **Self-inspect:** the runner inspects its own hostname container
  (`selfMounts`) — the proxy must allowlist "the container the proxy can
  prove is the runner" (e.g. by a label injected at create time, or by
  resolving the peer). Needs a concrete mechanism.
- **MCP containers:** `removeMCPs` suggests additional container names —
  confirm the full `artex-*` prefix set during Phase 0.
- **Interaction with G-02:** if the runner ever runs non-root, socket access
  moves to group membership; the proxy removes that requirement entirely
  (runner needs no socket at all) — possibly unblocks G-02.

## 8. Non-goals

- Seccomp/AppArmor (G-04/G-05), panel non-root (G-08), image scanning
  (G-24) — separate slices.
- Hardening the Engine API itself or daemon config.
- Multi-tenant isolation *between* tasks beyond what the proxy's scoping
  provides (Phase 3 is best-effort, not a hard boundary).
