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

### 4.1 Authorization pipeline

Deny-by-default. Every request passes through the same ordered checks; any
failure denies and is audited:

1. **Canonicalization** — the request-target is normalized *before* rule
   matching: percent-decoding validated (reject malformed escapes), path
   cleaned (`..`, `.`, `//`, trailing-slash variants rejected, never
   resolved), query parameters parsed into an exact allowlist per endpoint
   (§4.5). A request is matched against rules only in canonical form, so
   `//containers/x/json`, `/containers/./x/json`, or `%2e%2e` tricks cannot
   smuggle a different target past the policy.
2. **Method + path template** from the §3 table — exact method, exact path
   shape with typed parameters (`{id}` = 64-hex or exact name grammar),
   never prefix or regex globs.
3. **Resource authorization** — see §4.2. The *validated resource identity*
   (engine-assigned ID plus the recorded name↔ID↔spec binding), not the
   request's name string, decides.
4. **Body/query policy** — see §4.3/§4.5.

**Core invariant (P0): a container or network *name* beginning with
`artex-` is never, by itself, proof of ownership.** Names are
runner-controlled input; a compromised runner can request
`POST /containers/create?name=artex-worker-x` for a privileged container,
or name an attack `artex-egress-…`. Authorization therefore requires all
of:

- the resource ID was minted by an authorized `create` the proxy itself
  validated (§4.2 registry), **or**
- for pre-existing/self resources, the proxy verified the object's identity
  via `inspect` and matched it against an operator-configured identity
  (label, image digest, or the runner's own hostname→ID resolution), and
- any subsequent `inspect` of that ID returns a spec consistent with what
  was authorized (fingerprint check — see §4.2).

### 4.2 Durable resource ownership and recovery (P0)

The proxy keeps a small registry: `resource ID → {kind, name, task binding,
spec fingerprint, created-at}`.

- **Population:** on `POST /containers/create` / `POST /networks/create`
  the proxy parses the *response* (`Id`/`Id`+`Warnings`), validates the
  request body first (§4.3), and records the binding *before* forwarding
  the mutating call's success to the client. If the engine call fails, no
  binding is recorded.
- **Name→ID resolution:** `GET /containers/json` results are filtered to
  entries whose `Names`/`Labels` match the ARTEX grammar **and** whose IDs
  are already in the registry (or pass self-identification). Bare name
  matches from the list API are discovery hints only — they never grant
  authorization by themselves.
- **Durability:** the registry is persisted (JSON, fsync'd, in the proxy's
  own state dir) so a proxy restart does not orphan live task containers.
  Marker labels are **not** trusted on their own — any container creator
  on the same daemon can set `artex.policy.owner=runner`. Ownership
  recovery therefore uses an authenticated marker plus verified inspection:

  1. Proxy writes a durable **pending-create** record (spec fingerprint +
     requested name) before forwarding `POST /containers/create`.
  2. Proxy injects a cryptographic ownership marker the client cannot
     forge: `artex.policy.owner=runner` plus
     `artex.policy.mac=<HMAC-SHA256(registry-key, engine-ID ‖ name ‖
     spec-fingerprint)>`, where the key lives only in the proxy's state
     dir (never in the runner, never in the create body the client
     controls — the proxy adds the label itself after validation).
  3. Engine returns the immutable resource ID; proxy commits
     `{ID, task binding, spec fingerprint}` to the registry.
  4. On restart: load registry → re-inspect each recorded ID → adopt only
     when the live spec fingerprint still matches. For unrecorded objects,
     marker discovery finds *candidates*; each candidate is adopted only
     if (a) its `artex.policy.mac` verifies under the proxy key for the
     inspected ID+name+spec, and (b) its inspect spec passes §4.3
     revalidation. Spoofed markers, missing registry entries, spec drift
     and ambiguous objects all remain unauthorized — fail closed.

  The MAC key is generated once at proxy first-boot and stored with the
  registry; rotating it invalidates adoption of unrecorded objects (they
  are simply denied until recreated — acceptable: tasks are ephemeral).
- **Relationships:** network `connect` is authorized only when the
  container ID is in the registry, the network ID is in the registry (or
  is the configured `egress-net`/`capture-net` by *ID*, resolved once at
  startup and re-resolved on `ErrNetworkNotFound`), and the pair is
  consistent with the recorded task binding (worker↔its task net;
  proxy↔task net + egress net). This blocks connecting an attacker-named
  container to `capture-net` or `runner-net`.
- **Fingerprint:** for create calls the proxy stores a canonical hash of
  the security-relevant spec (HostConfig security fields, binds resolved
  to absolute host paths, env key *names* only). Periodic re-inspect (on
  any mutating request targeting the ID, and lazily on inspect) compares
  the live spec; drift → deny + audit `denied/spec-drift`. Docker does not
  allow mutating most HostConfig fields post-create, so drift mainly
  catches ID reuse/confusion, but the check is cheap.

### 4.3 Strict creation schemas (P0)

`POST /containers/create` and `POST /networks/create` bodies are validated
against **strict schemas**, not spot checks:

- JSON decoded into a typed struct with `DisallowUnknownFields` semantics
  — any field outside the schema is rejected (prevents smuggling
  `HostConfig.Privileged`, `Binds`, `Devices`, `CapAdd`, `SecurityOpt`,
  `PidMode`/`IpcMode`/`UTSMode: host`, `NetworkMode: host/container:…`,
  `DnsOptions`/`ExtraHosts` pointing at metadata IPs, `Tmpfs` outside the
  allowed set, `MaskedPaths`/`ReadonlyPaths` removals, `UsernsMode`).
- Enum/whitelist validation per field: `User` must be `10001:10001` or the
  documented runner/MCP identities; `Image` must equal the configured
  worker/proxy/MCP image reference (digest-pinned where configured);
  `Env` may contain only the allowlisted variable *names* the runner is
  documented to inject (proxy URLs, PATH, HOME, MCP endpoint) — values are
  not logged but names are schema-checked so `ARTEX_RUNNER_TOKEN` or
  `POSTGRES_PASSWORD` can never appear; `Binds` sources must resolve
  inside the configured workspace/audit/skills/extra-bind roots with the
  same symlink-resolution rules the runner already applies
  (`resolveHostRoot`, refused roots) — the proxy re-derives host paths
  from its own view of the mounts rather than trusting the client's.
- `HostConfig` sub-objects (`Resources`, `RestartPolicy`, `LogConfig`,
  `SecurityOpt`, `Ulimits`, `Tmpfs`, `Mounts`, `Devices`,
  `CapAdd`/`CapDrop`, `SecurityOpt: seccomp/apparmor`) each get explicit
  allow/deny tables; absent fields inherit engine defaults which the
  schema treats as deny for the dangerous ones (`Privileged`, `PidMode`,
  `NetworkMode`, `IpcMode`, `UTSMode`, `UsernsMode`, `CgroupnsMode`,
  `Devices`, `DeviceRequests`, `SecurityOpt` entries not in the allowlist,
  `CapAdd` non-empty except the runner's documented `CHOWN` on the runner
  self-inspect path — which is inspect-only and needs no create).
- `POST /networks/create` similarly: `Driver` ∈ {bridge}, `Internal` must
  be true for task nets, `EnableIPv6` false unless scoped, options
  (`com.docker.network.*`) restricted to the gateway-mode/isolation keys
  the runner sets; name must match `artex-task-*` grammar AND be recorded.
- Requests that fail schema validation are denied **before** forwarding —
  the engine never sees them.

### 4.4 Exec streaming compatibility — 101 and 200 (P0)

`POST /exec/{id}/start` has two legitimate response shapes the proxy must
pass through correctly:

- **`101 Switching Protocols`** — hijacked stream for attached execs
  (stdout/stderr multiplexed, or raw when `Tty`). The proxy validates the
  request, authorizes the exec ID (created via an authorized
  `/containers/{id}/exec` against a registry-bound worker/MCP container),
  then splices bytes bidirectionally with no buffering, no timeouts shorter
  than the exec's, and correct half-close propagation.
- **`200 OK`** — returned for `Detach:true` exec starts (empty or minimal
  body) and for some engine versions/configurations. The proxy must
  forward the status and body verbatim; it must not assume every exec
  start upgrades.
- Error statuses (404 unknown exec, 409 already started, 500) pass through
  unchanged so the runner's existing error handling is preserved.
- The proxy tracks exec IDs it authorized (`exec ID → {container ID,
  created-at}`) so `GET /exec/{id}/json` and any future
  `DELETE /exec/{id}` are scoped the same way; exec IDs are engine-random
  and unguessable, but scoping prevents using a leaked exec ID against a
  foreign container.

Implementation note: Go `net/http/httputil.ReverseProxy` does **not**
support hijacked upgrades — plan for manual hijack handling
(`http.Hijacker`) with a byte-level splice, or `golang.org/x/net` proxy
primitives. This is the sub-project's main technical risk and gets its
own tests (chunked boundaries, half-close, >64 KiB frames, Tty vs
multiplexed).

### 4.5 Query-parameter and path canonicalization (P0)

- **Path:** match on `URL.EscapedPath()` decoded exactly once; reject
  paths containing `..`, `//`, `.` segments, trailing slashes where the
  template has none, or percent-encoded bytes that decode to `/`, `?`,
  `#`, `\`. Docker's router is itself lenient — the proxy must be
  stricter than the engine, not equal to it.
- **Query:** per-endpoint allowlists. Examples:
  - `GET /containers/json`: only `all`, `limit`, `size`, `filters`
    (filters JSON must parse and contain only `name`/`label`/`id`
    predicates matching ARTEX grammar — `ancestor`, `status`, `volume`
    etc. denied as they widen scope).
  - `GET /networks`: only `filters` (same restriction).
  - `DELETE /containers/{id}`: only `force`, `v` — and only the values
    the runner sends (`true`).
  - `POST /containers/create`: only `name`, `platform` (if used);
    `fromImage`, `tag`, `buildargs`, `encoding` denied outright.
  - `POST /exec/{id}/start`: only `Detach`, `Tty` already fixed at exec
    create — query params denied entirely (the runner sends none).
  - All other endpoints: query string must be empty.
- Unknown or duplicated parameters → deny. Parameters are compared by
  exact name; no prefix matching.

### 4.6 Proxy hardening and rollout threat model (P1)

The proxy becomes a new high-value component — compromising it yields the
same Engine API access the runner had. Its own posture must match the
worker/proxy standard:

- Minimal static Go binary, `CGO_ENABLED=0`, distroless/static base,
  digest-pinned; no shell, no package manager, read-only rootfs, tmpfs
  `/tmp` only if needed.
- `USER` non-root (it needs no privileges — it is an HTTP proxy),
  `cap_drop ALL`, `no-new-privileges`, `security_opt` seccomp/AppArmor
  defaults, mem/cpu/pids limits, ulimits — same table as the other
  compose services.
- Own socket mount only; **not** on `runner-net`'s general segment if
  avoidable — dedicated `docker-policy-net` (internal) shared by exactly
  runner + proxy, or a bind-mounted unix socket with `0660` and matching
  group ownership. No route to `capture-net`, `egress-net`, or the
  panel network.
- If TCP transport is chosen for Podman portability: bearer-token auth
  between runner and proxy (separate from `ARTEX_RUNNER_TOKEN`), TLS
  optional on the internal net, and the listener bound to the policy
  interface only.
- The proxy's own audit events (denied requests especially) go to the
  same `security-events.jsonl` sink — a compromised runner generates
  denied-request noise that is itself a detection signal.

**Rollout threat model:** log-only mode is *not* a security mitigation —
while the runner retains the raw socket, an attacker ignores the proxy
entirely. Log-only exists only to validate the allowlist covers 100% of
legitimate traffic before enforcement; it must never be described as
protection. Enforcement is the only mode that removes G-01. The raw-socket
path (`ARTEX_DOCKER_POLICY=off`) exists solely for Podman/rootless
deployments the proxy cannot yet serve, is off by default, and emits a
startup audit event + health flag when active so its use is visible.

### 4.7 Failure behavior

- Proxy unreachable → runner's `Ping` fails → runner reports unhealthy and
  refuses new execs. **Fail closed**: a missing policy layer must not fall
  back to the raw socket (no `DOCKER_SOCK` fallback env).
- Proxy crash → same path; compose `restart: unless-stopped` + healthcheck.
- Engine API version skew → proxy forwards `/_ping`/`/info` and negotiates
  like the client would; on unparseable requests, deny.

### 4.8 Podman / rootless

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

Each stage is an independently reviewable PR; nothing deploys to
production config until S4.4 proves enforcement.

1. **S4.1 — API contract tests:** a test that enumerates every
   `dockerDo`/`dockerExecStart` call site in `sandbox/` and asserts each
   maps to a §3 rule (method + canonical path + query allowlist). The
   allowlist cannot silently drift from the runner's real usage.
2. **S4.2 — Policy engine:** pure-Go package implementing §4.1–4.5
   (canonicalization, rule table, registry, schema validation) with unit
   tests — no Docker required. Includes the negative corpus: every
   forbidden Engine API endpoint, path-confusion inputs, unknown create
   fields, foreign-resource IDs, plus the ownership-recovery cases:
   spoofed marker, missing registry entry, spec drift, orphaned resource
   after simulated proxy crash, foreign container/network relationship,
   unknown exec ID.
3. **S4.3 — Proxy service:** HTTP server + registry persistence +
   audit emission + compose service (`artex-docker-policy`) behind
   `ARTEX_DOCKER_POLICY` flag, default off until S4.4.
4. **S4.4 — Runtime security tests:** extend the runtime-hardening suite —
   with the proxy in path, assert legitimate lifecycle still works AND
   direct socket calls for `archive`, privileged create, foreign-container
   delete, host-network create are refused.
5. **Log-only staging:** optional, for validating the allowlist against a
   staging deployment — explicitly *not* a mitigation (§4.6).
6. **Enforcement:** flip default; raw-socket path remains only as the
   documented Podman escape hatch.
7. **Optional Phase 3:** per-task container scoping (proxy maps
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
  (`selfMounts`). §4.2's adoption scan covers this if the runner's
  compose service gets the `artex.policy.owner=runner` label at deploy
  time — needs a compose label addition, not a code change in the proxy.
- **MCP containers:** confirmed `artex-mcp-<16 hex>` (`docker_mcp.go`),
  created through the same `createContainer` path — included in the
  §4.2 registry grammar.
- **Schema source of truth:** the §4.3 schemas must be generated from or
  kept in lockstep with the runner's actual `containerSpec`/`networkSpec`
  builders — candidate for the S4.1 contract test to enforce bidirectionally.
- **Registry persistence location:** proxy state dir on a named volume;
  loss is recoverable via the adoption scan, so durability requirements
  are modest — confirm during S4.3.
- **Interaction with G-02:** if the runner ever runs non-root, socket access
  moves to group membership; the proxy removes that requirement entirely
  (runner needs no socket at all) — possibly unblocks G-02.

## 8. Non-goals

- Seccomp/AppArmor (G-04/G-05), panel non-root (G-08), image scanning
  (G-24) — separate slices.
- Hardening the Engine API itself or daemon config.
- Multi-tenant isolation *between* tasks beyond what the proxy's scoping
  provides (Phase 3 is best-effort, not a hard boundary).
