# Threat model: the MCP launcher service

- **Status:** Draft for owner review. Nothing described as "required" is built.
- **Date:** 2026-12-04
- **Issues:** #118 (KATA-01, threat model), epic #117 (secure execution), #98 (image size)
- **Decision it serves:** [ADR 0015](adr/0015-mcp-servers-in-separate-containers.md), option B (stdio through a container
  backend) with a separate launcher service; Kata wanted; remote hosts deferred.
- **Images:** <https://github.com/mkilijanek/artex-mcp> (merged PR #1; read at its `main` on 2026-12-04: `README.md`,
  `SECURITY.md`, `images.lock`, `common/mcp_stdio.py`, and per-tool `README.md`, `Dockerfile`, `tool.lock`).
- **Method:** every claim about ARTEX or the SDK was read from the files named next to it. A claim is marked
  **(verified: path)** when I read it, **(not verified)** when I could not, and **(measured here)** when I ran it on this
  machine. No performance or isolation figure in this document is measured unless it says so.

## 0. Summary

The design in ADR 0015 is sound in shape. Reading the code and the images against it gives these findings, in order of
effect on the design:

1. **"The launcher takes only a server name" is not enough.** Three of the four images (nmap, ffuf, playwright) must be attached to a
   network, and the network is per task (egress scope is per task). The launcher needs a second, validated input: the task
   (or exploration) identity that picks the internal network and its egress proxy. See sections 5.1 and 7.
2. **Today the DB row decides what runs, and the model can propose rows.** `connectStdioMCP` passes `m.Command`, `m.Args`
   and `m.Env` of the `mcp_servers` row to the SDK; those rows are writable by agents through `create_mcp` and
   `update_mcp` (with human approval). The SDK hands exactly that triple to a `StdioBackend` (`StdioSpec{Command, Args, Env}`).
   The artex-side backend must **discard all three** and send only a name; the name must resolve in an operator-owned file,
   not in the DB. (verified: `server/mcpdiscover.go`, Norma `mcp/stdio.go:128`, `docs/tool-isolation.md` "Platform tools need a human")
3. **Ghidra's 24 MiB input cannot cross the pipe through Norma v0.22.0.** The client refuses any `tools/call` argument over
   4 MiB (`maxArgumentBytes = 4 << 20`, `mcp/result.go:15`), which is about 3 MiB of binary after base64. The 24 MiB
   limit in the image README is unreachable. Replies are limited to 8 MiB per line (`mcp/mcp.go:240`). (verified)
4. **"Proxy variables" are not enforcement.** `browser_run_code_unsafe` and `browser_evaluate` run caller code, and
   nmap/ffuf are TCP clients. Scope is enforced only if the container's network has no peer except the task's egress proxy
   (or an L3 allowlist). ADR 0007 says the same about the Signal bridge. A rootless runtime must be shown to isolate
   user-defined networks before it is chosen (ADR 0007 records that Podman did not). (verified: ADR 0007; not verified for the
   candidate runtimes on a real host)
5. **The L3 egress allowlist nmap needs does not exist on `main`.** `egress-guard/` is not in `origin/main`
   (`git ls-tree` shows 0 files; it exists on the `token-opt/*` branches). As written there it is one host-namespace
   `NET_ADMIN` filter for one subnet with global lists, IPv4 only, and a documented gateway bypass; it has no per-task scope.
   The per-task scope is in `artex-egress-proxy`, which carries CONNECT and SOCKS5 only. nmap's allowlist is a new
   control, which argues for **ffuf as the pilot**.
6. The existing `artex-runner` is the pattern ADR 0007 rejected (rootful `docker.sock`, TCP, bearer token on a network the
   tool uid reaches through the shared network namespace). The launcher must not be built by extending it unchanged.
7. This host has no `/dev/kvm`, no VT-x/SVM flag, no podman, no kata-runtime, and has `containerd`, `docker`, `runc`
   (measured here, section 5.4). Nothing about Kata was run.

## 1. Scope and non-goals

**In scope:** the launcher process; its Unix socket and directory; the artex-side `tool.StdioBackend`; the configuration
that maps a server name to an image; image selection, verification and start; the container runtime profile (user,
capabilities, file system, network, limits); the stdio pipe and what crosses it; logging; lifecycle (start, kill, orphan
cleanup, update, rollback); and the `artex-mcp` images as supply-chain inputs.

**Out of scope for this document (non-goals):**

- The per-task worker containers and `artex-runner` ([SANDBOX.md](SANDBOX.md)) except where the launcher must not copy them.
- Remote or shared MCP servers over HTTPS (ADR 0015 option C, deferred by the owner). The HTTP and SSE clients that already
  exist in `mcphttp/` are not covered here.
- The correctness of the offensive tools themselves, and whether a given scan is authorised (operator scope is
  [SECURITY.md](../SECURITY.md) "Trust Model"; scope enforcement by the network is covered in section 5.5).
- A guarantee against a Linux kernel or hypervisor zero-day. Kata reduces, not removes, that class (section 5.4).
- Model alignment. The data envelope (ADR 0002) is advisory (verified: ADR 0002 "Consequences").
- Multi-host, Kubernetes (the epic says no Kubernetes requirement), GPU workloads (hashcat is not in the image set).
- Writing launcher code.

## 2. Assets

| ID | Asset | Why it matters | Where it lives today |
|---|---|---|---|
| A1 | Host root and the container runtime control plane | A runtime socket is root on the host | `artex-runner` mounts `docker.sock` (SANDBOX.md); the launcher will hold the equivalent |
| A2 | `artex` secrets: database DSN, provider API keys, LLM proxy URL, signing key, `config.json`, runner token | Provider spend, DB takeover, session forgery | Process environment until `ScrubSecretEnv`, then memory; files root-only (tool-isolation.md "What tools can and cannot reach") |
| A3 | Other tasks' workspaces and evidence | Cross-engagement leakage | `<data>/tasks/<id>`, uid 30002 (ADR 0006 "Consequences": all tasks share uid 30002) |
| A4 | The operator's scope and the right not to touch out-of-scope hosts | Legal and contractual | Per-task egress allowlists in `artex-egress-proxy` (SANDBOX.md) |
| A5 | The launcher's own configuration (name to image digest, profile) | Controls what runs as what | New; does not exist |
| A6 | The integrity of tool output used as evidence and as model input | A forged result becomes a finding or an instruction | Data envelope (ADR 0002) |
| A7 | The analysed material (binaries for Ghidra, pages for Playwright) | May be sensitive client data; it is also hostile | In the container tmpfs only (images.lock) |
| A8 | Host availability (CPU, RAM, PIDs, disk, runtime daemon) | A runaway container stops the engagement or the host | cgroups; `images.lock` limits |
| A9 | The audit trail (who started what image, with what network, for which task) | Needed for attribution and incident response | New; egress audit exists per task (`egress.jsonl`) |
| A10 | Image supply chain (digests, locks, registry credentials) | Compromised image = code execution in the boundary | `artex-mcp` repo, GHCR, `images.lock` |

## 3. Trust boundaries and data flow

```
                                  HOST (root)
 +---------------------------------------------------------------------------------+
 |                                                                                 |
 |  artex container (root server, uid 30002 tool processes share its netns)        |
 |  +-------------------------------------------------------------------------+    |
 |  |  agent loop (LLM, ModeBypass) --tools/call--> mcp client (Norma)        |    |
 |  |      ^                                          |  JSON-RPC over pipes   |    |
 |  |      | tool_result (UNTRUSTED)                  v                        |    |
 |  |      +------------------------------ artex StdioBackend (new, root)      |    |
 |  |                                                 | sends: server NAME,     |    |
 |  |   tool uid 30002 (prompt-injectable) -- X --+   | task id, limits         |    |
 |  +---------------------------------------------|---|-------------------------+    |
 |   B1: tool uid / model vs root server          |   | B2: Unix socket 0600,        |
 |                                                |   |     root 0700 directory      |
 |                                                v   v                              |
 |   launcher (root or runtime user; NO TCP listener) -- reads launcher.json (A5)    |
 |        |  B3: runtime API (rootless runtime or containerd+Kata shim)              |
 |        v                                                                          |
 |   +--------------------------- MCP container / Kata VM ---------------------+     |
 |   | uid 10001, read-only root, tmpfs, caps none, limits, ONE per             |     |
 |   | (task, server, connection)                                               |     |
 |   | stdin/stdout = MCP JSON-RPC  (B4: pipe, untrusted bytes, both ways)      |     |
 |   | network: none | internal net -> task egress proxy | L3 allowlist (nmap)  |     |
 |   +----------------------------------------|---------------------------------+     |
 |                          B5: task internal net (internal:true)                    |
 |                                            v                                      |
 |                         artex-egress-<task> proxy (allowlists, audit)             |
 +--------------------------------------------|------------------------------------+
                                              v   B6: the target (hostile)
                                        TARGET NETWORK
```

Boundaries and what is trusted on each side:

| ID | Boundary | Trusted side | Untrusted side |
|---|---|---|---|
| B1 | tool uid and model vs the root server | root `artex` | tool uid 30002 processes, anything the model steers |
| B2 | artex vs launcher (Unix socket) | launcher | artex only as far as the caller identity and the request grammar (section 5.1) |
| B3 | launcher vs container runtime | runtime | launcher is a client; the runtime socket never leaves it |
| B4 | launcher/artex vs container (stdio pipe) | artex, launcher | everything the container writes; everything the container reads is attacker-visible |
| B5 | container vs network | the egress proxy and its allowlist | the container, including `browser_run_code_unsafe` code |
| B6 | the world vs target | none | the target's responses |
| B7 | operator configuration vs model-writable configuration | `launcher.json` (new, root-owned) | `mcp_servers` DB rows (model-proposable, human-approved) |
| B8 | registry and CI vs the launcher host | digest in the operator's lock | the image content until verified |

Data flows: (1) agent -> `tools/call` (server name from the MCP row, arguments from the model) -> stdio client -> backend ->
launcher socket; (2) launcher -> runtime -> container; (3) stdin/stdout bytes between artex and the container; (4) container
-> egress proxy -> target; (5) target response -> container -> stdout -> artex -> tool_result -> model; (6) launcher log and
egress audit -> operator.

Local execution paths inventory (issue #118 scope), all verified in `server/mcpdiscover.go`: `connectMCP` has transports
`stdio`, `http`, `sse`. `stdio` goes only through `connectStdioMCP`, the single user of `mcp.NewStdioClient` (an
architecture test forbids the reference elsewhere: `agent/session_guard_arch_test.go:327`). Callers of `connectMCP`: the
discovery path `discoverAndCacheMCP`, `discoverEmptyMCPsOnStartup` (starts every enabled server with no cached tools, in the
background at startup, 90 s each), and the session assembly (not re-traced here: **not verified** which test API starts a
server on demand; the MCP "test" endpoint should be listed in the build as a path that must also go through the backend).
With `ARTEX_SANDBOX=required` (the default) `connectStdioMCP` refuses every stdio server
(verified: `server/mcpdiscover.go`, "stdio MCP servers are not started with ARTEX_SANDBOX=required"). So the launcher path must
be a **new transport kind**, not a flavour of `stdio`, or the default mode would still refuse it.

## 4. Attackers

| ID | Attacker | Capability | Goal |
|---|---|---|---|
| T1 | Prompt-injected agent | Chooses tool names and arguments; may call `create_mcp`/`update_mcp` (approval gated); runs shell as uid 30002 in the artex netns | Run an arbitrary image, mount, flag or command; reach the runtime; read other tasks; reach out of scope; exhaust the host |
| T2 | Malicious or compromised image / supply chain | Code runs inside the container on every call; can alter tool output | Escape; exfiltrate target data or analysed binaries; poison results; persist |
| T3 | Malicious target | Controls bytes returned to nmap/ffuf/Chromium/Ghidra; may serve exploits to the tool, huge or malformed output, prompt injection text | Compromise the tool (then T2 capabilities); inject instructions into the model; cause DoS |
| T4 | Compromised tool-uid process (uid 30002 in artex) | Local code execution as the tool user; shares artex's network namespace; owns every task directory | Open the launcher socket; connect to any TCP service artex can; hijack a running MCP container's pipes |
| T5 | Malicious operator configuration or UI-editable setting | Edits DB rows and UI settings; the operator is trusted, but a stolen session, a CSRF, or an approved-without-reading platform-tool call is the realistic path | Smuggle an image/argument/mount through configuration |
| T6 | Co-tenant (another task, another engagement, another user of the same host) | Own task and its workspace; same uid 30002; same Docker host | Read or disturb this task's container, state, output or network |

The operator is trusted by [SECURITY.md](../SECURITY.md) (verified). The model is not; configuration the model wrote is not
trusted until a human approves it (verified: SECURITY.md "Trust Model").

## 5. Analysis by area

### 5.1 Launcher API surface: what exactly may a caller ask for

**Rule:** the API is a closed grammar. Anything not in the table is not parsed, not ignored.

| Operation | Input (all validated, length-capped) | Output | Notes |
|---|---|---|---|
| `start` | `server` (name matching a regex and present in `launcher.json`), `task` (integer id or exploration id, used only to select the per-task network), `request_id` (random, for audit) | one bidirectional stream (stdin/stdout of the container) plus a `handle` | One container per `(task, server, connection)`. `server` that is not published (`images.lock` digest `sha256:000...`, `published:false`) is refused. |
| `kill` | `handle` | ok | Idempotent. Kills the container and its descendants. |
| `list` | none | handles owned by this caller | Operator view, not an inventory of images. |
| `health` | none | version, runtime kind, profile hash | No secrets. |

**Not accepted, ever:** an image reference, tag, digest, command, argument, environment variable, mount, device, capability,
network name, user, runtime, cgroup parent, label, port, working directory, a file path, a `privileged` flag. The artex-side
backend receives `tool.StdioSpec{Command, Args, Env, MemoryLimit}` from the SDK (verified: Norma `tool/execbackend.go:115`
and `mcp/stdio.go:128`) and must **ignore Command, Args and Env** and map only the row's server name; it must refuse a row
whose name is not in the launcher's list. `MemoryLimit` from the SDK is informational: the launcher applies the limit from its
own profile (stricter of the two is acceptable; a higher one is not).

**The task parameter.** The images that need a network (nmap, ffuf, playwright) must be attached to the internal network of
one task, whose proxy holds that task's allowlist. The launcher therefore has a second input. It must validate it the way
`sandbox/docker.go` `ensureNetwork` validates an existing network (verified: refuses a network that is not `internal` or whose
labels are not the runner's `LabelManagedBy` and `LabelTask=<id>`), and must refuse to attach to a network that has any member other
than the egress proxy, the container and the launcher's own netns plumbing. Ghidra (`network: none`) takes no network
parameter.

**Caller identity.** The caller must not be able to name another task's network. With one caller (the root artex server)
this is a bug-prevention check, not an authorisation boundary; B2 is what keeps T1/T4 from calling at all (section 5.2).
`peer credentials` (`SO_PEERCRED`) must be checked and logged anyway (cheap, defence in depth).

**Request limits.** One request line at most 4 KiB, a deadline on the handshake, a cap on concurrent containers per task and in
total, and a rate limit on `start`.

### 5.2 Socket and file system permissions

Reuse the ADR 0007 pattern and its self-check C12 (verified: ADR 0007; `docs/tool-isolation.md` C12 row).

- Socket directory: root `0700`, e.g. `/run/artex-private/launcher/` (the same parent that holds the database and Signal
  sockets). The socket: root `0600`, created by the launcher after `umask 077`, by `bind` in the directory, never in `/tmp`.
- **No TCP listener, no published port.** A TCP listener would be reachable by T4 through the shared network namespace
  (ADR 0007 "Context": tools share the server's netns and can open any TCP connection). The existing runner violates this
  rule on purpose (TCP :8789 with a bearer token): not to be copied.
- The launcher's configuration `launcher.json` and its state directory: root `0700`/`0600`, outside the data volume that
  `artex` can write as the tool user. The directory containing the lock must not be writable by uid 30002 (tools own
  `<data>/tasks`).
- Add a **self-check C13** to the isolation status: as the tool user, `connect()` and directory listing of the launcher
  socket path must both fail; a result other than "refused" degrades the status, as C12 does. The test is not a unit mock: it
  runs the real chain in a container (like C12; verified that C12 exists and is described, **not verified** how it is implemented
  beyond `docs/tool-isolation.md`).
- The runtime socket (`containerd.sock`, or the rootless runtime's API socket) is held by the launcher only. It must not be bind
  mounted into artex, into any container, or into any directory tools can reach. `SO_PEERCRED` on the runtime socket is the
  runtime's concern, not ours.

### 5.3 Image pinning and the label-versus-lock check

`artex-mcp` supplies `images.lock` (verified: file read). Properties and gaps:

- Each entry carries `image`, `digest`, `published`, `network`, `limits`, `tmpfs`, `capabilities`. All four digests are
  currently `sha256:000...000` and `published:false`. The launcher must refuse the placeholder and any entry with
  `published:false` (the file says so itself).
- **Start by digest only:** `image@sha256:...`. Never resolve a tag. Refuse a manifest list unless the platform entry's digest
  is itself listed (the lock says `platforms: ["linux/amd64"]`; arm64 is not built).
- **Label check.** Every image carries `io.artex.mcp.tool`, `io.artex.mcp.transport=stdio`, `io.artex.mcp.requires-artex-min`,
  `io.artex.mcp.network`, `io.artex.mcp.capabilities` (verified: the four Dockerfiles). The launcher must, **before the first
  start and on every update**, read the labels of the image it pulled and refuse on any mismatch with the lock entry (tool name,
  network class, capabilities `none`, `requires-artex-min` not greater than the running ARTEX version).
  A label is written by whoever built the image; it is a consistency check against an honest build mistake, **not** a
  defence against a malicious image (T2 can write any label). The control against T2 is the digest plus provenance
  verification below.
- **Provenance.** The images workflow publishes provenance and an SBOM (artex-mcp `SECURITY.md`, **not verified** that they are
  attached to the digests, and the first push has not happened). Require: the digest in the lock is verified against a
  signature or attestation from the build identity before the lock is accepted into ARTEX (ARTEX already signs releases and
  tag signers; verified: `norma-tag-signers`, `release-signers`, `docs/RELEASE-SIGNING.md` exist; their exact scheme is not read
  here). Without a verifier, the lock file in the ARTEX repo is the trust root and a lock bump is a reviewed PR (the artex-mcp
  README says this).
- `artex_min` is `0.7.1`, a placeholder (verified). The check "label equals lock" is meaningless until it is set to the first
  ARTEX release with a launcher; keep it as a gate for that release.
- **Where the lock lives:** an ARTEX-repo file vendored at release time, mounted read-only into the launcher. The launcher never
  fetches a lock, never follows a URL from a lock, and never pulls an image whose registry differs from the lock's `registry`.
  Pull credentials (GHCR packages are private by default per the artex-mcp README) belong to the launcher only.
- **Base-image risk.** Ghidra is `FROM biniamfd/ghidra-headless-rest:1.2.1@sha256:9715...442d`, a third-party Docker Hub image
  (verified: `ghidra/Dockerfile`, `ghidra/README.md`). The digest pins the bytes; it does not make them reviewed. See section 9.
- Chromium (Playwright image): the browser is downloaded from Playwright's CDN and checked against SHA-256 values computed by
  the project from its own build (verified: `playwright/README.md`, `tool.lock`). That is a tripwire against drift, not a vendor
  signature; a compromise at first computation is not detected.

### 5.4 Runtime choice: rootless Podman or containerd with Kata

What each does and does not stop. "Measured here" means measured on this machine on 2026-12-04.

**Host facts (measured here):** `/dev/kvm` absent; zero `vmx`/`svm` flags in `/proc/cpuinfo`; cgroup v2 with controllers
`cpuset cpu io memory hugetlb pids rdma misc`; binaries present: `containerd`, `docker`, `runc`; not present: `podman`,
`kata-runtime`, `crun`. So no runtime claim below is tested on this host.

| Property | Rootless podman (crun/runc) | containerd + Kata (QEMU or Cloud Hypervisor) |
|---|---|---|
| Container escape gives | the unprivileged host user that owns the runtime, not root | the guest kernel, then the VMM process (a host user process, with seccomp and a cgroup) |
| Kernel attack surface | the **host** kernel is shared (syscalls, namespaces) | the **guest** kernel is attacked first; the host kernel sees only the VMM's syscalls and virtio |
| What it needs | user namespaces, subuid/subgid ranges, cgroup v2 delegation for limits (**not verified** that `ResourceEnforcer` limits work rootless without systemd delegation), slirp4netns/pasta for networking | `/dev/kvm` access (**nested virtualisation** if the host is itself a VM; this host has no VT-x flag so Kata cannot start here), containerd, a Kata runtime class, a guest kernel and image, hugepages or memory preallocation tuning |
| Network isolation | rootless networks are user-space (slirp4netns/pasta); `internal` network semantics differ from Docker's; ADR 0007 records that Podman does not isolate user-defined networks the way Docker does (verified: ADR 0007 "Consequences", not re-tested) | Kata uses the CNI network of the pod; `internal` enforcement is by the CNI/host firewall, **not** by the VM |
| Resource limits | cgroup v2 delegated to the user (**not verified**) | VM sizing (memory, vCPU) plus host cgroup of the VMM; memory is enforced by the VM boundary, which is what Norma's `ResourceEnforcer` contract says it needs ("enforcement has to happen at the backend's own boundary (VM or container runtime)": verified, Norma README "Resource enforcement") |
| Start-up cost | fast (about a normal container) (**not measured**) | adds VM boot; **not measured**; the pilot must measure it (ADR 0015 "Next steps") |
| Does not stop | a kernel privilege escalation in the shared host kernel; a malicious image using any syscall the seccomp profile allows | a hypervisor/VMM bug; a side channel between VMs; anything the host network (CNI) lets through; DoS of the VMM |
| Operations | one user, no root daemon | containerd daemon and a Kata install per host; more moving parts |

Recommendations:

1. **Kata via containerd is the target runtime** (owner decision #1). The launcher must have a **runtime-kind switch** in its own
   configuration (`runc-rootless`, `kata`), never in a caller request.
2. A host that cannot run Kata (no KVM, nested virtualisation off, this machine) must run a **different, explicit mode**:
   either refuse to start MCP containers, or run rootless with a banner and a status of `degraded` in the isolation status
   (ADR 0006 item 6 style: warn, do not hide). It must **never silently run `runc` as root because Kata is missing**. Which of
   refuse or degrade is an owner decision (open question Q3).
3. Do not claim the runtime stops anything on the unprivileged-user path until the tests in section 8 pass on the real
   runtime. `RequireResourceControl` accepts a backend that declares `EnforcesMemoryLimit() == true`; the SDK **cannot verify the
   claim** (verified: Norma README). The launcher must therefore have a **start-time self-test** (a container that allocates
   past its limit must be killed by the kernel) before it reports `EnforcesMemoryLimit` true.
4. cgroup requirement: cgroup v2 with `memory`, `cpu`, `pids` controllers (present here, **measured here**) delegated to the
   runtime; for Kata, the VM size is the memory limit and the VMM's own cgroup is a second limit.
5. Seccomp: keep the runtime's default profile; do not run with `seccomp=unconfined` (Playwright's `--no-sandbox` is chosen
   precisely because Chromium's own sandbox needs user namespaces the container lacks, verified: `playwright/Dockerfile`, so
   Chromium relies entirely on the container boundary, including Kata's).

### 5.5 Resource and egress limits

**Resource limits** come from `images.lock` per image (verified): nmap/ffuf 512m, 1 cpu, 256 pids, tmpfs `/tmp` 64m;
playwright 2g, 2 cpus, 512 pids, `/tmp` 512m; ghidra 4g, 2 cpus, 256 pids, tmpfs 512m x2 and 128m. Required additions the lock
does not carry: disk write quota (tmpfs size covers it), `ulimit nofile`, a wall-clock lifetime per container, a limit on
containers per task and per host, and a bound on log bytes. No swap (`memory.swap.max` equal to memory), no `--oom-score-adj`
that lowers the container's score.

**Egress by image:**

| Image | Network in `images.lock` | What enforces scope | Existing in ARTEX? |
|---|---|---|---|
| ghidra | `none` | no network at all | yes (runtime flag) |
| ffuf | internal + egress guard; `ARTEX_MCP_PROXY` read once at start | per-task `artex-egress-<task>` HTTP CONNECT/SOCKS5 proxy | proxy: yes (sandbox/proxy.go, SANDBOX.md); wiring of the variable by the launcher: no |
| playwright | internal + egress guard; `PLAYWRIGHT_MCP_PROXY_SERVER` | same proxy, HTTP and HTTPS through CONNECT | same |
| nmap | internal + **L3 allowlist** | a host or network firewall rule keyed to the container's address | **no** (see below) |

Findings that apply to all networked images:

- **A proxy variable is a hint.** ffuf reads `ARTEX_MCP_PROXY` and passes `-x`; Playwright reads
  `PLAYWRIGHT_MCP_PROXY_SERVER`. A compromised or hostile process in the container ignores both. Enforcement is that the
  container's **only** network is `internal: true` and the only other member is the task's egress proxy
  (verified pattern: `sandbox/docker.go` creates `artex-task-<id>` with `Internal: true` and attaches the proxy to it and to
  `egress-net`). With `browser_run_code_unsafe` (Node in the container, raw sockets available) this is the only thing that
  stops out-of-scope traffic. The launcher must therefore be **unable to start** a networked image on a network that is not
  internal or has extra members (test E1 below).
- **The variables come from the launcher, not from a caller.** (The image README states this for `ARTEX_MCP_PROXY`; the artex
  backend must also drop any `PLAYWRIGHT_MCP_PROXY_SERVER` or `ARTEX_MCP_PROXY` in the row's `env`, which today is model-writable.)
- **Egress proxy gaps that already exist** and apply: it denies metadata and RFC1918 and loopback unless explicitly in
  `ARTEX_SCOPE_CIDRS`, and pins DNS (SANDBOX.md). IPv6 is denied unless explicitly in scope. It logs one JSON line per
  connection. The container's own DNS must be the proxy's resolution, not the host's: with `--network` internal and the proxy as
  the only peer there is no resolver, which ffuf/Chromium handle through the proxy (HTTP CONNECT carries the name).
- **Shared `egress-net`.** The proxy sits on `egress-net`; containers must not. The launcher must not attach MCP containers to
  `egress-net`.

**nmap L3 egress.** nmap's connect scan is not an HTTP request; the existing proxy cannot carry it, and nmap's own `--proxies` is
deliberately not exposed (verified: `nmap/README.md`). Available options:

1. **`egress-guard/` as shipped** (verified from the primary checkout, branch `token-opt/phase-d-hardening`; **not on
   `origin/main`**): DNS-driven ipset allowlist applied in `DOCKER-USER` for one subnet, host network namespace, `NET_ADMIN`,
   IPv4 only (IPv6 optional with a subnet variable), container-to-gateway traffic bypasses it unless
   `EGRESS_FILTER_GATEWAY=1`, CDN-shared IPs are a documented gap, global (not per-task) lists. It is not a per-task scope
   control and it edits the host firewall. It cannot be the nmap control as is.
2. **A per-task L3 egress component** in the task's namespace: the launcher puts the container on an internal network whose gateway
   is a small TCP-connect forwarder/NAT with the task's CIDR and name allowlist, drops everything else, and logs each flow.
   It must be written, and it must handle UDP/ICMP policy explicitly (the nmap image only does `-sT`, no raw sockets, verified).
   Cost: new code on the critical path of every scan.
3. **No nmap in v1.** Use ffuf (HTTP only) as pilot. nmap waits for option 2.

**Recommended:** option 3 now, option 2 as the nmap milestone. See section 10.

### 5.6 Data crossing the stdio pipe

Everything on B4 is attacker-controlled bytes.

- **Envelope per ADR 0002.** The host wraps target-derived text spliced into planner, worker-launch and compressor messages
  in `[[ARTEX_DATA nonce=N field=...]]` frames, and appends code-owned rules (`untrustedContentInstructions`) to the prompts
  (verified: ADR 0002; `agent/untrusted_prompt.go:38-41`). **I did not find the envelope applied to a raw MCP tool_result inside the
  worker loop** (grep of `agent/data_envelope.go` and `untrusted_prompt.go` for `mcp` returned nothing); a tool result in the
  worker loop reaches the model as a tool result and relies on `untrustedContentInstructions` alone (**not verified further**).
  The residual in ADR 0002 ("advisory, no live-model evaluation") therefore applies in full to MCP output.
  Required: tool results from launcher-backed servers are marked with a server and tool name provenance label before the model sees
  them, and the existing neutralisation of the marker stem applies to them. (This is a change to artex, section 10 P1.)
- **Size caps.** Outbound: the Norma client refuses an argument over 4 MiB (`maxArgumentBytes`, verified) and a structured result
  over 1 MiB is not schema-validated (`maxStructuredBytes`). Inbound: a stdout line over 8 MiB makes the scanner fail and the
  connection close (`mcp/mcp.go:240`, verified: `sc.Buffer(..., 8*1024*1024)`; the `readLoop` then calls `c.fail`). The wrappers
  clip results to 96 KiB (`MAX_OUTPUT_BYTES = 96 * 1024`, verified in `common/mcp_stdio.py`); upstream Playwright has no such wrapper
  clip (not verified: its own limits). The artex backend must also cap total bytes read per call and per container lifetime and
  kill on breach, because the SDK's 8 MiB is per line, not per stream. A line that is not a JSON object is ignored by the SDK
  (verified: `dispatch` comment), which means a hostile server can write unbounded non-JSON noise on stdout; the stream cap handles it.
- **Ghidra input size.** `ghidra_analyze` takes `content_b64`, up to 24 MiB decoded per the image README. The SDK refuses anything
  above 4 MiB as one argument (about 3 MiB of binary), so the documented ceiling cannot be reached. Options, in order of
  preference: (a) the launcher copies one file into the container's tmpfs through a **separate, bounded, one-shot import
  operation** (a tar stream of one regular file, size cap, no paths from the caller, written to a fixed tmpfs location, read-only
  by the tool). This is not a host mount, so it stays within ADR 0015; it adds one operation to the API surface (5.1) and one
  more way to deliver hostile bytes (they go to a static analyser inside the VM). (b) chunked `content_b64` through several
  tool calls (needs a wrapper change and a reassembly state in the container). (c) accept 3 MiB. I recommend (a) later, (c) for
  the first release; see section 9.
- **Stderr** is the backend's: the SDK's contract is that it never appears on stdout (verified: `tool/execbackend.go` comments).
  The launcher captures it, caps it (for example 64 KiB per container), and logs it as data, never as output to the model.
- **Never write to the container's stdin after a kill**; the backend's `Kill` must unblock writes and reads (verified: Norma
  README "Ownership and cancellation").
- **Cancellation:** `notifications/cancelled` is sent by Norma but the wrappers do not act on it while a call runs (verified:
  `artex-mcp/README.md` "Protocol notes", nmap/ffuf READMEs). A long call is bounded only by its own cap (nmap 600 s hard kill,
  ffuf `max_seconds`). The launcher's per-call wall clock must be able to kill the container.
- **Protocol version.** The images answer the client's version among `2025-06-18`, `2025-03-26`, `2024-11-05`; Norma v0.22.0
  offers `2024-11-05` and probes `server/discover` first (stated in the artex-mcp README; checked there "in the module source,
  not run against it"; **not verified** by me against a running pair). A compatibility smoke test belongs in the build.

### 5.7 Secrets

Nothing from `env_scrub.go` names may enter a container: `ARTEX_PG_DSN`, `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`,
`ARTEX_LLM_PROXY`, `ARTEX_SIGNAL_DB_PASSWORD` (verified: `server/env_scrub.go`).

Observations from reading it:

- `ScrubSecretEnv` protects child processes that copy `os.Environ()`. The launcher is **not** a child of artex, so the scrub does
  not apply to it by construction; its process must be started with its own minimal environment (a separate container or unit),
  never from `artex`'s environment.
- **`ARTEX_RUNNER_TOKEN` is not in `secretEnv` and is never unset** (verified: `grep` of `Unsetenv` over `cmd server sandbox`; it
  is read in `sandbox/types.go` and `cmd/artex/main.go:186`). It is still not reachable by tools: it is not in the allowlist
  `passEnv` (verified: `sandbox/env.go`) and the root process environment is closed to uid 30002. This is not a vulnerability
  today; the launcher must not add a bearer token of this kind (the socket permission is the credential), and the secret list
  should be kept in one place when the launcher adds any value of its own (pull credentials, runtime socket path).
- `sandbox.ToolEnv` allows only a closed list of names to tools, and `ValidateVars` denies `LD_`, `PYTHON`, `NODE_OPTIONS`,
  `BASH_ENV`, `PATH`, `HOME` and others for stdio rows (verified: `docs/tool-isolation.md` "MCP stdio servers"; `sandbox/env.go`). For
  container servers, the stronger rule is: **the container's environment is built by the launcher from a fixed set** (the profile and
  the per-server proxy variables), and the row's `env` is dropped.
- **Registry pull credentials** and the **runtime socket** live only in the launcher. They are not mounted into containers.
- The model-writable `env` map can today carry secrets that a human approved (masked in the approval record by key name). In the
  container path there is no use for it; refuse the row at save time if `transport` is the container kind and `env` is non-empty.
- A container must receive no copy of ARTEX configuration, no `/proc` of the host, no service-account token, no cloud credentials.
- Analysed data (binaries, pages) is sensitive and arrives only over the pipe (or the one-shot import) into tmpfs, which disappears
  with the container (`images.lock` tmpfs). The ghidra README warns that the base image declares `VOLUME /data/ghidra_projects`
  and that without the tmpfs Docker creates an **anonymous volume that outlives the container** (verified: `ghidra/README.md`). The
  launcher must fail if any image requires a mount the profile does not provide as tmpfs, and must start with `--rm` and
  remove anonymous volumes (`-v`) on kill.

### 5.8 Logging and audit

Required records, one JSON line each, append-only file root `0600`, plus stdout:

`start` (time, `request_id`, task id, server name, **image digest**, runtime kind, profile hash, network name, container id),
`refused` (reason, server name as received truncated and control characters replaced, as `logSafe` does in
`server/mcpdiscover.go`, verified), `limit_kill` (which limit), `exit` (code, duration, bytes in/out, stderr bytes), `kill`
(who asked), `orphan_reaped` (container id, age), and every refusal of a digest or label check.

Never logged: arguments or results (target data and possibly credentials), environment, tokens, nonce values (ADR 0002 says nonces
are never logged).

Attribution: the egress proxy already logs per task, per connection (SANDBOX.md). The launcher's `start` record carries the same task
id and the container's network address so an operator can join "container X started for task N at T" with "connection from
address A to host H". Without it, MCP-originated traffic cannot be attributed to a tool call. **Not verified:** whether the
egress proxy log includes the source address (SANDBOX.md only says it logs "one JSON line per connection").

Logs must be tamper-resistant from uid 30002: root-only, outside the data volume's tool-writable parts.

### 5.9 Lifecycle

- **Start failure never falls back to a local process.** Two layers: (a) Norma: "A backend without it, or one that fails, is an
  error and the server is never started locally" (verified: Norma README MCP stdio section). (b) ARTEX's own branching:
  `connectStdioMCP` starts a local process when sandbox mode is off. A row whose transport is the container kind must never reach
  `connectStdioMCP`'s local path under any mode, and the architecture test must also forbid `mcp.NewStdioClient` and
  `mcp.NewStdioClientWith` outside the two functions (today it forbids only the first, verified `agent/session_guard_arch_test.go:327`).
  A start failure must return a visible error that sets the MCP health (as `UpdateMCPHealth` does today).
- **One container per `(task, server, connection)`.** The SDK starts one server per client; ARTEX connects per run (verified: "MCP stdio
  servers are started per run" in `docs/tool-isolation.md`). Do not key containers by server name alone: playwright (browser state)
  and ghidra (analysis project in `/data/ghidra_projects`) would leak state between tasks, and all tasks share uid 30002 (ADR 0006).
- **Idle and total lifetime** caps, and a **lease** with the owning artex process so the container dies if artex dies. The SDK's
  `StartStdio` context is never cancelled (verified), so the launcher cannot rely on it; the pipe closing is the signal. On pipe
  EOF or broken pipe the launcher kills after the SDK's stdin-EOF grace.
- **Kill** must end the container and descendants and remove its tmpfs and anonymous volumes; it must be idempotent and safe
  against a concurrent read/write (the `StdioProcess.Kill` contract, verified).
- **Orphan cleanup:** at launcher start and periodically, list containers carrying the launcher's labels (`io.artex.launcher=1`,
  `request_id`, `task`) that have no live artex stream and kill them; same for networks and volumes, the way `docker.go`
  reconciles by label (verified: it filters by `LabelManagedBy` and `LabelTask`). A reaper that trusts a label must be sure only
  the launcher can set it: containers are created by the launcher only, and no caller can pass labels.
- **Discovery at startup** (`discoverEmptyMCPsOnStartup`) starts servers sequentially, 90 s each, in the background (verified). For
  container servers this means artex would start a Kata VM at boot for each enabled server with an empty cache; it should instead
  use a cached tool list pinned to the image digest (a start-up that runs a scanner image without a task is also not scoped).
- **Update and rollback.** A lock bump changes the digest; running containers are not touched; new starts use the new digest; the
  old digest stays in the local store until an operator prunes it; rollback is the previous lock. Because each image has
  `requires-artex-min`, a downgrade of ARTEX below the minimum must refuse the image (the label check, section 5.3). A failed
  pull or failed label check keeps the previous entry; it never starts a tag.

### 5.10 Denial of service

| Vector | Control |
|---|---|
| Fork bomb, memory bomb, CPU spin in a container | pids, memory, cpu limits; per-container wall clock; VM boundary under Kata |
| Many `start` calls | per-task and global container caps, rate limit, bounded queue; start timeout |
| Slow loris on the launcher socket | read deadline on the request line; one request per connection until a stream opens; cap on connections |
| Huge output / endless output | per-line (SDK 8 MiB) and per-stream cap in the backend; kill on breach |
| Disk fill (image store, logs) | store quota or separate filesystem, log rotation, pull size limit, prune policy |
| Pull flood / huge image | pull only digests in the lock, with a size ceiling taken from the registry manifest |
| Kata VM boot cost used as amplification | start cap, pooling is a later optimisation and must not share VMs across tasks |
| Egress proxy exhaustion | per-task proxy exists (SANDBOX.md); rate caps are the tool's (ffuf max 100 req/s, nmap `max_rate` 1000 pps; verified: READMEs) |
| Tool wrapper serial | the wrappers process one request at a time (verified: README "Protocol notes"); a slow call blocks the container; kill is the answer |
| Launcher crash | artex treats it as "container servers unavailable" and refuses to start them (no fallback); running containers are reaped on launcher restart |

## 6. Residual risks worth stating

1. A malicious image with a valid digest in the lock (compromise before the lock was written) is trusted. Mitigation is review of
   lock bumps and provenance checks; residual is real.
2. The model can still steer a legitimate tool at an in-scope target to cause harm to that target (for example `ffuf` at 100 req/s,
   `nmap` with a version scan). That is operator risk, bounded by wrapper caps.
3. Exfiltration through an allowed destination (SECURITY.md and egress-guard README both say so).
4. Prompt injection from tool output is mitigated by the envelope and rules, not prevented (ADR 0002).
5. Kata does not protect against the VMM or a side channel; rootless does not protect against the host kernel.
6. All tasks share uid 30002 in artex; the launcher's per-(task,server) keying protects containers, not the host workspace.

## 7. STRIDE threat table

`C` = control exists today, `N` = control must be built. Tests are named so they can be written as Go or integration tests; none
exist yet unless a path is given.

| ID | Cat | Threat | Attack path | Existing control | Required control | Residual risk | Test that proves it |
|---|---|---|---|---|---|---|---|
| L1 | E | Caller chooses an image, argument, mount, flag | T1 steers `create_mcp`/`update_mcp` row fields; row reaches the backend as `StdioSpec` | Human approval for the six platform tools (C: `docs/tool-isolation.md`); env name denylist for stdio rows (C: `sandbox/env.go`) | Backend discards Command/Args/Env; the request grammar has no such fields; names resolve in operator-owned `launcher.json`; reject a container-kind row with non-empty args/env at save | Operator approves a row naming an existing server with hostile data in the model-chosen name: refused by name lookup | Go test: a `StdioSpec` with `Command="/bin/sh"`, `Args`, `Env=LD_PRELOAD` yields a launcher request with only the name; launcher fuzz test: unknown fields cause a refused request |
| L2 | E | Tool uid opens the launcher socket | T4 connects from the artex netns/filesystem | Pattern exists: root 0700 dir (ADR 0007, C12) | Socket root 0600 in root 0700 dir; no TCP; self-check C13 as tool user | Root-level compromise | Integration test: as uid 30002, `connect` and `ls` of the socket path both fail; C13 degrades status when the directory is made 0755 |
| L3 | E | Runtime socket reachable from artex or a container | misconfigured mount; runtime socket inside the data volume | none for the new runtime; `artex-runner` already mounts `docker.sock` (SANDBOX.md) | Runtime socket only in the launcher; launcher not a child of artex; no socket mounted anywhere else | The existing runner remains rootful | Config lint test over compose files: no `*.sock` volume on `artex` or MCP profiles; start test: container has no socket path |
| L4 | E | Container runs privileged, with caps, host mounts or writable root | profile bug or caller input | `docker.go` uses `ReadonlyRootfs`, `CapDrop ALL`, `no-new-privileges` for workers (C, verified) | Profile built by the launcher from the lock entry only; refuse a lock entry with capabilities other than `[]` or any host mount; assert the inspect result after start (read back and compare) before attaching the pipe | Runtime bug | Test: inspect every started container and compare to the golden profile; test with a lock entry that asks for `NET_RAW`: launcher refuses to start |
| L5 | T | Image substituted: tag moved, digest placeholder, label forged | registry or lock tampering | digests in all Dockerfiles for bases (C: artex-mcp) | Start by digest only; refuse `sha256:000`/`published:false`; label vs lock check; provenance verify | Compromise before the lock was written | Test: placeholder digest refused; moved tag ignored; label mismatch refused; manifest-list digest not in the lock refused |
| L6 | T | Lock/config file edited by a tool-uid process | writable directory | none | `launcher.json` and lock root-owned 0600/0644 in a directory uid 30002 cannot write; launcher re-reads at start only and logs the file hash | root compromise | Test: as uid 30002 write to lock path fails; change at runtime is not picked up |
| L7 | I | Container reads artex secrets | env or file inheritance | `ScrubSecretEnv` (C: `server/env_scrub.go`) for children of artex | Container env is fixed by the launcher; the launcher process has its own environment; no mounts | Secret in the model-approved row | Test: start every profile and `env` inside shows only the fixed set; deny list names from `SecretEnvNames()` are absent in the container env and in the launcher's own environment |
| L8 | I | Cross-task leak through a shared container or state | key by name only | uid 30002 shared (ADR 0006) | One container per `(task, server, connection)`; tmpfs only; remove anonymous volumes | Same host kernel (rootless) | Test: two tasks start the same server; handles differ; files created by one are absent in the other; ghidra project does not persist after kill |
| L9 | S | Caller spoofs another task's network | `task` field forged | `ensureNetwork` label checks for worker networks (C) | Launcher validates the network: internal, labels, members only proxy + container | A bug in the root artex | Test: request with another task's id from a mismatched artex session context is refused at the backend; network with a third member is refused |
| E1 | E | Scope bypass: raw socket, ignoring proxy variable | `browser_run_code_unsafe` or a compromised tool | Internal per-task network (C, workers) | Networked images start only on an internal network whose only peer is the task proxy; `egress-net` never attached; IPv6 off | Exfil via allowed destination | Integration test inside a started playwright/ffuf container: `connect` to a non-proxy IP and to a DNS resolver fail; connection through the proxy to an out-of-scope host is refused and logged |
| E2 | E | Rootless runtime does not isolate networks | ADR 0007 observation about Podman | none | Runtime selection gated on test E1 passing on the chosen runtime | Unknown | Same as E1 on rootless runtime, on a real host |
| E3 | E | nmap scans out of scope (no per-task L3 control) | nmap talks directly | none on `main` | Do not ship nmap until a per-task L3 allowlist exists; or run on an L3-allowlisted network only | Host firewall mistakes | Integration test: `nmap_port_scan` against an out-of-scope address from inside the container is dropped and logged |
| E4 | E | Container escape | kernel/runtime bug | none | Kata for the offensive images; rootless fallback flagged degraded; seccomp default; no privileged | VMM/kernel zero-day | Not testable as such; test the profile (L4) and that Kata is the runtime used (`io.containerd.kata.v2` in inspect) when the mode says Kata |
| W1 | T | Output forged as another tool or server | hostile image writes frames with other ids | the SDK ignores frames with a method as responses; response ids must match (verified `dispatch` comment) | Per-connection client; results labelled with server and tool name | Hostile image can write any result for its own tool | Test: a fake server that answers with an unknown id and with a frame that has a method: result not delivered |
| W2 | T | Hostile target changes tool behaviour | exploit in nmap/Chromium/Ghidra parser | image is non-root, read-only, no caps (C: artex-mcp profile) | VM boundary; short lifetime; one per task; images updated by lock bumps | Tool 0-day | Fault test: kill after `max_seconds` and after OOM leaves no container |
| W3 | T | Instruction injection in tool output | target puts "ignore previous instructions" in a banner or page | ADR 0002 frames and rules (C for planner/worker/compressor messages; **not verified** for raw MCP results) | Label and neutralise marker stem in MCP results; keep them out of `human` origin | Advisory only | Test with a result containing `[[ARTEX_DATA nonce=1 field=x]]`: stem rewritten (see ADR 0002 test names); not live-model |
| R1 | R | Cannot attribute a connection to a task/tool call | no join key | per-task egress log (C) | Launcher `start` record with task, request_id, digest, container address; egress log includes source address | Log tampering by root | Test: start two containers for two tasks; join launcher log and proxy log by address in a script |
| R2 | R | Logs written by or visible to tool uid | writable path | root-only paths (C pattern) | Root 0600 log dir | root compromise | Test as uid 30002: cannot read or write the launcher log path |
| I1 | I | Result or analysed binary leaves through logs | argument logging | `logSafe` only for names (C) | Never log arguments/results; stderr capped and treated as data | none significant | Test: run with a unique marker in arguments; marker absent from all launcher logs |
| I2 | I | Binary left on disk or in a volume | Ghidra `VOLUME` anonymous volume | tmpfs in `images.lock` (C: lock) | Always mount the tmpfs listed; delete anonymous volumes; assert no volumes after kill | Host swap | Test: after `kill`, `volume ls` has no new volume; tmpfs gone |
| D1 | D | Memory/CPU/PID exhaustion | tool or hostile target | `images.lock` limits (C: lock) | Apply limits from lock; start-time self-test before declaring `EnforcesMemoryLimit`; wall-clock kill | Host-level contention | Test: container allocating past `memory` is killed; fork bomb stopped at `pids`; breach kills and logs `limit_kill` |
| D2 | D | Output flood / non-JSON noise | hostile image | SDK 8 MiB line cap and ignores non-JSON lines (C, verified) | Per-stream byte cap and kill | Slow trickle until wall clock | Test: server writes 64 MiB of non-JSON: connection killed, container removed |
| D3 | D | Oversized input | Ghidra 24 MiB | SDK 4 MiB argument cap (C, verified) | Document 3 MiB; add import operation later | none | Test: 5 MiB argument returns the SDK error before write (SDK test exists upstream; add one in ARTEX only for the backend path) |
| D4 | D | Start storm / Kata boot amplification | `start` loop | none | Caps and rate limit; reject when over cap | Host saturation within caps | Test: N+1th start refused; start rate beyond the limit refused |
| D5 | D | Launcher down or runtime down | crash | n/a | artex returns an error, sets health, no local fallback; reaper on restart | availability | Test: launcher stopped; `connectMCP` of a container row returns an error and `newStdioClient` is never called (hook exists: `server/mcp_spawn_test.go:36`) |
| D6 | D | Orphans after artex or launcher crash | kill -9 | label reconciliation pattern in `docker.go` (C) | Lease and reaper keyed by launcher labels | Delay until next sweep | Test: kill artex process; container gone within the lease interval; kill launcher; restart; orphans removed |
| X1 | E | Local fallback | launcher unreachable, sandbox off, backend error | Norma refuses fallback after a backend is chosen (C, verified); `connectStdioMCP` refuses stdio under required sandbox (C) | A container-kind row never reaches the local branch; arch test covers `NewStdioClientWith` | Operator edits the transport to `stdio` (a different, visible choice) | Arch test (extend `session_guard_arch_test.go`); unit test with launcher down and `ARTEX_SANDBOX=off` |
| X2 | E | Update to a malicious image | lock PR | review, digests | Provenance verification on lock accept; keep previous entry on any failure | Same as L5 | Test: lock with unsigned/mismatching attestation refused (when a verifier exists) |
| X3 | S | Fake launcher answers the socket | attacker can create the socket path first | root 0700 dir (C pattern) | artex backend verifies socket owner uid 0 and mode before connecting; refuses otherwise | root compromise | Test: socket owned by uid 30002 refused |

## 8. Test mapping (what proves what, and what is missing)

Existing tests that cover neighbouring controls (verified: file names exist; not re-run):
`server/mcp_spawn_test.go` (spawn hook), `agent/session_guard_arch_test.go` (architecture test that forbids other stdio spawns),
`sandbox/*_test.go` (env, perms, selfcheck, docker cleanup), `sandbox/docker_e2e_test.go`.
**Not run here:** I did not run any test, and no launcher code exists. All required tests above are to be written together with
the launcher. Deterministic ones (L1, L5, L6, X1, X3, W1, D2, D3, D5) need no runtime; the ones that need a real runtime (E1-E4, L4,
L8, I2, D1, D6) need a host; Kata ones (E4) need KVM, which this machine does not have (measured here).

CI cannot give kernel evidence: Norma's own README says the same about its tier ("a green CI run says nothing about kernel
enforcement", verified). Record actual results and limitations next to each required test in the PR that builds it (issue #118
acceptance), and do not publish a figure that was not measured.

## 9. Open decisions of `artex-mcp` and what this model recommends

| Open decision (artex-mcp) | Recommendation | Why |
|---|---|---|
| nmap needs an L3 egress allowlist | **Defer nmap; pilot with ffuf.** Build the per-task L3 egress component later, not by extending the host-wide `egress-guard` | `egress-guard` is not on `main`, is host-wide, IPv4-only, edits the host firewall, and has a gateway bypass; the per-task proxy cannot carry nmap. ffuf uses the proxy path that already exists. nmap with raw `-sS`/`-O` remains out (needs `NET_RAW`, and ADR 0006 puts it in a later separate runner). |
| ghidra input as base64 up to 24 MiB | **First release: accept the SDK's 4 MiB argument cap (about 3 MiB of binary) and say so in the README; later, a bounded one-shot import into tmpfs.** Do not add a host mount or a path parameter. | The 24 MiB figure cannot cross Norma v0.22.0 (`maxArgumentBytes`); lowering the documented limit is honest. The import operation adds API surface and should wait for the first tests of the API grammar. |
| Third-party ghidra base image | **Keep the digest pin for the pilot period; rebuild from the NSA release with a checksum before ghidra leaves `published:false`.** | `network: none` and an unauthenticated REST service on 127.0.0.1 inside the VM limit the impact; but the image is a root-capable, unreviewed Ubuntu 24.04 layer set from a third party that ARTEX already trusts. Owner's call on timing. |
| Chromium hash pinning | **Keep the tripwire; do not call it verification.** Add a second check: compare against Playwright's own browser revision manifest in the pinned `playwright-core`, and record the hash in the lock review. | The values were computed from a build here; an upstream list does not exist (README). Chromium also runs `--no-sandbox` in the container, so the container is its only boundary: keep playwright after ffuf and only under Kata. |
| `browser_run_code_unsafe` / `browser_evaluate` run caller code | **Filter by tool name in the artex backend/tool list (deny by default), enabled per server by operator configuration;** do not rely on the wrapper. | Both give arbitrary Node/JS with raw sockets inside the container; E1 contains the network impact, but the tool is still a way to attack the container itself and the VM. The tool list is operator-controlled data. (Does the SDK let the host hide a server tool? **Not verified**; an allowlist applied where tools are registered is the intended place.) |
| `artex_min` is a placeholder (`0.7.1`) | **Set it to the first ARTEX release that has the launcher; make the launcher refuse a label above its own version.** | A placeholder passes every check and proves nothing. |

## 10. Prioritised required controls (acceptance criteria for building the launcher)

P0: the launcher must not ship without these.

1. **Closed request grammar** (5.1): only `start(server, task, request_id)`, `kill`, `list`, `health`; unknown fields rejected;
   artex backend ignores Command/Args/Env. Test L1.
2. **Operator-owned name -> image map** in a root-owned file; DB rows are never consulted for what runs; a container-kind row with args or env
   is refused at save. Test L1, L6.
3. **Unix socket root 0600 in root 0700; no TCP; self-check C13.** Test L2, X3.
4. **Digest-only start**, refuse placeholder and `published:false`, label vs lock check, provenance verification before a lock is accepted.
   Tests L5, X2.
5. **Fixed profile built by the launcher and verified by inspect after start**: non-root, `cap-drop ALL`, no-new-privileges, read-only root,
   tmpfs only, no mounts, no socket, no anonymous volumes, limits from the lock. Tests L4, I2, D1.
6. **Network invariant**: `none`, or an `internal` network whose only other member is that task's egress proxy; never `egress-net`; no IPv6.
   Test E1 on the chosen runtime (gates the runtime choice E2).
7. **No local fallback in any mode**; architecture test extended to `NewStdioClientWith`; launcher down means refusal. Tests X1, D5.
8. **One container per `(task, server, connection)`**, lifetime and idle caps, kill that removes everything, orphan reaper. Tests L8, D6.
9. **Runtime self-test before declaring `EnforcesMemoryLimit`.** Test D1.

P1: before the second server or before any non-lab use.

10. Per-stream byte cap and kill; stderr cap; per-call wall clock. Tests D2, D4.
11. Audit log with digest, task, request id, address; join with egress log; egress log carries source address. Tests R1, R2, I1.
12. Tool results from container servers are labelled with server and tool, pass the marker neutraliser; decide how raw MCP results are framed
    (ADR 0002 residual). Test W3.
13. Tool-name allow/deny list for `browser_run_code_unsafe` and `browser_evaluate` (default deny).
14. Runtime-kind switch in launcher config; degraded status and banner when running rootless (or refuse, per Q3).
15. Discovery uses a cached tool list per image digest; no VM at artex boot.

P2: later.

16. Ghidra bounded import operation; per-task L3 egress component for nmap; VM or container pooling (never across tasks); rebuild Ghidra
    from a checksummed release; remote hosts (option C conditions kept in ADR 0015).

## 11. Open questions for the owner

1. **Pilot:** ffuf (recommended: uses the existing per-task proxy) or nmap (needs a new L3 component)? ADR 0015 says "nmap or ffuf; the
   first to be built decides".
2. **Extend `artex-runner` or build a new launcher?** The runner is rootful `docker.sock` over TCP with a bearer token; ADR 0015 asks for a
   Unix socket, rootless or Kata. I recommend a new, separate service that does not hold `docker.sock`, and a later decision whether the
   runner's workers move onto it too (epic #117 aims at that).
3. **Without KVM** (this host; any VPS without nested virtualisation): refuse to start container servers, or run rootless with a degraded
   status? I recommend refuse by default, with an explicit `ARTEX_MCP_RUNTIME=rootless-degraded` operator switch.
4. **Which runtime where:** is rootless podman an acceptable second tier at all, given ADR 0007's note that Podman does not isolate
   user-defined networks? If yes, test E1 must pass on it first.
5. **Ghidra:** accept the 3 MiB limit for v1, or fund the bounded import? Rebuild the base from the NSA release now or later?
6. **Do model-proposed MCP rows keep approval-gated ability to name a container server?** I recommend they can only choose a name already in
   the operator's list, never create one.
7. **Provenance trust root:** which key signs the artex-mcp images and where does the launcher get the verifier? Use the existing release
   signers or a separate key?
8. **Tool filtering for `browser_run_code_unsafe`/`browser_evaluate`:** default deny, as recommended?
9. **Per-task or per-run containers for playwright** (state across calls inside one run is useful to the agent; per-task is the recommended lifetime).

## 12. What I could not verify

- Whether the MCP "test" API endpoint and any other on-demand path call `connectMCP` (only `discoverAndCacheMCP`,
  `discoverEmptyMCPsOnStartup` and the helper were read in full).
- Whether the data envelope covers raw MCP tool results in the worker loop (found no reference).
- Whether the egress proxy log records the source address.
- Rootless limit enforcement, Kata, nested virtualisation, boot time, and rootless network isolation: no runtime other than `runc`/`docker`
  binaries exists on this machine, and there is no KVM.
- That `artex-mcp` images are published, signed or have attestations (all digests are placeholders).
- Compatibility of the images with Norma's real handshake (artex-mcp states it was checked in source only).
- The implementation of C12 beyond its description in `docs/tool-isolation.md`.
- Whether `egress-guard/` on `token-opt/*` branches will land on `main`.

## Related

[ADR 0001](adr/0001-webfetch-destination-policy.md), [ADR 0002](adr/0002-data-envelope-and-code-owned-rules.md),
[ADR 0006](adr/0006-agent-tools-run-as-a-separate-user.md), [ADR 0007](adr/0007-signal-bridge-over-private-socket.md),
[ADR 0015](adr/0015-mcp-servers-in-separate-containers.md), [SANDBOX.md](SANDBOX.md), [tool-isolation.md](tool-isolation.md),
[SECURITY.md](../SECURITY.md).
