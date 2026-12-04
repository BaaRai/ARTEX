# ADR 0015: MCP servers in separate containers

- **Status:** Accepted in direction by the owner on 2026-12-04 (options B now, C deferred); nothing is built
- **Date:** 2026-12-04
- **Related:** [ADR 0001](0001-webfetch-destination-policy.md) (destination policy), [ADR 0006](0006-agent-tools-run-as-a-separate-user.md)
  (tool uid), [ADR 0007](0007-signal-bridge-over-private-socket.md) (private socket), issues #117 and #118 (secure
  execution, threat model), #98 (image size), #148 to #154 (MCP follow-ups on SDK v0.22.0)

## Context

ARTEX starts every MCP server itself as a child process over stdio (`server/mcpdiscover.go`, `mcp.NewStdioClient`).
The question is whether, in the end, MCP servers should be exposed over HTTPS as separate containers next to `artex`.

What the SDK offers today (Norma v0.22.0, read from the module source and its README, not from memory):

- `mcp` has a **stdio** JSON-RPC client and in-process servers. **There is no HTTP, SSE or Streamable HTTP client.**
  Norma's open and closed issues contain none for it. An HTTP transport is new code, in Norma or in ARTEX.
- A **backend seam exists**: `mcp.NewStdioClientWith(ctx, StdioOptions{Backend: b}, ...)` starts the server through a
  `tool.StdioBackend` whose `StartStdio` returns a `StdioProcess` (separate `Stdin()`/`Stdout()`, `Wait`, idempotent
  `Kill`). The environment sent there is the SDK defaults plus the server's `env` map only, never the host's.
  Under `RequireResourceControl` a local server is refused and a backend must declare `tool.ResourceEnforcer`.
- A local stdio server runs outside any cgroup and as the same user and network namespace as the host process.

What isolation is for: servers that touch the target or carry heavy tooling (Kali tools, Ghidra, radare2, Python) should
not share a process, file system, uid or network namespace with `artex`; and the image should not carry their
dependencies (#98).

## Options

- **A. Keep local stdio for all servers.** Simplest, no new surface; no isolation, no resource limits, heavy
  dependencies stay in the image.
- **B. Stdio through a container backend.** Same MCP protocol and same client, but the server runs as
  `docker run -i --rm --network none IMAGE` (or an equivalent runtime, later a Kata runtime, #117) through a
  `StdioBackend`. Isolation, cgroup limits and a dependency-free `artex` image without a new transport.
- **C. HTTPS (Streamable HTTP) to long-running sidecar containers.** Shared servers, restart independent of
  `artex`, can run on other hosts. Needs a new client, authentication, TLS or a private network, an egress rule and
  its own failure handling (timeouts, retry, cancellation, reconnect). Cancellation notifications added in v0.22.0 are
  stdio only.

## Decision (proposed)

1. **Stdio stays the default** for light, trusted servers (A).
2. **Servers that touch the target or are heavy go through B first**, because it gives most of the isolation of C
   with the client that already exists. Build it as a backend in ARTEX, not as a fork of the SDK.
3. **C only for servers that must be shared or remote.** If built, it is an explicit, per-server opt-in with:
   - an **allowlist of destinations in configuration**; the address never comes from data an agent can influence,
     and it is dialled through the ADR 0001 destination policy, not around it;
   - **authentication** (a per-server bearer token or mTLS) on every request; a server with no credential is refused;
   - **no published ports**: an `internal: true` Docker network that holds only `artex` and the MCP containers;
     the tool uid cannot reach it (same reasoning as ADR 0007 and its private socket, or an egress rule for the
     tool uid);
   - **TLS** only across hosts. Inside one internal network, a token over plain HTTP is accepted; certificates are not
     worth their operating cost there.
   - tool results keep the SDK's markers and the data envelope (ADR 0002); a remote server is untrusted input like any
     other.
4. **No secrets in the container's environment** beyond what the server needs; the scrubbed names of
   `server/env_scrub.go` never reach it.

## Consequences

- B needs a `StdioBackend` implementation (container runtime access: a privileged socket must not be mounted into
  `artex` lightly; prefer a small launcher service, as for the egress proxy) and a threat model first (#118).
- C needs a client (check upstream for the MCP Streamable HTTP revision first), an ADR amendment for the egress rule,
  and tests for auth refusal, redirect refusal and timeouts.
- The existing "Not measured: a real remote backend" in the SDK audit stays true until B is run for real.

## Owner decisions (2026-12-04)

1. **Kata is wanted** (#117). Option B is therefore the main path, and the runtime must be able to be a Kata runtime.
2. **Pilot:** one offensive server chosen as recommended (nmap or ffuf; the first to be built decides).
3. **`artex` never talks to a container runtime directly.** A separate **launcher service** does, because a runtime
   socket in `artex` is root on the host for anything that steers a tool call. The launcher:
   - takes only a **server name from configuration**, never an image, argument, mount or flag from a caller;
   - runs **images pinned by digest**, never privileged, no host mounts, read-only root file system, non-root user,
     `--network none` or an `internal` network, memory, CPU and PID limits;
   - is reached over a **Unix socket** mode 0600 in a root 0700 directory (as in ADR 0007), so the tool uid cannot
     open it, and has no TCP listener;
   - uses a **rootless** runtime or a Kata runtime (containerd), so a container escape does not give root on the host;
   - hands back the container's stdin and stdout to a `tool.StdioBackend` in `artex`, which declares
     `ResourceEnforcer` so `RequireResourceControl` accepts it.
4. **Remote hosts: not now ("maybe someday").** Option C stays deferred; this ADR keeps its conditions so a later
   decision starts from them.

## Next steps (not started)

- A threat model for the launcher (#118) before code.
- The launcher and the `StdioBackend`, with tests for: a caller cannot choose an image or argument, the tool uid cannot
  open the socket, a limit breach kills the container, a failed start never falls back to a local process.
- One pilot server and a measurement against the local stdio path (start-up time, memory).
