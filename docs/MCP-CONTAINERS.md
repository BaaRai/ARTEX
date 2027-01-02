# Task-scoped stdio MCP (Docker)

With `ARTEX_SANDBOX=required`, stdio MCP runs in a dedicated container per task
and MCP name. The runner's administrator configuration selects the image,
command, arguments, environment and memory limit. The task/LLM cannot submit
images, commands, mounts or Docker options through the MCP API. HTTP/SSE MCP
continues to use the existing remote transport. Kubernetes is not supported by
this optional runtime; it returns an explicit error without a panel fallback.

## Optional REA example

Build on the Docker engine used by the runner:

```sh
docker build -f Dockerfile.mcp-rea --target rea -t artex-mcp-rea:local .
```

This installs the lockfile-pinned REA 6.8.0 dependency tree with lifecycle scripts
disabled, Node, a full JDK 21 and the checksum-verified JADX MCP
JAR at build time. It includes static APK/JADX analysis and the pinned adb
client shim used with a runner-configured ADB server endpoint (see Android ADB
access in [SANDBOX.md](SANDBOX.md#android-adb-endpoint-worker-and-rea-mcp));
Android emulators and devices themselves, Ghidra and other optional REA
providers are not provisioned by this example. No package installation or
registry access is needed to start it.

Create a runner-administrator file, e.g. `mcp-profiles.json`:

```json
{
  "rea": {
    "image": "artex-mcp-rea:local",
    "command": "/usr/local/bin/rea-task",
    "args": ["mcp"],
    "env": {
      "REA_JADX_HEAP_MIB": "2048"
    },
    "memory_mib": 4096
  }
}
```

Use immutable image digests for production. Install the file outside all task
workspaces, readable only by the administrator/runner. For Compose, add an
override (the absolute host path below is an example):

```yaml
services:
  artex-runner:
    environment:
      ARTEX_MCP_PROFILES_FILE: /etc/artex/mcp-profiles.json
    volumes:
      - /srv/artex/mcp-profiles.json:/etc/artex/mcp-profiles.json:ro
```

Recreate the runner to reload profiles. Missing/invalid files fail runner startup;
unset means this capability is disabled. Images must already exist on its Docker
engine; the runner does not pull arbitrary images on demand.

In the MCP management page register a stdio server named **rea**, enter
`/usr/local/bin/rea-task` as its command and `mcp` as its arguments (the
existing form requires a command), then bind it to the desired agent using
existing MCP visibility settings. The database's
command/args/env are **not used** for sandbox execution: the same-name runner
profile is authoritative. Those fields retain their meaning when the sandbox
is off. Global Refresh cannot discover task-local tools without a task; tools
are discovered on the first task run. Standalone chat without task context
does not start a container. Agent tools cannot create/update these runtime
profiles; an operator registers the server through the management page.

## The built-in browser MCP

ARTEX seeds an MCP server named `browser` (command `playwright-mcp`). It is disabled by default.
With `ARTEX_SANDBOX=required`, ARTEX ships no runner profile for `browser`.
An enabled `browser` row therefore cannot connect. The MCP page and `mcp_status` show this error:

```text
unconfigured: no administrator runtime profile configured on runner: set ARTEX_MCP_PROFILES_FILE, see docs/MCP-CONTAINERS.md
```

Enabling the row is not enough. The worker image has no Playwright MCP and no Chromium. This is intended.

### Supported: the shared browser

Use the shared browser for web browsing in required mode. Follow these steps:

1. Set `ARTEX_SHARED_BROWSER=true` in `.env`.
2. Recreate the panel.
3. On the MCP page, enable the `browser` row.
4. Make the `browser` row visible to the agent that browses.

The panel attaches the shared browser to a worker only when the Target Gate is on for the task.
It also attaches when an explicit egress proxy is configured.
Before a browser tool runs, the panel checks each URL in the tool input against the task scope.
The panel does not check redirect targets or the pages that a click opens.
Only an enforcing egress proxy controls those targets.
See [docs/SANDBOX.md](SANDBOX.md) for the details and the limit on subresource isolation.

With traffic capture on, the panel routes the shared browser through the recording proxy.
If the panel cannot save that route on the `browser` row, the panel log shows an `[mcp] browser proxy sync` error.
The panel does not record the shared browser until a save succeeds.

### A private browser profile

An administrator can build a private browser profile with the recipe in [Other MCP images and files](#other-mcp-images-and-files).
The profile must respect these rules:

- The runner profile is authoritative. The command, arguments and environment of the `browser` row are not used.
- This includes `--proxy-server http://127.0.0.1:8788` and `NODE_EXTRA_CA_CERTS`. The panel adds them while traffic capture is on.
- The MCP container reaches a target only through the egress proxy of the task.
- The runner sets `HTTP_PROXY`, `HTTPS_PROXY`, `http_proxy` and `https_proxy`. It sets no `ALL_PROXY`.
- The root file system is read-only. `/tmp` and `/home/exec` are `noexec` tmpfs of 128 MiB each.
- The container has 256 PIDs, 2 CPUs, the memory limit of the profile and no added capability.
- Each MCP call, `list` included, sends the capture state of the task to the runner.
  The runner records browser traffic from the first call with capture on. An execution request is not necessary.
- While traffic capture is on and `ARTEX_CAPTURE_UPSTREAM` is set on the runner, HTTPS passes through the recording proxy.
  The runner then mounts the capture certificate authority (CA) into the MCP container read-only.
  It sets `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`, `GIT_SSL_CAINFO` and `NODE_EXTRA_CA_CERTS` to that CA.
- For a Playwright MCP profile, the runner also sets `PLAYWRIGHT_MCP_CONFIG`. That file makes Chromium trust only the recording CA.
  A browser of another type must read one of the variables above to trust the CA.
- With capture off, or with `ARTEX_CAPTURE_UPSTREAM` empty, the runner mounts no CA and the proxy does not record.
- Do not turn off certificate validation.

## Other MCP images and files

The `runtime` target of `Dockerfile.mcp-rea` supplies the bridge, exec wrapper,
Node and Python. Derive an administrator-built image from it and install the
chosen stdio server. Images must include `/usr/local/bin/artex-mcp-bridge` and
`/usr/local/bin/artex-exec-wrap`, support uid/gid 10001 and a read-only rootfs,
and must not declare additional `VOLUME`s. Executables should live in the image,
not a writable task directory. Profile environment is explicit (no panel env
inheritance) and follows the runner's existing forbidden-name validation.

Both Bash and MCP see the same task directory at `/workspace`. Use relative
paths or `/workspace/input.apk`, as advertised by the task prompt. MCP arguments
are passed through unchanged. Other tasks, the panel's keys and the
Docker socket are not mounted. Scratch `/tmp` and `/home/exec` are bounded
tmpfs with `noexec`; the REA example keeps larger caches in its task workspace.

Bridge arguments contain base64-encoded profile configuration and call inputs.
Base64 is transport encoding, not encryption: processes in the same MCP container
and trusted host/Docker administrators can read them. This is within the trust
boundary: the configured MCP server already receives those values, and other
tasks and Bash use separate PID namespaces. The current profile environment rejects credential-style names (`*_KEY`,
`*_TOKEN`, `*_PASSWORD`, `*_SECRET`) as well as panel/runner credentials.
Do not use this profile mechanism to supply server secrets.

MCP containers join only the task's internal network and inherit its scoped
egress proxy. Network clients must honor the HTTP(S)/SOCKS proxy environment;
direct egress remains blocked. Containers use Docker's init to reap child processes,
without capabilities or privilege escalation.

## Memory limits and admission

Each MCP has a separate memory limit, a 2-CPU cap, a 256-PID cap and no swap.
By default both standard and heavy tasks use the profile's `memory_mib`.
To give one MCP more room on [heavy tasks](SANDBOX.md#worker-memory-profiles),
add `"heavy_memory_mib": 6144` alongside `"memory_mib": 4096` in its runner
profile. The override must exceed the base limit and be at most 32768 MiB.
Omit it or set it to zero to keep the base limit. The worker and the MCP
have separate limits. Adjust application heap settings separately.

Optionally set `ARTEX_MCP_MEMORY_BUDGET_MIB` on the Docker runner. Empty or
zero disables the budget. With a budget of 8192 MiB, two 4096 MiB sessions
fit together. A 6144 MiB session must wait for both to be removed. Every
individual profile limit must fit the configured budget at startup.

Even with the budget disabled, the runner inspects each new container by
ID before starting it and checks recovered sessions before first reuse.
It verifies ownership, profile, memory and swap limits. If Docker ignored
a limit, the runner removes the new container and tracks failed removals
for cleanup. Admission also fails on redirected inventory requests,
duplicate JSON keys or list and inspect responses larger than 8 MiB.

Idle sessions and stopped containers still count until removed. Calls to
existing sessions can continue at capacity. Waiting for a new session uses the original MCP deadline, including
for tool discovery. A timeout while waiting leaves existing sessions intact.
Pause or delete a task to release its sessions. The runner never evicts an
idle session to make room, so size the budget for all the profiles a task
needs together. Drain excess sessions before lowering the budget.

If a create request is canceled or its reply is truncated, the runner
reserves the requested limit for up to 30 seconds while Docker may still
create the container. During this window a missing container alone cannot
confirm cleanup. Retry the stop if needed. The runner checks ownership
before removing a late container and counts its limit only once.

Run one runner per Docker engine for this check. It bounds the combined
MCP limits even when the panel sends only standard requests. The heavy
override requires a client that sends the heavy profile. Leave headroom
for workers, proxies, other services and the host.

## Sessions, failures and verification

Calls to one task/name are serialized and reuse one stdio session. The runner
recovers container ownership after restart; changed profiles replace that
session on its next use. Pause/delete removes all MCP containers for the task,
including detached children. Failed transport/deadline/oversized responses
reset only that MCP container, preserving Bash and task files; open analysis
state must then be established again. Calls are never automatically replayed.

Resource isolation does not repair unbounded file searches or recursive data
expansion, nor prove that a generic exit 137 was OOM. Global scheduling and
cgroup OOM telemetry remain separate work (see issue #945).

The live fixture test uses temporary workspaces and unique container names:

```sh
docker build -f Dockerfile.mcp-rea --target runtime -t artex-mcp-runtime:test .
docker build -f Dockerfile.egress-proxy -t artex-egress-proxy:local .
ARTEX_MCP_TEST_IMAGE=artex-mcp-runtime:test go test -race ./sandbox -run TestDockerMCPIsolation -count=1 -v
```

It checks state reuse/recovery, task separation, workspace visibility, concurrent
calls, large inputs, proxy denial, resource limits and timeout/crash/OOM/pause/delete
cleanup. It makes no requests to a business target. To verify the optional REA
image, run `ARTEX_REA_TEST_IMAGE=artex-mcp-rea:local go test ./sandbox -run TestDockerREAImage -count=1 -v`;
this inspects a synthetic resource-only APK twice using the bundled JDK/JADX.
