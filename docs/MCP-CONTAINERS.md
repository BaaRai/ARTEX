# Task-scoped stdio MCP (Docker and Kubernetes)

With `ARTEX_SANDBOX=required`, stdio MCP runs in a dedicated container per task
and MCP name (a pod on the [Kubernetes backend](#kubernetes)). The runner's
administrator configuration selects the image, command, arguments, environment
and memory limit. The task/LLM cannot submit images, commands, mounts or Docker
options through the MCP API. HTTP/SSE MCP continues to use the existing remote
transport.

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
Each profile has an independent memory limit and a fixed 2-CPU/256-PID cap;
swap is disabled for it. This is not host-wide resource reservation: operators
must budget the sum of active tasks/profiles and leave JVM native-memory headroom.
MCP containers use their per-profile `memory_mib` independently of the
[Docker worker memory limit](SANDBOX.md#worker-memory-limits).

## Kubernetes

The Kubernetes backend reads the same profiles file. With the Helm chart, set
them as `sandbox.mcpProfiles` (same fields); the chart gives them to the runner
in a ConfigMap and its admission policies admit MCP pods of exactly these
profiles, so a profile change needs `helm upgrade`, which restarts the runner.
The chart refuses every profile the runner would refuse at start, and also an
arg or env value over 2048 characters.
Each MCP server a task uses runs in a pod of its own:

- the worker's pod and container security (uid 10001, no capabilities, read-only
  root filesystem, RuntimeDefault seccomp, no service account token), the
  task's `/workspace`, `/tmp` and `/home/exec` as 128 MiB memory volumes, 2 CPUs
  and `memory_mib`, and the RuntimeClass and node pinning of the task pods;
- a NetworkPolicy that lets it reach only the task's egress proxy, on 3128 and
  1080, and nothing reach it; the proxy's policy admits it. As the worker, it
  resolves no names and reaches the proxy by its Service address. Before the
  bridge starts the MCP server, the runner proves from the pod that the proxy
  is reachable and that neither the API server nor a public address is.

While a task's traffic is captured (`panel.recordingProxy.enabled` in the
chart), its MCP pods get the capture CA read-only at `/etc/artex-capture` with
the variables that name it, and a Playwright MCP server the CA pin of its
browser, as on Docker. Turning capture on or off, or a new CA, starts a new pod
and session on the server's next call.

The image also needs `bash` and coreutils for those probes (the `runtime`
target of `Dockerfile.mcp-rea` has them), and the nodes must pull it without a
pull secret. Pre-pull it: the first call waits while the pod starts. The
runner runs only the bridge and its probes in that pod; `bash` stays its first
process, reaps orphaned children and passes SIGTERM on to the bridge. Pause
and delete cancel a setup, start or call under way. The pod is never restarted
in place: if it ended between two calls, the next `call` is not sent and
reports the reset, and the session after it is new. A call carries at most
900 KiB, on the bridge's stdin: the image needs the `artex-mcp-bridge` of this
version, since an older one takes calls only as arguments. The chart refuses profiles whose commands
would not fit in its admission policy (about 67 KB of profile JSON in all).

Unlike Docker, there is no per-pod limit of 256 processes (only the kubelet's
`podPidsLimit` of the node), `/tmp` and `/home/exec` are not `noexec`, and the
kubelet sets `KUBERNETES_SERVICE_HOST` and `KUBERNETES_SERVICE_PORT` in the
server's environment (the API server stays unreachable). The profile, its
environment included, is in the pod spec and in the cluster-scoped admission
policy, readable by whoever may read pods in the namespace or admission
policies. Tool names and call inputs are not in the exec URL, which API server
audit logs can record. There is no ADB endpoint on this backend.

## Sessions, failures and verification

Calls to one task/name are serialized and reuse one stdio session. The runner
recovers container ownership after restart; changed profiles replace that
session on its next use. On Kubernetes, the first call after a runner restart
replaces the pod: a new session. Pause/delete removes all MCP containers for the task,
including detached children. Failed transport/deadline/oversized responses
reset only that MCP container, preserving Bash and task files (a deadline that
passes while the task itself is being set up removes what was set up); open analysis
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
