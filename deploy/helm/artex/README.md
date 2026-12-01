# ARTEX Helm chart

Deploys ARTEX on Kubernetes: the panel (web UI, API, agent engine), PostgreSQL, and
`artex-runner` with the **Kubernetes sandbox backend**. Every agent command runs in
a per-task worker pod behind a per-task egress-proxy pod. The runner creates them
through the Kubernetes API. No Docker socket is mounted anywhere.

## Requirements

- Kubernetes 1.25 or later.
- **A CNI that enforces NetworkPolicy**, such as k3s/k3d (embedded kube-router),
  Calico, Cilium or Antrea. Task isolation depends on it:
  without enforcement a worker can reach the panel, the database and the internet
  directly. The runner refuses to run a command until it has observed the per-task
  policies in effect (see [Network readiness](#network-readiness)).
- A StorageClass for the data volume. See [Storage](#storage).
- A runner image that includes the Kubernetes backend: ARTEX after 0.7.1, or the
  images built from this repository.

## Quick start

```sh
helm install artex deploy/helm/artex -n artex --create-namespace \
  --set-file secrets.anthropicApiKey=./anthropic.key

kubectl -n artex port-forward svc/artex-panel 8787:8787
kubectl -n artex logs deploy/artex-panel -c artex | grep "Setup token"   # first start only
```

Open http://127.0.0.1:8787/setup and set the admin password with the setup token.

To try it on a local k3d cluster with images built from this checkout, run
`scripts/k3d-e2e.sh`. It creates the cluster, builds and imports the four images,
installs the chart, runs `helm test` and the live sandbox test suite, and deletes
the cluster afterwards (`KEEP=1` keeps it).

## What gets deployed

| Object | Purpose |
|---|---|
| `Deployment/<release>-panel` | ARTEX panel. Starts as root and drops every agent process to uid/gid 10001 itself. Its startup self-test refuses to run if that isolation fails. Capabilities: `CHOWN DAC_OVERRIDE FOWNER SETUID SETGID KILL` only, `allowPrivilegeEscalation: false`, no service-account token. |
| `Deployment/<release>-runner` | `artex-runner` with `ARTEX_RUNNER_BACKEND=kubernetes`. Root only for `CAP_CHOWN` (per-task directories are handed to uid 10001), read-only root filesystem. |
| `Role/<release>-runner` | Namespace-scoped: pods (get/list/create/delete), pods/exec, services, and networkpolicies. No secrets, no cluster-wide access. |
| `ServiceAccount/<release>-task` | Identity of task pods. Its token is never mounted. |
| `StatefulSet/<release>-postgres` | Bundled PostgreSQL 16 with SCRAM auth (`postgres.enabled=false` for an external database). |
| `NetworkPolicy` × 4 | Default-deny for every runner-managed pod. Only the panel may reach the runner and PostgreSQL. Panel ingress on 8787. |
| `Secret/<release>-secrets` | Runner token and database password (generated once and kept across upgrades), plus LLM keys. |
| PVCs | `data` (shared: panel, runner, task pods) and `keys` (panel only). Both have `helm.sh/resource-policy: keep`. |

### Per task (created by the runner)

| Object | Spec |
|---|---|
| `NetworkPolicy/artex-w-<hash>` | Worker: no ingress. Egress only to its own proxy on 3128/1080. |
| `NetworkPolicy/artex-p-<hash>` | Proxy: ingress only from its own worker. Egress to cluster DNS, `0.0.0.0/0` minus RFC1918, CGNAT, loopback, link-local, metadata and multicast (`sandbox.proxyDeniedCIDRs`), plus the task's scope CIDRs. |
| `Service/artex-p-<hash>` | Stable ClusterIP for the proxy. The worker uses the IP, never DNS. |
| `Pod/artex-p-<hash>` | `artex-egress-proxy`: the task's domain/CIDR allowlist, with an audit log at `egress-audit/<task>/egress.jsonl` on the data volume. |
| `Pod/artex-w-<hash>` | `artex-worker`: uid/gid 10001, `runAsNonRoot`, read-only root filesystem, all capabilities dropped, no privilege escalation, `seccomp: RuntimeDefault`, no service-account token, no service links, `dnsPolicy: None`. Mounts only `tasks/<task>` at `/workspace` plus in-memory `/tmp` and `$HOME`. Limits: 2 CPU, 2Gi memory, 1Gi ephemeral storage (configurable). |

Policies are created **before** pods and deleted **after** them. `<hash>` is the
first 16 hex characters of the SHA-256 of the task ID: task IDs may contain
characters Kubernetes names reject. The real ID is in the `artex.task` annotation.

Commands run through `pods/exec` as
`env -i -C <workdir> <base env> <request env> artex-exec-wrap <timeout> -- <argv>`.
That gives each command a clean environment, its own process group, and a
SIGTERM → 5 s → SIGKILL timeout. Kill scans `/proc` for uid 10001. If that scan
fails, the worker pod is deleted and the workspace survives.

## Storage

The data volume is shared. The panel mounts all of it, the runner mounts `tasks/`
and `egress-audit/`, and task pods mount their own sub-directories.

- `persistence.data.accessMode: ReadWriteOnce` (default) works with any block or
  local-path storage. The panel is scheduled on the runner's node, and the runner
  pins every task pod to that node (`nodeAffinity` on `metadata.name`). Use it for
  single-node clusters and k3d.
- `ReadWriteMany` (NFS, CephFS, Longhorn RWX, EFS, Azure Files, ...) lets task pods
  schedule anywhere.

`ReadWriteOncePod` is rejected: several pods must mount the volume.

## Configuration

| Value | Default | |
|---|---|---|
| `images.*.repository` / `tag` | `ghcr.io/baarai/artex*` / appVersion | Four images: `artex`, `runner`, `worker`, `egressProxy`. |
| `images.pullPolicy` | `IfNotPresent` | `Never` for side-loaded images. The PostgreSQL image has its own `postgres.pullPolicy`. |
| `secrets.existingSecret` | `""` | Use your own Secret with keys `ARTEX_RUNNER_TOKEN`, `POSTGRES_PASSWORD`, and optionally `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `ARTEX_SECRET_KEY`. |
| `secrets.anthropicApiKey` / `openaiApiKey` | `""` | Prefer `--set-file` or `existingSecret` over putting keys on the command line. |
| `panel.env` | `{}` | Plain settings (`ARTEX_LLM_MODEL`, ...). The schema rejects names ending in `_KEY`, `_TOKEN`, `_PASSWORD` or `_SECRET`. |
| `sandbox.mode` | `required` | `off` runs agents inside the panel container. Not recommended. See [Sandbox off mode](#sandbox-off-mode). |
| `sandbox.offModeEgress.enabled` | `true` | `mode=off` only: limit the panel's egress to the approved scope of live tasks. `false` is **unsafe**: agent commands can reach any address the pod can. |
| `sandbox.offModeEgress.extraHosts` / `extraCIDRs` | `[]` | Always-allowed destinations in off mode: webhooks, HTTP MCP servers, a custom LLM gateway, an IP-literal LLM endpoint. |
| `sandbox.offModeEgress.postgresCIDRs` | `[]` | Required in off mode with `postgres.enabled=false`. |
| `sandbox.offModeEgress.refresh` / `retention` | `1m` / `1h` | Re-resolve interval, and how long an address stays allowed after a host last resolved to it. |
| `sandbox.runtimeClassName` | `""` | Run task pods under gVisor or Kata for kernel isolation. |
| `sandbox.worker.cpuLimit` / `memoryLimit` | `2` / `2Gi` | |
| `sandbox.podReadyTimeout` | `2m` | Image pull, scheduling and policy programming must finish within it. |
| `sandbox.proxyDeniedCIDRs` | built-in | IPv4 only (it sits inside the `0.0.0.0/0` ipBlock). |
| `sandbox.dns.namespace` / `podLabels` | `kube-system` / `k8s-app: kube-dns` | Cluster DNS the proxy may query. |
| `persistence.data.accessMode` | `ReadWriteOnce` | See [Storage](#storage). |
| `postgres.enabled` | `true` | `false` plus `postgres.external.*` for a managed database. |
| `networkPolicy.enabled` | `true` | Turning it off removes the sandbox's network isolation. |
| `networkPolicy.panelIngressFrom` | `[]` (any) | NetworkPolicy peers allowed to reach the UI, for example your ingress controller. |
| `ingress.*` | disabled | |

`values.schema.json` validates the values. Invalid modes, pull policies, access
modes, replica counts above 1, and IPv6 deny ranges fail at install time.

## Sandbox off mode

With `sandbox.mode=off` there is no runner and no task pod: agent commands run
inside the panel pod, dropped to uid 10001, with the tools of the panel image
(`nmap`, `dig`, `nc`, ...). Without a restriction the panel's egress is open:
other namespaces, the nodes, the Kubernetes API and anything on the internet.

`sandbox.offModeEgress.enabled=true` (the default) limits it:

| Object | Purpose |
|---|---|
| `NetworkPolicy/<release>-panel-egress-base` | Selects the panel with `policyTypes: [Egress]`: only cluster DNS, the bundled PostgreSQL (or `postgresCIDRs`) and the controller. Everything else is denied. |
| `Deployment/<release>-panel-egress` | The runner image with `ARTEX_RUNNER_BACKEND=panel-egress`. Non-root, no capabilities, read-only root filesystem, no volumes. |
| `Role/<release>-panel-egress` | `create` on networkpolicies, `get`/`update` on the one scope policy. Nothing else. |
| `NetworkPolicy/<release>-panel-egress` | Only the panel may call the controller. |
| `NetworkPolicy/<release>-panel-egress-scope` | Written by the controller, not by Helm: the panel's allowed destinations as `ipBlock`s, all ports and protocols. |

The panel computes the union of the operator-approved scope of every task that is
not finished (`created`, `running`, `paused`) with the same code the per-task
egress proxy uses (approved scope domains and CIDRs, frozen company grants,
operator allow rules; agent-added and auto-discovered rows never count). It adds
the discovered hostnames under the approved domains and the LLM endpoints (from
`ANTHROPIC_API_KEY`/`OPENAI_API_KEY`, `ARTEX_LLM_BASE_URL`, `ARTEX_LLM_PROXY` and
the saved LLM profiles), and pushes the list to the controller with the runner
token (`PUT /v1/panel-egress`): before every planner and worker turn when it
changed, and every 30 s. The panel itself holds no Kubernetes credentials.

The controller resolves the hosts every `refresh`, keeps every address a host
resolved to within `retention` (DNS rotation), and writes the scope policy:
approved CIDRs as they are, resolved addresses as `/32`. Resolved addresses in
the denied ranges (`sandbox.proxyDeniedCIDRs`: RFC1918, CGNAT, loopback,
link-local, metadata, multicast) and IPv6 answers are dropped unless an approved
CIDR covers them, as in the per-task proxy policy. A revoked scope or a finished
task leaves the policy on the next push. A failed lookup keeps the last known
addresses until they expire.

It fails closed. Before the first push, and whenever the controller is down, the
last policy it wrote stays in place and nothing new is allowed. Deleting the scope
policy leaves only the base policy. The panel reports the state in its log
(`off-mode panel egress enforced`) and, to a signed-in session, in
`GET /api/health` as `sandbox_egress` (`state`: `pending`, `enforced` or `error`).

Limits, compared with `sandbox.mode=required`:

- **Union, not per task.** Every task's agent can reach the scope of every other
  live task.
- **IP based.** An allowed CDN or shared-hosting address also serves out-of-scope
  sites. A hostname discovered during a task becomes reachable on the next push
  only once it is stored as an asset (up to 30 s, or the next turn); until then,
  only the approved domain itself and the hosts already known are reachable.
  Hostnames under an approved domain that were never recorded are not reachable
  at all (the proxy in required mode allows any of them).
- **DNS is open.** The panel can resolve any name through cluster DNS, so data
  can still leave through DNS queries.
- **IPv6** destinations are reachable only through an approved IPv6 CIDR.
- **No raw sockets.** Agents run as uid 10001 without `NET_RAW`: `nmap -sT` works,
  `nmap -sS`/`-sU`/OS detection do not.
- **Removal lag.** A revoked scope stops being allowed on the next push (at most
  30 s) plus the CNI's update time. Established connections may survive, depending
  on the CNI.
- **Stale if the controller is down.** Revocations are not applied until it is
  back.
- The scope policy outlives `helm uninstall`; delete it with
  `kubectl delete networkpolicy -l artex.managed_by=artex-panel-egress`.

## Network readiness

A pod becomes Ready before the CNI has programmed NetworkPolicy for its new IP.
On k3s this takes a few seconds. After it creates or replaces a task's pods, the
runner probes two paths before it runs a command:

- worker → proxy (TCP to the proxy ClusterIP);
- proxy → cluster DNS (`getent hosts kubernetes.default.svc`).

If either path stays closed for `sandbox.podReadyTimeout`, the exec fails with
`network path ... not open (network policy not applied? ...)`. That usually means
the CNI does not enforce NetworkPolicy the way the chart expects, or the DNS pods
do not match `sandbox.dns.*`.

## Troubleshooting

- **`agent isolation self-test failed: Bash can create files in /app/data`**
  (issue #620). The volume root was created world-writable, as local-path and many
  other provisioners do. The chart's `volume-permissions` init container resets
  `/app/data` to `root:root 0755` and `/app/keys` to `0700` before the panel starts.
  The panel itself must run as root with the capabilities above. With
  `runAsNonRoot`, or with `fsGroup` set on the panel, the self-test fails by design.
- **Runner health returns 409.** The runner cannot list pods. Check the Role
  binding and `kubectl -n <ns> logs deploy/<release>-runner`.
- **Task pods stay Pending.** With `ReadWriteOnce`, the node the runner runs on
  needs capacity for the task pods.

## Limitations

- One panel and one runner (single-writer data, in-memory task state in the
  runner, which re-adopts existing task pods by label after a restart).
- There is no per-pod PID limit in the pod API. Set `--pod-max-pids` on the kubelet
  to bound fork bombs, as the Docker backend's `PidsLimit` does.
- The opt-in DNS egress guard (`docker-compose.egress.yml`) has no Kubernetes
  equivalent. Agent egress is governed by the per-task proxies and their
  NetworkPolicies, or in `sandbox.mode=off` by the panel egress policies.
