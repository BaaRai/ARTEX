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

The data volume is shared. The panel mounts all of it, the runner mounts `tasks/`,
`egress-audit/` and `runner-state/` (its scaling history), and task pods mount
their own sub-directories of `tasks/` and `egress-audit/` only.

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
| `sandbox.mode` | `required` | `off` runs agents inside the panel container. Not recommended. |
| `sandbox.runtimeClassName` | `""` | Run task pods under gVisor or Kata for kernel isolation. |
| `sandbox.worker.cpuLimit` / `memoryLimit` | `2` / `2Gi` | |
| `sandbox.worker.cpuRequest` / `memoryRequest` | `100m` / `128Mi` | What the scheduler reserves per worker pod. Must not exceed the limits. See [Scaling](#scaling). |
| `sandbox.scaling.idleTimeout` | `15m` | A task with no command for this long is scaled to zero. `0` never scales down. |
| `sandbox.scaling.maxActive` | `10` | Tasks that may have pods at the same time. `0` removes the cap. |
| `sandbox.scaling.queueTimeout` | `""` (= `podReadyTimeout`) | How long a command waits for a free slot when every active task is busy. |
| `sandbox.podReadyTimeout` | `2m` | Scheduling, image pull and policy programming must finish within it. With a cluster autoscaler it must also cover adding a node: see [Cluster autoscaler](#cluster-autoscaler). |
| `sandbox.nodeSelector` / `tolerations` / `priorityClassName` | none | Placement of task pods (worker and proxy), for example on a dedicated, tainted node pool. |
| `panel` / `runner` / `postgres` `.podAnnotations` | `{}` | Extra pod annotations (values are always quoted). |
| `postgres.nodeSelector` / `tolerations` | none | Placement of the bundled database. |
| `sandbox.proxyDeniedCIDRs` | built-in | IPv4 only (it sits inside the `0.0.0.0/0` ipBlock). |
| `sandbox.dns.namespace` / `podLabels` | `kube-system` / `k8s-app: kube-dns` | Cluster DNS the proxy may query. |
| `persistence.data.accessMode` | `ReadWriteOnce` | See [Storage](#storage). |
| `postgres.enabled` | `true` | `false` plus `postgres.external.*` for a managed database. |
| `networkPolicy.enabled` | `true` | Turning it off removes the sandbox's network isolation. |
| `networkPolicy.panelIngressFrom` | `[]` (any) | NetworkPolicy peers allowed to reach the UI, for example your ingress controller. |
| `ingress.*` | disabled | |

`values.schema.json` validates the values. Invalid modes, pull policies, access
modes, replica counts above 1, IPv6 deny ranges, malformed durations and resource
quantities, and unknown `sandbox.scaling` keys fail at install time.

## Scaling

The runner scales each task's pods itself. Nothing here uses an HPA.

- **Scale to zero.** A task whose last command ended more than
  `sandbox.scaling.idleTimeout` ago, and that has no command running, loses its
  worker and proxy pods. Its proxy Service (so the proxy address stays the same),
  its NetworkPolicies and its workspace on the data volume are kept. The next
  command creates the pods again and waits for the same readiness and
  [network checks](#network-readiness) as a first start, so it takes a cold start
  (seconds) longer. Files outside `/workspace` (`/tmp`, `$HOME`) and background
  processes do not survive.
- **Capacity cap.** At most `sandbox.scaling.maxActive` tasks have pods. When a
  task needs pods at the cap, the runner scales the least recently used task
  that is not running a command to zero and gives its slot away. When every
  active task is running a command, the new command waits in arrival order for
  up to `sandbox.scaling.queueTimeout`, then fails with
  `sandbox at capacity: N of N sandbox slots are in use ...` (HTTP 429 from the
  runner). The agent sees that as a failed command it can retry. The task is not
  paused, because the runner is healthy.
- **Resource requests.** `sandbox.worker.cpuRequest` and `memoryRequest` are what
  each worker pod reserves on a node. With a `ReadWriteMany` data volume, task
  pods schedule on any node, so a cluster autoscaler adds nodes when the
  requests of pending worker pods do not fit; size the requests to what a task
  really uses and size `maxActive` to the node pool's limit. With
  `ReadWriteOnce` (the default) every task pod is pinned to the runner's node:
  new nodes cannot take task pods, node autoscaling does not help, and
  `maxActive` multiplied by the requests has to fit on that one node. See
  [Cluster autoscaler](#cluster-autoscaler).
- **Failed starts and deletes.** A start that fails after creating pods (image
  pull error, pods never ready, network never ready) deletes them and frees its
  slot at once, recorded as `scale_up_failed`. A pod that is still unschedulable
  at `sandbox.podReadyTimeout` is the exception: the command fails with HTTP 429,
  and the pods keep their slot so the next command waits on them instead of
  starting over (see [Cluster autoscaler](#cluster-autoscaler)). A deleted task
  holds its slot until its pods are gone, so the cap is never exceeded while they
  terminate.
- **Runner restart.** Live scaling state is rebuilt from the cluster: after a
  restart the runner adopts existing pods and the Services of scaled-to-zero
  tasks, and every adopted task's idle timer starts again from the restart. The
  scale history, totals and cold-start samples are kept in
  `runner-state/scaling.json` on the data volume (`ARTEX_KUBE_STATE_DIR`,
  mounted at `/app/data/runner-state`) and survive the restart.
- **Visibility.** `GET /v1/tasks` on the runner and the panel's
  **System > Sandbox** page show, per task, the state (`active`, `starting`,
  `queued`, `scaled_to_zero`), commands in flight and the time it will be scaled
  down, plus the capacity in use, the last 100 scale events with their reason
  (`first_exec`, `resume`, `recreate`, `idle`, `evicted`, `deleted`) including
  failed scale-ups and their error, totals, and the cold start time (last, p50,
  p95). Each task also has a `health`
  (`healthy`, `degraded`, `starting`, `queued`, `scaled_to_zero`), and
  `summary` counts them: "N of M healthy" is `summary.healthy` of
  `summary.expected`, so tasks scaled to zero count as neither. The scope of a
  task scaled to zero is the one last applied to its proxy NetworkPolicy
  (`scope_source: last_applied`; `live` while its proxy runs; `scope_known`
  is false when neither is available).

The runner itself is not horizontally scalable and the chart ships no
HorizontalPodAutoscaler for it: it is the single writer of task pods and keeps
their state in memory, so `runner.replicas` above 1 is rejected. It is a small
control-plane process that only makes API calls; the load is in the task pods.

## Cluster autoscaler

Verified with the official cluster-autoscaler (v1.36.2, `clusterapi` provider)
on a Cluster API cluster with kubeadm nodes, Calico and an NFS (`ReadWriteMany`)
data volume: `scripts/capd-autoscaler-e2e.sh` reproduces it locally with the
Docker infrastructure provider.

**What happens.** A task's first command creates its worker and proxy pods.
When no node has room for their requests they stay `Pending`
(`Unschedulable`), the autoscaler adds nodes, the pods start there, and the
command runs; worker and proxy may land on different nodes, and the
NetworkPolicies hold across nodes. When the task has been idle for
`sandbox.scaling.idleTimeout` its pods are deleted and the autoscaler removes
the empty nodes. Task pods are bare pods (no controller), so the autoscaler
never evicts them: a node with an active task stays until the task is scaled
to zero, and a running command is never cut by a scale-down.

**Timings measured locally** (nodes are containers, so a cloud provider is
slower to boot but similar otherwise): from the pods being created to the
command running, 112-117 s with a scale-up of an existing pool (about 70 s for
the autoscaler to decide and the node to become Ready, 45 s for image pull,
volume mount and network policy on the new node), 139-166 s with a pool that
scaled from zero, against 3-4 s on a node with room. After the last task
went idle, nodes were removed 1.5 min later (with
`--unremovable-node-recheck-timeout=1m`) or 5 min later (its default, 5m: the
autoscaler does not look at a node again for that long after a task pod made
it unremovable).

Recommended settings:

| Setting | Value | Why |
|---|---|---|
| `persistence.data.accessMode` | `ReadWriteMany` | With `ReadWriteOnce` every task pod is pinned to the runner's node (see below). |
| `sandbox.podReadyTimeout` | node provisioning time + image pull, with margin: `5m` locally, `5m`-`10m` on most clouds | The first command waits for the new node. With the default `2m`, 6 of 8 commands in a burst failed during a scale-up. |
| `sandbox.worker.cpuRequest` / `memoryRequest` | what a task really uses | The autoscaler sizes nodes from requests, not limits. |
| `sandbox.scaling.maxActive` | about pool max nodes × tasks per node | Above that, pods wait for nodes the pool cannot add. |
| `sandbox.scaling.idleTimeout` | `15m` (default) or shorter | Nodes can only drain after their tasks scale to zero. |
| `sandbox.nodeSelector` / `tolerations` | a dedicated, tainted pool | Keeps task pods off the nodes that run the panel, runner and database, and lets that pool scale to zero. |
| `panel`/`runner`/`postgres` `.podAnnotations` | `cluster-autoscaler.kubernetes.io/safe-to-evict: "false"` | Single replicas: moving the panel interrupts running agents, moving the runner cuts the command streams. Or run them on a pool the autoscaler does not scale. |
| autoscaler `--scale-down-unneeded-time` / `--unremovable-node-recheck-timeout` | e.g. `5m` / `1m` | How soon an emptied node goes. |

A pod still `Unschedulable` when `sandbox.podReadyTimeout` expires fails the
command with HTTP 429, `sandbox at capacity: pod ... found no node with room
for it within ...` (the scheduler's reason follows), like a full capacity
queue: the panel reports a failed command and does not pause the task. The
pods are kept with their capacity slot, and the next command for the task
waits for them instead of starting over; without one they are removed after
`sandbox.scaling.idleTimeout` like the pods of any idle task.

A dedicated pool that scales from zero needs the autoscaler to know what a
node of it will look like. With Cluster API, annotate the MachineDeployment
(values for a 2 CPU / 4 GiB node):

```yaml
cluster.x-k8s.io/cluster-api-autoscaler-node-group-min-size: "0"
cluster.x-k8s.io/cluster-api-autoscaler-node-group-max-size: "3"
capacity.cluster-autoscaler.kubernetes.io/cpu: "2"
capacity.cluster-autoscaler.kubernetes.io/memory: "4042Mi"
capacity.cluster-autoscaler.kubernetes.io/ephemeral-disk: "100Gi"   # workers request 1Gi
capacity.cluster-autoscaler.kubernetes.io/labels: "node.cluster.x-k8s.io/pool=sandbox"
capacity.cluster-autoscaler.kubernetes.io/taints: "artex.io/sandbox=true:NoSchedule"
```

and install with:

```yaml
sandbox:
  nodeSelector:
    node.cluster.x-k8s.io/pool: sandbox
  tolerations:
    - {key: artex.io/sandbox, operator: Equal, value: "true", effect: NoSchedule}
```

The autoscaler's service account must be able to read the infrastructure
machine templates (`dockermachinetemplates`, `awsmachinetemplates`, ...): the
cluster-autoscaler Helm chart 9.61.0 does not grant it, and without it the
`clusterapi` provider never finishes its cache sync and never scales up.

**ReadWriteOnce.** Task pods are pinned to the runner's node with a
`metadata.name` node affinity, which no new node can satisfy. The autoscaler
correctly does not scale up for them (`NotTriggerScaleUp`, "predicate
NodeAffinity didn't pass ... No expansion options"); they wait for room on
that one node and fail with the 429 above at `sandbox.podReadyTimeout`. Use
`ReadWriteMany` storage on autoscaled clusters.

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
  needs capacity for the task pods. Lower `sandbox.scaling.maxActive` or the
  worker requests, or move to a `ReadWriteMany` volume.
- **`sandbox at capacity: pod ... found no node with room for it`.** No node
  had room for a task pod within `sandbox.podReadyTimeout`. With a cluster
  autoscaler, raise the timeout above the node provisioning time; see
  [Cluster autoscaler](#cluster-autoscaler).
- **`sandbox at capacity`.** Every slot stayed busy for the whole queue timeout.
  Raise `sandbox.scaling.maxActive` if the nodes have room, or
  `sandbox.scaling.queueTimeout` if waiting longer is acceptable.

## Limitations

- One panel and one runner (single-writer data, in-memory task and scaling state
  in the runner, which re-adopts existing task pods by label after a restart).
  No HPA for either; see [Scaling](#scaling).
- There is no per-pod PID limit in the pod API. Set `--pod-max-pids` on the kubelet
  to bound fork bombs, as the Docker backend's `PidsLimit` does.
- The opt-in DNS egress guard (`docker-compose.egress.yml`) has no Kubernetes
  equivalent. Agent egress is governed by the per-task proxies and their
  NetworkPolicies.
