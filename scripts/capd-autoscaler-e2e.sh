#!/usr/bin/env bash
# End-to-end test of the Kubernetes sandbox under a real cluster-autoscaler.
#
# Builds a Cluster API management cluster (kind + the Docker infrastructure
# provider, CAPD), a workload cluster with real kubeadm nodes (containers),
# Calico (NetworkPolicy), an in-cluster NFS server with csi-driver-nfs
# (ReadWriteMany), and the official cluster-autoscaler (clusterapi provider)
# scaling two MachineDeployments:
#   <cluster>-md-0     base pool, 1..4 nodes: panel, runner, PostgreSQL
#   <cluster>-sandbox  task pool, 0..3 nodes, tainted: task pods only
# Images are built from this checkout and served to every node (also nodes the
# autoscaler adds later) by a registry container on the kind network.
#
# Then it checks, with timings in $WORKDIR/results.txt:
#   1. helm test and TestKubeSandboxE2E on Calico (network isolation);
#   2. scale-up: a burst of tasks makes the task pool grow from zero, every
#      command runs on the new nodes (workspace on RWX, egress via the proxy,
#      direct egress blocked);
#   3. scale-down: idle tasks scale to zero and the pool goes back to zero
#      nodes; a task resumes (pool from zero again) with its workspace;
#   4. ReadWriteOnce: task pods pinned to the runner's node; the autoscaler
#      does not scale up and the commands fail with HTTP 429.
#
#   scripts/capd-autoscaler-e2e.sh               run everything, then delete it all
#   KEEP=1 scripts/capd-autoscaler-e2e.sh        leave the clusters and registry running
#   SKIP_BUILD=1 ...                             reuse images already in the registry
#   CLEANUP_ONLY=1 ...                           delete what an earlier KEEP=1 run left
#
# Requires: docker, kind, kubectl, helm, go, curl, jq, sha256sum. clusterctl is
# downloaded (pinned, checksum verified) into $WORKDIR/bin. No LLM key is used.
# Nodes are containers that see the whole host: kubelet system-reserved
# limits each worker node to NODE_CPU CPUs and NODE_MEM of memory for pods.
set -euo pipefail

MGMT=${MGMT:-artex-capd-mgmt}
CLUSTER=${CLUSTER:-artex-ca}
REGISTRY=${REGISTRY:-artex-ca-registry}
REGISTRY_PORT=${REGISTRY_PORT:-5101}
TAG=${TAG:-ca}
NS=${NS:-artex}
RELEASE=${RELEASE:-artex}
NODE_CPU=${NODE_CPU:-2}
NODE_MEM_GI=${NODE_MEM_GI:-4}
WORKDIR=${WORKDIR:-${XDG_CACHE_HOME:-$HOME/.cache}/artex-capd-e2e}
ROOT=$(cd "$(dirname "$0")/.." && pwd)

# Pinned versions.
K8S_VERSION=v1.36.4
KIND_NODE_IMAGE=kindest/node:v1.36.4@sha256:099e049362a1526b2db71494e1947aae99bd16290d7c895f2b7ea312e3cbfaed
CAPI_VERSION=v1.14.4
CLUSTERCTL_SHA256=c7301a8515ed329562b06c958463051dd55d9649fac591393f5df54a868fa79b
CALICO_VERSION=v3.33.1
CALICO_SHA256=3368e62807b949438842e31f46c9b6df741731b4c755d0a622dd062b2cb20495
CSI_NFS_CHART_VERSION=4.13.6
NFS_SERVER_IMAGE=itsthenetwork/nfs-server-alpine@sha256:7fa99ae65c23c5af87dd4300e543a86b119ed15ba61422444207efc7abd0ba20
CA_CHART_VERSION=9.61.0
CA_IMAGE_TAG=v1.36.2
REGISTRY_IMAGE=registry:3@sha256:ddf754342cfc8acc51a56d5d0ab6af06826461864460636d8bd5c546dab2a7b8

MGMT_KC=$WORKDIR/mgmt.kubeconfig
WL_KC=$WORKDIR/workload.kubeconfig
RESULTS=$WORKDIR/results.txt
CLUSTERCTL=$WORKDIR/bin/clusterctl-$CAPI_VERSION
IMG=$REGISTRY:5000 # image prefix as the nodes see it
PF_PIDS=()

log() { printf '\n==> %s\n' "$*"; }
note() { printf '%s\n' "$*" | tee -a "$RESULTS"; }
fail() {
	printf 'FAIL: %s\n' "$*" | tee -a "$RESULTS" >&2
	exit 1
}
now() { date +%s; }
mk() { kubectl --kubeconfig "$MGMT_KC" "$@"; }
wk() { kubectl --kubeconfig "$WL_KC" "$@"; }

# wait_for SECONDS DESCRIPTION COMMAND...: retry COMMAND every 5 s.
wait_for() {
	local limit=$1 what=$2 start
	shift 2
	start=$(now)
	until "$@" >/dev/null 2>&1; do
		if (($(now) - start > limit)); then
			fail "timed out after ${limit}s waiting for $what"
		fi
		sleep 5
	done
}

teardown() {
	log "deleting workload cluster $CLUSTER, management cluster $MGMT and registry $REGISTRY"
	if [ -f "$MGMT_KC" ] && kind get clusters 2>/dev/null | grep -qx "$MGMT"; then
		# Cluster API removes the node containers and the load balancer.
		mk delete cluster "$CLUSTER" --ignore-not-found --timeout=5m || true
	fi
	kind delete cluster --name "$MGMT" || true
	docker rm -f "$REGISTRY" >/dev/null 2>&1 || true
	# Node containers CAPD had not finished removing, or left behind when the
	# management cluster was already gone (Docker may still be removing one).
	local i
	for i in 1 2 3 4 5 6; do
		[ -z "$(docker ps -aq --filter "label=io.x-k8s.kind.cluster=$CLUSTER")" ] && break
		docker ps -aq --filter "label=io.x-k8s.kind.cluster=$CLUSTER" | xargs -r docker rm -f >/dev/null 2>&1 || true
		sleep 5
	done
}

cleanup() {
	local pid
	for pid in "${PF_PIDS[@]}"; do
		kill "$pid" 2>/dev/null || true
	done
	if [ "${KEEP:-0}" = "1" ]; then
		log "KEEP=1: left running. Workload cluster: KUBECONFIG=$WL_KC kubectl get nodes"
		log "management cluster: KUBECONFIG=$MGMT_KC kubectl get machinedeployments,machines"
		return
	fi
	teardown
}

mkdir -p "$WORKDIR/bin" "$WORKDIR/manifests" "$WORKDIR/dl"
if [ "${CLEANUP_ONLY:-0}" = "1" ]; then
	teardown
	exit 0
fi
trap cleanup EXIT
: >"$RESULTS"
note "capd-autoscaler-e2e $(date -u +%Y-%m-%dT%H:%M:%SZ) commit $(git -C "$ROOT" rev-parse --short HEAD)"
note "versions: kubernetes $K8S_VERSION, cluster-api/CAPD $CAPI_VERSION, cluster-autoscaler $CA_IMAGE_TAG (chart $CA_CHART_VERSION), calico $CALICO_VERSION, csi-driver-nfs $CSI_NFS_CHART_VERSION"

for tool in docker kind kubectl helm go curl jq sha256sum; do
	command -v "$tool" >/dev/null || fail "$tool is required"
done

# --- tools -------------------------------------------------------------------
if [ ! -x "$CLUSTERCTL" ]; then
	log "downloading clusterctl $CAPI_VERSION"
	curl -fsSLo "$CLUSTERCTL.tmp" "https://github.com/kubernetes-sigs/cluster-api/releases/download/$CAPI_VERSION/clusterctl-linux-amd64"
	echo "$CLUSTERCTL_SHA256  $CLUSTERCTL.tmp" | sha256sum -c - >/dev/null || fail "clusterctl checksum mismatch"
	chmod +x "$CLUSTERCTL.tmp"
	mv "$CLUSTERCTL.tmp" "$CLUSTERCTL"
fi
CALICO_YAML=$WORKDIR/dl/calico-$CALICO_VERSION.yaml
if [ ! -f "$CALICO_YAML" ]; then
	curl -fsSLo "$CALICO_YAML.tmp" "https://raw.githubusercontent.com/projectcalico/calico/$CALICO_VERSION/manifests/calico.yaml"
	# Calico publishes no checksum for the manifest: this pins the file reviewed
	# for this script.
	echo "$CALICO_SHA256  $CALICO_YAML.tmp" | sha256sum -c - >/dev/null || fail "calico manifest checksum mismatch"
	mv "$CALICO_YAML.tmp" "$CALICO_YAML"
fi

# --- management cluster ------------------------------------------------------
if ! kind get clusters 2>/dev/null | grep -qx "$MGMT"; then
	log "creating kind management cluster $MGMT"
	cat >"$WORKDIR/manifests/kind-mgmt.yaml" <<-EOF
		kind: Cluster
		apiVersion: kind.x-k8s.io/v1alpha4
		nodes:
		  - role: control-plane
		    extraMounts:
		      - hostPath: /var/run/docker.sock
		        containerPath: /var/run/docker.sock
	EOF
	kind create cluster --name "$MGMT" --image "$KIND_NODE_IMAGE" --config "$WORKDIR/manifests/kind-mgmt.yaml" \
		--kubeconfig "$MGMT_KC" --wait 3m
fi
kind get kubeconfig --name "$MGMT" >"$MGMT_KC"
if ! mk get ns capi-system >/dev/null 2>&1; then
	log "installing Cluster API $CAPI_VERSION with the Docker provider"
	"$CLUSTERCTL" init --kubeconfig "$MGMT_KC" --core "cluster-api:$CAPI_VERSION" --bootstrap "kubeadm:$CAPI_VERSION" \
		--control-plane "kubeadm:$CAPI_VERSION" --infrastructure "docker:$CAPI_VERSION" --wait-providers
fi

# --- registry ----------------------------------------------------------------
if ! docker inspect "$REGISTRY" >/dev/null 2>&1; then
	log "starting registry $REGISTRY on the kind network"
	docker run -d --restart=unless-stopped --name "$REGISTRY" --network kind \
		-p "127.0.0.1:$REGISTRY_PORT:5000" "$REGISTRY_IMAGE" >/dev/null
fi
if [ "${SKIP_BUILD:-0}" != "1" ]; then
	log "building and pushing images (tag $TAG)"
	for pair in artex:Dockerfile artex-runner:Dockerfile.runner artex-worker:Dockerfile.worker artex-egress-proxy:Dockerfile.egress-proxy; do
		name=${pair%%:*}
		docker build -q -t "$name:$TAG" -f "$ROOT/${pair#*:}" "$ROOT" >/dev/null
		docker tag "$name:$TAG" "localhost:$REGISTRY_PORT/$name:$TAG"
		docker push -q "localhost:$REGISTRY_PORT/$name:$TAG" >/dev/null
	done
fi

# --- workload cluster ----------------------------------------------------------
log "applying workload cluster $CLUSTER"
# docker info reports what the Docker VM has, which is what node containers see.
reserved_cpu=$(($(docker info --format '{{.NCPU}}') - NODE_CPU))
reserved_mem=$(($(docker info --format '{{.MemTotal}}') / 1073741824 - NODE_MEM_GI))
if [ "$reserved_cpu" -le 0 ] || [ "$reserved_mem" -le 0 ]; then
	fail "Docker has too little CPU or memory for NODE_CPU=$NODE_CPU NODE_MEM_GI=$NODE_MEM_GI"
fi
cat >"$WORKDIR/manifests/workload.yaml" <<-EOF
	apiVersion: cluster.x-k8s.io/v1beta2
	kind: Cluster
	metadata: {name: $CLUSTER, namespace: default}
	spec:
	  clusterNetwork:
	    pods: {cidrBlocks: ["192.168.0.0/16"]}
	    services: {cidrBlocks: ["10.128.0.0/12"]}
	    serviceDomain: cluster.local
	  controlPlaneRef: {apiGroup: controlplane.cluster.x-k8s.io, kind: KubeadmControlPlane, name: $CLUSTER-control-plane}
	  infrastructureRef: {apiGroup: infrastructure.cluster.x-k8s.io, kind: DockerCluster, name: $CLUSTER}
	---
	apiVersion: infrastructure.cluster.x-k8s.io/v1beta2
	kind: DockerCluster
	metadata: {name: $CLUSTER, namespace: default}
	spec: {}
	---
	apiVersion: infrastructure.cluster.x-k8s.io/v1beta2
	kind: DockerMachineTemplate
	metadata: {name: $CLUSTER-node, namespace: default}
	spec:
	  template:
	    spec: {customImage: "kindest/node:$K8S_VERSION"}
	---
	apiVersion: controlplane.cluster.x-k8s.io/v1beta2
	kind: KubeadmControlPlane
	metadata: {name: $CLUSTER-control-plane, namespace: default}
	spec:
	  replicas: 1
	  version: $K8S_VERSION
	  machineTemplate:
	    spec:
	      infrastructureRef: {apiGroup: infrastructure.cluster.x-k8s.io, kind: DockerMachineTemplate, name: $CLUSTER-node}
	  kubeadmConfigSpec:
	    clusterConfiguration:
	      apiServer: {certSANs: [localhost, 127.0.0.1, 0.0.0.0, host.docker.internal]}
	    initConfiguration:
	      nodeRegistration:
	        kubeletExtraArgs: [{name: eviction-hard, value: "nodefs.available<0%,nodefs.inodesFree<0%,imagefs.available<0%"}]
	EOF
# One bootstrap template per pool: both trust the registry (containerd reads
# hosts.toml once config_path is set), the task pool is tainted.
for pool in md-0 sandbox; do
	taints="[]"
	[ "$pool" = sandbox ] && taints='[{key: artex.io/sandbox, value: "true", effect: NoSchedule}]'
	cat >>"$WORKDIR/manifests/workload.yaml" <<-EOF
		---
		apiVersion: bootstrap.cluster.x-k8s.io/v1beta2
		kind: KubeadmConfigTemplate
		metadata: {name: $CLUSTER-$pool, namespace: default}
		spec:
		  template:
		    spec:
		      files:
		        - path: /etc/containerd/certs.d/$REGISTRY:5000/hosts.toml
		          content: |
		            server = "http://$REGISTRY:5000"
		            [host."http://$REGISTRY:5000"]
		              capabilities = ["pull", "resolve"]
		              skip_verify = true
		      preKubeadmCommands:
		        - printf '\n[plugins."io.containerd.grpc.v1.cri".registry]\n  config_path = "/etc/containerd/certs.d"\n' >> /etc/containerd/config.toml
		        - systemctl restart containerd
		      joinConfiguration:
		        nodeRegistration:
		          taints: $taints
		          kubeletExtraArgs:
		            - {name: eviction-hard, value: "nodefs.available<0%,nodefs.inodesFree<0%,imagefs.available<0%"}
		            - {name: system-reserved, value: "cpu=$reserved_cpu,memory=${reserved_mem}Gi"}
	EOF
done
cat >>"$WORKDIR/manifests/workload.yaml" <<-EOF
	---
	apiVersion: cluster.x-k8s.io/v1beta2
	kind: MachineDeployment
	metadata:
	  name: $CLUSTER-md-0
	  namespace: default
	  annotations:
	    cluster.x-k8s.io/cluster-api-autoscaler-node-group-min-size: "1"
	    cluster.x-k8s.io/cluster-api-autoscaler-node-group-max-size: "4"
	spec:
	  clusterName: $CLUSTER
	  replicas: 1
	  selector: {matchLabels: {}}
	  template:
	    spec:
	      clusterName: $CLUSTER
	      version: $K8S_VERSION
	      bootstrap: {configRef: {apiGroup: bootstrap.cluster.x-k8s.io, kind: KubeadmConfigTemplate, name: $CLUSTER-md-0}}
	      infrastructureRef: {apiGroup: infrastructure.cluster.x-k8s.io, kind: DockerMachineTemplate, name: $CLUSTER-node}
	---
	# Task pods only. Scales from zero: the capacity annotations describe a node
	# of this pool to the autoscaler when none exists.
	apiVersion: cluster.x-k8s.io/v1beta2
	kind: MachineDeployment
	metadata:
	  name: $CLUSTER-sandbox
	  namespace: default
	  annotations:
	    cluster.x-k8s.io/cluster-api-autoscaler-node-group-min-size: "0"
	    cluster.x-k8s.io/cluster-api-autoscaler-node-group-max-size: "3"
	    capacity.cluster-autoscaler.kubernetes.io/cpu: "$NODE_CPU"
	    capacity.cluster-autoscaler.kubernetes.io/memory: "$((NODE_MEM_GI * 1024 - 100))Mi"
	    capacity.cluster-autoscaler.kubernetes.io/maxPods: "110"
	    capacity.cluster-autoscaler.kubernetes.io/ephemeral-disk: "100Gi"
	    capacity.cluster-autoscaler.kubernetes.io/labels: "node.cluster.x-k8s.io/pool=sandbox"
	    capacity.cluster-autoscaler.kubernetes.io/taints: "artex.io/sandbox=true:NoSchedule"
	spec:
	  clusterName: $CLUSTER
	  replicas: 0
	  selector: {matchLabels: {}}
	  template:
	    metadata:
	      labels: {node.cluster.x-k8s.io/pool: sandbox}
	    spec:
	      clusterName: $CLUSTER
	      version: $K8S_VERSION
	      bootstrap: {configRef: {apiGroup: bootstrap.cluster.x-k8s.io, kind: KubeadmConfigTemplate, name: $CLUSTER-sandbox}}
	      infrastructureRef: {apiGroup: infrastructure.cluster.x-k8s.io, kind: DockerMachineTemplate, name: $CLUSTER-node}
EOF
# Replicas belong to the autoscaler once it runs: a rerun keeps the cluster as
# it is (delete it, or run CLEANUP_ONLY=1, to apply changed manifests).
if mk get cluster "$CLUSTER" >/dev/null 2>&1; then
	log "workload cluster $CLUSTER exists; not reapplying it"
else
	mk apply -f "$WORKDIR/manifests/workload.yaml" 2>&1 | grep -v Warning
fi
wait_for 600 "the control plane of $CLUSTER" \
	sh -c "[ \"\$(kubectl --kubeconfig '$MGMT_KC' get kcp '$CLUSTER-control-plane' -o jsonpath='{.status.initialization.controlPlaneInitialized}')\" = true ]"
"$CLUSTERCTL" get kubeconfig "$CLUSTER" --kubeconfig "$MGMT_KC" >"$WL_KC"
# The kubeconfig names the load balancer's address on the kind network; from the
# host (Docker Desktop included) use its published port.
lb_port=$(docker port "$CLUSTER-lb" 6443/tcp | head -1 | sed 's/.*://')
sed -i "s#server: https://.*#server: https://127.0.0.1:$lb_port#" "$WL_KC"
wait_for 300 "the workload API server" kubectl --kubeconfig "$WL_KC" get --raw /readyz

log "installing Calico $CALICO_VERSION"
wk apply --server-side -f "$CALICO_YAML" >/dev/null
wait_for 600 "nodes Ready" kubectl --kubeconfig "$WL_KC" wait --for=condition=Ready node --all --timeout=10s

log "installing the NFS server and csi-driver-nfs $CSI_NFS_CHART_VERSION"
cat >"$WORKDIR/manifests/nfs.yaml" <<-EOF
	apiVersion: v1
	kind: Namespace
	metadata: {name: nfs}
	---
	apiVersion: v1
	kind: Service
	metadata: {name: nfs-server, namespace: nfs}
	spec:
	  selector: {app: nfs-server}
	  ports:
	    - {name: tcp-2049, port: 2049, protocol: TCP}
	    - {name: udp-111, port: 111, protocol: UDP}
	---
	apiVersion: apps/v1
	kind: Deployment
	metadata: {name: nfs-server, namespace: nfs}
	spec:
	  replicas: 1
	  selector: {matchLabels: {app: nfs-server}}
	  template:
	    metadata: {labels: {app: nfs-server}}
	    spec:
	      # On the control plane: never on a node the autoscaler may remove.
	      nodeSelector: {node-role.kubernetes.io/control-plane: ""}
	      tolerations: [{key: node-role.kubernetes.io/control-plane, operator: Exists, effect: NoSchedule}]
	      containers:
	        - name: nfs-server
	          image: $NFS_SERVER_IMAGE
	          env: [{name: SHARED_DIRECTORY, value: /exports}]
	          securityContext: {privileged: true}
	          volumeMounts: [{name: data, mountPath: /exports}]
	      volumes:
	        # /var is a real filesystem on kind/CAPD nodes; their overlayfs root
	        # cannot be exported by knfsd.
	        - {name: data, hostPath: {path: /var/lib/artex-nfs, type: DirectoryOrCreate}}
	---
	apiVersion: storage.k8s.io/v1
	kind: StorageClass
	metadata:
	  name: nfs-csi
	  annotations: {storageclass.kubernetes.io/is-default-class: "true"}
	provisioner: nfs.csi.k8s.io
	parameters: {server: nfs-server.nfs.svc.cluster.local, share: /}
	reclaimPolicy: Delete
	volumeBindingMode: Immediate
	mountOptions: [nfsvers=4.1]
EOF
wk apply -f "$WORKDIR/manifests/nfs.yaml" >/dev/null
helm upgrade --install csi-driver-nfs csi-driver-nfs --repo https://raw.githubusercontent.com/kubernetes-csi/csi-driver-nfs/master/charts \
	--version "$CSI_NFS_CHART_VERSION" --kubeconfig "$WL_KC" -n kube-system --set controller.runOnControlPlane=true --wait --timeout 5m >/dev/null
wk -n nfs rollout status deploy/nfs-server --timeout=300s >/dev/null

log "installing cluster-autoscaler $CA_IMAGE_TAG in the management cluster"
helm upgrade --install "$CLUSTER-autoscaler" cluster-autoscaler --repo https://kubernetes.github.io/autoscaler \
	--version "$CA_CHART_VERSION" --kubeconfig "$MGMT_KC" -n default \
	--set cloudProvider=clusterapi --set clusterAPIMode=kubeconfig-incluster \
	--set "clusterAPIKubeconfigSecret=$CLUSTER-kubeconfig" \
	--set "autoDiscovery.clusterName=$CLUSTER" --set autoDiscovery.namespace=default \
	--set "image.tag=$CA_IMAGE_TAG" \
	--set extraArgs.scan-interval=10s --set extraArgs.scale-down-unneeded-time=1m \
	--set extraArgs.scale-down-delay-after-add=1m --set extraArgs.scale-down-delay-after-delete=0s \
	--set extraArgs.unremovable-node-recheck-timeout=1m --set extraArgs.v=4 --wait --timeout 5m >/dev/null
ca_sa=$(mk get sa -n default -o name | grep cluster-autoscaler | head -1 | sed 's#serviceaccount/##')
# The chart does not grant read access to infrastructure machine templates;
# without it the clusterapi provider never finishes its cache sync.
cat >"$WORKDIR/manifests/ca-rbac.yaml" <<-EOF
	apiVersion: rbac.authorization.k8s.io/v1
	kind: ClusterRole
	metadata: {name: $CLUSTER-autoscaler-infra-templates}
	rules:
	  - apiGroups: [infrastructure.cluster.x-k8s.io]
	    resources: [dockermachinetemplates, devmachinetemplates]
	    verbs: [get, list, watch]
	---
	apiVersion: rbac.authorization.k8s.io/v1
	kind: ClusterRoleBinding
	metadata: {name: $CLUSTER-autoscaler-infra-templates}
	roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: $CLUSTER-autoscaler-infra-templates}
	subjects: [{kind: ServiceAccount, name: $ca_sa, namespace: default}]
EOF
mk apply -f "$WORKDIR/manifests/ca-rbac.yaml" >/dev/null
ca_deploy=$(mk get deploy -n default -o name | grep cluster-autoscaler | head -1)
mk -n default rollout restart "$ca_deploy" >/dev/null
mk -n default rollout status "$ca_deploy" --timeout=180s >/dev/null

# --- ARTEX ---------------------------------------------------------------------
base_values=(--kubeconfig "$WL_KC" -n "$NS"
	--set "images.artex.repository=$IMG/artex" --set "images.artex.tag=$TAG"
	--set "images.runner.repository=$IMG/artex-runner" --set "images.runner.tag=$TAG"
	--set "images.worker.repository=$IMG/artex-worker" --set "images.worker.tag=$TAG"
	--set "images.egressProxy.repository=$IMG/artex-egress-proxy" --set "images.egressProxy.tag=$TAG"
	--set images.pullPolicy=Always
	--set persistence.data.accessMode=ReadWriteMany --set persistence.data.storageClass=nfs-csi
	--set-string 'panel.podAnnotations.cluster-autoscaler\.kubernetes\.io/safe-to-evict=false'
	--set-string 'runner.podAnnotations.cluster-autoscaler\.kubernetes\.io/safe-to-evict=false'
	--set-string 'postgres.podAnnotations.cluster-autoscaler\.kubernetes\.io/safe-to-evict=false')
pool_values=(--set sandbox.nodeSelector.node\\.cluster\\.x-k8s\\.io/pool=sandbox
	--set 'sandbox.tolerations[0].key=artex.io/sandbox' --set 'sandbox.tolerations[0].operator=Equal'
	--set-string 'sandbox.tolerations[0].value=true' --set 'sandbox.tolerations[0].effect=NoSchedule'
	--set sandbox.podReadyTimeout=5m --set sandbox.worker.cpuRequest=500m)

log "installing the chart (ReadWriteMany, task pods on the autoscaled task pool)"
wk create namespace "$NS" --dry-run=client -o yaml | wk apply -f - >/dev/null
helm upgrade --install "$RELEASE" "$ROOT/deploy/helm/artex" "${base_values[@]}" "${pool_values[@]}" \
	--set sandbox.scaling.idleTimeout=30s --set sandbox.scaling.maxActive=2 --wait --timeout 15m >/dev/null
helm test "$RELEASE" --kubeconfig "$WL_KC" -n "$NS" --logs >"$WORKDIR/helm-test.log" 2>&1 || {
	cat "$WORKDIR/helm-test.log"
	fail "helm test"
}
note "helm test: passed"
TOKEN=$(wk -n "$NS" get secret "$RELEASE-secrets" -o jsonpath='{.data.ARTEX_RUNNER_TOKEN}' | base64 -d)

log "running TestKubeSandboxE2E (Calico; task pods on the task pool, which scales from zero)"
e2e_rc=0
(
	cd "$ROOT"
	ARTEX_SANDBOX_KUBE_E2E=1 ARTEX_RUNNER_TOKEN="$TOKEN" ARTEX_E2E_RUNNER_SVC="$RELEASE-runner" \
		ARTEX_E2E_NAMESPACE="$NS" KUBECONFIG="$WL_KC" ARTEX_E2E_INTERNET="${ARTEX_E2E_INTERNET:-1}" \
		go test ./sandbox -run TestKubeSandboxE2E -count=1 -v -timeout 30m
) >"$WORKDIR/e2e.log" 2>&1 || e2e_rc=$?
grep -E '^(=== RUN|--- |    |ok|FAIL|PASS)' "$WORKDIR/e2e.log" | tee -a "$RESULTS" || true
[ "$e2e_rc" -eq 0 ] || fail "TestKubeSandboxE2E (full output: $WORKDIR/e2e.log)"

# --- runner API helpers --------------------------------------------------------
pf_port=
# start_pf NAMESPACE SERVICE: forward a kubectl-chosen local port (a fixed one
# may already be another cluster's forward) and set pf_port. kubectl runs as a
# direct child, so its PID is the one cleanup kills.
start_pf() {
	local log=$WORKDIR/pf-$2.log i
	kubectl --kubeconfig "$WL_KC" -n "$1" port-forward --address 127.0.0.1 "svc/$2" :8789 >"$log" 2>&1 &
	PF_PIDS+=("$!")
	pf_port=
	for i in $(seq 1 60); do
		pf_port=$(sed -n 's/^Forwarding from 127\.0\.0\.1:\([0-9]*\) .*/\1/p' "$log" | head -1)
		[ -n "$pf_port" ] && break
		sleep 0.5
	done
	[ -n "$pf_port" ] || fail "port-forward to $2 ($i tries): $(cat "$log")"
	wait_for 30 "the runner via port-forward to $2" curl -fsS -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:$pf_port/v1/health"
}
stop_pf() {
	local pid
	for pid in "${PF_PIDS[@]}"; do kill "$pid" 2>/dev/null || true; done
	PF_PIDS=()
}
# exec_task ID SCRIPT -> "<http code> <json>" on stdout
exec_task() {
	local body out
	body=$(jq -nc --arg s "$2" '{argv: ["bash", "-c", $s], timeout_ms: 600000, scope_domains: ["example.com"]}')
	out=$(curl -s --max-time 900 -w '\n%{http_code}' -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
		-d "$body" "http://127.0.0.1:$pf_port/v1/tasks/$1/exec")
	printf '%s %s\n' "$(tail -n1 <<<"$out")" "$(head -n -1 <<<"$out" | tr -d '\n')"
}
md_replicas() { mk get md "$CLUSTER-$1" -o jsonpath='{.spec.replicas}'; }
# snapshot NAME: nodes, machines and task pods to $WORKDIR/ca-NAME.txt
snapshot() {
	{
		echo "# $1 at $(date -u +%H:%M:%SZ)"
		echo "\$ kubectl get machinedeployments,machines (management cluster)"
		mk get machinedeployments,machines -o wide 2>&1 | cut -c1-200
		echo "\$ kubectl get nodes -o wide"
		wk get nodes -o wide -L node.cluster.x-k8s.io/pool 2>&1 | cut -c1-200
		echo "\$ kubectl get pods -A -l artex.managed_by=artex-runner -o wide"
		wk get pods -A -l artex.managed_by=artex-runner -o wide 2>&1 | cut -c1-200
	} >"$WORKDIR/ca-$1.txt"
}
# wait_jobs PID...: wait for the given background jobs only (not port-forwards).
wait_jobs() {
	local pid
	for pid in "$@"; do wait "$pid" || true; done
}
# shellcheck disable=SC2016 # expanded by bash inside the worker
PROBE='echo "marker=$(cat /workspace/marker 2>/dev/null || echo missing)";
timeout 6 bash -c "exec 3<>/dev/tcp/1.1.1.1/443" 2>/dev/null && echo direct=OPEN || echo direct=BLOCKED;
echo "out_of_scope=$(curl -s -o /dev/null -w "%{http_connect}" --max-time 15 https://example.org)";
echo "in_scope=$(curl -s -o /dev/null -w "%{http_code}" --max-time 20 https://example.com)"'

# --- 2. scale-up -----------------------------------------------------------------
log "scale-up: a burst of tasks on the task pool (from $(md_replicas sandbox) nodes)"
helm upgrade "$RELEASE" "$ROOT/deploy/helm/artex" "${base_values[@]}" "${pool_values[@]}" \
	--set sandbox.scaling.idleTimeout=60s --set sandbox.scaling.maxActive=10 --wait --timeout 10m >/dev/null
wk -n "$NS" rollout status "deploy/$RELEASE-runner" --timeout=180s >/dev/null
start_pf "$NS" "$RELEASE-runner"
run=$(date +%s)
BURST=${BURST:-6}
snapshot 1-before-scale-up
start=$(now)
jobs_=()
for i in $(seq 1 "$BURST"); do
	exec_task "su-$run-$i" "echo su-$run-$i > /workspace/marker; $PROBE" >"$WORKDIR/burst-$i.out" &
	jobs_+=("$!")
done
(sleep 45 && snapshot 2-during-scale-up-pending) &
jobs_+=("$!")
wait_jobs "${jobs_[@]}"
took=$(($(now) - start))
snapshot 3-after-scale-up
ok=0
for i in $(seq 1 "$BURST"); do
	read -r code json <"$WORKDIR/burst-$i.out"
	if [ "$code" = 200 ] && grep -q 'direct=BLOCKED' <<<"$json" && grep -q 'out_of_scope=403' <<<"$json" &&
		grep -q "marker=su-$run-$i" <<<"$json"; then
		ok=$((ok + 1))
	else
		note "burst task $i: $code $json"
	fi
done
peak=$(md_replicas sandbox)
nodes_used=$(wk -n "$NS" get pods -l artex.managed_by=artex-runner -o jsonpath='{range .items[*]}{.spec.nodeName}{"\n"}{end}' | sort -u | tr '\n' ' ')
cold=$(curl -s -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:$pf_port/v1/tasks" | jq -c '.scaling.cold_start | {count, p50_ms, p95_ms}')
note "scale-up: $ok/$BURST commands ran (isolated, workspace written) in ${took}s; task pool at $peak nodes; task pods on: $nodes_used; cold start $cold"
[ "$ok" = "$BURST" ] || fail "scale-up: only $ok of $BURST commands succeeded"
[ "$peak" -gt 0 ] || fail "scale-up: the task pool did not grow"
for n in $nodes_used; do
	[ "$(wk get node "$n" -o jsonpath='{.metadata.labels.node\.cluster\.x-k8s\.io/pool}')" = sandbox ] || fail "task pod on non-pool node $n"
done

# --- 3. scale-down and resume ----------------------------------------------------
log "scale-down: idle tasks scale to zero, then the task pool goes back to zero nodes"
start=$(now)
wait_for 300 "idle scale-to-zero" sh -c "[ -z \"\$(kubectl --kubeconfig '$WL_KC' -n '$NS' get pods -l artex.managed_by=artex-runner -o name)\" ]"
pods_gone=$(($(now) - start))
snapshot 4-tasks-scaled-to-zero
wait_for 900 "the task pool at zero nodes" sh -c "[ \"\$(kubectl --kubeconfig '$MGMT_KC' get machines -l cluster.x-k8s.io/deployment-name=$CLUSTER-sandbox -o name | wc -l)\" -eq 0 ]"
note "scale-down: task pods gone ${pods_gone}s after the burst ended (idle timeout 60s); task pool at 0 machines $(($(now) - start))s after the burst ended"
snapshot 5-after-scale-down
start=$(now)
read -r code json < <(exec_task "su-$run-1" "$PROBE")
if ! grep -q "marker=su-$run-1" <<<"$json" || ! grep -q "direct=BLOCKED" <<<"$json"; then
	fail "resume: $code $json"
fi
note "resume from a zero-node pool: workspace intact, isolation holds, $(($(now) - start))s"
stop_pf

# --- 4. ReadWriteOnce ---------------------------------------------------------------
log "ReadWriteOnce: task pods pinned to the runner's node"
rwo=$RELEASE-rwo
wk create namespace "$rwo" --dry-run=client -o yaml | wk apply -f - >/dev/null
helm upgrade --install "$rwo" "$ROOT/deploy/helm/artex" --kubeconfig "$WL_KC" -n "$rwo" \
	--set "images.runner.repository=$IMG/artex-runner" --set "images.runner.tag=$TAG" \
	--set "images.worker.repository=$IMG/artex-worker" --set "images.worker.tag=$TAG" \
	--set "images.egressProxy.repository=$IMG/artex-egress-proxy" --set "images.egressProxy.tag=$TAG" \
	--set "images.artex.repository=$IMG/artex" --set "images.artex.tag=$TAG" --set images.pullPolicy=Always \
	--set panel.replicas=0 --set persistence.data.accessMode=ReadWriteOnce --set persistence.data.storageClass=nfs-csi \
	--set sandbox.podReadyTimeout=90s --set sandbox.worker.cpuRequest=500m >/dev/null
wk -n "$rwo" rollout status "deploy/$rwo-runner" --timeout=300s >/dev/null
TOKEN=$(wk -n "$rwo" get secret "$rwo-secrets" -o jsonpath='{.data.ARTEX_RUNNER_TOKEN}' | base64 -d)
start_pf "$rwo" "$rwo-runner"
md0_before=$(md_replicas md-0)
jobs_=()
for i in 1 2 3 4 5; do
	exec_task "rwo-$run-$i" 'true' >"$WORKDIR/rwo-$i.out" &
	jobs_+=("$!")
done
(sleep 60 && snapshot 6-rwo-pending) &
jobs_+=("$!")
wait_jobs "${jobs_[@]}"
codes=$(cut -d' ' -f1 "$WORKDIR"/rwo-*.out | sort | uniq -c | tr -s ' ' | tr '\n' ';')
md0_after=$(md_replicas md-0)
nottrig=$(wk -n "$rwo" get events --field-selector reason=NotTriggerScaleUp -o name | wc -l)
note "ReadWriteOnce: HTTP codes [$codes] md-0 replicas $md0_before -> $md0_after, NotTriggerScaleUp events: $nottrig"
grep -h '^429' "$WORKDIR"/rwo-*.out | head -1 | cut -c1-300 | tee -a "$RESULTS"
[ "$md0_after" = "$md0_before" ] || fail "ReadWriteOnce: the autoscaler added base nodes for pinned pods"
grep -q '^429' "$WORKDIR"/rwo-*.out || fail "ReadWriteOnce: expected HTTP 429 for pods with no room on the runner's node"
stop_pf
helm uninstall "$rwo" --kubeconfig "$WL_KC" -n "$rwo" >/dev/null
wk delete namespace "$rwo" --wait=false >/dev/null

ca_deploy=$(mk get deploy -n default -o name | grep cluster-autoscaler | head -1)
mk -n default logs "$ca_deploy" --since=2h |
	grep -E 'Final scale-up plan|Scale-up: setting|Scale-down: removing|cannot be removed|is unneeded since|No expansion options|NodeAffinity. didn.t pass' |
	grep -v reflector | cut -c1-260 >"$WORKDIR/ca-autoscaler-log.txt" || true

log "all checks passed; results in $RESULTS, snapshots and autoscaler log in $WORKDIR/ca-*.txt"
