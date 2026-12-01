#!/usr/bin/env bash
# End-to-end test of the Helm chart and the Kubernetes sandbox backend on a local
# k3d cluster.
#
#   scripts/k3d-e2e.sh            create cluster, build + import images, install, test
#   SKIP_BUILD=1 scripts/k3d-e2e.sh   reuse images already built locally
#   KEEP=1 scripts/k3d-e2e.sh         leave the cluster running afterwards
#   RUNNER_ONLY=1 scripts/k3d-e2e.sh  sandbox only (panel.replicas=0): builds the three
#                                     small sandbox images, skips the panel checks (CI)
#   OFF_MODE=1 scripts/k3d-e2e.sh     sandbox.mode=off with the scope-restricted panel
#                                     egress (sandbox.offModeEgress): builds the panel and
#                                     runner images, checks from inside the panel what the
#                                     agent user can reach (needs internet access)
#
# OFF_MODE=1 sets the panel's admin password to ARTEX_E2E_ADMIN_PASSWORD (generated
# when unset) on a fresh install.
#
# Optional: ANTHROPIC_API_KEY is passed to the chart Secret (never echoed).
# ARTEX_E2E_INTERNET=1 also tests allowed egress to example.com.
# Requires: docker, k3d, kubectl, helm, go.
set -euo pipefail

CLUSTER=${CLUSTER:-artex-e2e}
NS=${NS:-artex}
RELEASE=${RELEASE:-artex}
CTX="k3d-${CLUSTER}"
ROOT=$(cd "$(dirname "$0")/.." && pwd)
OFF_MODE=${OFF_MODE:-0}
if [ "$OFF_MODE" = "1" ] && [ "${RUNNER_ONLY:-0}" = "1" ]; then
	echo "OFF_MODE=1 and RUNNER_ONLY=1 are exclusive" >&2
	exit 2
fi
if [ "$OFF_MODE" = "1" ]; then
	# No task pods: the runner image runs the panel egress controller.
	IMAGES=(artex-runner:local artex:local)
else
	IMAGES=(artex-runner:local artex-worker:local artex-egress-proxy:local)
	[ "${RUNNER_ONLY:-0}" = "1" ] || IMAGES+=(artex:local)
fi

log() { printf '\n==> %s\n' "$*"; }

cleanup() {
	if [ "${KEEP:-0}" != "1" ]; then
		log "deleting cluster ${CLUSTER} (KEEP=1 keeps it)"
		k3d cluster delete "$CLUSTER" >/dev/null 2>&1 || true
	fi
}
trap cleanup EXIT

if ! k3d cluster get "$CLUSTER" >/dev/null 2>&1; then
	log "creating k3d cluster ${CLUSTER}"
	# k3s enforces NetworkPolicy with its embedded controller; traefik is not needed.
	k3d cluster create "$CLUSTER" --servers 1 --agents 0 --wait --timeout 180s \
		--k3s-arg "--disable=traefik@server:0"
fi

if [ "${SKIP_BUILD:-0}" != "1" ]; then
	log "building images"
	docker build -t artex-runner:local -f "$ROOT/Dockerfile.runner" "$ROOT"
	if [ "$OFF_MODE" != "1" ]; then
		docker build -t artex-worker:local -f "$ROOT/Dockerfile.worker" "$ROOT"
		docker build -t artex-egress-proxy:local -f "$ROOT/Dockerfile.egress-proxy" "$ROOT"
	fi
	if [ "${RUNNER_ONLY:-0}" != "1" ]; then
		docker build -t artex:local -f "$ROOT/Dockerfile" "$ROOT"
	fi
fi

log "importing images into ${CLUSTER}"
k3d image import -c "$CLUSTER" "${IMAGES[@]}"

log "installing chart"
kubectl --context "$CTX" create namespace "$NS" --dry-run=client -o yaml | kubectl --context "$CTX" apply -f -
set_args=(--set images.pullPolicy=Never
	--set images.artex.repository=artex --set images.artex.tag=local
	--set images.runner.repository=artex-runner --set images.runner.tag=local
	--set images.worker.repository=artex-worker --set images.worker.tag=local
	--set images.egressProxy.repository=artex-egress-proxy --set images.egressProxy.tag=local)
[ "$OFF_MODE" = "1" ] && set_args+=(--set sandbox.mode=off)
if [ "${RUNNER_ONLY:-0}" = "1" ]; then
	# No panel: the keys volume never binds (WaitForFirstConsumer), so wait on the
	# workloads instead of helm --wait.
	helm upgrade --install "$RELEASE" "$ROOT/deploy/helm/artex" --kube-context "$CTX" -n "$NS" \
		"${set_args[@]}" --set panel.replicas=0
	kubectl --context "$CTX" -n "$NS" rollout status deploy/"$RELEASE"-runner --timeout=300s
	kubectl --context "$CTX" -n "$NS" rollout status sts/"$RELEASE"-postgres --timeout=300s
elif [ -n "${ANTHROPIC_API_KEY:-}" ]; then
	# Through a values file on a pipe, so the key never appears in the process list.
	helm upgrade --install "$RELEASE" "$ROOT/deploy/helm/artex" --kube-context "$CTX" -n "$NS" \
		"${set_args[@]}" -f <(printf 'secrets:\n  anthropicApiKey: %s\n' "$ANTHROPIC_API_KEY") --wait --timeout 10m
else
	helm upgrade --install "$RELEASE" "$ROOT/deploy/helm/artex" --kube-context "$CTX" -n "$NS" \
		"${set_args[@]}" --wait --timeout 10m
fi

if [ "${RUNNER_ONLY:-0}" != "1" ]; then
log "helm test"
helm test "$RELEASE" --kube-context "$CTX" -n "$NS" --logs

log "checking panel isolation self-test"
# Read the log first: with pipefail, grep -q exiting early can fail the pipe.
panel_log=$(kubectl --context "$CTX" -n "$NS" logs deploy/"$RELEASE"-panel)
if ! grep -q "\[isolation\] self-test passed" <<<"$panel_log"; then
	tail -40 <<<"$panel_log"
	echo "panel did not start with agent isolation" >&2
	exit 1
fi
fi

if [ "$OFF_MODE" = "1" ]; then
	log "waiting for the panel egress controller"
	kubectl --context "$CTX" -n "$NS" rollout status deploy/"$RELEASE"-panel-egress --timeout=300s
	log "running off-mode panel egress e2e tests"
	if [ -z "${ARTEX_E2E_ADMIN_PASSWORD:-}" ]; then
		ARTEX_E2E_ADMIN_PASSWORD=$(head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9')
		echo "admin password for this run is in ARTEX_E2E_ADMIN_PASSWORD (not printed)"
	fi
	llm_host=""
	[ -n "${ANTHROPIC_API_KEY:-}" ] && llm_host=api.anthropic.com
	(
		cd "$ROOT"
		ARTEX_PANEL_EGRESS_E2E=1 \
		ARTEX_E2E_ADMIN_PASSWORD="$ARTEX_E2E_ADMIN_PASSWORD" \
		ARTEX_E2E_LLM_HOST="$llm_host" \
		ARTEX_E2E_RELEASE="$RELEASE" \
		ARTEX_E2E_NAMESPACE="$NS" \
		ARTEX_E2E_KUBECONTEXT="$CTX" \
		go test ./sandbox -run TestPanelEgressOffModeE2E -count=1 -v -timeout 30m
	)
	log "off-mode e2e passed"
	exit 0
fi

TOKEN=$(kubectl --context "$CTX" -n "$NS" get secret "$RELEASE"-secrets -o jsonpath='{.data.ARTEX_RUNNER_TOKEN}' | base64 -d)

log "running sandbox e2e tests"
(
	cd "$ROOT"
	ARTEX_SANDBOX_KUBE_E2E=1 \
	ARTEX_RUNNER_TOKEN="$TOKEN" \
	ARTEX_E2E_RUNNER_SVC="${RELEASE}-runner" \
	ARTEX_E2E_NAMESPACE="$NS" \
	ARTEX_E2E_KUBECONTEXT="$CTX" \
	go test ./sandbox -run TestKubeSandboxE2E -count=1 -v -timeout 20m
)
log "e2e passed"
