#!/usr/bin/env bash
# Exercise scripts/purge.sh against a throwaway checkout with fake docker,
# helm and kubectl binaries. No Docker daemon, cluster or real temp dir is used.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
repo="$PWD"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

mkdir -p "$tmp/bin" "$tmp/tmp"
cat > "$tmp/bin/docker" <<'SH'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$DOCKER_LOG"
case "${1:-}" in
  compose)
    [ "${2:-}" = version ] && exit 0
    exit 0 ;;
  ps)
    case "$*" in
      *managed_by=runner*) echo c-runner ;;
      *artex.managed_by=artex-runner*) ;;
      *com.docker.compose.project=*) echo c-project ;;
    esac ;;
  network)
    if [ "${2:-}" = ls ]; then echo n1; fi ;;
  volume)
    if [ "${2:-}" = ls ]; then echo v1; fi ;;
  container)
    if [ "${2:-}" = inspect ]; then exit 0; fi ;;
  image)
    if [ "${2:-}" = inspect ]; then exit 0; fi ;;
esac
exit 0
SH
cat > "$tmp/bin/helm" <<'SH'
#!/usr/bin/env bash
printf 'helm %s\n' "$*" >> "$HELM_LOG"
SH
cat > "$tmp/bin/kubectl" <<'SH'
#!/usr/bin/env bash
printf 'kubectl %s\n' "$*" >> "$KUBECTL_LOG"
SH
chmod +x "$tmp/bin/docker" "$tmp/bin/helm" "$tmp/bin/kubectl"

prepare_fixture() {
  local dir="$1"
  rm -rf "$dir"
  mkdir -p "$dir/scripts" "$dir/data/tasks/1" "$dir/keys" "$dir/backups" "$dir/tmp/exec-test" "$dir/tmp/norma"
  cp "$repo/scripts/purge.sh" "$dir/scripts/purge.sh"
  printf 'services: {}\n' > "$dir/docker-compose.yml"
  printf 'secret\n' > "$dir/.env"
  printf '{}\n' > "$dir/config.json"
  printf 'binary\n' > "$dir/panel"
  ln -s /bin/bash "$dir/tmp/exec-test/bash"
  touch "$dir/tmp/shell-1.sock" "$dir/tmp/unrelated"
}

fail=0
check() { if [ "$1" = 0 ]; then printf '  ok   %s\n' "$2"; else printf '  FAIL %s\n' "$2"; fail=$((fail + 1)); fi; }
assert_missing() { if [ -e "$1" ] || [ -L "$1" ]; then return 1; fi; }
assert_exists() { [ -e "$1" ] || [ -L "$1" ]; }

fixture="$tmp/full"
prepare_fixture "$fixture"
export DOCKER_LOG="$tmp/docker.log" HELM_LOG="$tmp/helm.log" KUBECTL_LOG="$tmp/kubectl.log"
: > "$DOCKER_LOG"; : > "$HELM_LOG"; : > "$KUBECTL_LOG"
(
  cd "$fixture" || exit 1
  PATH="$tmp/bin:$PATH" TMPDIR="$fixture/tmp" bash scripts/purge.sh --yes \
    --helm-release rel --namespace ns >/dev/null
)
check "$?" "purge runs"
for path in data keys backups .env config.json panel tmp/exec-test tmp/norma tmp/shell-1.sock; do
  assert_missing "$fixture/$path"
  check "$?" "removed $path"
done
assert_exists "$fixture/tmp/unrelated"
check "$?" "kept unrelated temp entry"
grep -q 'compose -f docker-compose.yml down --remove-orphans --volumes --rmi local' "$DOCKER_LOG"
check "$?" "compose down with image removal"
grep -q 'managed_by=runner' "$DOCKER_LOG"
check "$?" "runner containers/networks cleaned"
grep -q 'rmi panel:local' "$DOCKER_LOG"
check "$?" "local image removed"
grep -q 'helm uninstall rel -n ns' "$HELM_LOG"
check "$?" "helm release uninstalled"
grep -q 'kubectl delete pods,services,networkpolicies -n ns -l managed_by=runner' "$KUBECTL_LOG"
check "$?" "runner Kubernetes objects deleted"
grep -q 'kubectl delete pvc -n ns -l app.kubernetes.io/instance=rel' "$KUBECTL_LOG"
check "$?" "helm PVCs deleted"

fixture="$tmp/keep"
prepare_fixture "$fixture"
: > "$DOCKER_LOG"
(
  cd "$fixture" || exit 1
  PATH="$tmp/bin:$PATH" TMPDIR="$fixture/tmp" bash scripts/purge.sh --yes \
    --keep-images --keep-backups --no-docker >/dev/null
)
check "$?" "purge with keep flags runs"
assert_missing "$fixture/data"
check "$?" "data removed with --no-docker"
assert_exists "$fixture/backups"
check "$?" "backups kept"
if [ -s "$DOCKER_LOG" ]; then
  check 1 "docker untouched with --no-docker"
else
  check 0 "docker untouched with --no-docker"
fi

fixture="$tmp/dry"
prepare_fixture "$fixture"
out="$(
  cd "$fixture" || exit 1
  PATH="$tmp/bin:$PATH" TMPDIR="$fixture/tmp" bash scripts/purge.sh --dry-run
)"
check "$?" "dry-run exits 0"
assert_exists "$fixture/data"
check "$?" "dry-run keeps data"
case "$out" in
  *'[dry-run] rm -rf data'*) check 0 "dry-run prints removal" ;;
  *) check 1 "dry-run prints removal" ;;
esac

if [ "$fail" -ne 0 ]; then
  printf '%s failed\n' "$fail" >&2
  exit 1
fi
printf 'all purge tests passed\n'
