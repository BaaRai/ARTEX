#!/usr/bin/env bash
# Exercise lab safety checks without contacting a Docker daemon.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
unset DOCKER_CONTEXT DOCKER_HOST
export PATH="$tmp:$PATH" ARTEX_DOCKER_SOCK="$tmp/unused.sock"
export ARTEX_MEMORY_LAB_CONFIRM_DISPOSABLE=1 ARTEX_MEMORY_LAB_ENV_FILE="$tmp/env"
export POSTGRES_PASSWORD=unused ARTEX_RUNNER_TOKEN=unused LOG="$tmp/log"
cat > "$tmp/docker" <<'MOCK'
#!/usr/bin/env bash
set -eu
echo "$1 ${*: -1}" >> "$LOG"
case "$1" in
  context) echo "${MOCK_CONTEXT:-default}" ;;
  version) [[ $CASE != offline ]] ;;
  ps)
    case "$CASE" in
      inventory-error) exit 1 ;;
      late-worker)
        if grep -qx stopped "$LOG" && ! grep -qx 'rm container' "$LOG"; then echo container; fi ;;
      remove-error|existing|foreign|unlabelled|label-error) echo container ;;
    esac ;;
  inspect)
    if [[ $2 == --type && $5 == *'{{.State.Pid}}'* ]]; then
      [[ $3 == container && $5 == *'artex.managed_by'* && $5 == *'artex.component'* && $5 == *'artex.task'* ]]
      if [[ $CASE == foreign-worker ]]; then exit 0; fi
      shift 2
    fi
    if [[ ${*: -1} == lab-runner ]]; then
      if [[ $CASE == runner-live ]]; then echo running; else echo exited; fi
    elif [[ $2 == -f ]]; then
      case "$CASE" in
        stopped) echo 'sample-id memory=4294967296 swap=4294967296 pid=0 oom_killed=true exit_code=137' ;;
        late-worker|remove-error) echo sample ;;
        gone) echo 'sample-id memory=4294967296 swap=4294967296 pid=2147483647 oom_killed=false exit_code=0' ;;
        live|replaced|restarted|foreign-worker)
          [[ $3 == *'{{.Id}}'* && $3 == *'{{.State.Pid}}'* && $3 == *'{{.State.StartedAt}}'* ]]
          id=sample-id
          started=2026-01-01T00:00:00Z
          if grep -qx sampled "$LOG"; then
            if [[ $CASE == replaced ]]; then id=other-id; fi
            if [[ $CASE == restarted ]]; then started=2026-01-01T00:00:01Z; fi
          fi
          echo sampled >> "$LOG"
          echo "$id memory=4294967296 swap=4294967296 pid=123 oom_killed=false exit_code=0 started=$started" ;;
        foreign) echo other ;;
        unlabelled) echo '<no value>' ;;
        label-error) exit 1 ;;
      esac
    elif [[ $CASE == lingering ]]; then
      echo container
    elif [[ $CASE == inspect-error ]]; then
      exit 1
    else
      echo 'No such container' >&2
      exit 1
    fi ;;
  rm) [[ $CASE != remove-error ]] ;;
  network)
    case $2 in
      ls)
        [[ $CASE != network-error ]] || exit 1
        if [[ ${*: -1} == label=artex.task ]]; then
          [[ "$*" == *"label=artex.managed_by=artex-runner --filter label=artex.task" ]]
          case "$CASE" in
            all-networks-error) exit 1 ;;
            omitted|network-inspect-error) echo other-network ;;
            late-network|late-worker) if ! grep -qx 'network lab-network' "$LOG"; then echo lab-network; fi ;;
          esac
        elif [[ $CASE == late-worker || $CASE == late-network ]]; then
          [[ "$*" == *"label=artex.managed_by=artex-runner --filter label=artex.task=sample" ]]
          echo lab-network
        fi ;;
      inspect)
        [[ $CASE != network-inspect-error && $4 == '{{index .Labels "artex.task"}}' ]] || exit 1
        if [[ $5 == other-network ]]; then echo omitted-task; else echo sample; fi ;;
      rm) [[ $3 == lab-network ]] ;;
      *) exit 2 ;;
    esac ;;
  compose)
    [[ -n ${ARTEX_RUNNER_TOKEN:-} && -n ${POSTGRES_PASSWORD:-} ]]
    echo "endpoint $DOCKER_HOST $ARTEX_DOCKER_SOCK" >> "$LOG.endpoint"
    case " $* " in
      *" ps "*) echo lab-runner ;;
      *" up "*)
        if [[ $CASE == exported ]]; then
          [[ $ARTEX_RUNNER_TOKEN == unused && $POSTGRES_PASSWORD == unused ]]
        fi
        echo "limit $ARTEX_WORKER_MEMORY_MIB" >> "$LOG" ;;
      *" stop "*) [[ $CASE != stop-error ]] && echo stopped >> "$LOG" ;;
      *" build "*) [[ -s "$ARTEX_MEMORY_LAB_ENV_FILE" ]] ;;
      *" exec "*)
        case "$CASE" in
          offline-delete) exit 1 ;;
          delete-error) echo 500 ;;
          absent) echo 404 ;;
          *) echo 204 ;;
        esac ;;
      *" down "*) ;;
      *) exit 2 ;;
    esac ;;
  *) exit 2 ;;
esac
MOCK
chmod +x "$tmp/docker"
lab() { bash scripts/docker-memory-lab.sh "$@"; }
reject() {
  : > "$LOG"
  if lab "$@" > /dev/null 2>&1 || grep -qx 'compose down' "$LOG"; then
    echo "unexpected success or teardown for $CASE $*" >&2
    exit 1
  fi
}
export CASE=endpoint
(
  unset ARTEX_DOCKER_SOCK
  DOCKER_HOST="unix://$tmp/lab.sock" lab start 4096
  grep -Fxq "endpoint unix://$tmp/lab.sock $tmp/lab.sock" "$LOG.endpoint"
  DOCKER_HOST="tcp://example.invalid:2375" reject start 4096
  DOCKER_CONTEXT=other reject cleanup sample
  MOCK_CONTEXT=other reject prepare
  lab start 4096
  grep -Fxq 'endpoint unix:///var/run/docker.sock /var/run/docker.sock' "$LOG.endpoint"
)
DOCKER_HOST="unix://$tmp/different.sock" reject cleanup sample
[[ ! -s $LOG ]]
ARTEX_DOCKER_SOCK=relative.sock reject start 4096
export CASE=invalid
ARTEX_MEMORY_LAB_CONFIRM_DISPOSABLE=0 reject prepare
[[ ! -s $LOG && ! -e $ARTEX_MEMORY_LAB_ENV_FILE ]]
reject cleanup '../other'
if grep -q '^compose ' "$LOG"; then exit 1; fi
for limit in 0 511 32769 65536 18446744073709552128 4096.0 '1+999' ''; do
  reject start "$limit"
  [[ ! -s $LOG ]]
done
for limit in 512 6144 32768; do
  lab start "$limit"
  grep -qx "limit $limit" "$LOG"
done
for CASE in offline inventory-error existing; do
  reject start 4096
  if grep -q '^compose ' "$LOG"; then exit 1; fi
done
for CASE in foreign unlabelled label-error inventory-error; do
  reject cleanup sample
  if grep -q '^compose ' "$LOG"; then exit 1; fi
done
for CASE in offline-delete delete-error lingering inspect-error; do
  reject cleanup sample
  grep -qx 'compose sample' "$LOG"
done
for CASE in stop-error late-network network-error late-worker; do
  reject cleanup sample
  grep -qx 'compose artex-runner' "$LOG"
done
CASE=late-worker
lab recover sample
grep -qx 'rm container' "$LOG"
grep -qx 'network lab-network' "$LOG"
[[ $(tail -1 "$LOG") == 'compose down' ]]
if [[ $(grep -c '^compose sample' "$LOG") != 1 ]]; then exit 1; fi
for action in cleanup recover; do
  for CASE in omitted all-networks-error network-inspect-error; do
    : > "$LOG"
    if lab "$action" sample > "$tmp/error" 2>&1 || grep -qx 'compose down' "$LOG"; then
      echo "unexpected teardown for $action $CASE" >&2; exit 1
    fi
    if [[ $action == cleanup ]]; then grep -qx stopped "$LOG"; fi
    if [[ $CASE == omitted ]]; then grep -q 'omitted-task' "$tmp/error"
    else grep -qi 'network' "$tmp/error"; fi
  done
done
for CASE in runner-live foreign inventory-error remove-error; do
  reject recover sample
  if [[ $CASE == remove-error ]]; then grep -qx 'rm container' "$LOG"
  elif grep -q '^rm ' "$LOG"; then exit 1
  fi
done
(
  unset ARTEX_RUNNER_TOKEN POSTGRES_PASSWORD
  export ARTEX_MEMORY_LAB_ENV_FILE="$tmp/missing"
  for scenario in missing damaged; do
    if [[ $scenario == damaged ]]; then
      printf 'POSTGRES_PASSWORD=partial\n' > "$ARTEX_MEMORY_LAB_ENV_FILE"
      CASE=late-network
    else
      CASE=late-worker
    fi
    echo stopped > "$LOG"
    lab recover sample
    if [[ $scenario == missing ]]; then
      grep -qx 'rm container' "$LOG"
      [[ ! -e "$ARTEX_MEMORY_LAB_ENV_FILE" ]]
    fi
    grep -qx 'network lab-network' "$LOG"
    [[ $(tail -1 "$LOG") == 'compose down' ]]
    for CASE in runner-live foreign; do
      reject recover sample
      if grep -q '^rm ' "$LOG"; then exit 1; fi
    done
    CASE=ok
    reject start 4096
    reject cleanup sample
    if grep -q '^compose ' "$LOG"; then exit 1; fi
  done
)
# Exercise a running worker without relying on the host's cgroup layout.
# Redirect the script's system paths only in this test copy.
CASE=live
mkdir -p "$tmp/proc/123" "$tmp/cgroup/lab:worker"
printf '1:cpu:/other\n0::/lab:worker\n' > "$tmp/proc/123/cgroup"
printf 'MemAvailable: 4096 kB\n' > "$tmp/proc/meminfo"
printf '137\n' > "$tmp/cgroup/lab:worker/memory.current"
printf 'oom 2\noom_kill 1\n' > "$tmp/cgroup/lab:worker/memory.events"
sed "s|/sys/fs/cgroup|$tmp/cgroup|g; s|/proc/|$tmp/proc/|g" scripts/docker-memory-lab.sh > "$tmp/status.sh"
bash "$tmp/status.sh" status sample > "$tmp/status"
diff -u - "$tmp/status" <<'EXPECTED'
sample-id memory=4294967296 swap=4294967296 pid=123 oom_killed=false exit_code=0 started=2026-01-01T00:00:00Z
--- memory.current
137
--- memory.events
oom 2
oom_kill 1
MemAvailable: 4096 kB
EXPECTED
for CASE in replaced restarted; do
  : > "$LOG"
  if bash "$tmp/status.sh" status sample > "$tmp/status" 2>&1; then
    echo "accepted metrics from a replaced worker" >&2
    exit 1
  fi
  grep -q 'worker changed' "$tmp/status"
  if grep -q '^--- memory.current' "$tmp/status"; then exit 1; fi
done
CASE=foreign-worker
if bash "$tmp/status.sh" status sample > "$tmp/status" 2>&1; then
  echo "accepted an unrelated container with the worker name" >&2
  exit 1
fi
grep -q 'ownership' "$tmp/status"
if grep -q 'sample-id' "$tmp/status"; then exit 1; fi
CASE=gone
lab status sample > "$tmp/status" 2>&1 && exit 1
grep -q 'Worker cgroup v2 unavailable' "$tmp/status"
for CASE in ok absent; do
  : > "$LOG"
  lab cleanup first second
  grep -qx 'inspect artex-worker-first' "$LOG"
  grep -qx 'inspect artex-egress-second' "$LOG"
  grep -qx stopped "$LOG"
  [[ $(tail -1 "$LOG") == 'compose down' ]]
done
CASE=stopped
lab status sample > "$tmp/status" 2>&1 && exit 1
grep -q 'sample-id .*pid=0 oom_killed=true exit_code=137' "$tmp/status"
CASE=random-failure
printf '#!/bin/sh\nexit 1\n' > "$tmp/openssl"
chmod +x "$tmp/openssl"
reject prepare
[[ ! -e $ARTEX_MEMORY_LAB_ENV_FILE ]]
rm "$tmp/openssl"
CASE=exported
lab prepare
[[ -s $ARTEX_MEMORY_LAB_ENV_FILE ]]
lab start 4096
echo 'Docker memory lab tests passed'
