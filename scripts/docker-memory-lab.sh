#!/usr/bin/env bash
# Isolated Docker memory lab helper for issue #2413. Run only against a
# disposable Linux Docker daemon and checkout; never against a shared runner
# daemon (Recover discovers containers by global managed labels).
# Usage: source/preserve ARTEX_MEMORY_LAB_ENV_FILE or run prepare first.
set -euo pipefail

ENV_FILE="${ARTEX_MEMORY_LAB_ENV_FILE:-.env.docker-memory-lab}"
valid_id() {
  [[ "$1" =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$ && "$1" != *..* ]] || {
    echo "Invalid lab task ID" >&2
    exit 2
  }
}
preflight_daemon() {
  if [ "${ARTEX_MEMORY_LAB_CONFIRM_DISPOSABLE:-}" != "1" ]; then
    echo "Refusing to run: export ARTEX_MEMORY_LAB_CONFIRM_DISPOSABLE=1 on a disposable daemon" >&2
    exit 2
  fi
  # The CLI, Compose and the runner bind mount must use one local daemon.
  local context="${DOCKER_CONTEXT:-default}"
  if [[ -z ${ARTEX_DOCKER_SOCK:-} && -z ${DOCKER_HOST:-} && -z ${DOCKER_CONTEXT:-} ]]; then
    context="$(docker context show)"
  fi
  local host="${DOCKER_HOST:-}"
  local socket="${ARTEX_DOCKER_SOCK:-${host#unix://}}"
  socket="${socket:-/var/run/docker.sock}"
  if [[ $context != default || $socket != /* || $socket == *:* || ${DOCKER_HOST:-unix://$socket} != "unix://$socket" ]]; then
    echo "Refusing to run: use one absolute local Docker socket and the default context" >&2
    exit 2
  fi
  unset DOCKER_CONTEXT
  export ARTEX_DOCKER_SOCK="$socket" DOCKER_HOST="unix://$socket"
  if ! docker version >/dev/null 2>&1; then
    echo "Refusing to run: Docker daemon at ${socket} is unavailable" >&2
    exit 2
  fi
}
preflight() {
  preflight_daemon
  local existing
  if ! existing="$(docker ps -aq --no-trunc --filter label=artex.managed_by=artex-runner)"; then
    echo "Refusing to run: could not query Docker for managed containers" >&2
    exit 2
  fi
  if [ -n "${existing}" ]; then
    echo "Refusing to run: found existing artex-runner managed containers on this daemon" >&2
    exit 2
  fi
}
managed=()
check_allowed_managed() {
  managed=()
  local allowed="$1" id task
  local existing
  if ! existing="$(docker ps -aq --no-trunc --filter label=artex.managed_by=artex-runner)"; then
    echo "Refusing cleanup: could not query Docker for managed containers" >&2; exit 2
  fi
  for id in ${existing}; do
    if ! task="$(docker inspect -f '{{index .Config.Labels "artex.task"}}' "$id")"; then
      echo "Refusing cleanup: could not inspect managed container $id" >&2; exit 2
    fi
    valid_id "$task"
    case " ${allowed} " in
      *" ${task} "*) managed+=("$id") ;;
      *) echo "Refusing cleanup: unrelated managed container holds task ${task}" >&2; exit 2 ;;
    esac
  done
}
load_env() {
  if [ -f "${ENV_FILE}" ]; then
    local key value
    while IFS='=' read -r key value; do
      case "$key" in
        ARTEX_RUNNER_TOKEN|POSTGRES_PASSWORD)
          if [[ -z ${!key+x} ]]; then export "$key=$value"; fi ;;
        *) echo "Unexpected lab credential entry" >&2; exit 2 ;;
      esac
    done < "${ENV_FILE}"
  fi
  export ARTEX_RUNNER_TOKEN="${ARTEX_RUNNER_TOKEN:?run prepare first or export a lab token}"
  export POSTGRES_PASSWORD="${POSTGRES_PASSWORD:?run prepare first or export a lab password}"
  export ARTEX_CAPTURE_UPSTREAM=''
}
dc() { docker compose --env-file /dev/null -f docker-compose.yml -p memlab "$@"; }
task_networks() {
  docker network ls --no-trunc -q --filter label=artex.managed_by=artex-runner --filter "label=artex.task=$1"
}
finish_cleanup() {
  # Keep the stopped runner for recovery even if the caller omitted a task
  # whose containers are already gone. Shared networks have no task label.
  local networks network task
  if ! networks="$(docker network ls --no-trunc -q --filter label=artex.managed_by=artex-runner --filter label=artex.task)"; then
    echo "Could not list managed task networks" >&2; exit 1
  fi
  for network in $networks; do
    if ! task="$(docker network inspect -f '{{index .Labels "artex.task"}}' "$network")"; then
      echo "Could not inspect managed network $network" >&2; exit 1
    fi
    valid_id "$task"
    echo "Task network remains for $task; use recover" >&2
  done
  [[ -z "$networks" ]] || exit 1
  dc down
}

case "${1:-}" in
  prepare)
    preflight
    if [ ! -f "${ENV_FILE}" ]; then
      umask 077
      token="$(openssl rand -hex 32)"
      password="$(openssl rand -hex 24)"
      [[ -n "$token" && -n "$password" ]] || exit 1
      tmp="$(mktemp "${ENV_FILE}.XXXXXX")"
      trap 'rm -f "$tmp"' EXIT
      printf 'ARTEX_RUNNER_TOKEN=%s\nPOSTGRES_PASSWORD=%s\n' "$token" "$password" > "$tmp"
      [[ ! -d "$ENV_FILE" ]] && ln -n "$tmp" "$ENV_FILE" || exit 1
      rm -f "$tmp"
      trap - EXIT
    fi
    load_env
    dc --profile build-only build artex-runner artex-worker artex-egress-proxy
    ;;
  start)
    [ $# -eq 2 ] || { echo "usage: $0 start <MiB>" >&2; exit 2; }
    # Reject invalid input before runner startup can fall back to its default.
    if ! [[ "$2" =~ ^[0-9]{3,5}$ ]] || (( 10#$2 < 512 || 10#$2 > 32768 )); then
      echo "Expected an integer memory limit from 512 to 32768 MiB" >&2
      exit 2
    fi
    preflight
    load_env
    export ARTEX_WORKER_MEMORY_MIB="$2"
    dc up -d --no-deps --force-recreate --wait artex-runner
    ;;
  status)
    [ $# -eq 2 ] || { echo "usage: $0 status <task-id>" >&2; exit 2; }
    valid_id "$2"
    preflight_daemon
    worker_state() {
      local format result
      format='{{if and (eq (index .Config.Labels "artex.managed_by") "artex-runner")
                       (eq (index .Config.Labels "artex.component") "worker")
                       (eq (index .Config.Labels "artex.task") "'"$1"'")}}'
      format+='{{.Id}} memory={{.HostConfig.Memory}} swap={{.HostConfig.MemorySwap}} pid={{.State.Pid}}'
      format+=' oom_killed={{.State.OOMKilled}} exit_code={{.State.ExitCode}} started={{.State.StartedAt}}{{end}}'
      result="$(docker inspect --type container -f "$format" "artex-worker-$1")" || return 1
      [[ -n "$result" ]] || { echo "Could not verify worker ownership" >&2; return 1; }
      printf '%s\n' "$result"
    }
    state="$(worker_state "$2")"
    echo "$state"
    if ! [[ "$state" =~ pid=([1-9][0-9]*)[[:space:]] ]]; then
      echo "worker artex-worker-$2 not running" >&2
      exit 1
    fi
    pid="${BASH_REMATCH[1]}"
    cg="/sys/fs/cgroup$(awk '/^0::\//{print substr($0, 4); exit}' "/proc/${pid}/cgroup" 2>/dev/null || true)"
    [[ "$cg" != /sys/fs/cgroup && "$cg" != /sys/fs/cgroup/ && -r "$cg/memory.current" ]] || { echo "Worker cgroup v2 unavailable" >&2; exit 1; }
    # A restart can reuse the worker name or PID while we sample its cgroup.
    metrics=()
    for f in memory.current memory.peak memory.max memory.events memory.swap.current memory.swap.max memory.pressure; do
      if [[ -r "$cg/$f" ]]; then metrics+=("--- $f" "$(cat "$cg/$f")"); fi
    done
    after="$(worker_state "$2")"
    [[ $after == "$state" ]] || { echo "worker changed during sampling, retry status" >&2; exit 1; }
    printf '%s\n' "${metrics[@]}"
    grep -E 'MemAvailable|SwapTotal|SwapFree' /proc/meminfo
    if [ -r /proc/pressure/memory ]; then cat /proc/pressure/memory; fi
    ;;
  recover)
    [ $# -ge 2 ] || { echo "usage: $0 recover <task-id> [more task ids...]" >&2; exit 2; }
    preflight_daemon
    # Compose interpolates required variables even for ps/down. Recovery
    # never starts services or calls the authenticated runner API.
    export ARTEX_RUNNER_TOKEN=unused-for-recovery POSTGRES_PASSWORD=unused-for-recovery ARTEX_CAPTURE_UPSTREAM=''
    shift
    for id in "$@"; do valid_id "$id"; done
    # Recovery is only for a stopped lab. Never reopen admission or
    # remove containers by a name that could have been reused.
    runner="$(dc ps --all --quiet artex-runner)"
    [[ -n "$runner" && "$runner" != *$'\n'* ]] || { echo "Expected exactly one lab runner" >&2; exit 2; }
    state="$(docker inspect --type container -f '{{.State.Status}}' "$runner")"
    [[ "$state" == exited ]] || { echo "Expected a stopped lab runner" >&2; exit 2; }
    check_allowed_managed "$*"
    if (( ${#managed[@]} )); then docker rm -f "${managed[@]}"; fi
    preflight
    for id in "$@"; do
      networks="$(task_networks "$id")"
      for network in $networks; do docker network rm "$network"; done
    done
    finish_cleanup
    ;;
  cleanup)
    [ $# -ge 2 ] || { echo "usage: $0 cleanup <task-id> [more task ids...]" >&2; exit 2; }
    preflight_daemon
    load_env
    shift
    for id in "$@"; do valid_id "$id"; done
    check_allowed_managed "$*"
    failed=0
    for id in "$@"; do
      if ! status="$(dc exec -T artex-runner sh -c 'curl -sS -o /dev/null -w "%{http_code}" -X DELETE -H "Authorization: Bearer $ARTEX_RUNNER_TOKEN" "http://127.0.0.1:8789/v1/tasks/$1"' sh "$id")" || [[ "$status" != 2?? && "$status" != 404 ]]; then
        echo "cleanup failed for task $id" >&2; failed=1; continue
      fi
      for cname in "artex-worker-$id" "artex-egress-$id"; do
        if out="$(docker inspect --type container -f '{{.Id}}' "$cname" 2>&1)"; then
          echo "containers for task $id still exist after delete ($cname)" >&2; failed=1
        elif ! grep -qiE 'no such (container|object)' <<<"$out"; then
          echo "could not verify removal of $cname: $out" >&2; failed=1
        fi
      done
    done
    if [ "${failed}" -ne 0 ]; then exit 1; fi
    # Close admission before the last inventory. A concurrent exec may
    # have recreated a worker after the named deletions succeeded.
    dc stop artex-runner
    preflight
    finish_cleanup
    ;;
  *) echo "usage: $0 prepare | start <MiB> | status <task-id> | cleanup <task-id>... | recover <task-id>..." >&2; exit 2 ;;
esac
