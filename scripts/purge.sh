#!/usr/bin/env bash
# Remove runtime traces and installed leftovers from this deployment.
#
# Usage:
#   scripts/purge.sh [options]
#
# Options:
#   -y, --yes             do not ask for confirmation
#   -n, --dry-run         print what would be removed
#       --keep-images     keep locally built Docker images
#       --keep-backups    keep backups/
#       --no-docker       skip Docker cleanup
#       --helm-release R  uninstall Helm release R and delete its kept PVCs and runner objects
#       --namespace NS    Kubernetes namespace for --helm-release (default: default)
#       --systemd         also remove the example app.service and its install dir
#       --systemd-dir D   install directory for --systemd (default: /opt/app)
#   -h, --help            show this help
#
# Removes:
#   - Docker Compose services, volumes and networks; runner-created task
#     containers/networks (managed_by=runner); the local app-pg container/volume;
#     locally built images unless --keep-images is given
#   - repo-local state: data/, keys/, backups/ (unless --keep-backups), .env,
#     config.json and the local panel binary
#   - host temp leftovers: /tmp/exec-* shims, /tmp/norma and /tmp/shell-*.sock
#   - optionally the Helm release/PVCs and the systemd unit/install directory
#
# Stored backups and keys are secrets: keep a copy before running this script if
# you still need the engagement report or encrypted database secrets.
set -euo pipefail
cd "$(dirname "$0")/.."

YES=0
DRY_RUN=0
KEEP_IMAGES=0
KEEP_BACKUPS=0
NO_DOCKER=0
HELM_RELEASE=""
NAMESPACE="default"
SYSTEMD=0
SYSTEMD_DIR="/opt/app"

usage() { sed -n '2,29p' "$0" | sed -E 's/^# ?//'; }

while [ $# -gt 0 ]; do
  case "$1" in
    -y|--yes) YES=1; shift ;;
    -n|--dry-run) DRY_RUN=1; shift ;;
    --keep-images) KEEP_IMAGES=1; shift ;;
    --keep-backups) KEEP_BACKUPS=1; shift ;;
    --no-docker) NO_DOCKER=1; shift ;;
    --helm-release) HELM_RELEASE="${2:?}"; shift 2 ;;
    --namespace) NAMESPACE="${2:?}"; shift 2 ;;
    --systemd) SYSTEMD=1; shift ;;
    --systemd-dir) SYSTEMD_DIR="${2:?}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "purge.sh: unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

say() { printf '%s\n' "$*"; }
warn() { printf 'warning: %s\n' "$*" >&2; }

# run prints a command in dry-run mode and executes it otherwise.
run() {
  if [ "$DRY_RUN" = 1 ]; then
    printf '[dry-run] %s\n' "$*"
  else
    "$@"
  fi
}

run_root() {
  if [ "$DRY_RUN" = 1 ]; then
    printf '[dry-run] %s\n' "$*"
  elif [ "$(id -u)" -eq 0 ]; then
    "$@"
  else
    sudo "$@"
  fi
}

remove_path() {
  local path="$1"
  if [ ! -e "$path" ] && [ ! -L "$path" ]; then
    return 0
  fi
  if [ "$DRY_RUN" = 1 ]; then
    printf '[dry-run] rm -rf %s\n' "$path"
    return 0
  fi
  rm -rf -- "$path" || warn "could not remove $path"
}

compose_project() {
  local name="${COMPOSE_PROJECT_NAME:-}"
  if [ -z "$name" ] && [ -f .env ]; then
    name="$(sed -n 's/^COMPOSE_PROJECT_NAME=//p' .env | tail -n 1 | tr -d '\r' | sed -e 's/^"//' -e 's/"$//' -e "s/^'//" -e "s/'$//")"
  fi
  if [ -z "$name" ]; then
    name="$(basename "$PWD")"
  fi
  name="$(printf '%s' "$name" | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9_-')"
  printf '%s' "${name:-app}"
}

docker_ids() {
  docker "$@" 2>/dev/null || true
}

remove_docker_containers() {
  local ids="$1" id
  [ -n "$ids" ] || return 0
  for id in $ids; do
    if [ "$DRY_RUN" = 1 ]; then
      printf '[dry-run] docker rm -f %s\n' "$id"
    else
      docker rm -f "$id" >/dev/null 2>&1 || true
    fi
  done
}

purge_docker() {
  if ! command -v docker >/dev/null 2>&1; then
    say "docker not found; skipping Docker cleanup"
    return 0
  fi
  local project
  project="$(compose_project)"
  local compose=()
  if docker compose version >/dev/null 2>&1; then
    compose=(docker compose)
  elif command -v docker-compose >/dev/null 2>&1; then
    compose=(docker-compose)
  fi
  local compose_file=""
  if [ -f docker-compose.yml ]; then
    compose_file="docker-compose.yml"
  elif [ -f docker-compose.ghcr.yml ]; then
    compose_file="docker-compose.ghcr.yml"
  fi
  if [ "${#compose[@]}" -gt 0 ] && [ -n "$compose_file" ]; then
    local args=(down --remove-orphans --volumes)
    local dry_args="down --remove-orphans --volumes"
    if [ "$KEEP_IMAGES" = 0 ]; then
      args+=(--rmi local)
      dry_args+=" --rmi local"
    fi
    if [ "$DRY_RUN" = 1 ]; then
      printf '[dry-run] %s -f %s %s\n' "${compose[*]}" "$compose_file" "$dry_args"
    else
      "${compose[@]}" -f "$compose_file" "${args[@]}" >/dev/null 2>&1 || warn "compose down skipped (not running or .env missing)"
    fi
  fi

  # Remove containers and networks created per task by the runner, plus any
  # compose leftovers for this project (including overlay volumes).
  remove_docker_containers "$(docker_ids ps -aq --filter "label=com.docker.compose.project=$project")"
  remove_docker_containers "$(docker_ids ps -aq --filter 'label=managed_by=runner')"
  remove_docker_containers "$(docker_ids ps -aq --filter 'label=artex.managed_by=artex-runner')"
  if docker container inspect app-pg >/dev/null 2>&1; then
    if [ "$DRY_RUN" = 1 ]; then
      printf '[dry-run] docker rm -f app-pg\n'
    else
      docker rm -f app-pg >/dev/null 2>&1 || true
    fi
  fi

  local net
  for net in $(docker_ids network ls -q --filter "label=com.docker.compose.project=$project") \
    $(docker_ids network ls -q --filter 'label=managed_by=runner') \
    $(docker_ids network ls -q --filter 'label=artex.managed_by=artex-runner'); do
    if [ "$DRY_RUN" = 1 ]; then
      printf '[dry-run] docker network rm %s\n' "$net"
    else
      docker network rm "$net" >/dev/null 2>&1 || true
    fi
  done
  local vol
  for vol in $(docker_ids volume ls -q --filter "label=com.docker.compose.project=$project") app-pg; do
    if [ "$DRY_RUN" = 1 ]; then
      printf '[dry-run] docker volume rm %s\n' "$vol"
    elif docker volume inspect "$vol" >/dev/null 2>&1; then
      docker volume rm "$vol" >/dev/null 2>&1 || true
    fi
  done
  if [ "$KEEP_IMAGES" = 0 ]; then
    local image
    for image in panel:local runner:local worker:local egress-proxy:local jepa:local; do
      if [ "$DRY_RUN" = 1 ]; then
        printf '[dry-run] docker rmi %s\n' "$image"
      elif docker image inspect "$image" >/dev/null 2>&1; then
        docker rmi "$image" >/dev/null 2>&1 || true
      fi
    done
  fi
}

purge_helm() {
  [ -n "$HELM_RELEASE" ] || return 0
  if command -v helm >/dev/null 2>&1; then
    run helm uninstall "$HELM_RELEASE" -n "$NAMESPACE" || warn "helm uninstall $HELM_RELEASE failed"
  else
    warn "helm not found; skipping Helm uninstall"
  fi
  if command -v kubectl >/dev/null 2>&1; then
    run kubectl delete pods,services,networkpolicies -n "$NAMESPACE" -l managed_by=runner --ignore-not-found || warn "task object cleanup failed"
    run kubectl delete pvc -n "$NAMESPACE" -l "app.kubernetes.io/instance=$HELM_RELEASE" --ignore-not-found || warn "PVC cleanup failed"
  else
    warn "kubectl not found; skipping Kubernetes cleanup"
  fi
}

purge_systemd() {
  [ "$SYSTEMD" = 1 ] || return 0
  if command -v systemctl >/dev/null 2>&1; then
    run_root systemctl disable --now app.service >/dev/null 2>&1 || true
  fi
  run_root rm -f /etc/systemd/system/app.service
  if command -v systemctl >/dev/null 2>&1; then
    run_root systemctl daemon-reload >/dev/null 2>&1 || true
  fi
  local path
  for path in "$SYSTEMD_DIR/panel" "$SYSTEMD_DIR/config.json" "$SYSTEMD_DIR/data" "$SYSTEMD_DIR/keys"; do
    if [ ! -e "$path" ] && [ ! -L "$path" ]; then
      continue
    fi
    run_root rm -rf -- "$path"
  done
}

if [ "$YES" = 0 ] && [ "$DRY_RUN" = 0 ]; then
  printf 'Remove runtime data, keys, backups, .env/config and Docker/Helm leftovers in %s? [y/N] ' "$PWD"
  read -r reply || reply=""
  case "$reply" in
    y|Y|yes|YES) ;;
    *) say "Aborted."; exit 1 ;;
  esac
fi

if [ "$NO_DOCKER" = 0 ]; then
  purge_docker
fi
purge_helm
purge_systemd

remove_path data
remove_path keys
if [ "$KEEP_BACKUPS" = 0 ]; then
  remove_path backups
fi
remove_path .env
remove_path config.json
remove_path panel

tmp_dir="${TMPDIR:-/tmp}"
for dir in "$tmp_dir"/exec-*; do
  if [ -d "$dir" ] && [ -L "$dir/bash" ]; then
    remove_path "$dir"
  fi
done
remove_path "$tmp_dir/norma"
for sock in "$tmp_dir"/shell-*.sock; do
  if [ -e "$sock" ] || [ -L "$sock" ]; then
    remove_path "$sock"
  fi
done

say "Purge complete."
