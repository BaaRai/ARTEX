#!/usr/bin/env bash
# Sync this checkout with upstream BaaRai/ARTEX, test it, and deploy it.
#
# Usage:
#   scripts/sync-upstream.sh [options]
#
# Options:
#   --skip-merge    skip git fetch/merge (test and deploy current HEAD)
#   --skip-tests    skip Go and web tests
#   --skip-web      skip web tests (Go tests still run)
#   --skip-deploy   skip Docker image builds and stack restart
#   -h, --help      show this help
#
# Environment:
#   ARTEX_UPSTREAM_REMOTE   git remote name (default: artex-upstream)
#   ARTEX_UPSTREAM_URL      upstream URL (default: https://github.com/BaaRai/ARTEX.git)
#   ARTEX_UPSTREAM_BRANCH   upstream branch (default: main)
#   ARTEX_SYNC_COMPOSE_FILE compose file (default: docker-compose.ghcr.yml)
#   ARTEX_SYNC_IMAGE_TAG    image tag (default: patched-<short sha>)
#   ARTEX_SYNC_HEALTH_URL   panel health URL (default: http://127.0.0.1:8787/api/health)
#   ARTEX_SYNC_KEEP_TASKS   set to 1 to keep runner task containers on restart
#
# Migration rule: this fork reserves 0042 for 0042_neutral_admin_username.sql.
# Upstream 0042_frontier_stagnation.sql was renumbered to 0050 in the fork.
# Never edit an applied migration's name or checksum; renumber a colliding
# incoming migration to the next free version (see docs/UPSTREAM_SYNC.md).
set -euo pipefail
cd "$(dirname "$0")/.."

REMOTE="${ARTEX_UPSTREAM_REMOTE:-artex-upstream}"
URL="${ARTEX_UPSTREAM_URL:-https://github.com/BaaRai/ARTEX.git}"
BRANCH="${ARTEX_UPSTREAM_BRANCH:-main}"
COMPOSE_FILE="${ARTEX_SYNC_COMPOSE_FILE:-docker-compose.ghcr.yml}"
HEALTH_URL="${ARTEX_SYNC_HEALTH_URL:-http://127.0.0.1:8787/api/health}"

SKIP_MERGE=0
SKIP_TESTS=0
SKIP_WEB=0
SKIP_DEPLOY=0

usage() { sed -n '2,25p' "$0" | sed -E 's/^# ?//'; }
say() { printf '==> %s\n' "$*"; }
die() { printf 'sync-upstream: %s\n' "$*" >&2; exit 1; }

while [ $# -gt 0 ]; do
  case "$1" in
    --skip-merge) SKIP_MERGE=1; shift ;;
    --skip-tests) SKIP_TESTS=1; shift ;;
    --skip-web) SKIP_WEB=1; shift ;;
    --skip-deploy) SKIP_DEPLOY=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option: $1 (use --help)" ;;
  esac
done

sync_merge() {
  if [ -n "$(git status --porcelain)" ]; then
    die "working tree is dirty; commit or stash changes before merging"
  fi
  if ! git remote get-url "$REMOTE" >/dev/null 2>&1; then
    say "Adding remote $REMOTE -> $URL"
    git remote add "$REMOTE" "$URL"
  fi
  say "Fetching $REMOTE ($URL)"
  git fetch "$REMOTE" --prune --tags
  if ! git show-ref --verify --quiet "refs/remotes/$REMOTE/$BRANCH"; then
    die "upstream branch $REMOTE/$BRANCH not found"
  fi
  if git merge-base --is-ancestor "$REMOTE/$BRANCH" HEAD; then
    say "Already contains $REMOTE/$BRANCH"
    return 0
  fi
  say "Merging $REMOTE/$BRANCH into $(git branch --show-current)"
  if ! git merge --no-ff --no-edit "$REMOTE/$BRANCH"; then
    cat >&2 <<'EOF'
Merge conflicts: resolve them, `git add` the files and `git commit`, then rerun
`scripts/sync-upstream.sh --skip-merge` to test and deploy the result.
EOF
    exit 1
  fi
}

check_migrations() {
  local dups
  dups="$(ls db/migrations 2>/dev/null \
    | sed -n 's/^\([0-9][0-9][0-9][0-9]\)_.*\.sql$/\1/p' \
    | sort | uniq -d || true)"
  if [ -n "$dups" ]; then
    printf 'sync-upstream: duplicate migration version(s): %s\n' "$dups" >&2
    cat >&2 <<'EOF'
Renumber the new upstream migration to the next free version; never edit a
migration already recorded in schema_migrations (see docs/UPSTREAM_SYNC.md).
EOF
    return 1
  fi
}

run_go_tests() {
  command -v go >/dev/null 2>&1 || die "go not found in PATH (use --skip-tests to skip)"
  local -a pkgs=()
  mapfile -t pkgs < <(
    git ls-files '*.go' | while IFS= read -r f; do
      d="$(dirname "$f")"
      if [ "$d" != "." ] && [ -f "$d/go.mod" ]; then
        continue
      fi
      if [ "$d" = "." ]; then
        printf './.\n'
      else
        printf './%s\n' "$d"
      fi
    done | sort -u
  )
  [ "${#pkgs[@]}" -gt 0 ] || die "no Go packages found"
  say "Running Go tests (${#pkgs[@]} packages)"
  # The landlock test copies and executes its test binary; /tmp tmpfs on some
  # hosts returns ETXTBSY, while /var/tmp works. Keep the test umask normal.
  if [ -z "${TMPDIR:-}" ] && [ -d /var/tmp ]; then
    export TMPDIR=/var/tmp
  fi
  ( umask 022; go test -p 1 "${pkgs[@]}" )
}

run_web_tests() {
  [ -f web/package.json ] || return 0
  command -v node >/dev/null 2>&1 || die "node not found in PATH (use --skip-web to skip)"
  command -v npm >/dev/null 2>&1 || die "npm not found in PATH (use --skip-web to skip)"
  if [ ! -d web/node_modules ] || [ web/package-lock.json -nt web/node_modules ]; then
    say "Installing web dependencies"
    ( cd web && npm ci --ignore-scripts )
  fi
  say "Running web tests"
  bash scripts/verify.sh --web-only
}

set_env() {
  local key="$1" value="$2" tmp
  tmp="$(mktemp)"
  awk -v k="$key" -v v="$value" '
    $0 ~ "^" k "=" { print k "=" v; found=1; next }
    { print }
    END { if (!found) print k "=" v }
  ' .env > "$tmp"
  chmod --reference=.env "$tmp" 2>/dev/null || true
  mv "$tmp" .env
}

build_and_restart() {
  command -v docker >/dev/null 2>&1 || die "docker not found in PATH"
  command -v curl >/dev/null 2>&1 || die "curl not found in PATH"
  [ -f "$COMPOSE_FILE" ] || die "compose file not found: $COMPOSE_FILE"
  [ -f .env ] || die ".env not found; cannot configure image tags"
  local full short tag
  full="$(git rev-parse HEAD)"
  short="$(git rev-parse --short HEAD)"
  tag="${ARTEX_SYNC_IMAGE_TAG:-patched-$short}"

  say "Building images with tag $tag"
  docker build --progress=plain -f Dockerfile \
    -t "ghcr.io/baarai/artex:$tag" \
    --build-arg ARTEX_VERSION="$short" --build-arg ARTEX_REVISION="$full" .
  docker build --progress=plain -f Dockerfile.runner \
    -t "ghcr.io/baarai/artex-runner:$tag" \
    --build-arg ARTEX_VERSION="$short" .
  docker build --progress=plain -f Dockerfile.worker \
    -t "ghcr.io/baarai/artex-worker:$tag" .
  docker build --progress=plain -f Dockerfile.egress-proxy \
    -t "ghcr.io/baarai/artex-egress-proxy:$tag" .

  mkdir -p backups
  cp -a .env "backups/env-$(date -u +%Y%m%dT%H%M%SZ).bak"
  set_env ARTEX_IMAGE_TAG "$tag"
  set_env ARTEX_EGRESS_PROXY_IMAGE "ghcr.io/baarai/artex-egress-proxy:$tag"

  say "Restarting stack with $COMPOSE_FILE"
  docker compose -f "$COMPOSE_FILE" stop panel runner
  if [ "${ARTEX_SYNC_KEEP_TASKS:-0}" != 1 ]; then
    # Running tasks keep their old worker/egress containers unless removed;
    # the next exec recreates them from the new images (workspace is preserved).
    docker ps -aq --filter 'label=managed_by=runner' | xargs -r docker rm -f
  fi
  docker compose -f "$COMPOSE_FILE" up -d --force-recreate

  say "Waiting for panel health at $HEALTH_URL"
  local ok=0 i
  for i in $(seq 1 60); do
    if curl -fsS -m 2 "$HEALTH_URL" 2>/dev/null | grep -q '"ok":true'; then
      ok=1
      break
    fi
    sleep 2
  done
  [ "$ok" = 1 ] || die "panel health did not become ok at $HEALTH_URL"
  say "Panel health ok: $(curl -fsS -m 2 "$HEALTH_URL")"

  local token
  token="$(awk -F= '$1 == "ARTEX_RUNNER_TOKEN" { sub(/^[^=]*=/, ""); print; exit }' .env)"
  if [ -n "$token" ]; then
    if docker compose -f "$COMPOSE_FILE" exec -T runner \
      curl -fsS -H "Authorization: Bearer $token" http://127.0.0.1:8789/v1/health \
      | grep -q '"ok":true'; then
      say "Runner health ok"
    else
      die "runner health check failed"
    fi
  fi
}

if [ "$SKIP_MERGE" -eq 0 ]; then
  sync_merge
fi
check_migrations
if [ "$SKIP_TESTS" -eq 0 ]; then
  run_go_tests
  if [ "$SKIP_WEB" -eq 0 ]; then
    run_web_tests
  fi
fi
if [ "$SKIP_DEPLOY" -eq 0 ]; then
  build_and_restart
fi
say "Sync complete at $(git rev-parse --short HEAD)"
