#!/usr/bin/env bash
# Restore ARTEX from a backup set written by scripts/backup.sh.
#
# Usage:
#   scripts/restore.sh [--backup-dir DIR] [--manifest FILE] [--project NAME]
#                      [--http-port N] [--password PASS] [--decrypt PASSPHRASE]
#
#   --backup-dir      directory containing the backup set (default: backups/)
#   --manifest        restore a specific artex-backup-<ts>.json instead of the newest
#   --project         Compose project name for the restore (default: artex-restore).
#                     A separate project means a separate volume namespace, so the
#                     running deployment is never touched.
#   --http-port       host port for the panel (default: 8787, the compose default).
#                     Set this when the original deployment is still running.
#   --password        PostgreSQL password for the restored database. Defaults to
#                     $POSTGRES_PASSWORD, then an interactive prompt.
#   --decrypt         passphrase for the private key that --encrypt produced the
#                     archives with (gpg loopback pinentry). Omit it when the key
#                     is already unlocked in the agent.
#
# The restore recreates the Compose file set recorded in the manifest inside a
# scratch directory, so bind-mount artifacts land under that directory and
# named-volume artifacts land in <project>_<volume> volumes. Encrypted archives
# are decrypted into a temporary directory; the backup set itself is never
# modified. The scratch directory is kept afterwards because it holds the .env
# the restored stack runs with.
set -euo pipefail
cd "$(dirname "$0")/.."

usage() { sed -n '2,26p' "$0" | sed -E 's/^# ?//'; }

info() { printf '\033[36m[RESTORE]\033[0m %s\n' "$*"; }
ok() { printf '\033[32m[OK]\033[0m %s\n' "$*"; }
warn() { printf '\033[33m[WARN]\033[0m %s\n' "$*" >&2; }
die() { printf '\033[31m[FAIL]\033[0m %s\n' "$*" >&2; exit 1; }

BACKUP_DIR="backups"
MANIFEST_FILE=""
PROJECT_NAME="artex-restore"
HTTP_PORT=""
PG_PASSWORD="${POSTGRES_PASSWORD:-}"
DECRYPT_PASSPHRASE=""
while [ $# -gt 0 ]; do
  case "$1" in
    --backup-dir) BACKUP_DIR="${2:?}"; shift 2 ;;
    --manifest) MANIFEST_FILE="${2:?}"; shift 2 ;;
    --project) PROJECT_NAME="${2:?}"; shift 2 ;;
    --http-port) HTTP_PORT="${2:?}"; shift 2 ;;
    --password) PG_PASSWORD="${2:?}"; shift 2 ;;
    --decrypt) DECRYPT_PASSPHRASE="${2:?}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

command -v jq >/dev/null 2>&1 || die "jq is required to read the backup manifest"
command -v docker >/dev/null 2>&1 || die "docker is required"
command -v curl >/dev/null 2>&1 || die "curl is required for the health check"
COMPOSE_CMD=()
if docker compose version >/dev/null 2>&1; then
  COMPOSE_CMD=(docker compose)
elif command -v docker-compose >/dev/null 2>&1 \
  && docker-compose --version 2>/dev/null | grep -Eq 'version[^0-9]*v?([2-9]|[1-9][0-9]+)\.'; then
  COMPOSE_CMD=(docker-compose)
else
  die "Compose v2 ('docker compose' or standalone 'docker-compose' v2) is required"
fi

# Never restore into the project the checkout itself deploys as: down -v would
# destroy the live volumes.
ACTIVE_PROJECT="${COMPOSE_PROJECT_NAME:-}"
if [ -z "$ACTIVE_PROJECT" ] && [ -f .env ]; then
  ACTIVE_PROJECT="$(grep -E '^[[:space:]]*(export[[:space:]]+)?COMPOSE_PROJECT_NAME[[:space:]]*[=:]' .env 2>/dev/null | tail -n1 | sed -E 's/^[^=:]*[=:][[:space:]]*//' | tr -d "[:space:]'\"" || true)"
fi
ACTIVE_PROJECT="${ACTIVE_PROJECT:-$(basename "$PWD" | tr '[:upper:]' '[:lower:]')}"
case "$PROJECT_NAME" in
  ''|*[!a-z0-9_-]*) die "--project must be lowercase letters, digits, '-' or '_'" ;;
esac
[ "$PROJECT_NAME" != "$ACTIVE_PROJECT" ] \
  || die "refusing to restore into '$PROJECT_NAME': that is the active project's name; pick another --project"

if [ -n "$MANIFEST_FILE" ]; then
  [ -f "$MANIFEST_FILE" ] || die "manifest not found: $MANIFEST_FILE"
else
  [ -d "$BACKUP_DIR" ] || die "backup directory not found: $BACKUP_DIR"
  MANIFEST_FILE="$(ls -1t "$BACKUP_DIR"/artex-backup-*.json 2>/dev/null | head -1)"
  [ -n "$MANIFEST_FILE" ] || die "no backup manifest found in $BACKUP_DIR"
fi
MANIFEST_DIR="$(cd "$(dirname "$MANIFEST_FILE")" && pwd)"
BACKUP_DIR="$MANIFEST_DIR"
info "using backup manifest: $MANIFEST_FILE"

MANIFEST_VERSION="$(jq -r '.version' "$MANIFEST_FILE")"
[ "$MANIFEST_VERSION" = "1" ] || die "unsupported backup manifest version: $MANIFEST_VERSION"

DB_FILE="$(jq -r '.database.file' "$MANIFEST_FILE")"
DB_USER="$(jq -r '.database.user' "$MANIFEST_FILE")"
DB_NAME="$(jq -r '.database.name' "$MANIFEST_FILE")"
ARTEX_VER="$(jq -r '.artex.version // "unknown"' "$MANIFEST_FILE")"
ARTEX_REV="$(jq -r '.artex.revision // "unknown"' "$MANIFEST_FILE")"
BACKUP_TS="$(jq -r '.timestamp' "$MANIFEST_FILE")"
ENCRYPTED="$(jq -r '.encrypted' "$MANIFEST_FILE")"
COMPOSE_FILES=()
while IFS= read -r _cf; do
  [ -n "$_cf" ] && COMPOSE_FILES+=("$_cf")
done < <(jq -r '.compose.files[]?' "$MANIFEST_FILE")
[ "${#COMPOSE_FILES[@]}" -gt 0 ] || COMPOSE_FILES=(docker-compose.yml)

DATA_FILE="$(jq -r '.data.file // empty' "$MANIFEST_FILE")"
DATA_TYPE="$(jq -r '.data.source.type // empty' "$MANIFEST_FILE")"
DATA_LOGICAL="$(jq -r '.data.source.logical // empty' "$MANIFEST_FILE")"
KEYS_FILE="$(jq -r '.keys.file // empty' "$MANIFEST_FILE")"
KEYS_TYPE="$(jq -r '.keys.source.type // empty' "$MANIFEST_FILE")"
KEYS_LOGICAL="$(jq -r '.keys.source.logical // empty' "$MANIFEST_FILE")"
SKILLS_FILE="$(jq -r '.skills.file // empty' "$MANIFEST_FILE")"
SKILLS_TYPE="$(jq -r '.skills.source.type // empty' "$MANIFEST_FILE")"
SKILLS_LOGICAL="$(jq -r '.skills.source.logical // empty' "$MANIFEST_FILE")"

info "backup of ARTEX $ARTEX_VER ($ARTEX_REV) from $BACKUP_TS"
info "compose files: ${COMPOSE_FILES[*]}"
[ "$ENCRYPTED" = "true" ] && info "backup is gpg-encrypted"

# An incomplete backup is still restorable, but say exactly what is missing so
# the operator knows secrets or evidence will not come back.
if [ -z "$DATA_FILE" ]; then
  warn "this backup does not include data/ (task artifacts, evidence, transcripts)"
fi
if [ -z "$KEYS_FILE" ]; then
  warn "this backup does not include keys/ — secrets encrypted at rest (secret.key) cannot be restored"
elif ! tar -tzf "$BACKUP_DIR/$KEYS_FILE" 2>/dev/null | grep -Eq '(^|/)secret\.key$'; then
  warn "keys archive does not contain secret.key — encrypted secrets may not decrypt after restore"
fi
if [ -z "$SKILLS_FILE" ]; then
  info "skills/ not included; the restored stack uses the image-baked or empty skills dir"
fi

# ── Materialise artifacts (decrypt into a scratch dir; never modify backups) ──
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/artex-restore-work.XXXXXX")"
trap 'rm -rf "$WORK_DIR"' EXIT

GPG_ARGS=(--batch --yes --pinentry-mode loopback)
[ -n "$DECRYPT_PASSPHRASE" ] && GPG_ARGS+=(--passphrase "$DECRYPT_PASSPHRASE")

# artifact_path <relpath> -> prints the usable archive path, verifying integrity.
artifact_path() {
  local rel="$1" src="$BACKUP_DIR/$1" out base
  [ -f "$src" ] || die "backup file listed in the manifest is missing: $src"
  if [[ "$rel" == *.gpg ]]; then
    command -v gpg >/dev/null 2>&1 || die "gpg is required to decrypt $rel"
    base="${rel%.gpg}"
    out="$WORK_DIR/$base"
    info "decrypting $rel"
    gpg "${GPG_ARGS[@]}" --output "$out" "$src" \
      || die "decryption failed for $rel (wrong --decrypt passphrase or missing secret key?)"
  else
    out="$src"
  fi
  case "${out##*.}" in
    gz)
      gzip -t "$out" 2>/dev/null || die "archive failed its integrity check: $rel"
      ;;
  esac
  case "$out" in
    *.tar.gz) tar -tzf "$out" >/dev/null 2>&1 || die "archive failed its integrity check: $rel" ;;
  esac
  printf '%s' "$out"
}

DB_PATH="$(artifact_path "$DB_FILE")"
DATA_PATH=""
KEYS_PATH=""
SKILLS_PATH=""
[ -n "$DATA_FILE" ] && DATA_PATH="$(artifact_path "$DATA_FILE")"
[ -n "$KEYS_FILE" ] && KEYS_PATH="$(artifact_path "$KEYS_FILE")"
[ -n "$SKILLS_FILE" ] && SKILLS_PATH="$(artifact_path "$SKILLS_FILE")"

# srcdir_for <path> -> directory to bind-mount when extracting a volume archive.
srcdir_for() {
  case "$1" in
    "$WORK_DIR"/*) printf '%s' "$WORK_DIR" ;;
    *) printf '%s' "$BACKUP_DIR" ;;
  esac
}

# ── Scratch deployment ─────────────────────────────────────────────────
RESTORE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/artex-restore.XXXXXX")"
info "restore directory: $RESTORE_DIR"

for f in "${COMPOSE_FILES[@]}"; do
  [ -f "$f" ] || die "compose file recorded in the manifest is missing from this checkout: $f"
  cp "$f" "$RESTORE_DIR/$(basename "$f")"
done

cp .env.example "$RESTORE_DIR/.env"

sed_escape() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//&/\\&}"
  s="${s//|/\\|}"
  printf '%s' "$s"
}
set_env_line() { # $1 key, $2 value
  sed -i.bak "s|^$1=.*|$1=$(sed_escape "$2")|" "$RESTORE_DIR/.env"
  rm -f "$RESTORE_DIR/.env.bak"
}

if [ -z "$PG_PASSWORD" ]; then
  printf 'PostgreSQL password for the restored database: ' >&2
  read -rs PG_PASSWORD
  printf '\n' >&2
fi
[ -n "$PG_PASSWORD" ] || die "a PostgreSQL password is required (--password or POSTGRES_PASSWORD)"

set_env_line POSTGRES_PASSWORD "$PG_PASSWORD"
set_env_line POSTGRES_USER "$DB_USER"
set_env_line POSTGRES_DB "$DB_NAME"
set_env_line ARTEX_RUNNER_TOKEN "$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')"

if [ -n "$HTTP_PORT" ]; then
  case "$HTTP_PORT" in
    ''|*[!0-9]*) die "--http-port must be a number" ;;
  esac
  for f in "$RESTORE_DIR"/*.yml; do
    sed -i.bak "s|8787:8787|$HTTP_PORT:8787|g" "$f"
    rm -f "$f.bak"
  done
fi

RC=("${COMPOSE_CMD[@]}" -p "$PROJECT_NAME")
for f in "${COMPOSE_FILES[@]}"; do
  RC+=(-f "$RESTORE_DIR/$(basename "$f")")
done

# Resolve the restore project's own volume names and pick an image that carries
# tar (the postgres service image is guaranteed present once the stack ran).
"${RC[@]}" config --format json >"$WORK_DIR/resolved.json" 2>"$WORK_DIR/config.err" \
  || { cat "$WORK_DIR/config.err" >&2; die "cannot resolve the restore Compose configuration"; }
ARCHIVER_IMAGE="$(jq -r '.services.postgres.image // "alpine"' "$WORK_DIR/resolved.json")"
volume_name_for() { # $1 logical volume name
  jq -r --arg l "$1" '.volumes[$l].name // empty' "$WORK_DIR/resolved.json"
}

# A dedicated restore project may already exist from an earlier attempt; drop
# it (and its volumes, including ones left without containers) so the restore
# starts from empty state. The project-name guard above keeps this away from
# the live deployment.
info "clearing any existing project $PROJECT_NAME"
"${RC[@]}" down -v --remove-orphans >/dev/null 2>&1 || true

# ── PostgreSQL ─────────────────────────────────────────────────────────
info "starting PostgreSQL in project $PROJECT_NAME"
"${RC[@]}" up -d postgres

info "waiting for PostgreSQL"
pg_ready=0
for _ in $(seq 1 60); do
  if "${RC[@]}" exec -T postgres pg_isready -U "$DB_USER" -d "$DB_NAME" >/dev/null 2>&1; then
    pg_ready=1
    break
  fi
  sleep 2
done
[ "$pg_ready" -eq 1 ] || die "PostgreSQL did not become ready"

info "restoring database $DB_NAME"
"${RC[@]}" exec -T postgres psql -U "$DB_USER" -d postgres \
  -c "DROP DATABASE IF EXISTS \"$DB_NAME\"" >/dev/null
"${RC[@]}" exec -T postgres psql -U "$DB_USER" -d postgres \
  -c "CREATE DATABASE \"$DB_NAME\"" >/dev/null
gunzip -c "$DB_PATH" | "${RC[@]}" exec -T postgres psql -U "$DB_USER" -d "$DB_NAME" -v ON_ERROR_STOP=1 \
  || die "database restore failed"

# ── State directories ──────────────────────────────────────────────────
# Volume artifacts are extracted before the panel first starts so it finds the
# restored secret.key instead of generating a new one.
restore_state_dir() { # $1 label, $2 archive path, $3 source type, $4 logical volume
  local label="$1" path="$2" stype="$3" logical="$4" vol dest srcdir base
  [ -n "$path" ] || return 0
  base="$(basename "$path")"
  case "$stype" in
    named-volume)
      vol="$(volume_name_for "$logical")"
      [ -n "$vol" ] || die "$label was backed up from named volume '$logical', but the restore Compose set has no such volume (manifest compose.files: ${COMPOSE_FILES[*]})"
      srcdir="$(srcdir_for "$path")"
      info "restoring $label into volume $vol"
      docker volume create "$vol" >/dev/null
      docker run --rm -v "$vol:/to" -v "$srcdir:/from:ro" "$ARCHIVER_IMAGE" \
        tar -xzf "/from/$base" -C /to || die "failed to restore $label into volume $vol"
      ;;
    bind-mount)
      dest="$RESTORE_DIR/$label"
      mkdir -p "$dest"
      info "restoring $label into $dest"
      tar -xzf "$path" -C "$dest" || die "failed to restore $label"
      ;;
    *)
      die "unknown source type '$stype' for $label in the manifest"
      ;;
  esac
}

restore_state_dir "data" "$DATA_PATH" "$DATA_TYPE" "$DATA_LOGICAL"
restore_state_dir "keys" "$KEYS_PATH" "$KEYS_TYPE" "$KEYS_LOGICAL"
restore_state_dir "skills" "$SKILLS_PATH" "$SKILLS_TYPE" "$SKILLS_LOGICAL"

# ── Start the stack ────────────────────────────────────────────────────
info "starting the restored stack"
"${RC[@]}" up -d

PANEL_PORT="${HTTP_PORT:-8787}"
info "waiting for the panel on port $PANEL_PORT"
panel_ready=0
for _ in $(seq 1 90); do
  if curl -fsS --max-time 5 "http://127.0.0.1:$PANEL_PORT/api/health" >/dev/null 2>&1; then
    panel_ready=1
    break
  fi
  sleep 2
done
[ "$panel_ready" -eq 1 ] || warn "panel health check did not pass yet; inspect with: ${RC[*]} logs -f artex"

ok "restore complete"
info "project: $PROJECT_NAME   directory: $RESTORE_DIR   panel: http://127.0.0.1:$PANEL_PORT"
info "the original deployment was not modified"
info "to inspect: ${RC[*]} ps"
info "to adopt the restore as the main deployment: stop the original, copy $RESTORE_DIR/.env over .env, then run the same compose files with -p <project>"
