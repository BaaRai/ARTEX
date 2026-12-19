#!/usr/bin/env bash
# Backup the ARTEX database (and optionally the data directory) with rotation.
#
# Usage:
#   scripts/backup.sh [--with-data] [--keep N] [--output-dir DIR]
#
#   --with-data    also archive the bind-mounted data/ directory (worker
#                  artifacts, evidence, skills state) as a tar.gz
#   --keep N       number of db dumps to keep (default 14; data archives rotate
#                  to the same count)
#   --output-dir   where to write (default backups/, relative to the repo root)
#
# The database dump runs inside the postgres compose service, so no psql client
# is needed on the host. Restore into an empty database:
#   gunzip -c backups/artex-db-<ts>.sql.gz | docker compose exec -T postgres \
#     sh -c 'exec psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"'
set -euo pipefail
cd "$(dirname "$0")/.."

usage() { sed -n '2,16p' "$0" | sed -E 's/^# ?//'; }

KEEP=14
OUTPUT_DIR="backups"
WITH_DATA=0
while [ $# -gt 0 ]; do
  case "$1" in
    --keep) KEEP="${2:?}"; shift 2 ;;
    --output-dir) OUTPUT_DIR="${2:?}"; shift 2 ;;
    --with-data) WITH_DATA=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done
# 0* rejects 0, which would make prune delete the dump this run just wrote, and
# leading zeros, which $((KEEP + 1)) would read as octal.
case "$KEEP" in (*[!0-9]*|''|0*) echo "--keep must be a positive integer" >&2; exit 2 ;; esac

# Load POSTGRES_USER and POSTGRES_DB from a Docker Compose .env file without
# executing it as shell. Single-quoted values stay literal; unquoted and
# double-quoted values support $$, simple escapes (\\ and \" in double quotes),
# and $VAR / ${VAR} / ${VAR:-default} references against the environment and
# earlier .env entries. Existing environment variables always win.
dotenv_keys=()
dotenv_vals=()

dotenv_lookup() {
  local name="$1" i
  case "$name" in
    ''|[!A-Za-z_]*|*[!A-Za-z0-9_]*) return 1 ;;
  esac
  if [ -n "${!name+x}" ]; then
    printf '%s' "${!name}"
    return 0
  fi
  for ((i = ${#dotenv_keys[@]} - 1; i >= 0; i--)); do
    if [ "${dotenv_keys[i]}" = "$name" ]; then
      printf '%s' "${dotenv_vals[i]}"
      return 0
    fi
  done
  return 1
}

dotenv_expand_value() {
  local raw="$1" dquoted="$2"
  local out="" i=0 len=${#raw} ch next ref expr default val
  while ((i < len)); do
    ch="${raw:i:1}"
    if [ "$dquoted" -eq 1 ] && [ "$ch" = '\' ] && ((i + 1 < len)); then
      next="${raw:i+1:1}"
      case "$next" in
        '\'|'"'|'$')
          out+="$next"
          i=$((i + 2))
          continue
          ;;
      esac
    fi
    if [ "$ch" = '$' ] && ((i + 1 < len)); then
      next="${raw:i+1:1}"
      if [ "$next" = '$' ]; then
        out+='$'
        i=$((i + 2))
        continue
      fi
      if [ "$next" = '{' ]; then
        expr="${raw:i+2}"
        case "$expr" in
          *'}'*)
            expr="${expr%%'}'*}"
            i=$((i + 3 + ${#expr}))
            case "$expr" in
              *':-'*)
                ref="${expr%%':-'*}"
                default="${expr#*':-'}"
                if val="$(dotenv_lookup "$ref")" && [ -n "$val" ]; then
                  out+="$val"
                else
                  out+="$default"
                fi
                ;;
              *)
                if val="$(dotenv_lookup "$expr")"; then
                  out+="$val"
                fi
                ;;
            esac
            continue
            ;;
        esac
      elif [[ "$next" =~ [A-Za-z_] ]]; then
        expr="${raw:i+1}"
        if [[ "$expr" =~ ^([A-Za-z_][A-Za-z0-9_]*) ]]; then
          ref="${BASH_REMATCH[1]}"
          i=$((i + 1 + ${#ref}))
          if val="$(dotenv_lookup "$ref")"; then
            out+="$val"
          fi
          continue
        fi
      fi
    fi
    out+="$ch"
    i=$((i + 1))
  done
  printf '%s' "$out"
}

dotenv_parse_rhs() {
  local raw="$1"
  local i=0 len=${#raw} ch next buf=""
  raw="${raw#"${raw%%[![:space:]]*}"}"
  len=${#raw}
  case "$raw" in
    \"*)
      i=1
      while ((i < len)); do
        ch="${raw:i:1}"
        if [ "$ch" = '\' ] && ((i + 1 < len)); then
          next="${raw:i+1:1}"
          buf+="$ch$next"
          i=$((i + 2))
          continue
        fi
        if [ "$ch" = '"' ]; then
          dotenv_expand_value "$buf" 1
          return 0
        fi
        buf+="$ch"
        i=$((i + 1))
      done
      dotenv_expand_value "$buf" 1
      ;;
    \'*)
      raw="${raw#\'}"
      buf="${raw%%\'*}"
      printf '%s' "$buf"
      ;;
    *)
      buf="${raw%%[[:space:]]#*}"
      buf="${buf%"${buf##*[![:space:]]}"}"
      dotenv_expand_value "$buf" 0
      ;;
  esac
}

load_dotenv_pg_vars() {
  local line key raw parsed
  [ -f .env ] || return 0
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line%$'\r'}"
    line="${line#"${line%%[![:space:]]*}"}"
    case "$line" in
      ''|'#'*) continue ;;
    esac
    if [[ "$line" =~ ^export[[:space:]]+(.*) ]]; then
      line="${BASH_REMATCH[1]}"
      line="${line#"${line%%[![:space:]]*}"}"
    fi
    case "$line" in
      *=*)
        key="${line%%=*}"
        raw="${line#*=}"
        ;;
      *) continue ;;
    esac
    key="${key%"${key##*[![:space:]]}"}"
    case "$key" in
      ''|[!A-Za-z_]*|*[!A-Za-z0-9_]*) continue ;;
    esac
    case "$key" in
      POSTGRES_USER|POSTGRES_DB)
        parsed="$(dotenv_parse_rhs "$raw")"
        dotenv_keys+=("$key")
        dotenv_vals+=("$parsed")
        ;;
    esac
  done < .env
}

if [ -z "${POSTGRES_USER+x}" ] || [ -z "${POSTGRES_DB+x}" ]; then
  load_dotenv_pg_vars
fi

PGUSER_NAME="${POSTGRES_USER:-}"
if [ -z "${POSTGRES_USER+x}" ]; then
  PGUSER_NAME="$(dotenv_lookup POSTGRES_USER || true)"
fi
PGUSER_NAME="${PGUSER_NAME:-artex}"

PGDATABASE_NAME="${POSTGRES_DB:-}"
if [ -z "${POSTGRES_DB+x}" ]; then
  PGDATABASE_NAME="$(dotenv_lookup POSTGRES_DB || true)"
fi
PGDATABASE_NAME="${PGDATABASE_NAME:-artex}"

mkdir -p "$OUTPUT_DIR"
TS=$(date -u +%Y%m%dT%H%M%SZ)
DB_OUT="$OUTPUT_DIR/artex-db-$TS.sql.gz"
if [ -e "$DB_OUT" ]; then
  echo "refusing to overwrite $DB_OUT" >&2
  exit 1
fi

COMPOSE_CMD=()
detect_compose() {
  local ver
  if docker compose version >/dev/null 2>&1; then
    COMPOSE_CMD=(docker compose)
    return 0
  elif command -v docker-compose >/dev/null 2>&1; then
    ver="$(docker-compose --version 2>/dev/null || true)"
    if [[ "$ver" =~ version[[:space:]]+v?([2-9]|[1-9][0-9]+)\. ]]; then
      COMPOSE_CMD=(docker-compose)
      return 0
    fi
  fi
  return 1
}
detect_compose || { echo "Compose v2 ('docker compose' or standalone 'docker-compose' v2) not found" >&2; exit 1; }

if ! "${COMPOSE_CMD[@]}" exec -T postgres pg_dump -U "$PGUSER_NAME" "$PGDATABASE_NAME" | gzip > "$DB_OUT"; then
  rm -f "$DB_OUT"
  echo "pg_dump failed (is the stack running?)" >&2
  exit 1
fi
gzip -t "$DB_OUT"
echo "wrote $DB_OUT ($(du -h "$DB_OUT" | cut -f1))"

if [ "$WITH_DATA" -eq 1 ]; then
  DATA_OUT="$OUTPUT_DIR/artex-data-$TS.tar.gz"
  # data/ contains files written by the container (root); unreadable ones make
  # tar exit 2. Fail loudly rather than ship a partial archive.
  # Note: with docker-compose.desktop.yml, data lives in a named Docker volume
  # rather than host ./data; back it up via:
  #   docker compose -f docker-compose.yml -f docker-compose.desktop.yml cp artex:/app/data ./data
  # or archive the Compose project's data volume (check names with
  # `docker compose -f docker-compose.yml -f docker-compose.desktop.yml config --volumes`):
  #   docker run --rm -v <project>_data:/from:ro -v "$PWD/backups":/to alpine tar -czf /to/artex-data.tar.gz -C /from .
  if ! tar -czf "$DATA_OUT" data 2>"$OUTPUT_DIR/.tar.err"; then
    rm -f "$DATA_OUT"
    echo "data archive failed (run as root so container-written files are readable):" >&2
    head -5 "$OUTPUT_DIR/.tar.err" >&2
    rm -f "$OUTPUT_DIR/.tar.err"
    exit 1
  fi
  rm -f "$OUTPUT_DIR/.tar.err"
  echo "wrote $DATA_OUT ($(du -h "$DATA_OUT" | cut -f1))"
fi

prune() {
  ls -1t "$OUTPUT_DIR"/$1 2>/dev/null | tail -n +$((KEEP + 1)) | while IFS= read -r old; do
    echo "pruning $old"
    rm -f "$old"
  done
}
prune 'artex-db-*.sql.gz'
[ "$WITH_DATA" -eq 1 ] && prune 'artex-data-*.tar.gz'
echo "backup complete ($KEEP newest kept)"
