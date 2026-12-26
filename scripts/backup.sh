#!/usr/bin/env bash
# Backup the ARTEX database and optional state directories with rotation.
#
# Usage:
#   scripts/backup.sh [--with-data] [--with-keys] [--with-skills] [--encrypt KEY] [--keep N] [--output-dir DIR]
#
#   --with-data    also archive the data/ state (worker artifacts, evidence,
#                  transcripts) — bind mount or Compose named volume
#   --with-keys    also archive the keys/ directory (jwt.key, secret.key).
#                  Required to restore secrets encrypted at rest
#   --with-skills  also archive the skills/ directory (named volume on the
#                  Docker Desktop overlay, bind mount ./skills otherwise;
#                  skipped when the deployment has no /app/skills mount)
#   --encrypt KEY  gpg-encrypt every archive to KEY (key ID or recipient
#                  email); the matching secret key is needed to restore
#   --keep N       backups of each kind to keep (default 14)
#   --output-dir   where to write (default backups/, relative to the repo root)
#
# Each run writes a JSON manifest (artex-backup-<ts>.json) recording the
# ARTEX revision, the resolved Compose file set and each artifact's source
# (bind path or named volume). Restore with scripts/restore.sh.
#
# Consistency: the Postgres dump is transactionally consistent, but the
# data/keys/skills archives are crash-consistent snapshots. For a coherent
# set, stop the writers first: docker compose stop artex artex-runner
#
# The database dump runs inside the postgres compose service, so no psql client
# is needed on the host.
set -euo pipefail
cd "$(dirname "$0")/.."

usage() { sed -n '2,28p' "$0" | sed -E 's/^# ?//'; }

KEEP=14
OUTPUT_DIR="backups"
WITH_DATA=0
WITH_KEYS=0
WITH_SKILLS=0
ENCRYPT_KEY=""
while [ $# -gt 0 ]; do
  case "$1" in
    --keep) KEEP="${2:?}"; shift 2 ;;
    --output-dir) OUTPUT_DIR="${2:?}"; shift 2 ;;
    --with-data) WITH_DATA=1; shift ;;
    --with-keys) WITH_KEYS=1; shift ;;
    --with-skills) WITH_SKILLS=1; shift ;;
    --encrypt) ENCRYPT_KEY="${2:?}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done
# 0* rejects 0, which would make prune delete the dump this run just wrote, and
# leading zeros, which $((KEEP + 1)) would read as octal.
case "$KEEP" in (*[!0-9]*|''|0*) echo "--keep must be a positive integer" >&2; exit 2 ;; esac

# Load POSTGRES_USER and POSTGRES_DB from a Docker Compose .env file without
# executing it as shell. Supports KEY=value and KEY: value records, keeps
# single-quoted values literal, and supports $$, simple escapes (\\, \", and \$
# in double quotes), and $VAR / ${VAR} / ${VAR:-default} / ${VAR-default} /
# ${VAR:?err} / ${VAR?err} / ${VAR:+alt} / ${VAR+alt} against the inherited
# environment and earlier .env entries. Fails closed on unsupported or malformed
# variable syntax instead of silently falling back to artex. Existing
# environment variables always win, matching Docker Compose interpolation.
dotenv_keys=()
dotenv_vals=()
dotenv_ok=()

# Read exported process environment via printenv so parser-local variables
# (name, raw, expr, default, etc.) can never shadow a referenced variable.
dotenv_env_get() {
  local _deg_out
  if _deg_out="$(printenv "$1" 2>/dev/null && printf '.')"; then
    _deg_out="${_deg_out%.}"
    _deg_out="${_deg_out%$'\n'}"
    printf '%s' "$_deg_out"
    return 0
  fi
  return 1
}

dotenv_lookup() {
  local _dl_name="$1"
  local _dl_i
  case "$_dl_name" in
    ''|[!A-Za-z_]*|*[!A-Za-z0-9_]*) return 1 ;;
  esac
  if dotenv_env_get "$_dl_name"; then
    return 0
  fi
  for ((_dl_i = ${#dotenv_keys[@]} - 1; _dl_i >= 0; _dl_i--)); do
    if [ "${dotenv_keys[_dl_i]}" = "$_dl_name" ]; then
      if [ "${dotenv_ok[_dl_i]}" != "1" ]; then
        echo "failed to resolve referenced variable $_dl_name from .env" >&2
        return 2
      fi
      printf '%s' "${dotenv_vals[_dl_i]}"
      return 0
    fi
  done
  return 1
}

# Find the index of the '}' matching the '{' immediately before _dfb_start.
dotenv_find_close_brace() {
  local _dfb_s="$1"
  local _dfb_start="$2"
  local _dfb_len _dfb_i _dfb_depth=1 _dfb_ch _dfb_next
  _dfb_len=${#_dfb_s}
  _dfb_i="$_dfb_start"
  while ((_dfb_i < _dfb_len)); do
    _dfb_ch="${_dfb_s:_dfb_i:1}"
    if [ "$_dfb_ch" = '$' ] && ((_dfb_i + 1 < _dfb_len)); then
      _dfb_next="${_dfb_s:_dfb_i+1:1}"
      if [ "$_dfb_next" = '$' ]; then
        _dfb_i=$((_dfb_i + 2))
        continue
      fi
      if [ "$_dfb_next" = '{' ]; then
        _dfb_depth=$((_dfb_depth + 1))
        _dfb_i=$((_dfb_i + 2))
        continue
      fi
    fi
    if [ "$_dfb_ch" = '}' ]; then
      _dfb_depth=$((_dfb_depth - 1))
      if [ "$_dfb_depth" -eq 0 ]; then
        printf '%s' "$_dfb_i"
        return 0
      fi
    fi
    _dfb_i=$((_dfb_i + 1))
  done
  return 1
}

dotenv_expand_value() {
  local _dev_raw="$1"
  local _dev_dq="$2"
  local _dev_depth="${3:-0}"
  local _dev_out="" _dev_i=0 _dev_len _dev_ch _dev_next _dev_end
  local _dev_expr _dev_ref _dev_op _dev_arg _dev_val _dev_found _dev_rc
  if [ "$_dev_depth" -gt 16 ]; then
    echo "dotenv interpolation exceeded maximum nesting depth" >&2
    return 1
  fi
  _dev_len=${#_dev_raw}
  while ((_dev_i < _dev_len)); do
    _dev_ch="${_dev_raw:_dev_i:1}"
    if [ "$_dev_dq" -eq 1 ] && [ "$_dev_ch" = '\' ] && ((_dev_i + 1 < _dev_len)); then
      _dev_next="${_dev_raw:_dev_i+1:1}"
      case "$_dev_next" in
        '\'|'"'|'$')
          _dev_out+="$_dev_next"
          _dev_i=$((_dev_i + 2))
          continue
          ;;
      esac
    fi
    if [ "$_dev_ch" = '$' ] && ((_dev_i + 1 < _dev_len)); then
      _dev_next="${_dev_raw:_dev_i+1:1}"
      if [ "$_dev_next" = '$' ]; then
        _dev_out+='$'
        _dev_i=$((_dev_i + 2))
        continue
      fi
      if [ "$_dev_next" = '{' ]; then
        if ! _dev_end="$(dotenv_find_close_brace "$_dev_raw" "$((_dev_i + 2))")"; then
          echo "unclosed \${...} expression in .env" >&2
          return 1
        fi
        _dev_expr="${_dev_raw:_dev_i+2:$((_dev_end - _dev_i - 2))}"
        _dev_i=$((_dev_end + 1))
        if [[ "$_dev_expr" =~ ^([A-Za-z_][A-Za-z0-9_]*)(:-|:\?|:\+|-|\?|\+) ]]; then
          _dev_ref="${BASH_REMATCH[1]}"
          _dev_op="${BASH_REMATCH[2]}"
          _dev_arg="${_dev_expr:${#BASH_REMATCH[0]}}"
          _dev_found=0
          _dev_rc=0
          _dev_val="$(dotenv_lookup "$_dev_ref" && printf '.')" || _dev_rc=$?
          if [ "$_dev_rc" -eq 2 ]; then
            return 1
          fi
          if [ "$_dev_rc" -eq 0 ]; then
            _dev_val="${_dev_val%.}"
            _dev_found=1
          fi
          case "$_dev_op" in
            ':-')
              if [ "$_dev_found" -eq 1 ] && [ -n "$_dev_val" ]; then
                _dev_out+="$_dev_val"
              else
                _dev_val="$(dotenv_expand_value "$_dev_arg" "$_dev_dq" "$((_dev_depth + 1))" && printf '.')" || return 1
                _dev_out+="${_dev_val%.}"
              fi
              ;;
            '-')
              if [ "$_dev_found" -eq 1 ]; then
                _dev_out+="$_dev_val"
              else
                _dev_val="$(dotenv_expand_value "$_dev_arg" "$_dev_dq" "$((_dev_depth + 1))" && printf '.')" || return 1
                _dev_out+="${_dev_val%.}"
              fi
              ;;
            ':?')
              if [ "$_dev_found" -eq 1 ] && [ -n "$_dev_val" ]; then
                _dev_out+="$_dev_val"
              else
                if [ -n "$_dev_arg" ]; then
                  _dev_val="$(dotenv_expand_value "$_dev_arg" "$_dev_dq" "$((_dev_depth + 1))" && printf '.')" || return 1
                  echo "required variable $_dev_ref in .env: ${_dev_val%.}" >&2
                else
                  echo "required variable $_dev_ref is unset or empty in .env" >&2
                fi
                return 1
              fi
              ;;
            '?')
              if [ "$_dev_found" -eq 1 ]; then
                _dev_out+="$_dev_val"
              else
                if [ -n "$_dev_arg" ]; then
                  _dev_val="$(dotenv_expand_value "$_dev_arg" "$_dev_dq" "$((_dev_depth + 1))" && printf '.')" || return 1
                  echo "required variable $_dev_ref in .env: ${_dev_val%.}" >&2
                else
                  echo "required variable $_dev_ref is unset in .env" >&2
                fi
                return 1
              fi
              ;;
            ':+')
              if [ "$_dev_found" -eq 1 ] && [ -n "$_dev_val" ]; then
                _dev_val="$(dotenv_expand_value "$_dev_arg" "$_dev_dq" "$((_dev_depth + 1))" && printf '.')" || return 1
                _dev_out+="${_dev_val%.}"
              fi
              ;;
            '+')
              if [ "$_dev_found" -eq 1 ]; then
                _dev_val="$(dotenv_expand_value "$_dev_arg" "$_dev_dq" "$((_dev_depth + 1))" && printf '.')" || return 1
                _dev_out+="${_dev_val%.}"
              fi
              ;;
          esac
        elif [[ "$_dev_expr" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then
          _dev_rc=0
          _dev_val="$(dotenv_lookup "$_dev_expr" && printf '.')" || _dev_rc=$?
          if [ "$_dev_rc" -eq 2 ]; then
            return 1
          fi
          if [ "$_dev_rc" -eq 0 ]; then
            _dev_out+="${_dev_val%.}"
          fi
        else
          echo "unsupported interpolation syntax in .env: \${$_dev_expr}" >&2
          return 1
        fi
        continue
      elif [[ "$_dev_next" =~ [A-Za-z_] ]]; then
        _dev_expr="${_dev_raw:_dev_i+1}"
        if [[ "$_dev_expr" =~ ^([A-Za-z_][A-Za-z0-9_]*) ]]; then
          _dev_ref="${BASH_REMATCH[1]}"
          _dev_i=$((_dev_i + 1 + ${#_dev_ref}))
          _dev_rc=0
          _dev_val="$(dotenv_lookup "$_dev_ref" && printf '.')" || _dev_rc=$?
          if [ "$_dev_rc" -eq 2 ]; then
            return 1
          fi
          if [ "$_dev_rc" -eq 0 ]; then
            _dev_out+="${_dev_val%.}"
          fi
          continue
        fi
      fi
    fi
    _dev_out+="$_dev_ch"
    _dev_i=$((_dev_i + 1))
  done
  printf '%s' "$_dev_out"
}

dotenv_valid_quote_suffix() {
  local _dvqs_rest="$1"
  _dvqs_rest="${_dvqs_rest#"${_dvqs_rest%%[! $'\t']*}"}"
  case "$_dvqs_rest" in
    ''|'#'*) return 0 ;;
    *) return 2 ;;
  esac
}

dotenv_parse_rhs() {
  local _dpr_raw="$1"
  local _dpr_i=0 _dpr_len _dpr_ch _dpr_next _dpr_buf=""
  _dpr_raw="${_dpr_raw#"${_dpr_raw%%[![:space:]]*}"}"
  _dpr_len=${#_dpr_raw}
  case "$_dpr_raw" in
    \"*)
      _dpr_i=1
      while ((_dpr_i < _dpr_len)); do
        _dpr_ch="${_dpr_raw:_dpr_i:1}"
        if [ "$_dpr_ch" = '\' ] && ((_dpr_i + 1 < _dpr_len)); then
          _dpr_next="${_dpr_raw:_dpr_i+1:1}"
          _dpr_buf+="$_dpr_ch$_dpr_next"
          _dpr_i=$((_dpr_i + 2))
          continue
        fi
        if [ "$_dpr_ch" = '"' ]; then
          dotenv_valid_quote_suffix "${_dpr_raw:_dpr_i+1}" || return 2
          dotenv_expand_value "$_dpr_buf" 1 0
          return $?
        fi
        _dpr_buf+="$_dpr_ch"
        _dpr_i=$((_dpr_i + 1))
      done
      return 2
      ;;
    \'*)
      _dpr_raw="${_dpr_raw#\'}"
      case "$_dpr_raw" in
        *\'*)
          dotenv_valid_quote_suffix "${_dpr_raw#*\'}" || return 2
          _dpr_buf="${_dpr_raw%%\'*}"
          printf '%s' "$_dpr_buf"
          return 0
          ;;
        *) return 2 ;;
      esac
      ;;
    '#'*)
      printf '%s' ""
      ;;
    *)
      _dpr_buf="${_dpr_raw%%[[:space:]]#*}"
      _dpr_buf="${_dpr_buf%"${_dpr_buf##*[![:space:]]}"}"
      dotenv_expand_value "$_dpr_buf" 0 0
      ;;
  esac
}

# Report 0 when a quoted RHS string contains its closing quote, else 1.
dotenv_quote_closed() {
  local _dqc_raw="$1"
  local _dqc_quote="$2"
  local _dqc_i=1 _dqc_len _dqc_ch
  _dqc_len=${#_dqc_raw}
  if [ "$_dqc_quote" = "'" ]; then
    case "${_dqc_raw#\'}" in
      *\'*) return 0 ;;
      *) return 1 ;;
    esac
  fi
  while ((_dqc_i < _dqc_len)); do
    _dqc_ch="${_dqc_raw:_dqc_i:1}"
    if [ "$_dqc_ch" = '\' ] && ((_dqc_i + 1 < _dqc_len)); then
      _dqc_i=$((_dqc_i + 2))
      continue
    fi
    if [ "$_dqc_ch" = '"' ]; then
      return 0
    fi
    _dqc_i=$((_dqc_i + 1))
  done
  return 1
}

load_dotenv_pg_vars() {
  local _ld_line _ld_key _ld_raw _ld_trimmed _ld_quote _ld_next _ld_parsed _ld_rc
  [ -f .env ] || return 0
  while IFS= read -r _ld_line || [ -n "$_ld_line" ]; do
    _ld_line="${_ld_line%$'\r'}"
    _ld_line="${_ld_line#"${_ld_line%%[![:space:]]*}"}"
    case "$_ld_line" in
      ''|'#'*) continue ;;
    esac
    if [[ "$_ld_line" =~ ^export[[:space:]]+(.*) ]]; then
      _ld_line="${BASH_REMATCH[1]}"
      _ld_line="${_ld_line#"${_ld_line%%[![:space:]]*}"}"
    fi
    if [[ "$_ld_line" =~ ^([A-Za-z_][A-Za-z0-9_]*)[[:space:]]*= ]]; then
      _ld_key="${BASH_REMATCH[1]}"
      _ld_raw="${_ld_line:${#BASH_REMATCH[0]}}"
    elif [[ "$_ld_line" =~ ^([A-Za-z_][A-Za-z0-9_]*)[[:space:]]*:([[:space:]]|$) ]]; then
      _ld_key="${BASH_REMATCH[1]}"
      _ld_raw="${_ld_line:${#BASH_REMATCH[0]}}"
    else
      continue
    fi
    _ld_trimmed="${_ld_raw#"${_ld_raw%%[![:space:]]*}"}"
    _ld_quote=""
    case "$_ld_trimmed" in
      \"*) _ld_quote='"' ;;
      \'*) _ld_quote="'" ;;
    esac
    if [ -n "$_ld_quote" ]; then
      _ld_raw="$_ld_trimmed"
      while ! dotenv_quote_closed "$_ld_raw" "$_ld_quote"; do
        if ! IFS= read -r _ld_next && [ -z "${_ld_next:-}" ]; then
          if [ "$_ld_key" = "POSTGRES_USER" ] || [ "$_ld_key" = "POSTGRES_DB" ]; then
            echo "unterminated quoted value for $_ld_key in .env" >&2
            return 1
          fi
          break
        fi
        _ld_next="${_ld_next%$'\r'}"
        _ld_raw+=$'\n'"$_ld_next"
      done
    fi
    _ld_rc=0
    if [ "$_ld_key" = "POSTGRES_USER" ] || [ "$_ld_key" = "POSTGRES_DB" ]; then
      _ld_parsed="$(dotenv_parse_rhs "$_ld_raw" && printf '.')" || _ld_rc=$?
    else
      _ld_parsed="$(dotenv_parse_rhs "$_ld_raw" 2>/dev/null && printf '.')" || _ld_rc=$?
    fi
    if [ "$_ld_rc" -ne 0 ]; then
      if [ "$_ld_key" = "POSTGRES_USER" ] || [ "$_ld_key" = "POSTGRES_DB" ]; then
        echo "failed to parse $_ld_key in .env" >&2
        return 1
      fi
      dotenv_keys+=("$_ld_key")
      dotenv_vals+=("")
      dotenv_ok+=("0")
      continue
    fi
    _ld_parsed="${_ld_parsed%.}"
    # Retain all parsed entries purely as data so earlier keys referenced by
    # POSTGRES_USER / POSTGRES_DB (for example DB_SUFFIX or BASE_USER) resolve.
    dotenv_keys+=("$_ld_key")
    dotenv_vals+=("$_ld_parsed")
    dotenv_ok+=("1")
  done < .env
}

if [ -z "${POSTGRES_USER+x}" ] || [ -z "${POSTGRES_DB+x}" ]; then
  load_dotenv_pg_vars
fi

PGUSER_NAME="${POSTGRES_USER:-}"
if [ -z "${POSTGRES_USER+x}" ]; then
  _pg_rc=0
  PGUSER_NAME="$(dotenv_lookup POSTGRES_USER && printf '.')" || _pg_rc=$?
  if [ "$_pg_rc" -eq 2 ]; then
    exit 1
  fi
  if [ "$_pg_rc" -eq 0 ]; then
    PGUSER_NAME="${PGUSER_NAME%.}"
  else
    PGUSER_NAME=""
  fi
fi
PGUSER_NAME="${PGUSER_NAME:-artex}"

PGDATABASE_NAME="${POSTGRES_DB:-}"
if [ -z "${POSTGRES_DB+x}" ]; then
  _pg_rc=0
  PGDATABASE_NAME="$(dotenv_lookup POSTGRES_DB && printf '.')" || _pg_rc=$?
  if [ "$_pg_rc" -eq 2 ]; then
    exit 1
  fi
  if [ "$_pg_rc" -eq 0 ]; then
    PGDATABASE_NAME="${PGDATABASE_NAME%.}"
  else
    PGDATABASE_NAME=""
  fi
fi
PGDATABASE_NAME="${PGDATABASE_NAME:-artex}"

mkdir -p "$OUTPUT_DIR"
TS=$(date -u +%Y%m%dT%H%M%SZ)
DB_OUT="$OUTPUT_DIR/artex-db-$TS.sql.gz"
if [ -e "$DB_OUT" ]; then
  echo "refusing to overwrite $DB_OUT" >&2
  exit 1
fi

# jq builds the manifest and resolves Compose mounts; gpg is needed up front
# when --encrypt was requested so a missing binary fails before the dump runs.
command -v jq >/dev/null 2>&1 || { echo "jq is required for backup manifests" >&2; exit 1; }
if [ -n "$ENCRYPT_KEY" ] && ! command -v gpg >/dev/null 2>&1; then
  echo "gpg is required for --encrypt" >&2
  exit 1
fi

# install.sh records multi-file deployments (for example the Docker Desktop
# overlay) as COMPOSE_FILE inside .env; honour it so named volumes are found
# from the same files the stack actually runs with.
COMPOSE_FILE_LIST=(docker-compose.yml)
COMPOSE_ARGS=()
load_compose_files() {
  local line val f
  line="$(grep -E '^[[:space:]]*(export[[:space:]]+)?COMPOSE_FILE[[:space:]]*[=:]' .env 2>/dev/null | tail -n1 || true)"
  if [ -n "$line" ]; then
    val="${line#*[=:]}"
    val="${val#"${val%%[![:space:]]*}"}"
    val="${val%"${val##*[![:space:]]}"}"
    case "$val" in
      \'*\'|\"*\") val="${val#?}"; val="${val%?}" ;;
    esac
    if [ -n "$val" ]; then
      local IFS=';:'
      # intentional word splitting on the Compose file-list separator
      # shellcheck disable=SC2206
      COMPOSE_FILE_LIST=($val)
    fi
  fi
  COMPOSE_ARGS=()
  for f in "${COMPOSE_FILE_LIST[@]}"; do
    f="${f#"${f%%[![:space:]]*}"}"
    f="${f%"${f##*[![:space:]]}"}"
    [ -n "$f" ] || continue
    if [ ! -f "$f" ]; then
      echo "COMPOSE_FILE lists $f but it does not exist" >&2
      exit 1
    fi
    COMPOSE_ARGS+=(-f "$f")
  done
  if [ "${#COMPOSE_ARGS[@]}" -eq 0 ]; then
    COMPOSE_ARGS=(-f docker-compose.yml)
  fi
}

RESOLVED=""
PROJECT_NAME=""
resolve_compose() {
  [ -n "$RESOLVED" ] && return 0
  load_compose_files
  RESOLVED="$OUTPUT_DIR/.compose-resolved.json"
  if ! "${COMPOSE_CMD[@]}" "${COMPOSE_ARGS[@]}" config --format json >"$RESOLVED" 2>"$OUTPUT_DIR/.compose.err"; then
    echo "cannot resolve the Compose configuration (is .env complete?):" >&2
    head -5 "$OUTPUT_DIR/.compose.err" >&2
    rm -f "$RESOLVED" "$OUTPUT_DIR/.compose.err"
    exit 1
  fi
  rm -f "$OUTPUT_DIR/.compose.err"
  PROJECT_NAME="$(jq -r '.name // empty' "$RESOLVED")"
}

# mount_source prints "<type> <source>" for the first service mount whose
# container target matches, or nothing when the path is not mounted.
mount_source() {
  jq -r --arg t "$1" '
    [.services[].volumes[]? | select(.target == $t and (.type == "volume" or .type == "bind"))] | first
    | if . == null then "" else "\(.type) \(.source)" end' "$RESOLVED"
}

volume_actual_name() {
  jq -r --arg s "$1" '.volumes[$s].name // $s' "$RESOLVED"
}

# backup_state_dir archives one container state directory. On success it sets
# ART_FILE_B (archive basename), ART_SRCTYPE ("named-volume" or "bind-mount"),
# ART_SRC1 (volume logical name, or bind host path) and ART_SRC2 (resolved
# volume name, or empty). All stay empty when the deployment has no such mount
# or the source does not exist yet.
ART_FILE_B=""
ART_SRCTYPE=""
ART_SRC1=""
ART_SRC2=""
ARTIFACT_PATHS=()
backup_state_dir() {
  local label="$1" target="$2" prefix="$3"
  ART_FILE_B=""
  ART_SRCTYPE=""
  ART_SRC1=""
  ART_SRC2=""
  local info mtype msrc actual host_out tar_image
  info="$(mount_source "$target")"
  if [ -z "$info" ]; then
    echo "note: $target is not mounted in the resolved Compose config; skipping $label"
    return 0
  fi
  mtype="${info%% *}"
  msrc="${info#* }"
  if [ "$mtype" = "volume" ]; then
    actual="$(volume_actual_name "$msrc")"
    if ! docker volume inspect "$actual" >/dev/null 2>&1; then
      echo "note: named volume $actual does not exist yet; skipping $label"
      return 0
    fi
    # tar runs inside the stack's own postgres image (always present) so no
    # extra image pull is needed; alpine is the fallback.
    tar_image="$(jq -r '.services.postgres.image // empty' "$RESOLVED")"
    tar_image="${tar_image:-alpine}"
    host_out="$PWD/$OUTPUT_DIR"
    case "$OUTPUT_DIR" in /*) host_out="$OUTPUT_DIR" ;; esac
    ART_FILE_B="${prefix}-$TS.tar.gz"
    echo "backing up $label from named volume $actual"
    if ! docker run --rm -v "$actual:/from:ro" -v "$host_out:/to" "$tar_image" \
         tar -czf "/to/$ART_FILE_B" -C /from . 2>"$OUTPUT_DIR/.tar.err"; then
      cat "$OUTPUT_DIR/.tar.err" >&2
      rm -f "$OUTPUT_DIR/$ART_FILE_B" "$OUTPUT_DIR/.tar.err"
      echo "named volume $actual archive failed" >&2
      return 1
    fi
    ART_SRCTYPE="named-volume"
    ART_SRC1="$msrc"
    ART_SRC2="$actual"
  else
    if [ ! -d "$msrc" ]; then
      echo "note: $msrc does not exist yet; skipping $label"
      return 0
    fi
    ART_FILE_B="${prefix}-$TS.tar.gz"
    echo "backing up $label from bind mount $msrc"
    # Archive contents at the root so bind and named-volume backups share one
    # layout that restore can extract into either target.
    if ! tar -czf "$OUTPUT_DIR/$ART_FILE_B" -C "$msrc" . 2>"$OUTPUT_DIR/.tar.err"; then
      rm -f "$OUTPUT_DIR/$ART_FILE_B"
      echo "$label archive failed (run as root so container-written files are readable):" >&2
      head -5 "$OUTPUT_DIR/.tar.err" >&2
      rm -f "$OUTPUT_DIR/.tar.err"
      return 1
    fi
    ART_SRCTYPE="bind-mount"
    ART_SRC1="$msrc"
  fi
  rm -f "$OUTPUT_DIR/.tar.err"
  if ! gzip -t "$OUTPUT_DIR/$ART_FILE_B" || ! tar -tzf "$OUTPUT_DIR/$ART_FILE_B" >/dev/null; then
    rm -f "$OUTPUT_DIR/$ART_FILE_B"
    echo "$label archive failed its integrity check" >&2
    return 1
  fi
  ARTIFACT_PATHS+=("$OUTPUT_DIR/$ART_FILE_B")
  echo "wrote $OUTPUT_DIR/$ART_FILE_B ($(du -h "$OUTPUT_DIR/$ART_FILE_B" | cut -f1))"
}

NEED_RESOLVE=0
[ "$WITH_DATA" -eq 1 ] && NEED_RESOLVE=1
[ "$WITH_KEYS" -eq 1 ] && NEED_RESOLVE=1
[ "$WITH_SKILLS" -eq 1 ] && NEED_RESOLVE=1
if [ "$NEED_RESOLVE" -eq 1 ]; then
  resolve_compose
fi

DATA_B=""
DATA_T=""
DATA_S1=""
DATA_S2=""
KEYS_B=""
KEYS_T=""
KEYS_S1=""
KEYS_S2=""
SKILLS_B=""
SKILLS_T=""
SKILLS_S1=""
SKILLS_S2=""

if [ "$WITH_DATA" -eq 1 ]; then
  backup_state_dir "data/" /app/data artex-data
  DATA_B="$ART_FILE_B"; DATA_T="$ART_SRCTYPE"; DATA_S1="$ART_SRC1"; DATA_S2="$ART_SRC2"
fi
if [ "$WITH_KEYS" -eq 1 ]; then
  backup_state_dir "keys/" /app/keys artex-keys
  KEYS_B="$ART_FILE_B"; KEYS_T="$ART_SRCTYPE"; KEYS_S1="$ART_SRC1"; KEYS_S2="$ART_SRC2"
fi
if [ "$WITH_SKILLS" -eq 1 ]; then
  backup_state_dir "skills/" /app/skills artex-skills
  SKILLS_B="$ART_FILE_B"; SKILLS_T="$ART_SRCTYPE"; SKILLS_S1="$ART_SRC1"; SKILLS_S2="$ART_SRC2"
fi

# The resolved config embeds interpolated secrets; it is only needed for mount
# discovery above.
rm -f "$RESOLVED"

# Encrypt every produced archive; the .gpg suffix marks them for restore.sh.
if [ -n "$ENCRYPT_KEY" ]; then
  echo "encrypting backup archives with gpg (recipient: $ENCRYPT_KEY)"
  encrypt_one() {
    gpg --batch --yes --encrypt --recipient "$ENCRYPT_KEY" --output "$1.gpg" "$1" || return 1
    rm -f "$1"
  }
  encrypt_one "$DB_OUT" || { echo "gpg encryption failed for $DB_OUT" >&2; exit 1; }
  if [ "${#ARTIFACT_PATHS[@]}" -gt 0 ]; then
    for f in "${ARTIFACT_PATHS[@]}"; do
      encrypt_one "$f" || { echo "gpg encryption failed for $f" >&2; exit 1; }
    done
  fi
fi

final_name() {
  local n
  n="$(basename "$1")"
  [ -n "$ENCRYPT_KEY" ] && n="$n.gpg"
  printf '%s' "$n"
}

artifact_manifest() { # $1=final file name, $2=type, $3=aux1, $4=aux2
  case "$2" in
    named-volume)
      jq -n --arg f "$1" --arg l "$3" --arg n "$4" \
        '{file: $f, source: {type: "named-volume", logical: $l, name: $n}}'
      ;;
    bind-mount)
      jq -n --arg f "$1" --arg p "$3" \
        '{file: $f, source: {type: "bind-mount", path: $p}}'
      ;;
    *) echo null ;;
  esac
}

DATA_MANIFEST="null"
[ -n "$DATA_B" ] && DATA_MANIFEST="$(artifact_manifest "$(final_name "$OUTPUT_DIR/$DATA_B")" "$DATA_T" "$DATA_S1" "$DATA_S2")"
KEYS_MANIFEST="null"
[ -n "$KEYS_B" ] && KEYS_MANIFEST="$(artifact_manifest "$(final_name "$OUTPUT_DIR/$KEYS_B")" "$KEYS_T" "$KEYS_S1" "$KEYS_S2")"
SKILLS_MANIFEST="null"
[ -n "$SKILLS_B" ] && SKILLS_MANIFEST="$(artifact_manifest "$(final_name "$OUTPUT_DIR/$SKILLS_B")" "$SKILLS_T" "$SKILLS_S1" "$SKILLS_S2")"

load_compose_files
FILES_JSON="$(printf '%s\n' "${COMPOSE_FILE_LIST[@]}" | jq -R . | jq -sc .)"
ENC_JSON=false
[ -n "$ENCRYPT_KEY" ] && ENC_JSON=true

MANIFEST="$OUTPUT_DIR/artex-backup-$TS.json"
jq -n \
  --arg ts "$TS" \
  --arg ver "$(git describe --tags --always --dirty 2>/dev/null || echo unknown)" \
  --arg rev "$(git rev-parse HEAD 2>/dev/null || echo unknown)" \
  --argjson files "$FILES_JSON" \
  --arg project "$PROJECT_NAME" \
  --arg dbuser "$PGUSER_NAME" \
  --arg dbname "$PGDATABASE_NAME" \
  --arg dbfile "$(final_name "$DB_OUT")" \
  --argjson data "$DATA_MANIFEST" \
  --argjson keys "$KEYS_MANIFEST" \
  --argjson skills "$SKILLS_MANIFEST" \
  --argjson enc "$ENC_JSON" \
  '{
    version: "1",
    timestamp: $ts,
    artex: {version: $ver, revision: $rev},
    compose: {files: $files, project: $project},
    database: {user: $dbuser, name: $dbname, file: $dbfile},
    data: $data,
    keys: $keys,
    skills: $skills,
    encrypted: $enc
  }' > "$MANIFEST"

prune() {
  local f
  ls -1t "$OUTPUT_DIR"/$1 2>/dev/null | tail -n "+$((KEEP + 1))" | while read -r f; do
    rm -f "$f"
  done
}
prune 'artex-db-*.sql.gz*'
prune 'artex-data-*.tar.gz*'
prune 'artex-keys-*.tar.gz*'
prune 'artex-skills-*.tar.gz*'
prune 'artex-backup-*.json'
echo "backup complete ($KEEP newest of each kind kept)"
echo "manifest: $MANIFEST"
