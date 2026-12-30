#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# ARTEX Runtime Bootstrap & Launcher for Spectranox Security OS
# =============================================================================
# Ensures:
#   1. Local PostgreSQL cluster is running and reachable on 127.0.0.1:5432
#   2. Strict root-owned permissions on /opt/artex (keys 0700, config 0600,
#      skills go-w) so ARTEX's fail-closed agent isolation self-test passes
#   3. First-boot creation of PostgreSQL role/db 'artex' + /opt/artex/config.json
#   4. Smart Ollama bridge auto-detection (local 127.0.0.1:11434 or VirtualBox
#      GPU host bridge 10.0.2.2:11434) with spectranox-security-ai:latest default
#   5. Optional user overrides from /etc/artex/artex.env
#
# Usage:
#   artex-bootstrap.sh          # bootstrap DB, permissions, and runtime.env only
#   artex-bootstrap.sh --exec   # bootstrap and exec /opt/artex/artex (systemd)
# =============================================================================

ARTEX_HOME="${ARTEX_HOME:-/opt/artex}"
ARTEX_BIN="${ARTEX_HOME}/artex"
ARTEX_CONFIG="${ARTEX_CONFIG:-${ARTEX_HOME}/config.json}"
ARTEX_JWT_KEY_DIR="${ARTEX_JWT_KEY_DIR:-${ARTEX_HOME}/keys}"
ARTEX_DATA_DIR="${ARTEX_DATA_DIR:-${ARTEX_HOME}/data}"
ARTEX_SKILL_DIR="${ARTEX_SKILL_DIR:-${ARTEX_HOME}/skills}"
ARTEX_ENV_FILE="/etc/artex/artex.env"
ARTEX_RUNTIME_DIR="/run/artex"
ARTEX_RUNTIME_ENV="${ARTEX_RUNTIME_DIR}/runtime.env"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "[artex-bootstrap] This step is run by the system itself. To start ARTEX, type 'sudo artex-ctl start'." >&2
  exit 1
fi

if [[ -f "$ARTEX_ENV_FILE" ]]; then
  # shellcheck disable=SC1090
  set -a
  source <(sed 's/\r$//' "$ARTEX_ENV_FILE")
  set +a
fi

# What this script writes goes to the system journal, which the desktop user can read:
# short plain lines only (docs/ERROR-MESSAGES.md). Addresses, file paths, the output of
# the database tools and the settings ARTEX is started with go to root's own log through
# note_detail, handed to the guard on standard input.
log() {
  echo "[artex-bootstrap] $*" >&2
}

# Passwords, tokens, keys and the one-time setup code never go into a log, not even root's:
# what stands after such a name is taken out before a detail is handed on.
spx_hide_secrets() {
  sed -E \
    -e 's/(setup (token|code)[^:=]*[:=][[:space:]]*)[^[:space:]]+/\1[hidden]/Ig' \
    -e 's/([A-Za-z0-9_.-]*(password|passwd|secret|token|api[_-]?key)[A-Za-z0-9_.-]*["'\'']?[[:space:]]*[:=][[:space:]]*)("[^"]*"|'\''[^'\'']*'\''|[^[:space:],;&]+)/\1[hidden]/Ig' 2>/dev/null
}

note_detail() {
  local code="$1" detail="${2:-}" here f
  detail="$(printf '%s' "$detail" | spx_hide_secrets)" || detail="(the detail could not be cleaned of passwords, so it was left out)"
  here="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" 2>/dev/null && pwd)" || here=""
  for f in /usr/local/lib/spectranox/spectranox_guard.py "${here}/spectranox_guard.py"; do
    if [[ -f "$f" ]]; then
      printf '%s' "$detail" | python3 "$f" detail-log artex "$code" >/dev/null 2>&1 || true
      break
    fi
  done
  if [[ "${SPECTRANOX_DEBUG:-}" == "1" && -t 2 ]]; then
    printf 'detail: %s\n' "${detail//$'\n'/ | }" >&2
  fi
  return 0
}

# fail CODE "plain line" "detail": the line for the journal, the detail for root, then stop.
fail() {
  log "$2"
  note_detail "$1" "${3:-}"
  exit 1
}

# run_step CODE "plain line when it fails" COMMAND...: a setup command whose own words
# (it may name files, addresses, database roles) never reach the journal.
run_step() {
  local code="$1" line="$2" out rc=0
  shift 2
  out="$("$@" 2>&1)" || rc=$?
  if (( rc != 0 )); then
    fail "$code" "$line" "$* -> exit $rc: $out"
  fi
  return 0
}

ensure_dirs_and_perms() {
  local line="ARTEX's own folders could not be prepared. Free some disk space, then restart the computer."
  run_step folders "$line" mkdir -p "$ARTEX_HOME" "$ARTEX_DATA_DIR" "$ARTEX_JWT_KEY_DIR" "$ARTEX_SKILL_DIR" "$ARTEX_RUNTIME_DIR" /etc/artex
  run_step folders "$line" chown root:root "$ARTEX_HOME" "$ARTEX_DATA_DIR" "$ARTEX_JWT_KEY_DIR" "$ARTEX_RUNTIME_DIR" /etc/artex
  run_step folders "$line" chmod 0755 "$ARTEX_HOME" "$ARTEX_DATA_DIR"
  run_step folders "$line" chmod 0700 "$ARTEX_JWT_KEY_DIR" "$ARTEX_RUNTIME_DIR"
  # Skills must never be writable by executor uid 10001 (isolation self-test)
  run_step folders "$line" chown -R root:root "$ARTEX_SKILL_DIR"
  run_step folders "$line" chmod -R go-w "$ARTEX_SKILL_DIR"
  if [[ -f "$ARTEX_CONFIG" ]]; then
    run_step folders "$line" chown root:root "$ARTEX_CONFIG"
    run_step folders "$line" chmod 0600 "$ARTEX_CONFIG"
  fi
}

ensure_postgres_running() {
  if pg_isready -h 127.0.0.1 -p 5432 -q 2>/dev/null; then
    return 0
  fi

  log "Starting the database..."
  if command -v systemctl >/dev/null 2>&1 && systemctl is-system-running >/dev/null 2>&1; then
    systemctl start postgresql 2>/dev/null || true
  fi

  if ! pg_isready -h 127.0.0.1 -p 5432 -q 2>/dev/null; then
    if command -v pg_lsclusters >/dev/null 2>&1 && command -v pg_ctlcluster >/dev/null 2>&1; then
      local ver cluster
      read -r ver cluster _ < <(pg_lsclusters -h 2>/dev/null | head -n 1 || true)
      if [[ -n "${ver:-}" && -n "${cluster:-}" ]]; then
        pg_ctlcluster "$ver" "$cluster" start >/dev/null 2>&1 || true
      fi
    fi
  fi

  local i
  for i in $(seq 1 30); do
    if pg_isready -h 127.0.0.1 -p 5432 -q 2>/dev/null; then
      return 0
    fi
    sleep 0.5
  done

  fail database_down "The database ARTEX needs did not start. Restart the computer." \
    "PostgreSQL did not become ready on 127.0.0.1:5432 in 30 tries; clusters: $(pg_lsclusters -h 2>/dev/null | tr '\n' ';' || true)"
}

ensure_database_and_config() {
  # If user explicitly supplied ARTEX_PG_DSN or ARTEX_PG_HOST via /etc/artex/artex.env,
  # respect external database settings and skip local DB provisioning.
  if [[ -n "${ARTEX_PG_DSN:-}" || -n "${ARTEX_PG_HOST:-}" ]]; then
    log "Using the database named in ARTEX's own settings."
    return 0
  fi

  local db_user="artex"
  local db_name="artex"
  local db_pass=""
  local need_write=0

  if [[ -f "$ARTEX_CONFIG" ]]; then
    db_pass="$(python3 - "$ARTEX_CONFIG" <<'PY'
import json, sys
try:
    data = json.load(open(sys.argv[1], encoding="utf-8"))
    print(data.get("database", {}).get("password", ""))
except Exception:
    print("")
PY
)"
    if [[ -n "$db_pass" ]]; then
      if PGPASSWORD="$db_pass" psql -h 127.0.0.1 -p 5432 -U "$db_user" -d "$db_name" -c "SELECT 1" >/dev/null 2>&1; then
        return 0
      fi
      log "The saved database sign-in did not work; setting the database up again."
    else
      need_write=1
    fi
  else
    need_write=1
  fi

  if [[ -z "$db_pass" ]]; then
    db_pass="$(openssl rand -hex 24)"
    need_write=1
  fi

  log "Setting up the database for ARTEX..."
  local db_line="The database for ARTEX could not be set up. Restart the computer."
  local sql_out sql_rc=0
  sql_out="$(su - postgres -s /bin/bash -c "psql -v ON_ERROR_STOP=1" 2>&1 <<SQL
DO \$\$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = '${db_user}') THEN
    CREATE ROLE ${db_user} LOGIN PASSWORD '${db_pass}';
  ELSE
    ALTER ROLE ${db_user} WITH LOGIN PASSWORD '${db_pass}';
  END IF;
END
\$\$;
SQL
)" || sql_rc=$?
  if (( sql_rc != 0 )); then
    # psql repeats the statement it failed on, and that statement holds the new password.
    fail database_setup "$db_line" "making the database role '${db_user}' -> exit $sql_rc: ${sql_out//"$db_pass"/(password)}"
  fi

  if ! su - postgres -s /bin/bash -c "psql -tAc \"SELECT 1 FROM pg_database WHERE datname='${db_name}'\"" 2>/dev/null | grep -qx "1"; then
    run_step database_setup "$db_line" su - postgres -s /bin/bash -c "createdb -O '${db_user}' '${db_name}'"
  fi

  if [[ "$need_write" -eq 1 ]]; then
    umask 0077
    local write_out write_rc=0
    # The password is handed over in the environment of this one command, never as an
    # argument: every user can list the arguments of a running program.
    write_out="$(ARTEX_NEW_DB_PASSWORD="$db_pass" python3 - "$ARTEX_CONFIG" "$db_user" "$db_name" "$ARTEX_SKILL_DIR" 2>&1 <<'PY'
import json, os, sys
path, user, dbname, skill_dir = sys.argv[1:5]
password = os.environ["ARTEX_NEW_DB_PASSWORD"]
cfg = {
    "database": {
        "host": "127.0.0.1",
        "port": 5432,
        "user": user,
        "password": password,
        "dbname": dbname,
        "sslmode": "disable",
    },
    "skill_dir": skill_dir,
    "task_user_agents": {},
}
with open(path, "w", encoding="utf-8") as fh:
    json.dump(cfg, fh, indent=2)
    fh.write("\n")
PY
)" || write_rc=$?
    local save_line="ARTEX's settings could not be saved. Free some disk space, then restart the computer."
    if (( write_rc != 0 )); then
      fail settings_write "$save_line" "writing ${ARTEX_CONFIG} -> exit $write_rc: $(printf '%s' "$write_out" | tail -n 1)"
    fi
    run_step settings_write "$save_line" chown root:root "$ARTEX_CONFIG"
    run_step settings_write "$save_line" chmod 0600 "$ARTEX_CONFIG"
    log "ARTEX's settings were saved."
  fi
}

# Prints the AI engine origin ARTEX should use when none is configured.
# The engine on this machine wins whenever it is installed (ollama binary on PATH
# or an ollama.service unit), even with no models yet or while it is still
# starting: 10.0.2.2 is the VirtualBox/QEMU address of the host and does not exist
# on real hardware. The host address is used only when this machine has no engine
# at all and the host engine answers. Otherwise the local address is kept.
choose_ollama_origin() {
  local local_url="http://127.0.0.1:11434"
  local host_url="http://10.0.2.2:11434"
  local wait_secs="${ARTEX_OLLAMA_WAIT_SECS:-20}"
  local have_local=0 i
  [[ "$wait_secs" =~ ^[0-9]+$ ]] || wait_secs=20

  if command -v ollama >/dev/null 2>&1; then
    have_local=1
  elif command -v systemctl >/dev/null 2>&1 && systemctl cat ollama.service >/dev/null 2>&1; then
    have_local=1
  fi

  if [[ "$have_local" -eq 1 ]]; then
    for ((i = 0; i < wait_secs; i++)); do
      if curl -sf --max-time 2 "${local_url}/api/tags" >/dev/null 2>&1; then
        echo "$local_url"
        return 0
      fi
      sleep 1
    done
    log "The AI engine on this computer did not answer yet; ARTEX uses it as soon as it runs."
    if declare -F note_detail >/dev/null; then
      note_detail engine_slow "no answer from ${local_url}/api/tags in ${wait_secs} tries; this address is used all the same, because the engine is installed here"
    fi
    echo "$local_url"
    return 0
  fi

  if curl -sf --max-time 2 "${local_url}/api/tags" >/dev/null 2>&1; then
    echo "$local_url"
  elif curl -sf --max-time 2 "${host_url}/api/tags" >/dev/null 2>&1; then
    echo "$host_url"
  else
    echo "$local_url"
  fi
}

detect_ollama_bridge() {
  local ollama_origin=""
  local detected_model=""

  # Respect explicit non-Ollama cloud providers (anthropic, openai, bedrock-gateway, etc.)
  if [[ -n "${ARTEX_LLM_PROVIDER:-}" && "${ARTEX_LLM_PROVIDER,,}" != "ollama" ]]; then
    ARTEX_SANDBOX="${ARTEX_SANDBOX:-off}"
    return 0
  fi

  if [[ -n "${ARTEX_LLM_BASE_URL:-}" ]]; then
    ollama_origin="${ARTEX_LLM_BASE_URL%/}"
    ollama_origin="${ollama_origin%/v1}"
  else
    # Auto-detect local Ollama vs VirtualBox host GPU bridge (10.0.2.2:11434)
    ollama_origin="$(choose_ollama_origin)"
    ARTEX_LLM_BASE_URL="${ollama_origin}/v1"
  fi

  if [[ -z "${ARTEX_LLM_MODEL:-}" ]]; then
    detected_model="$(curl -sf --max-time 2 "${ollama_origin}/api/tags" 2>/dev/null | python3 - <<'PY' 2>/dev/null || true
import json, sys
data = json.load(sys.stdin)
names = [m.get("name", "") for m in data.get("models", []) if m.get("name")]
preferred = [
    "spectranox-security-ai:latest",
    "spectranox-security-ai:8b",
    "spectranox-security-ai:7b",
    "spectranox-browser-ai:latest",
    "deepseek-r1:8b",
    "deepseek-r1:7b",
]
for p in preferred:
    if p in names:
        print(p)
        sys.exit(0)
for n in names:
    if "embed" not in n.lower():
        print(n)
        sys.exit(0)
PY
)"
    ARTEX_LLM_MODEL="${detected_model:-spectranox-security-ai:latest}"
  fi

  ARTEX_LLM_PROVIDER="${ARTEX_LLM_PROVIDER:-ollama}"
  if [[ -z "${ARTEX_LLM_PRIVATE_ENDPOINTS:-}" ]]; then
    ARTEX_LLM_PRIVATE_ENDPOINTS="10.0.2.2:11434,127.0.0.1:11434,localhost:11434"
  fi
  # ARTEX runs as a program of this system and uses its own verified uid-10001
  # privilege-drop isolation directly on the system's tools (no Docker artex-runner
  # is needed unless ARTEX_SANDBOX=required is set in /etc/artex/artex.env).
  ARTEX_SANDBOX="${ARTEX_SANDBOX:-off}"
}

write_runtime_env() {
  umask 0077
  local start_line="ARTEX's start settings could not be saved. Restart the computer."
  if ! { cat > "$ARTEX_RUNTIME_ENV"; } 2>/dev/null <<EOF
ARTEX_CONFIG=${ARTEX_CONFIG}
ARTEX_JWT_KEY_DIR=${ARTEX_JWT_KEY_DIR}
ARTEX_SKILL_DIR=${ARTEX_SKILL_DIR}
ARTEX_ADDR=${ARTEX_ADDR:-127.0.0.1:8787}
ARTEX_PROXY=${ARTEX_PROXY:-127.0.0.1:8788}
ARTEX_DATA_DIR=${ARTEX_DATA_DIR}
ARTEX_SANDBOX=${ARTEX_SANDBOX:-off}
ARTEX_LLM_PROVIDER=${ARTEX_LLM_PROVIDER:-ollama}
ARTEX_LLM_BASE_URL=${ARTEX_LLM_BASE_URL:-http://10.0.2.2:11434/v1}
ARTEX_LLM_MODEL=${ARTEX_LLM_MODEL:-spectranox-security-ai:latest}
ARTEX_LLM_PRIVATE_ENDPOINTS=${ARTEX_LLM_PRIVATE_ENDPOINTS:-10.0.2.2:11434,127.0.0.1:11434,localhost:11434}
EOF
  then
    fail settings_write "$start_line" "writing ${ARTEX_RUNTIME_ENV} failed"
  fi
  run_step settings_write "$start_line" chown root:root "$ARTEX_RUNTIME_ENV"
  run_step settings_write "$start_line" chmod 0600 "$ARTEX_RUNTIME_ENV"
}

ensure_dirs_and_perms
ensure_postgres_running
ensure_database_and_config
detect_ollama_bridge
write_runtime_env

export ARTEX_CONFIG ARTEX_JWT_KEY_DIR ARTEX_SKILL_DIR ARTEX_SANDBOX
export ARTEX_LLM_PROVIDER ARTEX_LLM_BASE_URL ARTEX_LLM_MODEL ARTEX_LLM_PRIVATE_ENDPOINTS

if [[ "${1:-}" == "--exec" ]]; then
  shift
  if [[ ! -x "$ARTEX_BIN" ]]; then
    fail not_installed "ARTEX is not installed correctly on this computer. Contact support." "no program that can be run at ${ARTEX_BIN}"
  fi
  cd "$ARTEX_HOME" 2>/dev/null || fail not_installed "ARTEX is not installed correctly on this computer. Contact support." "cannot enter ${ARTEX_HOME}"
  log "Starting ARTEX."
  note_detail starting "address ${ARTEX_ADDR:-127.0.0.1:8787}, AI provider ${ARTEX_LLM_PROVIDER}, AI address ${ARTEX_LLM_BASE_URL}, model ${ARTEX_LLM_MODEL}"
  exec "$ARTEX_BIN" \
    -addr "${ARTEX_ADDR:-127.0.0.1:8787}" \
    -proxy "${ARTEX_PROXY:-127.0.0.1:8788}" \
    -data "${ARTEX_DATA_DIR}" \
    "$@"
fi
