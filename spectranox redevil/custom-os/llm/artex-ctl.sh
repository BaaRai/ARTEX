#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# artex-ctl — Manage ARTEX Autonomous Pentest Platform on Spectranox OS
#
# What this command prints is read by people: one plain sentence that says what
# did not work and what to do. No address, no reply of a service, no file path,
# no log line and no setting name is printed (docs/ERROR-MESSAGES.md). Those
# details go to root's own log through spx_detail below, and root sees them on
# the terminal with SPECTRANOX_DEBUG=1.
# =============================================================================

ARTEX_URL="${ARTEX_URL:-http://127.0.0.1:8787}"
ARTEX_SERVICE="artex.service"
ARTEX_REPO="BaaRai/ARTEX"
ARTEX_HOME="${ARTEX_HOME:-/opt/artex}"
ARTEX_RUNTIME_ENV="${ARTEX_RUNTIME_DIR:-/run/artex}/runtime.env"

# ---- Messages ---------------------------------------------------------------
# spx_fail CODE "plain sentence" "detail": the sentence for the person, the detail for root.
# The detail is handed to the guard on standard input (never as an argument: every user
# can see the arguments of a running program). The guard writes it to root's own log, or
# hands it to the root service, or drops it. It is printed here only for root with
# SPECTRANOX_DEBUG=1 on a terminal.
SPX_PART="artex"

spx_guard_file() {
  local here f
  here="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" 2>/dev/null && pwd)" || here=""
  for f in /usr/local/lib/spectranox/spectranox_guard.py "${here}/spectranox_guard.py"; do
    if [[ -f "$f" ]]; then
      printf '%s' "$f"
      return 0
    fi
  done
  return 1
}

spx_debug_on() {
  [[ "$(id -u)" -eq 0 && "${SPECTRANOX_DEBUG:-}" == "1" && -t 2 ]]
}

# Passwords, tokens, keys and the one-time setup code never go into a log, not even root's:
# what stands after such a name is taken out before a detail is handed on.
spx_hide_secrets() {
  sed -E \
    -e 's/(setup (token|code)[^:=]*[:=][[:space:]]*)[^[:space:]]+/\1[hidden]/Ig' \
    -e 's/([A-Za-z0-9_.-]*(password|passwd|secret|token|api[_-]?key)[A-Za-z0-9_.-]*["'\'']?[[:space:]]*[:=][[:space:]]*)("[^"]*"|'\''[^'\'']*'\''|[^[:space:],;&]+)/\1[hidden]/Ig' 2>/dev/null
}

spx_detail() {
  local code="$1" detail="${2:-}" guard
  detail="$(printf '%s' "$detail" | spx_hide_secrets)" || detail="(the detail could not be cleaned of passwords, so it was left out)"
  if guard="$(spx_guard_file)"; then
    printf '%s' "$detail" | python3 "$guard" detail-log "$SPX_PART" "$code" >/dev/null 2>&1 || true
  fi
  if spx_debug_on; then
    printf 'detail: %s\n' "${detail//$'\n'/ | }" >&2
  fi
  return 0
}

spx_fail() {
  echo "$2" >&2
  spx_detail "$1" "${3:-}"
}

MSG_NOT_STARTED="ARTEX did not start. Wait a minute and try again. If it still fails, restart the computer."
MSG_NOT_SET_UP="ARTEX is not set up yet. Start it once with: sudo artex-ctl start. Then run this again."
MSG_NOT_RUNNING="ARTEX is not running. Start it with: sudo artex-ctl start. Then run this again."
MSG_PART_MISSING="A part this command needs is missing on this computer. Contact support."

need_root() {
  if [[ "$(id -u)" -ne 0 ]]; then
    exec sudo -E "$0" "$@"
  fi
}

# True when standard input holds one JSON object: the kind of reply ARTEX and the AI engine
# give. Anything can answer at an address (a web page, another program, an empty reply):
# only this kind of reply counts as "running".
is_json_object() {
  python3 -c '
import json, sys
try:
    sys.exit(0 if isinstance(json.load(sys.stdin), dict) else 1)
except Exception:
    sys.exit(1)
' 2>/dev/null
}

is_healthy() {
  local out
  out="$(curl -sf --max-time 2 "${ARTEX_URL}/api/health" 2>/dev/null)" || return 1
  printf '%s' "$out" | is_json_object
}

# wait_healthy TRIES [WHAT]: waits for ARTEX to answer, half a second a try. With WHAT
# and a terminal, the wait is shown with how far it is ("Starting ARTEX... 40%"), so
# the terminal never looks stuck: ARTEX is started when it is first opened, and its
# first start after a start of the computer sets its database up as well.
wait_healthy() {
  local tries="${1:-30}" what="${2:-}"
  local i show=0
  if [[ -n "$what" && -t 2 ]]; then show=1; fi
  for i in $(seq 1 "$tries"); do
    if is_healthy; then
      if (( show )); then printf '\r%s... 100%%  ready\n' "$what" >&2; fi
      return 0
    fi
    if (( show )); then
      # against a usual start of 20 seconds; stops at 99 until ARTEX answers
      local pct=$(( i * 100 / 40 ))
      (( pct > 99 )) && pct=99
      printf '\r%s... %3d%%  ' "$what" "$pct" >&2
    fi
    sleep 0.5
  done
  if (( show )); then printf '\r%*s\r' 40 '' >&2; fi
  return 1
}

# The last lines of ARTEX's own log, for root's log only: never printed. The line with the
# one-time setup code is left out: a code does not belong in a log.
log_tail() {
  journalctl -u "$ARTEX_SERVICE" --no-pager -n 12 2>/dev/null | grep -v 'Setup token' | tail -c 1400 || true
}

# The one-time setup code is what this step is for; the log line around it (time, host
# name, program, process number) is not shown.
show_token() {
  local code
  code="$(journalctl -u "$ARTEX_SERVICE" --no-pager -n 300 2>/dev/null \
    | sed -n 's/.*Setup token for the \/setup page:[[:space:]]*\([^[:space:]]*\).*/\1/p' | tail -n 1 || true)"
  if [[ -n "$code" ]]; then
    echo "Your one-time setup code: $code"
    echo "Type it on the ARTEX page in the browser."
  else
    echo "No setup code is waiting. ARTEX is already set up, or it has not started yet."
  fi
  return 0
}

# start_service start|restart: 0 when ARTEX answers afterwards. Otherwise 1, with what
# happened in START_DETAIL (for root's log). Prints only how far the wait is.
START_DETAIL=""
start_service() {
  local how="$1" out rc=0
  START_DETAIL=""
  out="$(systemctl "$how" "$ARTEX_SERVICE" 2>&1)" || rc=$?
  if (( rc != 0 )); then
    START_DETAIL="systemctl $how $ARTEX_SERVICE: exit $rc: $out"
  elif wait_healthy 150 "Starting ARTEX"; then
    return 0
  else
    START_DETAIL="systemctl $how $ARTEX_SERVICE went through, but ${ARTEX_URL}/api/health gave no answer in 150 tries"
  fi
  START_DETAIL+="; the last lines of its log: $(log_tail)"
  return 1
}

cmd_start() {
  need_root start
  systemctl start postgresql >/dev/null 2>&1 || true
  if start_service start; then
    echo "ARTEX is running."
    show_token
  else
    spx_fail not_started "$MSG_NOT_STARTED" "$START_DETAIL"
    exit 1
  fi
}

cmd_stop() {
  need_root stop
  local out rc=0
  out="$(systemctl stop "$ARTEX_SERVICE" 2>&1)" || rc=$?
  if (( rc != 0 )); then
    spx_fail not_stopped "ARTEX could not be stopped. Try again. If it still fails, restart the computer." \
      "systemctl stop $ARTEX_SERVICE: exit $rc: $out"
    exit 1
  fi
  echo "ARTEX is stopped."
}

cmd_restart() {
  need_root restart
  if start_service restart; then
    echo "ARTEX was restarted and is running."
    show_token
  else
    spx_fail not_started "$MSG_NOT_STARTED" "$START_DETAIL"
    exit 1
  fi
}

# The lines of the file ARTEX was started with that say which AI it talks to. Only root
# may read that file; without root rights this asks sudo, and never for a password.
runtime_lines() {
  local pattern="$1"
  if [[ -r "$ARTEX_RUNTIME_ENV" ]]; then
    grep -E "$pattern" "$ARTEX_RUNTIME_ENV" 2>/dev/null || true
  elif [[ "$(id -u)" -ne 0 ]] && sudo -n test -r "$ARTEX_RUNTIME_ENV" 2>/dev/null; then
    sudo -n grep -E "$pattern" "$ARTEX_RUNTIME_ENV" 2>/dev/null || true
  fi
}

# True while a lockdown of this computer keeps the AI engine off ("protocol lockdown" and
# "protocol doomsday" hold the engine's service with these two files).
engine_held_off() {
  local root="${SPECTRANOX_TEST_ROOT:-}"
  [[ -e "${root}/etc/spectranox/doomsday.armed" \
     && -e "${root}/etc/systemd/system/ollama.service.d/90-spectranox-doomsday.conf" ]]
}

# engine_state ADDRESS: what the status says about the AI engine ARTEX uses.
# The engine of this computer is started by the first program that connects to its address
# (spectranox-ai-door.socket). While it is not started, the address is not asked: the
# question itself would start the engine, and the answer would come too late to be true.
engine_state() {
  local base="$1" out service=""
  if [[ "$base" == "http://127.0.0.1:11434" || "$base" == "http://localhost:11434" ]] \
     && [[ "$(systemctl is-active spectranox-ai-door.socket 2>/dev/null || true)" == "active" ]]; then
    service="$(systemctl is-active ollama.service 2>/dev/null || true)"
    case "$service" in
      active) ;;
      activating|reloading)
        echo "starting, not ready yet"
        return 0 ;;
      *)
        if engine_held_off; then
          echo "switched off while this computer is locked down"
        else
          echo "starts when it is first used"
        fi
        return 0 ;;
    esac
  fi
  if out="$(curl -sf --max-time 2 "${base}/api/tags" 2>/dev/null)" && printf '%s' "$out" | is_json_object; then
    echo "running"
  elif [[ "$service" == "active" ]]; then
    echo "starting, not ready yet"
  elif engine_held_off; then
    echo "switched off while this computer is locked down"
  else
    echo "not running"
  fi
}

cmd_status() {
  local state env_text provider base
  if is_healthy; then
    echo "ARTEX: running"
  else
    state="$(systemctl is-active "$ARTEX_SERVICE" 2>/dev/null || true)"
    if [[ "$state" == "active" || "$state" == "activating" ]]; then
      echo "ARTEX: starting, not ready yet"
    else
      echo "ARTEX: not running"
    fi
  fi

  if command -v pg_isready >/dev/null 2>&1 && pg_isready -q -h 127.0.0.1 -p 5432 2>/dev/null; then
    echo "Its database: running"
  elif pg_lsclusters -h 2>/dev/null | awk '$4 == "online" { found = 1 } END { exit !found }'; then
    echo "Its database: running"
  else
    echo "Its database: not running"
  fi

  env_text="$(runtime_lines '^ARTEX_LLM_(PROVIDER|BASE_URL)=')"
  provider="$(printf '%s\n' "$env_text" | sed -n 's/^ARTEX_LLM_PROVIDER=//p' | head -n 1)"
  base="$(printf '%s\n' "$env_text" | sed -n 's/^ARTEX_LLM_BASE_URL=//p' | head -n 1)"
  base="${base%/}"
  base="${base%/v1}"
  if [[ -z "$env_text" ]]; then
    if [[ "$(id -u)" -eq 0 ]]; then
      echo "AI engine: not checked, because ARTEX has not been started yet"
    else
      echo "AI engine: not checked. To see it, run 'sudo artex-ctl status'."
    fi
  elif [[ -n "$provider" && "${provider,,}" != "ollama" ]]; then
    echo "AI engine: an online AI service is set"
  elif [[ -n "$base" ]]; then
    echo "AI engine: $(engine_state "$base")"
  else
    echo "AI engine: not running"
  fi
  echo "To open ARTEX, use the menu or type 'artex-ctl open'."

  if spx_debug_on; then
    {
      echo "detail: ARTEX is asked at ${ARTEX_URL}/api/health; the service is $(systemctl is-active "$ARTEX_SERVICE" 2>/dev/null || true)"
      pg_lsclusters 2>/dev/null | sed 's/^/detail: /' || true
      runtime_lines '^ARTEX_LLM_|^ARTEX_ADDR=|^ARTEX_PROXY=|^ARTEX_SANDBOX=' | sed 's/^/detail: /'
      journalctl -u "$ARTEX_SERVICE" --no-pager -n 200 2>/dev/null | grep -E '\[isolation\]' | tail -n 2 | sed 's/^/detail: /' || true
    } >&2
  fi
  return 0
}

cmd_token() {
  need_root token
  show_token
}

# ARTEX's own log holds addresses, file paths and the setup code: for root only.
cmd_logs() {
  need_root logs "$@"
  if [[ "${1:-}" == "--no-follow" ]]; then
    journalctl -u "$ARTEX_SERVICE" --no-pager -n 80
  else
    journalctl -u "$ARTEX_SERVICE" -n 80 -f
  fi
}

cmd_open() {
  if is_healthy; then
    echo "ARTEX is running."
    sudo artex-ctl token 2>/dev/null || true
  else
    sudo artex-ctl start
  fi
  if spx_debug_on; then
    echo "detail: ARTEX is at ${ARTEX_URL}" >&2
  fi
  if [[ -n "${DISPLAY:-}" ]]; then
    if command -v firefox-esr >/dev/null 2>&1; then
      nohup firefox-esr "${ARTEX_URL}" >/dev/null 2>&1 &
      echo "Opening ARTEX in the browser."
    elif command -v xdg-open >/dev/null 2>&1; then
      nohup xdg-open "${ARTEX_URL}" >/dev/null 2>&1 &
      echo "Opening ARTEX in the browser."
    else
      echo "No web browser was found on this computer, so ARTEX could not be opened."
    fi
  else
    echo "ARTEX opens in a web browser. Open it from the menu of the desktop."
  fi
}

# ---- update -----------------------------------------------------------------
UPDATE_TMP=""
cleanup_update() {
  if [[ -n "$UPDATE_TMP" ]]; then
    rm -rf "$UPDATE_TMP"
  fi
  return 0
}

# fetch ADDRESS FILE: 0 when the file came. Otherwise 1, with curl's exit code in FETCH_RC
# and its words in FETCH_ERR. Exit code 22 means a server answered, with an error; every
# other failure means nothing usable answered (no network, no name, refused, timed out).
FETCH_RC=0
FETCH_ERR=""
fetch() {
  FETCH_RC=0
  FETCH_ERR="$(curl -fsSL -o "$2" "$1" 2>&1)" || FETCH_RC=$?
  (( FETCH_RC == 0 ))
}

# fetch_special ADDRESS: says why a download failed when it was not the internet connection
# and not the download site's answer: the file could not be written here, or the secure
# connection could not be made. 1 when it was neither (nothing is said then).
fetch_special() {
  local detail="GET $1: curl exit $FETCH_RC: $FETCH_ERR"
  case "$FETCH_RC" in
    23)
      spx_fail disk_full "The download could not be saved, so nothing was changed. Free some disk space and try again." "$detail" ;;
    35|51|58|59|60|77|83|90|91)
      spx_fail not_secure "A secure connection to the download site could not be made, so nothing was changed. Check the date and time of this computer and the internet connection, then try again." "$detail" ;;
    *)
      return 1 ;;
  esac
  return 0
}

download_failed() {
  local detail="GET $1: curl exit $FETCH_RC: $FETCH_ERR"
  if fetch_special "$1"; then
    return 0
  fi
  if (( FETCH_RC == 22 )); then
    spx_fail not_offered "That ARTEX version is not offered for download, so nothing was changed. Check the version and try again." "$detail"
  else
    spx_fail offline "The download did not finish, so nothing was changed. Check the internet connection and try again." "$detail"
  fi
}

# Puts the unpacked release ($1) in place as version $2. Every step is checked: this runs
# where a failing command does not end the script by itself.
install_release() {
  local src="$1" tag="$2" skill name
  install -m 0755 -o root -g root "${src}/artex" "${ARTEX_HOME}/artex" || return 1
  if [[ -f "${src}/start.sh" ]]; then
    install -m 0755 -o root -g root "${src}/start.sh" "${ARTEX_HOME}/start.sh" || return 1
  fi
  if [[ -d "${src}/skills" ]]; then
    rm -rf "${ARTEX_HOME}/skills" || return 1
    cp -a "${src}/skills" "${ARTEX_HOME}/skills" || return 1
  fi
  mkdir -p "${ARTEX_HOME}/skills" || return 1
  # Re-apply Spectranox-authored skills (hexstrike, web-exploit-chains, cve-research, ...)
  # preserved at install time, so a release upgrade never drops them.
  if [[ -d /usr/local/share/spectranox/artex-skills ]]; then
    for skill in /usr/local/share/spectranox/artex-skills/*/; do
      skill="${skill%/}"
      [[ -f "${skill}/SKILL.md" ]] || continue
      name="$(basename "$skill")"
      rm -rf "${ARTEX_HOME:?}/skills/${name:?}" || return 1
      cp -a "$skill" "${ARTEX_HOME}/skills/${name}" || return 1
    done
  fi
  chown -R root:root "${ARTEX_HOME}/skills" || return 1
  chmod -R go-w "${ARTEX_HOME}/skills" || return 1
  echo "${tag}" > "${ARTEX_HOME}/VERSION" || return 1
  return 0
}

cmd_update() {
  need_root update "$@"
  local tag="${1:-}" ver zip_name src out base
  local server_problem="The download site did not say which ARTEX version is the newest. Try again later."
  if [[ -n "$tag" && ! "$tag" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]]; then
    echo "That is not a version: '$tag'. Write it like v1.2.3." >&2
    exit 1
  fi
  # Looked for before anything is downloaded: without one of them the update could only end
  # with a sentence that blames the download.
  local tool
  for tool in curl python3 sha256sum unzip; do
    if ! command -v "$tool" >/dev/null 2>&1; then
      spx_fail part_missing "$MSG_PART_MISSING" "the program '$tool' is not installed, and the update needs it"
      exit 1
    fi
  done
  if ! UPDATE_TMP="$(mktemp -d /tmp/artex-update.XXXXXX 2>/dev/null)"; then
    UPDATE_TMP=""
    spx_fail no_room "The update could not start. Free some disk space and try again." "mktemp -d /tmp/artex-update.XXXXXX failed"
    exit 1
  fi
  trap cleanup_update EXIT

  if [[ -z "$tag" ]]; then
    base="https://api.github.com/repos/${ARTEX_REPO}/releases/latest"
    if ! fetch "$base" "${UPDATE_TMP}/latest.json"; then
      if fetch_special "$base"; then
        :
      elif (( FETCH_RC == 22 )); then
        spx_fail server_problem "$server_problem" "GET $base: curl exit $FETCH_RC: $FETCH_ERR"
      else
        spx_fail offline "Could not look for a new ARTEX version. Check the internet connection and try again." \
          "GET $base: curl exit $FETCH_RC: $FETCH_ERR"
      fi
      exit 1
    fi
    tag="$(python3 -c '
import json, sys
try:
    tag = json.load(open(sys.argv[1], encoding="utf-8"))["tag_name"]
    print(tag if isinstance(tag, str) else "")
except Exception:
    print("")
' "${UPDATE_TMP}/latest.json" 2>/dev/null || true)"
    if [[ ! "$tag" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]]; then
      spx_fail server_problem "$server_problem" \
        "GET $base: the reply names no usable version; it begins: $(head -c 200 "${UPDATE_TMP}/latest.json" 2>/dev/null | tr '\n' ' ')"
      exit 1
    fi
  fi
  ver="${tag#v}"
  zip_name="artex-${ver}-linux-amd64.zip"
  base="https://github.com/${ARTEX_REPO}/releases/download/${tag}"

  echo "Downloading ARTEX ${tag}..."
  if ! fetch "${base}/${zip_name}" "${UPDATE_TMP}/${zip_name}"; then
    download_failed "${base}/${zip_name}"
    exit 1
  fi
  if ! fetch "${base}/SHA256SUMS" "${UPDATE_TMP}/SHA256SUMS"; then
    download_failed "${base}/SHA256SUMS"
    exit 1
  fi
  if ! out="$(cd "$UPDATE_TMP" && sha256sum --ignore-missing -c SHA256SUMS 2>&1)"; then
    spx_fail damaged "The download was damaged or changed, so nothing was installed. Try again." \
      "sha256sum -c for ${zip_name}: $out"
    exit 1
  fi

  # Unpacked and looked at before ARTEX is stopped: a download that cannot be used leaves
  # the running ARTEX alone.
  if ! out="$(mkdir -p "${UPDATE_TMP}/extract" 2>&1)"; then
    spx_fail no_room "The download could not be unpacked, so nothing was installed. Free some disk space and try again." \
      "mkdir ${UPDATE_TMP}/extract: $out"
    exit 1
  fi
  if ! out="$(unzip -qo "${UPDATE_TMP}/${zip_name}" -d "${UPDATE_TMP}/extract" 2>&1)"; then
    spx_fail unpack "The download could not be unpacked, so nothing was installed. Try again." "unzip ${zip_name}: $out"
    exit 1
  fi
  src="${UPDATE_TMP}/extract"
  if [[ ! -f "${src}/artex" ]]; then
    src="$(find "${UPDATE_TMP}/extract" -maxdepth 2 -name artex -type f -printf '%h\n' 2>/dev/null | head -n 1 || true)"
  fi
  if [[ -z "$src" || ! -f "${src}/artex" ]]; then
    spx_fail unpack "The download could not be unpacked, so nothing was installed. Try again." \
      "${zip_name} holds no program named artex"
    exit 1
  fi

  echo "Installing ARTEX ${tag}..."
  systemctl stop "$ARTEX_SERVICE" >/dev/null 2>&1 || true
  if ! out="$(install_release "$src" "$tag" 2>&1)"; then
    spx_fail install "ARTEX could not be updated completely. Free some disk space, then run the update again." \
      "installing ${tag} into ${ARTEX_HOME}: $out"
    systemctl start "$ARTEX_SERVICE" >/dev/null 2>&1 || true
    exit 1
  fi
  if start_service start; then
    echo "ARTEX was updated to ${tag} and is running."
  else
    spx_fail not_started "ARTEX was updated to ${tag}, but it did not start. Restart the computer." "$START_DETAIL"
    exit 1
  fi
}

# ---- HexStrike ----------------------------------------------------------------
cmd_mcp_hexstrike() {
  need_root mcp-hexstrike "$@"
  local enable=0 found=1 c dbvars out rc=0
  # HexStrike's bridge and its own service are installed by the operator: found in the usual
  # places, or named with --bridge and --server (or HEXSTRIKE_MCP and HEXSTRIKE_SERVER_URL).
  local backend="${HEXSTRIKE_SERVER_URL:-http://127.0.0.1:8888}"
  local mcp_script="${HEXSTRIKE_MCP:-}"
  while (( $# > 0 )); do
    case "$1" in
      --enable) enable=1; shift ;;
      --bridge) mcp_script="${2:-}"; shift; shift || true ;;
      --server) backend="${2:-}"; shift; shift || true ;;
      *) shift ;;
    esac
  done

  local cfg="${ARTEX_HOME}/config.json"
  if [[ ! -f "$cfg" ]]; then
    spx_fail not_set_up "$MSG_NOT_SET_UP" "$cfg does not exist"
    exit 1
  fi
  # ARTEX makes the table for its tools on its first start: it has to be running.
  if ! wait_healthy 40; then
    spx_fail not_running "$MSG_NOT_RUNNING" "${ARTEX_URL}/api/health gave no answer in 40 tries"
    exit 1
  fi

  [[ -z "$mcp_script" ]] && mcp_script="$(command -v hexstrike-mcp 2>/dev/null || true)"
  if [[ -z "$mcp_script" ]]; then
    for c in /opt/hexstrike-ai/hexstrike_mcp.py /usr/share/hexstrike-ai/hexstrike_mcp.py \
             /usr/lib/hexstrike-ai/hexstrike_mcp.py /usr/local/share/hexstrike-ai/hexstrike_mcp.py; do
      [[ -f "$c" ]] && { mcp_script="$c"; break; }
    done
  fi
  if [[ -z "$mcp_script" ]]; then
    found=0
    mcp_script="/opt/hexstrike-ai/hexstrike_mcp.py"
    enable=0
  fi

  # The database sign-in of ARTEX, from its settings, for psql.
  dbvars="$(python3 - "$cfg" 2>&1 <<'PY'
import json, sys, shlex
d = json.load(open(sys.argv[1], encoding="utf-8")).get("database", {})
print("PGHOST=" + shlex.quote(str(d.get("host", "127.0.0.1"))))
print("PGPORT=" + shlex.quote(str(d.get("port", 5432))))
print("PGUSER=" + shlex.quote(str(d.get("user", "artex"))))
print("PGPASSWORD=" + shlex.quote(str(d.get("password", ""))))
print("PGDATABASE=" + shlex.quote(str(d.get("dbname", "artex"))))
PY
)" || rc=$?
  if (( rc != 0 )); then
    spx_fail settings_unreadable "ARTEX's settings could not be read. Start it once with: sudo artex-ctl start. Then run this again." \
      "reading the database part of $cfg: $(printf '%s' "$dbvars" | tail -n 1)"
    exit 1
  fi
  eval "$dbvars"
  export PGHOST PGPORT PGUSER PGPASSWORD PGDATABASE

  local args_json enabled
  args_json="$(python3 -c 'import json,sys; print(json.dumps([sys.argv[1],"--server",sys.argv[2]]))' "$mcp_script" "$backend")"
  enabled=false; [[ "$enable" == "1" ]] && enabled=true

  out="$(psql -v ON_ERROR_STOP=1 -q 2>&1 <<SQL
INSERT INTO mcp_servers (name, transport, command, args, env, enabled, timeout_seconds)
VALUES ('hexstrike', 'stdio', 'python3', \$j\$${args_json}\$j\$::jsonb, '{}'::jsonb, ${enabled}, 600)
ON CONFLICT (name) DO UPDATE SET
  transport = 'stdio', command = 'python3',
  args = EXCLUDED.args, enabled = ${enabled}, timeout_seconds = 600;
SQL
)" || rc=$?
  if (( rc != 0 )); then
    spx_fail not_added "HexStrike could not be added. Restart ARTEX with: sudo artex-ctl restart. Then run this again." \
      "psql upsert into mcp_servers (bridge ${mcp_script}, service ${backend}): exit $rc: $out"
    exit 1
  fi
  if spx_debug_on; then
    echo "detail: written with enabled=${enabled}, bridge=${mcp_script}, service=${backend}" >&2
  fi
  if (( ! found )); then
    echo "HexStrike is not installed on this computer, so it was added switched off."
    echo "After you install it, run 'sudo artex-ctl mcp-hexstrike --enable --bridge FILE', where FILE is the bridge file of HexStrike."
  elif [[ "$enabled" == "true" ]]; then
    echo "HexStrike was added to ARTEX and is switched on."
  else
    echo "HexStrike was added to ARTEX, switched off. To switch it on, run 'sudo artex-ctl mcp-hexstrike --enable'."
  fi
  echo "You can switch it on or off in ARTEX under System > MCP."
  echo "Treat what HexStrike reports as a hint to check, not as proof."
}

usage() {
  cat <<'EOF'
Usage: artex-ctl <command>

Commands:
  start                 Start ARTEX and show the one-time setup code
  stop                  Stop ARTEX
  restart               Restart ARTEX
  status                Show whether ARTEX, its database and the AI engine are running
  token                 Show the one-time setup code
  logs [--no-follow]    Show ARTEX's own log (asks for sudo)
  open                  Start ARTEX if needed and open it in the browser
  update [vX.Y.Z]       Download a new ARTEX version, check it and install it
  mcp-hexstrike [--enable] [--bridge FILE] [--server ADDRESS]
                        Add HexStrike AI to ARTEX as a tool. It is added switched off
                        unless --enable is given. --bridge names the bridge file of
                        HexStrike, --server the address its own service listens on.
EOF
}

case "${1:-status}" in
  start)   cmd_start ;;
  stop)    cmd_stop ;;
  restart) cmd_restart ;;
  status)  cmd_status ;;
  token)   cmd_token ;;
  logs)    shift; cmd_logs "${1:-}" ;;
  open)    cmd_open ;;
  health)
    if is_healthy; then
      echo "ARTEX: running"
    else
      echo "ARTEX: not running"
      exit 1
    fi
    ;;
  update)  shift; cmd_update "${1:-}" ;;
  mcp-hexstrike) shift; cmd_mcp_hexstrike "$@" ;;
  -h|--help|help) usage ;;
  *) echo "Unknown command: $1" >&2; usage; exit 1 ;;
esac
