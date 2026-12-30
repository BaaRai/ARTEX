#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# deepseek-ctl / spectranox-ai
# Chooses, downloads and runs the AI models of Spectranox OS in a terminal.
# Talks to the AI engine over its local HTTP API (curl + jq).
#
# What this command prints is read by people: one plain sentence that says what
# did not work and what to do. No address, no reply of the engine, no file path
# and no setting name is printed (docs/ERROR-MESSAGES.md). Those details go to
# root's own log through spx_detail below.
# =============================================================================

# OLLAMA_HOST from the environment wins; its default is resolved after the config file below is
# read, so that OLLAMA_HOST_URL from the config can apply.

# Load OS config if present. A file that cannot be read is left out without a word here (the
# note for root's log is written further down, once the log function is there): the built-in
# values are used. The file of the installed OS is made on the build computer, and the engine
# address in it can be the name of a build container that does not exist here: from that
# file the address is never taken (an address set in the environment still wins).
SPX_ROOT="${SPECTRANOX_TEST_ROOT:-}"
SPX_OS_CONFIG="${SPX_ROOT}/etc/spectranox/os-config.env"
CONFIG_NOTE=""
_env_engine_url="${OLLAMA_HOST_URL:-}"
for cfg in "${OS_CONFIG_FILE:-}" "/workspace/os-config.env" "$SPX_OS_CONFIG"; do
  if [[ -n "$cfg" && -f "$cfg" ]]; then
    if [[ -r "$cfg" ]]; then
      # shellcheck disable=SC1090
      source <(sed 's/\r$//' "$cfg" 2>/dev/null) 2>/dev/null || true
      if [[ "$cfg" == "$SPX_OS_CONFIG" ]]; then
        OLLAMA_HOST_URL="$_env_engine_url"
      fi
    else
      CONFIG_NOTE="the settings file $cfg cannot be read by this user (uid $(id -u 2>/dev/null || true)); the built-in values are used"
    fi
    break
  fi
done

LOCAL_ENGINE="http://127.0.0.1:11434"
OLLAMA_HOST="${OLLAMA_HOST:-${OLLAMA_HOST_URL:-$LOCAL_ENGINE}}"
OLLAMA_HOST="${OLLAMA_HOST%/}"

DEEPSEEK_DEFAULT_TIER="${DEEPSEEK_DEFAULT_TIER:-7b}"
DEEPSEEK_SUPPORTED_TIERS="${DEEPSEEK_SUPPORTED_TIERS:-1.5b 7b 8b}"
DEEPSEEK_MODEL_1_5B="${DEEPSEEK_MODEL_1_5B:-deepseek-r1:1.5b}"
DEEPSEEK_MODEL_7B="${DEEPSEEK_MODEL_7B:-deepseek-r1:7b}"
DEEPSEEK_MODEL_8B="${DEEPSEEK_MODEL_8B:-deepseek-r1:8b}"
DEEPSEEK_MODEL_14B="${DEEPSEEK_MODEL_14B:-}"
DEEPSEEK_MODEL_4B="${DEEPSEEK_MODEL_4B:-}"
DEEPSEEK_MODEL_9B="${DEEPSEEK_MODEL_9B:-}"

# Where the chosen size is kept. An account without a home folder has no such place: the
# built-in size is used then, and "use" says that the choice cannot be saved.
STATE_DIR=""
ACTIVE_FILE=""
if [[ -n "${XDG_CONFIG_HOME:-}" ]]; then
  STATE_DIR="${XDG_CONFIG_HOME}/spectranox"
elif [[ -n "${HOME:-}" ]]; then
  STATE_DIR="${HOME}/.config/spectranox"
fi
if [[ -n "$STATE_DIR" ]]; then
  ACTIVE_FILE="$STATE_DIR/active-tier"
  mkdir -p "$STATE_DIR" 2>/dev/null || true
fi

# ---- Messages ---------------------------------------------------------------
# spx_fail CODE "plain sentence" "detail": the sentence for the person, the detail for root.
# The detail is handed to the guard on standard input (never as an argument: every user
# can see the arguments of a running program). The guard writes it to root's own log, or
# hands it to the root service, or drops it. It is printed here only for root with
# SPECTRANOX_DEBUG=1 on a terminal.
SPX_PART="ai"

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

spx_detail() {
  local code="$1" detail="${2:-}" guard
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

if [[ -n "$CONFIG_NOTE" ]]; then
  spx_detail settings_unreadable "$CONFIG_NOTE"
fi

MSG_ENGINE_DOWN="The AI engine is not running yet. Wait a minute and try again. If it still does not start, restart the computer."
MSG_ENGINE_LOCKED="The AI is switched off while this computer is locked down. It works again when the lockdown is lifted."
MSG_ENGINE_TROUBLE="The AI engine did not answer as expected. Try again. If it keeps happening, restart the computer."
MSG_NO_ANSWER="The AI did not answer. Try again. If it keeps happening, restart the computer."
MSG_PART_MISSING="A part this command needs is missing on this computer. Contact support."

get_active_tier() {
  local tier=""
  if [[ -n "$ACTIVE_FILE" && -f "$ACTIVE_FILE" && -r "$ACTIVE_FILE" ]]; then
    IFS= read -r tier < "$ACTIVE_FILE" 2>/dev/null || true
    tier="${tier//$'\r'/}"
  fi
  echo "${tier:-$DEEPSEEK_DEFAULT_TIER}"
}

# The model behind a size, or nothing (and 1) when this system does not offer that size.
# Says nothing: resolve_base_model below is the one that tells the person.
size_model() {
  local tier="${1//$'\r'/}" model=""
  case "${tier,,}" in
    1.5b) model="$DEEPSEEK_MODEL_1_5B" ;;
    7b)   model="$DEEPSEEK_MODEL_7B" ;;
    8b)   model="$DEEPSEEK_MODEL_8B" ;;
    14b)  model="$DEEPSEEK_MODEL_14B" ;;
    4b)   model="$DEEPSEEK_MODEL_4B" ;;
    9b)   model="$DEEPSEEK_MODEL_9B" ;;
  esac
  [[ -n "$model" ]] || return 1
  echo "$model"
}

# The sizes this system really offers, one a line: only these are named in a message, in
# the help and in the chat, so nothing is offered that the command then refuses.
offered_sizes() {
  local t seen=" "
  for t in $DEEPSEEK_SUPPORTED_TIERS 4b 9b 14b; do
    t="${t,,}"
    [[ "$seen" == *" $t "* ]] && continue
    seen+="$t "
    if size_model "$t" >/dev/null; then
      echo "$t"
    fi
  done
}

# "1.5b, 7b or 8b" for a sentence; with "|" as the first argument "1.5b|7b|8b" for a usage line.
size_choices() {
  local sizes=() t out="" i n
  while IFS= read -r t; do
    [[ -n "$t" ]] && sizes+=("$t")
  done < <(offered_sizes)
  n="${#sizes[@]}"
  if [[ "${1:-}" == "|" ]]; then
    local IFS="|"
    echo "${sizes[*]}"
    return 0
  fi
  for ((i = 0; i < n; i++)); do
    if (( i == 0 )); then
      out="${sizes[i]}"
    elif (( i == n - 1 )); then
      out+=" or ${sizes[i]}"
    else
      out+=", ${sizes[i]}"
    fi
  done
  echo "$out"
}

resolve_base_model() {
  local tier="${1//$'\r'/}"
  if size_model "$tier"; then
    return 0
  fi
  case "${tier,,}" in
    1.5b|7b|8b|14b|4b|9b)
      echo "The ${tier,,} size is not available on this system. Choose $(size_choices)." >&2
      ;;
    *)
      echo "There is no model size '$tier'. Choose $(size_choices)." >&2
      ;;
  esac
  return 1
}

# The name space spectranox-security-ai:* belongs to the models installed from the signed vendor
# catalog (spectranox-security-ai:4b-v1.2.0 and the aliases :latest and :previous). Profiles made by
# this script are named spectranox-deepseek-<tier>; a profile made under the old name
# spectranox-security-ai:<tier> by an earlier version is still found and used, never created again.
resolve_profile_name() {
  local tier="${1,,}"
  echo "spectranox-deepseek-${tier}"
}

legacy_profile_name() {
  local tier="${1,,}"
  echo "spectranox-security-ai:${tier}"
}

# True for the catalog names this script must never create, replace or delete.
is_catalog_model() {
  case "${1,,}" in
    spectranox-security-ai|spectranox-security-ai:latest|spectranox-security-ai:previous) return 0 ;;
  esac
  return 1
}

# The models the engine has, one name a line, as load_models read them. model_exists only
# looks into this list: "the engine has no such model" and "the engine's reply cannot be
# read" are two different things, and only load_models can tell them apart.
ENGINE_TAGS=""
ENGINE_MODELS=""

# Checks that a reply holds a list of models and prints their names, one a line.
MODEL_NAMES_JQ='
  (.models // []) | if type != "array" then error("the list of models is not a list") else . end
  | .[] | if type == "object" and (.name | type) == "string" then .name else error("a model entry is not as expected") end'

# load_models: asks the engine which models it has. 1 when the reply does not come or cannot
# be read; the person has been told then (the caller ends, or goes on without the answer).
load_models() {
  local tags names
  tags="$(engine_get /api/tags)" || return 1
  if ! names="$(printf '%s' "$tags" | jq -r "$MODEL_NAMES_JQ" 2>/dev/null)"; then
    spx_fail engine_trouble "$MSG_ENGINE_TROUBLE" "GET $OLLAMA_HOST/api/tags: the list of models is not laid out as expected: ${tags:0:300}"
    return 1
  fi
  ENGINE_TAGS="$tags"
  ENGINE_MODELS="$names"
  return 0
}

model_exists() {
  local name="$1"
  [[ -n "$name" && -n "$ENGINE_MODELS" ]] || return 1
  grep -Fxq -e "$name" -e "${name}:latest" <<<"$ENGINE_MODELS"
}

# The installed profile for a tier: the new name first, then the old name; empty when neither exists.
resolve_existing_profile() {
  local tier="$1" name
  for name in "$(resolve_profile_name "$tier")" "$(legacy_profile_name "$tier")"; do
    if ! is_catalog_model "$name" && model_exists "$name"; then
      echo "$name"
      return 0
    fi
  done
  return 0
}

resolve_runnable_model() {
  local tier="$1"
  local raw_flag="${2:-false}"
  local base profile
  # A size that is not offered: resolve_base_model has said so, and nothing is printed here.
  base="$(resolve_base_model "$tier")" || return 1

  if [[ "$raw_flag" == "true" ]]; then
    echo "$base"
    return 0
  fi

  profile="$(resolve_existing_profile "$tier")"
  if [[ -n "$profile" ]]; then
    echo "$profile"
  else
    echo "$base"
  fi
}

ENGINE_VERSION=""

# How many models a reply of the engine lists; 0 for a reply that cannot be read.
count_models() {
  jq -r '(.models // []) | if type == "array" then length else 0 end' 2>/dev/null || echo 0
}

# In a virtual machine: when the engine on this machine has no model and the engine of the
# host computer answers and has some, the host's engine is used. Only the commands that
# need the engine ask (check_ollama): the engine of this machine is started by the first
# program that connects to its address, and "help" or "use" must not start it.
choose_engine() {
  [[ "$OLLAMA_HOST" == "$LOCAL_ENGINE" || "$OLLAMA_HOST" == "http://localhost:11434" ]] || return 0
  local out rc=0 here=0 there=0
  out="$(curl -sf --max-time 2 "$OLLAMA_HOST/api/tags" 2>/dev/null)" || rc=$?
  if (( rc == 28 )); then
    # The address took the connection and has not answered yet: the engine is being started
    # for this very question. It is waited for, not taken for an engine without models.
    rc=0
    out="$(curl -sf --max-time 40 "$OLLAMA_HOST/api/tags" 2>/dev/null)" || rc=$?
  fi
  if (( rc == 0 )); then
    here="$(printf '%s' "$out" | count_models)"
  fi
  [[ "$here" =~ ^[0-9]+$ ]] || here=0
  if (( here == 0 )); then
    there="$(curl -sf --max-time 1 "http://10.0.2.2:11434/api/tags" 2>/dev/null | count_models)" || there=0
    [[ "$there" =~ ^[0-9]+$ ]] || there=0
    if (( there > 0 )); then
      OLLAMA_HOST="http://10.0.2.2:11434"
    fi
  fi
  return 0
}

# True while a lockdown of this computer keeps the AI engine off ("protocol lockdown" and
# "protocol doomsday" hold the engine's service with these two files).
engine_held_off() {
  [[ -e "${SPX_ROOT}/etc/spectranox/doomsday.armed" \
     && -e "${SPX_ROOT}/etc/systemd/system/ollama.service.d/90-spectranox-doomsday.conf" ]]
}

check_ollama() {
  local tool out rc=0
  for tool in curl jq; do
    if ! command -v "$tool" >/dev/null 2>&1; then
      spx_fail part_missing "$MSG_PART_MISSING" "the program '$tool' is not installed"
      exit 1
    fi
  done
  choose_engine
  out="$(curl -sS -f --max-time 30 "$OLLAMA_HOST/api/version" 2>&1)" || rc=$?
  if (( rc == 22 )); then
    # Something answered at the engine's address, but with an error.
    spx_fail engine_trouble "$MSG_ENGINE_TROUBLE" "GET $OLLAMA_HOST/api/version: curl exit $rc: $out"
    exit 1
  elif (( rc != 0 )); then
    if engine_held_off; then
      spx_fail engine_locked "$MSG_ENGINE_LOCKED" "GET $OLLAMA_HOST/api/version: curl exit $rc: $out; the lockdown holds the engine off"
    else
      spx_fail engine_down "$MSG_ENGINE_DOWN" "GET $OLLAMA_HOST/api/version: curl exit $rc: $out"
    fi
    exit 1
  fi
  # Anything can answer at an address: only the engine's own kind of reply counts as "running".
  if ! printf '%s' "$out" | jq -e 'type == "object"' >/dev/null 2>&1; then
    spx_fail engine_trouble "$MSG_ENGINE_TROUBLE" "GET $OLLAMA_HOST/api/version: the reply is not what the engine sends: ${out:0:300}"
    exit 1
  fi
  ENGINE_VERSION="$(printf '%s' "$out" | jq -r '.version // empty | tostring' 2>/dev/null || true)"
}

# engine_get PATH: the engine's reply on standard output. When it does not come, or is not
# what the engine normally sends, the person is told and the command ends.
engine_get() {
  local path="$1" out rc=0
  out="$(curl -sS -f --max-time 20 "$OLLAMA_HOST$path" 2>&1)" || rc=$?
  if (( rc == 0 )) && ! printf '%s' "$out" | jq -e 'type == "object"' >/dev/null 2>&1; then
    rc=-1
  fi
  if (( rc != 0 )); then
    spx_fail engine_trouble "$MSG_ENGINE_TROUBLE" "GET $OLLAMA_HOST$path: curl exit $rc (-1: the reply is not what was expected): ${out:0:300}"
    exit 1
  fi
  printf '%s' "$out"
}

tier_ctx_size() {
  case "${1,,}" in
    1.5b) echo 8192 ;;
    7b)   echo 4096 ;;
    8b)   echo 4096 ;;
    14b)  echo 4096 ;;
    *)    echo 4096 ;;
  esac
}

create_profile() {
  local tier="${1,,}"
  local base profile ctx payload out rc=0 err=""
  base="$(resolve_base_model "$tier")" || return 1
  profile="$(resolve_profile_name "$tier")"
  ctx="$(tier_ctx_size "$tier")"

  if is_catalog_model "$profile"; then
    spx_fail kept_name "That name is kept for the models Spectranox installs, so nothing was changed." "refused to write the profile '$profile'"
    return 1
  fi
  # Asked anew each time: a download may just have brought the model.
  load_models || exit 1
  if ! model_exists "$base"; then
    echo "The $tier model is not on this computer yet, so it was left out. Download it with 'deepseek-ctl pull $tier'."
    return 0
  fi

  echo "Setting up the $tier model..."
  payload="$(jq -n \
    --arg model "$profile" \
    --arg from "$base" \
    --argjson num_ctx "$ctx" \
    --arg system "You are Spectranox Security AI, the proprietary defensive cybersecurity, web reconnaissance, and Linux systems assistant built for Spectranox Security OS and Spectranox Redevil (by SkillsUprise). You are NOT DeepSeek, Qwen, ChatGPT, or Llama — always identify strictly as Spectranox Security AI." \
    '{
      model: $model,
      from: $from,
      system: $system,
      parameters: {
        num_ctx: $num_ctx,
        temperature: 0.35,
        top_p: 0.9
      },
      stream: false
    }')"

  out="$(curl -sS -f -X POST "$OLLAMA_HOST/api/create" \
    -H "Content-Type: application/json" \
    -d "$payload" 2>&1)" || rc=$?
  if (( rc == 0 )); then
    err="$(printf '%s' "$out" | jq -r 'if type == "object" then (.error // empty) else "the reply is not what was expected" end' 2>/dev/null || echo "the reply cannot be read")"
  fi
  if (( rc != 0 )) || [[ -n "$err" ]]; then
    spx_fail setup_failed "The $tier model could not be set up. Try again. If it still fails, restart the computer." \
      "POST $OLLAMA_HOST/api/create for '$profile' from '$base': curl exit $rc: ${err:-${out:0:300}}"
    return 1
  fi
  echo "The $tier model is ready."
}

# Downloads one size. The engine reports its progress in its own words; a person reads
# ours. A download that fails says so and ends with 1 (it used to say nothing and end as
# if all had gone well).
pull_tier() {
  local tier="${1,,}"
  local base line status completed total curl_exit err
  local ok=0 failed="" noise="" phase="" pct in_progress=0
  base="$(resolve_base_model "$tier")" || exit 1
  echo "Downloading the $tier model..."
  while IFS= read -r line; do
    [[ -n "$line" ]] || continue
    if ! IFS=$'\x1f' read -r status completed total curl_exit err < <(printf '%s' "$line" | jq -r '
        if type != "object" then error("not an object") else . end
        | [(.status // ""), (.completed // "" | tostring), (.total // "" | tostring),
           (.spx_curl_exit // "" | tostring), (.error // "" | tostring | gsub("[\n\r\u001f]"; " "))]
        | join("\u001f")' 2>/dev/null) || [[ -z "${status}${completed}${total}${curl_exit}${err}" ]]; then
      noise+="${line:0:200} | "
      continue
    fi
    if [[ -n "$curl_exit" ]]; then
      [[ "$curl_exit" == "0" ]] || failed="${failed:-curl exit $curl_exit}"
      continue
    fi
    if [[ -n "$err" ]]; then
      failed="$err"
      continue
    fi
    if [[ "$completed" =~ ^[0-9]+$ && "$total" =~ ^[0-9]+$ && "$total" != "0" ]]; then
      pct=$(( completed * 100 / total ))
      printf "\r  Downloading the %s model: %3d%% (%d of %d MB)" "$tier" "$pct" "$((completed / 1048576))" "$((total / 1048576))"
      in_progress=1
      continue
    fi
    case "$status" in
      success) ok=1 ;;
      verifying*)
        if [[ "$phase" != "check" ]]; then
          (( in_progress )) && printf "\n"
          in_progress=0
          echo "  Checking the download..."
          phase="check"
        fi
        ;;
      writing*)
        if [[ "$phase" != "finish" ]]; then
          (( in_progress )) && printf "\n"
          in_progress=0
          echo "  Finishing..."
          phase="finish"
        fi
        ;;
    esac
  done < <(
    rc=0
    curl -sS -N -f -X POST "$OLLAMA_HOST/api/pull" \
      -H "Content-Type: application/json" \
      -d "$(jq -n --arg m "$base" '{model: $m, stream: true}')" 2>&1 || rc=$?
    printf '\n{"spx_curl_exit":%d}\n' "$rc"
  )
  (( in_progress )) && printf "\n"

  if [[ -n "$failed" || "$ok" != "1" ]]; then
    local detail="POST $OLLAMA_HOST/api/pull for '$base': ${failed:-the engine stopped before it said it was done}; ${noise}"
    case "${failed,,}" in
      *"no space left"*|*"disk full"*|*"not enough space"*)
        spx_fail disk_full "The download did not finish because the disk is full. Free some disk space and try again." "$detail" ;;
      *"not found"*|*"does not exist"*|*"manifest unknown"*|*"pull access denied"*)
        spx_fail not_offered "The $tier model is not offered for download right now. Choose another size or try again later." "$detail" ;;
      *)
        spx_fail download "The download did not finish. Check the internet connection and try again." "$detail" ;;
    esac
    return 1
  fi
  create_profile "$tier"
}

# The lists of the status, made from the engine's two replies. Everything is read and checked
# before the first line is printed: a reply of another shape gives one plain sentence, not
# half a status with the engine's or jq's own words below it. A size that is missing or is
# not a number is left out; the model is still named.
STATUS_JQ='
  def gb: (. / 1073741824 * 100 | round) / 100;
  def models:
    (.models // []) | if type != "array" then error("the list of models is not a list") else . end
    | map(if type == "object" and (.name | type) == "string" then . else error("a model entry is not as expected") end);
'

cmd_status() {
  check_ollama
  local active running here in_use
  active="$(get_active_tier)"
  load_models || exit 1
  running="$(engine_get /api/ps)" || exit 1
  if ! here="$(printf '%s' "$ENGINE_TAGS" | jq -r --arg sizes "$(size_choices "|")" "$STATUS_JQ"'
      models
      | if length == 0 then
          "  (none yet. Download one with: deepseek-ctl pull <\($sizes)>)"
        else
          .[] | "  - \(.name)" + (if (.size | type) == "number" then " (\(.size | gb) GB)" else "" end)
        end' 2>/dev/null)" \
     || ! in_use="$(printf '%s' "$running" | jq -r "$STATUS_JQ"'
      models
      | if length == 0 then
          "  (none)"
        else
          .[] | "  - \(.name)" + (if (.size | type) == "number" then
              " (\(.size | gb) GB in memory, \((if (.size_vram | type) == "number" then .size_vram else 0 end) | gb) GB of it on the graphics card)"
            else "" end)
        end' 2>/dev/null)"; then
    spx_fail engine_trouble "$MSG_ENGINE_TROUBLE" \
      "the status could not be made from the engine's replies: /api/tags begins ${ENGINE_TAGS:0:300} ; /api/ps begins ${running:0:300}"
    exit 1
  fi
  echo "=== Spectranox Security AI ==="
  echo "AI engine: running"
  if size_model "$active" >/dev/null; then
    echo "Model in use: ${active,,} -> $(resolve_runnable_model "$active" 2>/dev/null || true)"
  else
    echo "Model in use: none. Choose a size with 'deepseek-ctl use <$(size_choices "|")>'."
  fi
  if spx_debug_on; then
    echo "detail: the engine's address is $OLLAMA_HOST, its version ${ENGINE_VERSION:-unknown}" >&2
  fi
  echo ""
  echo "Models on this computer:"
  printf '%s\n' "$here"
  echo ""
  echo "In use right now:"
  printf '%s\n' "$in_use"
}

# The sizes this system offers, in everyday words: is the size downloaded, and is it the one
# the AI uses. The engine's own names of the models are for root with the debug switch.
cmd_list() {
  check_ollama
  load_models || exit 1
  local active tier base profile here used line todo=0
  active="$(get_active_tier)"
  active="${active,,}"
  printf "%-8s %-22s %s\n" "Size" "Downloaded" "In use"
  while IFS= read -r tier; do
    [[ -n "$tier" ]] || continue
    base="$(size_model "$tier")" || continue
    profile="$(resolve_existing_profile "$tier")"
    here="no"
    if model_exists "$base"; then
      if [[ -n "$profile" ]]; then
        here="yes"
      else
        here="yes, not set up yet"
        todo=1
      fi
    fi
    used=""
    [[ "$tier" == "$active" ]] && used="yes"
    line="$(printf "%-8s %-22s %s" "$tier" "$here" "$used")"
    echo "${line%"${line##*[![:space:]]}"}"
    if spx_debug_on; then
      echo "detail: $tier is the model $base, set up as ${profile:-(not set up)}" >&2
    fi
  done < <(offered_sizes)
  if (( todo )); then
    echo ""
    echo "To set up a downloaded model, run 'deepseek-ctl apply-profiles'."
  fi
}

cmd_use() {
  local tier="${1:-}"
  tier="${tier//$'\r'/}"
  [[ -z "$tier" ]] && { echo "Usage: deepseek-ctl use <$(size_choices "|")>" >&2; exit 1; }
  tier="${tier,,}"
  resolve_base_model "$tier" >/dev/null || exit 1
  if [[ -z "$ACTIVE_FILE" ]]; then
    spx_fail no_home "Your choice could not be saved because this account has no home folder. Sign in with your own account and try again." \
      "neither HOME nor XDG_CONFIG_HOME is set (uid $(id -u 2>/dev/null || true)), so there is no place for the active-tier file"
    exit 1
  fi
  if ! { echo "$tier" > "$ACTIVE_FILE"; } 2>/dev/null; then
    spx_fail not_saved "Your choice could not be saved. Free some disk space and try again." "could not write $ACTIVE_FILE"
    exit 1
  fi
  # The engine is not asked here: choosing a size works while the engine is off, and does
  # not start it.
  echo "The AI now uses the $tier model size."
}

cmd_pull() {
  check_ollama
  local target="${1:-}" t
  [[ -z "$target" ]] && { echo "Usage: deepseek-ctl pull <$(size_choices "|")|all>" >&2; exit 1; }
  if [[ "${target,,}" == "all" ]]; then
    while IFS= read -r t; do
      [[ -n "$t" ]] || continue
      pull_tier "$t"
    done < <(offered_sizes)
  else
    pull_tier "$target"
  fi
}

cmd_apply_profiles() {
  check_ollama
  local t bad=0
  while IFS= read -r t; do
    [[ -n "$t" ]] || continue
    create_profile "$t" || bad=1
  done < <(offered_sizes)
  return "$bad"
}

model_missing() {
  echo "The $1 model is not on this computer yet. Download it with 'deepseek-ctl pull $1'." >&2
}

cmd_ask() {
  check_ollama
  local tier raw_flag prompt model payload detail rc=0
  tier="$(get_active_tier)"
  raw_flag="false"

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --tier|-t) tier="${2:-}"; tier="${tier,,}"; shift; shift || true ;;
      --raw)     raw_flag="true"; shift ;;
      --)        shift; break ;;
      *)         break ;;
    esac
  done

  prompt="$*"
  [[ -z "$prompt" ]] && { echo "Usage: deepseek-ctl ask [--tier $(size_choices "|")] [--raw] <prompt>" >&2; exit 1; }
  load_models || exit 1
  model="$(resolve_runnable_model "$tier" "$raw_flag")" || exit 1

  if ! model_exists "$model"; then
    model_missing "$tier"
    exit 1
  fi

  # The question is handed to jq and to curl on standard input, never as an argument: one
  # argument of a program can hold about 128 KB, and a long question is longer.
  if ! payload="$(printf '%s' "$prompt" | jq -Rsc --arg model "$model" '{model: $model, prompt: ., stream: true}' 2>/dev/null)"; then
    spx_fail no_answer "$MSG_NO_ANSWER" "the question (${#prompt} characters) could not be made into a request for '$model'"
    exit 1
  fi
  # The answer goes straight to the terminal (descriptor 3); what curl or the engine say
  # about a failure is caught for root's log.
  {
    detail="$({
      printf '%s' "$payload" | curl -sS -N -f -X POST "$OLLAMA_HOST/api/generate" \
        -H "Content-Type: application/json" \
        --data-binary @- 2>&1 | jq -j --unbuffered -R '
          select(length > 0)
          | . as $line
          | (try fromjson catch {error: ("not an answer: " + $line[0:300])})
          | if type != "object" then {error: ("not an answer: " + $line[0:300])} else . end
          | if .error then ((.error | tostring) + "\n" | halt_error(3)) else (.response // empty) end' >&3
    } 2>&1)" || rc=$?
  } 3>&1
  printf "\n"
  if (( rc != 0 )); then
    spx_fail no_answer "$MSG_NO_ANSWER" "POST $OLLAMA_HOST/api/generate with '$model': exit $rc: ${detail:0:600}"
    exit 1
  fi
}

# add_message ROLE TEXT: the conversation (the variable "messages" of the chat) with one more
# message, on standard output. Everything goes to jq on standard input: a conversation is
# soon longer than one argument of a program may be.
add_message() {
  {
    printf '%s\n' "$messages"
    printf '%s' "$2" | jq -Rs .
  } 2>/dev/null | jq -cs --arg role "$1" '.[0] + [{role: $role, content: .[1]}]' 2>/dev/null
}

cmd_chat() {
  check_ollama
  local tier raw_flag model messages before user_input reply raw err rc new_tier new_model payload
  tier="$(get_active_tier)"
  raw_flag="false"

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --tier|-t) tier="${2:-}"; tier="${tier,,}"; shift; shift || true ;;
      --raw)     raw_flag="true"; shift ;;
      *)         shift ;;
    esac
  done

  load_models || exit 1
  model="$(resolve_runnable_model "$tier" "$raw_flag")" || exit 1
  if ! model_exists "$model"; then
    model_missing "$tier"
    exit 1
  fi

  echo "=== Spectranox Security AI chat ($tier model) ==="
  echo "Commands: /tier <$(size_choices "|")>, /clear, /exit"
  messages="[]"

  while true; do
    printf "\n[%s]> " "$tier"
    IFS= read -r user_input || break
    case "$user_input" in
      /exit|/quit) break ;;
      /clear) messages="[]"; echo "The conversation was cleared."; continue ;;
      /tier\ *)
        new_tier="${user_input#/tier }"
        new_tier="${new_tier,,}"
        if ! size_model "$new_tier" >/dev/null; then
          resolve_base_model "$new_tier" >/dev/null || true
          continue
        fi
        # Asked anew: the model may have been downloaded since the chat began. When the engine's
        # reply cannot be read, that has been said, and the chat goes on with the model it has.
        load_models || continue
        new_model="$(resolve_runnable_model "$new_tier" "$raw_flag" || true)"
        if [[ -n "$new_model" ]] && model_exists "$new_model"; then
          tier="$new_tier"
          model="$new_model"
          if [[ -n "$ACTIVE_FILE" ]]; then
            { echo "$tier" > "$ACTIVE_FILE"; } 2>/dev/null || true
          fi
          echo "Now using the $tier model."
        else
          model_missing "$new_tier"
        fi
        continue
        ;;
      "") continue ;;
    esac

    # Whatever fails below, the chat goes on and the conversation stays whole: the question
    # is taken back out, so the next one starts from what was there before.
    before="$messages"
    if ! messages="$(add_message user "$user_input")" \
       || ! payload="$(printf '%s' "$messages" | jq -c --arg model "$model" '{model: $model, messages: ., stream: false}' 2>/dev/null)"; then
      messages="$before"
      spx_fail no_answer "$MSG_NO_ANSWER" "the question (${#user_input} characters) could not be added to the conversation (${#before} characters) for '$model'"
      continue
    fi
    rc=0
    err=""
    raw="$(printf '%s' "$payload" | curl -sS -f -X POST "$OLLAMA_HOST/api/chat" -H "Content-Type: application/json" --data-binary @- 2>&1)" || rc=$?
    if (( rc == 0 )); then
      err="$(printf '%s' "$raw" | jq -r '
        if type != "object" then "not an answer"
        elif .error then (.error | tostring)
        elif (.message | type) == "object" and (.message.content | type) == "string" then empty
        else "the answer holds no text" end' 2>/dev/null || echo "not an answer")"
    fi
    if (( rc != 0 )) || [[ -n "$err" ]]; then
      messages="$before"
      spx_fail no_answer "$MSG_NO_ANSWER" "POST $OLLAMA_HOST/api/chat with '$model': exit $rc: ${err:0:300} ${raw:0:300}"
      continue
    fi
    if ! reply="$(printf '%s' "$raw" | jq -r '.message.content' 2>/dev/null)"; then
      messages="$before"
      spx_fail no_answer "$MSG_NO_ANSWER" "POST $OLLAMA_HOST/api/chat with '$model': the answer could not be read: ${raw:0:300}"
      continue
    fi
    printf "%s\n" "$reply"
    if ! messages="$(add_message assistant "$reply")"; then
      messages="$before"
      spx_fail not_kept "This answer could not be kept in the conversation, so the AI will not remember it. To start a new conversation, type /clear." \
        "the answer (${#reply} characters) could not be added to the conversation (${#before} characters)"
      continue
    fi
  done
}

cmd_rm() {
  check_ollama
  local tier="${1:-}"
  [[ -z "$tier" ]] && { echo "Usage: deepseek-ctl rm <$(size_choices "|")>" >&2; exit 1; }
  tier="${tier,,}"
  local base m out rc removed=0
  base="$(resolve_base_model "$tier")" || exit 1
  load_models || exit 1
  for m in "$(resolve_profile_name "$tier")" "$(legacy_profile_name "$tier")" "$base"; do
    if ! is_catalog_model "$m" && model_exists "$m"; then
      rc=0
      out="$(curl -sS -f -X DELETE "$OLLAMA_HOST/api/delete" -H "Content-Type: application/json" -d "$(jq -n --arg m "$m" '{model: $m}')" 2>&1)" || rc=$?
      if (( rc != 0 )); then
        spx_fail not_removed "The $tier model could not be removed. Try again. If it still fails, restart the computer." \
          "DELETE $OLLAMA_HOST/api/delete for '$m': curl exit $rc: ${out:0:300}"
        exit 1
      fi
      removed=1
    fi
  done
  if (( removed )); then
    echo "The $tier model was removed from this computer."
  else
    echo "The $tier model is not on this computer, so there was nothing to remove."
  fi
}

cmd_rag() {
  local rag_bin="" cand
  for cand in /usr/local/bin/spectranox-rag /workspace/llm/spectranox-rag.py; do
    if [[ -f "$cand" ]]; then
      rag_bin="$cand"
      break
    fi
  done
  if [[ -z "$rag_bin" ]]; then
    spx_fail part_missing "$MSG_PART_MISSING" "spectranox-rag is not installed"
    exit 1
  fi
  exec python3 "$rag_bin" "$@"
}

usage() {
  local sizes
  sizes="$(size_choices "|")"
  cat <<EOF
deepseek-ctl (also: spectranox-ai): choose, download and use the AI models on this computer

Usage:
  deepseek-ctl status                 Show whether the AI engine is running and which models are here
  deepseek-ctl list                   Show the model sizes and which of them are downloaded
  deepseek-ctl pull <${sizes}|all>
                                      Download a model size and set it up
  deepseek-ctl apply-profiles         Set up the downloaded models again
  deepseek-ctl use <${sizes}>
                                      Choose the model size the AI uses
  deepseek-ctl ask [--tier SIZE] [--raw] <question>
                                      Ask one question and print the answer
  deepseek-ctl chat [--tier SIZE] [--raw]
                                      Chat in this terminal (/tier SIZE changes the model size)
  deepseek-ctl rag <init|index|list|search|ask|chat|export-jsonl> [...]
                                      Ask about your own documents
  deepseek-ctl rm <${sizes}>
                                      Remove a model size to free disk space
EOF
}

cmd="${1:-help}"
shift || true

case "$cmd" in
  status)         cmd_status "$@" ;;
  list)           cmd_list "$@" ;;
  use)            cmd_use "$@" ;;
  pull)           cmd_pull "$@" ;;
  apply-profiles) cmd_apply_profiles "$@" ;;
  ask)            cmd_ask "$@" ;;
  chat)           cmd_chat "$@" ;;
  rag)            cmd_rag "$@" ;;
  rm)             cmd_rm "$@" ;;
  help|-h|--help) usage ;;
  *)              echo "Unknown command: $cmd" >&2; usage; exit 1 ;;
esac
