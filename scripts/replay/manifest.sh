#!/usr/bin/env bash
# Run manifest for one live comparison run: the effective setup of the running instance, as a fixed list of
# name=value lines and nothing else.
#
#   scripts/replay/manifest.sh --container NAME --task-id ID [--corpus-version V] [--commit SHA]
#
#   --container      the running ARTEX container; its environment is what counts, not the intended one
#   --task-id        the task the run created (digits)
#   --corpus-version the version of the benchmark corpus and its ground truth, from the runner's result
#   --commit         the source commit the image was built from (40 hex digits); default: HEAD of this checkout
#
# The database is reached with the psql in PATH and the usual PG* variables. To go through something else,
# for example a container that has psql, set MANIFEST_PSQL to that command (split on spaces, never evaluated):
#   MANIFEST_PSQL='docker exec -i NAME psql -U USER -d DB' scripts/replay/manifest.sh ...
#
# Output, in this order, one name=value per line:
#   the seven flags ARTEX_WORKER_CONTEXT ARTEX_BOUNDED_CONTEXT ARTEX_CACHE_PREFIX ARTEX_COMPACTION_MEMO
#   ARTEX_DATA_ENVELOPE ARTEX_TOOL_RAG ARTEX_BUDGET (<unset> when the container has no such variable),
#   image_digest, source_commit, profile_name, model, context_window_k, price_input_per_m,
#   price_output_per_m, price_cache_read_per_m, price_cache_write_per_m, corpus_version,
#   task_id, start, end, status.
#
# Nothing else is printed. Each flag is read by its own name through a docker template that emits that one
# value; the environment of the container is never listed, not even in part, and neither is the output of
# docker inspect. The profile is read with named columns of three fields of the profile (name, model, context
# window) and the four prices; no key, key hint, base URL, proxy or user agent is selected. Every value is
# checked against a narrow pattern before it is printed; a value that does not match prints as <invalid>, so
# a URL or a secret that ended up in a flag or a name cannot reach the output.
set -euo pipefail
export LC_ALL=C

die() {
  echo "manifest: $*" >&2
  exit 2
}

FLAGS=(
  ARTEX_WORKER_CONTEXT
  ARTEX_BOUNDED_CONTEXT
  ARTEX_CACHE_PREFIX
  ARTEX_COMPACTION_MEMO
  ARTEX_DATA_ENVELOPE
  ARTEX_TOOL_RAG
  ARTEX_BUDGET
)

container=""
task_id=""
corpus_version="unknown"
commit=""

while [ $# -gt 0 ]; do
  case "$1" in
    --container) [ $# -ge 2 ] || die "--container needs a value"; container="$2"; shift 2 ;;
    --task-id) [ $# -ge 2 ] || die "--task-id needs a value"; task_id="$2"; shift 2 ;;
    --corpus-version) [ $# -ge 2 ] || die "--corpus-version needs a value"; corpus_version="$2"; shift 2 ;;
    --commit) [ $# -ge 2 ] || die "--commit needs a value"; commit="$2"; shift 2 ;;
    -h | --help) sed -n '2,/^set -euo/p' "$0" | sed -e '$d' -e 's/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done

[ -n "$container" ] || die "--container is required"
[ -n "$task_id" ] || die "--task-id is required"
[[ "$container" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*$ ]] || die "the container name has characters outside [A-Za-z0-9_.-]"
[[ "$task_id" =~ ^[0-9]{1,18}$ ]] || die "the task id is not a number"

# safe VALUE PATTERN prints the value when it matches the whole pattern and <invalid> otherwise.
safe() {
  if [[ "$1" =~ $2 ]]; then
    printf '%s' "$1"
  else
    printf '<invalid>'
  fi
}

# flag_value NAME prints the value of one environment variable of the container, <empty> when it is set to
# nothing and <unset> when it is not there. The template emits only that variable.
flag_value() {
  local name="$1" out
  out="$(docker inspect --format '{{range .Config.Env}}{{if eq (index (split . "=") 0) "'"$name"'"}}set:{{index (split . "=") 1}}{{end}}{{end}}' "$container")" ||
    die "docker inspect failed for $container"
  case "$out" in
    "") printf '<unset>' ;;
    "set:") printf '<empty>' ;;
    set:*) safe "${out#set:}" '^[A-Za-z0-9_.:-]{1,32}$' ;;
    *) printf '<invalid>' ;;
  esac
}

image_digest="$(docker inspect --format '{{.Image}}' "$container")" || die "docker inspect failed for $container"
image_digest="$(safe "$image_digest" '^sha256:[0-9a-f]{64}$')"

if [ -z "$commit" ]; then
  commit="$(git -C "$(dirname "$0")" rev-parse HEAD 2>/dev/null || true)"
fi
if [[ "$commit" =~ ^[0-9a-f]{40}$ ]]; then
  source_commit="$commit"
else
  source_commit="unknown"
fi

corpus_version="$(safe "$corpus_version" '^[A-Za-z0-9_.:+@/-]{1,64}$')"

# One row: the profile in use by the task and the task's own start, end and status. Text is cut down to a
# narrow character set inside the query, so a delimiter or a newline in a name cannot shift the fields.
query="BEGIN READ ONLY;
SELECT regexp_replace(coalesce(p.name, ''), '[^A-Za-z0-9_.:+@/ -]', '?', 'g'),
       regexp_replace(coalesce(p.model, ''), '[^A-Za-z0-9_.:+@/ -]', '?', 'g'),
       coalesce(p.context_window_k::text, ''),
       coalesce(p.price_input_per_m::text, ''),
       coalesce(p.price_output_per_m::text, ''),
       coalesce(p.price_cache_read_per_m::text, ''),
       coalesce(p.price_cache_write_per_m::text, ''),
       coalesce(to_char(t.first_run_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'), ''),
       coalesce(to_char(t.completed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'), ''),
       t.status
FROM tasks t
LEFT JOIN llm_profiles p ON p.id = coalesce(t.active_llm_profile_id, t.llm_profile_id)
WHERE t.id = $task_id;
ROLLBACK;"

read -r -a psql_cmd <<<"${MANIFEST_PSQL:-psql}"
result="$(printf '%s\n' "$query" | "${psql_cmd[@]}" -X -q -v ON_ERROR_STOP=1 -t -A -F '|')" ||
  die "the database query failed"
[ -n "$result" ] || die "task $task_id was not found"
[ "$(printf '%s\n' "$result" | wc -l)" -eq 1 ] || die "the database query returned more than one line"

IFS='|' read -r p_name p_model p_ctx p_in p_out p_cr p_cw t_start t_end t_status extra <<<"$result"
if [ -n "${extra:-}" ] || [ -z "${t_status:-}" ]; then
  die "the database row has an unexpected shape"
fi

name_re='^[A-Za-z0-9_.:+@/ -]{1,64}$'
num_re='^[0-9]{1,9}(\.[0-9]{1,6})?$'
time_re='^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$'

# orunknown VALUE PATTERN prints the value when it matches, unknown when it is empty, <invalid> otherwise.
orunknown() {
  if [ -z "$1" ]; then
    printf 'unknown'
  else
    safe "$1" "$2"
  fi
}

# URLs and addresses are not names: refuse them even though the characters pass.
for v in "$p_name" "$p_model"; do
  case "$v" in
    *://*) die "a profile name or model looks like a URL; refusing to print it" ;;
  esac
done

# Collect every value before the first line is printed: a failure part-way prints nothing.
lines=()
for f in "${FLAGS[@]}"; do
  value="$(flag_value "$f")"
  lines+=("$f=$value")
done
lines+=(
  "image_digest=$image_digest"
  "source_commit=$source_commit"
  "profile_name=$(orunknown "$p_name" "$name_re")"
  "model=$(orunknown "$p_model" "$name_re")"
  "context_window_k=$(orunknown "$p_ctx" '^[0-9]{1,9}$')"
  "price_input_per_m=$(orunknown "$p_in" "$num_re")"
  "price_output_per_m=$(orunknown "$p_out" "$num_re")"
  "price_cache_read_per_m=$(orunknown "$p_cr" "$num_re")"
  "price_cache_write_per_m=$(orunknown "$p_cw" "$num_re")"
  "corpus_version=$corpus_version"
  "task_id=$task_id"
  "start=$(orunknown "$t_start" "$time_re")"
  "end=$(orunknown "$t_end" "$time_re")"
  "status=$(safe "$t_status" '^[a-z_]{1,16}$')"
)
printf '%s\n' "${lines[@]}"
