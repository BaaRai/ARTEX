#!/usr/bin/env bash
# Read-only export of the intercept approval trail (the rows behind
# GET /api/intercept/history) as JSON Lines, for audit retention outside the
# live database.
#
# Why: intercept_pending rows of a conversation are deleted with it
# (conversation_id ... ON DELETE CASCADE), and restoring a task archive
# replaces that task's rows. The API history without paging returns at most
# 200 rows. This export copies every matching row, with its audit payload
# (which records the approver subject and address for human decisions).
#
# It only reads: the session is opened with default_transaction_read_only=on,
# and the query is a single SELECT. Nothing is deleted or modified.
#
# Usage:
#   scripts/ops/export-intercept-audit.sh [--since TS] [--until TS] [--task ID]
#                                        [--include-pending] [--output FILE]
#   scripts/ops/export-intercept-audit.sh --print-query   # show the SQL, no DB
#
# Connection: uses psql with the standard libpq variables (PGHOST, PGPORT,
# PGUSER, PGPASSWORD, PGDATABASE, PGSERVICE) or ARTEX_PG_DSN if set.
#   docker compose exec -T postgres sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"'
# is an alternative when no client is installed on the host: pass --print-query
# and pipe the SQL to it.
#
# The export contains tool inputs and outputs, which may hold credentials.
# Treat it as sensitive: the output file is created with mode 0600.
#
# Exit: 0 exported, 1 export failed, 2 usage error.
set -euo pipefail
umask 077

SINCE=""
UNTIL=""
TASK=""
INCLUDE_PENDING=0
OUTPUT=""
PRINT_QUERY=0

usage() { sed -n '2,28p' "$0" | sed -E 's/^# ?//'; }

while [ $# -gt 0 ]; do
  case "$1" in
    --since) [ $# -ge 2 ] || { echo "export-intercept-audit.sh: --since needs a timestamp" >&2; exit 2; }; SINCE="$2"; shift 2 ;;
    --until) [ $# -ge 2 ] || { echo "export-intercept-audit.sh: --until needs a timestamp" >&2; exit 2; }; UNTIL="$2"; shift 2 ;;
    --task) [ $# -ge 2 ] || { echo "export-intercept-audit.sh: --task needs a task id" >&2; exit 2; }; TASK="$2"; shift 2 ;;
    --include-pending) INCLUDE_PENDING=1; shift ;;
    --output) [ $# -ge 2 ] || { echo "export-intercept-audit.sh: --output needs a file" >&2; exit 2; }; OUTPUT="$2"; shift 2 ;;
    --print-query) PRINT_QUERY=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "export-intercept-audit.sh: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

# Literals are passed as psql variables and quoted by psql (:'var'), so a
# value cannot break out of the SQL string.
where=()
if [ "$INCLUDE_PENDING" = 0 ]; then where+=("ip.status <> 'pending'"); fi
if [ -n "$SINCE" ]; then where+=("ip.created_at >= :'since'::timestamptz"); fi
if [ -n "$UNTIL" ]; then where+=("ip.created_at < :'until'::timestamptz"); fi
if [ -n "$TASK" ]; then where+=("ip.task_id = :'task'"); fi

clause=""
if [ ${#where[@]} -gt 0 ]; then
  clause="WHERE ${where[0]}"
  for w in "${where[@]:1}"; do clause="$clause AND $w"; done
fi
sql="SELECT row_to_json(t)::text FROM (
  SELECT ip.id, ip.task_id, ip.conversation_id, ip.agent_name, ip.tool_name,
         ip.tool_input, ip.status, ip.decision_source, ip.decided_by, ip.reason,
         ip.rule_id, ir.name AS rule_name, ip.target_key, ip.audit,
         ip.created_at, ip.decided_at
  FROM intercept_pending ip
  LEFT JOIN intercept_rules ir ON ir.id = ip.rule_id
  $clause
  ORDER BY ip.id
) t;"

if [ "$PRINT_QUERY" = 1 ]; then
  printf '%s\n' "\\set ON_ERROR_STOP on" "SET default_transaction_read_only = on;"
  [ -n "$SINCE" ] && printf "\\set since '%s'\n" "${SINCE//\'/}"
  [ -n "$UNTIL" ] && printf "\\set until '%s'\n" "${UNTIL//\'/}"
  [ -n "$TASK" ] && printf "\\set task '%s'\n" "${TASK//\'/}"
  printf '%s\n' "$sql"
  exit 0
fi

if ! command -v psql >/dev/null 2>&1; then
  echo "export-intercept-audit.sh: psql not found; use --print-query and pipe it to psql in the postgres container" >&2
  exit 1
fi

args=(-X -q -v ON_ERROR_STOP=1 -v "since=$SINCE" -v "until=$UNTIL" -v "task=$TASK")
if [ -n "${ARTEX_PG_DSN:-}" ]; then args+=(-d "$ARTEX_PG_DSN"); fi

run_export() {
  { printf '%s\n' "SET default_transaction_read_only = on;"; printf '%s\n' "$sql"; } \
    | PGOPTIONS="${PGOPTIONS:-} -c default_transaction_read_only=on" psql "${args[@]}" -A -t
}

if [ -n "$OUTPUT" ]; then
  tmpout="$(mktemp "$OUTPUT.XXXXXX")"
  if run_export >"$tmpout"; then
    mv -f "$tmpout" "$OUTPUT"
    echo "exported $(wc -l <"$OUTPUT" | tr -d ' ') rows to $OUTPUT" >&2
  else
    rm -f "$tmpout"
    echo "export-intercept-audit.sh: export failed" >&2
    exit 1
  fi
else
  run_export || { echo "export-intercept-audit.sh: export failed" >&2; exit 1; }
fi
