#!/usr/bin/env bash
# cwe_payload.sh — where the intel panel's CWE coverage number actually comes
# from, straight from Postgres.
#
# The intel coverage card only counts findings whose `vulnclass` string IS a CWE
# id (see server/intel.go, intelCWEMapping). It ignores the `findings.cwe`
# column that a reporter can cite, and the `cwe` key inside a finding node's
# payload. When the panel reads 0% this is the script that says which of the
# three sources is empty, so the fix is aimed at the right one.
#
# Usage: scripts/cwe_payload.sh
# Needs a running artex-postgres-1 container and a .env carrying
# POSTGRES_PASSWORD; skips itself otherwise, so verify.sh stays green on a
# machine without the stack up.
set -euo pipefail
cd "$(dirname "$0")/.." || exit 1

PG_CONTAINER="${PG_CONTAINER:-artex-postgres-1}"

if [ ! -f .env ] || ! grep -qE '^POSTGRES_PASSWORD=' .env; then
  printf 'note: no POSTGRES_PASSWORD in .env; skipping the CWE payload check\n'
  exit 0
fi
if ! command -v docker >/dev/null 2>&1; then
  printf 'note: docker is not installed; skipping the CWE payload check\n'
  exit 0
fi
if ! docker inspect -f '{{.State.Running}}' "$PG_CONTAINER" 2>/dev/null | grep -q true \
   && ! sg docker -c "docker inspect -f '{{.State.Running}}' $PG_CONTAINER" 2>/dev/null | grep -q true; then
  printf 'note: %s is not running; skipping the CWE payload check\n' "$PG_CONTAINER"
  exit 0
fi

# Some hosts only reach the Docker daemon through `sg docker` (socket group), so
# a plain `docker` call fails there. `psql_q` retries that way rather than
# reporting every source as empty.
PW=$(grep -E '^POSTGRES_PASSWORD=' .env | cut -d= -f2-)
docker_via_sg=0
if ! docker info >/dev/null 2>&1 && command -v sg >/dev/null 2>&1 \
   && sg docker -c 'docker info' >/dev/null 2>&1; then
  docker_via_sg=1
fi

psql_q() {
  local sql="$1"
  if [ "$docker_via_sg" -eq 1 ]; then
    sg docker -c "docker exec -e PGPASSWORD='$PW' $PG_CONTAINER psql -U artex -d artex -tAqc \"$sql\"" | tr -d '\r'
  else
    docker exec -e PGPASSWORD="$PW" "$PG_CONTAINER" psql -U artex -d artex -tAqc "$sql" | tr -d '\r'
  fi
}

echo "== exploration_nodes(kind='finding') =="
psql_q "select count(*) as nodes_total,
       count(*) filter (where payload ? 'cwe') as with_cwe_key,
       count(*) filter (where coalesce(payload->>'cwe','') <> '') as cwe_nonempty,
       count(*) filter (where payload->>'vulnclass' ~* '^CWE-[0-9]+\$') as vulnclass_is_cweid
from exploration_nodes where kind='finding'"

echo "== findings =="
psql_q "select count(*) as findings_total,
       count(*) filter (where cwe is not null) as with_cwe_column,
       count(*) filter (where cvss_vector is not null) as with_cvss_vector
from findings"

echo "== vulnclass distribution (what the intel card can map) =="
psql_q "select vulnclass, count(*) from findings group by vulnclass order by 2 desc"
