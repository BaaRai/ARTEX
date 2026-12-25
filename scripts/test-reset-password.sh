#!/usr/bin/env bash
# Tests which database reset-password.sh connects to, against a stub psql.
# No PostgreSQL instance is required.
set -euo pipefail

script="$(cd "$(dirname "$0")/.." && pwd)/reset-password.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

mkdir -p "$tmp/bin"
cat > "$tmp/bin/psql" <<'STUB'
#!/usr/bin/env bash
cat > /dev/null
{
  printf 'args=%s\n' "$*"
  printf 'PGPASSWORD=%s\n' "${PGPASSWORD:-}"
  printf 'PGSSLMODE=%s\n' "${PGSSLMODE:-}"
  printf 'PGDATABASE=%s\n' "${PGDATABASE:-}"
} > "$PSQL_LOG"
STUB
chmod +x "$tmp/bin/psql"

fail=0

# run_reset <dir> [VAR=value...] [-- reset-password.sh args...]: run the script
# from <dir> with a clean database environment plus the given variables.
run_reset() {
  local dir=$1 status=0
  shift
  local vars=()
  while [ $# -gt 0 ] && [ "$1" != "--" ]; do
    vars+=("$1")
    shift
  done
  [ $# -gt 0 ] && shift
  rm -f "$tmp/psql.log"
  (
    cd "$dir"
    env -u ARTEX_PG_DSN -u ARTEX_PG_HOST -u ARTEX_PG_PORT -u ARTEX_PG_USER \
      -u ARTEX_PG_PASSWORD -u ARTEX_PG_DBNAME -u ARTEX_PG_SSLMODE -u ARTEX_CONFIG \
      -u PGPASSWORD -u PGSSLMODE -u PGUSER -u PGDATABASE \
      PATH="$tmp/bin:$PATH" PSQL_LOG="$tmp/psql.log" "${vars[@]}" \
      bash "$script" -p 'correct-horse-battery' -y "$@"
  ) > "$tmp/log" 2>&1 || status=$?
  return "$status"
}

# expect <name> <line>...: every line must appear in what psql received.
expect() {
  local name=$1 line
  shift
  for line in "$@"; do
    if [ ! -f "$tmp/psql.log" ] || ! grep -Fxq -- "$line" "$tmp/psql.log"; then
      echo "FAIL: $name: psql did not get '$line'"
      sed 's/^/  log: /' "$tmp/log"
      [ -f "$tmp/psql.log" ] && sed 's/^/  psql: /' "$tmp/psql.log"
      fail=1
      return 0
    fi
  done
  echo "PASS: $name"
}

write_config() {
  cat > "$1" <<'JSON'
{
  "database": {
    "host": "file.internal",
    "port": 5433,
    "user": "fileuser",
    "password": "filepass",
    "dbname": "filedb",
    "sslmode": "disable"
  }
}
JSON
}

# 1. ARTEX_PG_DSN is used as is, except that its password goes to PGPASSWORD.
mkdir -p "$tmp/dsn"
run_reset "$tmp/dsn" ARTEX_PG_DSN='postgres://u:p@dsn.internal:5432/artex' -- -m local || true
expect "ARTEX_PG_DSN" 'args=postgres://u@dsn.internal:5432/artex -v ON_ERROR_STOP=1 -q' 'PGPASSWORD=p'

# 2. config.json in the working directory supplies the fields.
mkdir -p "$tmp/file"
write_config "$tmp/file/config.json"
run_reset "$tmp/file" -- -m local || true
expect "config.json fields" \
  'args=-h file.internal -p 5433 -U fileuser -v ON_ERROR_STOP=1 -q' 'PGDATABASE=filedb' \
  'PGPASSWORD=filepass'

# 3. The ARTEX_PG_* parts the server reads are used when there is no config.json.
pg_env=(ARTEX_PG_HOST=env.internal ARTEX_PG_PORT=6543 ARTEX_PG_USER=envuser
  ARTEX_PG_PASSWORD='env pass' ARTEX_PG_DBNAME=envdb ARTEX_PG_SSLMODE=require)
mkdir -p "$tmp/env"
run_reset "$tmp/env" "${pg_env[@]}" -- -m local || true
expect "ARTEX_PG_* parts" \
  'args=-h env.internal -p 6543 -U envuser -v ON_ERROR_STOP=1 -q' 'PGDATABASE=envdb' \
  'PGPASSWORD=env pass' 'PGSSLMODE=require'

# 4. They win over config.json, as they do for the server.
run_reset "$tmp/file" "${pg_env[@]}" -- -m local || true
expect "ARTEX_PG_* parts over config.json" \
  'args=-h env.internal -p 6543 -U envuser -v ON_ERROR_STOP=1 -q' 'PGDATABASE=envdb' \
  'PGPASSWORD=env pass'

# 5. Without -m, ARTEX_PG_* parts select local mode even next to docker-compose.yml.
mkdir -p "$tmp/auto"
touch "$tmp/auto/docker-compose.yml"
printf '#!/usr/bin/env bash\nexit 1\n' > "$tmp/bin/docker"
chmod +x "$tmp/bin/docker"
run_reset "$tmp/auto" "${pg_env[@]}" || true
rm -f "$tmp/bin/docker"
expect "ARTEX_PG_* parts select local mode" \
  'args=-h env.internal -p 6543 -U envuser -v ON_ERROR_STOP=1 -q' 'PGDATABASE=envdb'

# 6. ARTEX_CONFIG names the config file, as it does for the server.
mkdir -p "$tmp/artex-config" "$tmp/etc"
write_config "$tmp/etc/artex.json"
run_reset "$tmp/artex-config" ARTEX_CONFIG="$tmp/etc/artex.json" || true
expect "ARTEX_CONFIG" \
  'args=-h file.internal -p 5433 -U fileuser -v ON_ERROR_STOP=1 -q' 'PGDATABASE=filedb' \
  'PGPASSWORD=filepass'

# 7. A set ARTEX_CONFIG keeps local mode even when the file is missing, so the
# script stops instead of writing to the compose database.
printf '#!/usr/bin/env bash\necho called > "%s/docker.log"\n' "$tmp" > "$tmp/bin/docker"
chmod +x "$tmp/bin/docker"
status=0
run_reset "$tmp/auto" ARTEX_CONFIG="$tmp/etc/missing.json" || status=$?
rm -f "$tmp/bin/docker"
if [ "$status" -ne 0 ] && [ ! -f "$tmp/docker.log" ] && [ ! -f "$tmp/psql.log" ] \
  && grep -q 'deployment mode: local' "$tmp/log"; then
  echo "PASS: missing ARTEX_CONFIG keeps local mode"
else
  echo "FAIL: missing ARTEX_CONFIG keeps local mode (status $status)"
  sed 's/^/  log: /' "$tmp/log"
  fail=1
fi
rm -f "$tmp/docker.log"

# 8. The database name reaches psql as a plain name, never as a connection
# string, since the server puts it in the URL path as is.
run_reset "$tmp/env" ARTEX_PG_USER=envuser ARTEX_PG_DBNAME='dbname=other host=elsewhere' -- -m local || true
expect "database name is not a connection string" \
  'args=-h 127.0.0.1 -p 5432 -U envuser -v ON_ERROR_STOP=1 -q' \
  'PGDATABASE=dbname=other host=elsewhere'

# 9. Brackets around an IPv6 host are dropped, as the server's buildDSN does.
run_reset "$tmp/env" ARTEX_PG_HOST='[::1]' ARTEX_PG_USER=envuser ARTEX_PG_DBNAME=envdb -- -m local || true
expect "IPv6 host brackets" 'args=-h ::1 -p 5432 -U envuser -v ON_ERROR_STOP=1 -q'

# 10. Without a user or database name, libpq's PGUSER and PGDATABASE fill in,
# as pgx does for the server when its URL has no user or path.
run_reset "$tmp/env" ARTEX_PG_HOST=env.internal PGUSER=pguser PGDATABASE=pgdb -- -m local || true
expect "PGUSER and PGDATABASE fallback" \
  'args=-h env.internal -p 5432 -U pguser -v ON_ERROR_STOP=1 -q' 'PGDATABASE=pgdb'

# 11. The ARTEX_PG_* values still win over them.
run_reset "$tmp/env" "${pg_env[@]}" PGUSER=pguser PGDATABASE=pgdb -- -m local || true
expect "ARTEX_PG_* over PGUSER and PGDATABASE" \
  'args=-h env.internal -p 6543 -U envuser -v ON_ERROR_STOP=1 -q' 'PGDATABASE=envdb'

# 12. PGUSER and PGDATABASE alone are not a database config: the server stops
# with "no database config found", so the script must not reset anything.
status=0
run_reset "$tmp/env" ARTEX_CONFIG="$tmp/etc/missing.json" PGUSER=pguser PGDATABASE=pgdb || status=$?
if [ "$status" -ne 0 ] && [ ! -f "$tmp/psql.log" ]; then
  echo "PASS: PGUSER and PGDATABASE without a config source"
else
  echo "FAIL: PGUSER and PGDATABASE without a config source (status $status)"
  sed 's/^/  log: /' "$tmp/log"
  fail=1
fi

# 13. When the user comes from PGUSER the server's URL has no user info, so it
# drops ARTEX_PG_PASSWORD and pgx keeps the inherited PGPASSWORD.
run_reset "$tmp/env" ARTEX_PG_HOST=env.internal ARTEX_PG_PASSWORD=envpass \
  PGUSER=pguser PGDATABASE=pgdb PGPASSWORD=inherited -- -m local || true
expect "PGPASSWORD kept when the user comes from PGUSER" 'PGPASSWORD=inherited'

# 14. An explicit -W still wins.
run_reset "$tmp/env" ARTEX_PG_HOST=env.internal ARTEX_PG_PASSWORD=envpass \
  PGUSER=pguser PGDATABASE=pgdb PGPASSWORD=inherited -- -m local -W clipass || true
expect "-W over PGPASSWORD" 'PGPASSWORD=clipass'

# 15. The server trims ARTEX_PG_DSN and the ARTEX_PG_* parts other than the
# password, so blank ones fall back to the config file.
run_reset "$tmp/file" ARTEX_PG_DSN='  ' ARTEX_PG_HOST='   ' -- -m local || true
expect "blank ARTEX_PG_* values fall back to config.json" \
  'args=-h file.internal -p 5433 -U fileuser -v ON_ERROR_STOP=1 -q' 'PGDATABASE=filedb'

# 16. Spaces around the values are dropped, but not around the password.
run_reset "$tmp/env" ARTEX_PG_HOST=' env.internal ' ARTEX_PG_USER=' envuser' \
  ARTEX_PG_DBNAME='envdb ' ARTEX_PG_PASSWORD=' env pass ' -- -m local || true
expect "ARTEX_PG_* values are trimmed" \
  'args=-h env.internal -p 5432 -U envuser -v ON_ERROR_STOP=1 -q' 'PGDATABASE=envdb' \
  'PGPASSWORD= env pass '

# 17. ARTEX_CONFIG is trimmed too.
run_reset "$tmp/artex-config" ARTEX_CONFIG=" $tmp/etc/artex.json " -- -m local || true
expect "ARTEX_CONFIG is trimmed" 'PGDATABASE=filedb'

# 18. A blank database.dsn in the config file falls back to its fields.
mkdir -p "$tmp/blank-dsn"
printf '{"database": {"dsn": "  ", "host": "file.internal", "user": "fileuser", "dbname": "filedb"}}\n' \
  > "$tmp/blank-dsn/config.json"
run_reset "$tmp/blank-dsn" -- -m local || true
expect "blank database.dsn falls back to the fields" \
  'args=-h file.internal -p 5432 -U fileuser -v ON_ERROR_STOP=1 -q' 'PGDATABASE=filedb'

# 19. A database.dsn that is not a string makes the server fail to load the
# config, so the script must not connect anywhere either.
mkdir -p "$tmp/number-dsn"
printf '{"database": {"dsn": 5432, "host": "file.internal", "user": "fileuser", "dbname": "filedb"}}\n' \
  > "$tmp/number-dsn/config.json"
status=0
run_reset "$tmp/number-dsn" -- -m local || status=$?
if [ "$status" -ne 0 ] && [ ! -f "$tmp/psql.log" ] && grep -q 'database.dsn' "$tmp/log"; then
  echo "PASS: non-string database.dsn is refused"
else
  echo "FAIL: non-string database.dsn is refused (status $status)"
  sed 's/^/  log: /' "$tmp/log"
  [ -f "$tmp/psql.log" ] && sed 's/^/  psql: /' "$tmp/psql.log"
  fail=1
fi

# 20-22. Without python3 the script falls back to grep, which only reads the
# separate fields. A PATH holding every command but python stands in for that.
mkdir -p "$tmp/nopy"
IFS=: read -ra path_dirs <<< "$tmp/bin:$PATH"
for d in "${path_dirs[@]}"; do
  for f in "$d"/*; do
    [ -e "$f" ] || continue
    n=${f##*/}
    case $n in python*) continue ;; esac
    [ -e "$tmp/nopy/$n" ] || ln -s "$f" "$tmp/nopy/$n"
  done
done
if PATH="$tmp/nopy" command -v python3 >/dev/null 2>&1; then
  echo "FAIL: could not hide python3"
  fail=1
else
  run_reset "$tmp/file" PATH="$tmp/nopy" -- -m local || true
  expect "config.json fields without python3" \
    'args=-h file.internal -p 5433 -U fileuser -v ON_ERROR_STOP=1 -q' 'PGDATABASE=filedb'

  mkdir -p "$tmp/dsn-nopy"
  printf '{"database": {"dsn": "postgres://u@dsn.internal/dsndb", "host": "file.internal", "user": "fileuser", "dbname": "filedb"}}\n' \
    > "$tmp/dsn-nopy/config.json"
  status=0
  run_reset "$tmp/dsn-nopy" PATH="$tmp/nopy" -- -m local || status=$?
  if [ "$status" -ne 0 ] && [ ! -f "$tmp/psql.log" ] && grep -q 'python3' "$tmp/log"; then
    echo "PASS: database.dsn without python3 is refused"
  else
    echo "FAIL: database.dsn without python3 is refused (status $status)"
    sed 's/^/  log: /' "$tmp/log"
    [ -f "$tmp/psql.log" ] && sed 's/^/  psql: /' "$tmp/psql.log"
    fail=1
  fi

  mkdir -p "$tmp/dsn-blank-top"
  printf '{"dsn": "", "database": {"dsn": "postgres://u@dsn.internal/dsndb", "host": "file.internal", "user": "fileuser", "dbname": "filedb"}}\n' \
    > "$tmp/dsn-blank-top/config.json"
  status=0
  run_reset "$tmp/dsn-blank-top" PATH="$tmp/nopy" -- -m local || status=$?
  if [ "$status" -ne 0 ] && [ ! -f "$tmp/psql.log" ] && grep -q 'python3' "$tmp/log"; then
    echo "PASS: database.dsn after a blank dsn without python3 is refused"
  else
    echo "FAIL: database.dsn after a blank dsn without python3 is refused (status $status)"
    sed 's/^/  log: /' "$tmp/log"
    [ -f "$tmp/psql.log" ] && sed 's/^/  psql: /' "$tmp/psql.log"
    fail=1
  fi

  # The server's JSON decoder reads all of these keys as dsn.
  mkdir -p "$tmp/dsn-spelling"
  for dsn in '"\u0064sn": "postgres://u:s3cret@dsn.internal/dsndb"' '"DSN": "postgres://u:s3cret@dsn.internal/dsndb"' \
    $'"dsn":\n"postgres://u:s3cret@dsn.internal/dsndb"' $'"dsn"\n: "postgres://u:s3cret@dsn.internal/dsndb"'; do
    printf '{"database": {%s, "host": "file.internal", "user": "fileuser", "dbname": "filedb"}}\n' "$dsn" \
      > "$tmp/dsn-spelling/config.json"
    status=0
    run_reset "$tmp/dsn-spelling" PATH="$tmp/nopy" -- -m local || status=$?
    if [ "$status" -ne 0 ] && [ ! -f "$tmp/psql.log" ] && grep -q 'python3' "$tmp/log" && ! grep -q 's3cret' "$tmp/log"; then
      echo "PASS: refused without python3: ${dsn//$'\n'/ }"
    else
      echo "FAIL: refused without python3: ${dsn//$'\n'/ } (status $status)"
      sed 's/^/  log: /' "$tmp/log"
      [ -f "$tmp/psql.log" ] && sed 's/^/  psql: /' "$tmp/psql.log"
      fail=1
    fi
  done
fi


# 23-26. A DSN password never reaches the psql arguments or the script's own
# output: psql gets it through PGPASSWORD.
# no_secret <name> <secret>: the secret is in neither the psql arguments nor the log.
no_secret() {
  if grep -F -- "$2" "$tmp/log" >/dev/null || grep '^args=' "$tmp/psql.log" | grep -F -- "$2" >/dev/null; then
    echo "FAIL: $1: the password leaked"
    sed 's/^/  log: /' "$tmp/log"
    sed 's/^/  psql: /' "$tmp/psql.log"
    fail=1
  else
    echo "PASS: $1: the password is not shown"
  fi
}
mkdir -p "$tmp/dsn-secret"
run_reset "$tmp/dsn-secret" ARTEX_PG_DSN='postgresql://u:s3cret%40dsn@dsn.internal/artex?sslmode=require' -- -m local || true
expect "ARTEX_PG_DSN password in PGPASSWORD" \
  'args=postgresql://u@dsn.internal/artex?sslmode=require -v ON_ERROR_STOP=1 -q' 'PGPASSWORD=s3cret@dsn'
no_secret "ARTEX_PG_DSN" 's3cret'

printf '{"database": {"dsn": "postgres://fileuser:file-s3cret@dsn.internal/filedb?password=query-s3cret&sslmode=disable"}}\n' \
  > "$tmp/dsn-secret/config.json"
run_reset "$tmp/dsn-secret" -- -m local || true
expect "database.dsn password in PGPASSWORD" \
  'args=postgres://fileuser@dsn.internal/filedb?sslmode=disable -v ON_ERROR_STOP=1 -q' 'PGPASSWORD=query-s3cret'
no_secret "database.dsn" 's3cret'

run_reset "$tmp/dsn-secret" ARTEX_PG_DSN="host=dsn.internal user=u password='it\\'s s3cret' dbname=artex" -- -m local || true
expect "keyword DSN password in PGPASSWORD" \
  'args=host=dsn.internal user=u dbname=artex -v ON_ERROR_STOP=1 -q' "PGPASSWORD=it's s3cret"
no_secret "keyword DSN" 's3cret'

run_reset "$tmp/dsn-secret" ARTEX_PG_DSN='host=dsn.internal password=a\ s3cret\\x user=u dbname=artex' -- -m local || true
expect "escaped keyword DSN password in PGPASSWORD" \
  'args=host=dsn.internal user=u dbname=artex -v ON_ERROR_STOP=1 -q' 'PGPASSWORD=a s3cret\x'
no_secret "escaped keyword DSN" 's3cret'

run_reset "$tmp/dsn-secret" ARTEX_PG_DSN='postgres://u@h1.internal:5432,[::1]:5433/artex?sslmode=disable' -- -m local || true
expect "DSN with several hosts and no password" \
  'args=postgres://u@h1.internal:5432,[::1]:5433/artex?sslmode=disable -v ON_ERROR_STOP=1 -q' 'PGPASSWORD='

run_reset "$tmp/dsn-secret" ARTEX_PG_DSN='postgres://dsn.internal:5432/artex?user=u@srv' -- -m local || true
expect "DSN with an @ in the query" \
  'args=postgres://dsn.internal:5432/artex?user=u@srv -v ON_ERROR_STOP=1 -q'

# 27. A DSN whose password cannot be told apart is refused without printing it.
for dsn in 'postgres://u:s3cret/x@dsn.internal/artex' 'postgres://u:12/s3cret@dsn.internal/artex' \
  'postgres://u:s3cret?x@dsn.internal/artex' 'postgresql+asyncpg://u:s3cret@dsn.internal/artex' \
  'postgres://u@dsn.internal/artex?password=s3cret&password=other' \
  'host=dsn.internal password=s3cret user=u password=other' \
  "host=dsn.internal user=u password='s3cret x"; do
  status=0
  run_reset "$tmp/dsn-secret" ARTEX_PG_DSN="$dsn" -- -m local || status=$?
  if [ "$status" -ne 0 ] && [ ! -f "$tmp/psql.log" ] && ! grep -q 's3cret' "$tmp/log"; then
    echo "PASS: refused without showing the password: $dsn"
  else
    echo "FAIL: refused without showing the password: $dsn (status $status)"
    sed 's/^/  log: /' "$tmp/log"
    [ -f "$tmp/psql.log" ] && sed 's/^/  psql: /' "$tmp/psql.log"
    fail=1
  fi
done

# 28. In docker mode the database name reaches psql in the container through
# PGDATABASE, so a name holding "=" is a plain name there too.
cat > "$tmp/bin/docker" <<'STUB'
#!/usr/bin/env bash
[ "${1:-}" = compose ] && exit 1
cat > /dev/null
{
  printf 'args=%s\n' "$*"
  printf 'PGDATABASE=%s\n' "${PGDATABASE:-}"
  printf 'PGPASSWORD=%s\n' "${PGPASSWORD:-}"
} > "$PSQL_LOG"
STUB
chmod +x "$tmp/bin/docker"
mkdir -p "$tmp/docker-mode"
run_reset "$tmp/docker-mode" -- -m docker --exec docker -c pg -U dockuser -W dockpass -d 'dbname=other host=elsewhere' || true
rm -f "$tmp/bin/docker"
expect "docker mode database name is not a connection string" \
  'args=exec -i -e ARTEX_RESET_NEWPASS -e PGPASSWORD -e PGDATABASE pg psql -U dockuser -v ON_ERROR_STOP=1 -q' \
  'PGDATABASE=dbname=other host=elsewhere' 'PGPASSWORD=dockpass'

exit "$fail"
