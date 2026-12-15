#!/usr/bin/env bash
# Use synthetic files and a fake Docker command. This script never contacts an engine.
set -euo pipefail
cd "$(dirname "$0")/.."
repo="$PWD"
fixture="$(mktemp -d)"
trap 'rm -rf "$fixture"' EXIT

mode(){
  stat -f %Lp "$1" 2>/dev/null || stat -c %a "$1"
}
check_mode(){
  local path="$1" want="$2" got
  got="$(mode "$path")"
  [ "$got" = "$want" ] || { echo "$path: mode $got, want $want" >&2; exit 1; }
}

# Exercise the installer function without building images or reading real secrets.
for state in new existing; do
  mkdir -p "$fixture/install-$state"
  (
    cd "$fixture/install-$state"
    umask 022
    printf 'POSTGRES_PASSWORD=old\nANTHROPIC_API_KEY=\n' > .env.example
    if [ "$state" = existing ]; then
      cp .env.example .env
      chmod 644 .env
    fi
    ensure_docker(){ :; }
    ensure_buildx(){ :; }
    ensure_docker_engine(){ :; }
    normalize_env(){ :; }
    stamp_version(){ :; }
    ensure_runner_token(){ :; }
    persist_docker_sock(){ :; }
    ask(){ printf '%s' "${2:-synthetic}"; }
    rand(){ printf 'synthetic'; }
    sed_repl(){ printf '%s' "$1"; }
    info(){ :; }
    ok(){ :; }
    # shellcheck disable=SC2034 # install_docker is loaded with eval below.
    COMPOSE_CMD=(true)
    eval "$(sed -n '/^install_docker(){/,/^}/p' "$repo/install.sh")"
    install_docker
    check_mode .env 600
  )
done

# Updating an existing env file must not copy its old public mode to a new file.
for script in install.sh update.sh; do
  mkdir -p "$fixture/replace-$script"
  (
    cd "$fixture/replace-$script"
    umask 022
    printf 'ARTEX_RUNNER_TOKEN=old\n' > .env
    chmod 644 .env
    eval "$(sed -n '/^set_env(){/,/^}/p' "$repo/$script")"
    set_env ARTEX_RUNNER_TOKEN synthetic
    check_mode .env 600
  )
done

# Run the real backup script in a fixture with a fake Docker Compose command.
mkdir -p "$fixture/backup/scripts" "$fixture/backup/bin" "$fixture/backup/data" "$fixture/backup/backups"
cp "$repo/scripts/backup.sh" "$fixture/backup/scripts/backup.sh"
printf 'synthetic data\n' > "$fixture/backup/data/record.txt"
chmod 755 "$fixture/backup/backups"
cat > "$fixture/backup/bin/docker" <<'DOCKER'
#!/usr/bin/env bash
if [ "$1" = compose ] && [ "$2" = version ]; then exit 0; fi
if [ "$1" = compose ] && [ "$2" = exec ]; then printf 'synthetic SQL\n'; exit 0; fi
exit 1
DOCKER
chmod 755 "$fixture/backup/bin/docker"
(
  cd "$fixture/backup"
  umask 022
  PATH="$fixture/backup/bin:$PATH" bash scripts/backup.sh --with-data --output-dir backups >/dev/null
  check_mode backups 700
  for path in backups/artex-db-*.sql.gz backups/artex-data-*.tar.gz; do
    [ -f "$path" ] || { echo "missing backup: $path" >&2; exit 1; }
    check_mode "$path" 600
  done
)
echo 'private output modes: passed'
