#!/usr/bin/env bash
# Exercise update.sh's repository sync against a local remote, not an installer.
set -euo pipefail
cd "$(dirname "$0")/.."
repo="$PWD"
tmp=$(mktemp -d)
tmp=$(cd "$tmp" && pwd -P)
trap 'rm -rf "$tmp"' EXIT

# Clear all inherited Git overrides, including the local variables reported by
# git rev-parse --local-env-vars, template/config injection, and trace paths.
# Do this before invoking Git so no fixture can write into a caller's store.
for variable in "${!GIT_@}"; do unset "$variable"; done
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null
export GIT_CEILING_DIRECTORIES="$tmp"
git -c init.defaultBranch=main init -q --bare "$tmp/remote.git"
mkdir "$tmp/seed"
git -c init.defaultBranch=main -C "$tmp/seed" init -q
commit_fixture() {
  git -C "$1" -c user.name=Fixture -c user.email=fixture@example.invalid \
    -c commit.gpgsign=false commit -qm "$2"
}
printf 'initial\n' > "$tmp/seed/version.txt"
git -C "$tmp/seed" add version.txt
commit_fixture "$tmp/seed" initial
git -C "$tmp/seed" remote add origin "$tmp/remote.git"
git -C "$tmp/seed" push -qu origin main
git clone -q "$tmp/remote.git" "$tmp/checkout"
git -C "$tmp/checkout" worktree add -q -b preview "$tmp/linked preview" origin/main
git -C "$tmp/checkout" branch -qu origin/main preview
git -C "$tmp/checkout" worktree add -q -b symlink-preview "$tmp/physical preview" origin/main
git -C "$tmp/checkout" branch -qu origin/main symlink-preview
ln -s "$tmp/physical preview" "$tmp/symlinked preview"
[ -d "$tmp/checkout/.git" ]
[ -f "$tmp/linked preview/.git" ]
[ "$(git -C "$tmp/linked preview" rev-parse --is-inside-work-tree)" = true ]

printf 'updated\n' > "$tmp/seed/version.txt"
git -C "$tmp/seed" add version.txt
commit_fixture "$tmp/seed" upstream-update
git -C "$tmp/seed" push -q
expected=$(git -C "$tmp/seed" rev-parse HEAD)

# Source only this function: no Docker, config edits, or builds can run.
eval "$(sed -n '/^sync_repo(){/,/^}/p' "$repo/update.sh")"
ask() { printf 'y\n'; }
warn() { printf '%s\n' "$*" >&2; }
die() { printf '%s\n' "$*" >&2; exit 1; }

check_sync() {
  local directory="$1" label="$2"
  (cd "$directory" && sync_repo) > "$tmp/sync.log" 2>&1
  if [ "$(git -C "$directory" rev-parse HEAD)" != "$expected" ]; then
    cat "$tmp/sync.log" >&2
    printf 'FAIL: %s was not fast-forwarded\n' "$label" >&2
    exit 1
  fi
  [ "$(cat "$directory/version.txt")" = updated ]
  printf 'ok: %s fast-forwarded\n' "$label"
}
check_sync "$tmp/checkout" 'ordinary checkout'
check_sync "$tmp/linked preview" 'linked worktree'
check_sync "$tmp/symlinked preview" 'symlinked linked worktree'

# A source archive nested in a different checkout is not its own Git root.
# Keep this parent behind the remote so any accidental pull changes its HEAD.
git clone -q "$tmp/remote.git" "$tmp/unrelated-checkout"

# A valid linked worktree must retain the existing fail-closed pull behavior,
# both for conflicting uncommitted edits and for diverged local commits.
printf 'remote\n' > "$tmp/seed/version.txt"
git -C "$tmp/seed" add version.txt
commit_fixture "$tmp/seed" remote-change
git -C "$tmp/seed" push -q
parent_head=$(git -C "$tmp/unrelated-checkout" rev-parse HEAD)
mkdir "$tmp/unrelated-checkout/artEX-source"
cp "$repo/update.sh" "$tmp/unrelated-checkout/artEX-source/update.sh"
(cd "$tmp/unrelated-checkout/artEX-source" && GIT_TRACE="$tmp/nested.trace" sync_repo) > "$tmp/nested.log" 2>&1
if [ "$(git -C "$tmp/unrelated-checkout" rev-parse HEAD)" != "$parent_head" ]; then
  cat "$tmp/nested.log" >&2
  echo 'FAIL: nested source archive updated its unrelated parent checkout' >&2
  exit 1
fi
[ "$(cat "$tmp/unrelated-checkout/version.txt")" = updated ]
grep -Fq 'not a git working copy, skipping git pull' "$tmp/nested.log"
if grep -Fq 'git pull' "$tmp/nested.trace"; then
  echo 'FAIL: nested source archive attempted a parent pull' >&2
  exit 1
fi
echo 'ok: nested source archive left parent HEAD and contents unchanged without pulling'

printf 'local edits\n' > "$tmp/linked preview/version.txt"
if (cd "$tmp/linked preview" && sync_repo) > "$tmp/dirty.log" 2>&1; then
  echo 'FAIL: conflicting edits should refuse the stale rebuild' >&2
  exit 1
fi
[ "$(git -C "$tmp/linked preview" rev-parse HEAD)" = "$expected" ]
[ "$(cat "$tmp/linked preview/version.txt")" = 'local edits' ]
grep -Fq 'aborting: nothing was rebuilt' "$tmp/dirty.log"
echo 'ok: conflicting uncommitted edits retained after refusing the pull'
git -C "$tmp/linked preview" checkout -- version.txt

printf 'local\n' > "$tmp/linked preview/local.txt"
git -C "$tmp/linked preview" add local.txt
commit_fixture "$tmp/linked preview" local-change
local_head=$(git -C "$tmp/linked preview" rev-parse HEAD)
if (cd "$tmp/linked preview" && sync_repo) > "$tmp/diverged.log" 2>&1; then
  echo 'FAIL: diverged worktree should refuse the stale rebuild' >&2
  exit 1
fi
[ "$(git -C "$tmp/linked preview" rev-parse HEAD)" = "$local_head" ]
grep -Fq 'aborting: nothing was rebuilt' "$tmp/diverged.log"
echo 'ok: diverged worktree refused without replacing its local commit'

mkdir "$tmp/source-archive"
for directory in "$tmp/source-archive" "$tmp/remote.git"; do
  (cd "$directory" && sync_repo) > "$tmp/skipped.log" 2>&1
  grep -Fq 'not a git working copy, skipping git pull' "$tmp/skipped.log"
done
echo 'ok: source archive and bare repository skipped'
