#!/usr/bin/env bash
# Fail when this pull request and another open pull request add the same
# migration version. Each request is contiguous on its own; the collision
# appears only after the two files are merged.
set -euo pipefail
cd "$(dirname "$0")/.." || exit 1

repo="${REPO:?REPO is required}"
pr="${PR:?PR is required}"

claims="$(mktemp)"
ours="$(mktemp)"
trap 'rm -f "$claims" "$ours"' EXIT

# A migration file's four-digit version, or nothing when the path is not one.
version_of() {
  case "$1" in
    db/migrations/[0-9][0-9][0-9][0-9]_*.sql)
      local name="${1##*/}"
      printf '%s\n' "${name%%_*}"
      ;;
  esac
}

collect() {
  local number label files file ver
  number="$1"
  label="$2"
  files="$(gh api --paginate "/repos/${repo}/pulls/${number}/files?per_page=100" \
    --jq '.[] | select(.status == "added" or .status == "renamed") | .filename')"
  while IFS= read -r file; do
    ver="$(version_of "$file")"
    [ -n "$ver" ] || continue
    # Other pull requests only matter when they took a number this one took.
    # Two of them colliding with each other must not fail a third request.
    if [ "$label" != "this pull request" ] && ! grep -qx "$ver" "$ours"; then
      continue
    fi
    printf '%s\t%s\n' "$label" "$file" >>"$claims"
  done <<EOF
$files
EOF
}

collect "$pr" "this pull request"
[ -s "$claims" ] || exit 0
while IFS= read -r line; do
  version_of "${line#*	}"
done <"$claims" | sort -u >"$ours"

numbers="$(gh api --paginate "/repos/${repo}/pulls?state=open&per_page=100" --jq '.[].number')"
while IFS= read -r number; do
  [ -n "$number" ] || continue
  [ "$number" = "$pr" ] && continue
  collect "$number" "#${number}"
done <<EOF
$numbers
EOF

go run ./cmd/artex-migration-overlap "$claims"
