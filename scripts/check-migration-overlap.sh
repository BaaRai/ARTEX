#!/usr/bin/env bash
# Fail when this pull request and another open pull request add the same
# migration version. Each request is contiguous on its own; the collision
# appears only after the two files are merged.
#
# Every added or renamed file under db/migrations/ is forwarded. The label
# "this pull request" must stay equal to db.MigrationOverlapFocus: the Go
# check decides which names are migrations and which collisions involve this
# pull request. Filtering that here dropped valid files and kept invalid ones.
set -euo pipefail
cd "$(dirname "$0")/.." || exit 1

repo="${REPO:?REPO is required}"
pr="${PR:?PR is required}"

claims="$(mktemp)"
trap 'rm -f "$claims"' EXIT

collect() {
  local number label files file
  number="$1"
  label="$2"
  files="$(gh api --paginate "/repos/${repo}/pulls/${number}/files?per_page=100" \
    --jq '.[] | select(.status == "added" or .status == "renamed") | .filename')"
  while IFS= read -r file; do
    case "$file" in
      db/migrations/*) printf '%s\t%s\n' "$label" "$file" >>"$claims" ;;
    esac
  done <<EOF
$files
EOF
}

collect "$pr" "this pull request"
# No migration path from this pull request: nothing of ours can collide.
grep -q $'^this pull request\t' "$claims" || exit 0

numbers="$(gh api --paginate "/repos/${repo}/pulls?state=open&per_page=100" --jq '.[].number')"
while IFS= read -r number; do
  [ -n "$number" ] || continue
  [ "$number" = "$pr" ] && continue
  collect "$number" "#${number}"
done <<EOF
$numbers
EOF

go run ./cmd/artex-migration-overlap "$claims"
