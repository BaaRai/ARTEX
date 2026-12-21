#!/usr/bin/env bash
# Fail when this pull request and another open pull request add the same
# migration version. Each request is contiguous on its own; the collision
# appears only after the two files are merged.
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
      db/migrations/*.sql) printf '%s\t%s\n' "$label" "$file" >>"$claims" ;;
    esac
  done <<EOF
$files
EOF
}

collect "$pr" "this pull request"

numbers="$(gh api --paginate "/repos/${repo}/pulls?state=open&per_page=100" --jq '.[].number')"
while IFS= read -r number; do
  [ -n "$number" ] || continue
  [ "$number" = "$pr" ] && continue
  collect "$number" "#${number}"
done <<EOF
$numbers
EOF

go run ./cmd/artex-migration-overlap "$claims"
