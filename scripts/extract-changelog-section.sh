#!/usr/bin/env bash
# Print the body of the CHANGELOG section "## [<version>]": the lines after that
# heading up to (not including) the next "## [" heading, with leading and
# trailing blank lines removed. Ignore headings inside fenced examples.
# The version is matched literally (no leading v).
# Exit 1 with nothing on stdout when the section is missing or empty.
#
# Usage: scripts/extract-changelog-section.sh <version> [changelog]   (default CHANGELOG.md)
set -euo pipefail

if [ $# -lt 1 ] || [ $# -gt 2 ] || [ -z "$1" ]; then
  echo "usage: $0 <version> [changelog]" >&2
  exit 2
fi
version=$1
changelog=${2:-CHANGELOG.md}

awk -v head="[$version]" '
  {
    sub(/$/, "") # tolerate a CRLF checkout
    line = $0
    sub(/^(   |  | )/, "", line) # up to 3 spaces; mawk strips only one with /^ ? ? ?/
    if (match(line, /^(```+|~~~+)/)) {
      marker = substr(line, 1, RLENGTH)
      info = substr(line, RLENGTH + 1)
      if (fence == "") {
        if (substr(marker, 1, 1) == "~" || info !~ /`/) fence = marker
      } else if (index(marker, fence) == 1 && info ~ /^[ \t]*$/) {
        fence = ""
      }
    }
  }
  fence == "" && match($0, /^##[ \t]+\[/) {
    if (found) exit
    line = substr($0, RLENGTH)
    rest = substr(line, length(head) + 1)
    if (substr(line, 1, length(head)) == head && (rest == "" || rest ~ /^[ \t]/)) { found = 1; next }
  }
  # Blank lines are interior only if another content line follows.
  found && /^[ \t]*$/ {
    if (printed) pending = pending $0 ORS
    next
  }
  found {
    print pending $0
    pending = ""
    printed = 1
  }
  END { if (!printed) exit 1 }
' "$changelog"
