#!/bin/bash
# Bug bounty set: the tools written in Python that the package source does not carry.
#
#   bash stage-python.sh STAGE_DIR
#
# Fetches each tool from its own project at one fixed commit and lays it out
# under STAGE_DIR/root exactly as it goes onto the system: the program in
# /opt/bugbounty/NAME, a starter in /usr/local/bin. The libraries they need come
# from the system's packages (python3-requests, -termcolor, -pycryptodome,
# -ratelimit, -tldextract, -dnspython, -flask are part of the image;
# python3-jsbeautifier and python3-dnslib are in the default package list for
# this set). Needs git and a network.
set -euo pipefail

STAGE="${1:?usage: stage-python.sh STAGE_DIR}"
mkdir -p "$STAGE/root/usr/local/bin" "$STAGE/root/opt/bugbounty"
STAGE="$(cd "$STAGE" && pwd)"
MANIFEST="$STAGE/manifest-python.tsv"
: > "$MANIFEST.new"
command -v git >/dev/null || { echo "ERROR: 'git' is needed to fetch the tools" >&2; exit 1; }

# command | version | repository | commit | program file | other names for the command
TOOLS='
linkfinder|1debac5|https://github.com/GerbenJavado/LinkFinder|1debac5dace4724fd6187c06f133578dae51c86f|linkfinder.py|
ssrfmap|290e07d|https://github.com/swisskyrepo/SSRFmap|290e07d75c52d68e021b6d0b4200c2a41ea20365|ssrfmap.py|
jwt_tool|v2.3.0|https://github.com/ticarpi/jwt_tool|3bc7407cf2222d6a821dcc19c776e5a1b1cb9a9b|jwt_tool.py|jwt-tool
corsy|2985ae2|https://github.com/s0md3v/Corsy|2985ae24da524ba6905d36bfbadca7fe71a9f199|corsy.py|
'

while IFS='|' read -r name version repo commit program others; do
  [[ -n "$name" ]] || continue
  dest="$STAGE/root/opt/bugbounty/$name"
  mark="$STAGE/.fetched-$name"
  if [[ -f "$dest/$program" && -f "$mark" && "$(cat "$mark")" == "$commit" ]]; then
    echo "  $name $version: already fetched"
  else
    echo "  $name $version: fetching..."
    rm -rf "$dest"; mkdir -p "$dest"
    git -C "$dest" init -q
    git -C "$dest" remote add origin "$repo"
    git -C "$dest" fetch -q --depth 1 origin "$commit" \
      || { echo "ERROR: $name could not be fetched" >&2; exit 1; }
    git -C "$dest" checkout -q FETCH_HEAD
    [[ "$(git -C "$dest" rev-parse HEAD)" == "$commit" ]] \
      || { echo "ERROR: $repo did not give commit $commit" >&2; exit 1; }
    [[ -f "$dest/$program" ]] || { echo "ERROR: $name has no $program" >&2; exit 1; }
    # Only the program: no history, no pictures, no container or test files.
    rm -rf "$dest/.git" "$dest/.github" "$dest/screenshot" "$dest/tests" "$dest/Dockerfile" \
           "$dest/uv.lock" "$dest/Makefile" "$dest/test_parser.py"
    echo "$commit" > "$mark"
  fi
  for cmd in $name $others; do
    printf '#!/bin/sh\nexec python3 /opt/bugbounty/%s/%s "$@"\n' "$name" "$program" > "$STAGE/root/usr/local/bin/$cmd"
    chmod 755 "$STAGE/root/usr/local/bin/$cmd"
    printf '%s\t%s\t%s\t%s\n' "$cmd" "$version" "$repo@$commit" "usr/local/bin/$cmd" >> "$MANIFEST.new"
  done
done <<< "$TOOLS"

mv "$MANIFEST.new" "$MANIFEST"
echo "Python tools staged in $STAGE/root:"
cut -f1,2 "$MANIFEST" | sed 's/^/  /'
