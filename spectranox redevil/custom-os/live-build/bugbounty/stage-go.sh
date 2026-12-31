#!/bin/bash
# Bug bounty set: the tools written in Go that the package source does not carry.
#
#   bash stage-go.sh STAGE_DIR
#
# Builds each tool from its own project's source at one fixed commit and lays
# the result out under STAGE_DIR/root exactly as it goes onto the system
# (apply-bugbounty-tools.sh copies that tree). Needs go, git and a network.
# Nothing here follows "latest": a new version is a change to the table below.
set -euo pipefail

STAGE="${1:?usage: stage-go.sh STAGE_DIR}"
mkdir -p "$STAGE/root/usr/local/bin" "$STAGE/root/usr/share/gf"
STAGE="$(cd "$STAGE" && pwd)"
WORK="${BB_WORK:-$(mktemp -d /tmp/bb-go.XXXXXX)}"
trap 'chmod -R u+w "$WORK" 2>/dev/null || true; rm -rf "$WORK"' EXIT
MANIFEST="$STAGE/manifest-go.tsv"
: > "$MANIFEST.new"

for need in go git sha256sum; do
  command -v "$need" >/dev/null || { echo "ERROR: '$need' is needed to build the tools" >&2; exit 1; }
done

export GOPATH="$WORK/gopath" GOCACHE="$WORK/gocache" GOMODCACHE="$WORK/gopath/pkg/mod"
export GOFLAGS=-modcacherw CGO_ENABLED=0 GOTOOLCHAIN=local

# command | version | repository | commit | folder of the main package
TOOLS='
chaos|v0.5.2|https://github.com/projectdiscovery/chaos-client|17a19d75e790394de3b8efbafcb8157f455a5a0b|./cmd/chaos
puredns|v2.1.1|https://github.com/d3mondev/puredns|e1478a433e00bf3081d4bbb1e02b037a673c97ac|.
waybackurls|v0.1.0|https://github.com/tomnomnom/waybackurls|86aeb97852707e1a6fb3bcd33e61d5433a6476c5|.
gf|dcd4c36|https://github.com/tomnomnom/gf|dcd4c361f9f5ba302294ed38b8ce278e8ba69006|.
kr|v1.0.2|https://github.com/assetnote/kiterunner|e7a7fa635c2271cb5aeea7a885c1dc66774bb5c7|./cmd/kiterunner
interactsh-client|v1.4.1|https://github.com/projectdiscovery/interactsh|a5b78b2f1d990cd18c85cc422f0e651cf204c464|./cmd/interactsh-client
subzy|v1.2.1|https://github.com/PentestPad/subzy|f2e2ec708433a33ab7a4f958f8c57035d49113cb|.
'
GF_PATTERNS_REPO=https://github.com/1ndianl33t/Gf-Patterns
GF_PATTERNS_COMMIT=f686f06ae647726578920084c894100d702496cc

# fetch REPO COMMIT DIR: exactly that commit, or nothing.
fetch() {
  rm -rf "$3"; mkdir -p "$3"
  git -C "$3" init -q
  git -C "$3" remote add origin "$1"
  git -C "$3" fetch -q --depth 1 origin "$2"
  git -C "$3" checkout -q FETCH_HEAD
  [[ "$(git -C "$3" rev-parse HEAD)" == "$2" ]] || { echo "ERROR: $1 did not give commit $2" >&2; return 1; }
}

while IFS='|' read -r name version repo commit pkg; do
  [[ -n "$name" ]] || continue
  out="$STAGE/root/usr/local/bin/$name"
  mark="$STAGE/.built-$name"
  if [[ -x "$out" && -f "$mark" && "$(cat "$mark")" == "$commit" ]]; then
    echo "  $name $version: already built"
  else
    echo "  $name $version: building..."
    src="$WORK/src/$name"
    fetch "$repo" "$commit" "$src" || { echo "ERROR: $name could not be fetched" >&2; exit 1; }
    if [[ ! -f "$src/go.mod" ]]; then
      ( cd "$src" && go mod init "${repo#https://}" >/dev/null 2>&1 && go mod tidy >/dev/null 2>&1 ) \
        || { echo "ERROR: $name has no module file and one could not be made" >&2; exit 1; }
    fi
    ( cd "$src" && go build -trimpath -ldflags "-s -w" -o "$out" "$pkg" ) \
      || { echo "ERROR: $name did not build" >&2; exit 1; }
    chmod 755 "$out"
    echo "$commit" > "$mark"
    if [[ "$name" == gf ]]; then
      cp "$src"/examples/*.json "$STAGE/root/usr/share/gf/"
    fi
  fi
  printf '%s\t%s\t%s\t%s\t%s\n' "$name" "$version" "$repo@$commit" "usr/local/bin/$name" \
    "$(sha256sum "$out" | awk '{print $1}')" >> "$MANIFEST.new"
done <<< "$TOOLS"

# More gf patterns (xss, sqli, ssrf, redirect, lfi, rce, idor ...). gf's own
# examples win where both carry a name.
if [[ ! -f "$STAGE/.built-gf-patterns" || "$(cat "$STAGE/.built-gf-patterns")" != "$GF_PATTERNS_COMMIT" ]]; then
  fetch "$GF_PATTERNS_REPO" "$GF_PATTERNS_COMMIT" "$WORK/src/gf-patterns" \
    || { echo "ERROR: the gf patterns could not be fetched" >&2; exit 1; }
  for f in "$WORK"/src/gf-patterns/*.json; do
    [[ -e "$STAGE/root/usr/share/gf/$(basename "$f")" ]] || cp "$f" "$STAGE/root/usr/share/gf/"
  done
  echo "$GF_PATTERNS_COMMIT" > "$STAGE/.built-gf-patterns"
fi
chmod 644 "$STAGE"/root/usr/share/gf/*.json
printf '%s\t%s\t%s\t%s\t%s\n' gf-patterns "${GF_PATTERNS_COMMIT:0:7}" "$GF_PATTERNS_REPO@$GF_PATTERNS_COMMIT" \
  "usr/share/gf" "$(ls "$STAGE/root/usr/share/gf" | wc -l) files" >> "$MANIFEST.new"

mv "$MANIFEST.new" "$MANIFEST"
echo "Go tools staged in $STAGE/root:"
cut -f1,2 "$MANIFEST" | sed 's/^/  /'
