#!/usr/bin/env bash
# Guards the supply chain of the LLM SDK (github.com/mkilijanek/Norma), which ARTEX consumes as an
# ordinary Go module: an exact semver tag in go.mod, both checksum lines in go.sum, no replace
# directive, no way around the checksum database for this module, and a module cache that still
# matches go.sum, and the pinned tag in the fork must be an annotated tag signed by a key listed in
# norma-tag-signers, pointing at the commit the module proxy served. Run from the repository root (CI
# does; the signature check clones the tag from GitHub, so it needs network access).
set -euo pipefail

mod=github.com/mkilijanek/Norma
fail() { echo "check-norma-module: $*" >&2; exit 1; }

# Exactly one requirement, an exact release tag (no pseudo-version, no branch).
ver=$(awk -v m="$mod" '$1==m || ($1=="require" && $2==m) {print ($1=="require"?$3:$2)}' go.mod)
[ "$(printf '%s\n' "$ver" | grep -c .)" = 1 ] || fail "go.mod must require $mod exactly once"
[[ "$ver" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "$mod is pinned to '$ver'; an exact release tag is required"

# No replace for it, and no vendored or local copy.
if grep -E "^[[:space:]]*(replace[[:space:]]+)?($mod|github\.com/Autumn-27/norma)([[:space:]]+v[^[:space:]]+)?[[:space:]]+=>" go.mod >/dev/null; then
  fail "go.mod replaces the SDK module"
fi
[ ! -e third_party/norma ] || fail "third_party/norma must not exist"

# Both checksum lines (source tree and go.mod) recorded for the pinned version.
grep -qF "$mod $ver h1:" go.sum || fail "go.sum lacks the source hash of $mod $ver"
grep -qF "$mod $ver/go.mod h1:" go.sum || fail "go.sum lacks the go.mod hash of $mod $ver"

# Nothing may route the module around the checksum database or the proxy.
matches() { # $1 = comma-separated glob list, as Go reads GONOSUMDB and friends
  local IFS=,; local p
  for p in $1; do
    [ -n "$p" ] || continue
    case "$mod" in $p|$p/*) return 0;; esac
    case "$(echo "$mod" | tr '[:upper:]' '[:lower:]')" in $(echo "$p" | tr '[:upper:]' '[:lower:]')|$(echo "$p" | tr '[:upper:]' '[:lower:]')/*) return 0;; esac
  done
  return 1
}
for v in GONOSUMDB GONOSUMCHECK GOPRIVATE GOINSECURE GONOPROXY; do
  val=$(go env "$v" 2>/dev/null || true)
  if matches "$val"; then fail "$v covers $mod ($val)"; fi
done
case "$(go env GOSUMDB)" in off|"") fail "GOSUMDB is off; the checksum database must stay on";; esac
case "$(go env GOFLAGS)" in *-insecure*) fail "GOFLAGS contains -insecure";; esac
case "$(go env GOFLAGS)" in *-mod=readonly*) ;; *) fail "GOFLAGS must contain -mod=readonly";; esac

go mod verify >/dev/null || fail "go mod verify failed"

# The pinned tag must be signed by a trusted key (git's SSH signatures, namespace "git"), and the commit it
# names must be the one the module proxy built the module from. A tag that is moved, replaced by an
# unsigned one or signed by another key fails here even though the checksum database still agrees with
# whatever the proxy served first.
signers="$PWD/norma-tag-signers"
[ -s "$signers" ] || fail "norma-tag-signers is missing or empty"
command -v ssh-keygen >/dev/null || fail "ssh-keygen is needed to verify the tag signature"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
git clone -q --bare --depth 1 --branch "$ver" "https://$mod" "$tmp/src.git" 2>/dev/null \
  || fail "cannot fetch tag $ver of $mod"
[ "$(git -C "$tmp/src.git" cat-file -t "refs/tags/$ver")" = tag ] || fail "$ver is not an annotated tag, so it cannot be signed"
git -C "$tmp/src.git" -c gpg.ssh.allowedSignersFile="$signers" verify-tag "$ver" >/dev/null 2>"$tmp/verify.err" \
  || fail "the signature of tag $ver is missing or not from a key in norma-tag-signers: $(tr '\n' ' ' <"$tmp/verify.err")"
tagcommit=$(git -C "$tmp/src.git" rev-parse "$ver^{commit}")
origin=$(go mod download -json "$mod@$ver" | awk -F'"' '/"Hash":/ {print $4; exit}')
[ -n "$origin" ] || fail "the module proxy gave no origin commit for $mod@$ver"
[ "$origin" = "$tagcommit" ] || fail "tag $ver points at $tagcommit but the module was built from $origin"
echo "check-norma-module: $mod $ver ok (tag signed, commit ${tagcommit:0:12})"
