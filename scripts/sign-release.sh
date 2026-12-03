#!/usr/bin/env bash
# Signs a published release with the maintainer's SSH signing key (the key git uses for signed tags).
#
#   scripts/sign-release.sh v0.8.2m            # writes dist-sign/<tag>.statement and .statement.sig
#   scripts/sign-release.sh v0.8.2m --upload   # also attaches both to the GitHub release
#
# The statement binds the tag's commit, the SHA256SUMS of the release assets and the digest of
# every container image of the release; the signature covers all of it. The private key stays on
# the machine that runs this: it is used through ssh-keygen and never read, copied or uploaded.
# Verify: docs/RELEASE-SIGNING.md.
set -euo pipefail

tag=${1:?usage: sign-release.sh <tag> [--upload]}
upload=${2:-}
repo=${ARTEX_RELEASE_REPO:-mkilijanek/ARTEX}
registry=${ARTEX_RELEASE_REGISTRY:-ghcr.io/${repo%%/*}}
key=${ARTEX_SIGNING_KEY:-$HOME/.ssh/id_ed25519}
identity=${ARTEX_SIGNING_IDENTITY:-10347676+mkilijanek@users.noreply.github.com}
signers=$(cd "$(dirname "$0")/.." && pwd)/release-signers
images=(artex artex-runner artex-worker artex-egress-proxy)
out=dist-sign
mkdir -p "$out"
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT

[[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+m?$ ]] || { echo "sign-release: '$tag' is not a release tag" >&2; exit 1; }
commit=$(git rev-parse "$tag^{commit}")
git verify-tag "$tag" >/dev/null 2>&1 || echo "sign-release: warning: the tag $tag itself is not signed with a key in your allowed_signers" >&2

gh release download "$tag" --repo "$repo" --pattern SHA256SUMS --dir "$work"
sums=$(sha256sum "$work/SHA256SUMS" | cut -d' ' -f1)

stmt="$out/$tag.statement"
{
  echo "artex-release-statement v1"
  echo "repo: $repo"
  echo "tag: $tag"
  echo "commit: $commit"
  echo "SHA256SUMS: sha256:$sums"
  for i in "${images[@]}"; do
    # The first "Digest:" line of the human-readable output is the digest of the tag itself
    # (the image index), which is what a pull by tag resolves to.
    d=$(docker buildx imagetools inspect "$registry/$i:$tag" | awk '/^Digest:/ {print $2; exit}')
    [[ "$d" =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "sign-release: no digest for $registry/$i:$tag" >&2; exit 1; }
    echo "image: $registry/$i@$d"
  done
} > "$stmt"

rm -f "$stmt.sig"
ssh-keygen -Y sign -f "$key" -n artex-release "$stmt" >/dev/null
# Check the signature the way a user would, against the signers file of the repository.
ssh-keygen -Y verify -f "$signers" -I "$identity" -n artex-release -s "$stmt.sig" < "$stmt" >/dev/null \
  || { echo "sign-release: the signature does not verify against release-signers (wrong key?)" >&2; exit 1; }
echo "signed: $stmt (+ .sig)"
cat "$stmt"

if [ "$upload" = "--upload" ]; then
  gh release upload "$tag" "$stmt" "$stmt.sig" --repo "$repo" --clobber
fi
