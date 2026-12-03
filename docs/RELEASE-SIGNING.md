# Signed releases

From v0.8.2m a release carries a signed statement made with the maintainer's SSH signing key, the
key git uses for signed tags. The statement names the tag's commit, the checksum of the release's
`SHA256SUMS` and the digest of every container image of the release:

```
artex-release-statement v1
repo: mkilijanek/ARTEX
tag: v0.8.2m
commit: <40 hex>
SHA256SUMS: sha256:<64 hex>
image: ghcr.io/mkilijanek/artex@sha256:<64 hex>
image: ghcr.io/mkilijanek/artex-runner@sha256:<64 hex>
image: ghcr.io/mkilijanek/artex-worker@sha256:<64 hex>
image: ghcr.io/mkilijanek/artex-egress-proxy@sha256:<64 hex>
```

The release has two extra assets, `<tag>.statement` and `<tag>.statement.sig`. The images themselves
are not signed in the registry; they are bound by digest, so pull by the digest from the statement.
The public key is `release-signers` in this repository (`ssh-keygen` allowed-signers format, namespace
`artex-release`).

## Verify

```bash
TAG=v0.8.2m
gh release download $TAG --repo mkilijanek/ARTEX --pattern "$TAG.statement*" --pattern SHA256SUMS
# release-signers from a source you trust: your checkout, or the tag itself
git show $TAG:release-signers > release-signers

ssh-keygen -Y verify -f release-signers -I 10347676+mkilijanek@users.noreply.github.com \
  -n artex-release -s $TAG.statement.sig < $TAG.statement          # Good "artex-release" signature

grep "^SHA256SUMS:" $TAG.statement                                 # must equal: sha256sum SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing                           # the downloaded archives
docker pull ghcr.io/mkilijanek/artex@sha256:<digest from the statement>
git verify-tag $TAG                                                # needs the key in allowed_signers
```

`git show $TAG:release-signers` works only for releases that contain the file; for older tags take it
from `main`. A key change would show up as a change of this file, which has a code owner.

## Signing a release (maintainer)

After the release workflow has finished and the images are on GHCR:

```bash
scripts/sign-release.sh v0.8.2m --upload
```

The script writes the statement, signs it with `~/.ssh/id_ed25519` through `ssh-keygen -Y sign` (the key is
used, never read or uploaded), checks the signature against `release-signers` and attaches both files
to the release. `ARTEX_SIGNING_KEY` and `ARTEX_SIGNING_IDENTITY` override the key and the identity.
Create tags with `git tag -s`; `git verify-tag` should say Good before the release is built.

Not covered: the key is one person's key, with no CI involvement, so a release is signed only when
the maintainer runs the script; a leaked key is not revocable by a transparency log (Sigstore keyless
signing in CI would add that).
