#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# build-update-bundle.sh [--manifest-root ROOT] PAYLOAD VERSION [KEYDIR] [CHANNEL] [OUTDIR]
# -----------------------------------------------------------------------------
# Builds and signs a remote update for Spectranox OS.
#
#   PAYLOAD  a folder laid out from the filesystem root, holding the files to
#            install, e.g.  payload/usr/local/bin/spectranox
#            Only plain files under usr/, etc/ or opt/ are allowed.
#   VERSION  the new version, e.g. 1.1.0. Machines install it only if it is
#            newer than what they run.
#   KEYDIR   vendor key folder (default /build/keys)
#   CHANNEL  default "stable"
#   OUTDIR   default /build/updates
#
# Writes OUTDIR/CHANNEL/: latest.json, spectranox-VERSION.tar.zst and its
# signature. Upload that folder to the host named by update_url in guard.json.
#
# --manifest-root ROOT: ROOT is an unpacked OS root of the release the update is
# for. Use it whenever PAYLOAD changes a file the integrity manifest covers
# (any Spectranox program or guard.json): the bundle then also carries a
# manifest re-signed for the updated files, so updated machines still pass the
# integrity check. Without it they would report themselves as modified.
# =============================================================================

MANIFEST_ROOT=""
if [[ "${1:-}" == "--manifest-root" ]]; then MANIFEST_ROOT="${2:?--manifest-root needs a folder}"; shift 2; fi

PAYLOAD="${1:?usage: build-update-bundle.sh [--manifest-root ROOT] PAYLOAD VERSION [KEYDIR] [CHANNEL] [OUTDIR]}"
VERSION="${2:?version required, e.g. 1.1.0}"
KEYDIR="${3:-/build/keys}"
CHANNEL="${4:-stable}"
OUTDIR="${5:-/build/updates}"
LLM_DIR="${LLM_DIR:-/workspace/llm}"
SCRIPTS="${SCRIPTS:-/workspace/live-build/scripts}"
PRIV="${KEYDIR}/guard-private.pem"

for t in openssl zstd tar sha256sum; do
  command -v "$t" >/dev/null || { echo "ERROR: $t required" >&2; exit 1; }
done
[[ -d "$PAYLOAD" ]] || { echo "ERROR: payload folder not found: $PAYLOAD" >&2; exit 1; }
[[ -f "$PRIV" ]] || { echo "ERROR: vendor key not found: $PRIV" >&2; exit 1; }
[[ "$VERSION" =~ ^[0-9]+(\.[0-9]+){0,3}$ ]] || { echo "ERROR: version must look like 1.1.0" >&2; exit 1; }
[[ "$CHANNEL" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || { echo "ERROR: bad channel name" >&2; exit 1; }

# The same rules the machines apply, checked here so a bad bundle is never published.
BAD="$(cd "$PAYLOAD" && find . -mindepth 1 \( ! -type f ! -type d \) -print | head -5)"
[[ -z "$BAD" ]] || { echo "ERROR: the payload may hold only plain files and folders; found:" >&2; echo "$BAD" >&2; exit 1; }
BAD="$(cd "$PAYLOAD" && find . -mindepth 1 -maxdepth 1 ! -name usr ! -name etc ! -name opt -print | head -5)"
[[ -z "$BAD" ]] || { echo "ERROR: the payload may hold only usr/, etc/ and opt/; found:" >&2; echo "$BAD" >&2; exit 1; }
[[ -n "$(cd "$PAYLOAD" && find . -type f -print -quit)" ]] || { echo "ERROR: the payload is empty" >&2; exit 1; }

WORK="$(mktemp -d)"
trap 'find "$WORK" -mindepth 1 -delete 2>/dev/null; rmdir "$WORK" 2>/dev/null; true' EXIT
STAGE="${WORK}/payload"
mkdir -p "$STAGE"
cp -a "$PAYLOAD/." "$STAGE/"
printf '%s\n' "$VERSION" > "${STAGE}/VERSION"

if [[ -n "$MANIFEST_ROOT" ]]; then
  [[ -d "$MANIFEST_ROOT/etc/spectranox" ]] || { echo "ERROR: $MANIFEST_ROOT is not an unpacked OS root" >&2; exit 1; }
  echo "[update] re-signing the integrity manifest for the updated files"
  # A copy of just the covered files, with the payload laid over them.
  VIEW="${WORK}/view"
  mkdir -p "$VIEW"
  while IFS= read -r rel; do
    install -D "${MANIFEST_ROOT%/}${rel}" "${VIEW}${rel}"
  done < <(bash "${SCRIPTS}/sign-manifest.sh" --list "$MANIFEST_ROOT")
  cp -a "$STAGE/usr" "$STAGE/etc" "$STAGE/opt" "$VIEW/" 2>/dev/null || true
  mkdir -p "$VIEW/etc/spectranox"
  printf '%s\n' "$VERSION" > "$VIEW/etc/spectranox/version"
  bash "${SCRIPTS}/sign-manifest.sh" "$VIEW" "$KEYDIR" "$LLM_DIR" | sed 's/^/  /'
  for f in integrity-manifest.json integrity-manifest.json.sig guard-public.pem; do
    install -D -m 0644 "${VIEW}/etc/spectranox/${f}" "${STAGE}/etc/spectranox/${f}"
  done
else
  echo "[update] NOTE: no --manifest-root given. If this payload changes a Spectranox program or"
  echo "         guard.json, updated machines will report integrity_mismatch."
fi

mkdir -p "${OUTDIR}/${CHANNEL}"
BUNDLE="spectranox-${VERSION}.tar.zst"
SIG="${BUNDLE}.sig"
echo "[update] packing ${BUNDLE} ($(cd "$STAGE" && find . -type f | wc -l) files)"
tar -C "$STAGE" --owner=0 --group=0 --numeric-owner --sort=name -cf "${WORK}/bundle.tar" .
zstd -q -19 -f "${WORK}/bundle.tar" -o "${OUTDIR}/${CHANNEL}/${BUNDLE}"

SHA="$(sha256sum "${OUTDIR}/${CHANNEL}/${BUNDLE}" | awk '{print $1}')"
printf '%s' "$SHA" > "${WORK}/sha.hex"
openssl pkeyutl -sign -inkey "$PRIV" -rawin -in "${WORK}/sha.hex" -out "${OUTDIR}/${CHANNEL}/${SIG}"

cat > "${OUTDIR}/${CHANNEL}/latest.json" <<EOF
{
  "version": "${VERSION}",
  "bundle": "${BUNDLE}",
  "sha256": "${SHA}",
  "sig": "${SIG}"
}
EOF

echo "[update] written to ${OUTDIR}/${CHANNEL}/:"
ls -l "${OUTDIR}/${CHANNEL}/latest.json" "${OUTDIR}/${CHANNEL}/${BUNDLE}" "${OUTDIR}/${CHANNEL}/${SIG}" | awk '{print "   " $5, $9}'
echo "[update] upload that folder to the host named by update_url in guard.json."
