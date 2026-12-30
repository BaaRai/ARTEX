#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# guard-root.sh ROOT [KEYDIR]
# -----------------------------------------------------------------------------
# The step every ISO patch script runs on its unpacked OS root just before it
# repacks the squashfs: installs the current Spectranox Guard and signs the
# integrity manifest again.
#
# It has to be the LAST change to the root. The manifest holds the checksum of
# every Spectranox file, so a patch script that changes one of them and does not
# re-sign leaves an image that reports itself as tampered with at every start.
#
# It is also where every patch script checks disk space: the repack that
# follows writes many gigabytes to the work volume, which lives inside Docker's
# disk image on drive C: (space-guard.sh). Deleted space is handed back first,
# and the script stops here, before anything large is written, if C: is short.
#
# Set SPECTRANOX_GUARD=false to build an image without the guard.
# =============================================================================

ROOT="${1:?usage: guard-root.sh ROOT [KEYDIR]}"
KEYDIR="${2:-${GUARD_KEYDIR:-/build/keys}}"
SCRIPTS="${SCRIPTS:-/workspace/live-build/scripts}"
SECURITY="${SECURITY:-/workspace/live-build/security}"

# shellcheck source=space-guard.sh
source <(sed 's/\r$//' "${SECURITY}/space-guard.sh")
trim_work
require_host_room "$MIN_FREE_MB" "repacking the image"

if [[ "${SPECTRANOX_GUARD:-true}" != "true" ]]; then
  echo "=== Spectranox Guard: skipped (SPECTRANOX_GUARD=${SPECTRANOX_GUARD}) ==="
  exit 0
fi
echo "=== Spectranox Guard: installing and signing the integrity manifest ==="
bash <(sed 's/\r$//' "${SCRIPTS}/apply-guard.sh") "$ROOT"
bash <(sed 's/\r$//' "${SCRIPTS}/sign-manifest.sh") "$ROOT" "$KEYDIR"
