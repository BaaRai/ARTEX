#!/usr/bin/env bash
# =============================================================================
# apply-debranding.sh ROOT [ASSETS] [BOOT_THEME]
# -----------------------------------------------------------------------------
# Spectranox Security OS shows no other distribution's name where a user can see
# it (the owner, 2026-12-23: "everything users see"). What is changed and why is
# written in debrand_image.py, which does the work: the Applications menu, the
# autostart list, themes and colour schemes, the browsers' start page and
# bookmarks, and the boot menu of an installed system.
#
#   ROOT        the unpacked system ("/" inside a build's chroot)
#   ASSETS      the project's home-ui folder (activation/ artwork, web/ start page);
#               default /workspace/live-build/home-ui
#   BOOT_THEME  the folder of the ISO's GRUB theme (theme.txt and its pictures),
#               for the boot menu of an installed system; without it that menu
#               keeps its look and only its names change
#
# Called by patch-iso-packages.sh (step 5) and, in a full build, by hook 0610.
# A second run changes nothing more. Ends with an error when anything a user
# sees still names the base system (debrand_image.py --check).
# =============================================================================
set -euo pipefail
ROOT="${1:?usage: apply-debranding.sh ROOT [ASSETS] [BOOT_THEME]}"
ASSETS="${2:-/workspace/live-build/home-ui}"
BOOT_THEME="${3:-}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[[ -d "$ROOT" ]] || { echo "ERROR: no such system: $ROOT" >&2; exit 1; }
for f in web/homepage.html activation/shield.png activation/wordmark.png; do
  [[ -f "${ASSETS}/${f}" ]] || { echo "ERROR: ${ASSETS}/${f} is missing" >&2; exit 1; }
done
command -v dpkg-divert >/dev/null || { echo "ERROR: dpkg-divert is needed" >&2; exit 1; }
exec python3 "${HERE}/debrand_image.py" "$ROOT" "$ASSETS" "$BOOT_THEME"
