#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# Install the Spectranox loading animation into a root filesystem.
#
#   apply-boot-animation.sh ROOT [SOURCE]
#
# SOURCE (default: live-build/boot-animation/theme) holds
# the Plymouth theme: spectranox.plymouth, spectranox.script and the pieces the
# script draws with (*.png, made by build-boot-animation.py).
#
# Whatever is in ROOT's theme folder is replaced as a whole, so the 360 pictures
# of the earlier animation (frames/, 38 MB) do not stay behind. The initramfs is
# not rebuilt here: the caller does that after this.
# =============================================================================

ROOT="${1:?usage: apply-boot-animation.sh ROOT [SOURCE]}"
ROOT="${ROOT%/}"
SOURCE="${2:-${BOOT_ANIMATION:-/workspace/live-build/boot-animation/theme}}"
THEME="${ROOT}/usr/share/plymouth/themes/spectranox"

for f in spectranox.plymouth spectranox.script; do
  [[ -s "${SOURCE}/${f}" ]] || { echo "ERROR: the loading animation is incomplete: ${SOURCE}/${f} is missing" >&2; exit 1; }
done
# every picture the script names must be there, or the screen would stay black
MISSING=0
while IFS= read -r name; do
  [[ -s "${SOURCE}/${name}" ]] || { echo "ERROR: the loading animation names ${name}, which is not in ${SOURCE}" >&2; MISSING=1; }
done < <(python3 - "${SOURCE}/spectranox.script" <<'PY'
import re, sys
text = open(sys.argv[1], encoding="utf-8").read()
names = set(re.findall(r'"([a-z0-9-]+\.png)"', text))
# names built in a loop: "eyes-" + i + ".png" with the range written beside it
for stem, lo, hi in (("eyes-", 1, 8), ("ring-", 1, 6), ("stage-", 1, 6), ("pct-", 0, 9)):
    if ('"%s"' % stem) in text:
        names.update("%s%d.png" % (stem, n) for n in range(lo, hi + 1))
for kind in "rwb":
    if ('"rain-%s"' % kind) in text:
        names.update("rain-%s%d.png" % (kind, n) for n in (1, 2, 3))
print("\n".join(sorted(names)))
PY
)
(( MISSING == 0 )) || exit 1

if [[ ! -d "${ROOT}/usr/share/plymouth" ]]; then
  echo "  [boot animation] this system has no Plymouth: left as it is"
  exit 0
fi

BEFORE="$( { du -sk "$THEME" 2>/dev/null || echo 0; } | awk '{print $1}')"
rm -rf "$THEME"
mkdir -p "$THEME"
for f in spectranox.plymouth spectranox.script; do
  sed 's/\r$//' "${SOURCE}/${f}" > "${THEME}/${f}"
done
cp "${SOURCE}"/*.png "${THEME}/"
# The source can be on a Windows drive, where every file reads as writable by everyone.
chmod 0755 "$THEME"
chmod 0644 "${THEME}"/*
# The animation's last picture, for the hand-over to the desktop (see
# install-plymouth-boot-sync.sh). It sits beside the theme folder in the source
# and outside it in the system, so it does not go into the initramfs.
if [[ -s "${SOURCE}/../last-picture.jpg" ]]; then
  mkdir -p "${ROOT}/usr/share/spectranox"
  cp "${SOURCE}/../last-picture.jpg" "${ROOT}/usr/share/spectranox/boot-last-picture.jpg"
  chmod 0644 "${ROOT}/usr/share/spectranox/boot-last-picture.jpg"
fi
AFTER="$(du -sk "$THEME" | awk '{print $1}')"
echo "  [boot animation] installed: $(find "$THEME" -name '*.png' | wc -l) pieces, ${AFTER} KB (the folder held ${BEFORE} KB before)"
