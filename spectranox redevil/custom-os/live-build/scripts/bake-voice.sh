#!/usr/bin/env bash
# bake-voice.sh ROOT [MODEL]
#
# Builder side. Makes the offline voice assistant (spectranox-voice) ready at first boot
# by putting the two pieces apt cannot supply into an unpacked Spectranox OS root:
#
#   1. the `vosk` Python package (speech-to-text), installed into ROOT's system Python,
#   2. a Vosk English speech model, unpacked into
#      ROOT/usr/local/share/spectranox/vosk  (where spectranox_voice looks first).
#
# espeak-ng, alsa-utils, libportaudio2 and python3-sounddevice come from the package list,
# so after this step `spectranox-voice --selftest` reports voice as ready.
#
# MODEL picks the speech model (owner's accuracy-vs-size choice):
#   small   vosk-model-small-en-us-0.15   (~40 MB, fast, lower accuracy)   [default]
#   large   vosk-model-en-us-0.22         (~1.8 GB, slower, far better)
# or give a full https URL to a Vosk model zip.
#
# Must run as root (writes into ROOT). Needs curl/wget, unzip, python3 with pip.
set -euo pipefail

log() { echo "bake-voice: $*"; }
die() { echo "bake-voice: ERROR: $*" >&2; exit 1; }

ROOT="${1:-}"
MODEL="${2:-small}"
[[ -n "$ROOT" && -d "$ROOT" ]] || die "give the path of an unpacked OS root"

case "$MODEL" in
  small) URL="https://alphacephei.com/vosk/models/vosk-model-small-en-us-0.15.zip" ;;
  large) URL="https://alphacephei.com/vosk/models/vosk-model-en-us-0.22.zip" ;;
  https://*) URL="$MODEL" ;;
  *) die "MODEL must be 'small', 'large' or an https URL" ;;
esac

DEST="$ROOT/usr/local/share/spectranox/vosk"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# 1. the vosk package into ROOT's python (break-system-packages: this is an image build)
log "installing the vosk speech package into the image..."
if [[ -x "$ROOT/usr/bin/python3" ]] && [[ -e /proc ]]; then
  chroot "$ROOT" python3 -m pip install --break-system-packages -q vosk \
    || die "could not install the vosk package into the image"
else
  log "note: ROOT not chroot-able here; run 'pip install vosk' inside the image instead"
fi

# 2. the speech model
log "fetching the speech model ($MODEL)..."
if command -v wget >/dev/null 2>&1; then
  wget -q "$URL" -O "$WORK/model.zip" || die "download failed: $URL"
else
  curl -fsSL "$URL" -o "$WORK/model.zip" || die "download failed: $URL"
fi
unzip -q "$WORK/model.zip" -d "$WORK/x" || die "could not unpack the model"
inner="$(find "$WORK/x" -maxdepth 1 -mindepth 1 -type d | head -1)"
[[ -n "$inner" ]] || die "the model archive looked empty"

rm -rf "$DEST"
mkdir -p "$(dirname "$DEST")"
mv "$inner" "$DEST"
chmod -R a+rX "$DEST"
log "speech model in place at /usr/local/share/spectranox/vosk"
log "done. In the image: spectranox-voice --selftest  should now say voice is ready."
