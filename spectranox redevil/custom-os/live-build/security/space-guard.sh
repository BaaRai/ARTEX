#!/usr/bin/env bash
# =============================================================================
# space-guard.sh: sourced by the scripts that write large files while baking.
# -----------------------------------------------------------------------------
# Why this exists. The work volume (/lb-work) is not a disk of its own: it lives
# inside Docker Desktop's disk image, which is one file on the host's drive C:
# (docker_data.vhdx). That file grows when the work volume is written to and
# does NOT get smaller when files are deleted. If it grows until C: is full,
# Docker Desktop stops, and every container on the machine stops with it.
#
# So a script that writes gigabytes there must:
#   1. hand deleted space back first (trim_work), so new writes reuse it
#      instead of growing the image,
#   2. refuse to start when C: is already short (require_host_room),
#   3. watch C: while it works and stop cleanly before it fills
#      (start_space_watch / stop_space_watch),
#   4. replace the finished ISO without needing a second copy it has no room
#      for (replace_iso).
#
# /build is a folder of drive C: itself, so its free space is C:'s free space.
# =============================================================================

HOST_PROBE="${SPECTRANOX_HOST_PROBE:-/build}"
MIN_FREE_MB="${SPECTRANOX_MIN_FREE_MB:-8000}"     # never let the host drive fall below this
SPACE_WATCH_PID=""

host_free_mb() { df --output=avail -B1M "$HOST_PROBE" 2>/dev/null | tail -1 | tr -d ' '; }

# Give deleted blocks back to the disk image so the next writes reuse them.
trim_work() {
  if command -v fstrim >/dev/null 2>&1; then fstrim /lb-work 2>/dev/null || true; fi
}

# require_host_room MB WHAT: stop (return 1) unless the host drive has MB free.
require_host_room() {
  local need="$1" what="${2:-this step}" have
  have="$(host_free_mb)"
  if ! [[ "$have" =~ ^[0-9]+$ ]]; then
    echo "NOTE: could not read the free space of the host drive; continuing without that check" >&2
    return 0
  fi
  if (( have < need )); then
    echo "ERROR: drive C: has ${have} MB free and ${what} needs ${need} MB. Nothing was changed." >&2
    echo "       Free space on C: first (live-build/security/README.md, section 'Disk space')." >&2
    return 1
  fi
  echo "  drive C: has ${have} MB free (the work stops by itself below ${MIN_FREE_MB} MB)"
}

# Watch the host drive in the background; when it runs low, end this script's
# current command and the script itself. The script's EXIT trap then tidies up.
start_space_watch() {
  local owner=$$
  (
    trap 'exit 0' TERM
    while sleep 5; do
      have="$(host_free_mb)"
      [[ "$have" =~ ^[0-9]+$ ]] || continue
      if (( have < MIN_FREE_MB )); then
        echo "" >&2
        echo "STOPPING: drive C: is down to ${have} MB free (limit ${MIN_FREE_MB} MB)." >&2
        kill -TERM "$owner" 2>/dev/null
        for child in $(pgrep -P "$owner" 2>/dev/null); do
          [[ "$child" == "$BASHPID" ]] || kill -TERM "$child" 2>/dev/null
        done
        exit 0
      fi
    done
  ) &
  SPACE_WATCH_PID=$!
}

stop_space_watch() {
  if [[ -n "$SPACE_WATCH_PID" ]]; then kill "$SPACE_WATCH_PID" 2>/dev/null || true; wait "$SPACE_WATCH_PID" 2>/dev/null || true; fi
  SPACE_WATCH_PID=""
}

# replace_iso NEW ISO: put the checked image NEW (on the work volume) in place
# of ISO (on the host drive) and confirm the copy. NEW is removed only after
# the copy is confirmed, so there is a good image at every moment.
#   * Room for a second image on C:  -> the previous ISO is kept beside the new
#     one as ISO.previous (one generation; an older .previous is dropped first).
#   * No room                        -> the ISO is overwritten in place and no
#     previous copy is kept; NEW stays on the work volume until that is confirmed.
replace_iso() {
  local new="$1" iso="$2" size_mb have sum_new sum_out
  size_mb=$(( ( $(stat -c %s "$new") + 1048575 ) / 1048576 ))
  sum_new="$(sha256sum "$new" | awk '{print $1}')"
  if [[ -f "${iso}.previous" ]]; then
    unlink "${iso}.previous"
    echo "  dropped the older ${iso##*/}.previous"
  fi
  have="$(host_free_mb)"; [[ "$have" =~ ^[0-9]+$ ]] || have=0
  if (( have >= size_mb + MIN_FREE_MB )); then
    cp -f "$new" "${iso}.new"
    sum_out="$(sha256sum "${iso}.new" | awk '{print $1}')"
    if [[ "$sum_new" != "$sum_out" ]]; then
      unlink "${iso}.new"
      echo "ERROR: the copy written beside ${iso} does not match the image built; ${iso} was left as it was" >&2
      return 1
    fi
    mv -f "$iso" "${iso}.previous"
    mv -f "${iso}.new" "$iso"
    echo "  ISO replaced; the one before it is kept as ${iso##*/}.previous"
  else
    echo "  NOTE: drive C: has no room for a second image (${have} MB free), so the ISO is overwritten"
    echo "        in place and no previous copy is kept. The checked new image stays on the work volume"
    echo "        until the copy is confirmed."
    cp -f "$new" "$iso"
    sum_out="$(sha256sum "$iso" | awk '{print $1}')"
    if [[ "$sum_new" != "$sum_out" ]]; then
      echo "ERROR: ${iso} does not match the image built. The good image is still at ${new}:" >&2
      echo "       copy it over ${iso} by hand once the cause (disk space?) is cleared." >&2
      return 1
    fi
    echo "  ISO replaced in place and confirmed"
  fi
  unlink "$new"
}
