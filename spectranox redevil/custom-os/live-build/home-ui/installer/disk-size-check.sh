#!/bin/sh
# Spectranox Security OS installer: says so BEFORE the disk is touched when the largest disk
# is too small. Seen on a real installation (2026-12-31): on a 25 GB disk the installer
# copies for 13 minutes and then only says "An installation step failed". The installed
# system takes 30 GB; with the start partition and swap a disk needs 40 GB.
# Run by the installer just before its disk step (partman/early_command in /preseed.cfg).
# It only tells: it never stops the installation and never fails.
NEED_GB="${SPECTRANOX_NEED_GB:-36}"          # in units of 1024^3; a disk sold as "40 GB" has 37
BLOCKS="${SPECTRANOX_SYS_BLOCK:-/sys/block}"
best=0
for d in "$BLOCKS"/*; do
	[ -r "$d/size" ] || continue
	case "${d##*/}" in loop*|ram*|zram*|sr*|fd*|dm-*|md*|nbd*) continue ;; esac
	[ "$(cat "$d/removable" 2>/dev/null)" = 1 ] && continue      # the stick it was started from
	[ "$(cat "$d/ro" 2>/dev/null)" = 1 ] && continue
	sectors="$(cat "$d/size" 2>/dev/null)"
	case "$sectors" in ''|*[!0-9]*) continue ;; esac
	gb=$((sectors / 2097152))
	[ "$gb" -gt "$best" ] && best="$gb"
done
if [ -n "${SPECTRANOX_DISK_CHECK_PRINT:-}" ]; then echo "$best"; fi
[ "$best" -gt 0 ] || exit 0                  # no disk at all: the disk step says that itself
[ "$best" -lt "$NEED_GB" ] || exit 0
[ -z "${SPECTRANOX_DISK_CHECK_PRINT:-}" ] || { echo small; exit 0; }
. /usr/share/debconf/confmodule || exit 0
db_subst spectranox/disk-too-small HAVE "$best" || exit 0
db_fset spectranox/disk-too-small seen false || true
db_input critical spectranox/disk-too-small || exit 0
db_go || true
exit 0
