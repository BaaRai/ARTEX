#!/usr/bin/env bash
set -uo pipefail

# =============================================================================
# test-protocol-netns.sh [ISO]
# -----------------------------------------------------------------------------
# Runs the real `protocol` command (lockdown, doomsday, recovery, the boot and
# device-rule commands) from the real OS image, for real, without being able to
# cut anything that matters:
#
#   * the image is opened as an overlay of the ISO's squashfs (the ISO is only
#     read; everything written lands in a scratch folder that is deleted)
#   * the command runs in its own network namespace. Its only way out is a
#     virtual cable to a second namespace that plays "the network". The firewall
#     (nft), the links (ip) and the image's driver folders in /lib/modules are
#     the real thing.
#   * the few commands that would reach OUTSIDE the namespace are replaced by
#     stand-ins that only write down what they were asked to do: systemctl (with
#     a small memory of what "runs"), rfkill, nmcli, modprobe -r, rmmod, udevadm,
#     update-initramfs. Nothing is loaded into or removed from the running kernel.
#
# What it shows: the other side is reachable, then it is not, then it is again;
# the driver files are deleted and come back byte for byte; a run that is killed
# half way is finished or recovered. What it cannot show: a real start-up
# (systemd ordering, udev, NetworkManager, radios) — that needs a real boot.
#
# Run inside the privileged kali-builder container:
#   docker exec spectranox-kali-builder bash /workspace/live-build/scripts/test-protocol-netns.sh
# It keeps to itself: its own folder (/lb-work/proto-test) and its own two
# namespaces (spxp-a, spxp-b). It refuses to start while an ISO job is running.
# =============================================================================

ISO="${1:-/build/output/spectranox-1.0-amd64.iso}"
BASE="/lb-work/proto-test"
ROOT="$BASE/root"
NSA="spxp-a"
NSB="spxp-b"
SCRIPTS="/workspace/live-build/scripts"
LISTENER=""

iso_job_running() {
  local comm
  for comm in /proc/[0-9]*/comm; do
    case "$(cat "$comm" 2>/dev/null)" in
      mksquashfs|unsquashfs|xorriso)
        readlink "${comm%/comm}/exe" >/dev/null 2>&1 && return 0 ;;   # a finished one has no exe
    esac
  done
  return 1
}

cleanup() {
  [ -n "$LISTENER" ] && kill "$LISTENER" 2>/dev/null
  # Every process whose root is this overlay belongs to this test.
  local proc
  for proc in /proc/[0-9]*; do
    [ "$(readlink "$proc/root" 2>/dev/null)" = "$ROOT" ] && kill -9 "${proc#/proc/}" 2>/dev/null
  done
  ip netns del "$NSA" 2>/dev/null
  ip netns del "$NSB" 2>/dev/null
  ip link del spxa0 2>/dev/null          # only there if the run stopped before the cable was moved
  local m
  for m in "$ROOT" "$BASE/sq" "$BASE/iso"; do
    mountpoint -q "$m" && { umount "$m" 2>/dev/null || umount -l "$m" 2>/dev/null; }
  done
  mountpoint -q "$BASE/sq" && fusermount -u "$BASE/sq" 2>/dev/null
  if ! mountpoint -q "$ROOT" && ! mountpoint -q "$BASE/sq" && ! mountpoint -q "$BASE/iso"; then
    rm -rf "$BASE"
  else
    echo "WARNING: something under $BASE is still mounted; it was left in place" >&2
  fi
  fstrim /lb-work 2>/dev/null || true
}
trap cleanup EXIT

[ -f "$ISO" ] || { echo "ERROR: ISO not found: $ISO" >&2; exit 2; }
if iso_job_running; then echo "ERROR: an ISO job is running; not opening the image" >&2; exit 2; fi
if [ -e "$BASE" ]; then echo "ERROR: $BASE exists already (another run?); not touching it" >&2; trap - EXIT; exit 2; fi
if ip netns list 2>/dev/null | grep -qE "^($NSA|$NSB)\b"; then
  echo "ERROR: the namespaces $NSA / $NSB exist already (another run?)" >&2; trap - EXIT; exit 2
fi
free_kb="$(df -k --output=avail /build 2>/dev/null | tail -1 | tr -d ' ')"
if [ -n "$free_kb" ] && [ "$free_kb" -lt 6000000 ]; then
  echo "ERROR: less than 6 GB free on the build drive; not starting" >&2; trap - EXIT; exit 2
fi

echo "== opening the image (read only) with a scratch layer on top"
mkdir -p "$BASE"/{iso,sq,up,wk,root}
mount -o loop,ro "$ISO" "$BASE/iso" || exit 2
if command -v squashfuse >/dev/null; then squashfuse "$BASE/iso/live/filesystem.squashfs" "$BASE/sq" || exit 2
else mount -t squashfs -o loop,ro "$BASE/iso/live/filesystem.squashfs" "$BASE/sq" || exit 2; fi
mount -t overlay overlay -o "lowerdir=$BASE/sq,upperdir=$BASE/up,workdir=$BASE/wk" "$ROOT" || exit 2

echo "== installing the current protocol command into it"
bash <(sed 's/\r$//' "$SCRIPTS/apply-doomsday.sh") "$ROOT" /workspace/llm /workspace/live-build | sed 's/^/   /'
sed 's/\r$//' "$SCRIPTS/test-protocol-netns.py" > "$ROOT/tmp/test-protocol-netns.py"
mkdir -p "$ROOT/var/lib/spectranox/guard" "$ROOT/opt/spx-stubs"
echo '{"activated": true, "test": true}' > "$ROOT/var/lib/spectranox/guard/license.json"

# --- stand-ins for the commands that would act outside the namespace --------- #
for name in rfkill nmcli modprobe rmmod udevadm update-initramfs modinfo \
            iptables ip6tables iptables-save ip6tables-save iptables-restore ip6tables-restore; do
  cat > "$ROOT/opt/spx-stubs/$name" <<'STUB'
#!/bin/sh
echo "$(basename "$0") $*" >> /tmp/spx-stub.log
exit 0
STUB
done
cat > "$ROOT/opt/spx-stubs/systemctl" <<'STUB'
#!/bin/bash
# A stand-in with a small memory: /tmp/spx-active lists what "runs".
verb="${1:-}"; unit=""; for a in "$@"; do unit="$a"; done
[ "$verb" = "is-active" ] || echo "systemctl $*" >> /tmp/spx-stub.log
case "$verb" in
  is-active) grep -qxF "$unit" /tmp/spx-active 2>/dev/null && exit 0; exit 3 ;;
  stop)
    case "$unit" in connman.service|dnsmasq.service|sshd.service) echo "Unit $unit not loaded." >&2; exit 5 ;; esac
    if [ -f /tmp/spx-active ]; then grep -vxF "$unit" /tmp/spx-active > /tmp/spx-active.new; mv /tmp/spx-active.new /tmp/spx-active; fi
    exit 0 ;;
  start) grep -qxF "$unit" /tmp/spx-active 2>/dev/null || echo "$unit" >> /tmp/spx-active; exit 0 ;;
  daemon-reload)
    # The test's way of stopping a run in the middle: hang here until killed.
    if [ -f /tmp/spx-hang ]; then touch /tmp/spx-hanging; exec -a spx-hang-sleep sleep 300; fi
    exit 0 ;;
  mask) echo "Failed to mask unit: File already exists" >&2; exit 1 ;;
  *) exit 0 ;;
esac
STUB
chmod 0755 "$ROOT"/opt/spx-stubs/*

echo "== two network namespaces joined by one virtual cable"
ip netns add "$NSA" || exit 2
ip netns add "$NSB" || exit 2
ip link add spxa0 type veth peer name spxb0 || exit 2
ip link set spxa0 netns "$NSA" && ip link set spxb0 netns "$NSB" || exit 2
ip -n "$NSA" link set lo up; ip -n "$NSA" addr add 10.99.0.1/24 dev spxa0; ip -n "$NSA" link set spxa0 up
ip -n "$NSB" link set lo up; ip -n "$NSB" addr add 10.99.0.2/24 dev spxb0; ip -n "$NSB" link set spxb0 up
ip netns exec "$NSB" python3 -m http.server 8099 --bind 10.99.0.2 >/dev/null 2>&1 &
LISTENER=$!
sleep 1

echo "== running the checks inside the first namespace, in the image's own root"
ip netns exec "$NSA" bash -c "
  mount -t proc proc '$ROOT/proc' &&
  mount -t sysfs sysfs '$ROOT/sys' &&
  mount -t tmpfs tmpfs '$ROOT/run' &&
  mount --bind /dev '$ROOT/dev' &&
  exec env -i PATH=/opt/spx-stubs:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
       HOME=/root LANG=C.UTF-8 chroot '$ROOT' /usr/bin/python3 /tmp/test-protocol-netns.py"
rc=$?
echo "== result: $([ "$rc" = 0 ] && echo PASSED || echo "FAILED (exit $rc)")"
exit "$rc"
