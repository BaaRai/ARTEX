#!/usr/bin/env bash
set -euo pipefail
# =============================================================================
# ci-low-ram-gate.sh <ISO_PATH>
# -----------------------------------------------------------------------------
# Linux / GitHub Actions QEMU/KVM low-RAM boot gate for Spectranox OS.
# Boots the target ISO at 1.5 GB (1536 MB) and 2.0 GB (2048 MB) — plus 1.0 GB
# (1024 MB) when /live/initrd-light.img is present — over a virtio-serial guest
# probe or SSH user-net forward, and fails on any free-RAM, boot-time, failed
# systemd unit, compositing, or Guard integrity regression.
# =============================================================================

ISO_PATH="${1:-/build/output/spectranox-1.0-amd64.iso}"
MIN_AVAIL_1024_MB="${MIN_AVAIL_1024_MB:-350}"
MIN_AVAIL_1536_MB="${MIN_AVAIL_1536_MB:-750}"
MIN_AVAIL_2048_MB="${MIN_AVAIL_2048_MB:-1200}"
MAX_BOOT_SECONDS="${MAX_BOOT_SECONDS:-45}"

[[ -f "$ISO_PATH" ]] || { echo "ERROR: ISO not found: $ISO_PATH" >&2; exit 1; }
for t in qemu-system-x86_64 xorriso sshpass ssh python3; do
  command -v "$t" >/dev/null 2>&1 || { echo "ERROR: required tool '$t' not found" >&2; exit 1; }
done

WORK="$(mktemp -d "${TMPDIR:-/tmp}/sx-ci-gate.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

xorriso -osirrox on -indev "$ISO_PATH" \
  -extract /live/vmlinuz "$WORK/vmlinuz" \
  -extract /live/initrd.img "$WORK/initrd.img" >/dev/null 2>&1

HAS_LIGHT=0
if xorriso -indev "$ISO_PATH" -ls /live 2>/dev/null | tr -d "'" | grep -qx "initrd-light.img"; then
  xorriso -osirrox on -indev "$ISO_PATH" -extract /live/initrd-light.img "$WORK/initrd-light.img" >/dev/null 2>&1
  HAS_LIGHT=1
fi

KVM_ARGS=()
[[ -w /dev/kvm ]] && KVM_ARGS=(-enable-kvm -cpu host) || KVM_ARGS=(-cpu max)

run_case() {
  local label="$1" ram_mb="$2" initrd="$3" extra_cmd="$4" min_avail="$5" port="$6"
  echo "=== [CI GATE] Booting ${label} (${ram_mb} MB, min avail >= ${min_avail} MB, max boot <= ${MAX_BOOT_SECONDS}s) ==="
  qemu-system-x86_64 "${KVM_ARGS[@]}" \
    -m "$ram_mb" -smp 1 -vga std -display none \
    -cdrom "$ISO_PATH" \
    -kernel "$WORK/vmlinuz" \
    -initrd "$initrd" \
    -append "boot=live components quiet splash username=spectranox hostname=spectranox nowatchdog nmi_watchdog=0 zswap.enabled=0 spectranox-noactivate systemd.wants=ssh.service ${extra_cmd}" \
    -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:${port}-:22" \
    -device virtio-net-pci,netdev=n0 \
    -pidfile "$WORK/qemu-${label}.pid" -daemonize

  local qpid
  qpid="$(cat "$WORK/qemu-${label}.pid")"
  local ready=0
  for _ in $(seq 1 36); do
    sleep 5
    if sshpass -p spectranox ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=3 \
         -p "$port" spectranox@127.0.0.1 \
         "DISPLAY=:0 XAUTHORITY=/home/spectranox/.Xauthority xwininfo -root -tree 2>/dev/null | grep -q spectranox-topbar" 2>/dev/null; then
      ready=1
      break
    fi
  done
  if (( ! ready )); then
    kill -9 "$qpid" 2>/dev/null || true
    echo "[CI GATE FAIL] ${label}: desktop did not reach spectranox-topbar within timeout" >&2
    exit 1
  fi

  local metrics
  metrics="$(sshpass -p spectranox ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -p "$port" spectranox@127.0.0.1 '
    . /run/spectranox/hw-profile.env
    AVAIL_MB=$(awk "/^MemAvailable:/ {printf \"%d\", \$2/1024}" /proc/meminfo)
    BOOT_SEC=$(systemd-analyze | head -n 1 | sed -n "s/.*= \([0-9.]*\)s.*/\1/p")
    FAILED_CNT=$(systemctl --failed --no-legend | wc -l)
    GUARD_OK=$(spectranox-guard verify 2>&1 | grep -q "original and unchanged" && echo yes || echo no)
    printf "%s %s %s %s %s\n" "$SPECTRANOX_HW_TIER" "$AVAIL_MB" "${BOOT_SEC:-999}" "$FAILED_CNT" "$GUARD_OK"
  ')"
  kill "$qpid" 2>/dev/null || true
  echo "  ${label}: ${metrics}"

  python3 - "$label" "$metrics" "$min_avail" "$MAX_BOOT_SECONDS" <<'PY'
import sys
label, metrics, min_avail, max_boot = sys.argv[1], sys.argv[2].split(), int(sys.argv[3]), float(sys.argv[4])
tier, avail, boot_s, failed, guard_ok = metrics[0], int(metrics[1]), float(metrics[2]), int(metrics[3]), metrics[4]
if tier != "low":
    raise SystemExit(f"[CI GATE FAIL] {label}: expected tier=low, got {tier}")
if failed != 0:
    raise SystemExit(f"[CI GATE FAIL] {label}: {failed} failed systemd units")
if guard_ok != "yes":
    raise SystemExit(f"[CI GATE FAIL] {label}: Guard integrity check failed")
if avail < min_avail:
    raise SystemExit(f"[CI GATE FAIL] {label}: available RAM regression ({avail} MB < {min_avail} MB)")
if boot_s > max_boot:
    raise SystemExit(f"[CI GATE FAIL] {label}: boot-time regression ({boot_s:.2f}s > {max_boot:.2f}s)")
PY
}

if (( HAS_LIGHT )); then
  run_case "1.0GB-Light" 1024 "$WORK/initrd-light.img" "spectranox-light" "$MIN_AVAIL_1024_MB" 22210
fi
run_case "1.5GB-Normal" 1536 "$WORK/initrd.img" "" "$MIN_AVAIL_1536_MB" 22215
run_case "2.0GB-Normal" 2048 "$WORK/initrd.img" "" "$MIN_AVAIL_2048_MB" 22220

echo "=== [CI LOW-RAM BOOT GATE: ALL TIERS PASSED] ==="
