#!/usr/bin/env bash
# =============================================================================
# launch-spectranox.sh — Universal Linux & macOS launcher for Spectranox OS 1.0
# Supports: QEMU/KVM (Linux), QEMU/HVF (macOS), VirtualBox (Linux/macOS),
#           VMware Workstation/Fusion, and low-end (2 GB / 1 CPU) to high-end presets.
#
# Usage:
#   ./launch-spectranox.sh --iso /path/to/spectranox-1.0-amd64.iso [--profile low-end|standard|high]
#                          [--hypervisor auto|qemu|virtualbox|vmware] [--firmware bios|efi]
#                          [--ram MB] [--cpus N] [--vram MB] [--name VM_NAME] [--headless] [--dry-run]
# =============================================================================
set -euo pipefail

ISO=""
HYPERVISOR="auto"
PROFILE="standard"
FIRMWARE="bios"
VM_NAME="Spectranox-Security-OS"
RAM_MB=0
CPUS=0
VRAM_MB=0
HEADLESS=0
DRY_RUN=0

usage() {
  cat <<'EOF'
Usage: launch-spectranox.sh --iso PATH [options]
  --iso PATH             Path to Spectranox Security OS ISO (required)
  --profile MODE         low-end (2GB/1CPU) | standard (4GB/2CPU) | high (8GB/4CPU)
  --hypervisor NAME      auto | qemu | virtualbox | vmware
  --firmware MODE        bios | efi
  --ram MB               Override RAM in MiB
  --cpus N               Override vCPU count
  --vram MB              Override video memory in MiB
  --name NAME            VM name (VirtualBox/VMware)
  --headless             Run without GUI window
  --dry-run              Print commands without starting VM
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --iso) ISO="${2:-}"; shift 2 ;;
    --profile) PROFILE="${2:-standard}"; shift 2 ;;
    --hypervisor) HYPERVISOR="${2:-auto}"; shift 2 ;;
    --firmware) FIRMWARE="${2:-bios}"; shift 2 ;;
    --ram) RAM_MB="${2:-0}"; shift 2 ;;
    --cpus) CPUS="${2:-0}"; shift 2 ;;
    --vram) VRAM_MB="${2:-0}"; shift 2 ;;
    --name) VM_NAME="${2:-Spectranox-Security-OS}"; shift 2 ;;
    --headless) HEADLESS=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

[[ -n "$ISO" && -f "$ISO" ]] || { echo "ERROR: --iso file not found: $ISO" >&2; exit 1; }
ISO="$(cd "$(dirname "$ISO")" && pwd)/$(basename "$ISO")"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ -r "${SCRIPT_DIR}/live-build/scripts/hw-thresholds.env" ]]; then
  # shellcheck disable=SC1091
  source <(sed 's/\r$//' "${SCRIPT_DIR}/live-build/scripts/hw-thresholds.env")
fi

case "$PROFILE" in
  low-end)
    (( RAM_MB > 0 ))  || RAM_MB=2048
    (( CPUS > 0 ))    || CPUS=1
    (( VRAM_MB > 0 )) || VRAM_MB=32
    ;;
  standard)
    (( RAM_MB > 0 ))  || RAM_MB=4096
    (( CPUS > 0 ))    || CPUS=2
    (( VRAM_MB > 0 )) || VRAM_MB=64
    ;;
  high)
    (( RAM_MB > 0 ))  || RAM_MB=8192
    (( CPUS > 0 ))    || CPUS=4
    (( VRAM_MB > 0 )) || VRAM_MB=128
    ;;
  *) echo "ERROR: invalid --profile '$PROFILE' (use low-end, standard, or high)" >&2; exit 2 ;;
esac

HOST_OS="$(uname -s)"
if [[ "$HYPERVISOR" == "auto" ]]; then
  if command -v qemu-system-x86_64 >/dev/null 2>&1; then
    HYPERVISOR="qemu"
  elif command -v VBoxManage >/dev/null 2>&1; then
    HYPERVISOR="virtualbox"
  elif command -v vmrun >/dev/null 2>&1; then
    HYPERVISOR="vmware"
  else
    echo "ERROR: No supported hypervisor found (install qemu-system-x86_64, VirtualBox, or VMware)." >&2
    exit 1
  fi
fi

echo "[spectranox] Host OS    : ${HOST_OS} ($(uname -m))"
echo "[spectranox] Hypervisor : ${HYPERVISOR}"
echo "[spectranox] Profile    : ${PROFILE} (${RAM_MB} MB RAM, ${CPUS} vCPU, ${VRAM_MB} MB VRAM, firmware=${FIRMWARE})"
echo "[spectranox] ISO        : ${ISO}"

if [[ "$HYPERVISOR" == "qemu" ]]; then
  command -v qemu-system-x86_64 >/dev/null 2>&1 || { echo "ERROR: qemu-system-x86_64 not installed" >&2; exit 1; }
  ACCEL_ARGS=()
  if [[ "$HOST_OS" == "Linux" && -r /dev/kvm && -w /dev/kvm ]]; then
    ACCEL_ARGS=(-enable-kvm -cpu host)
  elif [[ "$HOST_OS" == "Darwin" && "$(uname -m)" == "x86_64" ]]; then
    ACCEL_ARGS=(-accel hvf -cpu host)
  else
    ACCEL_ARGS=(-accel tcg,thread=multi -cpu max)
  fi

  OVMF_ARGS=()
  if [[ "$FIRMWARE" == "efi" ]]; then
    for cand in /usr/share/OVMF/OVMF_CODE_4M.fd /usr/share/OVMF/OVMF_CODE.fd \
                /usr/share/edk2/x64/OVMF_CODE.4m.fd /usr/share/qemu/OVMF.fd \
                /opt/homebrew/share/qemu/edk2-x86_64-code.fd /usr/local/share/qemu/edk2-x86_64-code.fd; do
      if [[ -r "$cand" ]]; then
        OVMF_ARGS=(-drive "if=pflash,format=raw,readonly=on,file=${cand}")
        break
      fi
    done
    if [[ ${#OVMF_ARGS[@]} -eq 0 ]]; then
      echo "WARNING: UEFI firmware (OVMF) not found; falling back to BIOS." >&2
    fi
  fi

  DISP_ARGS=(-display default)
  if (( HEADLESS == 1 )); then
    DISP_ARGS=(-display none -vnc 127.0.0.1:0)
  fi

  CMD=(
    qemu-system-x86_64
    -name "$VM_NAME"
    -machine q35
    "${ACCEL_ARGS[@]}"
    -m "$RAM_MB"
    -smp "$CPUS"
    -vga virtio
    -device virtio-rng-pci
    -device usb-ehci
    -device usb-tablet
    -netdev user,id=net0
    -device virtio-net-pci,netdev=net0
    -cdrom "$ISO"
    -boot d
    "${OVMF_ARGS[@]}"
    "${DISP_ARGS[@]}"
  )
  if (( DRY_RUN == 1 )); then
    printf 'DRY-RUN:'; printf ' %q' "${CMD[@]}"; echo
    exit 0
  fi
  exec "${CMD[@]}"
fi

if [[ "$HYPERVISOR" == "virtualbox" ]]; then
  command -v VBoxManage >/dev/null 2>&1 || { echo "ERROR: VBoxManage not installed" >&2; exit 1; }
  if (( DRY_RUN == 1 )); then
    echo "DRY-RUN: VBoxManage createvm --name $VM_NAME --ostype Debian_64 --register"
    echo "DRY-RUN: VBoxManage modifyvm $VM_NAME --memory $RAM_MB --cpus $CPUS --vram $VRAM_MB --graphicscontroller vmsvga --accelerate3d off --firmware $FIRMWARE"
    echo "DRY-RUN: VBoxManage storageattach $VM_NAME --storagectl SATA --port 0 --device 0 --type dvddrive --medium $ISO"
    exit 0
  fi
  if ! VBoxManage list vms 2>/dev/null | grep -Fq "\"${VM_NAME}\""; then
    VBoxManage createvm --name "$VM_NAME" --ostype Debian_64 --register
    VBoxManage modifyvm "$VM_NAME" \
      --memory "$RAM_MB" --cpus "$CPUS" --vram "$VRAM_MB" \
      --graphicscontroller vmsvga --accelerate3d off \
      --firmware "$FIRMWARE" --ioapic on --pae on --hpet on --rtcuseutc on \
      --nic1 nat --nictype1 82540EM \
      --audio-enabled on --audio-controller hda \
      --clipboard-mode bidirectional --draganddrop bidirectional \
      --usb-xhci on --mouse usbtablet --boot1 dvd --boot2 disk
    VBoxManage storagectl "$VM_NAME" --name SATA --add sata --controller IntelAhci --portcount 2 --bootable on
  else
    VBoxManage modifyvm "$VM_NAME" --memory "$RAM_MB" --cpus "$CPUS" --vram "$VRAM_MB" --firmware "$FIRMWARE" --accelerate3d off
  fi
  VBoxManage storageattach "$VM_NAME" --storagectl SATA --port 0 --device 0 --type dvddrive --medium "$ISO"
  START_TYPE="gui"
  (( HEADLESS == 1 )) && START_TYPE="headless"
  exec VBoxManage startvm "$VM_NAME" --type "$START_TYPE"
fi

if [[ "$HYPERVISOR" == "vmware" ]]; then
  VM_DIR="${HOME}/Virtual Machines/${VM_NAME}"
  VMX="${VM_DIR}/${VM_NAME}.vmx"
  if (( DRY_RUN == 1 )); then
    echo "DRY-RUN: write VMware profile to ${VMX} (memsize=${RAM_MB}, numvcpus=${CPUS}, firmware=${FIRMWARE})"
    exit 0
  fi
  mkdir -p "$VM_DIR"
  cat > "$VMX" <<EOF
.encoding = "UTF-8"
config.version = "8"
virtualHW.version = "19"
displayName = "${VM_NAME}"
guestOS = "debian12-64"
memsize = "${RAM_MB}"
numvcpus = "${CPUS}"
firmware = "${FIRMWARE}"
svga.present = "TRUE"
svga.vramSize = "$((VRAM_MB * 1048576))"
mks.enable3d = "FALSE"
sata0.present = "TRUE"
sata0:0.present = "TRUE"
sata0:0.deviceType = "cdrom-image"
sata0:0.fileName = "${ISO}"
ethernet0.present = "TRUE"
ethernet0.connectionType = "nat"
ethernet0.virtualDev = "e1000"
sound.present = "TRUE"
sound.virtualDev = "hdaudio"
usb_xhci.present = "TRUE"
EOF
  echo "[spectranox] Created VMware profile: ${VMX}"
  if command -v vmrun >/dev/null 2>&1; then
    MODE="gui"
    (( HEADLESS == 1 )) && MODE="nogui"
    exec vmrun start "$VMX" "$MODE"
  fi
  echo "[spectranox] Open ${VMX} in VMware Workstation or VMware Fusion."
  exit 0
fi

echo "ERROR: unsupported hypervisor '${HYPERVISOR}'" >&2
exit 2
