#!/usr/bin/env bash
set -euo pipefail

ISO_PATH="${1:-/build/output/spectranox-1.0-amd64.iso}"      # another ISO may be named, e.g. the .previous one
TMP_VERIFY="${SPECTRANOX_VERIFY_TMP:-/lb-work/iso-verify}"
SCRIPTS="${SCRIPTS:-/workspace/live-build/scripts}"
# image-checks.sh: reading an initramfs and the check of section 8 are shared with
# patch-iso-packages.sh and build-iso.sh; the reports of sections 6 and 7 are kept there
# so that the tests can run them on files.
# shellcheck source=image-checks.sh
source <(sed 's/\r$//' "${SCRIPTS}/image-checks.sh")
rm -rf "$TMP_VERIFY"
mkdir -p "$TMP_VERIFY"

echo "=== 1. ISO File, Size & Checksums ==="
ls -lh "$ISO_PATH"
ls -lh "${ISO_PATH}.sha256" "${ISO_PATH}.sha512" 2>/dev/null || echo "  (no .sha256 / .sha512 beside this ISO)"
file "$ISO_PATH"
cat "${ISO_PATH}.sha256" 2>/dev/null || true

echo ""
echo "=== 2. ISO9660 Volume & Hybrid Boot Metadata ==="
xorriso -indev "$ISO_PATH" -pvd_info 2>&1 | grep -E 'Volume Id|Publisher Id|Application Id|System Id' || true

echo ""
echo "=== 3. Extracting Bootloader Configs & Checking Credentials / Branding ==="
xorriso -osirrox on -indev "$ISO_PATH" \
  -extract /boot/grub/grub.cfg "$TMP_VERIFY/grub.cfg" \
  -extract /boot/grub/theme/theme.txt "$TMP_VERIFY/theme.txt" \
  -extract /isolinux/live.cfg "$TMP_VERIFY/live.cfg" \
  -extract /isolinux/menu.cfg "$TMP_VERIFY/menu.cfg" \
  -extract /live/initrd.img "$TMP_VERIFY/initrd.img" \
  -extract /live/filesystem.squashfs "$TMP_VERIFY/filesystem.squashfs" >/dev/null 2>&1

echo "--- isolinux/menu.cfg title ---"
grep -i 'menu title' "$TMP_VERIFY/menu.cfg" || true
echo "--- boot/grub/theme/theme.txt branding ---"
grep -iE 'desktop-color|text = ' "$TMP_VERIFY/theme.txt" | head -n 10 || true
echo "--- initrd.img Plymouth Boot Sequence Verification ---"
ls -lh "$TMP_VERIFY/initrd.img"
INITRD_LIST="$TMP_VERIFY/initrd-files.txt"
# Every archive of the initramfs is listed (the kernel modules are not in the last one).
list_initramfs "$TMP_VERIFY/initrd.img" "$INITRD_LIST"
if [[ -s "$INITRD_LIST" ]]; then
  echo "  Total files in initrd.img                     : $(wc -l < "$INITRD_LIST")"
  echo "  Spectranox Plymouth theme files in initrd.img : $(grep -c 'plymouth/themes/spectranox/' "$INITRD_LIST" || true)"
  echo "  Loading animation pieces (*.png) in initrd.img: $(grep -c -E 'plymouth/themes/spectranox/[^/]+\.png$' "$INITRD_LIST" || true)"
  OLD_FRAMES_LEFT="$(grep -c 'plymouth/themes/spectranox/frames/boot-' "$INITRD_LIST" || true)"
  if (( OLD_FRAMES_LEFT > 0 )); then
    echo "  [FAULT] ${OLD_FRAMES_LEFT} pictures of the earlier 360-picture animation are still in initrd.img (38 MB)"
  else
    echo "  [OK] none of the earlier animation's 360 pictures are in initrd.img"
  fi
  echo "  Plymouth script.so in initrd.img              : $(grep -c 'plymouth/script.so' "$INITRD_LIST" || true)"
  echo "  Legacy Kali Plymouth files in initrd.img      : $(grep -ci 'plymouth/themes/kali' "$INITRD_LIST" || true)"
  echo "  Old progress overlay files in initrd.img      : $(grep -c 'plymouth/themes/spectranox/progress/' "$INITRD_LIST" || true)"
  CRYPT_BIN="$(grep -c -E '(^|/)s?bin/cryptsetup$' "$INITRD_LIST" || true)"
  CRYPT_MOD="$(grep -c -E '/dm-crypt\.ko' "$INITRD_LIST" || true)"
  echo "  cryptsetup program in initrd.img              : ${CRYPT_BIN}"
  echo "  dm-crypt kernel module in initrd.img          : ${CRYPT_MOD}"
fi

echo "--- isolinux/live.cfg ---"
cat "$TMP_VERIFY/live.cfg"
echo "--- boot/grub/grub.cfg (Spectranox / username lines) ---"
grep -n -E 'menuentry|Spectranox|username=|hostname=|Kali' "$TMP_VERIFY/grub.cfg" | head -n 40 || true

# The boot menu is inherited from Kali and offers "Live with USB Encrypted persistence".
# live-boot opens that volume inside the initramfs, so the entry works only when
# initrd.img holds cryptsetup (packages cryptsetup + cryptsetup-initramfs in the image).
echo "--- Encrypted persistence: boot menu entry against initrd.img ---"
if grep -q 'persistence-encryption=luks' "$TMP_VERIFY/grub.cfg" "$TMP_VERIFY/live.cfg" 2>/dev/null; then
  if [[ "${CRYPT_BIN:-0}" -ge 1 ]]; then
    echo "  [OK]    the menu offers encrypted persistence and initrd.img holds cryptsetup"
    if [[ "${CRYPT_MOD:-0}" -lt 1 ]]; then
      echo "  [NOTE]  no dm-crypt module in initrd.img: correct only if this kernel has dm-crypt built in"
    fi
  else
    echo "  [FAULT] the menu offers encrypted persistence but initrd.img has no cryptsetup:"
    echo "          the entry cannot open its volume. The image needs cryptsetup and cryptsetup-initramfs"
    echo "          (live-build/package-lists/spectranox-*.list.chroot)."
  fi
else
  echo "  the boot menu has no encrypted persistence entry"
fi

echo ""
echo "=== 4. Inspecting SquashFS Root Filesystem Contents ==="
unsquashfs -d "$TMP_VERIFY/squash" "$TMP_VERIFY/filesystem.squashfs" \
  etc/os-release \
  etc/hostname \
  etc/motd \
  etc/live/config.conf.d \
  usr/lib/live/config/0031-kali-user-setup \
  usr/lib/live/config/9990-spectranox-password \
  etc/spectranox/os-config.env \
  etc/lightdm/lightdm-gtk-greeter.conf \
  etc/skel/Desktop \
  etc/systemd/system/ollama.service \
  usr/share/backgrounds/spectranox/spectranox-wallpaper.jpg \
  usr/share/backgrounds/spectranox/spectranox-wallpaper.png >/dev/null 2>&1 || true

echo "--- /etc/os-release ---"
cat "$TMP_VERIFY/squash/etc/os-release"
echo "--- /etc/hostname ---"
cat "$TMP_VERIFY/squash/etc/hostname"
echo "--- /etc/live/config.conf.d/* ---"
head -n 30 "$TMP_VERIFY/squash/etc/live/config.conf.d"/*
echo "--- /usr/lib/live/config/0031-kali-user-setup ---"
cat "$TMP_VERIFY/squash/usr/lib/live/config/0031-kali-user-setup"
echo "--- /usr/lib/live/config/9990-spectranox-password ---"
cat "$TMP_VERIFY/squash/usr/lib/live/config/9990-spectranox-password"
echo "--- /etc/skel/Desktop ---"
ls -la "$TMP_VERIFY/squash/etc/skel/Desktop"
echo "--- Custom wallpaper ---"
# JPEG since rule 5 of apply-image-rules.sh; an older image has it as PNG
ls -lh "$TMP_VERIFY/squash/usr/share/backgrounds/spectranox/"spectranox-wallpaper.* 2>/dev/null || echo "  [FAULT] the default wallpaper is not in the image"
echo "--- Ollama systemd service ---"
head -n 15 "$TMP_VERIFY/squash/etc/systemd/system/ollama.service" || echo "(ollama.service missing)"

echo ""
echo "=== 5. Checking Key Binaries Inside SquashFS (Ollama, DeepSeek, Parrot Tools) ==="
SQUASH_LIST="$TMP_VERIFY/squash-files.txt"
unsquashfs -l "$TMP_VERIFY/filesystem.squashfs" > "$SQUASH_LIST"
echo "Total files in squashfs: $(wc -l < "$SQUASH_LIST")"

for path in \
  usr/local/bin/ollama \
  usr/local/bin/deepseek-ctl \
  usr/local/bin/spectranox-ai \
  etc/spectranox/guard-public.pem \
  etc/spectranox/integrity-manifest.json \
  etc/spectranox/integrity-manifest.json.sig \
  usr/bin/anonsurf \
  usr/bin/anonsurf-gui \
  usr/bin/dnstool \
  usr/bin/zuluCrypt-cli \
  usr/bin/zuluCrypt-gui \
  usr/bin/zuluMount-gui \
  usr/bin/encryptpad \
  usr/bin/encryptcli \
  usr/bin/hcidump \
  usr/bin/s3backer \
  usr/bin/rtlsdr-scanner \
  usr/bin/rocket \
  usr/bin/logseq \
  usr/bin/codium \
  usr/bin/zed \
  usr/bin/afl-fuzz \
  usr/bin/readpe \
  usr/bin/apktool \
  usr/bin/tor \
  usr/bin/nyx \
  usr/bin/onionshare \
  usr/bin/mat2 \
  usr/bin/gocryptfs \
  usr/bin/cryfs \
  usr/bin/aws \
  usr/bin/rclone \
  usr/bin/candump \
  usr/bin/yara \
  usr/bin/rizin \
  usr/bin/cutter \
  usr/bin/ghidra \
  usr/bin/zaproxy \
  usr/bin/caido \
  usr/sbin/lynis \
  usr/bin/nuclei \
  usr/bin/bettercap \
  usr/bin/trufflehog \
  usr/bin/syft \
  usr/bin/chisel \
  usr/bin/gdb \
  usr/bin/nmap \
  usr/bin/wireshark \
  usr/bin/binwalk \
  usr/bin/ffuf \
  usr/bin/gobuster \
  usr/bin/nikto \
  usr/bin/sqlmap \
  usr/bin/hydra \
  usr/bin/hashcat \
  usr/bin/mitmproxy \
  usr/bin/sslscan \
  usr/bin/theHarvester \
  usr/local/bin/crtsh \
  usr/local/bin/dorks \
  usr/local/bin/wappalyzer \
  usr/local/bin/postman \
  usr/local/bin/mobsf \
  usr/bin/subfinder \
  usr/bin/katana \
  usr/bin/dnsx \
  usr/bin/naabu \
  usr/bin/dalfox \
  usr/bin/xsstrike \
  usr/bin/gitleaks \
  usr/local/bin/waybackurls \
  usr/local/bin/gf \
  usr/local/bin/interactsh-client \
  usr/local/bin/jwt_tool \
  usr/bin/startxfce4 \
  usr/sbin/lightdm
do
  if grep -qx "squashfs-root/$path" "$SQUASH_LIST"; then
    printf "  [IN ISO]  /%s\n" "$path"
  else
    printf "  [MISSING] /%s\n" "$path"
  fi
done

echo "--- Spectranox's own programs, each by its path (image-checks.sh: product_files) ---"
# The home screen and its launchers, the AI command and its libraries, the cover switch, the
# extra tool collection's engine and list, the protocol command and its units, the guard, the
# updates, and the control layer (scope, Settings, the conversation page, the remote link,
# the plans). An image made with SPECTRANOX_GUARD=false lacks the guard's part of the list.
product_files_report "$SQUASH_LIST"

echo ""
echo "--- the AI's rules: can a user edit them? (image-checks.sh: protected_files) ---"
# Owner changes 22 and 27: the guardrails and the ethics/legal policy install root-owned
# and writable only by root, so an ordinary user cannot change them to get past the limits.
protected_files_report "$TMP_VERIFY/filesystem.squashfs"

echo ""
echo "=== 6. Package List of the ISO Against the Packages Inside the SquashFS ==="
# /live/filesystem.packages is what the ISO says it holds ("dpkg-query -W" at build
# time). A script that installs packages into the image and does not write the list
# again leaves it stale; manage.ps1 patch-packages writes it.
xorriso -osirrox on -indev "$ISO_PATH" \
  -extract /live/filesystem.packages "$TMP_VERIFY/filesystem.packages" >/dev/null 2>&1 || true
unsquashfs -cat "$TMP_VERIFY/filesystem.squashfs" var/lib/dpkg/status > "$TMP_VERIFY/dpkg-status" 2>/dev/null || true
if [[ -s "$TMP_VERIFY/filesystem.packages" && -s "$TMP_VERIFY/dpkg-status" ]]; then
  package_list_report "$TMP_VERIFY/dpkg-status" "$TMP_VERIFY/filesystem.packages"
else
  echo "  the ISO has no /live/filesystem.packages, or the package database could not be read from the squashfs"
fi

echo ""
echo "=== 7. What the Installer on the ISO Would Leave Out of an Installed System ==="
# The installer purges every package named in /live/filesystem.packages-remove
# from a system it has installed, then runs "apt-get autoremove". live-build
# fills the list with what the build's hooks installed: the product's own tools.
xorriso -osirrox on -indev "$ISO_PATH" \
  -extract /live/filesystem.packages-remove "$TMP_VERIFY/filesystem.packages-remove" >/dev/null 2>&1 || true
remove_list_report "$TMP_VERIFY/filesystem.packages-remove" "$TMP_VERIFY/filesystem.packages"
# The "apt-get autoremove" that follows takes out what nothing needs: a package
# left behind by an upgrade is in the live system and not in an installed one.
unneeded_report "$TMP_VERIFY/filesystem.squashfs" "$TMP_VERIFY/unneeded"
# The installer copies the system with tar, which cannot carry a hard link from
# /boot to /usr onto a disk where /boot is a partition of its own.
boot_files_report "$TMP_VERIFY/filesystem.squashfs" "$TMP_VERIFY/boot-files"
# The installer makes the account the person installing names only when the copied system
# has none with a uid from 1000 to 59999; root is locked, so the account is the only way in.
if ACCOUNTS="$(ordinary_accounts_of_image "$TMP_VERIFY/filesystem.squashfs" 2> "$TMP_VERIFY/accounts.err")"; then
  if [[ -n "$ACCOUNTS" ]]; then
    echo "  [FAULT] the image has an ordinary account ($(tr '\n' ' ' <<< "$ACCOUNTS")): an installation would get no account anyone can log in to"
  else
    echo "  [OK]    the image has no ordinary account: the installer makes the one the person installing names"
  fi
else
  echo "  [FAULT] the accounts of the image could not be read:"
  sed 's/^/          /' "$TMP_VERIFY/accounts.err"
fi

echo ""
echo "=== 8. A Live Boot and the Disks of the Machine ==="
# Rule 1 of apply-image-rules.sh: with LVM in the image, a live boot (the forensic
# entry included) may switch on no volume group of the machine, in the initramfs
# or in the running system, and no LVM setting may be in the image that would
# follow an installed system to its disk.
if check_live_disks_of "$TMP_VERIFY/initrd.img" "$TMP_VERIFY/filesystem.squashfs" "$TMP_VERIFY/live-disks" \
     2> "$TMP_VERIFY/live-disks.err"; then
  echo "  [OK]    ${LVM_NOTE}"
else
  echo "  [FAULT] a live boot from this ISO would not leave the disks of the machine alone:"
  sed 's/^/          /' "$TMP_VERIFY/live-disks.err"
fi

echo ""
echo "=== 9. What a User Sees: No Other System's Name ==="
# The owner, 2026-12-23: nothing a user sees names the base system. The ISO's own files
# (debrand_iso.py) and the system inside (debrand_image.py) are looked at as they are on
# the ISO, read-only; hooks 0410 and 0610 of a build and patch-iso-packages.sh made them so.
mkdir -p "$TMP_VERIFY/iso-mnt" "$TMP_VERIFY/sq-mnt"
seen_report() {     # what, findings, status of the check[, the text when all is well]
  if [[ "$3" -ne 0 ]]; then
    echo "  [FAULT] ${1}: the check could not run:"
    sed 's/^/          /' <<< "$2"
  elif [[ -n "$2" ]]; then
    echo "  [FAULT] ${1}: not as they must be ($(grep -c . <<< "$2")):"
    head -n 40 <<< "$2" | sed 's/^/          /'
  else
    echo "  [OK]    ${4:-${1} name no other system}"
  fi
}
if mount -o loop,ro "$ISO_PATH" "$TMP_VERIFY/iso-mnt" 2>/dev/null; then
  # With the image too: the partition a USB stick boots from must be the ISO's efi.img.
  rc=0; SEEN="$(python3 "${SCRIPTS}/debrand_iso.py" --check "$TMP_VERIFY/iso-mnt" "$ISO_PATH" 2>&1)" || rc=$?
  umount "$TMP_VERIFY/iso-mnt"
  seen_report "the ISO's boot menus, kernel files, GRUB (also on the USB boot partition), installer, label and checksum lists" "$SEEN" "$rc" \
    "the ISO's boot menus, kernel files, GRUB (also on the USB boot partition), installer, label and checksum lists name no other system, and the installer asks for the account and keeps root locked"
else
  echo "  [NOTE]  the ISO could not be mounted here: its boot menus, GRUB and installer banner were not looked at"
fi
SETTINGS="" SETTINGS_RC=-1
if command -v squashfuse >/dev/null 2>&1 && squashfuse "$TMP_VERIFY/filesystem.squashfs" "$TMP_VERIFY/sq-mnt" 2>/dev/null; then
  rc=0; SEEN="$(python3 "${SCRIPTS}/debrand_image.py" --check "$TMP_VERIFY/sq-mnt" 2>&1)" || rc=$?
  SETTINGS_RC=0; SETTINGS="$(python3 -B "${SCRIPTS}/package_settings.py" --check "$TMP_VERIFY/sq-mnt" 2>&1)" || SETTINGS_RC=$?
  fusermount -u "$TMP_VERIFY/sq-mnt" 2>/dev/null || umount "$TMP_VERIFY/sq-mnt"
  seen_report "the menu, menu folders, autostart, themes, settings, browsers, terminal messages, login message and installed boot menu" "$SEEN" "$rc"
else
  echo "  [NOTE]  the squashfs could not be mounted here (squashfuse): the system inside was not looked at"
fi
echo ""
echo "=== 10. Updates Do Not Stop or Fail ==="
# package_settings.py: no package settings file the build changed makes an update stop to
# ask, the three artwork packages whose install scripts need removed pictures are held, and
# no machine secret made at build time is shared by every machine.
if (( SETTINGS_RC < 0 )); then
  echo "  [NOTE]  the squashfs could not be mounted here: not looked at"
elif (( SETTINGS_RC > 0 )); then
  echo "  [FAULT] the check could not run:"
  sed 's/^/          /' <<< "$SETTINGS"
elif [[ -n "$SETTINGS" ]]; then
  echo "  [FAULT] an update would stop or fail ($(grep -c . <<< "$SETTINGS")):"
  head -n 40 <<< "$SETTINGS" | sed 's/^/          /'
else
  echo "  [OK]    no update will stop to ask about a settings file or fail on what the build took out"
fi

rm -rf "$TMP_VERIFY"
echo "=== ISO FORENSIC VERIFICATION COMPLETE ==="
