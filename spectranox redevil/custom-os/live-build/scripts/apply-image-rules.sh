#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# apply-image-rules.sh ROOT
# -----------------------------------------------------------------------------
# Rules a Spectranox image meets whatever packages it holds. They are applied
# to the system after its packages are in:
#   * by a full build, from hook 0600 (live-build makes the initramfs once more
#     after its hooks have run, in chroot_hacks)
#   * by patch-iso-packages.sh, before it rebuilds the initramfs
# Rule 1 is copied into the initramfs, so it has to be in place by then.
# Each rule may be applied any number of times and says what it did.
# Whether rule 1 reached the image is checked afterwards, by both of them and by
# verify-iso.sh (image-checks.sh, check_live_disks_rule): the initramfs hook of
# rule 1 never stops an initramfs from being made. (This file itself stops, with
# an error, on an earlier form of rule 1 that somebody changed by hand.)
# =============================================================================

ROOT="${1:-/}"
ROOT="${ROOT%/}"

# -----------------------------------------------------------------------------
# 1. A live boot leaves the disks of the machine alone.
#    lvm2 comes in with the live set (kali-desktop-live) and with the forensic
#    tools. Its udev rule (69-lvm.rules) switches on every LVM volume group it
#    finds complete on an attached disk: in the initramfs, and again in the
#    running system, in every boot entry, the forensic one included. Switching
#    a volume group on can write to its disks (a mirror that resyncs, a
#    snapshot merge that was waiting, thin-pool metadata). A live system must
#    not do that to a machine's disks unasked, and a forensic boot never.
#
#    The rule gets one condition, on a live boot only (boot=live on the kernel
#    command line): then it switches nothing on. "sudo vgchange -ay" still
#    switches on what the user asks for.
#
#    It has to be a live boot only. The ISO carries an installer that copies
#    this very system to a disk; a system installed on LVM must switch its own
#    volume group on to start, and boots without boot=live. So nothing is set
#    in /etc/lvm (a setting there would go to the disk with the system), and
#    the packaged rule file is not changed either. Two initramfs-tools files do
#    it:
#      hooks/spectranox-live-disks              when an initramfs is made, puts
#                                               the condition into its copy of
#                                               the rule
#      scripts/init-bottom/spectranox-live-disks  on a live boot, hands that copy
#                                               to the running system through
#                                               /run/udev/rules.d, which udev
#                                               reads before /usr/lib
# -----------------------------------------------------------------------------
LVMLOCAL="${ROOT}/etc/lvm/lvmlocal.conf"
OLD_BLOCK='
# Spectranox: no volume group of the machine is switched on by itself, in no
# boot entry (apply-image-rules.sh). "sudo vgchange -ay" switches them on.
activation {
	auto_activation_volume_list = []
}'
if [[ -f "$LVMLOCAL" ]] && grep -q -F '# Spectranox: no volume group of the machine is switched on by itself, in no' "$LVMLOCAL"; then
  # The first form of this rule (one image was written with it) set LVM itself.
  # That setting would follow an installed system to its disk: taken out again.
  AT="$(grep -n -F '# Spectranox: no volume group of the machine is switched on by itself, in no' "$LVMLOCAL" | head -n 1 | cut -d: -f1)"
  if [[ "$(tail -n +"$(( AT - 1 ))" "$LVMLOCAL")" == "${OLD_BLOCK}" ]]; then
    head -n "$(( AT - 2 ))" "$LVMLOCAL" > "${LVMLOCAL}.spectranox-tmp"
    cat "${LVMLOCAL}.spectranox-tmp" > "$LVMLOCAL"
    rm -f "${LVMLOCAL}.spectranox-tmp"
    echo "  [rules] LVM: the earlier setting in /etc/lvm/lvmlocal.conf is taken out again (it would follow an installed system)"
  else
    echo "ERROR: /etc/lvm/lvmlocal.conf holds the earlier Spectranox setting, but not as it was written; take it out by hand" >&2
    exit 1
  fi
fi

INITRAMFS_ETC="${ROOT}/etc/initramfs-tools"
if [[ -d "$INITRAMFS_ETC" ]]; then
  mkdir -p "${INITRAMFS_ETC}/hooks" "${INITRAMFS_ETC}/scripts/init-bottom"
  cat > "${INITRAMFS_ETC}/hooks/spectranox-live-disks" <<'EOF'
#!/bin/sh
# Spectranox: a live boot leaves the disks of the machine alone
# (live-build/scripts/apply-image-rules.sh, rule 1).
#
# lvm2's own hook has put its udev rule into this initramfs. The rule switches
# on every LVM volume group found on an attached disk. The copy inside the
# initramfs gets one condition here: on a live boot (boot=live on the kernel
# command line) it switches nothing on. A system installed on a disk boots
# without boot=live and is not affected. The init-bottom script of the same
# name hands the rule on to the running live system.
#
# This never fails and prints nothing: on an installed system it must not stand
# in the way of a new initramfs, and its findings are no business of the person
# who is installing a kernel update. What it finds goes to root's own log
# (/var/log/spectranox/detail.log, through the guard; dropped when the guard is
# not there). Whoever builds a live image checks the result.
PREREQ=""
prereqs() { echo "$PREREQ"; }
case "$1" in
  prereqs) prereqs; exit 0 ;;
esac

note() {
  guard="${SPECTRANOX_TEST_ROOT:-}/usr/local/lib/spectranox/spectranox_guard.py"
  [ -f "$guard" ] || return 0
  printf '%s' "$2" | python3 "$guard" detail-log start-up-image "$1" >/dev/null 2>&1 || true
  return 0
}

rule="${DESTDIR}/usr/lib/udev/rules.d/69-lvm.rules"
if [ ! -f "$rule" ]; then
  if [ -e "${DESTDIR}/usr/sbin/lvm" ] || [ -e "${DESTDIR}/sbin/lvm" ]; then
    note lvm_rule_missing "spectranox-live-disks: lvm is in this initramfs, but its udev rule is not at usr/lib/udev/rules.d/69-lvm.rules. Nothing was changed. This matters only when this initramfs is used to start from a live disk: such a start may then switch volume groups on. A system installed on a disk is not affected."
  fi
  exit 0
fi
# What grep and sed say themselves (a file that cannot be read or written, a full disk) is
# never printed into the kernel update either: it becomes a note for root's log.
grep -q 'spectranox-live-disks' "$rule" 2>/dev/null && exit 0
if [ "$(grep -c '^LABEL="lvm_scan"$' "$rule" 2>/dev/null)" != "1" ] || ! grep -q '^LABEL="lvm_end"$' "$rule" 2>/dev/null; then
  note lvm_rule_layout "spectranox-live-disks: the LVM udev rule in this initramfs is not laid out as expected, so the live-boot condition was not put in. This matters only when this initramfs is used to start from a live disk: such a start would then switch volume groups on. A system installed on a disk is not affected."
  exit 0
fi
if ! sed_said="$(sed -i '/^LABEL="lvm_scan"$/a # spectranox-live-disks: on a live boot nothing is switched on by itself\nIMPORT{cmdline}="boot"\nENV{boot}=="live", GOTO="lvm_end"' "$rule" 2>&1)"; then
  note lvm_rule_not_written "spectranox-live-disks: the LVM udev rule in this initramfs could not be rewritten, so the live-boot condition was not put in (sed: ${sed_said}). This matters only when this initramfs is used to start from a live disk: such a start would then switch volume groups on. A system installed on a disk is not affected."
fi
exit 0
EOF
  cat > "${INITRAMFS_ETC}/scripts/init-bottom/spectranox-live-disks" <<'EOF'
#!/bin/sh
# Spectranox: a live boot leaves the disks of the machine alone
# (live-build/scripts/apply-image-rules.sh, rule 1).
#
# On a live boot, the running system gets the LVM udev rule of this initramfs,
# which switches nothing on by itself: copied to /run/udev/rules.d, where udev
# reads it before the packaged file of the same name in /usr/lib. /run is handed
# over to the running system right after the init-bottom scripts.
PREREQ=""
prereqs() { echo "$PREREQ"; }
case "$1" in
  prereqs) prereqs; exit 0 ;;
esac

read -r cmdline < "${SPECTRANOX_TEST_ROOT:-}/proc/cmdline" || exit 0
case " ${cmdline} " in
  *" boot=live "*) ;;
  *) exit 0 ;;
esac
rule="${SPECTRANOX_TEST_ROOT:-}/usr/lib/udev/rules.d/69-lvm.rules"
[ -f "$rule" ] || exit 0
mkdir -p "${SPECTRANOX_TEST_ROOT:-}/run/udev/rules.d"
cat "$rule" > "${SPECTRANOX_TEST_ROOT:-}/run/udev/rules.d/69-lvm.rules"
exit 0
EOF
  chmod 0755 "${INITRAMFS_ETC}/hooks/spectranox-live-disks" "${INITRAMFS_ETC}/scripts/init-bottom/spectranox-live-disks"
  echo "  [rules] LVM: on a live boot no volume group is switched on by itself (initramfs hook and boot script installed; an installed system is not affected)"
else
  echo "  [rules] LVM: this system makes no initramfs, nothing to set"
fi

# -----------------------------------------------------------------------------
# 2. A file of unknown type asks which program to open it with.
#    Detect It Easy (forensic pack) registers itself for application/octet-stream,
#    the type of every file the system cannot name. Being the only program
#    registered for it, it becomes what a double click opens for all of them.
#    The association is taken away; the tool stays in the menu and can be
#    chosen with "Open With".
# -----------------------------------------------------------------------------
#    The line belongs in the group [Removed Associations] and nowhere else, and
#    a key may stand in a group once (of two, the desktop reads the last).
MIMEAPPS="${ROOT}/etc/xdg/mimeapps.list"
DIE="io.github.horsicq.detect-it-easy.desktop"
UNKNOWN="application/octet-stream"
if [[ ! -f "${ROOT}/usr/share/applications/${DIE}" ]]; then
  echo "  [rules] unknown files: Detect It Easy is not installed, nothing to set"
elif [[ ! -f "$MIMEAPPS" ]]; then
  mkdir -p "$(dirname "$MIMEAPPS")"
  printf '[Removed Associations]\n%s=%s;\n' "$UNKNOWN" "$DIE" > "$MIMEAPPS"
  chmod 0644 "$MIMEAPPS"
  echo "  [rules] unknown files: no program opens them by itself (/etc/xdg/mimeapps.list made, with [Removed Associations])"
else
  # A key may be written "type=value" or "type = value", and the group may stand in
  # the file more than once: the desktop reads all of its parts as one group and, of
  # two lines for one type, the last. So that last line is the one that counts.
  # AT: its line number, or 0; HAS: "listed" (the tool is taken away already), "key"
  # (the type has a line, without the tool), "group" (the group is there), "none".
  read -r HAS AT < <(awk -v key="$UNKNOWN" -v die="$DIE" '
    /^\[/ { group = $0; sub(/[ \t\r]+$/, "", group); if (group == "[Removed Associations]") seen_group = 1; next }
    group == "[Removed Associations]" {
      line = $0; sub(/^[ \t]+/, "", line)
      if (index(line, key) != 1) next
      rest = substr(line, length(key) + 1); sub(/^[ \t]+/, "", rest)
      if (substr(rest, 1, 1) != "=") next
      at = NR; value = substr(rest, 2); gsub(/[ \t\r]/, "", value)
      listed = 0; n = split(value, parts, ";")
      for (i = 1; i <= n; i++) if (parts[i] == die) listed = 1
    }
    END { if (at) print (listed ? "listed" : "key"), at; else print (seen_group ? "group" : "none"), 0 }
  ' "$MIMEAPPS")
  case "$HAS" in
    listed)
      echo "  [rules] unknown files: the association is already taken away in /etc/xdg/mimeapps.list" ;;
    key)
      awk -v at="$AT" -v die="$DIE" '
        NR == at { sub(/[ \t\r]+$/, ""); if ($0 !~ /[=;][ \t]*$/) $0 = $0 ";"; $0 = $0 die ";" }
        { print }
      ' "$MIMEAPPS" > "${MIMEAPPS}.spectranox-tmp"
      cat "${MIMEAPPS}.spectranox-tmp" > "$MIMEAPPS"
      rm -f "${MIMEAPPS}.spectranox-tmp"
      echo "  [rules] unknown files: no program opens them by itself (added to the line that was under [Removed Associations])" ;;
    group)
      awk -v key="$UNKNOWN" -v die="$DIE" '
        { print }
        !done { line = $0; sub(/[ \t\r]+$/, "", line); if (line == "[Removed Associations]") { print key "=" die ";"; done = 1 } }
      ' "$MIMEAPPS" > "${MIMEAPPS}.spectranox-tmp"
      cat "${MIMEAPPS}.spectranox-tmp" > "$MIMEAPPS"
      rm -f "${MIMEAPPS}.spectranox-tmp"
      echo "  [rules] unknown files: no program opens them by itself (line added under [Removed Associations])" ;;
    *)
      printf '\n[Removed Associations]\n%s=%s;\n' "$UNKNOWN" "$DIE" >> "$MIMEAPPS"
      echo "  [rules] unknown files: no program opens them by itself ([Removed Associations] added to /etc/xdg/mimeapps.list)" ;;
  esac
fi

# -----------------------------------------------------------------------------
# 3. Nobody but root can change the boot sequence.
#    The theme is copied in from the branding folder, whose files can carry
#    write permission for everyone. Hook 0250 sets the two theme files to 0644
#    in a build; a patch that copies the theme does not always.
# -----------------------------------------------------------------------------
THEME="${ROOT}/usr/share/plymouth/themes/spectranox"
if [[ -d "$THEME" ]]; then
  LOOSE="$(find "$THEME" -perm /022 ! -type l | wc -l)"
  chmod -R go-w "$THEME"
  for f in spectranox.plymouth spectranox.script; do
    if [[ -f "${THEME}/${f}" ]]; then chmod 0644 "${THEME}/${f}"; fi
  done
  echo "  [rules] boot theme: writable by root only (${LOOSE} files or folders were writable by others)"
fi

# -----------------------------------------------------------------------------
# 4. The kernel's files in /boot are files of their own.
#    The kernel package ships its image and config under
#    /usr/lib/modules/<version>; a hook of linux-base (00-legacy-boot) puts them
#    into /boot as hard links to those files wherever it can ("cp -l", else a
#    copy), and in a build it always can. The installer on the ISO copies this
#    system to the disk with tar. With /boot on a partition of its own (every
#    installation on LVM or on an encrypted disk) tar cannot make a link across
#    the two and leaves the second name out: the installed system then lacks
#    /usr/lib/modules/<version>/vmlinuz and config (seen in a real installation:
#    "Cannot hard link ... Invalid cross-device link", and dpkg reports both
#    missing). The hook that takes a removed kernel out of /boot (zz-legacy-boot)
#    looks for exactly those files and, without them, leaves the old kernel in
#    /boot and in the boot menu. Copies, which is what the hook itself makes
#    where it cannot link, reach the disk whole.
# -----------------------------------------------------------------------------
if [[ -d "${ROOT}/boot" ]]; then
  OWN=0
  while IFS= read -r -d '' linked; do
    cp -p "$linked" "${linked}.spectranox-own"
    mv -f "${linked}.spectranox-own" "$linked"
    OWN=$(( OWN + 1 ))
    echo "  [rules] /boot: ${linked#"${ROOT}"} was a hard link to a file elsewhere; it is a file of its own now"
  done < <(find "${ROOT}/boot" -xdev -type f -links +1 -print0 | sort -z)
  if (( OWN == 0 )); then
    echo "  [rules] /boot: every file in it is a file of its own (an installation on LVM or an encrypted disk copies them all)"
  fi
fi

# -----------------------------------------------------------------------------
# 5. The default wallpapers are JPEG files.
#    They come into the image as PNG (15.5 MB for ten painted pictures). As JPEG
#    they are a sixth of that and look the same; every colour is kept at full
#    detail (no chroma subsampling), so thin red lines on black stay sharp.
#    Every setting in the image that names one of them is changed to the new
#    name: the desktop's defaults, the new user's settings, the login window.
#    A picture with see-through parts is left as it is. Without Pillow for
#    Python nothing is changed, and that is said.
#    Reading a wallpaper never took long (under a tenth of a second each): this
#    rule is about size.
# -----------------------------------------------------------------------------
WALLPAPERS="${ROOT}/usr/share/backgrounds/spectranox"
if [[ -d "$WALLPAPERS" ]]; then
  python3 - "${ROOT:-/}" <<'PY' || echo "  [rules] wallpapers: could not be converted, left as they are"
import os, sys
root = sys.argv[1].rstrip("/")
folder = root + "/usr/share/backgrounds/spectranox"
try:
    from PIL import Image
except Exception:
    print("  [rules] wallpapers: Pillow for Python is not here, left as PNG")
    sys.exit(0)

renamed = {}          # path as the system names it: old -> new
before = after = converted = 0
for base, _dirs, files in os.walk(folder):
    for name in sorted(files):
        if not name.lower().endswith(".png"):
            continue
        src = os.path.join(base, name)
        if os.path.islink(src):
            continue
        dst = src[:-4] + ".jpg"
        try:
            with Image.open(src) as im:
                im.load()
                if im.mode in ("RGBA", "LA", "PA") or "transparency" in im.info:
                    alpha = im.convert("RGBA").getchannel("A")
                    if alpha.getextrema()[0] < 255:
                        print("  [rules] wallpapers: %s has see-through parts, left as PNG" % name)
                        continue
                tmp = dst + ".spectranox-new"
                im.convert("RGB").save(tmp, "JPEG", quality=92, subsampling=0, optimize=True)
        except Exception as exc:
            print("  [rules] wallpapers: %s could not be read (%s), left as PNG" % (name, type(exc).__name__))
            continue
        os.chmod(tmp, 0o644)
        before += os.path.getsize(src)
        after += os.path.getsize(tmp)
        os.replace(tmp, dst)
        os.unlink(src)
        renamed[src[len(root):]] = dst[len(root):]
        converted += 1

# Settings that name a wallpaper. Also on a later run, when the pictures are JPEG already.
for base, _dirs, files in os.walk(folder):
    for name in files:
        if name.lower().endswith(".jpg"):
            new = os.path.join(base, name)[len(root):]
            old = new[:-4] + ".png"
            if not os.path.lexists(root + old):
                renamed.setdefault(old, new)
changed = 0
places = ["etc/xdg", "etc/skel", "etc/lightdm", "etc/dconf", "usr/share/xfce4", "usr/share/lightdm", "root/.config"]
if os.path.isdir(root + "/home"):
    places += ["home/" + user + "/.config" for user in sorted(os.listdir(root + "/home"))]
for place in places:
    for base, _dirs, files in os.walk(os.path.join(root + "/", place)):
        for name in files:
            path = os.path.join(base, name)
            try:
                if os.path.islink(path) or os.path.getsize(path) > 1024 * 1024:
                    continue
                with open(path, "rb") as fh:
                    data = fh.read()
            except OSError:
                continue
            if b"\0" in data or b"backgrounds/spectranox" not in data:
                continue
            new_data = data
            for old, new in renamed.items():
                new_data = new_data.replace(old.encode(), new.encode())
            if new_data != data:
                with open(path, "wb") as fh:      # same file, so its owner and mode stay
                    fh.write(new_data)
                changed += 1
if converted:
    print("  [rules] wallpapers: %d PNG files are JPEG now (%.1f MB -> %.1f MB); %d settings files name the new files"
          % (converted, before / 1e6, after / 1e6, changed))
elif changed:
    print("  [rules] wallpapers: already JPEG; %d settings files changed to name them" % changed)
else:
    print("  [rules] wallpapers: already JPEG, and every setting names them")
PY
fi
