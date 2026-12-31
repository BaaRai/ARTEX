#!/usr/bin/env bash
# =============================================================================
# image-checks.sh: sourced by patch-iso-packages.sh, verify-iso.sh and build-iso.sh
# -----------------------------------------------------------------------------
# Looks into an initramfs, and holds an image against rule 1 of
# apply-image-rules.sh ("a live boot leaves the disks of the machine alone").
# Functions only: reading this file opens and changes nothing.
#
#   list_initramfs FILE OUT          every name in every archive of an initramfs
#   count_in PATTERN FILE            how many lines of FILE match
#   initramfs_cat FILE PATH          one file of the main archive, to standard output
#   initramfs_take FILE DEST GLOB..  the files of the main archive that match, into DEST
#   lvm_rule_guarded RULE_FILE       true when the rule switches nothing on at a live boot
#   check_live_disks_rule INITRAMFS ITS_LIST WORKDIR [ROOT]      sets LVM_NOTE
#   check_live_disks_of INITRAMFS SQUASHFS WORKDIR               the same, for a finished image
#   check_built_iso ISO WORKDIR                                  the same, for an ISO file (mounted for the check)
#   package_list_report DPKG_STATUS PACKAGE_LIST                 is the ISO's package list true?   (verify-iso.sh)
#   remove_list_report REMOVE_LIST PACKAGE_LIST                  what would the installer purge?   (verify-iso.sh)
#   ordinary_accounts_of_image SQUASHFS                          accounts with a uid of 1000-59999 in the image
#   product_files [guard|all]                                    the files of Spectranox's own programs, by path
#   product_files_missing SQUASHFS [guard|all]                   those of them an image lacks, one a line
#   product_files_missing_of_iso ISO WORKDIR [guard|all]         the same, for an ISO file (mounted for the check)
#   product_files_report LIST_OF_THE_SQUASHFS                    each of them, in the image or missing (verify-iso.sh)
# =============================================================================

# The files of Spectranox's own programs, as paths from the top of the system, one a line.
# No package brings them: the install steps of the project copy them in (apply-home-ui.sh,
# install_programs of patch-iso-packages.sh and the same lines of build-iso.sh,
# apply-doomsday.sh, apply-guard.sh, apply-control.sh). A finished image is held against this
# list by patch-iso-packages.sh (check_new_image), make-dev-disk.sh, build-iso.sh and
# verify-iso.sh, so a program that is written but never installed is found, by name.
# llm/test_everything_ships.py runs the install steps on an empty folder and holds this
# list against what they put there: a new file must be named here, and nothing may be
# named here that the steps do not install.
#   product_files          what every image holds: the home screen and its launchers, the AI
#                          command with its libraries, the cover switch, the extra tool
#                          collection's engine and list, the protocol command and its units
#   product_files guard    what an image with the guard holds besides (SPECTRANOX_GUARD=true, the
#                          default): the license guard, the updates, and the control layer
#                          (control service, scope and permitted targets, Settings, the
#                          conversation page, the remote link, the plans, the account)
#   product_files all      both
product_files() {   # product_files [guard|all]
  local which="${1:-}"
  if [[ "$which" != "guard" ]]; then
    cat <<'FILES'
etc/spectranox/doomsday.json
etc/spectranox/ethics-legal-policy.json
etc/spectranox/guardrails.json
etc/systemd/system/multi-user.target.wants/spectranox-doomsday-enforce.service
etc/systemd/system/multi-user.target.wants/spectranox-lockdown-clear.service
etc/systemd/system/spectranox-doomsday-enforce.service
etc/systemd/system/spectranox-doomsday-netdown@.service
etc/systemd/system/spectranox-lockdown-clear.service
etc/udev/rules.d/90-spectranox-doomsday.rules
etc/xdg/autostart/spectranox-remote-link.desktop
etc/xdg/autostart/spectranox-shell.desktop
usr/bin/deepseek-ctl
usr/bin/protocol
usr/bin/spectranox
usr/bin/spectranox-ai
usr/bin/spectranox-rag
usr/bin/spectranox-studio
usr/local/bin/crtsh
usr/local/bin/deepseek-ctl
usr/local/bin/dorks
usr/local/bin/mobsf
usr/local/bin/postman
usr/local/bin/protocol
usr/local/bin/spectranox
usr/local/bin/spectranox-defense
usr/local/bin/spectranox-macro
usr/local/bin/spectranox-rag
usr/local/bin/spectranox-shell
usr/local/bin/spectranox-studio
usr/local/bin/wappalyzer
usr/local/lib/spectranox/blackarch-pack.json
usr/local/lib/spectranox/build-spectranox-model.py
usr/local/lib/spectranox/spectranox_astrarex.py
usr/local/lib/spectranox/desktop_planner.py
usr/local/lib/spectranox/generate-spectranox-dataset.py
usr/local/lib/spectranox/spectranox-studio.py
usr/local/lib/spectranox/spectranox_blackarch.py
usr/local/lib/spectranox/spectranox_customization.py
usr/local/lib/spectranox/spectranox_defaults.py
usr/local/lib/spectranox/spectranox_doomsday.py
usr/local/lib/spectranox/spectranox_kali_tools.py
usr/local/lib/spectranox/spectranox_teach.py
usr/local/lib/spectranox/spectranox_macros.py
usr/local/lib/spectranox/spectranox-defense.py
usr/local/lib/spectranox/spectranox_engage_state.py
usr/local/lib/spectranox/defense-knowledge/defense-knowledge.json
usr/local/lib/spectranox/spectranox_opsec_switch.py
usr/local/lib/spectranox/spectranox_os_actions.py
usr/local/lib/spectranox/spectranox_owasp.py
usr/local/lib/spectranox/spectranox_banner_art.py
usr/local/lib/spectranox/spectranox_tor_identity.py
usr/local/lib/spectranox/train-spectranox-security-ai.py
usr/local/share/spectranox-shell/shell.py
usr/share/applications/skillsuprise-lms-portal.desktop
usr/share/applications/spectranox-chat-page.desktop
usr/share/applications/spectranox-cover.desktop
usr/share/applications/spectranox-root-terminal.desktop
usr/share/applications/spectranox-studio.desktop
FILES
  fi
  if [[ "$which" == "guard" || "$which" == "all" ]]; then
    cat <<'FILES'
etc/NetworkManager/dispatcher.d/90-spectranox-guard
etc/spectranox/guard.json
etc/spectranox/version
etc/systemd/system/autovt@.service.d/10-spectranox-guard.conf
etc/systemd/system/display-manager.service.d/10-spectranox-guard.conf
etc/systemd/system/getty@.service.d/10-spectranox-guard.conf
etc/systemd/system/graphical.target.wants/spectranox-activation.service
etc/systemd/system/multi-user.target.wants/spectranox-control.service
etc/systemd/system/multi-user.target.wants/spectranox-guard-gate.service
etc/systemd/system/multi-user.target.wants/spectranox-guard-locked.service
etc/systemd/system/multi-user.target.wants/spectranox-guard-online.service
etc/systemd/system/spectranox-activation.service
etc/systemd/system/spectranox-control.service
etc/systemd/system/spectranox-remote-link.service
etc/systemd/system/spectranox-guard-flush.service
etc/systemd/system/spectranox-guard-flush.timer
etc/systemd/system/spectranox-guard-gate.service
etc/systemd/system/spectranox-guard-locked.service
etc/systemd/system/spectranox-guard-online.service
etc/systemd/system/spectranox-regate.service
etc/systemd/system/spectranox-update.service
etc/systemd/system/spectranox-update.timer
etc/systemd/system/timers.target.wants/spectranox-guard-flush.timer
etc/systemd/system/timers.target.wants/spectranox-update.timer
etc/xdg/autostart/spectranox-notifier.desktop
usr/bin/spectranox-account
usr/bin/spectranox-ai-settings
usr/bin/spectranox-chat
usr/bin/spectranox-control
usr/bin/spectranox-guard
usr/bin/spectranox-scope
usr/bin/spectranox-update
usr/bin/spectranox-voice
usr/local/bin/spectranox-account
usr/local/bin/spectranox-activate-screen
usr/local/bin/spectranox-activation
usr/local/bin/spectranox-ai-settings
usr/local/bin/spectranox-chat
usr/local/bin/spectranox-control
usr/local/bin/spectranox-guard
usr/local/bin/spectranox-notifier
usr/local/bin/spectranox-scope
usr/local/bin/spectranox-settings
usr/local/bin/spectranox-update
usr/local/bin/spectranox-voice
usr/local/lib/spectranox/activation-session
usr/local/lib/spectranox/control.json
usr/local/lib/spectranox/scope-shims.list
usr/local/lib/spectranox/spectranox-activation.py
usr/local/lib/spectranox/spectranox-notifier.py
usr/local/lib/spectranox/spectranox-settings.py
usr/local/lib/spectranox/spectranox_account.py
usr/local/lib/spectranox/spectranox_ai_providers.py
usr/local/lib/spectranox/spectranox_ai_settings.py
usr/local/lib/spectranox/spectranox_budget.py
usr/local/lib/spectranox/spectranox_chat.py
usr/local/lib/spectranox/spectranox_control.py
usr/local/lib/spectranox/spectranox_guard.py
usr/local/lib/spectranox/spectranox_hardware.py
usr/local/lib/spectranox/spectranox_models.py
usr/local/lib/spectranox/spectranox_plans.py
usr/local/lib/spectranox/spectranox_policy.py
usr/local/lib/spectranox/spectranox_remote.py
usr/local/lib/spectranox/spectranox_update.py
usr/local/lib/spectranox/spectranox_voice.py
usr/local/lib/spectranox/spectranox_website.py
usr/local/share/spectranox-activation/background.png
usr/local/share/spectranox-activation/shield.png
usr/local/share/spectranox-activation/wordmark.png
usr/share/applications/spectranox-settings.desktop
etc/polkit-1/rules.d/49-spectranox-timezone.rules
usr/local/lib/spectranox/timezone-name
etc/systemd/system/spectranox-timezone-name.path
etc/systemd/system/spectranox-timezone-name.service
etc/systemd/system/multi-user.target.wants/spectranox-timezone-name.path
etc/systemd/system/multi-user.target.wants/spectranox-timezone-name.service
etc/profile.d/spectranox-tools.sh
etc/systemd/system/ModemManager.service.d/50-spectranox-offline.conf
etc/systemd/system/NetworkManager.service.d/50-spectranox-offline.conf
etc/systemd/system/dhcpcd.service.d/50-spectranox-offline.conf
etc/systemd/system/graphical.target.wants/spectranox-more-software.service
etc/systemd/system/graphical.target.wants/spectranox-usb-lock.service
etc/systemd/system/multi-user.target.wants/spectranox-stick-watch.service
etc/systemd/system/multi-user.target.wants/spectranox-wipe-memory.service
etc/systemd/system/networking.service.d/50-spectranox-offline.conf
etc/systemd/system/spectranox-more-software.service
etc/systemd/system/spectranox-privacy.service
etc/systemd/system/spectranox-stick-watch.service
etc/systemd/system/spectranox-usb-lock.service
etc/systemd/system/spectranox-wipe-memory.service
etc/systemd/system/sysinit.target.wants/spectranox-privacy.service
etc/systemd/system/wpa_supplicant.service.d/50-spectranox-offline.conf
etc/systemd/user/spectranox-health.service
etc/systemd/user/spectranox-health.timer
etc/systemd/user/timers.target.wants/spectranox-health.timer
etc/udev/rules.d/85-spectranox-mac.rules
usr/lib/systemd/system-sleep/spectranox-stick-watch
usr/local/bin/spectranox-arsenal
usr/local/bin/spectranox-box
usr/local/bin/spectranox-clean-file
usr/local/bin/spectranox-copy-stick
usr/local/bin/spectranox-erase
usr/local/bin/spectranox-harden
usr/local/bin/spectranox-health
usr/local/bin/spectranox-lock
usr/local/bin/spectranox-mac
usr/local/bin/spectranox-more-software
usr/local/bin/spectranox-privacy
usr/local/bin/spectranox-share
usr/local/bin/spectranox-stick-watch
usr/local/bin/spectranox-storage
usr/local/bin/spectranox-time
usr/local/bin/spectranox-tor
usr/local/bin/spectranox-unsafe-browser
usr/local/bin/spectranox-usb-lock
usr/local/bin/spectranox-wipe-memory
usr/local/lib/spectranox/arsenal/tools.json
usr/local/lib/spectranox/spectranox_arsenal.py
usr/share/applications/spectranox-lock.desktop
usr/share/applications/spectranox-open-safely.desktop
usr/share/applications/spectranox-privacy.desktop
usr/share/applications/spectranox-unsafe-browser.desktop
FILES
  fi
}

# Those of the files above that a squashfs does not hold, one a line; nothing when it holds
# them all. Returns 1, with the reason, when the squashfs cannot be listed.
product_files_missing() {   # product_files_missing SQUASHFS [guard|all]
  local squashfs="$1" which="${2:-}" listing
  listing="$(unsquashfs -l "$squashfs" 2>/dev/null | sed 's|^squashfs-root/||' | LC_ALL=C sort -u)" || true
  if ! grep -q -x 'etc' <<< "$listing"; then
    echo "ERROR: the files inside ${squashfs} could not be listed" >&2
    return 1
  fi
  LC_ALL=C comm -23 <(product_files "$which" | LC_ALL=C sort -u) <(printf '%s\n' "$listing")
}

# The same for an ISO file, which is loop-mounted read-only for the time of the look (so
# this needs the right to mount). WORKDIR is made and removed here.
product_files_missing_of_iso() {   # product_files_missing_of_iso ISO WORKDIR [guard|all]
  local iso="$1" dir="$2" which="${3:-}" rc=0
  if mountpoint -q "${dir}/mnt" 2>/dev/null; then umount "${dir}/mnt" 2>/dev/null || umount -l "${dir}/mnt"; fi
  rm -rf "$dir"
  mkdir -p "${dir}/mnt"
  if ! mount -o loop,ro "$iso" "${dir}/mnt"; then
    echo "ERROR: ${iso} could not be opened to look for Spectranox's own programs" >&2
    rmdir "${dir}/mnt" "$dir" 2>/dev/null || true
    return 1
  fi
  product_files_missing "${dir}/mnt/live/filesystem.squashfs" "$which" || rc=1
  umount "${dir}/mnt" 2>/dev/null || umount -l "${dir}/mnt" 2>/dev/null || true
  if ! mountpoint -q "${dir}/mnt" 2>/dev/null; then rm -rf "$dir"; fi      # never delete through a mount
  return "$rc"
}

# Every one of those files, with whether the image has it, from the list "unsquashfs -l"
# made of the image's squashfs. The last line starts with [OK] or [FAULT].
product_files_report() {   # product_files_report LIST_OF_THE_SQUASHFS
  local list="$1" f all=0 gone=0
  while IFS= read -r f; do
    all=$(( all + 1 ))
    if grep -q -x -F "squashfs-root/${f}" "$list"; then
      printf "  [IN ISO]  /%s\n" "$f"
    else
      printf "  [MISSING] /%s\n" "$f"
      gone=$(( gone + 1 ))
    fi
  done < <(product_files all)
  if (( gone > 0 )); then
    echo "  [FAULT] ${gone} of the ${all} files of Spectranox's own programs are not in the image"
  else
    echo "  [OK]    all ${all} files of Spectranox's own programs are in the image"
  fi
}

# --- the files a user must not be able to edit (owner changes 22 and 27) ------------
# The guardrails and the ethics/legal policy, and the folder that holds them, are the
# AI's rules. They install owned by root and writable only by root, in a folder only
# root can write, so an ordinary user cannot change them to get past the limits. They
# sit under /etc/spectranox, which is one of the folders the signed update bundle
# replaces (see spectranox_update.py), so our cloud updates them with the rest of the
# image. The AI's knowledge base and its training data are NOT baked into the image at
# all (they are served from the cloud / the AI engine), so a user cannot reach them;
# nothing for them is listed here because there is no such file in the image to guard.
#
# One file a line, each the path inside the image (no leading slash). A folder entry
# ends in "/": it is checked the same way (root-owned, not group- or other-writable).
protected_files() {
  cat <<'FILES'
etc/spectranox/
etc/spectranox/guardrails.json
etc/spectranox/ethics-legal-policy.json
FILES
}

# protected_files_bad SQUASHFS: for each protected file, one line naming it and what is
# wrong (not root-owned, or writable by group/others, or missing). Nothing is printed
# when every one is correct. Returns 1 when the squashfs cannot be listed or any file is
# wrong, 0 when all are correct; so a caller can stop a build on a non-zero return.
protected_files_bad() {   # protected_files_bad SQUASHFS
  local squashfs="$1" listing f entry want_dir line mode owner bad=0 seen
  listing="$(unsquashfs -lls "$squashfs" 2>/dev/null)" || true
  if ! grep -q 'squashfs-root/etc$' <<< "$listing"; then
    echo "the files inside ${squashfs} could not be listed to check who may edit them"
    return 1
  fi
  while IFS= read -r entry; do
    [[ -n "$entry" ]] || continue
    if [[ "$entry" == */ ]]; then want_dir=1; f="${entry%/}"; else want_dir=0; f="$entry"; fi
    # The one line of "unsquashfs -lls" for exactly this path.
    line="$(awk -v p="squashfs-root/${f}" '$NF==p {print; exit}' <<< "$listing")"
    if [[ -z "$line" ]]; then
      echo "/${f} is not in the image, so the check that a user cannot edit it cannot be made"
      bad=1; continue
    fi
    mode="${line%% *}"
    owner="$(awk '{print $2}' <<< "$line")"
    if [[ "$want_dir" == 1 && "${mode:0:1}" != "d" ]]; then
      echo "/${f} should be a folder but is not (${mode})"; bad=1
    fi
    [[ "${owner%%/*}" == "root" ]] || { echo "/${f} is owned by ${owner%%/*}, not root, so that user could edit it"; bad=1; }
    [[ "${mode:5:1}" != "w" ]] || { echo "/${f} is writable by its group (${mode}), so a user in that group could edit it"; bad=1; }
    [[ "${mode:8:1}" != "w" ]] || { echo "/${f} is writable by everyone (${mode}), so any user could edit it"; bad=1; }
  done < <(protected_files)
  (( bad == 0 )) || return 1
}

# The same for an ISO file, loop-mounted read-only (needs the right to mount). WORKDIR is
# made and removed here.
protected_files_bad_of_iso() {   # protected_files_bad_of_iso ISO WORKDIR
  local iso="$1" dir="$2" rc=0
  if mountpoint -q "${dir}/mnt" 2>/dev/null; then umount "${dir}/mnt" 2>/dev/null || umount -l "${dir}/mnt"; fi
  rm -rf "$dir"; mkdir -p "${dir}/mnt"
  if ! mount -o loop,ro "$iso" "${dir}/mnt"; then
    echo "${iso} could not be opened to check who may edit the AI's rules"
    rmdir "${dir}/mnt" "$dir" 2>/dev/null || true; return 1
  fi
  protected_files_bad "${dir}/mnt/live/filesystem.squashfs" || rc=1
  umount "${dir}/mnt" 2>/dev/null || umount -l "${dir}/mnt" 2>/dev/null || true
  if ! mountpoint -q "${dir}/mnt" 2>/dev/null; then rm -rf "$dir"; fi
  return "$rc"
}

# Human report for verify-iso.sh: each protected file, whether a user can edit it. The
# last line starts with [OK] or [FAULT].
protected_files_report() {   # protected_files_report SQUASHFS
  local squashfs="$1" bad
  bad="$(protected_files_bad "$squashfs")"; local rc=$?
  if (( rc == 0 )); then
    echo "  [OK]    the AI's rules install root-owned and only root can edit them ($(protected_files | grep -c '[^/]$') files)"
  else
    while IFS= read -r line; do [[ -n "$line" ]] && echo "  [FAULT] ${line}"; done <<< "$bad"
    echo "  [FAULT] a user could edit the AI's rules, or the image could not be read"
  fi
}

# Every archive inside an initramfs: uncompressed ones first (CPU microcode, and the
# kernel modules, which are compressed already), then the compressed main archive.
list_initramfs() {   # list_initramfs FILE OUT
  python3 - "$1" "$2" <<'PY'
import subprocess, sys
path, out = sys.argv[1], sys.argv[2]
data = open(path, "rb").read()
names, pos = [], 0
while data[pos:pos + 6] == b"070701":
    end = data.find(b"TRAILER!!!", pos)
    if end < 0:
        break
    end += 10
    while end < len(data) and data[end] == 0:
        end += 1
    p = subprocess.run(["cpio", "-t", "--quiet"], input=data[pos:end], capture_output=True)
    names += p.stdout.decode("utf-8", "replace").splitlines()
    pos = end
for magic, cmd in ((b"\x28\xb5\x2f\xfd", "zstd -dc"), (b"\x1f\x8b\x08", "gzip -dc"), (b"\xfd7zXZ\x00", "xz -dc")):
    if data[pos:pos + len(magic)] == magic:
        p = subprocess.run(f"tail -c +{pos + 1} '{path}' | {cmd} | cpio -t --quiet",
                           shell=True, capture_output=True, text=True)
        names += p.stdout.splitlines()
        break
open(out, "w", encoding="utf-8").write("\n".join(names) + ("\n" if names else ""))
PY
}

count_in() { grep -c -E "$1" "$2" 2>/dev/null || true; }

# The main (compressed) archive of an initramfs, unpacked, to standard output.
_initramfs_main() {   # _initramfs_main FILE
  python3 - "$1" <<'PY'
import subprocess, sys
path = sys.argv[1]
data = open(path, "rb").read()
pos = 0
while data[pos:pos + 6] == b"070701":
    end = data.find(b"TRAILER!!!", pos)
    if end < 0:
        break
    end += 10
    while end < len(data) and data[end] == 0:
        end += 1
    pos = end
for magic, cmd in ((b"\x28\xb5\x2f\xfd", ["zstd", "-dc"]), (b"\x1f\x8b\x08", ["gzip", "-dc"]), (b"\xfd7zXZ\x00", ["xz", "-dc"])):
    if data[pos:pos + len(magic)] == magic:
        sys.stdout.buffer.write(subprocess.run(cmd, input=data[pos:], capture_output=True).stdout)
        break
PY
}

# One file out of an initramfs' main archive, to standard output. A name that is
# not in it gives nothing.
initramfs_cat() {   # initramfs_cat FILE PATH
  _initramfs_main "$1" | cpio -i --quiet --to-stdout "$2" "./$2" 2>/dev/null || true
}

# The files of the main archive whose names match one of the patterns (cpio's
# patterns: "*" also matches "/"), unpacked below DEST under their own names.
initramfs_take() {   # initramfs_take FILE DEST GLOB...
  local file="$1" dest="$2" pat
  local -a pats=()
  shift 2
  for pat in "$@"; do pats+=("$pat" "./$pat"); done
  mkdir -p "$dest"
  _initramfs_main "$file" | ( cd "$dest" && cpio -i --quiet -d --no-absolute-filenames "${pats[@]}" 2>/dev/null ) || true
}

# What switches a volume group on from a udev rule.
LVM_ACTIVATES='vgchange|pvscan'

# A rule file switches nothing on at a live boot when, right after its
# LABEL="lvm_scan" (comments and empty lines aside), come the two lines that
# apply-image-rules.sh puts there, when the label the condition jumps to is below
# it, and when nothing above that label can switch a volume group on or go round
# the condition: no line there names pvscan or vgchange, and every GOTO there
# goes to lvm_scan, to lvm_end, or to a label that is itself above lvm_scan.
lvm_rule_guarded() {   # lvm_rule_guarded RULE_FILE
  awk -v activates="$LVM_ACTIVATES" '
    /^[[:space:]]*(#|$)/ { next }
    state == 0 && $0 ~ activates { bad = 1 }
    state == 0 {
      rest = $0
      while (match(rest, /GOTO="[^"]*"/)) {
        jumps[substr(rest, RSTART + 6, RLENGTH - 7)] = 1
        rest = substr(rest, RSTART + RLENGTH)
      }
      if ($0 ~ /^LABEL="[^"]*"$/) above[substr($0, 8, length($0) - 8)] = 1
    }
    state == 0 && $0 == "LABEL=\"lvm_scan\"" { state = 1; next }
    state == 1 { if ($0 == "IMPORT{cmdline}=\"boot\"") { state = 2; next } bad = 1; state = 9 }
    state == 2 { if ($0 == "ENV{boot}==\"live\", GOTO=\"lvm_end\"") { state = 3; next } bad = 1; state = 9 }
    state == 3 && $0 == "LABEL=\"lvm_end\"" { end = 1 }
    END {
      for (target in jumps) if (target != "lvm_scan" && target != "lvm_end" && !(target in above)) bad = 1
      exit !(state == 3 && end == 1 && bad != 1)
    }
  ' "$1"
}

# Rule 1 of apply-image-rules.sh, held against an initramfs and the system it
# belongs to (ROOT: the unpacked system, or the parts of it that matter:
# usr/sbin/lvm, usr/lib/udev/rules.d, etc/udev/rules.d, etc/lvm). With LVM in the
# image, a live boot may switch no volume group on, in the initramfs or in the
# running system, and no LVM setting may be in it that would follow an installed
# system to its disk. Anything this check does not know stops it: it is better
# to stop a build than to ship an image that writes to a machine's disks.
check_live_disks_rule() {   # check_live_disks_rule INITRAMFS ITS_LIST WORKDIR [ROOT] ; sets LVM_NOTE
  local initrd="$1" list="$2" dir="$3" root="${4:-}" taken="$3/initramfs-rules" f rel conf lvm_here=0
  local -a activators=()
  local setting='^[[:space:]]*(auto_activation_volume_list[[:space:]]*=|event_activation[[:space:]]*=[[:space:]]*0)'
  LVM_NOTE=""
  if grep -q -E '(^|/)s?bin/lvm$' "$list"; then lvm_here=1; fi
  if [[ -n "$root" ]] && [[ -e "${root}/usr/sbin/lvm" || -L "${root}/usr/sbin/lvm" || -e "${root}/sbin/lvm" ]]; then lvm_here=1; fi

  rm -rf "$taken"
  initramfs_take "$initrd" "$taken" 'usr/lib/udev/rules.d/*.rules' 'lib/udev/rules.d/*.rules' 'etc/udev/rules.d/*.rules'
  mapfile -t activators < <(grep -r -l -E "$LVM_ACTIVATES" "$taken" 2>/dev/null | sort)

  if (( ${#activators[@]} == 0 )); then
    if (( lvm_here )); then
      if [[ "$(_initramfs_main "$initrd" | head -c 6 | tr -d '\0')" != "070701" ]]; then
        echo "ERROR: LVM is in the image, but the main archive of its initramfs could not be read (it is not a zstd, gzip or" >&2
        echo "       xz cpio archive), so its LVM udev rule cannot be held against rule 1" >&2
        return 1
      fi
      echo "ERROR: LVM is in the image, but its initramfs holds no LVM udev rule that this check can read (a file below" >&2
      echo "       udev/rules.d). The boot script then has nothing to hand to the running live system, which would take the" >&2
      echo "       packaged rule and switch volume groups on. (apply-image-rules.sh, rule 1: lvm2's rule may have a new" >&2
      echo "       name or a new place)" >&2
      return 1
    fi
    LVM_NOTE="no LVM in it"
    return 0
  fi
  for f in "${activators[@]}"; do
    rel="${f#"${taken}"/}"
    if [[ "$rel" != "usr/lib/udev/rules.d/69-lvm.rules" ]]; then
      echo "ERROR: the initramfs holds an LVM udev rule under a name rule 1 does not know: ${rel}" >&2
      echo "       (apply-image-rules.sh puts its condition into usr/lib/udev/rules.d/69-lvm.rules only)" >&2
      return 1
    fi
    if ! lvm_rule_guarded "$f"; then
      echo "ERROR: the LVM rule in the initramfs (${rel}) would switch on the volume groups of a machine at a live boot" >&2
      echo "       (apply-image-rules.sh, rule 1: the condition is missing, or is not directly below LABEL=\"lvm_scan\")" >&2
      return 1
    fi
  done
  (( $(count_in '(^|/)scripts/init-bottom/spectranox-live-disks$' "$list") >= 1 )) \
    || { echo "ERROR: the initramfs lacks scripts/init-bottom/spectranox-live-disks, which hands the LVM rule to the running live system" >&2; return 1; }
  initramfs_cat "$initrd" scripts/init-bottom/ORDER > "${dir}/initramfs-init-bottom-order"
  grep -q '/scripts/init-bottom/spectranox-live-disks' "${dir}/initramfs-init-bottom-order" \
    || { echo "ERROR: scripts/init-bottom/spectranox-live-disks is in the initramfs but is not run (it is not in init-bottom/ORDER: not executable?)" >&2; return 1; }

  # The copies of the LVM configuration inside the initramfs.
  for conf in etc/lvm/lvm.conf etc/lvm/lvmlocal.conf; do
    initramfs_cat "$initrd" "$conf" > "${dir}/initramfs-$(basename "$conf")"
    if grep -q -E "$setting" "${dir}/initramfs-$(basename "$conf")"; then
      echo "ERROR: /${conf} in the initramfs sets automatic activation off: that setting would follow an installed system to its disk" >&2
      return 1
    fi
  done

  if [[ -n "$root" ]]; then
    # In the running system the boot script's copy in /run goes before the packaged
    # rule of the same name, and nothing else: a rule of another name would still
    # switch volume groups on, and anything of that name in /etc/udev/rules.d (a
    # file, or a link to whatever) goes before /run.
    if [[ -e "${root}/etc/udev/rules.d/69-lvm.rules" || -L "${root}/etc/udev/rules.d/69-lvm.rules" ]]; then
      echo "ERROR: /etc/udev/rules.d/69-lvm.rules is in the image: in the running system it goes before the rule the boot" >&2
      echo "       script hands over, so a live boot would follow it instead" >&2
      return 1
    fi
    local src target
    while IFS= read -r f; do
      [[ -n "$f" ]] || continue
      rel="${f#"${root}"/}"
      src="$f"
      if [[ -L "$f" ]]; then          # a link is followed inside the image, never into the system this check runs on
        target="$(readlink "$f")"
        case "$target" in
          /*) src="${root}${target}" ;;
          *)  src="$(dirname "$f")/${target}" ;;
        esac
        if [[ -L "$src" ]]; then
          echo "ERROR: /${rel} is a link to a link (${target}); this check does not follow it and cannot say what it runs" >&2
          return 1
        fi
      fi
      [[ -f "$src" ]] || continue     # a link to /dev/null switches a rule off: nothing to read
      grep -q -E "$LVM_ACTIVATES" "$src" || continue
      if [[ "$rel" != "usr/lib/udev/rules.d/69-lvm.rules" || -L "$f" ]]; then
        echo "ERROR: /${rel} can switch volume groups on, and the rule the boot script hands to the running live system" >&2
        echo "       does not stand in for it (it replaces the packaged /usr/lib/udev/rules.d/69-lvm.rules only)" >&2
        return 1
      fi
    done < <(find "${root}/usr/lib/udev/rules.d" "${root}/usr/local/lib/udev/rules.d" "${root}/etc/udev/rules.d" \
                  -maxdepth 1 \( -type f -o -type l \) -name '*.rules' 2>/dev/null | sort)
    for conf in etc/lvm/lvm.conf etc/lvm/lvmlocal.conf; do
      if [[ -f "${root}/${conf}" ]] && grep -q -E "$setting" "${root}/${conf}"; then
        echo "ERROR: /${conf} sets automatic activation off: an installed system would carry that setting to its disk" >&2
        return 1
      fi
    done
  fi
  LVM_NOTE="LVM rule switches nothing on at a live boot"
}

# The same check for a finished image: its initramfs file and its squashfs file
# (both may lie inside a mounted ISO). Only the parts of the squashfs the check
# reads are unpacked, into WORKDIR.
check_live_disks_of() {   # check_live_disks_of INITRAMFS SQUASHFS WORKDIR ; sets LVM_NOTE
  local initrd="$1" squashfs="$2" dir="$3"
  rm -rf "$dir"
  mkdir -p "$dir"
  list_initramfs "$initrd" "${dir}/initrd.list"
  [[ -s "${dir}/initrd.list" ]] || { echo "ERROR: the initramfs ${initrd} could not be read" >&2; return 1; }
  unsquashfs -n -f -d "${dir}/root" "$squashfs" \
    usr/sbin/lvm usr/lib/udev/rules.d usr/local/lib/udev/rules.d etc/udev/rules.d etc/lvm >/dev/null 2>&1 || true
  [[ -d "${dir}/root/usr/lib/udev/rules.d" ]] \
    || { echo "ERROR: the system inside ${squashfs} could not be read (no /usr/lib/udev/rules.d came out of it)" >&2; return 1; }
  check_live_disks_rule "$initrd" "${dir}/initrd.list" "$dir" "${dir}/root"
}

# The same check for an ISO file, which is loop-mounted read-only for the time of
# the check (so this needs the right to mount). WORKDIR is made and removed here;
# a mount an interrupted earlier check left in it is released first.
# The ISO is held against more than rule 1: everything that would make a system
# installed from it lack what the live system has stops it too. That is a kernel
# file in /boot that is a hard link (rule 4), an installer remove list that names
# packages, and packages needed by nothing (the installer's "autoremove" takes them
# out). Where a check could not be made, the note says so.
check_built_iso() {   # check_built_iso ISO WORKDIR ; sets LVM_NOTE, BOOT_NOTE, REMOVE_NOTE, INSTALL_NOTE, ACCOUNT_NOTE
  local iso="$1" dir="$2" rc=0 names brc=0 remove accounts
  BOOT_NOTE=""
  REMOVE_NOTE=""
  INSTALL_NOTE=""
  ACCOUNT_NOTE=""
  if mountpoint -q "${dir}/mnt" 2>/dev/null; then umount "${dir}/mnt" 2>/dev/null || umount -l "${dir}/mnt"; fi
  rm -rf "$dir"
  mkdir -p "${dir}/mnt"
  if ! mount -o loop,ro "$iso" "${dir}/mnt"; then
    echo "ERROR: ${iso} could not be opened to check it" >&2
    rmdir "${dir}/mnt" "$dir" 2>/dev/null || true
    return 1
  fi
  check_live_disks_of "${dir}/mnt/live/initrd.img" "${dir}/mnt/live/filesystem.squashfs" "${dir}/work" || rc=1
  names="$(linked_boot_files_of_image "${dir}/mnt/live/filesystem.squashfs" "${dir}/boot-files" 2> "${dir}/boot-files.err")" || brc=$?
  case "$brc" in
    0)
      if [[ -n "$names" ]]; then
        echo "ERROR: files in /boot of the image are hard links to the packaged files under /usr/lib/modules: $(tr '\n' ' ' <<< "$names")" >&2
        echo "       An installation with /boot on its own partition would lose the other name (apply-image-rules.sh, rule 4)." >&2
        rc=1
      else
        BOOT_NOTE="vmlinuz, config and System.map in /boot are files of their own"
      fi ;;
    2) BOOT_NOTE="no vmlinuz, config or System.map in /boot of the image, nothing to hold against rule 4" ;;
    *)
      echo "ERROR: the kernel's files in /boot of the image could not be held against rule 4: $(tr '\n' ' ' < "${dir}/boot-files.err" 2>/dev/null || true)" >&2
      rc=1 ;;
  esac
  remove="${dir}/mnt/live/filesystem.packages-remove"
  if [[ ! -e "$remove" ]]; then
    REMOVE_NOTE="the ISO has no /live/filesystem.packages-remove: the installer takes out the live-boot packages and nothing else"
  elif [[ -n "$(awk 'NF' "$remove")" ]]; then
    echo "ERROR: the installer's remove list (/live/filesystem.packages-remove) names $(awk 'NF' "$remove" | wc -l) packages:" >&2
    echo "       an installation would purge them, with everything that depends on them (hook 0450 empties it in a full build)." >&2
    rc=1
  else
    REMOVE_NOTE="the installer's remove list is empty"
  fi
  if names="$(unneeded_of_image "${dir}/mnt/live/filesystem.squashfs" "${dir}/unneeded" 2> "${dir}/unneeded.err")"; then
    if [[ -n "$names" ]]; then
      echo "ERROR: $(grep -c . <<< "$names") packages of the image are needed by nothing; the installer's \"apt-get autoremove\" would take" >&2
      echo "       them out of an installed system, which would then lack what the live system has: $(tr '\n' ' ' <<< "$names" | cut -c1-300)" >&2
      rc=1
    else
      INSTALL_NOTE="no package of the image is needed by nothing"
    fi
  else
    INSTALL_NOTE="not checked, which packages of the image nothing needs: $(tr '\n' ' ' < "${dir}/unneeded.err" 2>/dev/null || true)"
  fi
  if accounts="$(ordinary_accounts_of_image "${dir}/mnt/live/filesystem.squashfs")"; then
    if [[ -n "$accounts" ]]; then
      echo "ERROR: the image has an ordinary account ($(tr '\n' ' ' <<< "$accounts")): the installer would make no account for" >&2
      echo "       the person installing, and with root locked no one could log in to the installed system" >&2
      rc=1
    else
      ACCOUNT_NOTE="the image has no ordinary account, so the installer makes the one the person installing names"
    fi
  else
    rc=1
  fi
  umount "${dir}/mnt" 2>/dev/null || umount -l "${dir}/mnt" 2>/dev/null || true
  if ! mountpoint -q "${dir}/mnt" 2>/dev/null; then rm -rf "$dir"; fi      # never delete through a mount
  return "$rc"
}

# The accounts of the image's /etc/passwd with a uid from 1000 to 59999, one name a line;
# nothing when there is none. The installer makes the account the person installing names
# only when the copied system has no such account (user-setup's is_system_user), and root
# is locked: an image with one would give an installation no account anyone can log in to.
# Returns 1, with the reason, when /etc/passwd cannot be read from the squashfs.
ordinary_accounts_of_image() {   # ordinary_accounts_of_image SQUASHFS
  local passwd
  passwd="$(unsquashfs -cat "$1" etc/passwd 2>/dev/null || true)"
  if ! grep -q '^root:' <<< "$passwd"; then
    echo "ERROR: /etc/passwd could not be read from ${1}" >&2
    return 1
  fi
  awk -F: '$3 >= 1000 && $3 <= 59999 {print $1}' <<< "$passwd"
}

# The ISO's package list (/live/filesystem.packages, "name<TAB>version" as
# "dpkg-query -W" prints it) held against the package database inside the squashfs
# (/var/lib/dpkg/status). Prints the finding: one line of it starts with [OK] or [FAULT].
package_list_report() {   # package_list_report DPKG_STATUS PACKAGE_LIST
  python3 - "$1" "$2" <<'PYREPORT'
import sys

# What "dpkg-query -W" prints for a status file: every package that is not marked
# not-installed, as "name<TAB>version". The name carries its architecture where
# dpkg needs it to be unambiguous: Multi-Arch "same" packages and foreign ones.
status_path, list_path = sys.argv[1], sys.argv[2]
stanzas = open(status_path, encoding="utf-8", errors="replace").read().split("\n\n")
packages = []
for stanza in stanzas:
    fields = {}
    for line in stanza.splitlines():
        if line[:1] not in (" ", "\t") and ":" in line:
            key, _, value = line.partition(":")
            fields[key] = value.strip()
    if "Package" in fields:
        packages.append(fields)
native = next((p.get("Architecture", "") for p in packages if p["Package"] == "dpkg"), "")
inside = set()
for p in packages:
    if "not-installed" in p.get("Status", ""):
        continue
    arch = p.get("Architecture", "")
    name = p["Package"]
    if p.get("Multi-Arch") == "same" or (arch and arch not in ("all", native)):
        name += ":" + arch
    inside.add(name + "\t" + p.get("Version", ""))
listed = {line.rstrip("\n") for line in open(list_path, encoding="utf-8", errors="replace") if line.strip()}
only_inside = sorted(inside - listed)
only_listed = sorted(listed - inside)
print(f"  packages inside the squashfs: {len(inside)}; lines in /live/filesystem.packages: {len(listed)}")
if not only_inside and not only_listed:
    print("  [OK]    the ISO's package list is the list of the packages inside it")
else:
    print(f"  [FAULT] the ISO's package list is not true: {len(only_inside)} packages inside are not listed,")
    print(f"          {len(only_listed)} listed lines match nothing inside. A script installed packages into the image")
    print("          without writing /live/filesystem.packages again (manage.ps1 patch-packages writes it).")
    for line in only_inside[:8]:
        print("          not listed: " + line.replace("\t", " "))
    for line in only_listed[:8]:
        print("          not inside: " + line.replace("\t", " "))
PYREPORT
}

# What the installer on the ISO would purge from a system it has installed: the
# names in /live/filesystem.packages-remove that are packages of the image. A name
# with an architecture (libfoo:i386) is the package of that architecture only; a
# name without one is the package of that name whatever its architecture. Prints
# the finding.
remove_list_report() {   # remove_list_report REMOVE_LIST PACKAGE_LIST
  local remove="$1" packages="$2" names hit
  if [[ ! -e "$remove" ]]; then
    echo "  the ISO has no /live/filesystem.packages-remove: the installer removes the live-boot packages and nothing else"
    return 0
  fi
  names="$(awk 'NF {print $1}' "$remove" | sort -u)"
  if [[ -z "$names" ]]; then
    echo "  [OK]    the list is empty: an installed system keeps every package of the image"
    return 0
  fi
  if [[ ! -s "$packages" ]]; then
    echo "  [FAULT] the list names $(grep -c . <<< "$names") packages for the installer to purge, and the ISO has no package"
    echo "          list (/live/filesystem.packages) to tell which of them the image holds:"
    echo "          $(tr '\n' ' ' <<< "$names" | cut -c1-300)"
    return 0
  fi
  # The package list names a package with its architecture only where dpkg has to (Multi-Arch "same", foreign ones);
  # the installer's list may name a native package either way. The native architecture is the one most names carry.
  hit="$(awk -F'\t' '
    NR == FNR { full[$1] = 1; at = index($1, ":")
                if (at) { plain[substr($1, 1, at - 1)] = 1; seen[substr($1, at + 1)]++ } else { plain[$1] = 1; bare[$1] = 1 }
                next }
    !chosen   { chosen = 1; most = 0; for (arch in seen) if (seen[arch] > most) { most = seen[arch]; native = arch } }
    NF        { at = index($1, ":")
                if (!at) { if ($1 in plain) print $1; next }
                if ($1 in full) { print $1; next }
                if (substr($1, at + 1) == native && (substr($1, 1, at - 1) in bare)) print $1 }
  ' "$packages" <(printf '%s\n' "$names"))"
  if [[ -z "$hit" ]]; then
    echo "  [NOTE]  the list names $(grep -c . <<< "$names") packages, none of them a package of the image:"
    echo "          $(tr '\n' ' ' <<< "$names" | cut -c1-300)"
    return 0
  fi
  echo "  [FAULT] the list names $(grep -c . <<< "$names") packages, $(grep -c . <<< "$hit" || true) of them installed in the image:"
  echo "          the installer would purge them from an installed system, with everything that depends on them."
  echo "          $(tr '\n' ' ' <<< "$hit" | cut -c1-300)"
  echo "          (manage.ps1 patch-packages and hook 0450 write the list empty.)"
}

# What "apt-get autoremove" would take out of an image: packages that came in to
# satisfy another package and that nothing needs any more (a library that an upgrade
# replaced by one with a new name). The installer on the ISO runs it on a system it
# has installed, after its purge, so each of them is a package the live system has
# and an installed one has not. apt itself answers, from the image's own package
# database, its marks and its apt settings; nothing of the image is run.
#   unneeded_of_root ROOT WORKDIR      ROOT holds var/lib/dpkg/status and, where the
#                                      image has them, var/lib/dpkg/arch,
#                                      var/lib/apt/extended_states, etc/apt/apt.conf.d,
#                                      etc/apt/apt.conf
#   unneeded_of_image SQUASHFS WORKDIR reads those out of a squashfs first
# Both print the names, one a line, and return 1 (with the reason on stderr) when
# apt could not tell.
unneeded_of_root() {
  local root="$1" work="$2" status states parts main conf arch native="" opts=()
  [[ -s "${root}/var/lib/dpkg/status" ]] || { echo "no package database (var/lib/dpkg/status) to read" >&2; return 1; }
  command -v apt-get >/dev/null 2>&1 || { echo "there is no apt-get on this machine to ask" >&2; return 1; }
  mkdir -p "${work}/lists/partial" "${work}/cache/archives/partial" "${work}/no-parts"
  # apt reads a path that does not start with "/" as lying under its own folders.
  root="$(cd "$root" && pwd)" || return 1
  work="$(cd "$work" && pwd)" || return 1
  status="${root}/var/lib/dpkg/status"
  states="${root}/var/lib/apt/extended_states"
  [[ -f "$states" ]] || { states="${work}/extended_states"; : > "$states"; }   # no marks: every package was asked for
  parts="${root}/etc/apt/apt.conf.d"
  [[ -d "$parts" ]] || parts="${work}/no-parts"
  main="${root}/etc/apt/apt.conf"
  [[ -f "$main" ]] || main=/dev/null
  # apt reads its settings before its command line: the image's own settings are
  # named in a file apt reads first, and this machine's settings are left out.
  conf="${work}/apt.conf"
  printf 'Dir::Etc::main "%s";\nDir::Etc::parts "%s";\n' "$main" "$parts" > "$conf"
  opts=(-o "Dir::State::status=${status}" -o "Dir::State::extended_states=${states}"
        -o "Dir::State::lists=${work}/lists" -o "Dir::Cache=${work}/cache"
        -o "Dir::Etc::sourcelist=/dev/null" -o "Dir::Etc::sourceparts=/dev/null"
        -o "Dir::Etc::preferences=/dev/null" -o "Dir::Etc::preferencesparts=/dev/null"
        -o "Debug::NoLocking=1")
  # The architectures are the image's, not this machine's: dpkg keeps them in
  # var/lib/dpkg/arch once a second one was added (its own first); an image with one
  # architecture has no such file, and its own is the one its dpkg package is of.
  if [[ -s "${root}/var/lib/dpkg/arch" ]]; then
    cp "${root}/var/lib/dpkg/arch" "${work}/architectures"
  else
    awk -v RS= '/(^|\n)Package: dpkg(\n|$)/ && /(^|\n)Status: [a-z]+ ok installed/ {
                  if (match($0, /(^|\n)Architecture: [^\n]+/)) { a = substr($0, RSTART, RLENGTH); sub(/.*: /, "", a); print a; exit } }' \
      "$status" > "${work}/architectures"
  fi
  while read -r arch; do
    [[ -n "$arch" ]] || continue
    [[ -n "$native" ]] || { native="$arch"; opts+=(-o "APT::Architecture=${arch}"); }
    opts+=(-o "APT::Architectures::=${arch}")
  done < "${work}/architectures"
  [[ -n "$native" ]] || { echo "the architecture of the image could not be read from its package database" >&2; return 1; }
  if ! APT_CONFIG="$conf" apt-get -s "${opts[@]}" autoremove > "${work}/autoremove.log" 2>&1; then
    echo "apt could not work it out: $(grep -E '^[EW]:' "${work}/autoremove.log" | head -n 2 | tr '\n' ' ')" >&2
    return 1
  fi
  # "Remv name [version]", or "Purg name [version]" where the image's apt purges what it removes.
  sed -n 's/^\(Remv\|Purg\) \([^ ]*\).*/\2/p' "${work}/autoremove.log" | sort -u
}

unneeded_of_image() {
  local sq="$1" work="$2"
  rm -rf "$work"
  mkdir -p "${work}/root"
  unsquashfs -n -f -d "${work}/root" "$sq" var/lib/dpkg/status var/lib/dpkg/arch var/lib/apt/extended_states \
    etc/apt/apt.conf.d etc/apt/apt.conf > /dev/null 2>&1 || true
  [[ -s "${work}/root/var/lib/dpkg/status" ]] \
    || { echo "the package database could not be read from the squashfs" >&2; return 1; }
  # Without the marks every package would count as asked for, and nothing would be named.
  if unsquashfs -l -d "" "$sq" var/lib/apt/extended_states 2>/dev/null | grep -q -x -F "/var/lib/apt/extended_states" \
     && [[ ! -f "${work}/root/var/lib/apt/extended_states" ]]; then
    echo "the squashfs holds var/lib/apt/extended_states, but it could not be read" >&2
    return 1
  fi
  unneeded_of_root "${work}/root" "$work"
}

# Prints the finding for an ISO's squashfs: one line of it starts with [OK], [FAULT] or [NOTE].
unneeded_report() {   # unneeded_report SQUASHFS WORKDIR
  local names why
  if ! names="$(unneeded_of_image "$1" "$2" 2> "${2}.err")"; then
    why="$(tr '\n' ' ' < "${2}.err" 2>/dev/null || true)"
    rm -f "${2}.err"
    echo "  [NOTE]  not checked, which packages of the image nothing needs: ${why:-no reason given}"
    return 0
  fi
  rm -f "${2}.err"
  if [[ -z "$names" ]]; then
    echo "  [OK]    no package of the image is needed by nothing: the installer's \"apt-get autoremove\" takes nothing out"
    return 0
  fi
  echo "  [FAULT] $(grep -c . <<< "$names") packages of the image are needed by nothing. The installer takes them out of a system"
  echo "          it has installed (\"apt-get autoremove\"), so that system would lack them and the live one has them:"
  echo "          $(tr '\n' ' ' <<< "$names" | cut -c1-300)"
  echo "          (manage.ps1 patch-packages takes out what its own upgrades leave that way.)"
}

# Rule 4 of apply-image-rules.sh: no file in /boot is a hard link. The installer
# copies the system with tar, and tar cannot link across file systems: with /boot
# on its own partition, the other name of such a file never reaches the disk.
#   linked_boot_files ROOT            for an unpacked system: prints the files of
#                                     ROOT/boot that have a second name, one a line
#   linked_boot_files_of_image SQUASHFS WORKDIR
#                                     for a squashfs: takes out vmlinuz, config and
#                                     System.map in /boot and their packaged partners
#                                     under /usr/lib/modules, and prints those of /boot
#                                     that came out with a second name. (A second name
#                                     of another file of /boot, or one elsewhere, is
#                                     not seen this way; the kernel's hook makes only
#                                     these.) Returns 1, with the reason, when the
#                                     squashfs could not be read or not every one of
#                                     those files came out, and 2 when /boot of the
#                                     image holds none of them.
linked_boot_files() {
  local root="${1%/}"
  [[ -d "${root}/boot" ]] || return 0
  find "${root}/boot" -xdev -type f -links +1 -printf '/boot/%P\n' | sort
}

KERNEL_FILES=('boot/vmlinuz-*' 'boot/config-*' 'boot/System.map-*'
              'usr/lib/modules/*/vmlinuz' 'usr/lib/modules/*/config' 'usr/lib/modules/*/System.map')
linked_boot_files_of_image() {
  local sq="$1" work="$2" listed path missing=""
  rm -rf "$work"
  mkdir -p "$work"
  if ! listed="$(unsquashfs -l -d "" "$sq" "${KERNEL_FILES[@]}" 2>/dev/null)"; then
    echo "the squashfs could not be read" >&2
    return 1
  fi
  listed="$(grep -E '^/boot/(vmlinuz|config|System\.map)-[^/]+$|^/usr/lib/modules/[^/]+/(vmlinuz|config|System\.map)$' <<< "$listed" || true)"
  grep -q '^/boot/' <<< "$listed" || return 2
  unsquashfs -n -f -d "${work}/root" "$sq" "${KERNEL_FILES[@]}" > /dev/null 2>&1 || true
  while IFS= read -r path; do
    [[ -e "${work}/root${path}" || -L "${work}/root${path}" ]] || missing+=" ${path}"
  done <<< "$listed"
  if [[ -n "$missing" ]]; then
    echo "not every kernel file came out of the squashfs:${missing}" >&2
    return 1
  fi
  linked_boot_files "${work}/root"
}

# Prints the finding for an ISO's squashfs: one line of it starts with [OK], [FAULT] or [NOTE].
boot_files_report() {   # boot_files_report SQUASHFS WORKDIR
  local names why brc=0
  names="$(linked_boot_files_of_image "$1" "$2" 2> "${2}.err")" || brc=$?
  why="$(tr '\n' ' ' < "${2}.err" 2>/dev/null || true)"
  rm -f "${2}.err"
  if (( brc == 2 )); then
    echo "  [NOTE]  there is no vmlinuz, config or System.map in /boot of the image: nothing to hold against rule 4"
    return 0
  elif (( brc != 0 )); then
    echo "  [NOTE]  not checked, whether the kernel in /boot is a file of its own: ${why:-no reason given}"
    return 0
  fi
  if [[ -z "$names" ]]; then
    echo "  [OK]    vmlinuz, config and System.map in /boot are files of their own: an installation with /boot on its own"
    echo "          partition gets them and their packaged copies under /usr/lib/modules whole"
    return 0
  fi
  echo "  [FAULT] $(grep -c . <<< "$names") files in /boot are hard links to the packaged files under /usr/lib/modules:"
  echo "          $(tr '\n' ' ' <<< "$names" | cut -c1-300)"
  echo "          The installer copies the system with tar; with /boot on its own partition (LVM, encrypted disk) the"
  echo "          installed system lacks the packaged files, and a kernel removed later stays in /boot."
  echo "          (apply-image-rules.sh, rule 4, makes them files of their own.)"
}
