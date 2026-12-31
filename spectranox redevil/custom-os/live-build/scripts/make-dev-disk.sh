#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# make-dev-disk.sh [options] BASE_ISO OUT_DIR
# make-dev-disk.sh --check OUT_DIR BASE_ISO
# -----------------------------------------------------------------------------
# Testing without building an ISO (the owner, 2026-12-24: "dont directly create
# iso file, first lets develop complete os like in testing mode ... once i say
# everything is done for version one we can then bake and build iso").
#
# A bake (patch-iso-packages.sh) takes about an hour and writes 13 GB. This
# script lays the project as it is now over the system inside the LAST image and
# writes that as two small files. A virtual machine with those two and the last
# image attached starts with the current code.
#
#   OUT_DIR/changes.img   a raw disk with one ext4 file system labelled
#                         "persistence": everything this run changed in the
#                         system, laid out as live-boot expects it
#                         (persistence.conf "/ union", rw/ = the upper layer of
#                         the overlay over the image's squashfs, work/). Files
#                         the run took away are kept as the overlay's own marks.
#   OUT_DIR/boot.iso      a small boot disc (grub-mkrescue): the image's kernel,
#                         the initramfs this run built, the image's own
#                         initramfs, the installer start files as a bake would
#                         write them (debrand_iso.py), and a menu.
#   OUT_DIR/manifest.txt  the base image, what each step printed, what is on the
#                         changes disk, the menu, the SHA-256 of every project
#                         file the run read.
#
# WHAT IS TESTED IS WHAT A BAKE MAKES. The system is changed by the package
# patch's own code: patch-iso-packages.sh is read as a library and its functions
# are called, in its order. Of its steps this run does:
#
#   step 4   the loading animation (apply-boot-animation.sh,
#            install-plymouth-boot-sync.sh), apply-image-rules.sh,
#            enable_cryptsetup_in_initramfs, then "update-initramfs -u" inside
#            the system (chroot, the patch's in_root) and the patch's checks of
#            the result: check_initramfs against the image's own initramfs,
#            check_live_disks_rule, the whole loading animation and nothing of
#            an earlier one, cryptsetup when the menu offers encrypted
#            persistence
#   step 5   hold_kernel_packages
#   step 5a  install_home_screen, install_programs
#   step 5b  debrand_image.py (stops on anything its --check still lists)
#            clear_leftovers, clear_new_bytecode
#   step 5c  package_settings.py and its --check, logs_after,
#            boot_files_are_their_own, the look for the builder's name,
#            updatedb, logs_are_as_before, leftovers_are_as_before, leave_root
#   step 6   the guard: apply-guard.sh and sign-manifest.sh, and the check that
#            the signed manifest holds the home screen and the AI command
#   step 7   iso_maps (debrand_iso.py), for the installer start files; the
#            files a finished image must hold (MUST_HAVE)
#
# The initramfs is built where the patch builds it: after the loading animation
# and the image rules are in, and BEFORE the project's other parts go in (step 4
# comes before step 5a). A file that step 5a installs and that the initramfs
# copies (the udev rule of the protocol command) is therefore in the new
# initramfs as the last image has it, exactly as in a bake built on that image.
#
# What of the patch is NOT done here, and why:
#   * no package is installed, upgraded or removed (step 3: that is the hour).
#     Instead the names the build lists ask for (--print-names) are held
#     against what the image has, and the run stops, naming them, when one is
#     missing or when a package that live-build/apt rules out is installed: a
#     test on such an image would not show the system the lists describe.
#     The never-install rules themselves are written into the system, as step 3
#     writes them.
#   * what only undoes or judges an install, by the patch's own names:
#       undo_diversions, check_diversions_gone   nothing was diverted
#       keep_changes_before, keep_changes_after  they put back what an UPGRADE
#                                                wrote over ("dpkg --verify" of
#                                                the whole image takes minutes)
#       purge_new_themes                         no package came in
#       switched_on, switch_off_as_build         units a NEW package switched on
#       nothing_left_unneeded                    no package state changes
#       etc_changed                              a record of the install;
#                                                manifest.txt lists every file
#                                                this run wrote instead
#     and policy-rc.d, resolv.conf and the apt lists, which only an install moves
#   * what belongs to the ISO file: the squashfs, the package list, the
#     installer's remove list, the checksum lists, xorriso, signing the ISO
#   * three helpers the patch defines inside its run, not among its functions
#     (root_kernels, same_kernel, installed_in_root): they are repeated here
#     word for word, and llm/test_dev_machine.py holds them against the patch
#   * guard-root.sh is not called as a file: it reads the project from its
#     fixed place. Its two commands are run in its order with the folders this
#     run reads (apply-guard.sh, sign-manifest.sh). The space check it makes
#     before them is made at the start of this run, and deleted space is handed
#     back at its end.
#
# THE GUARD. By default the system is for tests only, exactly as
# make-boot-test-disk.sh makes it: its settings point at a stand-in licence
# server (--server, default http://10.0.2.2:18081, this PC as a VirtualBox NAT
# guest sees it: run scripts/mock-license-server.py 18081 there) and at no other
# address, and the manifest is signed with a test key kept on the work volume,
# never with the vendor key. A test never reaches the real licence database.
# --real-guard keeps the real settings and signs with the vendor key
# (--keys DIR, default /build/keys): for a machine the owner activates with a
# real key.
#
# THE PROJECT IS READ ONCE. Its folders are copied to the work folder first and
# every step reads that copy, so an edit made while the run works cannot give a
# disk that is half old and half new. manifest.txt lists the copy's SHA-256s.
#
# --check OUT_DIR BASE_ISO lays changes.img over the image's system, read-only,
# and makes the checks a bake makes on a finished system, against the project as
# it is at that moment: debrand_image.py --check, package_settings.py --check,
# the files MUST_HAVE names, the loading animation, the home screen and the AI
# command equal to the project's files, the initramfs checks, the guard's
# signature, the boot disc.
# One line a check, OK or FAULT; the status is 1 when any is FAULT. A NOTE at
# the end names the project's scripts and lists that have changed since the run.
#
# Options:
#   --real-guard        real settings, signed with the vendor key
#   --keys DIR          where the vendor key is (with --real-guard)
#   --server URL        the stand-in licence server of a test system
#   --room MB           free room on the changes disk for the running system
#                       (default 1024; a live system writes everything there)
#   --append "OPTIONS"  kernel options added to every entry of the boot disc
#                       (for instance maxcpus=2 for VirtualBox on Hyper-V)
#
# Runs as root in the privileged kali-builder container. Everything is mounted
# in a mount namespace of its own, so nothing stays mounted however the run
# ends, and the work folder (SPECTRANOX_DEV_WORK, default /lb-work/dev-work) is
# deleted from outside that namespace, where nothing of it is mounted. OUT_DIR
# changes only when a run has finished: an earlier result stays until then.
# One run at a time (/lb-work/dev-work.lock). No ISO is written or changed.
#
# SPECTRANOX_DEV_WITHOUT_PACKAGES=1  make the disk although the image lacks
#                                    packages the lists ask for; manifest.txt
#                                    and --check then say which
# SPECTRANOX_DEV_KEEP_WORK=1         keep the work folder (to look at a failure)
# SPECTRANOX_DEV_TEST_KEYS=DIR       where the test key is kept
#                                    (default /lb-work/dev-test-keys)
# =============================================================================

SCRIPTS="${SCRIPTS:-/workspace/live-build/scripts}"
SECURITY="${SECURITY:-/workspace/live-build/security}"
HOME_UI="${HOME_UI:-/workspace/live-build/home-ui}"
LLM_DIR="${LLM_DIR:-/workspace/llm}"
LB_DIR="${LB_DIR:-/workspace/live-build}"
CONFIG_FILE="${OS_CONFIG_FILE:-/workspace/os-config.env}"
LISTS_DIR="${LISTS_DIR:-/workspace/live-build/package-lists}"
APT_RULES_DIR="${APT_RULES_DIR:-/workspace/live-build/apt}"
BOOT_ANIMATION="${BOOT_ANIMATION:-/workspace/live-build/boot-animation/theme}"   # the loading animation (script and pieces)

DEV_SELF="${BASH_SOURCE[0]}"
DEV_WORK="${SPECTRANOX_DEV_WORK:-/lb-work/dev-work}"
DEV_TEST_KEYS="${SPECTRANOX_DEV_TEST_KEYS:-/lb-work/dev-test-keys}"
DEV_FILES=(changes.img boot.iso manifest.txt)
# The project's scripts and settings a run works with (beside the build lists, the rules of
# live-build/apt and os-config.env): asked for before a run starts, and named by the check
# when one of them has changed since.
DEV_USED_SCRIPTS=(make-dev-disk.sh patch-iso-packages.sh image-checks.sh build-params.sh hw-thresholds.env light-initrd-trim.sh
                  apply-os-optimizations.sh build-light-initrd.sh apply-boot-animation.sh install-plymouth-boot-sync.sh
                  apply-on-demand-services.sh apply-image-rules.sh apply-home-ui.sh apply-doomsday.sh
                  apply-redevil.sh apply-astrarex.sh apply-fast-start.sh
                  debrand_image.py package_settings.py apply-guard.sh apply-control.sh apply-union-tools.sh sign-manifest.sh debrand_iso.py)
DEV_USED_SECURITY=(space-guard.sh guard.json control.json)
DEV_STEPS=9
DEV_FUSE_PID=""
DEV_RECORD=""
DEV_FAULTS=0

# The entries of the boot disc, in this order; the first one starts by itself.
DEV_T_TEST="Spectranox OS (test)"
DEV_T_PLAIN="Spectranox OS (test, no changes disk)"
DEV_T_FORENSIC="Forensic mode"
DEV_T_INSTALL="Installer"
DEV_T_TEXT="Installer (text)"
DEV_T_NOSCREEN="Spectranox OS (test, without the licence screen)"

dev_help() {     # the header of this file
  local src="$DEV_SELF"
  [[ -f "$src" ]] || src="${SCRIPTS}/make-dev-disk.sh"
  awk 'NR >= 4 && /^#/ { sub(/^# ?/, ""); print; next } NR > 4 { exit }' "$src"
}

dev_fail() { echo "ERROR: $*" >&2; exit 1; }

# What a step prints goes to the screen and into the record that manifest.txt carries.
dev_say() {
  echo "$*"
  if [[ -n "$DEV_RECORD" ]]; then echo "$*" >> "$DEV_RECORD"; fi
}

dev_note() {     # a command's output, piped through: shown and recorded
  if [[ -n "$DEV_RECORD" ]]; then tee -a "$DEV_RECORD"; else cat; fi
}

dev_step() {     # dev_step NUMBER TITLE
  DEV_STEP_AT="$(date -u +%s)"
  echo "${1} (${2})" > "${WORK}/step"
  dev_say ""
  dev_say "=== [test media ${1}/${DEV_STEPS}] ${2} ==="
}

dev_took() {     # how long the step took
  dev_say "  (this step took $(( $(date -u +%s) - DEV_STEP_AT )) s)"
}

# --- the three helpers the patch defines inside its run ------------------------------
# Word for word as in patch-iso-packages.sh (steps 2 and 5); they are not among its
# functions, so reading it as a library does not bring them.
root_kernels() { ( cd "${SQ}/boot" && ls -1 vmlinuz-* 2>/dev/null || true ) | tr '\n' ' '; }
same_kernel() {   # the image holds the kernel the ISO boots, and no other
  [[ "$(root_kernels)" == "vmlinuz-${KVER} " ]] && cmp -s "${MNT}/live/vmlinuz" "${SQ}/boot/vmlinuz-${KVER}"
}
installed_in_root() {
  [[ "$(dpkg-query --admindir "${SQ}/var/lib/dpkg" -W -f='${db:Status-Status}' "$1" 2>/dev/null || true)" == "installed" ]]
}

# --- the package patch, read as a library -----------------------------------------------
# Its functions and nothing else: it returns before its run when it is read from another
# script. It is given one word, so that an option of this script (-h) is not taken for one
# of its own.
dev_load_patch() {     # dev_load_patch FOLDER_FOR_THE_COPY
  local lib="${1}/patch-library.sh" f
  [[ -f "${SCRIPTS}/patch-iso-packages.sh" ]] || { echo "ERROR: missing ${SCRIPTS}/patch-iso-packages.sh" >&2; return 1; }
  sed 's/\r$//' "${SCRIPTS}/patch-iso-packages.sh" > "$lib"
  export OS_CONFIG_FILE="$CONFIG_FILE" LISTS_DIR APT_RULES_DIR SCRIPTS SECURITY HOME_UI LLM_DIR LB_DIR BOOT_ANIMATION
  # shellcheck disable=SC1090
  source "$lib" --read-as-a-library
  for f in set_work in_root leave_root clear_root root_processes load_config package_names install_home_screen \
           install_programs install_browser_and_astrarex same_as_source enable_cryptsetup_in_initramfs hold_kernel_packages leftovers_before \
           clear_leftovers pyc_now clear_new_bytecode logs_after logs_are_as_before leftovers_are_as_before \
           boot_files_are_their_own name_leaks check_initramfs iso_maps list_initramfs count_in check_live_disks_rule \
           linked_boot_files; do
    declare -F "$f" >/dev/null \
      || { echo "ERROR: patch-iso-packages.sh no longer has the function ${f}: this script must follow it" >&2; return 1; }
  done
}

# The lines of patch-iso-packages.sh that say which files a finished image must hold. The
# file is read to its end: leaving at the last line of the list would close the pipe while
# sed still writes, and the run (pipefail) would stop on that.
dev_must_have_block() {
  sed 's/\r$//' "${SCRIPTS}/patch-iso-packages.sh" \
    | awk '/^MUST_HAVE=\(/ && !seen { on = 1; seen = 1 } on && /^(# Boot records|note_if_checked)/ { on = 0 } on { print }'
}

# Those files, one a line. RULE_FILES and SETTINGS_UNITS are read as the caller set them.
dev_must_have() {
  local block unit
  local -a MUST_HAVE=()
  block="$(dev_must_have_block)"
  if [[ "$block" != MUST_HAVE=\(* ]] || grep -v -q -E '^(MUST_HAVE(\+)?=\(|[[:space:]]+[A-Za-z0-9"$]|for unit in |done$|if \[\[ |fi$)' <<< "$block"; then
    echo "ERROR: the list of files an image must hold was not found in patch-iso-packages.sh as this script reads it" >&2
    return 1
  fi
  # The list names Spectranox's own programs through product_files (image-checks.sh), which
  # the patch reads when it is loaded; where it was not loaded, the file is read here.
  if ! declare -F product_files >/dev/null; then
    [[ -f "${SCRIPTS}/image-checks.sh" ]] || { echo "ERROR: missing ${SCRIPTS}/image-checks.sh" >&2; return 1; }
    # shellcheck source=image-checks.sh
    source <(sed 's/\r$//' "${SCRIPTS}/image-checks.sh")
  fi
  eval "$block"
  printf '%s\n' "${MUST_HAVE[@]}"
}

# --- the packages: held against the build lists, never installed here ---------------------
# The names as look_at_packages reads them after an install: installed, or installed and held.
dev_installed_packages() {     # dev_installed_packages ROOT
  dpkg-query --admindir "${1}/var/lib/dpkg" -W -f='${db:Status-Abbrev} ${Package} ${Version}\n' \
    | awk '$1 == "ii" || $1 == "hi" {print $2}' | sort -u
}

# dev_compare_packages ROOT OUT: what the lists ask for (asked.txt), what the system has
# (installed.txt), what it lacks (missing.txt), what live-build/apt rules out (ruled-out.txt)
# and which of those it has all the same (ruled-in.txt).
dev_compare_packages() {
  local root="$1" out="$2" pref name
  load_config || return 1
  package_names > "${out}/asked.txt" || return 1
  dev_installed_packages "$root" > "${out}/installed.txt" \
    || { echo "ERROR: the package database of the system could not be read (${root}/var/lib/dpkg)" >&2; return 1; }
  [[ -s "${out}/installed.txt" ]] \
    || { echo "ERROR: the package database of the system names no installed package (${root}/var/lib/dpkg)" >&2; return 1; }
  comm -23 "${out}/asked.txt" "${out}/installed.txt" > "${out}/missing.txt"
  : > "${out}/ruled-out.txt"
  for pref in "${APT_RULES_DIR}"/*.pref; do
    [[ -f "$pref" ]] || continue
    sed 's/\r$//' "$pref" | sed -n 's/^Package:[[:space:]]*//p' | tr -s ' \t' '\n' | { grep -v '^$' || true; } >> "${out}/ruled-out.txt"
  done
  : > "${out}/ruled-in.txt"
  while IFS= read -r name; do
    if grep -q -x -F -- "$name" "${out}/installed.txt"; then echo "$name" >> "${out}/ruled-in.txt"; fi
  done < "${out}/ruled-out.txt"
}

# The never-install rules go where step 3 of the patch puts them (the same commands). Sets RULE_FILES.
dev_write_rule_files() {
  local pref
  RULE_FILES=()
  mkdir -p "${SQ}/etc/apt/preferences.d"
  for pref in "${APT_RULES_DIR}"/*.pref; do
    [[ -f "$pref" ]] || continue
    sed 's/\r$//' "$pref" > "${SQ}/etc/apt/preferences.d/$(basename "$pref")"
    chmod 644 "${SQ}/etc/apt/preferences.d/$(basename "$pref")"
    RULE_FILES+=("etc/apt/preferences.d/$(basename "$pref")")
  done
}

# --- mounting, and letting go ----------------------------------------------------------------
# The image's system is read through squashfuse (the WSL kernel cannot mount a zstd squashfs
# itself). It runs in the foreground mode as a child of this run, so that it is collected
# when its folder is unmounted and no ended process stays behind.
dev_squashfuse() {     # dev_squashfuse SQUASHFS DIR
  local i
  if ! command -v squashfuse >/dev/null; then
    mount -t squashfs -o loop,ro "$1" "$2" || { echo "ERROR: the system inside the image could not be opened" >&2; return 1; }
    return 0
  fi
  squashfuse -f "$1" "$2" 9>&- &
  DEV_FUSE_PID=$!
  for i in $(seq 1 200); do
    if mountpoint -q "$2" 2>/dev/null; then return 0; fi
    kill -0 "$DEV_FUSE_PID" 2>/dev/null || break
    sleep 0.1
  done
  echo "ERROR: the system inside the image could not be opened (squashfuse ${1})" >&2
  return 1
}

# An image file, mounted through a loop device. The builder has a handful of loop devices and
# other jobs use them at the same time: a mount that finds none free is tried again for a while.
dev_mount_loop() {     # dev_mount_loop OPTIONS FILE DIR
  local try err=""
  for try in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
    if err="$(mount -o "$1" "$2" "$3" 2>&1)"; then return 0; fi
    case "$err" in
      *"loop device"*|*"esource busy"*) sleep 1 ;;
      *) break ;;
    esac
  done
  echo "ERROR: ${2} could not be mounted: ${err}" >&2
  return 1
}

dev_unmount_all() {     # dev_unmount_all DIR: everything mounted below DIR, deepest first
  local dir="$1" m i
  while IFS= read -r m; do
    [[ -n "$m" ]] || continue
    umount "$m" 2>/dev/null || umount -l "$m" 2>/dev/null || true
  done < <(awk -v w="${dir}/" 'index($2, w) == 1 { print $2 }' /proc/self/mounts | sort -r)
  if [[ -n "$DEV_FUSE_PID" ]]; then
    for i in $(seq 1 50); do
      kill -0 "$DEV_FUSE_PID" 2>/dev/null || break
      sleep 0.1
    done
    kill "$DEV_FUSE_PID" 2>/dev/null || true
    wait "$DEV_FUSE_PID" 2>/dev/null || true
    DEV_FUSE_PID=""
  fi
}

dev_mounted_in() {     # dev_mounted_in DIR: what is mounted on DIR or below it, one a line; false when nothing is
  awk -v w="$1" '$2 == w || index($2, w "/") == 1 { print "  " $2; found = 1 } END { exit !found }' /proc/self/mounts
}

# This tool's own folder, emptied. Never while something in it is mounted: /dev of the
# container is bound inside the system while the run works.
dev_clear_folder() {     # dev_clear_folder DIR
  local dir="$1"
  [[ -d "$dir" ]] || return 0
  if dev_mounted_in "$dir" >/dev/null; then
    echo "ERROR: something in ${dir} is mounted, so nothing in it is deleted:" >&2
    dev_mounted_in "$dir" >&2 || true
    return 1
  fi
  find "$dir" -xdev -mindepth 1 -delete
}

# When the run inside its mount namespace has ended, that namespace and every mount in it
# are gone, unless a process of the run is still alive in it. Such a process is ended.
dev_reap_namespace() {     # dev_reap_namespace FILE_WITH_THE_NAMESPACE
  local ns="" mine p left="" try
  if [[ -s "$1" ]]; then ns="$(head -n 1 "$1")"; fi
  mine="$(readlink /proc/self/ns/mnt 2>/dev/null || true)"
  [[ "$ns" =~ ^mnt:\[[0-9]+\]$ && -n "$mine" && "$ns" != "$mine" ]] || return 0
  for try in 1 2 3 4 5 6 7 8; do
    left=""
    for p in /proc/[0-9]*; do
      if [[ "$(readlink "${p}/ns/mnt" 2>/dev/null || true)" == "$ns" ]]; then left+=" ${p#/proc/}"; fi
    done
    [[ -n "$left" ]] || return 0
    # shellcheck disable=SC2086
    if (( try < 4 )); then kill $left 2>/dev/null || true; else kill -9 $left 2>/dev/null || true; fi
    sleep 1
  done
  echo "WARNING: processes of the run are still alive and hold its mounts:${left}" >&2
  return 1
}

# The end of the part that runs inside the mount namespace, however it ends.
dev_inner_tidy() {
  local code=$?
  set +e
  if declare -F leave_root >/dev/null && [[ -n "${SQ:-}" && -d "${SQ:-}" ]]; then leave_root; fi
  dev_unmount_all "$WORK"
  if dev_mounted_in "$WORK" >/dev/null; then
    echo "WARNING: still mounted when the run ended (it goes with the run's mount namespace):" >&2
    dev_mounted_in "$WORK" >&2
  fi
  exit "$code"
}

# The mounts the patch gives the unpacked system before it runs anything inside it (its step 2).
dev_enter_root() {
  mount -t proc proc "${SQ}/proc"
  mount -t sysfs sysfs "${SQ}/sys"
  mount --bind /dev "${SQ}/dev"
  mount -t devpts devpts "${SQ}/dev/pts"
  mount -t tmpfs tmpfs "${SQ}/tmp"
  mount -t tmpfs tmpfs "${SQ}/run"
}

# --- the project, read once ------------------------------------------------------------------
dev_copy_tree() { ( cd "$1" && tar --exclude='__pycache__' -cf - . ) | ( cd "$2" && tar -xf - ); }

# dev_freeze_project DEST: live-build/, llm/ and os-config.env as they are now, under DEST.
# A folder that is named on its own (SCRIPTS, HOME_UI ...) goes where the others expect it.
dev_freeze_project() {
  local dest="$1" pair part src
  for src in "$LB_DIR" "$LLM_DIR" "$SCRIPTS" "$HOME_UI" "$SECURITY" "$APT_RULES_DIR" "$LISTS_DIR" "$BOOT_ANIMATION"; do
    [[ -d "$src" ]] || { echo "ERROR: the project folder ${src} is missing" >&2; return 1; }
  done
  [[ -f "$CONFIG_FILE" ]] || { echo "ERROR: missing OS config file at ${CONFIG_FILE}" >&2; return 1; }
  mkdir -p "${dest}/live-build" "${dest}/llm"
  dev_copy_tree "$LB_DIR" "${dest}/live-build"
  # The animation's last picture lies beside its theme folder (apply-boot-animation.sh): the folder above goes.
  for pair in "scripts:${SCRIPTS}" "home-ui:${HOME_UI}" "security:${SECURITY}" "apt:${APT_RULES_DIR}" "package-lists:${LISTS_DIR}" \
              "boot-animation:$(dirname "$BOOT_ANIMATION")"; do
    part="${pair%%:*}"
    src="${pair#*:}"
    if [[ "$(realpath -m -- "$src")" != "$(realpath -m -- "${LB_DIR}/${part}")" ]]; then
      rm -rf "${dest:?}/live-build/${part}"
      mkdir -p "${dest}/live-build/${part}"
      dev_copy_tree "$src" "${dest}/live-build/${part}"
    fi
  done
  dev_copy_tree "$LLM_DIR" "${dest}/llm"
  cp "$CONFIG_FILE" "${dest}/os-config.env"
}

dev_project_sums() {     # dev_project_sums COPY: "sha256  path" of every file of the copy
  ( cd "$1" && find live-build llm os-config.env -type f ! -path '*/__pycache__/*' -print0 | LC_ALL=C sort -z | xargs -0 -r sha256sum )
}

# What the patch asks for at its start, before anything is opened: every source it copies.
dev_need_project() {
  local f
  for f in "${DEV_USED_SCRIPTS[@]}"; do
    [[ -f "${SCRIPTS}/${f}" || "$f" == "make-dev-disk.sh" ]] || { echo "ERROR: missing ${SCRIPTS}/${f}" >&2; return 1; }
  done
  for f in spectranox.plymouth spectranox.script; do
    [[ -f "${BOOT_ANIMATION}/${f}" ]] || { echo "ERROR: missing ${BOOT_ANIMATION}/${f} (the loading animation)" >&2; return 1; }
  done
  for f in "${DEV_USED_SECURITY[@]}"; do
    [[ -f "${SECURITY}/${f}" ]] || { echo "ERROR: missing ${SECURITY}/${f}" >&2; return 1; }
  done
  for f in spectranox-shell.py spectranox-shell installer/finish-install-free-user-name.sh installer/spectranox-installer.templates; do
    [[ -f "${HOME_UI}/${f}" ]] || { echo "ERROR: missing ${HOME_UI}/${f}" >&2; return 1; }
  done
  for f in spectranox-protocol.py spectranox_doomsday.py spectranox_guard.py; do
    [[ -f "${LLM_DIR}/${f}" ]] || { echo "ERROR: missing ${LLM_DIR}/${f}" >&2; return 1; }
  done
}

dev_need_tools() {     # dev_need_tools TOOL...
  local t
  for t in "$@"; do
    command -v "$t" >/dev/null || { echo "ERROR: ${t} required (run this in the kali-builder container)" >&2; return 1; }
  done
}

# --- the changes disk -------------------------------------------------------------------------
# What a folder's content needs on an ext4 file system with 4 KiB blocks: "KiB INODES".
dev_content_need() {     # dev_content_need FOLDER
  python3 - "$1" <<'PY'
import os
import stat
import sys

top = sys.argv[1]
blocks, inodes, seen = 2, 1, set()
for dp, ds, fs in os.walk(top):
    names = 0
    for n in ds + fs:
        st = os.lstat(os.path.join(dp, n))
        names += 12 + len(os.fsencode(n))
        key = (st.st_dev, st.st_ino)
        if key in seen:                      # a second name of a file already counted
            continue
        seen.add(key)
        inodes += 1
        if stat.S_ISREG(st.st_mode):
            data = (st.st_size + 4095) // 4096
            blocks += data + data // 30000 + 1
        elif stat.S_ISLNK(st.st_mode) and st.st_size >= 60:
            blocks += 1
    blocks += 2 + names // 2500              # the folder itself, and a block for the overlay's notes on it
print(blocks * 4, inodes)
PY
}

# dev_make_image FOLDER IMAGE ROOM_MB: IMAGE becomes an ext4 file system labelled "persistence"
# that holds FOLDER's content (special files and extended attributes included: the overlay's
# marks for a file that was taken away and for a folder that was replaced) and ROOM_MB of free
# room. Its size comes from the content. Sets DEV_IMG_KB, DEV_IMG_FREE_KB and DEV_IMG_NEED_KB.
dev_make_image() {
  local stage="$1" img="$2" room_kb=$(( $3 * 1024 )) need_kb inodes count journal_mb size_kb try log="${2}.mke2fs.log" free
  read -r need_kb inodes < <(dev_content_need "$stage") || true
  [[ "${need_kb:-}" =~ ^[0-9]+$ && "${inodes:-}" =~ ^[0-9]+$ ]] \
    || { echo "ERROR: the content of ${stage} could not be measured" >&2; return 1; }
  count=$(( inodes + inodes / 10 + 512 + room_kb / 16 ))
  journal_mb=4
  if (( need_kb + room_kb >= 2 * 1024 * 1024 )); then journal_mb=64
  elif (( need_kb + room_kb >= 1024 * 1024 )); then journal_mb=32
  elif (( need_kb + room_kb >= 128 * 1024 )); then journal_mb=16
  fi
  size_kb=$(( need_kb + room_kb + count / 4 + journal_mb * 1024 ))
  size_kb=$(( size_kb + size_kb / 50 + 8 * 1024 ))
  for try in 1 2 3 4 5 6; do
    rm -f "$img"
    truncate -s "${size_kb}K" "$img"
    if mke2fs -q -F -t ext4 -b 4096 -N "$count" -J "size=${journal_mb}" -L persistence -d "$stage" "$img" > "$log" 2>&1; then
      break
    fi
    if (( try == 6 )) || ! grep -q -i -E 'no space|could not allocate|not enough space|too small' "$log"; then
      echo "ERROR: the changes disk could not be written (mke2fs):" >&2
      tail -n 5 "$log" >&2
      rm -f "$img" "$log"
      return 1
    fi
    size_kb=$(( size_kb + size_kb / 8 + 16 * 1024 ))      # the estimate was short: more room, and again
  done
  rm -f "$log"
  free="$(dumpe2fs -h "$img" 2>/dev/null | sed -n 's/^Free blocks:[[:space:]]*//p')"
  [[ "$free" =~ ^[0-9]+$ ]] || { echo "ERROR: the new changes disk could not be read back (dumpe2fs)" >&2; return 1; }
  if (( free * 4 < room_kb )); then
    size_kb=$(( size_kb + room_kb - free * 4 + 4096 ))
    truncate -s "${size_kb}K" "$img"
    resize2fs "$img" > "$log" 2>&1 \
      || { echo "ERROR: the changes disk could not be made bigger (resize2fs):" >&2; tail -n 5 "$log" >&2; return 1; }
    rm -f "$log"
    free="$(dumpe2fs -h "$img" 2>/dev/null | sed -n 's/^Free blocks:[[:space:]]*//p')"
  fi
  e2fsck -f -n "$img" > "$log" 2>&1 \
    || { echo "ERROR: the new changes disk is not a sound file system (e2fsck):" >&2; tail -n 8 "$log" >&2; return 1; }
  rm -f "$log"
  DEV_IMG_KB="$size_kb"
  DEV_IMG_FREE_KB=$(( free * 4 ))
  DEV_IMG_NEED_KB="$need_kb"
}

# dev_list_tree FOLDER [LOWER [PROJECT]]: one line for everything below FOLDER, sorted by
# path, tab-separated: state, kind, mode, owner, size, SHA-256 or target, path, project file.
#   kind    file, link, folder, whiteout (the overlay's mark for "taken away": a character
#           device 0,0) or special. A folder's sixth field is "opaque" (nothing of the image's
#           folder of that name shows) or "redirect:NAME" (the image's folder NAME, renamed).
#   state   with LOWER (the image's system), for what lies under FOLDER/rw: new, changed, same
#           (written again with what the image has), "takes away", or "-"
#   project file  with PROJECT (the copy of the project), the file of it that has this content
dev_list_tree() {
  python3 - "$@" <<'PY'
import hashlib
import os
import stat
import sys

top = sys.argv[1].rstrip("/")
lower = sys.argv[2].rstrip("/") if len(sys.argv) > 2 else ""
project = sys.argv[3].rstrip("/") if len(sys.argv) > 3 else ""


def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(4 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def attr(path, name):
    try:
        return os.getxattr(path, name, follow_symlinks=False)
    except OSError:
        return b""


known = {}
if project:
    for dp, ds, fs in os.walk(project):
        ds[:] = sorted(d for d in ds if d != "__pycache__")
        for f in sorted(fs):
            path = os.path.join(dp, f)
            if os.path.islink(path) or not os.path.isfile(path) or os.path.getsize(path) < 32:
                continue
            with open(path, "rb") as fh:
                data = fh.read()
            rel = os.path.relpath(path, project)
            # as it is, and as every install step writes it (Windows line ends taken off)
            for digest in (hashlib.sha256(data).hexdigest(), hashlib.sha256(data.replace(b"\r\n", b"\n")).hexdigest()):
                known.setdefault(digest, rel)

rows = []
for dp, ds, fs in os.walk(top):
    ds.sort()
    for n in sorted(ds + fs):
        path = os.path.join(dp, n)
        rel = "/" + os.path.relpath(path, top)
        if rel == "/lost+found":             # the file system's own folder
            if n in ds:
                ds.remove(n)
            continue
        st = os.lstat(path)
        mode = "%04o" % stat.S_IMODE(st.st_mode)
        owner = "%d:%d" % (st.st_uid, st.st_gid)
        size, what, state, source = "-", "-", "-", "-"
        inside = rel[3:] if rel.startswith("/rw/") else None
        low = lower + inside if lower and inside else ""
        if stat.S_ISLNK(st.st_mode):
            kind, what = "link", "-> " + os.readlink(path)
            if low:
                if not os.path.lexists(low):
                    state = "new"
                else:
                    state = "same" if os.path.islink(low) and os.readlink(low) == os.readlink(path) else "changed"
        elif stat.S_ISDIR(st.st_mode):
            kind = "folder"
            if attr(path, "trusted.overlay.opaque") == b"y":
                what = "opaque"              # the overlay shows nothing of the image's folder of this name
            elif attr(path, "trusted.overlay.redirect"):
                what = "redirect:" + attr(path, "trusted.overlay.redirect").decode("utf-8", "replace")
            if low and not (os.path.isdir(low) and not os.path.islink(low)):
                state = "new"
        elif stat.S_ISCHR(st.st_mode) and st.st_rdev == 0:
            kind = "whiteout"
            if low:
                state = "takes away" if os.path.lexists(low) else "nothing there"
        elif stat.S_ISREG(st.st_mode):
            kind, size, what = "file", str(st.st_size), sha(path)
            source = known.get(what, "-")
            if low:
                if not os.path.lexists(low):
                    state = "new"
                elif (os.path.isfile(low) and not os.path.islink(low) and os.path.getsize(low) == st.st_size
                      and sha(low) == what):
                    state = "same"
                else:
                    state = "changed"
        else:
            kind = "special"
        rows.append((rel, "\t".join((state, kind, mode, owner, size, what, rel, source))))
sys.stdout.write("".join(line + "\n" for _rel, line in sorted(rows)))
PY
}

# dev_verify_image FOLDER IMAGE MOUNT_DIR: the image holds what the folder holds, entry for
# entry (kind, mode, owner, size, content, the overlay's marks). Leaves the image mounted
# read-only at MOUNT_DIR, for the record that is written next.
dev_verify_image() {
  local stage="$1" img="$2" at="$3" label conf
  label="$(blkid -s LABEL -o value "$img" 2>/dev/null || true)"
  [[ "$label" == "persistence" ]] || { echo "ERROR: the changes disk is labelled '${label}', not 'persistence'" >&2; return 1; }
  mkdir -p "$at"
  dev_mount_loop loop,ro,noload "$img" "$at" || return 1
  conf="$(cat "${at}/persistence.conf" 2>/dev/null || true)"
  [[ "$conf" == "/ union" ]] || { echo "ERROR: persistence.conf on the changes disk reads '${conf}', not '/ union'" >&2; return 1; }
  [[ -d "${at}/rw" && -d "${at}/work" ]] || { echo "ERROR: the changes disk lacks rw/ or work/" >&2; return 1; }
  dev_list_tree "$stage" | cut -f 2-7 > "${WORK}/list-stage.tsv"
  dev_list_tree "$at" | cut -f 2-7 > "${WORK}/list-image.tsv"
  if ! cmp -s "${WORK}/list-stage.tsv" "${WORK}/list-image.tsv"; then
    echo "ERROR: the changes disk does not hold what the run changed; the first differences:" >&2
    diff "${WORK}/list-stage.tsv" "${WORK}/list-image.tsv" | head -n 12 >&2 || true
    return 1
  fi
}

# --- the boot disc ----------------------------------------------------------------------------
# dev_boot_files MODE TREE CHANGED NEW_INITRD EXTRA OUT
#   TREE     the image's own files (its mount); CHANGED the copies a bake would write in their
#            place (debrand_iso.py's output folder, or nothing): a changed copy goes first
#   EXTRA    kernel options added to every entry
#   MODE "disc": OUT is a folder; the menu and every file it starts are put there
#   MODE "menu": OUT is a file; only the menu is written (the check holds the disc against it)
# Every kernel line is the line of the image's own menu for that mode. Added are only: the
# word "persistence" where the image's line has none and the entry must lay the changes disk
# over the system, the guard's own switch in the last entry, and EXTRA.
dev_boot_files() {
  python3 - "$@" "$DEV_T_TEST" "$DEV_T_PLAIN" "$DEV_T_FORENSIC" "$DEV_T_INSTALL" "$DEV_T_TEXT" "$DEV_T_NOSCREEN" <<'PY'
import filecmp
import os
import re
import shutil
import sys

mode, tree, changed, new_initrd, extra, out = sys.argv[1:7]
t_test, t_plain, t_forensic, t_install, t_text, t_noscreen = sys.argv[7:13]
extra = " ".join(extra.split())
ENTRY = re.compile(r"""^\s*menuentry\s+(["'])(.*?)\1""")


def stop(text):
    sys.stderr.write("ERROR: " + text + "\n")
    sys.exit(3)


def src(rel):
    rel = rel.lstrip("/")
    for base in (changed, tree):
        if base and os.path.isfile(os.path.join(base, rel)):
            return os.path.join(base, rel)
    return ""


def entries(rel):
    """The entries of one of the image's menu files that start a kernel: title, kernel, options, initramfs."""
    path, found, cur = src(rel), [], None
    if not path:
        return found
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            m = ENTRY.match(line)
            if m:
                cur = {"title": m.group(2), "linux": "", "options": "", "initrd": "", "file": rel}
                found.append(cur)
                continue
            if cur is None:
                continue
            text = line.strip()
            if text == "}":
                cur = None
                continue
            m = re.match(r"linux\s+(\S+)\s*(.*)$", text)
            if m and not cur["linux"]:
                cur["linux"], cur["options"] = m.group(1), m.group(2).strip()
            m = re.match(r"initrd\s+(\S+)", text)
            if m and not cur["initrd"]:
                cur["initrd"] = m.group(1)
    return [e for e in found if e["linux"] and e["initrd"]]


def has(entry, *starts):
    return any(word.startswith(starts) for word in entry["options"].split())


def with_more(options, more=""):
    add = " ".join(x for x in (more, extra) if x)
    if not add:
        return options
    if "---" in options.split():             # the installer: what stands after "---" goes to the installed system
        head, _sep, tail = options.partition("---")
        return (head.strip() + " " + add).strip() + " --- " + tail.strip()
    return options + " " + add


main = entries("boot/grub/grub.cfg")
live = [e for e in main if "boot=live" in e["options"].split()]
if not live:
    stop("the image's menu (boot/grub/grub.cfg) has no entry that starts the live system")
plain = live[0]
if has(plain, "persisten", "noautomount", "nomodeset"):
    stop("the first entry of the image's menu is not its plain live entry: " + plain["title"])
persist = next((e for e in live if "persistence" in e["options"].split()
                and not has(e, "persistence-encryption", "persistent=", "noautomount")), None)
forensic = next((e for e in live if "noautomount" in e["options"].split()), None)
for e in (persist, forensic):
    if e and (e["linux"], e["initrd"]) != (plain["linux"], plain["initrd"]):
        stop("the entries of the image's menu start different kernels: " + e["title"])
# An image whose entries start the light start-up file still carries the full one: "the
# image's own initramfs" of the plain entry and of the check is that full file.
plain_initrd = "/live/initrd.img" if plain["initrd"].endswith("/initrd-light.img") and src("/live/initrd.img") else plain["initrd"]
kernel, last_initrd = src(plain["linux"]), src(plain_initrd)
if not kernel or not last_initrd:
    stop("the image lacks the kernel or the initramfs its menu starts (%s, %s)" % (plain["linux"], plain["initrd"]))

files = [("/vmlinuz", kernel), ("/initrd.img", new_initrd), ("/initrd-last.img", last_initrd)]
items = []          # title, kernel, options, initramfs, where the line comes from
test_options = persist["options"] if persist else plain["options"] + " persistence"
items.append((t_test, "/vmlinuz", with_more(test_options), "/initrd.img",
              'the line of the image\'s entry "%s"' % persist["title"] if persist else
              'the line of the image\'s entry "%s" with "persistence" added (the image has no such entry)' % plain["title"]))
items.append((t_plain, "/vmlinuz", with_more(plain["options"]), "/initrd-last.img",
              'the line of the image\'s entry "%s", with the image\'s own initramfs: the last image as it is' % plain["title"]))
if forensic:
    items.append((t_forensic, "/vmlinuz", with_more(forensic["options"], "persistence"), "/initrd.img",
                  'the line of the image\'s entry "%s" with "persistence" added, so that it starts the system with the changes'
                  % forensic["title"]))


def plain_install(entry):
    return entry["linux"].startswith("/install") and not has(entry, "priority=", "auto=", "rescue/", "speakup", "theme=")


installers = [e for e in entries("boot/grub/install_start.cfg") + entries("boot/grub/install.cfg") + main if plain_install(e)]
for title, entry, kname, iname in (
        (t_install, next((e for e in installers if "/gtk/" in e["linux"]), None), "/installer/gtk-vmlinuz", "/installer/gtk-initrd.gz"),
        (t_text, next((e for e in installers if "/gtk/" not in e["linux"]), None), "/installer/vmlinuz", "/installer/initrd.gz")):
    if not entry:
        continue
    k, i = src(entry["linux"]), src(entry["initrd"])
    if not k or not i:
        continue
    if filecmp.cmp(k, kernel, shallow=False):
        kname = "/vmlinuz"                   # the installer starts the same kernel file: it is on the disc once
    else:
        files.append((kname, k))
    files.append((iname, i))
    where = "as a bake would write it (debrand_iso.py)" if changed and i.startswith(changed.rstrip("/") + "/") else "as the image has it"
    items.append((title, kname, with_more(entry["options"]), iname,
                  'the line of the image\'s entry "%s" (%s); %s %s' % (entry["title"], entry["file"], entry["initrd"], where)))
items.append((t_noscreen, "/vmlinuz", with_more(test_options, "spectranox-noactivate"), "/initrd.img",
              'entry 1 with "spectranox-noactivate" added: the guard\'s own switch for a start without the licence screen'))

gfxmode = "auto"
config = src("boot/grub/config.cfg")
if config:
    with open(config, encoding="utf-8", errors="replace") as fh:
        m = re.search(r"^\s*set\s+gfxmode=(\S+)", fh.read(), re.M)
    if m:
        gfxmode = m.group(1)
lines = ["# Spectranox OS test disc, written by make-dev-disk.sh. This is not the product's boot menu:",
         "# the image's own menus are on the image. Every kernel line is the line of the image's own",
         "# menu for that mode; manifest.txt names what is added.",
         "set default=0",
         "set timeout=5",
         "insmod all_video",
         "set gfxpayload=keep",
         "if loadfont unicode ; then",
         "\tset gfxmode=" + gfxmode,
         "\tinsmod gfxterm",
         "\tterminal_output gfxterm",
         "fi",
         ""]
for title, linux, options, initrd, _where in items:
    lines += ['menuentry "%s" {' % title, "\tlinux\t%s %s" % (linux, options), "\tinitrd\t%s" % initrd, "}"]
menu = "\n".join(lines) + "\n"

if mode == "menu":
    with open(out, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(menu)
    sys.exit(0)
if not os.path.isfile(new_initrd):
    stop("the initramfs this run built is missing: " + new_initrd)
for dest, source in files:
    path = out.rstrip("/") + dest
    os.makedirs(os.path.dirname(path), exist_ok=True)
    shutil.copyfile(source, path)
    os.chmod(path, 0o644)
os.makedirs(os.path.join(out, "boot/grub"), exist_ok=True)
with open(os.path.join(out, "boot/grub/grub.cfg"), "w", encoding="utf-8", newline="\n") as fh:
    fh.write(menu)
for n, (title, linux, options, initrd, where) in enumerate(items, 1):
    print('  entry %d "%s": %s' % (n, title, where))
    print("      linux %s %s" % (linux, options))
    print("      initrd %s" % initrd)
print("  on the disc: " + ", ".join("%s (%.0f MB)" % (dest, os.path.getsize(source) / 1048576) for dest, source in files))
PY
}

dev_make_boot_disc() {     # dev_make_boot_disc FOLDER_WITH_ITS_FILES OUT.iso
  local tree="$1" iso="$2" log="${2}.log" records at="${2}.mnt" f
  rm -f "$iso"
  # The label names the disc; it is not "persistence", which live-boot looks for.
  grub-mkrescue -o "$iso" --fonts=unicode --locales= --themes= "$tree" -- -volid SPECTRANOX_TEST > "$log" 2>&1 \
    || { echo "ERROR: the boot disc could not be written (grub-mkrescue):" >&2; tail -n 8 "$log" >&2; return 1; }
  [[ -s "$iso" ]] || { echo "ERROR: grub-mkrescue wrote no boot disc" >&2; tail -n 8 "$log" >&2; return 1; }
  records="$(xorriso -indev "$iso" -report_el_torito plain 2>/dev/null || true)"
  grep -q "BIOS" <<< "$records" || { echo "ERROR: the boot disc has no BIOS boot record" >&2; return 1; }
  grep -q "UEFI" <<< "$records" || { echo "ERROR: the boot disc has no UEFI boot record" >&2; return 1; }
  # Read back: every file that was put on it is on it, byte for byte.
  mkdir -p "$at"
  dev_mount_loop loop,ro "$iso" "$at" || return 1
  while IFS= read -r f; do
    cmp -s "${tree}/${f}" "${at}/${f}" \
      || { echo "ERROR: /${f} on the boot disc is not the file that was put there" >&2; umount "$at"; return 1; }
  done < <(cd "$tree" && find . -type f -printf '%P\n')
  # live-boot takes a medium with a system in /live for the image, the installer one with /.disk/info.
  # (GRUB's own mark, /.disk/<date>.uuid, is neither.)
  if [[ -e "${at}/live" || -e "${at}/.disk/info" ]]; then
    echo "ERROR: the boot disc holds /live or /.disk/info: the live system or the installer would take it for the image" >&2
    umount "$at"
    return 1
  fi
  umount "$at"
  rmdir "$at"
  rm -f "$log"
}

# The installer start files of a boot disc, held against what a bake asks of its ISO's files
# (debrand_iso.py --check): no installer fills in the account, root stays locked, a user name
# the system already uses is refused, the steps have their texts, the graphical one shows
# Spectranox's banner. Prints the findings; nothing when there is none.
dev_installer_findings() {     # dev_installer_findings DISC_FILES ISO_MOUNT SCRATCH
  local disc="$1" iso="$2" tree="$3"
  rm -rf "$tree"
  mkdir -p "${tree}/install/gtk"
  if [[ -f "${disc}/installer/initrd.gz" ]]; then ln -s "${disc}/installer/initrd.gz" "${tree}/install/initrd.gz"; fi
  if [[ -f "${disc}/installer/gtk-initrd.gz" ]]; then ln -s "${disc}/installer/gtk-initrd.gz" "${tree}/install/gtk/initrd.gz"; fi
  if [[ -d "${iso}/pool-udeb" ]]; then ln -s "${iso}/pool-udeb" "${tree}/pool-udeb"; fi
  python3 -B "${SCRIPTS}/debrand_iso.py" --check "$tree" || { rm -rf "$tree"; return 1; }
  rm -rf "$tree"
}

# --- the guard ---------------------------------------------------------------------------------
# guard-root.sh's two commands, in its order, with the project folders this run reads. For a
# test system the settings are changed between the two, exactly as make-boot-test-disk.sh
# changes them, and the key is the test key: the signature covers the settings file.
dev_guard() {
  if [[ "${SPECTRANOX_GUARD:-true}" != "true" ]]; then
    dev_say "  Spectranox Guard: skipped (SPECTRANOX_GUARD=${SPECTRANOX_GUARD})"
    return 0
  fi
  bash <(sed 's/\r$//' "${SCRIPTS}/apply-guard.sh") "$SQ" "$LLM_DIR" "$LB_DIR" | dev_note
  if [[ "$DEV_GUARD" == "real" ]]; then
    dev_say "  the real settings stay; the manifest is signed with the vendor key in ${DEV_KEYDIR}"
    bash <(sed 's/\r$//' "${SCRIPTS}/sign-manifest.sh") "$SQ" "$DEV_KEYDIR" "$LLM_DIR" | dev_note
    return 0
  fi
  python3 - "${SQ}/etc/spectranox/guard.json" "$DEV_SERVER" <<'CFG' | dev_note
import json, sys
path, server = sys.argv[1], sys.argv[2]
cfg = json.load(open(path, encoding="utf-8"))
cfg.update(firebase_db_url=server, update_url="", site_url="", auto_update=False)
with open(path, "w", encoding="utf-8") as fh:
    json.dump(cfg, fh, indent=2)
    fh.write("\n")
print(f"  test settings: license server {server}; no other address is contacted")
CFG
  dev_say "  signing with the test key in ${DEV_TEST_KEYS} (what the next lines call the vendor key is that test key)"
  SPECTRANOX_NEW_VENDOR_KEY=yes bash <(sed 's/\r$//' "${SCRIPTS}/sign-manifest.sh") "$SQ" "$DEV_TEST_KEYS" "$LLM_DIR" | dev_note
}

# --- manifest.txt ------------------------------------------------------------------------------
dev_format_changes() {     # the lines of manifest.txt for what lies under rw/ of the changes disk
  awk -F'\t' '
    index($7, "/rw/") == 1 {
      line = sprintf("%-13s %-8s %s %-11s %10s  %s", $1, $2, $3, $4, $5, substr($7, 4))
      if ($2 == "file") line = line "  sha256:" $6
      else if ($2 == "link") line = line "  (" $6 ")"
      else if ($6 == "opaque" && $1 != "new") line = line "  (in place of the folder the image has there)"
      else if (index($6, "redirect:") == 1) line = line "  (the folder " substr($6, 10) " of the image, renamed)"
      if ($8 != "-") line = line "  = " $8
      print line
    }' "$1"
}

dev_count_changes() {     # one sentence on what the changes disk holds
  awk -F'\t' '
    index($7, "/rw/") == 1 {
      kind[$2]++
      if ($2 == "file") { bytes += $5; state[$1]++ }
      if ($2 == "whiteout" && $1 == "takes away") away++
    }
    END {
      printf "%d files (%d new, %d changed, %d written again as the image has them; %.1f MB), %d folders, %d links, %d marks that take a file or folder of the image away",
             kind["file"], state["new"], state["changed"], state["same"], bytes / 1048576, kind["folder"], kind["link"], away
    }' "$1"
}

dev_write_manifest() {     # dev_write_manifest FILE
  local out="$1" note noted_sum="" base_sum guard packages f
  for note in "${BASE_ISO}.checked" "${BASE_ISO}.checked-note.txt"; do
    if [[ -s "$note" && "$(sed -n 's/^size=//p' "$note" | head -n 1)" == "$(stat -c %s "$BASE_ISO")" ]]; then
      noted_sum="$(sed -n 's/^sha256=//p' "$note" | head -n 1)"
      [[ -z "$noted_sum" ]] || { noted_sum+=" (as the note beside the image says, ${note##*/}; not computed again by this run)"; break; }
    fi
  done
  base_sum="${noted_sum:-not computed (the size and the date above name the image; the system inside is named below)}"
  if [[ "${SPECTRANOX_GUARD:-true}" != "true" ]]; then
    guard="none (SPECTRANOX_GUARD=${SPECTRANOX_GUARD})"
  elif [[ "$DEV_GUARD" == "real" ]]; then
    guard="real settings; the manifest is signed with the vendor key in ${DEV_KEYDIR}"
  else
    guard="test settings: licence server ${DEV_SERVER} and no other address; the manifest is signed with the test key in ${DEV_TEST_KEYS}, not with the vendor key"
  fi
  packages="$(wc -l < "${WORK}/asked.txt") names asked by the build lists, all of them in the image"
  if [[ -s "${WORK}/missing.txt" || -s "${WORK}/ruled-in.txt" ]]; then
    packages="NOT THE SYSTEM THE LISTS DESCRIBE. Asked by the lists and not in the image: $(tr '\n' ' ' < "${WORK}/missing.txt")"
    packages+="; ruled out by live-build/apt and installed: $(tr '\n' ' ' < "${WORK}/ruled-in.txt")"
  fi
  {
    echo "Spectranox OS test media (live-build/scripts/make-dev-disk.sh)"
    echo "made: $(date -u '+%Y-%m-%d %H:%M:%S UTC'), $(( $(date -u +%s) - DEV_STARTED_S )) s after the run began"
    echo "base image: ${BASE_ISO}"
    echo "base image size: $(stat -c %s "$BASE_ISO") bytes, written $(date -u -d "@$(stat -c %Y "$BASE_ISO")" '+%Y-%m-%d %H:%M:%S UTC')"
    echo "base image SHA-256: ${base_sum}"
    echo "system inside: /live/filesystem.squashfs, ${SYSTEM_SIZE} bytes"
    echo "system inside SHA-256: ${SYSTEM_SUM}"
    echo "kernel: ${KVER}"
    echo "guard: ${guard}"
    echo "kernel options added: ${DEV_APPEND:-none}"
    echo "packages: ${packages}"
    echo "project: ${DEV_PROJECT_FROM}; $(wc -l < "${WORK}/project.sha256") files, the SHA-256 of each at the end"
    echo ""
    echo "changes.img: $(stat -c %s "${DEV_OUT}/changes.img") bytes long ($(du -h "${DEV_OUT}/changes.img" | awk '{print $1}') taken where it was written), ext4, label \"persistence\""
    echo "  holds $(dev_count_changes "${WORK}/list-full.tsv")"
    echo "  the content needs $(( DEV_IMG_NEED_KB / 1024 )) MB; $(( DEV_IMG_FREE_KB / 1024 )) MB are free for the running system (asked: ${DEV_ROOM_MB} MB)"
    echo "  SHA-256 $(sha256sum "${DEV_OUT}/changes.img" | awk '{print $1}')"
    echo "boot.iso: $(stat -c %s "${DEV_OUT}/boot.iso") bytes"
    echo "  SHA-256 $(sha256sum "${DEV_OUT}/boot.iso" | awk '{print $1}')"
    echo ""
    echo "--- the menu of the boot disc (/boot/grub/grub.cfg) ---"
    cat "${WORK}/menu.cfg"
    echo ""
    echo "--- what each step printed ---"
    cat "$DEV_RECORD"
    echo ""
    echo "--- what is on the changes disk, under rw/ (the system's own paths) ---"
    echo "state, kind, mode, owner, size, path; a file's SHA-256; \"= <file>\" when it is that file of the project, byte for byte"
    dev_format_changes "${WORK}/list-full.tsv"
    echo ""
    echo "--- the project files this run read (SHA-256, path) ---"
    cat "${WORK}/project.sha256"
  } > "$out"
}

# --- the run itself: inside a mount namespace of its own ----------------------------------------
dev_build_inner() {     # dev_build_inner BASE_ISO      (the settings come in DEV_* variables)
  local pair signed f names accounts
  BASE_ISO="$1"
  dev_load_patch "$DEV_WORK"
  set_work "$DEV_WORK"
  readlink /proc/self/ns/mnt > "${WORK}/ns"
  [[ "$(cat "${WORK}/ns")" != "${DEV_OUTER_NS:-}" ]] || dev_fail "this part must run in a mount namespace of its own"
  trap dev_inner_tidy EXIT
  trap 'exit 143' TERM INT
  DEV_RECORD="${WORK}/record.txt"
  DEV_LOWER="${WORK}/lower"           # the system inside the image, read-only
  DEV_DISK="${WORK}/disk"             # what becomes the changes disk: persistence.conf, rw/, work/
  DEV_TREE="${WORK}/boot-disc"        # the files of the boot disc
  DEV_OUT="${WORK}/out"               # the three results, until the run has finished
  BUILDER_NAME="$(cat /proc/sys/kernel/hostname 2>/dev/null || true)"
  : > "$DEV_RECORD"

  dev_step 1 "Opening the last image and laying an overlay over the system inside it"
  mkdir -p "$MNT" "$DEV_LOWER" "$SQ" "${DEV_DISK}/rw" "${DEV_DISK}/work" "$KEPT" "$DEV_OUT"
  dev_mount_loop loop,ro "$BASE_ISO" "$MNT"
  [[ -s "${MNT}/live/filesystem.squashfs" ]] || dev_fail "${BASE_ISO} holds no /live/filesystem.squashfs"
  dev_squashfuse "${MNT}/live/filesystem.squashfs" "$DEV_LOWER"
  echo "/ union" > "${DEV_DISK}/persistence.conf"
  # With the options live-boot gives the overlay when it lays a persistence volume over the image.
  mount -t overlay overlay -o "lowerdir=${DEV_LOWER},upperdir=${DEV_DISK}/rw,workdir=${DEV_DISK}/work,redirect_dir=on" "$SQ"
  # The kernel the image boots and the initramfs it boots with (the patch's step 1). Where the
  # image has no versioned kernel in /live, the patch asks unsquashfs which kernel the system
  # holds; here the system is open.
  mapfile -t LIVE_KERNELS < <(cd "${MNT}/live" && ls -1 vmlinuz-* 2>/dev/null || true)
  VERSIONED_LIVE=1
  if (( ${#LIVE_KERNELS[@]} == 0 )); then
    VERSIONED_LIVE=0
    mapfile -t LIVE_KERNELS < <(cd "${SQ}/boot" 2>/dev/null && ls -1 vmlinuz-* 2>/dev/null || true)
  fi
  (( ${#LIVE_KERNELS[@]} == 1 )) \
    || dev_fail "the image should boot one kernel; it holds ${#LIVE_KERNELS[@]} ($( (( VERSIONED_LIVE )) && echo "/live/vmlinuz-<version>" || echo "in the system's /boot"))"
  KVER="${LIVE_KERNELS[0]#vmlinuz-}"
  INITRD_NAME="initrd.img-${KVER}"
  if (( VERSIONED_LIVE )); then
    cmp -s "${MNT}/live/vmlinuz" "${MNT}/live/vmlinuz-${KVER}" || dev_fail "/live/vmlinuz, which the boot menu starts, is not kernel ${KVER}"
    [[ -f "${MNT}/live/initrd.img" && -f "${MNT}/live/${INITRD_NAME}" ]] || dev_fail "the image lacks /live/initrd.img or /live/${INITRD_NAME}"
  else
    [[ -f "${MNT}/live/vmlinuz" && -f "${MNT}/live/initrd.img" ]] || dev_fail "the image lacks /live/vmlinuz or /live/initrd.img"
  fi
  list_initramfs "${MNT}/live/initrd.img" "${WORK}/initrd-old.list"
  OLD_FRAMES="$(count_in 'plymouth/themes/spectranox/frames/boot-' "${WORK}/initrd-old.list")"
  OLD_THEME="$(count_in 'plymouth/themes/spectranox/spectranox\.script$' "${WORK}/initrd-old.list")"
  (( $(count_in '(^|/)scripts/live$' "${WORK}/initrd-old.list") >= 1 )) \
    || dev_fail "the image's own initramfs could not be read (no live-boot found in it)"
  same_kernel || dev_fail "the image boots kernel ${KVER}, but the system inside holds: $(root_kernels)"
  SYSTEM_SIZE="$(stat -c %s "${MNT}/live/filesystem.squashfs")"
  SYSTEM_SUM="$(awk '$2 == "./live/filesystem.squashfs" {print $1}' "${MNT}/sha256sum.txt" 2>/dev/null | head -n 1 || true)"
  SYSTEM_SUM="${SYSTEM_SUM:-not listed in the image}"
  if [[ "$SYSTEM_SUM" != "not listed in the image" ]]; then SYSTEM_SUM+=" (as the image's own sha256sum.txt lists it)"; fi
  dev_say "  ${BASE_ISO}: $(stat -c %s "$BASE_ISO") bytes; the system inside: ${SYSTEM_SIZE} bytes"
  dev_say "  kernel ${KVER}; the image's initramfs: $(wc -l < "${WORK}/initrd-old.list") entries, loading animation ${OLD_THEME} (of the earlier one: ${OLD_FRAMES} pictures)"
  dev_took

  dev_step 2 "The packages the build lists ask for: held against the image, none installed"
  dev_compare_packages "$SQ" "$WORK"
  dev_say "  lists: $(list_files | sed 's|.*/||' | tr '\n' ' ')"
  dev_say "  $(wc -l < "${WORK}/asked.txt") names asked; the image has $(wc -l < "${WORK}/installed.txt") packages"
  if [[ -s "${WORK}/missing.txt" || -s "${WORK}/ruled-in.txt" ]]; then
    {
      if [[ -s "${WORK}/missing.txt" ]]; then
        echo "ERROR: the build lists ask for packages that the last image does not have ($(wc -l < "${WORK}/missing.txt")): $(tr '\n' ' ' < "${WORK}/missing.txt")"
      else
        echo "ERROR: the last image has packages installed that live-build/apt rules out: $(tr '\n' ' ' < "${WORK}/ruled-in.txt")"
      fi
      if [[ -s "${WORK}/missing.txt" && -s "${WORK}/ruled-in.txt" ]]; then
        echo "       and it has packages installed that live-build/apt rules out: $(tr '\n' ' ' < "${WORK}/ruled-in.txt")"
      fi
      echo "       This script installs and removes no package (that is the hour of a bake), so a test on this image"
      echo "       would not show the system the lists describe. Bake a new image when the owner says so, and make"
      echo "       the test media on that one. To make them on this image all the same, run this again with"
      echo "       SPECTRANOX_DEV_WITHOUT_PACKAGES=1: manifest.txt and --check then name what differs."
    } >&2
    [[ "${SPECTRANOX_DEV_WITHOUT_PACKAGES:-0}" == "1" ]] || exit 1
    dev_say "  NOT THE SYSTEM THE LISTS DESCRIBE; made all the same, as asked (SPECTRANOX_DEV_WITHOUT_PACKAGES=1)"
    dev_say "    asked by the lists and not in the image: $(tr '\n' ' ' < "${WORK}/missing.txt")"
    dev_say "    ruled out by live-build/apt and installed: $(tr '\n' ' ' < "${WORK}/ruled-in.txt")"
  else
    dev_say "  every one of them is in the image, and nothing that live-build/apt rules out is installed"
  fi
  dev_write_rule_files
  dev_say "  never installed (live-build/apt), written into the system as the patch writes it: $(tr '\n' ' ' < "${WORK}/ruled-out.txt")"
  dev_took

  dev_step 3 "Noting how the system is before the changes"
  dev_enter_root
  leftovers_before > "${KEPT}/leftovers-before.txt"
  rm -rf "${KEPT}/var-log"
  cp -a "${SQ}/var/log" "${KEPT}/var-log"
  pyc_now > "${KEPT}/pyc-before.txt"
  name_leaks > "${KEPT}/leaks-before.txt"
  dev_say "  noted: what a build clears away and the image holds ($(wc -l < "${KEPT}/leftovers-before.txt")), its logs ($(find "${KEPT}/var-log" -type f | wc -l)), its compiled Python files ($(wc -l < "${KEPT}/pyc-before.txt"))"
  dev_took

  dev_step 4 "The image rules, then the initramfs: rebuilt inside the system and checked (the patch's step 4)"
  clear_root || dev_fail "a process is alive inside the system before anything was started in it"
  # The loading animation and the wait before the login screen, as a build installs them.
  # Before the rules (they set its permissions) and before the initramfs (it is copied in).
  bash <(sed 's/\r$//' "${SCRIPTS}/apply-os-optimizations.sh") "$SQ" | tee "${WORK}/os-optimizations.txt" | dev_note
  bash <(sed 's/\r$//' "${SCRIPTS}/apply-boot-animation.sh") "$SQ" "$BOOT_ANIMATION" | tee "${WORK}/boot-animation.txt" | dev_note
  bash <(sed 's/\r$//' "${SCRIPTS}/install-plymouth-boot-sync.sh") "$SQ" | tee -a "${WORK}/boot-animation.txt" | dev_note
  # The AI engine, ARTEX and its database start on first use, not at boot (as the patch does).
  bash <(sed 's/\r$//' "${SCRIPTS}/apply-on-demand-services.sh") "$SQ" | tee -a "${WORK}/boot-animation.txt" | dev_note
  PIECES_WANTED="$(find "${SQ}/usr/share/plymouth/themes/spectranox" -maxdepth 1 -name '*.png' | wc -l)"
  # The rules every image meets once its packages are in. Before the initramfs: the LVM rule is copied into it.
  bash <(sed 's/\r$//' "${SCRIPTS}/apply-image-rules.sh") "$SQ" | tee "${WORK}/image-rules.txt" | dev_note
  enable_cryptsetup_in_initramfs
  touch "${WORK}/before-initramfs"
  # cryptsetup's hook looks for the root device and, in an unpacked image, finds none:
  # those two lines are expected here and say nothing about the result.
  in_root update-initramfs -u -k "$KVER" > "${WORK}/initramfs.log" 2>&1 \
    || { echo "ERROR: update-initramfs failed:" >&2; tail -n 20 "${WORK}/initramfs.log" >&2; exit 1; }
  grep -v -E "^cryptsetup: (ERROR: Couldn't resolve device|WARNING: Couldn't determine root device)" "${WORK}/initramfs.log" \
    | tail -n 4 | sed 's/^/  /' | dev_note || true
  BUILT="${SQ}/boot/${INITRD_NAME}"
  [[ -f "$BUILT" && "$BUILT" -nt "${WORK}/before-initramfs" ]] \
    || { echo "ERROR: update-initramfs ran but /boot/${INITRD_NAME} was not written again" >&2; exit 1; }
  cp "$BUILT" "$NEW_INITRD"
  list_initramfs "$NEW_INITRD" "${WORK}/initrd-new.list"
  check_initramfs "${WORK}/initrd-old.list" "${WORK}/initrd-new.list" "$KVER"
  check_live_disks_rule "$NEW_INITRD" "${WORK}/initrd-new.list" "$WORK" "$SQ"
  dev_say "  ${LVM_NOTE}"
  if grep -q 'drivers/gpu/drm/i915' "${WORK}/initrd-new.list"; then
    bash <(sed 's/\r$//' "${SCRIPTS}/build-light-initrd.sh") "$NEW_INITRD" "$NEW_INITRD_LIGHT" | tee -a "${WORK}/initramfs.log" | dev_note
  fi
  NEW_FRAMES="$(count_in 'plymouth/themes/spectranox/frames/boot-' "${WORK}/initrd-new.list")"
  NEW_THEME="$(count_in 'plymouth/themes/spectranox/spectranox\.script$' "${WORK}/initrd-new.list")"
  NEW_PIECES="$(count_in 'plymouth/themes/spectranox/[^/]+\.png$' "${WORK}/initrd-new.list")"
  HAS_CRYPTSETUP="$(count_in '(^|/)s?bin/cryptsetup$' "${WORK}/initrd-new.list")"
  HAS_DMCRYPT="$(count_in '/dm-crypt\.ko' "${WORK}/initrd-new.list")"
  dev_say "  ${INITRD_NAME}: $(du -h "$NEW_INITRD" | awk '{print $1}'), $(wc -l < "${WORK}/initrd-new.list") entries, loading animation with ${NEW_PIECES} pieces, cryptsetup ${HAS_CRYPTSETUP}, dm-crypt module ${HAS_DMCRYPT}"
  # The whole animation is in it (script and every piece), and nothing of the earlier one.
  (( NEW_THEME >= 1 && PIECES_WANTED >= 1 && NEW_PIECES == PIECES_WANTED && NEW_FRAMES == 0 )) \
    || { echo "ERROR: the rebuilt initramfs holds the loading animation's script ${NEW_THEME} time(s) and ${NEW_PIECES} of its ${PIECES_WANTED} pieces, and ${NEW_FRAMES} pictures of the earlier animation" >&2; exit 1; }
  if grep -q 'persistence-encryption=luks' "${MNT}/boot/grub/grub.cfg" "${MNT}/isolinux/live.cfg" 2>/dev/null; then
    (( HAS_CRYPTSETUP >= 1 )) \
      || { echo "ERROR: the boot menu offers encrypted persistence, but the rebuilt initramfs has no cryptsetup" >&2; exit 1; }
    if (( HAS_DMCRYPT < 1 )) && ! grep -q 'dm-crypt' "${SQ}/lib/modules/${KVER}/modules.builtin" 2>/dev/null; then
      echo "ERROR: the rebuilt initramfs has no dm-crypt module and the kernel has none built in" >&2; exit 1
    fi
  fi
  dev_took

  dev_step 5 "The project's own parts, the name rules, the package settings (the patch's steps 5, 5a, 5b, 5c)"
  hold_kernel_packages
  # The project's own parts (5a): before the name rules look at the system and before the guard signs.
  dev_say "  installing the project's home screen (apply-home-ui.sh)..."
  install_home_screen > "${WORK}/step-out.txt"
  dev_note < "${WORK}/step-out.txt"
  dev_say "  installing the project's programs (the AI command, protocol)..."
  install_programs > "${WORK}/step-out.txt"
  dev_note < "${WORK}/step-out.txt"
  dev_say "  installing the Redevil browser and AstraREx (apply-redevil.sh, apply-astrarex.sh)..."
  install_browser_and_astrarex > "${WORK}/step-out.txt"
  dev_note < "${WORK}/step-out.txt"
  # What a user sees names no other distribution (5b). Stops if anything is left.
  dev_say "  keeping the base system's name out of what a user sees (apply-debranding.sh)..."
  python3 "${SCRIPTS}/debrand_image.py" "$SQ" "$HOME_UI" "${MNT}/boot/grub/theme" | tee "${WORK}/debranding.txt" | dev_note
  OS_VERSION_ID="$(sed -n 's/^VERSION_ID="\{0,1\}\([^"]*\)"\{0,1\}$/\1/p' "${SQ}/etc/os-release" 2>/dev/null || true)"
  OS_VERSION_ID="${OS_VERSION_ID:-1.0}"
  clear_leftovers
  clear_new_bytecode
  # Updates never stop to ask, nor fail (5c). After clear_leftovers, as in the patch.
  dev_say "  keeping updates from stopping or failing (package_settings.py)..."
  python3 -B "${SCRIPTS}/package_settings.py" "$SQ" | tee "${WORK}/package-settings.txt" | dev_note
  SETTINGS_LEFT="$(python3 -B "${SCRIPTS}/package_settings.py" --check "$SQ")" \
    || { echo "ERROR: the package settings check could not run" >&2; exit 1; }
  if [[ -n "$SETTINGS_LEFT" ]]; then
    echo "ERROR: an update would still stop or fail on these:" >&2
    sed 's/^/  /' <<< "$SETTINGS_LEFT" >&2
    exit 1
  fi
  SETTINGS_UNITS=()
  if installed_in_root xrdp; then
    SETTINGS_UNITS+=(spectranox-xrdp-key.service spectranox-xrdp-certificate.service)
  fi
  if installed_in_root kali-desktop-base || installed_in_root kali-themes || installed_in_root kali-themes-common; then
    SETTINGS_UNITS+=(spectranox-hold-artwork.service)
  fi
  logs_after
  dev_say "  cleared, as a build clears it: $(wc -l < "${KEPT}/leftovers-new.txt") (host keys, identity, backup copies, caches, temporary files)"
  head -n 40 "${KEPT}/leftovers-new.txt" | sed 's/^/    /' | dev_note
  dev_say "  compiled Python files this run made, deleted as a build deletes them: $(wc -l < "${KEPT}/pyc-new.txt")"
  # Rule 4 of apply-image-rules.sh, held against the system as it goes out.
  boot_files_are_their_own
  name_leaks > "${KEPT}/leaks-after.txt"
  LEAKS="$(comm -13 "${KEPT}/leaks-before.txt" "${KEPT}/leaks-after.txt" | head -n 10 || true)"
  [[ -z "$LEAKS" ]] || { echo "ERROR: the run wrote the builder's name '${BUILDER_NAME}' into the system:" >&2; echo "$LEAKS" | sed 's/^/  /' >&2; exit 1; }
  # The "locate" database, as Kali's own hook makes it after the packages.
  if in_root sh -c 'command -v updatedb' >/dev/null 2>&1; then
    in_root updatedb || { echo "ERROR: updatedb failed inside the system" >&2; exit 1; }
    dev_say "  the locate database was made again"
  fi
  # Nothing after this line runs inside the system.
  logs_are_as_before
  leftovers_are_as_before
  leave_root
  if grep -q " ${SQ}/" /proc/mounts; then
    echo "ERROR: could not leave the system; still mounted:" >&2; grep " ${SQ}/" /proc/mounts | awk '{print "  " $2}' >&2; exit 1
  fi
  [[ -z "$(root_processes)" ]] || { echo "ERROR: a process is still alive inside the system" >&2; exit 1; }
  [[ ! -e "${SQ}/usr/sbin/policy-rc.d" ]] || { echo "ERROR: policy-rc.d is in the system" >&2; exit 1; }
  if (( $(find "${SQ}/etc/ssh" -maxdepth 1 -name 'ssh_host_*_key' 2>/dev/null | wc -l) > 0 )) \
     && ! grep -q -E '^etc/ssh/ssh_host_.*_key$' "${KEPT}/leftovers-before.txt"; then
    echo "ERROR: SSH host keys are in the system that were not there before" >&2; exit 1
  fi
  dev_took

  dev_step 6 "The guard: installed, and its manifest signed (the patch's step 6)"
  dev_guard
  touch "${SQ}/etc/.updated" "${SQ}/var/.updated"
  if [[ "${SPECTRANOX_GUARD:-true}" == "true" ]]; then
    # The signature was made after the project's parts went in: else every start would
    # report the system as changed.
    for pair in "spectranox-shell.py:usr/local/share/spectranox-shell/shell.py" "spectranox-cli.py:usr/local/bin/spectranox"; do
      signed="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1], encoding="utf-8")).get("files", {}).get(sys.argv[2], ""))' \
                 "${SQ}/etc/spectranox/integrity-manifest.json" "/${pair#*:}" 2>/dev/null || true)"
      [[ "$signed" == "$(sha256sum < "${SQ}/${pair#*:}" | awk '{print $1}')" ]] \
        || { echo "ERROR: the signed manifest does not hold /${pair#*:} as it is in the system" >&2; exit 1; }
    done
  fi
  # What a finished image must hold (the patch looks for these in the squashfs it has written),
  # and no ordinary account: the installer would then make none for the person installing.
  names="$(dev_must_have)"
  while IFS= read -r f; do
    [[ -e "${SQ}/${f}" || -L "${SQ}/${f}" ]] || { echo "ERROR: ${f} is missing from the system" >&2; exit 1; }
  done <<< "$names"
  dev_say "  the system holds every file a finished image must hold ($(wc -l <<< "$names") names in patch-iso-packages.sh)"
  accounts="$(awk -F: '$3 >= 1000 && $3 <= 59999 {print $1}' "${SQ}/etc/passwd" | tr '\n' ' ')"
  [[ -z "$accounts" ]] || { echo "ERROR: the system has an ordinary account (${accounts}): the installer would make none for the person installing" >&2; exit 1; }
  dev_took

  dev_step 7 "Writing the changes disk"
  umount "$SQ"
  if mountpoint -q "$SQ"; then dev_fail "the system could not be closed"; fi
  rm -rf "${DEV_DISK:?}/work"                # what the kernel kept there for the mount that has just ended
  mkdir "${DEV_DISK}/work"
  dev_make_image "$DEV_DISK" "${DEV_OUT}/changes.img" "$DEV_ROOM_MB"
  dev_verify_image "$DEV_DISK" "${DEV_OUT}/changes.img" "${WORK}/changes-mnt"
  dev_list_tree "${WORK}/changes-mnt" "$DEV_LOWER" "$DEV_PROJECT" > "${WORK}/list-full.tsv"
  umount "${WORK}/changes-mnt"
  dev_say "  changes.img: $(( DEV_IMG_KB / 1024 )) MB long, ext4, label \"persistence\", persistence.conf \"/ union\""
  dev_say "  it holds $(dev_count_changes "${WORK}/list-full.tsv")"
  dev_say "  read back from the disk and held against what the run changed, entry for entry: the same"
  dev_say "  the content needs $(( DEV_IMG_NEED_KB / 1024 )) MB; $(( DEV_IMG_FREE_KB / 1024 )) MB are free for the running system"
  dev_took

  dev_step 8 "Writing the boot disc"
  # The ISO files a bake would change (the patch's step 7, debrand_iso.py): the installer
  # start files come from there. What iso_maps prepares for xorriso beside that is not used.
  iso_maps
  cat "${WORK}/iso-files.txt" >> "$DEV_RECORD"
  rm -rf "$DEV_TREE"
  mkdir -p "$DEV_TREE"
  dev_boot_files disc "$MNT" "$ISO_FILES" "$NEW_INITRD" "$DEV_APPEND" "$DEV_TREE" | dev_note
  names="$(dev_installer_findings "$DEV_TREE" "$MNT" "${WORK}/installer-tree")"
  if [[ -n "$names" ]]; then
    echo "ERROR: the installer start files of the boot disc are not as a bake's must be:" >&2
    sed 's/^/  /' <<< "$names" >&2
    exit 1
  fi
  dev_say "  the installer start files pass the checks a bake makes on them (debrand_iso.py --check)"
  dev_make_boot_disc "$DEV_TREE" "${DEV_OUT}/boot.iso"
  cp "${DEV_TREE}/boot/grub/grub.cfg" "${WORK}/menu.cfg"
  dev_say "  boot.iso: $(( $(stat -c %s "${DEV_OUT}/boot.iso") / 1048576 )) MB, boots with BIOS and with UEFI; read back, every file on it is the one put there"
  dev_took

  dev_step 9 "Writing manifest.txt"
  dev_project_sums "$DEV_PROJECT" > "${WORK}/project.sha256"
  dev_write_manifest "${DEV_OUT}/manifest.txt"
  dev_say "  manifest.txt: $(wc -l < "${DEV_OUT}/manifest.txt") lines"
}

# --- the check ---------------------------------------------------------------------------------
# dev_check "WHAT IS HELD TRUE" FUNCTION [ARG...]: one line, OK or FAULT. The function prints
# what it found wrong, one finding a line; a line that starts with "+ " is not a finding but a
# word for the OK line. A function that could not do its work returns 1.
dev_check() {
  local what="$1" found rc=0 info lines
  shift
  found="$("$@" 2>&1)" || rc=$?
  info="$(sed -n 's/^+ //p' <<< "$found" | paste -s -d '|' | sed 's/|/; /g')"
  found="$(grep -v '^+ ' <<< "$found" || true)"
  if (( rc == 0 )) && [[ -z "$found" ]]; then
    printf 'OK     %s%s\n' "$what" "${info:+ (${info})}"
    return 0
  fi
  printf 'FAULT  %s\n' "$what"
  if [[ -z "$found" ]]; then found="(this could not be looked at)"; fi
  lines="$(wc -l <<< "$found")"
  head -n 30 <<< "$found" | sed 's/^/         /'
  if (( lines > 30 )); then printf '         ... and %d more\n' "$(( lines - 30 ))"; fi
  DEV_FAULTS=$(( DEV_FAULTS + 1 ))
}

dev_chk_disk_file() {     # before it is mounted
  local img="${DEV_OUT_DIR}/changes.img" label kind
  label="$(blkid -s LABEL -o value "$img" 2>/dev/null || true)"
  kind="$(blkid -s TYPE -o value "$img" 2>/dev/null || true)"
  [[ "$kind" == "ext4" ]] || echo "it is '${kind:-nothing blkid knows}', not an ext4 file system"
  [[ "$label" == "persistence" ]] || echo "its label is '${label}', not 'persistence': live-boot would not find it"
  e2fsck -f -n "$img" >/dev/null 2>&1 || echo "its file system is not sound, or was in use when it was copied (e2fsck -f -n)"
  echo "+ $(( $(stat -c %s "$img") / 1048576 )) MB"
}

dev_chk_disk_layout() {
  local conf
  conf="$(cat "${DEV_P}/persistence.conf" 2>/dev/null || true)"
  [[ "$conf" == "/ union" ]] || echo "persistence.conf reads '${conf}', not '/ union'"
  [[ -d "${DEV_P}/rw" ]] || echo "it has no rw/ folder (the upper layer of the overlay)"
  [[ -d "${DEV_P}/work" ]] || echo "it has no work/ folder"
}

dev_chk_base() {
  local want_size want_sum size sum
  want_size="$(sed -n 's|^system inside: /live/filesystem.squashfs, \([0-9]*\) bytes$|\1|p' "$DEV_MANIFEST" | head -n 1)"
  want_sum="$(sed -n 's/^system inside SHA-256: \([0-9a-f]\{64\}\).*/\1/p' "$DEV_MANIFEST" | head -n 1)"
  size="$(stat -c %s "${MNT}/live/filesystem.squashfs")"
  sum="$(awk '$2 == "./live/filesystem.squashfs" {print $1}' "${MNT}/sha256sum.txt" 2>/dev/null | head -n 1 || true)"
  [[ -n "$want_size" ]] || { echo "manifest.txt does not say which image the media were made on"; return 1; }
  if [[ "$size" != "$want_size" ]] || [[ -n "$want_sum" && "$sum" != "$want_sum" ]]; then
    echo "the media were made on a system of ${want_size} bytes (SHA-256 ${want_sum:-not noted}); this image's has ${size} bytes (${sum:-not listed})"
    echo "a changes disk belongs to the image it was made on: laid over another one it gives a broken system"
    return 1
  fi
  echo "+ its system has ${size} bytes"
}

dev_chk_listing() {     # the disk holds what manifest.txt lists, entry for entry
  dev_list_tree "$DEV_P" "$DEV_LOWER" > "${WORK}/list-now.tsv" || { echo "the changes disk could not be read"; return 1; }
  dev_format_changes "${WORK}/list-now.tsv" > "${WORK}/changes-now.txt"
  awk '/^--- what is on the changes disk/ { on = 1; getline; next } on && /^$/ { exit } on { print }' "$DEV_MANIFEST" \
    | sed 's/  = [^ ].*$//' > "${WORK}/changes-noted.txt"
  if ! cmp -s "${WORK}/changes-noted.txt" "${WORK}/changes-now.txt"; then
    echo "it was written to since it was made, or it is not the disk of this manifest.txt; the first differences (< noted, > on the disk):"
    diff "${WORK}/changes-noted.txt" "${WORK}/changes-now.txt" | grep '^[<>]' | head -n 10
    return 1
  fi
  echo "+ $(wc -l < "${WORK}/changes-now.txt") entries"
}

dev_chk_packages() {
  dev_compare_packages "$SQ" "$WORK" || return 1
  if [[ -s "${WORK}/missing.txt" ]]; then echo "asked by the build lists and not installed: $(tr '\n' ' ' < "${WORK}/missing.txt")"; fi
  if [[ -s "${WORK}/ruled-in.txt" ]]; then echo "ruled out by live-build/apt and installed: $(tr '\n' ' ' < "${WORK}/ruled-in.txt")"; fi
  echo "+ $(wc -l < "${WORK}/asked.txt") names"
}

dev_chk_rule_files() {
  local pref n=0
  for pref in "${APT_RULES_DIR}"/*.pref; do
    [[ -f "$pref" ]] || continue
    n=$(( n + 1 ))
    same_as_source "$pref" "${SQ}/etc/apt/preferences.d/$(basename "$pref")" 2>/dev/null \
      || echo "/etc/apt/preferences.d/$(basename "$pref") is not the project's $(basename "$pref")"
  done
  echo "+ ${n} files"
}

dev_chk_kernel() {
  [[ -n "$KVER" ]] || { echo "the image should boot one kernel; which one could not be told"; return 1; }
  same_kernel || echo "the image boots kernel ${KVER}, but the system holds: $(root_kernels)"
  echo "+ ${KVER}"
}

dev_chk_names() {
  python3 "${SCRIPTS}/debrand_image.py" --check "$SQ" || { echo "debrand_image.py --check could not run"; return 1; }
}

dev_chk_settings() {
  python3 -B "${SCRIPTS}/package_settings.py" --check "$SQ" || { echo "package_settings.py --check could not run"; return 1; }
}

dev_chk_must_have() {
  local names f pref n=0
  RULE_FILES=()
  for pref in "${APT_RULES_DIR}"/*.pref; do
    if [[ -f "$pref" ]]; then RULE_FILES+=("etc/apt/preferences.d/$(basename "$pref")"); fi
  done
  SETTINGS_UNITS=()
  if installed_in_root xrdp; then
    SETTINGS_UNITS+=(spectranox-xrdp-key.service spectranox-xrdp-certificate.service)
  fi
  if installed_in_root kali-desktop-base || installed_in_root kali-themes || installed_in_root kali-themes-common; then
    SETTINGS_UNITS+=(spectranox-hold-artwork.service)
  fi
  names="$(dev_must_have)" || { echo "$names"; return 1; }
  while IFS= read -r f; do
    n=$(( n + 1 ))
    [[ -e "${SQ}/${f}" || -L "${SQ}/${f}" ]] || echo "/${f} is missing"
  done <<< "$names"
  echo "+ ${n} names"
}

dev_chk_home_screen() {
  same_as_source "${HOME_UI}/spectranox-shell.py" "${SQ}/usr/local/share/spectranox-shell/shell.py" 2>/dev/null \
    || echo "/usr/local/share/spectranox-shell/shell.py is not the project's spectranox-shell.py"
  same_as_source "${HOME_UI}/spectranox-shell" "${SQ}/usr/local/bin/spectranox-shell" 2>/dev/null \
    || echo "/usr/local/bin/spectranox-shell is not the project's launcher"
  [[ -f "${SQ}/etc/xdg/autostart/spectranox-shell.desktop" ]] || echo "the home screen's autostart entry is missing"
  echo "+ shell.py $(sha256sum < "${SQ}/usr/local/share/spectranox-shell/shell.py" 2>/dev/null | cut -c1-16)"
}

# The loading animation in the system is the project's: its script, every piece, and nothing else
# in its folder (apply-boot-animation.sh replaces the folder as a whole).
dev_chk_animation() {
  local theme="${SQ}/usr/share/plymouth/themes/spectranox" f name n=0
  [[ -d "$theme" ]] || { echo "/usr/share/plymouth/themes/spectranox is not in the system"; return 1; }
  for f in "${BOOT_ANIMATION}"/spectranox.plymouth "${BOOT_ANIMATION}"/spectranox.script "${BOOT_ANIMATION}"/*.png; do
    [[ -f "$f" ]] || continue
    name="$(basename "$f")"
    n=$(( n + 1 ))
    same_as_source "$f" "${theme}/${name}" 2>/dev/null || cmp -s "$f" "${theme}/${name}" \
      || echo "/usr/share/plymouth/themes/spectranox/${name} is not the project's ${name}"
  done
  while IFS= read -r name; do
    [[ -e "${BOOT_ANIMATION}/${name}" ]] || echo "/usr/share/plymouth/themes/spectranox/${name} is not in the project's animation"
  done < <(cd "$theme" && find . -mindepth 1 -printf '%P\n' | sort)
  if [[ -s "$(dirname "$BOOT_ANIMATION")/last-picture.jpg" ]]; then
    cmp -s "$(dirname "$BOOT_ANIMATION")/last-picture.jpg" "${SQ}/usr/share/spectranox/boot-last-picture.jpg" \
      || echo "/usr/share/spectranox/boot-last-picture.jpg is not the project's last-picture.jpg"
  fi
  [[ -f "${SQ}/usr/local/libexec/spectranox-plymouth-wait.sh" ]] \
    || echo "/usr/local/libexec/spectranox-plymouth-wait.sh is missing (install-plymouth-boot-sync.sh)"
  echo "+ ${n} files"
}

dev_chk_programs() {
  local pair n=0
  for pair in "${PROGRAM_FILES[@]}" spectranox-protocol.py:usr/local/bin/protocol \
              spectranox_doomsday.py:usr/local/lib/spectranox/spectranox_doomsday.py; do
    n=$(( n + 1 ))
    same_as_source "${LLM_DIR}/${pair%%:*}" "${SQ}/${pair#*:}" 2>/dev/null \
      || echo "/${pair#*:} in the system is not the project's ${pair%%:*}"
  done
  echo "+ ${n} files"
  echo "+ /usr/local/bin/spectranox $(sha256sum < "${SQ}/usr/local/bin/spectranox" 2>/dev/null | cut -c1-16)"
}

# Every file that manifest.txt says went onto the disk from the project, byte for byte, is
# still that file in the project: else the disk is older than the project.
dev_chk_copies() {
  python3 - "$DEV_MANIFEST" "$LB_DIR" "$LLM_DIR" "$CONFIG_FILE" "$SCRIPTS" "$HOME_UI" "$SECURITY" "$APT_RULES_DIR" "$LISTS_DIR" <<'PY'
import hashlib
import os
import re
import sys

manifest, lb, llm, config, scripts, home_ui, security, apt, lists = sys.argv[1:10]


def where(rel):
    for prefix, base in (("live-build/scripts/", scripts), ("live-build/home-ui/", home_ui), ("live-build/security/", security),
                         ("live-build/apt/", apt), ("live-build/package-lists/", lists), ("live-build/", lb), ("llm/", llm)):
        if rel.startswith(prefix):
            return os.path.join(base, rel[len(prefix):])
    return config if rel == "os-config.env" else ""


now, n = {}, 0
with open(manifest, encoding="utf-8", errors="replace") as fh:
    for line in fh:
        m = re.search(r"  (/\S.*?)  sha256:([0-9a-f]{64})  = (\S.*)$", line.rstrip("\n"))
        if not m:
            continue
        path, digest, rel = m.groups()
        n += 1
        if rel not in now:
            try:
                with open(where(rel), "rb") as src:
                    data = src.read()
                now[rel] = {hashlib.sha256(data).hexdigest(), hashlib.sha256(data.replace(b"\r\n", b"\n")).hexdigest()}
            except OSError:
                now[rel] = set()
        if not now[rel]:
            print(f"{path} was made from {rel}, which the project no longer has")
        elif digest not in now[rel]:
            print(f"{path} was made from {rel}, which has changed in the project since: make the media again")
print(f"+ {n} files")
PY
}

dev_chk_initramfs() {
  local built="${SQ}/boot/${INITRD_NAME}" new_frames new_theme new_pieces pieces_wanted has_cryptsetup has_dmcrypt
  [[ -n "$KVER" && -f "$built" ]] || { echo "/boot/${INITRD_NAME} is not in the system"; return 1; }
  list_initramfs "${MNT}/live/initrd.img" "${WORK}/initrd-old.list"
  list_initramfs "$built" "${WORK}/initrd-new.list"
  check_initramfs "${WORK}/initrd-old.list" "${WORK}/initrd-new.list" "$KVER" || return 1
  check_live_disks_rule "$built" "${WORK}/initrd-new.list" "$WORK" "$SQ" || return 1
  new_frames="$(count_in 'plymouth/themes/spectranox/frames/boot-' "${WORK}/initrd-new.list")"
  new_theme="$(count_in 'plymouth/themes/spectranox/spectranox\.script$' "${WORK}/initrd-new.list")"
  new_pieces="$(count_in 'plymouth/themes/spectranox/[^/]+\.png$' "${WORK}/initrd-new.list")"
  pieces_wanted="$(find "${SQ}/usr/share/plymouth/themes/spectranox" -maxdepth 1 -name '*.png' 2>/dev/null | wc -l)"
  has_cryptsetup="$(count_in '(^|/)s?bin/cryptsetup$' "${WORK}/initrd-new.list")"
  has_dmcrypt="$(count_in '/dm-crypt\.ko' "${WORK}/initrd-new.list")"
  # The whole animation is in it (script and every piece), and nothing of the earlier one.
  (( new_theme >= 1 && pieces_wanted >= 1 && new_pieces == pieces_wanted && new_frames == 0 )) \
    || echo "it holds the loading animation's script ${new_theme} time(s) and ${new_pieces} of its ${pieces_wanted} pieces, and ${new_frames} pictures of the earlier animation"
  if grep -q 'persistence-encryption=luks' "${MNT}/boot/grub/grub.cfg" "${MNT}/isolinux/live.cfg" 2>/dev/null; then
    (( has_cryptsetup >= 1 )) || echo "the image's menu offers encrypted persistence, but it has no cryptsetup"
    if (( has_dmcrypt < 1 )) && ! grep -q 'dm-crypt' "${SQ}/lib/modules/${KVER}/modules.builtin" 2>/dev/null; then
      echo "it has no dm-crypt module and the kernel has none built in"
    fi
  fi
  echo "+ $(wc -l < "${WORK}/initrd-new.list") entries, loading animation with ${new_pieces} pieces, cryptsetup ${has_cryptsetup}"
  echo "+ ${LVM_NOTE}"
}

dev_chk_guard() {
  local pair signed
  if [[ "${SPECTRANOX_GUARD:-true}" != "true" ]]; then
    echo "+ not looked at: SPECTRANOX_GUARD=${SPECTRANOX_GUARD}"
    return 0
  fi
  # The check sign-manifest.sh makes when it has signed: with the key inside the system.
  python3 - "$SQ" "$LLM_DIR" <<'PY' || { echo "the guard's check could not run"; return 1; }
import importlib.util, json, sys
from pathlib import Path
root = Path(sys.argv[1]); llm = Path(sys.argv[2])
spec = importlib.util.spec_from_file_location("spectranox_guard", str(llm / "spectranox_guard.py"))
g = importlib.util.module_from_spec(spec); spec.loader.exec_module(g)
res = g.verify_integrity(root=root,
                         manifest_path=root / "etc/spectranox/integrity-manifest.json",
                         sig_path=root / "etc/spectranox/integrity-manifest.json.sig",
                         public_key_path=root / "etc/spectranox/guard-public.pem")
if res["ok"]:
    print("+ %d files signed" % res["checked"])
else:
    print("the signed manifest does not verify: %s (signature_ok=%s, changed: %s, missing: %s)"
          % (res["reason"], res["signature_ok"], ", ".join(res["mismatches"][:6]) or "none", ", ".join(res["missing"][:6]) or "none"))
try:
    cfg = json.load(open(root / "etc/spectranox/guard.json", encoding="utf-8"))
    print("+ licence server %s" % (cfg.get("firebase_db_url") or "none"))
except (OSError, ValueError):
    print("/etc/spectranox/guard.json could not be read")
PY
  for pair in "spectranox-shell.py:usr/local/share/spectranox-shell/shell.py" "spectranox-cli.py:usr/local/bin/spectranox"; do
    signed="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1], encoding="utf-8")).get("files", {}).get(sys.argv[2], ""))' \
               "${SQ}/etc/spectranox/integrity-manifest.json" "/${pair#*:}" 2>/dev/null || true)"
    [[ -n "$signed" && "$signed" == "$(sha256sum < "${SQ}/${pair#*:}" 2>/dev/null | awk '{print $1}')" ]] \
      || echo "the signed manifest does not hold /${pair#*:} as it is in the system"
  done
}

dev_chk_accounts() {
  local accounts
  grep -q '^root:' "${SQ}/etc/passwd" 2>/dev/null || { echo "/etc/passwd could not be read"; return 1; }
  accounts="$(awk -F: '$3 >= 1000 && $3 <= 59999 {print $1}' "${SQ}/etc/passwd" | tr '\n' ' ')"
  [[ -z "$accounts" ]] || echo "the system has an ordinary account (${accounts}): the installer would make none for the person installing"
}

dev_chk_boot_own() {
  local linked
  linked="$(linked_boot_files "$SQ" | tr '\n' ' ')"
  [[ -z "$linked" ]] || echo "files in /boot are hard links to files elsewhere: ${linked}"
}

dev_chk_boot_disc() {
  local built="${SQ}/boot/${INITRD_NAME}" title extra
  [[ -f "${DEV_B}/boot/grub/grub.cfg" ]] || { echo "it has no /boot/grub/grub.cfg"; return 1; }
  cmp -s "${DEV_B}/vmlinuz" "${MNT}/live/vmlinuz" || echo "/vmlinuz on it is not the image's kernel"
  cmp -s "${DEV_B}/initrd.img" "$built" || echo "/initrd.img on it is not the system's /boot/${INITRD_NAME} (the initramfs the run built)"
  cmp -s "${DEV_B}/initrd-last.img" "${MNT}/live/initrd.img" || echo "/initrd-last.img on it is not the image's own initramfs"
  if [[ -e "${DEV_B}/live" || -e "${DEV_B}/.disk/info" ]]; then
    echo "it holds /live or /.disk/info: the live system or the installer would take it for the image"
  fi
  extra="$(sed -n 's/^kernel options added: //p' "$DEV_MANIFEST" | head -n 1)"
  if [[ "$extra" == "none" ]]; then extra=""; fi
  dev_boot_files menu "$MNT" "" "" "$extra" "${WORK}/menu-expected.cfg" || { echo "the image's own menu could not be read"; return 1; }
  if ! cmp -s "${WORK}/menu-expected.cfg" "${DEV_B}/boot/grub/grub.cfg"; then
    echo "its menu is not the one the image's own menu gives (< as it should be, > on the disc):"
    diff "${WORK}/menu-expected.cfg" "${DEV_B}/boot/grub/grub.cfg" | grep '^[<>]' | head -n 12
  fi
  for title in "$DEV_T_TEST" "$DEV_T_PLAIN" "$DEV_T_FORENSIC" "$DEV_T_INSTALL" "$DEV_T_TEXT"; do
    grep -q -F "menuentry \"${title}\" {" "${DEV_B}/boot/grub/grub.cfg" || echo "its menu has no entry \"${title}\""
  done
  echo "+ $(grep -c '^menuentry ' "${DEV_B}/boot/grub/grub.cfg") entries"
}

dev_chk_installer() {
  dev_installer_findings "$DEV_B" "$MNT" "${WORK}/installer-tree" || { echo "debrand_iso.py --check could not run"; return 1; }
}

# The scripts, settings and lists a run works with (manifest.txt has the SHA-256 of each as the
# run read it) that read differently in the project now, one a line. A file that went onto the
# disk as it is is held against the project by dev_chk_copies; these are the ones that MAKE what
# is on the disk, so a change in one of them cannot be seen on the disk itself.
dev_changed_inputs() {
  python3 - "$DEV_MANIFEST" "$CONFIG_FILE" "$SCRIPTS" "$SECURITY" "$APT_RULES_DIR" "$LISTS_DIR" \
            "${DEV_USED_SCRIPTS[*]}" "${DEV_USED_SECURITY[*]}" <<'PY'
import hashlib
import os
import re
import sys

manifest, config, scripts, security, apt, lists = sys.argv[1:7]
used = {"live-build/scripts/": set(sys.argv[7].split()), "live-build/security/": set(sys.argv[8].split())}
places = (("live-build/scripts/", scripts), ("live-build/security/", security), ("live-build/apt/", apt),
          ("live-build/package-lists/", lists))
inside = False
with open(manifest, encoding="utf-8", errors="replace") as fh:
    for line in fh:
        if line.startswith("--- the project files this run read"):
            inside = True
            continue
        m = re.match(r"([0-9a-f]{64})  (\S.*)$", line.rstrip("\n")) if inside else None
        if not m:
            continue
        digest, rel = m.groups()
        path = config if rel == "os-config.env" else ""
        for prefix, base in places:
            name = rel[len(prefix):]
            if rel.startswith(prefix) and "/" not in name and (prefix not in used or name in used[prefix]):
                path = os.path.join(base, name)
        if not path:
            continue
        try:
            with open(path, "rb") as src:
                now = hashlib.sha256(src.read()).hexdigest()
        except OSError:
            now = "gone"
        if now != digest:
            print(rel)
PY
}

dev_check_inner() {     # dev_check_inner OUT_DIR BASE_ISO
  local f changed
  DEV_OUT_DIR="$1"
  BASE_ISO="$2"
  DEV_MANIFEST="${DEV_OUT_DIR}/manifest.txt"
  DEV_FAULTS=0
  dev_load_patch "$DEV_WORK"
  set_work "$DEV_WORK"
  readlink /proc/self/ns/mnt > "${WORK}/ns"
  [[ "$(cat "${WORK}/ns")" != "${DEV_OUTER_NS:-}" ]] || dev_fail "this part must run in a mount namespace of its own"
  trap dev_inner_tidy EXIT
  trap 'exit 143' TERM INT
  DEV_LOWER="${WORK}/lower"
  DEV_P="${WORK}/changes"
  DEV_B="${WORK}/boot-disc"
  KVER=""
  INITRD_NAME="initrd.img"
  export PYTHONDONTWRITEBYTECODE=1          # the project is read, never written
  echo "Checking the test media in ${DEV_OUT_DIR}"
  echo "  against the image ${BASE_ISO}"
  echo "  and the project as it is now (${SCRIPTS}, ${HOME_UI}, ${BOOT_ANIMATION}, ${LLM_DIR})"
  for f in "${DEV_FILES[@]}"; do
    if [[ ! -s "${DEV_OUT_DIR}/${f}" ]]; then
      printf 'FAULT  %s is in the folder\n         it is missing or empty\n' "$f"
      DEV_FAULTS=$(( DEV_FAULTS + 1 ))
    fi
  done
  if (( DEV_FAULTS > 0 )); then
    echo "The media are not whole: nothing more can be checked."
    exit 1
  fi
  sed -n 's/^made: /  made /p; s/^guard: /  guard: /p; s/^packages: NOT /  packages: NOT /p' "$DEV_MANIFEST"
  echo ""
  dev_check "changes.img is a sound ext4 file system labelled \"persistence\"" dev_chk_disk_file

  mkdir -p "$MNT" "$DEV_LOWER" "$DEV_P" "$DEV_B" "$SQ"
  if ! dev_mount_loop loop,ro "$BASE_ISO" "$MNT" 2>/dev/null || [[ ! -s "${MNT}/live/filesystem.squashfs" ]]; then
    printf 'FAULT  the image can be opened and holds a system\n         %s\n' "$BASE_ISO"
    exit 1
  fi
  if ! dev_squashfuse "${MNT}/live/filesystem.squashfs" "$DEV_LOWER" 2>/dev/null; then
    printf 'FAULT  the system inside the image can be opened\n'
    exit 1
  fi
  # Read-only: the disk's upper layer over the image's system, with no layer to write to.
  if ! dev_mount_loop loop,ro,noload "${DEV_OUT_DIR}/changes.img" "$DEV_P" 2>/dev/null \
     || ! mount -t overlay overlay -o "ro,lowerdir=${DEV_P}/rw:${DEV_LOWER}" "$SQ" 2>/dev/null; then
    printf 'FAULT  changes.img can be laid over the system of the image\n'
    exit 1
  fi
  mapfile -t LIVE_KERNELS < <(cd "${MNT}/live" && ls -1 vmlinuz-* 2>/dev/null || true)
  if (( ${#LIVE_KERNELS[@]} == 0 )); then
    mapfile -t LIVE_KERNELS < <(cd "${SQ}/boot" 2>/dev/null && ls -1 vmlinuz-* 2>/dev/null || true)
  fi
  if (( ${#LIVE_KERNELS[@]} == 1 )); then
    KVER="${LIVE_KERNELS[0]#vmlinuz-}"
    INITRD_NAME="initrd.img-${KVER}"
  fi

  dev_check "changes.img is laid out as live-boot expects it (persistence.conf \"/ union\", rw/, work/)" dev_chk_disk_layout
  dev_check "the image is the one the media were made on" dev_chk_base
  dev_check "changes.img holds what manifest.txt lists, entry for entry" dev_chk_listing
  dev_check "every package the build lists ask for is installed, and none that live-build/apt rules out" dev_chk_packages
  dev_check "the never-install rules in the system are the project's" dev_chk_rule_files
  dev_check "the system holds the kernel the image boots, and no other" dev_chk_kernel
  dev_check "nothing a user sees names the base system (debrand_image.py --check)" dev_chk_names
  dev_check "no update would stop or fail (package_settings.py --check)" dev_chk_settings
  dev_check "every file a finished image must hold is there (MUST_HAVE in patch-iso-packages.sh)" dev_chk_must_have
  dev_check "the loading animation is the project's" dev_chk_animation
  dev_check "the home screen is the project's" dev_chk_home_screen
  dev_check "the AI command, its parts and the protocol command are the project's files" dev_chk_programs
  dev_check "every project file that went onto the disk is still the same in the project" dev_chk_copies
  dev_check "the initramfs in the system passes the patch's checks" dev_chk_initramfs
  dev_check "the guard's signed manifest verifies with the key in the system and holds the home screen and the AI command" dev_chk_guard
  dev_check "the system has no ordinary account (the installer makes the one of the person installing)" dev_chk_accounts
  dev_check "the kernel's files in /boot are files of their own" dev_chk_boot_own
  if dev_mount_loop loop,ro "${DEV_OUT_DIR}/boot.iso" "$DEV_B" 2>/dev/null; then
    dev_check "boot.iso starts the image's kernel with the initramfs of the system, and its menu is the image's own lines" dev_chk_boot_disc
    dev_check "the installer start files on boot.iso are as a bake's must be (debrand_iso.py --check)" dev_chk_installer
  else
    printf 'FAULT  boot.iso can be opened\n'
    DEV_FAULTS=$(( DEV_FAULTS + 1 ))
  fi
  changed="$(dev_changed_inputs 2>/dev/null || true)"
  if [[ -n "$changed" ]]; then
    echo ""
    echo "NOTE   $(wc -l <<< "$changed") of the scripts, settings and lists the run worked with have changed in the project since:"
    head -n 12 <<< "$changed" | sed 's/^/         /'
    if (( $(wc -l <<< "$changed") > 12 )); then echo "         ... and $(( $(wc -l <<< "$changed") - 12 )) more"; fi
    echo "       What they put into the system may be different now. To test the project as it is, make the media again."
  fi
  echo ""
  if (( DEV_FAULTS > 0 )); then
    echo "${DEV_FAULTS} of the checks found a fault."
    exit 1
  fi
  echo "Every check passed."
}

# --- what the caller runs: starts the run in its own mount namespace, tidies after it --------------
dev_usage() {
  echo "usage: make-dev-disk.sh [--real-guard] [--keys DIR] [--server URL] [--room MB] [--append \"OPTIONS\"] BASE_ISO OUT_DIR" >&2
  echo "       make-dev-disk.sh --check OUT_DIR BASE_ISO" >&2
  echo "       make-dev-disk.sh --help" >&2
}

dev_own_copy() {     # dev_own_copy FILE: this script, as it is read now, with Windows line ends taken off
  local src="$DEV_SELF"
  [[ -f "$src" ]] || src="${SCRIPTS}/make-dev-disk.sh"      # "$0" can be a pipe
  sed 's/\r$//' "$src" > "$1"
}

dev_work_is_usable() {
  [[ "$1" == /* && "$1" != *[[:space:]:,]* && "$1" != "/" ]] \
    || dev_fail "the work folder must be a full path without blanks, colons or commas: '${1}'"
}

dev_build_outer() {
  local real=0 keydir="${GUARD_KEYDIR:-/build/keys}" server="http://10.0.2.2:18081" room=1024 append=""
  local base out log rc=0 inner tailer reason step started took f where i server_re append_re free
  while (( $# > 0 )); do
    case "$1" in
      --real-guard) real=1; shift ;;
      --keys)   [[ $# -ge 2 ]] || { dev_usage; exit 2; }; keydir="$2"; shift 2 ;;
      --server) [[ $# -ge 2 ]] || { dev_usage; exit 2; }; server="$2"; shift 2 ;;
      --room)   [[ $# -ge 2 ]] || { dev_usage; exit 2; }; room="$2"; shift 2 ;;
      --append) [[ $# -ge 2 ]] || { dev_usage; exit 2; }; append="$2"; shift 2 ;;
      --) shift; break ;;
      -*) echo "ERROR: unknown option ${1}" >&2; dev_usage; exit 2 ;;
      *) break ;;
    esac
  done
  [[ $# -eq 2 ]] || { dev_usage; exit 2; }
  [[ "$room" =~ ^[0-9]+$ ]] && (( room <= 500000 )) || dev_fail "--room takes a number of megabytes, not '${room}'"
  server_re='^https?://[A-Za-z0-9._:/-]+$'
  append_re='^[A-Za-z0-9 =._,:/@+-]*$'
  [[ "$server" =~ $server_re ]] || dev_fail "--server takes an http address, not '${server}'"
  [[ "$append" =~ $append_re ]] || dev_fail "--append takes kernel options (letters, digits and = . _ , : / @ + -), not '${append}'"
  [[ "$(id -u)" == "0" ]] || dev_fail "this needs root in the privileged kali-builder container (it mounts the image)"
  base="$(realpath -m -- "$1")"
  out="$(realpath -m -- "$2")"
  [[ -f "$base" ]] || dev_fail "the image to build on was not found: ${1}"
  dev_work_is_usable "$DEV_WORK"
  DEV_WORK="$(realpath -m -- "$DEV_WORK")"
  [[ "$out" != "$DEV_WORK" && "$out" != "$DEV_WORK"/* && "$DEV_WORK" != "$out"/* ]] \
    || dev_fail "the folder for the results and the work folder (${DEV_WORK}) must not lie in one another"
  dev_need_tools mount umount unshare chroot flock realpath mountpoint losetup blkid mke2fs dumpe2fs resize2fs e2fsck \
                 grub-mkrescue xorriso python3 cpio zstd gzip sha256sum openssl dpkg-query dpkg-divert tar cmp comm tail mdir mcopy
  dev_need_project
  if [[ "${SPECTRANOX_GUARD:-true}" == "true" ]]; then
    if (( real )); then
      if [[ ! -f "${keydir}/guard-private.pem" ]]; then
        echo "ERROR: the vendor key guard-private.pem is not in ${keydir}, so the system could not be signed." >&2
        echo "       Restore it from your backup of the keys folder. Nothing was changed." >&2
        exit 1
      fi
    elif [[ "$(realpath -m -- "$DEV_TEST_KEYS")" == "$(realpath -m -- "$keydir")" || "$(realpath -m -- "$DEV_TEST_KEYS")" == /build/* ]]; then
      dev_fail "the test key may not lie in the vendor's key folder or on drive C: (${DEV_TEST_KEYS})"
    fi
  fi
  mkdir -p "$out" 2>/dev/null && [[ -d "$out" && -w "$out" ]] || dev_fail "the folder for the results cannot be written: ${out}"

  # One run at a time: they share the work folder.
  mkdir -p "$(dirname "$DEV_WORK")"
  exec 9> "${DEV_WORK}.lock"
  flock -n 9 || dev_fail "another run of make-dev-disk.sh is at work (it holds ${DEV_WORK}.lock)"
  # The work volume lies inside Docker's disk on drive C: (space-guard.sh): deleted space is
  # handed back first, and nothing is started when C: is short. A run writes about 2.5 GB
  # there for a time (the changes, the boot disc and its files), most of it deleted again.
  # shellcheck source=../security/space-guard.sh
  source <(sed 's/\r$//' "${SECURITY}/space-guard.sh")
  trim_work
  require_host_room "$(( MIN_FREE_MB + 3000 ))" "making the test media" > /dev/null
  free="$(host_free_mb)"
  if [[ "$free" =~ ^[0-9]+$ ]]; then
    echo "  drive C: has ${free} MB free (the work volume lies inside Docker's disk there; a run needs about 2.5 GB of it for a time)"
  fi
  dev_clear_folder "$DEV_WORK"
  mkdir -p "$DEV_WORK"
  log="${DEV_WORK}/run.log"
  started="$(date -u +%s)"
  {
    echo "make-dev-disk.sh, started $(date -u '+%Y-%m-%d %H:%M:%S UTC')"
    echo "  the last image: ${base}"
    echo "  the results go to: ${out}"
    echo "  reading the project once (live-build ${LB_DIR}, llm ${LLM_DIR}, ${CONFIG_FILE}) into ${DEV_WORK}/project"
  } | tee "$log"
  dev_freeze_project "${DEV_WORK}/project"
  dev_own_copy "${DEV_WORK}/make-dev-disk.sh"

  env SCRIPTS="${DEV_WORK}/project/live-build/scripts" SECURITY="${DEV_WORK}/project/live-build/security" \
      HOME_UI="${DEV_WORK}/project/live-build/home-ui" LLM_DIR="${DEV_WORK}/project/llm" LB_DIR="${DEV_WORK}/project/live-build" \
      OS_CONFIG_FILE="${DEV_WORK}/project/os-config.env" LISTS_DIR="${DEV_WORK}/project/live-build/package-lists" \
      APT_RULES_DIR="${DEV_WORK}/project/live-build/apt" SPECTRANOX_DEV_WORK="$DEV_WORK" SPECTRANOX_DEV_TEST_KEYS="$DEV_TEST_KEYS" \
      BOOT_ANIMATION="${DEV_WORK}/project/live-build/boot-animation/$(basename "$BOOT_ANIMATION")" \
      DEV_PROJECT="${DEV_WORK}/project" DEV_PROJECT_FROM="read once from ${LB_DIR}, ${LLM_DIR} and ${CONFIG_FILE}" \
      DEV_GUARD="$( (( real )) && echo real || echo test )" DEV_KEYDIR="$keydir" DEV_SERVER="$server" DEV_ROOM_MB="$room" \
      DEV_APPEND="$append" DEV_STARTED_S="$started" DEV_OUTER_NS="$(readlink /proc/self/ns/mnt 2>/dev/null || true)" \
      unshare --mount --propagation private -- bash "${DEV_WORK}/make-dev-disk.sh" --inner-build "$base" >> "$log" 2>&1 9>&- &
  inner=$!
  tail -n +5 -f --pid="$inner" "$log" 2>/dev/null 9>&- &
  tailer=$!
  trap 'kill -TERM "$inner" 2>/dev/null || true' TERM INT
  wait "$inner" || rc=$?
  while kill -0 "$inner" 2>/dev/null; do rc=0; wait "$inner" || rc=$?; done
  trap - TERM INT
  for i in $(seq 1 50); do
    kill -0 "$tailer" 2>/dev/null || break
    sleep 0.1
  done
  kill "$tailer" 2>/dev/null || true
  wait "$tailer" 2>/dev/null || true
  # The run's mount namespace is gone with its last process, and every mount with it.
  dev_reap_namespace "${DEV_WORK}/ns" || true

  if (( rc == 0 )); then
    for f in "${DEV_FILES[@]}"; do
      [[ -s "${DEV_WORK}/out/${f}" ]] || { echo "ERROR: the run ended without writing ${f}" | tee -a "$log" >&2; rc=1; }
    done
  fi
  if (( rc == 0 )); then
    # All three or none: an earlier result stays whole until the new one is.
    for f in "${DEV_FILES[@]}"; do
      mv -f "${DEV_WORK}/out/${f}" "${out}/.${f}.new" \
        || { echo "ERROR: ${f} could not be written to ${out}" | tee -a "$log" >&2; rc=1; break; }
    done
  fi
  if (( rc == 0 )); then
    for f in "${DEV_FILES[@]}"; do mv -f "${out}/.${f}.new" "${out}/${f}"; done
    rm -f "${out}/make-dev-disk.failed.log"
    took=$(( $(date -u +%s) - started ))
    if [[ "${SPECTRANOX_DEV_KEEP_WORK:-0}" == "1" ]]; then
      echo "  the work folder is kept, as asked: ${DEV_WORK} ($(du -sh "$DEV_WORK" | awk '{print $1}'))"
    else
      dev_clear_folder "$DEV_WORK" && rmdir "$DEV_WORK"
    fi
    trim_work
    echo ""
    echo "=== The test media are written: ${out} (the run took $(( took / 60 )) min $(( took % 60 )) s) ==="
    for f in "${DEV_FILES[@]}"; do
      echo "  ${f}: $(stat -c %s "${out}/${f}") bytes ($(du -h "${out}/${f}" | awk '{print $1}') on this volume)"
    done
    echo "  check them:  bash ${SCRIPTS}/make-dev-disk.sh --check ${out} ${base}"
    exit 0
  fi

  rm -f "${out}"/.changes.img.new "${out}"/.boot.iso.new "${out}"/.manifest.txt.new
  step="$(cat "${DEV_WORK}/step" 2>/dev/null || echo "its start")"
  reason="$(grep -a -E '^ERROR: ' "$log" 2>/dev/null | tail -n 1 | sed -e 's/^ERROR: //' -e 's/[[:space:]:]*$//')"
  if [[ -z "$reason" ]] && (( rc > 128 )); then reason="it was ended from outside (status ${rc})"; fi
  where="$log"
  if cp "$log" "${out}/make-dev-disk.failed.log" 2>/dev/null; then where="${out}/make-dev-disk.failed.log"; fi
  if [[ "${SPECTRANOX_DEV_KEEP_WORK:-0}" == "1" ]]; then
    echo "  the work folder is kept, as asked: ${DEV_WORK}" >&2
  elif [[ "$where" == "$log" ]]; then
    find "$DEV_WORK" -xdev -mindepth 1 ! -path "$log" -delete 2>/dev/null || true
  else
    dev_clear_folder "$DEV_WORK" && rmdir "$DEV_WORK" || true
  fi
  trim_work
  echo "make-dev-disk.sh: NOT MADE, nothing in ${out} was changed. It stopped in step ${step}: ${reason:-no reason was printed}. The log: ${where}" >&2
  exit "$(( rc == 0 ? 1 : rc ))"
}

dev_check_outer() {
  local out base work rc=0
  [[ $# -eq 2 ]] || { dev_usage; exit 2; }
  [[ "$(id -u)" == "0" ]] || dev_fail "this needs root in the privileged kali-builder container (it mounts the image)"
  out="$(realpath -m -- "$1")"
  base="$(realpath -m -- "$2")"
  [[ -d "$out" ]] || dev_fail "the folder with the test media was not found: ${1}"
  [[ -f "$base" ]] || dev_fail "the image was not found: ${2}"
  dev_need_tools mount umount unshare realpath mountpoint blkid e2fsck python3 cpio zstd gzip sha256sum dpkg-query dpkg-divert cmp comm
  dev_need_project
  work="${SPECTRANOX_DEV_CHECK_WORK:-/tmp/dev-check.$$}"
  dev_work_is_usable "$work"
  dev_clear_folder "$work"
  mkdir -p "$work"
  dev_own_copy "${work}/make-dev-disk.sh"
  env SPECTRANOX_DEV_WORK="$work" DEV_OUTER_NS="$(readlink /proc/self/ns/mnt 2>/dev/null || true)" \
      unshare --mount --propagation private -- bash "${work}/make-dev-disk.sh" --inner-check "$out" "$base" || rc=$?
  dev_reap_namespace "${work}/ns" || true
  dev_clear_folder "$work" && rmdir "$work" || true
  exit "$rc"
}

dev_main() {
  case "${1:-}" in
    -h|--help) dev_help; exit 0 ;;
    "") dev_usage; exit 2 ;;
    --inner-build) shift; dev_build_inner "$@" ;;
    --inner-check) shift; dev_check_inner "$@" ;;
    --check) shift; dev_check_outer "$@" ;;
    *) dev_build_outer "$@" ;;
  esac
}

# Read as a library (the tests do): the functions above, and nothing else. Run as a script,
# the whole file has been read before the first step starts.
if [[ "${BASH_SOURCE[0]}" != "$0" ]]; then return 0; fi
dev_main "$@"
