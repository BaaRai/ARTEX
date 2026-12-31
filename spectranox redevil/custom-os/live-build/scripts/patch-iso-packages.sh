#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# patch-iso-packages.sh [ISO] [KEYDIR]                (manage.ps1 patch-packages)
# -----------------------------------------------------------------------------
# Brings the packages of an EXISTING ISO up to what the build lists name today,
# without a full rebuild. The other patch scripts copy files; none of them
# installs a package, so a change to live-build/package-lists reached the image
# only through build-iso.sh.
#
#   1. opens the ISO and reads which kernel it boots and what its initramfs holds
#   2. unpacks /live/filesystem.squashfs (read straight from the mounted ISO)
#   3. installs, inside that system, every package the lists name: the tier list,
#      the Parrot list and the packs of OS_PACKS (os-config.env), with the
#      never-install rules of live-build/apt/*.pref in force. Maintainer scripts
#      run as they do in a build: no service is started, and the machine is
#      called localhost.localdomain, not by the builder's name. The install may
#      remove nothing. What its upgrades leave installed with nothing needing it
#      (a library replaced by one with a new name) is taken out afterwards, that
#      and nothing else: a build never has such a package, and the ISO's
#      installer would take it out of an installed system.
#   4. puts back what the build changed in packaged files where an upgrade wrote
#      over it (branding, boot theme), then rebuilds the initramfs for the kernel
#      the ISO boots and checks what is inside it
#   5. leaves the system as a build leaves it after its packages: the units the
#      build switches off are off, no host keys or machine identity made by a
#      maintainer script stay, logs and temporary files are as before, the
#      "locate" database knows the new files
#   5a. installs the project's home screen (apply-home-ui.sh: top bar, clock widget,
#      dock) and the project's own programs (the AI command and its parts, the protocol
#      command), which no package brings, and checks them against the project's files
#   5b. keeps the base system's name out of what a user sees (apply-debranding.sh:
#      menu, themes, browsers, an installed system's boot menu) and stops if any is left
#   5c. keeps updates from stopping or failing (package_settings.py: dpkg is told about
#      the package settings files the build changed, three artwork packages whose
#      install scripts need deleted pictures are held, xrdp's machine secrets are made on
#      each machine) and stops if any is left
#   6. installs the current guard and signs the manifest (guard-root.sh)
#   7. repacks, writes the new ISO on the work volume with the new squashfs, the
#      new initramfs, a true package list and true checksum lists, and checks it
#   8. replaces the ISO in the output folder and signs it. The replace is
#      space-guard.sh's: with room on drive C: for a second image, the ISO it
#      replaces is kept as <ISO>.previous, and an older <ISO>.previous is dropped
#      first (one earlier image is kept, not two); without room, the ISO is
#      written over in place and no earlier image is kept.
#
# The output ISO is not touched before step 8. The kernel is not changed: this
# script stops if the image's kernel is not the one the ISO boots, before and
# after the install.
#
# SPECTRANOX_PATCH_HOLD=1 makes it wait after step 5, with the unpacked system
# and a record of what changed left to look at:  touch <work>/go  continues,
# touch <work>/stop  ends with the ISO unchanged.
#
# The image that step 7 wrote and checked is noted as checked (its size and
# SHA-256, and which ISO it was built to replace). If step 8 stops (it has: the
# check of the copy on drive C: ran out of memory), that image is kept on the
# work volume, and a new run refuses to start while it is there.
#   patch-iso-packages.sh --finish [ISO] [KEYDIR]
# holds the kept image against its note, puts it in place and signs it. With room
# on drive C: the ISO in the output folder stays as it was until the copy beside
# it is confirmed; without room it is written over in place, and after a stop it
# must not be used until --finish has gone through.
#   patch-iso-packages.sh --sign [ISO] [KEYDIR]
# signs an ISO that was put in place when the signing step did not finish.
#
# SPECTRANOX_PATCH_KEEP=1 does everything but step 8 and keeps the checked image
# on the work volume (for when the ISO in the output folder is in use).
# SPECTRANOX_PATCH_BASE=<iso> builds on another ISO than the one that is replaced.
# It may not be <ISO>.new, and it may be <ISO>.previous only together with
# SPECTRANOX_PATCH_KEEP=1: step 8 drops that file before it copies anything.
#
# Disk space and "one ISO job at a time" work as in security/apply-guard-to-iso.sh
# (space-guard.sh, /lb-work/.iso-job.lock).
#
#   patch-iso-packages.sh --print-lists       the list files this would install
#   patch-iso-packages.sh --print-names       the package names, one per line
#   patch-iso-packages.sh --print-off-units   the units a build switches off
# (these read only os-config.env, the lists and apply-os-optimizations.sh;
#  nothing is opened or changed)
# =============================================================================

CONFIG_FILE="${OS_CONFIG_FILE:-/workspace/os-config.env}"
LISTS_DIR="${LISTS_DIR:-/workspace/live-build/package-lists}"
APT_RULES_DIR="${APT_RULES_DIR:-/workspace/live-build/apt}"
SCRIPTS="${SCRIPTS:-/workspace/live-build/scripts}"
BOOT_ANIMATION="${BOOT_ANIMATION:-/workspace/live-build/boot-animation/theme}"   # the loading animation (script and pieces)
SECURITY="${SECURITY:-/workspace/live-build/security}"
HOME_UI="${HOME_UI:-/workspace/live-build/home-ui}"     # artwork, start page and banners of the debranding, the home screen
LLM_DIR="${LLM_DIR:-/workspace/llm}"                    # the project's own programs (the AI command, protocol)
LB_DIR="${LB_DIR:-/workspace/live-build}"
HOLD_MAX="${SPECTRANOX_PATCH_HOLD_MAX:-10800}"       # seconds a hold waits for an answer
WORK_DIR="${SPECTRANOX_PATCH_WORK:-/lb-work/pkg-patch}"
JOB_LOCK="${SPECTRANOX_ISO_LOCK:-/lb-work/.iso-job.lock}"
SELF="${SCRIPTS}/patch-iso-packages.sh"              # how to call this script again ("$0" can be a pipe)

# Reading an initramfs and the check of rule 1 are shared with verify-iso.sh.
if [[ ! -f "${SCRIPTS}/image-checks.sh" ]]; then
  echo "ERROR: missing ${SCRIPTS}/image-checks.sh" >&2
  return 1 2>/dev/null || exit 1
fi
# shellcheck source=image-checks.sh
source <(sed 's/\r$//' "${SCRIPTS}/image-checks.sh")
# shellcheck source=build-params.sh
source <(sed 's/\r$//' "${SCRIPTS}/build-params.sh")

# --- which lists, which names: the same choice build-iso.sh makes --------------
load_config() {
  [[ -f "$CONFIG_FILE" ]] || { echo "ERROR: missing OS config file at $CONFIG_FILE" >&2; return 1; }
  # shellcheck disable=SC1090
  source <(sed 's/\r$//' "$CONFIG_FILE")
  OS_DESKTOP="${OS_DESKTOP:-xfce}"
  OS_PACKAGE_TIER="${OS_PACKAGE_TIER:-default}"
  OS_PARROT_PARITY="${OS_PARROT_PARITY:-core}"
  OS_PACKS="${OS_PACKS-features forensics}"
}

list_files() {
  local pack file
  if [[ "$OS_DESKTOP" != "xfce" || "$OS_PACKAGE_TIER" == "minimal" ]]; then
    echo "ERROR: this script patches the XFCE image of the default or large tier." >&2
    echo "       os-config.env asks for desktop '${OS_DESKTOP}', tier '${OS_PACKAGE_TIER}': that needs a full build." >&2
    return 1
  fi
  echo "${LISTS_DIR}/spectranox-default.list.chroot"
  if [[ "$OS_PARROT_PARITY" == "core" || "$OS_PARROT_PARITY" == "everything" ]]; then
    echo "${LISTS_DIR}/parrot-compat-core.list.chroot"
    if [[ "$OS_PARROT_PARITY" == "everything" ]]; then echo "${LISTS_DIR}/parrot-compat-extra.list.chroot"; fi
  fi
  for pack in $OS_PACKS; do
    file="${LISTS_DIR}/pack-${pack}.list.chroot"
    if [[ ! -f "$file" ]]; then
      echo "ERROR: OS_PACKS names the pack '${pack}', but ${file} does not exist." >&2
      return 1
    fi
    echo "$file"
  done
}

package_names() {
  local files
  files="$(list_files)" || return 1
  {
    while IFS= read -r file; do
      [[ -f "$file" ]] || { echo "ERROR: list not found: $file" >&2; return 1; }
      sed 's/\r$//' "$file"
    done <<< "$files"
    if [[ "$OS_PACKAGE_TIER" == "large" ]]; then echo "kali-linux-large"; fi
  } | grep -v -E '^[[:space:]]*(#|$)' | sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//' | sort -u
}

# The units a build switches off once its packages are in. The list lives in one
# place, apply-os-optimizations.sh (section 7), and is read from there.
off_units() {
  local src="${SCRIPTS}/apply-os-optimizations.sh" names
  [[ -f "$src" ]] || { echo "ERROR: missing ${src}" >&2; return 1; }
  names="$(sed 's/\r$//' "$src" | sed -n '/^DISABLE_UNITS=(/,/^)/p' | sed -e '1d' -e '$d' -e 's/#.*//' \
            | tr -s ' \t' '\n' | grep -v '^$' || true)"
  [[ -n "$names" ]] || { echo "ERROR: no DISABLE_UNITS list found in ${src}" >&2; return 1; }
  echo "$names"
}

# --- where the work happens -------------------------------------------------------
set_work() {
  # As the kernel names it (no trailing slash, no link on the way): the look for
  # processes inside the unpacked system and for its mounts compares with that name.
  WORK="$(realpath -m -- "$1")"
  SQ="${WORK}/squashfs-root"
  NEW_SQ="${WORK}/new.squashfs"
  NEW_ISO="${WORK}/new.iso"
  CHECKED="${WORK}/new.iso.checked"   # the note that says new.iso passed every check, and what it is for
  NEW_INITRD="${WORK}/new-initrd.img"
  NEW_INITRD_LIGHT="${WORK}/new-initrd-light.img"
  NEW_PACKAGES="${WORK}/filesystem.packages"
  NEW_REMOVE="${WORK}/filesystem.packages-remove"
  RESOLV_KEEP="${WORK}/resolv.conf.kept"
  LISTS_KEEP="${WORK}/apt-lists.kept"
  KEPT="${WORK}/kept"                 # how the build left the system, noted before the install
  RECORD="${WORK}/packages-patch.txt"
  MNT="${WORK}/mnt-old"
  MNT_NEW="${WORK}/mnt-new"
  # Everything a process inside the unpacked system could hold, deepest first.
  ROOT_MOUNTS=("${SQ}/run" "${SQ}/tmp" "${SQ}/dev/pts" "${SQ}/dev" "${SQ}/sys" "${SQ}/proc")
}

# --- inside the unpacked system ----------------------------------------------------
# A command inside it runs without this job's lock (a process that stays behind
# must not keep the lock) and under the machine name a build gives it.
in_root() {
  unshare --uts sh -c 'hostname localhost.localdomain 2>/dev/null; exec chroot "$@"' sh "$SQ" "$@" 9>&-
}

root_processes() {   # processes still living inside the unpacked system
  local proc
  for proc in /proc/[0-9]*; do
    if [[ "$(readlink "${proc}/root" 2>/dev/null || true)" == "$SQ" ]]; then echo "${proc#/proc/}"; fi
  done
}

clear_root() {       # end them; one that was started after a look is found by the next look
  local try pids
  for try in 1 2 3 4 5 6 7 8 9 10; do
    pids="$(root_processes)"
    [[ -n "$pids" ]] || return 0
    # shellcheck disable=SC2086
    kill -9 $pids 2>/dev/null || true
    sleep 1
  done
  [[ -z "$(root_processes)" ]]
}

leave_root() {
  local m
  clear_root || true
  for m in "${ROOT_MOUNTS[@]}"; do
    if mountpoint -q "$m" 2>/dev/null; then umount "$m" 2>/dev/null || umount -l "$m" 2>/dev/null || true; fi
  done
}

# What starts by itself in the unpacked system: enabled units, desktop autostart entries, cron jobs.
switched_on() {   # switched_on OUT
  {
    ( cd "${SQ}/etc/systemd" && find system user -type l -printf 'unit   %p\n' 2>/dev/null ) || true
    ( cd "${SQ}/etc/xdg/autostart" 2>/dev/null && find . -maxdepth 1 -type f -printf 'start  %f\n' ) || true
    ( cd "${SQ}/etc" && find cron.d cron.daily cron.hourly cron.weekly -type f -printf 'cron   %p\n' 2>/dev/null ) || true
  } | sort > "$1"
}

# A build switches some units off after its packages are in (apply-os-optimizations.sh,
# section 7: every link of that name up to two levels below etc/systemd/system). Here
# the same is done for the links this install made.
switch_off_as_build() {   # switch_off_as_build NEW_LINKS OFF_UNITS OUT
  local kind rel slashes
  : > "$3"
  while read -r kind rel; do
    [[ "$kind" == "unit" && "$rel" == system/* ]] || continue
    slashes="${rel//[^\/]/}"
    (( ${#slashes} <= 2 )) || continue
    if grep -q -x -F -- "${rel##*/}" "$2"; then
      rm -f -- "${SQ}/etc/systemd/${rel}"
      echo "$rel" >> "$3"
    fi
  done < "$1"
}

# --- the conditions a build gives its maintainer scripts ---------------------------
# live-build, chroot_dpkg and chroot_hostname: start-stop-daemon does nothing, so no
# maintainer script starts a daemon inside the unpacked system, and "hostname"
# answers localhost.localdomain. (policy-rc.d, which stops invoke-rc.d, is written
# beside this.) The image is /usr-merged; where dpkg still owns the /sbin name, the
# pair of diversions is the other way round, as in live-build.
DIVERTED='/(usr/)?s?bin/(start-stop-daemon|hostname)'

# dpkg-divert warns each time that renaming a file of an essential package is
# dangerous. That is what live-build does in every build, for the time of the
# install; the warnings are kept in a log and shown only if a diversion fails.
divert() {
  in_root dpkg-divert --quiet "$@" 2>> "${WORK}/divert.log" \
    || { echo "ERROR: dpkg-divert $* failed:" >&2; tail -n 5 "${WORK}/divert.log" >&2; return 1; }
}

divert_for_install() {
  local there
  there="$(in_root dpkg-divert --list 2>/dev/null | grep -E " ${DIVERTED} to " || true)"
  [[ -z "$there" ]] || { echo "ERROR: the image already diverts a program this script diverts for the install: ${there}" >&2; return 1; }
  if in_root dpkg -S /sbin/start-stop-daemon >/dev/null 2>&1; then
    divert --rename --add --divert /sbin/start-stop-daemon.distrib.usr-is-merged /sbin/start-stop-daemon
    divert --no-rename --add /usr/sbin/start-stop-daemon
  else
    divert --rename --add /usr/sbin/start-stop-daemon
    divert --no-rename --add --divert /sbin/start-stop-daemon.distrib.usr-is-merged /sbin/start-stop-daemon
  fi
  ln -fs /bin/true "${SQ}/usr/sbin/start-stop-daemon"
  divert --rename --add /usr/bin/hostname
  divert --rename --add --divert /bin/hostname.distrib.usr-is-merged /bin/hostname
  printf '#!/bin/sh\n\necho "localhost.localdomain"\n' > "${SQ}/usr/bin/hostname"
  chmod 755 "${SQ}/usr/bin/hostname"
}

undo_diversions() {
  rm -f "${SQ}/usr/sbin/start-stop-daemon"
  divert --rename --remove /sbin/start-stop-daemon
  divert --rename --remove /usr/sbin/start-stop-daemon
  rm -f "${SQ}/usr/bin/hostname"
  divert --rename --remove /bin/hostname
  divert --rename --remove /usr/bin/hostname
}

check_diversions_gone() {
  local left bad f
  left="$(in_root dpkg-divert --list 2>/dev/null | grep -E " ${DIVERTED} to " || true)"
  [[ -z "$left" ]] || { echo "ERROR: a diversion made for the install is still in the image: ${left}" >&2; return 1; }
  for f in usr/sbin/start-stop-daemon usr/bin/hostname; do
    [[ -f "${SQ}/${f}" && ! -L "${SQ}/${f}" && -x "${SQ}/${f}" ]] \
      || { echo "ERROR: /${f} is not a program any more after the install" >&2; return 1; }
    [[ ! -e "${SQ}/${f}.distrib" && ! -L "${SQ}/${f}.distrib" ]] \
      || { echo "ERROR: /${f}.distrib was left behind by the install" >&2; return 1; }
  done
  bad="$(in_root dpkg --verify dpkg hostname 2>/dev/null | grep -E "${DIVERTED}\$" || true)"
  [[ -z "$bad" ]] || { echo "ERROR: after the install these are not the files of their packages: ${bad}" >&2; return 1; }
}

# --- what the build changed stays changed ------------------------------------------
# The build's hooks run after the packages are in and change packaged files:
# os-release, the boot theme, icons, kali-motd; they also take files out (other boot
# themes, wallpapers). An upgrade that this install needs writes the package's own
# file over such a change, or brings a removed file back. So the state of every
# packaged file that differs from its package is noted before the install and put
# back after it. The same is done for a few files a build settles by hand.
#
# Not noted, because nothing writes over them or because they are meant to change:
#   * configuration files (dpkg keeps the one in place, --force-confold; where one
#     reads differently after the install, a maintainer script wrote it on purpose,
#     as kali-menu does with its menu file for every new tool)
#   * diverted files (they differ from "their" package by design, and follow the
#     package that diverts them)
SETTLED_BY_THE_BUILD=(/etc/machine-id /etc/hostname /etc/hosts /etc/fstab /etc/adjtime /etc/default/locale /etc/environment)

state_of() {   # one word for what is at a path inside the unpacked system
  local p="${SQ}$1"
  if [[ -L "$p" ]]; then echo "link:$(readlink "$p")"
  elif [[ -f "$p" ]]; then echo "file:$(sha256sum < "$p" | awk '{print $1}'):$(stat -c '%a:%u:%g' "$p")"
  elif [[ -d "$p" ]]; then echo "dir"
  elif [[ -e "$p" ]]; then echo "other"
  else echo "missing"; fi
}

# The paths "dpkg --verify" reports that are not configuration files. A line is nine
# characters of result, a blank, "c" for a configuration file or a blank, a blank,
# the path:   "??5??????   /usr/lib/os-release"   "??5?????? c /etc/issue"
#             "missing     /usr/share/grub/themes/kali/theme.txt"
verify_paths() {
  sed -n 's|^.\{9\} [^c] \(/.*\)$|\1|p' "$1"
}

diverted_paths() {   # both names of every diversion in the output of "dpkg-divert --list"
  sed -n 's/^\(local \)\{0,1\}diversion of \(.*\) to \(.*\)$/\2\n\3/p' "$1" | sed 's/ by [^ ]*$//' | sort -u
}

keep_changes_before() {
  local rc=0
  mkdir -p "$KEPT"
  in_root dpkg --verify > "${KEPT}/verify-before.txt" 2> "${KEPT}/verify-before.err" || rc=$?
  if (( rc > 1 )) || [[ -s "${KEPT}/verify-before.err" ]]; then
    echo "ERROR: the packaged files of the image could not be checked (dpkg --verify, status ${rc}):" >&2
    head -n 5 "${KEPT}/verify-before.err" >&2
    return 1
  fi
  in_root dpkg-divert --list > "${KEPT}/diversions-before.txt"
  diverted_paths "${KEPT}/diversions-before.txt" > "${KEPT}/diverted.txt"
  # Package files the name rules change where they lie (debrand_image.py): the image's apt
  # hook and step 5 apply the rule to a new version, so the old version is not put back.
  sed -n 's/^edited  //p' "${SQ}/usr/lib/spectranox-os/edited-files" 2>/dev/null >> "${KEPT}/diverted.txt" || true
  # /var/lib/apt/lists is put aside and brought back whole by this script.
  { verify_paths "${KEPT}/verify-before.txt" | grep -v '^/var/lib/apt/lists/' | grep -v -x -F -f "${KEPT}/diverted.txt" || true
    printf '%s\n' "${SETTLED_BY_THE_BUILD[@]}"; } | sort -u > "${KEPT}/paths.txt"
  note_paths
}

note_paths() {   # the state of every path in ${KEPT}/paths.txt, with a copy of what is there
  local n=0 path state dir
  mkdir -p "${KEPT}/files"
  : > "${KEPT}/index.tsv"
  : > "${KEPT}/absent-dirs.txt"
  while IFS= read -r path; do
    n=$((n + 1))
    state="$(state_of "$path")"
    printf '%s\t%s\t%s\n' "$n" "$state" "$path" >> "${KEPT}/index.tsv"
    case "$state" in
      file:*|link:*) cp -a --no-dereference "${SQ}${path}" "${KEPT}/files/${n}" ;;
      missing)
        dir="$(dirname "$path")"
        while [[ "$dir" != "/" && ! -d "${SQ}${dir}" ]]; do echo "$dir" >> "${KEPT}/absent-dirs.txt"; dir="$(dirname "$dir")"; done ;;
    esac
  done < "${KEPT}/paths.txt"
  KEPT_COUNT=$n
}

keep_changes_after() {   # puts back; lists what it did in ${KEPT}/restored.txt
  local n state path now dir
  : > "${KEPT}/restored.txt"
  : > "${KEPT}/dirs-back.txt"
  while IFS=$'\t' read -r n state path; do
    now="$(state_of "$path")"
    [[ "$now" != "$state" ]] || continue
    if [[ "$state" == "missing" && "$now" == "dir" ]]; then
      echo "$path" >> "${KEPT}/dirs-back.txt"     # a folder the build took out: emptied below, once its files are out
      continue
    fi
    if [[ "$now" == "dir" || "$state" == "dir" || "$state" == "other" ]]; then
      echo "ERROR: ${path} was '${state%%:*}' before the install and is '${now%%:*}' now; that is not put back by itself" >&2
      return 1
    fi
    rm -f -- "${SQ}${path}"
    case "$state" in
      file:*|link:*)
        mkdir -p "$(dirname "${SQ}${path}")"
        cp -a --no-dereference "${KEPT}/files/${n}" "${SQ}${path}"
        printf 'put back    %s\n' "$path" >> "${KEPT}/restored.txt" ;;
      missing)
        printf 'taken out   %s\n' "$path" >> "${KEPT}/restored.txt" ;;
    esac
  done < "${KEPT}/index.tsv"
  # Folders that were not there before go again once they are empty, deepest first.
  sort -r -u "${KEPT}/absent-dirs.txt" "${KEPT}/dirs-back.txt" | while IFS= read -r dir; do
    if [[ -d "${SQ}${dir}" && ! -L "${SQ}${dir}" ]] && rmdir "${SQ}${dir}" 2>/dev/null; then
      if grep -q -x -F -- "$dir" "${KEPT}/dirs-back.txt"; then printf 'taken out   %s\n' "$dir" >> "${KEPT}/restored.txt"; fi
    fi
  done
  # One that now holds a file the build never saw stays, and is named.
  while IFS= read -r dir; do
    if [[ -d "${SQ}${dir}" ]]; then
      printf 'left in     %s  (it holds files that are new in this version)\n' "$dir" >> "${KEPT}/restored.txt"
    fi
  done < "${KEPT}/dirs-back.txt"
}

# The build's boot-sequence hook (0250) keeps only its own boot themes. One that a
# new package brings is taken out the same way.
themes_now() {
  ( cd "$SQ" && ls -1d usr/share/plymouth/themes/* usr/share/grub/themes/kali boot/grub/themes/kali \
                       etc/default/grub.d/*kali* 2>/dev/null || true ) | sort -u
}

purge_new_themes() {   # lists what it took out in ${KEPT}/themes-purged.txt
  local rel
  : > "${KEPT}/themes-purged.txt"
  themes_now > "${KEPT}/themes-after.txt"
  while IFS= read -r rel; do
    case "$rel" in
      usr/share/plymouth/themes/spectranox|usr/share/plymouth/themes/details|usr/share/plymouth/themes/text) continue ;;
      usr/share/plymouth/themes/default.plymouth|usr/share/plymouth/themes/text.plymouth) continue ;;
    esac
    rm -rf -- "${SQ:?}/${rel}"
    echo "$rel" >> "${KEPT}/themes-purged.txt"
  done < <(comm -13 "${KEPT}/themes-before.txt" "${KEPT}/themes-after.txt")
}

# --- what a build clears away after its packages -----------------------------------
# live-build's own hooks 8010 to 8090 and chroot_hacks: backup copies of the account
# files and of dpkg's and debconf's databases, the D-Bus machine id, mdadm's
# configuration, the SSH host keys and the self-signed certificate a maintainer
# script made (an image must not carry one set for every machine it boots), apt's
# caches, and what was left in /var/tmp and in root's home. Only what this install
# made is cleared: what was there before stays.
leftover_candidates() {
  ( cd "$SQ" || exit 0
    ls -1d \
      boot/*.bak boot/*.old-dkms vmlinuz.old initrd.img.old \
      etc/apt/sources.list~ etc/apt/trusted.gpg~ etc/passwd- etc/group- etc/shadow- etc/gshadow- \
      var/cache/debconf/*-old var/lib/dpkg/*-old usr/share/info/dir.old \
      var/lib/dbus/machine-id etc/mdadm/mdadm.conf \
      etc/ssh/ssh_host_*_key etc/ssh/ssh_host_*_key.pub \
      etc/ssl/certs/ssl-cert-snakeoil.pem etc/ssl/private/ssl-cert-snakeoil.key \
      etc/.pwd.lock var/cache/apt/pkgcache.bin var/cache/apt/srcpkgcache.bin \
      var/lib/apt/listchanges var/lib/apt/listchanges-old \
      2>/dev/null || true
    find etc -xdev \( -name '*.dpkg-dist' -o -name '*.dpkg-new' -o -name '*.dpkg-old' -o -name '*.dpkg-tmp' \
                      -o -name '*.ucf-dist' -o -name '*.ucf-new' -o -name '*.ucf-old' \) 2>/dev/null || true
    find var/tmp root -mindepth 1 -maxdepth 1 2>/dev/null || true
  ) | sort -u
}

clear_leftovers() {   # lists what it cleared in ${KEPT}/leftovers-new.txt
  local rel
  leftover_candidates > "${KEPT}/leftovers-after.txt"
  comm -13 "${KEPT}/leftovers-before.txt" "${KEPT}/leftovers-after.txt" > "${KEPT}/leftovers-new.txt"
  if grep -q -x -F 'etc/ssl/certs/ssl-cert-snakeoil.pem' "${KEPT}/leftovers-new.txt"; then
    # the certificate has a second name made from its hash
    find "${SQ}/etc/ssl/certs" -maxdepth 1 -type l -lname '*ssl-cert-snakeoil.pem' -delete
  fi
  while IFS= read -r rel; do
    [[ -n "$rel" ]] || continue
    rm -rf -- "${SQ:?}/${rel}"
  done < "${KEPT}/leftovers-new.txt"
}

# Python bytecode: a package's install script compiles its modules. A build deletes
# every *.pyc under /usr after its packages (live-build's hook 9010); Python makes
# them again when a module is first used. Here the ones this install made go.
pyc_now() {
  ( cd "$SQ" && find usr -xdev -type f -name '*.pyc' 2>/dev/null || true ) | sort
}

clear_new_bytecode() {   # lists what it deleted in ${KEPT}/pyc-new.txt
  pyc_now > "${KEPT}/pyc-after.txt"
  comm -13 "${KEPT}/pyc-before.txt" "${KEPT}/pyc-after.txt" > "${KEPT}/pyc-new.txt"
  if [[ -s "${KEPT}/pyc-new.txt" ]]; then
    ( cd "$SQ" && tr '\n' '\0' < "${KEPT}/pyc-new.txt" | xargs -0 -r rm -f -- )
  fi
}

# Logs: what the install wrote into a log that was there is taken out again, and a
# log it started is emptied (a build empties every log after its packages).
logs_after() {
  local f
  ( cd "${SQ}/var/log" && find . -type f ) | while IFS= read -r f; do
    if [[ -f "${KEPT}/var-log/${f}" ]]; then
      cp -a "${KEPT}/var-log/${f}" "${SQ}/var/log/${f}"
    else
      truncate --no-create --size=0 "${SQ}/var/log/${f}"
    fi
  done
  # A log that was there and that a package's script deleted comes back as it was,
  # with the folders it lay in. (A log whose name is a folder now is left for the
  # last look, which stops the run.)
  ( cd "${KEPT}/var-log" && find . -type f ) | while IFS= read -r f; do
    if [[ ! -e "${SQ}/var/log/${f}" && ! -L "${SQ}/var/log/${f}" ]]; then
      ( cd "${KEPT}/var-log" && cp -a --parents -- "$f" "${SQ}/var/log/" )
    fi
  done
}

etc_hashes() {
  ( cd "${SQ}/etc" && find . -xdev -type f -print0 | sort -z | xargs -0 -r sha256sum 2>/dev/null \
      | sed 's/^\([0-9a-f]\{64\}\)  /\1\t/' ) || true
}

etc_changed() {   # files of /etc that were there before the install and read differently now
  awk -F'\t' 'NR == FNR {a[$2] = $1; next} ($2 in a) && a[$2] != $1 {print $2}' "${KEPT}/etc-before.tsv" <(etc_hashes) \
    | sed 's|^\./|/etc/|'
}

name_leaks() {    # files that name the builder: a maintainer script must never write that name into the image
  [[ -n "${BUILDER_NAME:-}" ]] || return 0
  ( cd "$SQ" && grep -rIl -F --exclude-dir=lists -- "$BUILDER_NAME" etc var/lib root home 2>/dev/null || true ) | sort -u
}

# What a build clears away and the image holds before the install: those stay, as the
# build left them. apt's caches are never the build's (a build clears them), so an image
# that carries them from an earlier run of this script loses them as well.
leftovers_before() {
  leftover_candidates | grep -v -x -F -e var/cache/apt/pkgcache.bin -e var/cache/apt/srcpkgcache.bin || true
}

note_before() {
  mkdir -p "$KEPT"
  keep_changes_before
  leftovers_before > "${KEPT}/leftovers-before.txt"
  rm -rf "${KEPT}/var-log"
  cp -a "${SQ}/var/log" "${KEPT}/var-log"
  themes_now > "${KEPT}/themes-before.txt"
  pyc_now > "${KEPT}/pyc-before.txt"
  etc_hashes > "${KEPT}/etc-before.tsv"
  name_leaks > "${KEPT}/leaks-before.txt"
}

# live-build's hook 1010 and Kali's kali-hacks: with cryptsetup in the system, the
# initramfs is told to take it in, for the boot menu's "encrypted persistence" entry.
enable_cryptsetup_in_initramfs() {
  local hook="${SQ}/etc/cryptsetup-initramfs/conf-hook" conf="${SQ}/etc/initramfs-tools/conf.d/cryptsetup"
  [[ -e "${SQ}/usr/sbin/cryptsetup" || -e "${SQ}/sbin/cryptsetup" ]] || return 0
  if [[ ! -e "$conf" ]]; then
    mkdir -p "$(dirname "$conf")"
    printf 'CRYPTSETUP=yes\nexport CRYPTSETUP\n' > "$conf"
  fi
  if [[ -e "$hook" ]] && ! grep -q '^CRYPTSETUP=y' "$hook"; then
    if grep -q '^#CRYPTSETUP=' "$hook"; then
      sed -i -e 's/^#CRYPTSETUP=.*/CRYPTSETUP=y/' "$hook"
    else
      echo "CRYPTSETUP=y" >> "$hook"
    fi
  fi
}

# Kali's kali-hacks: the kernel packages of a live image are held.
hold_kernel_packages() {
  local pkg unheld
  # dpkg-query ends with an error when one of the patterns matches nothing, which is
  # no fault; whether every kernel package is held is looked at below.
  for pkg in $(in_root dpkg-query -W -f='${db:Status-Status} ${binary:Package}\n' 'linux-image-*' 'linux-headers-*' 'linux-kbuild-*' 2>/dev/null \
                 | sed -n 's/^installed //p' || true); do
    in_root apt-mark hold "$pkg" >/dev/null || return 1
  done
  unheld="$(in_root dpkg-query -W -f='${db:Status-Abbrev} ${binary:Package}\n' \
              | awk '$1 == "ii" && $2 ~ /^linux-(image|headers|kbuild)-/ {print $2}' | tr '\n' ' ')" || return 1
  if [[ -n "$unheld" ]]; then
    echo "ERROR: kernel packages of the image are not held; an upgrade in the live system would move them away from the kernel the ISO boots: ${unheld}" >&2
    return 1
  fi
}

# apt writes its plan for an installation or removal to /var/log/apt/eipp.log.xz and,
# running as root, saves its package cache in /var/cache/apt/pkgcache.bin and
# srcpkgcache.bin; it does both for an action it only tries out ("apt-get -s purge").
# A question asked of apt must leave no trace in the image: every simulation here is
# given these options (with an empty cache path apt keeps its cache in memory; the
# answer is the same). A build leaves neither file in the image. Found on a real image:
# both caches, 5.8 MB, were left by the questions this script asked.
ASK_APT=(-o Dir::Log::Planner=/dev/null -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache=)

# --- what an install leaves without a user ------------------------------------------
# An upgrade that swaps a library for one with a new name (libfoo3 becomes libfoo4)
# leaves the old one installed with nothing needing it. A full build never has such
# a package, and the ISO's installer takes it out of a system it has installed
# ("apt-get autoremove"), so a live system and an installed one would differ by it.
# What this run made unneeded is taken out again; what was unneeded before the run
# is not this script's to judge and stays as found.
unneeded_now() {   # unneeded_now OUT: what "apt-get autoremove" would take out now, one name a line
  local out="$1" log="${WORK}/autoremove.log"
  if ! in_root apt-get -s "${ASK_APT[@]}" autoremove > "$log" 2>&1; then
    echo "ERROR: apt could not say what in the image is needed by nothing; the end of its output:" >&2
    tail -n 8 "$log" >&2
    return 1
  fi
  # "Remv name [version]", or "Purg name [version]" where apt is set to purge what it removes.
  sed -n 's/^\(Remv\|Purg\) \([^ ]*\).*/\2/p' "$log" | sort -u > "$out"
}

installed_names() {   # every installed package as apt names it: the architecture only where it is not the system's own
  local native
  native="$(in_root dpkg --print-architecture)" || return 1
  [[ -n "$native" ]] || return 1
  in_root dpkg-query -W -f='${db:Status-Abbrev} ${binary:Package}\n' \
    | awk '$1 == "ii" || $1 == "hi" {print $2}' | sed "s/:${native}\$//" | sort -u
}

# take_out_superseded: purges the packages ${WORK}/superseded.txt names, those and
# nothing else, and writes what it took out to ${WORK}/superseded-gone.txt.
take_out_superseded() {
  local names want asked_among would gone came
  names="$(tr '\n' ' ' < "${WORK}/superseded.txt")"
  want="$(sort -u "${WORK}/superseded.txt")"
  # apt marks what it is asked to install as wanted, so a name from the build lists
  # should never be here. It is checked all the same.
  asked_among="$(sed 's/:.*//' "${WORK}/superseded.txt" | sort -u | comm -12 - "${WORK}/asked.txt" | tr '\n' ' ')"
  if [[ -n "$asked_among" ]]; then
    echo "ERROR: apt calls unneeded what the build lists ask for: ${asked_among}" >&2
    return 1
  fi
  # shellcheck disable=SC2086
  if ! in_root apt-get -s -y "${ASK_APT[@]}" purge $names > "${WORK}/apt-purge-sim.log" 2>&1; then
    echo "ERROR: apt could not work out how to take out ${names}; the end of its output:" >&2
    tail -n 8 "${WORK}/apt-purge-sim.log" >&2
    return 1
  fi
  would="$(sed -n 's/^\(Remv\|Purg\) \([^ ]*\).*/\2/p' "${WORK}/apt-purge-sim.log" | sort -u)"
  if [[ "$would" != "$want" ]]; then
    echo "ERROR: taking out what the install left unneeded (${names}) would take out: $(tr '\n' ' ' <<< "$would")" >&2
    return 1
  fi
  installed_names > "${WORK}/names-before-purge.txt" || return 1
  # shellcheck disable=SC2086
  if ! in_root env DEBIAN_FRONTEND=noninteractive apt-get purge -y $names > "${WORK}/apt-purge.log" 2>&1; then
    echo "ERROR: apt-get purge failed; the end of its output:" >&2
    tail -n 15 "${WORK}/apt-purge.log" >&2
    return 1
  fi
  installed_names > "${WORK}/names-after-purge.txt" || return 1
  gone="$(comm -23 "${WORK}/names-before-purge.txt" "${WORK}/names-after-purge.txt")"
  came="$(comm -13 "${WORK}/names-before-purge.txt" "${WORK}/names-after-purge.txt" | tr '\n' ' ')"
  if [[ "$gone" != "$want" || -n "$came" ]]; then
    echo "ERROR: taking out ${names}changed more than that. Gone: $(tr '\n' ' ' <<< "$gone"); new: ${came:-none}" >&2
    return 1
  fi
  cp "${WORK}/superseded.txt" "${WORK}/superseded-gone.txt"
}

# settle_superseded: after the install and the look at its result. What apt calls
# unneeded now and did not before the install (${WORK}/unneeded-before.txt) is
# taken out; then the packages are looked at again, and nothing of that kind may
# be left.
settle_superseded() {
  local still
  unneeded_now "${WORK}/unneeded-after.txt" || return 1
  comm -13 "${WORK}/unneeded-before.txt" "${WORK}/unneeded-after.txt" > "${WORK}/superseded.txt"
  [[ -s "${WORK}/superseded.txt" ]] || return 0
  echo "  left needed by nothing by the upgrades, taken out as a build would not have them: $(tr '\n' ' ' < "${WORK}/superseded.txt")"
  take_out_superseded || return 1
  look_at_packages || return 1
  unneeded_now "${WORK}/unneeded-after.txt" || return 1
  still="$(comm -13 "${WORK}/unneeded-before.txt" "${WORK}/unneeded-after.txt" | tr '\n' ' ')"
  if [[ -n "$still" ]]; then
    echo "ERROR: still installed and needed by nothing after taking those out: ${still}" >&2
    return 1
  fi
}

# logs_are_as_before: after the last command that could write one. Every log that was
# in the image before the install reads as it did then (logs_after put them back),
# none of them is gone, and a log a new package brought holds nothing.
logs_are_as_before() {
  local f bad=""
  while IFS= read -r f; do
    if [[ ! -f "${SQ}/var/log/${f}" ]]; then
      bad+=" ${f#./}(gone)"
    elif ! cmp -s "${KEPT}/var-log/${f}" "${SQ}/var/log/${f}"; then
      bad+=" ${f#./}"
    fi
  done < <(cd "${KEPT}/var-log" && find . -type f | sort)
  while IFS= read -r f; do
    if [[ ! -f "${KEPT}/var-log/${f}" && -s "${SQ}/var/log/${f}" ]]; then bad+=" ${f#./}(new)"; fi
  done < <(cd "${SQ}/var/log" && find . -type f | sort)
  if [[ -n "$bad" ]]; then
    echo "ERROR: logs in the image do not read as before the install:${bad}" >&2
    return 1
  fi
}

# leftovers_are_as_before: after the last command that runs inside the unpacked
# system. Nothing that a build clears away (leftover_candidates: host keys, apt's
# caches, backup copies, temporary files ...) is in the image unless it was there
# before the install.
leftovers_are_as_before() {
  local new
  new="$(leftover_candidates | comm -13 "${KEPT}/leftovers-before.txt" - | tr '\n' ' ')" || return 1
  if [[ -n "$new" ]]; then
    echo "ERROR: in the image after it was cleared, and not there before the install: ${new}" >&2
    return 1
  fi
}

# nothing_left_unneeded: the system as it goes into the image. No package in it may
# be needed by nothing unless it was so before this run; those are written to
# ${WORK}/unneeded.txt, for the record, and left as found.
nothing_left_unneeded() {
  local left
  unneeded_now "${WORK}/unneeded.txt" || return 1
  left="$(comm -13 "${WORK}/unneeded-before.txt" "${WORK}/unneeded.txt" | tr '\n' ' ')"
  if [[ -n "$left" ]]; then
    echo "ERROR: installed, needed by nothing, and not so before this run: ${left}" >&2
    return 1
  fi
}

# boot_files_are_their_own: rule 4 of apply-image-rules.sh, held against the system
# as it goes into the image.
boot_files_are_their_own() {
  local linked
  linked="$(linked_boot_files "$SQ" | tr '\n' ' ')" || return 1
  if [[ -n "$linked" ]]; then
    echo "ERROR: files in /boot are hard links to files elsewhere; an installation with /boot on its own partition would lose the other name: ${linked}" >&2
    return 1
  fi
}

# look_at_packages: after a change to the packages. Nothing half-installed, every
# name the lists ask for present, and nothing gone from the image but what
# ${WORK}/superseded-gone.txt names. Leaves status-after.txt and installed.txt.
look_at_packages() {
  local audit broken allowed removed missing
  [[ -e "${WORK}/superseded-gone.txt" ]] || : > "${WORK}/superseded-gone.txt"
  audit="$(in_root dpkg --audit 2>&1 || true)"
  [[ -z "$audit" ]] || { echo "ERROR: dpkg reports packages in a broken state:" >&2; echo "$audit" | head -n 20 >&2; return 1; }
  in_root dpkg-query -W -f='${db:Status-Abbrev} ${Package} ${Version}\n' > "${WORK}/status-after.txt"
  broken="$(awk '$1 != "ii" && $1 != "hi" && $1 != "rc" {print $1 ":" $2}' "${WORK}/status-after.txt" | tr '\n' ' ')"
  [[ -z "$broken" ]] || { echo "ERROR: packages not fully installed: ${broken}" >&2; return 1; }
  awk '$1 == "ii" || $1 == "hi" {print $2}' "${WORK}/status-after.txt" | sort -u > "${WORK}/installed.txt"
  allowed="$(sed 's/:.*//' "${WORK}/superseded-gone.txt" | sort -u)"
  removed="$(comm -23 "${WORK}/packages-before.txt" "${WORK}/installed.txt" | comm -23 - <(printf '%s\n' "$allowed") | tr '\n' ' ')"
  [[ -z "$removed" ]] || { echo "ERROR: packages are gone from the image that nobody took out on purpose: ${removed}" >&2; return 1; }
  missing="$(comm -23 "${WORK}/asked.txt" "${WORK}/installed.txt" | tr '\n' ' ')"
  [[ -z "$missing" ]] || { echo "ERROR: asked for but not installed: ${missing}" >&2; return 1; }
}

# --- the project's own parts: the home screen and the programs ------------------------
# No package brings them, and this patch starts from the original image, so the image
# would keep the versions it was built with. They go in before the name rules look at
# the system (step 5b) and before the guard signs the files it holds (step 6).

# The AI command and its parts as the full build installs them (patch-iso-terminal-ai.sh):
# source in LLM_DIR : path in the image.
PROGRAM_FILES=(deepseek-ctl.sh:usr/local/bin/deepseek-ctl
               spectranox-rag.py:usr/local/bin/spectranox-rag
               spectranox-cli.py:usr/local/bin/spectranox
               spectranox_defaults.py:usr/local/lib/spectranox/spectranox_defaults.py
               desktop_planner.py:usr/local/lib/spectranox/desktop_planner.py
               spectranox_customization.py:usr/local/lib/spectranox/spectranox_customization.py
               spectranox_owasp.py:usr/local/lib/spectranox/spectranox_owasp.py
               spectranox_banner_art.py:usr/local/lib/spectranox/spectranox_banner_art.py
               spectranox_os_actions.py:usr/local/lib/spectranox/spectranox_os_actions.py
               spectranox_kali_tools.py:usr/local/lib/spectranox/spectranox_kali_tools.py
               spectranox_teach.py:usr/local/lib/spectranox/spectranox_teach.py
               spectranox_macros.py:usr/local/lib/spectranox/spectranox_macros.py
               spectranox-defense.py:usr/local/lib/spectranox/spectranox-defense.py
               spectranox_engage_state.py:usr/local/lib/spectranox/spectranox_engage_state.py
               spectranox_tor_identity.py:usr/local/lib/spectranox/spectranox_tor_identity.py
               spectranox_opsec_switch.py:usr/local/lib/spectranox/spectranox_opsec_switch.py
               spectranox_blackarch.py:usr/local/lib/spectranox/spectranox_blackarch.py
               spectranox_astrarex.py:usr/local/lib/spectranox/spectranox_astrarex.py
               blackarch-pack.json:usr/local/lib/spectranox/blackarch-pack.json
               spectranox-studio.py:usr/local/lib/spectranox/spectranox-studio.py
               generate-spectranox-dataset.py:usr/local/lib/spectranox/generate-spectranox-dataset.py
               train-spectranox-security-ai.py:usr/local/lib/spectranox/train-spectranox-security-ai.py
               build-spectranox-model.py:usr/local/lib/spectranox/build-spectranox-model.py
               guardrails.default.json:etc/spectranox/guardrails.json
               ethics-legal-policy.default.json:etc/spectranox/ethics-legal-policy.json)

# The same text as the source, with Windows line ends taken off (as every install step does).
same_as_source() {
  [[ "$(sed 's/\r$//' "$1" | sha256sum | awk '{print $1}')" == "$(sha256sum < "$2" | awk '{print $1}')" ]]
}

install_home_screen() {
  bash <(sed 's/\r$//' "${SCRIPTS}/apply-home-ui.sh") "$SQ" "$HOME_UI" > "${WORK}/home-ui.txt" 2>&1 \
    || { cat "${WORK}/home-ui.txt" >&2; echo "ERROR: the home screen could not be installed" >&2; return 1; }
  same_as_source "${HOME_UI}/spectranox-shell.py" "${SQ}/usr/local/share/spectranox-shell/shell.py" \
    || { echo "ERROR: the image's home screen is not the project's spectranox-shell.py" >&2; return 1; }
  same_as_source "${HOME_UI}/spectranox-shell" "${SQ}/usr/local/bin/spectranox-shell" \
    || { echo "ERROR: the image's home screen launcher is not the project's" >&2; return 1; }
  [[ -f "${SQ}/etc/xdg/autostart/spectranox-shell.desktop" ]] \
    || { echo "ERROR: the home screen's autostart entry is missing" >&2; return 1; }
  # The launchers of the Spectranox tools (the conversation page, the cover switch, the AI
  # Studio) and the session start of the remote link: every one the project has is there.
  local launcher
  for launcher in "${HOME_UI}"/launchers/*.desktop; do
    [[ -f "$launcher" ]] || { echo "ERROR: the project has no launchers in ${HOME_UI}/launchers" >&2; return 1; }
    [[ -s "${SQ}/usr/share/applications/$(basename "$launcher")" ]] \
      || { echo "ERROR: the launcher $(basename "$launcher") was not installed" >&2; return 1; }
  done
  for launcher in "${HOME_UI}"/launchers/autostart/*.desktop; do
    [[ -f "$launcher" ]] || continue
    [[ -s "${SQ}/etc/xdg/autostart/$(basename "$launcher")" ]] \
      || { echo "ERROR: the session start entry $(basename "$launcher") was not installed" >&2; return 1; }
  done
  HOME_UI_SUM="$(sed 's/\r$//' "${HOME_UI}/spectranox-shell.py" | sha256sum | awk '{print $1}')"
  echo "  home screen installed from ${HOME_UI} (shell ${HOME_UI_SUM:0:16})"
}

install_programs() {
  local pair src dst
  mkdir -p "${SQ}/usr/local/bin" "${SQ}/usr/local/lib/spectranox" "${SQ}/etc/spectranox/workflows" "${SQ}/usr/bin" "${SQ}/etc/sudoers.d"
  : > "${WORK}/programs.txt"
  for pair in "${PROGRAM_FILES[@]}"; do
    src="${LLM_DIR}/${pair%%:*}"
    dst="${SQ}/${pair#*:}"
    sed 's/\r$//' "$src" > "$dst"
    echo "$(sha256sum < "$dst" | awk '{print substr($1, 1, 16)}')  /${pair#*:}" >> "${WORK}/programs.txt"
  done
  local wf
  for wf in "${LLM_DIR}"/workflows-default/*.md; do
    [[ -f "$wf" ]] && sed 's/\r$//' "$wf" > "${SQ}/etc/spectranox/workflows/$(basename "$wf")"
  done
  # The defensive knowledge base (MITRE ATT&CK + CAPEC) that the defense_lookup tool reads.
  mkdir -p "${SQ}/usr/local/lib/spectranox/defense-knowledge"
  sed 's/\r$//' "${LLM_DIR}/defense-knowledge/defense-knowledge.json" > "${SQ}/usr/local/lib/spectranox/defense-knowledge/defense-knowledge.json"
  # Owner changes 22 and 27: the AI's rules (the guardrails and the ethics/legal policy)
  # are not editable by an ordinary user. The folder that holds them and the files
  # themselves are owned by root and writable only by root; the folder is 0755 so no user
  # can add or swap a file in it. /etc/spectranox is one of the folders the signed update
  # bundle replaces (spectranox_update.py), so the cloud updates them with the image.
  chown 0:0 "${SQ}/etc/spectranox"
  chmod 0755 "${SQ}/etc/spectranox"
  local prot
  for prot in etc/spectranox/guardrails.json etc/spectranox/ethics-legal-policy.json; do
    [[ -f "${SQ}/${prot}" ]] || { echo "ERROR: the AI rule /${prot} was not installed, so it cannot be protected" >&2; return 1; }
    chown 0:0 "${SQ}/${prot}"
    chmod 0644 "${SQ}/${prot}"
  done
  chmod 0755 "${SQ}/usr/local/bin/deepseek-ctl" "${SQ}/usr/local/bin/spectranox-rag" "${SQ}/usr/local/bin/spectranox" \
             "${SQ}/usr/local/lib/spectranox/spectranox-studio.py"
  ln -sf /usr/local/lib/spectranox/spectranox-studio.py "${SQ}/usr/local/bin/spectranox-studio"
  ln -sf /usr/local/bin/spectranox-studio "${SQ}/usr/bin/spectranox-studio"
  # `spectranox-macro <name>` runs a saved or preset automation (also how a scheduled job runs one).
  chmod 0755 "${SQ}/usr/local/lib/spectranox/spectranox_macros.py"
  ln -sf /usr/local/lib/spectranox/spectranox_macros.py "${SQ}/usr/local/bin/spectranox-macro"
  # `spectranox-defense "<attack>"` answers how to defend against it (the tool list names this command;
  # until 2026-12-30 only the AI could reach it, the command itself was not there).
  chmod 0755 "${SQ}/usr/local/lib/spectranox/spectranox-defense.py"
  ln -sf /usr/local/lib/spectranox/spectranox-defense.py "${SQ}/usr/local/bin/spectranox-defense"
  ln -sf /usr/local/bin/spectranox "${SQ}/usr/bin/spectranox"
  ln -sf /usr/local/bin/spectranox-rag "${SQ}/usr/bin/spectranox-rag"
  ln -sf /usr/local/bin/deepseek-ctl "${SQ}/usr/bin/spectranox-ai"
  ln -sf /usr/local/bin/deepseek-ctl "${SQ}/usr/bin/deepseek-ctl"
  printf 'Defaults secure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"\n' > "${SQ}/etc/sudoers.d/spectranox-path"
  chmod 0440 "${SQ}/etc/sudoers.d/spectranox-path"
  # The protocol command and its library (the same installer the full build runs).
  bash <(sed 's/\r$//' "${SCRIPTS}/apply-doomsday.sh") "$SQ" "$LLM_DIR" "$LB_DIR" > "${WORK}/doomsday.txt" 2>&1 \
    || { cat "${WORK}/doomsday.txt" >&2; echo "ERROR: the protocol command could not be installed" >&2; return 1; }
  for pair in "${PROGRAM_FILES[@]}" spectranox-protocol.py:usr/local/bin/protocol \
              spectranox_doomsday.py:usr/local/lib/spectranox/spectranox_doomsday.py; do
    same_as_source "${LLM_DIR}/${pair%%:*}" "${SQ}/${pair#*:}" \
      || { echo "ERROR: /${pair#*:} in the image is not the project's ${pair%%:*}" >&2; return 1; }
  done
  for pair in spectranox-protocol.py:usr/local/bin/protocol spectranox_doomsday.py:usr/local/lib/spectranox/spectranox_doomsday.py; do
    echo "$(sha256sum < "${SQ}/${pair#*:}" | awk '{print substr($1, 1, 16)}')  /${pair#*:}" >> "${WORK}/programs.txt"
  done
  echo "  the project's programs installed from ${LLM_DIR}: $(wc -l < "${WORK}/programs.txt") files (the AI command and its parts, the protocol command)"
}

# The Redevil browser and AstraREx, from where their builds put them (the browser's Linux build;
# stage-astrarex.sh). Each is left as the image has it when nothing is staged, and that is said.
# APP_FILES: what was installed, as paths in the image; the new image is held against it (MUST_HAVE).
REDEVIL_BIN="${REDEVIL_BIN:-/build/artifacts/spectranox-redevil}"
ASTRAREX_SRC="${ASTRAREX_SRC:-/build/artifacts/astrarex}"
APP_FILES=()
install_browser_and_astrarex() {
  APP_FILES=()
  bash <(sed 's/\r$//' "${SCRIPTS}/apply-redevil.sh") "$SQ" "$REDEVIL_BIN" > "${WORK}/apps.txt" 2>&1 \
    || { cat "${WORK}/apps.txt" >&2; echo "ERROR: the Redevil browser could not be installed" >&2; return 1; }
  HOME_UI="$HOME_UI" LLM_DIR="$LLM_DIR" bash <(sed 's/\r$//' "${SCRIPTS}/apply-astrarex.sh") "$SQ" "$ASTRAREX_SRC" >> "${WORK}/apps.txt" 2>&1 \
    || { cat "${WORK}/apps.txt" >&2; echo "ERROR: AstraREx could not be installed" >&2; return 1; }
  if [[ -f "$REDEVIL_BIN" ]]; then
    cmp -s "$REDEVIL_BIN" "${SQ}/usr/local/bin/spectranox-redevil" \
      || { echo "ERROR: the image's browser is not ${REDEVIL_BIN}" >&2; return 1; }
    APP_FILES+=(usr/local/bin/spectranox-redevil usr/share/applications/spectranox-redevil.desktop)
  fi
  if [[ -d "$ASTRAREX_SRC" ]]; then
    APP_FILES+=(usr/local/bin/astrarex usr/local/bin/astrarex-audit usr/share/applications/astrarex.desktop
                opt/astrarex-ai/server/index.mjs opt/astrarex-ai/dist/index.html opt/astrarex-ai/node_modules/express/package.json)
  fi
  # The quick starter of the spectranox command (after the command itself is in: install_programs).
  HOME_UI="$HOME_UI" bash <(sed 's/\r$//' "${SCRIPTS}/apply-fast-start.sh") "$SQ" >> "${WORK}/apps.txt" 2>&1 \
    || { cat "${WORK}/apps.txt" >&2; echo "ERROR: the quick starter of the spectranox command could not be installed" >&2; return 1; }
  APP_FILES+=(usr/local/sbin/spectranox etc/systemd/system/spectranox-fast-start.timer
              etc/systemd/system/timers.target.wants/spectranox-fast-start.timer)

  # The bug bounty set that the package lists do not carry (own commands + staged
  # Go/Python tools). The staged tools are built once into BUGBOUNTY_STAGE; without
  # it only the own commands go in (and that is said). apply-bugbounty-tools.sh
  # prints "file <path>" for every file, so APP_FILES is read from its output.
  local BUGBOUNTY_DIR="${BUGBOUNTY_DIR:-${LB_DIR}/bugbounty}"
  local BUGBOUNTY_STAGE="${BUGBOUNTY_STAGE:-/build/artifacts/bugbounty}"
  if [[ -f "${BUGBOUNTY_DIR}/stage-go.sh" && "${BUGBOUNTY_SKIP_STAGE:-0}" != 1 ]]; then
    mkdir -p "$BUGBOUNTY_STAGE"
    bash <(sed 's/\r$//' "${BUGBOUNTY_DIR}/stage-go.sh") "$BUGBOUNTY_STAGE" >> "${WORK}/apps.txt" 2>&1 \
      || { cat "${WORK}/apps.txt" >&2; echo "ERROR: the Go bug bounty tools could not be built" >&2; return 1; }
    bash <(sed 's/\r$//' "${BUGBOUNTY_DIR}/stage-python.sh") "$BUGBOUNTY_STAGE" >> "${WORK}/apps.txt" 2>&1 \
      || { cat "${WORK}/apps.txt" >&2; echo "ERROR: the Python bug bounty tools could not be prepared" >&2; return 1; }
  fi
  local bb="${WORK}/bugbounty.txt"
  BUGBOUNTY_DIR="$BUGBOUNTY_DIR" bash <(sed 's/\r$//' "${SCRIPTS}/apply-bugbounty-tools.sh") "$SQ" "$BUGBOUNTY_STAGE" > "$bb" 2>&1 \
    || { cat "$bb" >&2; echo "ERROR: the bug bounty tools could not be installed" >&2; return 1; }
  cat "$bb" >> "${WORK}/apps.txt"
  while read -r path; do APP_FILES+=("$path"); done < <(sed -n 's/^file //p' "$bb")

  sed 's/^/  /' "${WORK}/apps.txt"
}

# --- the initramfs ------------------------------------------------------------------
# list_initramfs, count_in, initramfs_cat and check_live_disks_rule (rule 1 of
# apply-image-rules.sh held against the initramfs that was built) come from
# image-checks.sh, which verify-iso.sh and the full build read too.

boot_part_of() {   # what finds and mounts the live system: the kernel's modules, the boot scripts, live-boot
  sed -e 's|^\./||' -e 's|^usr/||' "$1" | grep -E '^(lib/modules/|scripts/|lib/live/)' | sort -u || true
}

# check_initramfs OLD_LIST NEW_LIST KERNEL: the rebuilt one must still be able to
# start the live system. Packages add to an initramfs; nothing the ISO's own one
# has for booting may be missing from the new one.
check_initramfs() {
  local old="$1" new="$2" kver="$3" pat gone
  [[ -s "$old" ]] || { echo "ERROR: the ISO's own initramfs could not be read, so the new one cannot be held against it" >&2; return 1; }
  [[ -s "$new" ]] || { echo "ERROR: the rebuilt initramfs could not be read" >&2; return 1; }
  for pat in '^init$' '(^|/)scripts/live$' '(^|/)lib/live/boot/'; do
    (( $(count_in "$pat" "$new") >= 1 )) \
      || { echo "ERROR: the rebuilt initramfs has nothing matching ${pat}: it could not start the live system" >&2; return 1; }
  done
  grep -q -F "lib/modules/${kver}/" "$new" \
    || { echo "ERROR: the rebuilt initramfs has no modules of kernel ${kver}" >&2; return 1; }
  gone="$(comm -23 <(boot_part_of "$old") <(boot_part_of "$new"))"
  if [[ -n "$gone" ]]; then
    echo "ERROR: the rebuilt initramfs lacks $(wc -l <<< "$gone") entries the ISO's initramfs boots with, among them:" >&2
    head -n 20 <<< "$gone" | sed 's/^/  /' >&2
    return 1
  fi
}

# --- the image this script keeps ----------------------------------------------------
# When the new ISO is written and has passed every check, a note is written beside
# it: its size and SHA-256, the ISO it was built to replace and how that ISO looked
# then, the keys, the image it was built on. Only an image with its note counts as
# checked; --finish holds the image against the note before it puts it anywhere.
write_checked_note() {
  local sum
  sum="$(sha256sum "$NEW_ISO" | awk '{print $1}')"
  {
    echo "size=$(stat -c %s "$NEW_ISO")"
    echo "sha256=${sum}"
    echo "iso=$(realpath -m -- "$ISO")"
    echo "keydir=$(realpath -m -- "$KEYDIR")"
    echo "base=$(realpath -m -- "$BASE_ISO")"
    # how the ISO looked when this run began: --finish refuses an ISO that was written again since
    echo "iso_stamp=${ISO_STAMP_START:-$(stat -c '%s.%Y' "$ISO" 2>/dev/null || echo none)}"
    echo "written=$(date -u +%Y-%m-%dT%H:%MZ)"
  } > "${CHECKED}.tmp"
  mv -f "${CHECKED}.tmp" "$CHECKED"
  CHECKED_SUM="$sum"
}

note_value() {   # note_value KEY: what the note says, or nothing
  sed -n "s/^$1=//p" "$CHECKED" 2>/dev/null | head -n 1
}

image_matches_note() {   # image_matches_note FILE: FILE has the size and the SHA-256 the note names
  local file="$1" size sum
  size="$(note_value size)"
  sum="$(note_value sha256)"
  [[ -n "$size" && -n "$sum" && -f "$file" ]] || return 1
  [[ "$(stat -c %s "$file")" == "$size" ]] || return 1
  [[ "$(sha256sum "$file" | awk '{print $1}')" == "$sum" ]]
}

same_file() {    # two names for one file (neither has to exist)
  [[ "$(realpath -m -- "$1")" == "$(realpath -m -- "$2")" ]]
}

note_replace_begun() {   # from here the ISO in the output folder may change by this script's own doing
  [[ -s "$CHECKED" ]] || return 0
  grep -q '^replace_begun=' "$CHECKED" || echo "replace_begun=${ISO_STAMP}" >> "$CHECKED"
}

# --- putting the checked image in place ---------------------------------------------
# The output folder is a folder of drive C:, reached from the builder through a file
# share. Copying 13 GB across it and reading them back fills the builder's memory
# with cached file data. A read on the share then needs 64 KB of memory in one
# stretch, finds none, and fails with "Cannot allocate memory" (the kernel log says
# "page allocation failure: order:4"). That happened on the first run of this
# script: the copy was made, and its check could not read it back. So while the
# image is copied, checked and signed, the cache is kept small and more memory is
# kept free; both are put back afterwards, also when this script is killed. And a
# replace that does not go through is tried again.
MEMORY_CARE_PID=""
MEMORY_CARE_ON=0
MIN_FREE_WAS=""
MIN_FREE_FOR_COPY=524288
MIN_FREE_KEPT="${SPECTRANOX_MIN_FREE_KEPT:-/lb-work/.min-free-kbytes.before-iso-job}"
VM_SYS="${SPECTRANOX_VM_SYS:-/proc/sys/vm}"            # where the kernel's memory settings are (the tests name a folder)

poke() { { echo "$1" > "$2"; } 2>/dev/null || true; }      # a kernel setting; without the right to set it, nothing happens

# A run that was ended together with its helper (the container was stopped) could not
# put the kernel's memory setting back; the value from before is still noted. Called
# with the job lock held, so no other run is using the setting.
settle_memory_care() {
  local was
  [[ -s "$MIN_FREE_KEPT" ]] || return 0
  was="$(head -n 1 "$MIN_FREE_KEPT")"
  if [[ "$was" =~ ^[0-9]+$ ]]; then
    poke "$was" "${VM_SYS}/min_free_kbytes"
    echo "  the kernel memory setting that an interrupted run had raised is put back (${was} kB)"
  fi
  rm -f "$MIN_FREE_KEPT"
}

start_memory_care() {
  local owner=$$ now
  [[ "${SPECTRANOX_KEEP_CACHES:-0}" != "1" ]] || return 0
  (( ! MEMORY_CARE_ON )) || return 0
  MEMORY_CARE_ON=1
  sync
  MIN_FREE_WAS="$(cat "${VM_SYS}/min_free_kbytes" 2>/dev/null || true)"
  if [[ "$MIN_FREE_WAS" =~ ^[0-9]+$ ]] && (( MIN_FREE_WAS < MIN_FREE_FOR_COPY )); then
    { echo "$MIN_FREE_WAS" > "$MIN_FREE_KEPT"; } 2>/dev/null || true
    poke "$MIN_FREE_FOR_COPY" "${VM_SYS}/min_free_kbytes"
  else
    MIN_FREE_WAS=""
  fi
  poke 3 "${VM_SYS}/drop_caches"
  poke 1 "${VM_SYS}/compact_memory"
  now="$(cat "${VM_SYS}/min_free_kbytes" 2>/dev/null || true)"
  if [[ "$now" =~ ^[0-9]+$ ]] && (( now >= MIN_FREE_FOR_COPY )); then
    echo "  memory care is on for the copy (the builder keeps ${now} kB free and its file cache small)"
  else
    echo "  NOTE: memory care could not be switched on (this container may not set the kernel's memory"
    echo "        settings); the copy is made without it and tried again if it cannot be confirmed"
  fi
  # The helper ends by itself when this script is gone, however it went, and then
  # puts the setting back from the note.
  ( trap 'exit 0' TERM
    while kill -0 "$owner" 2>/dev/null && sleep 4; do poke 1 "${VM_SYS}/drop_caches"; done
    if [[ -s "$MIN_FREE_KEPT" ]]; then
      poke "$(head -n 1 "$MIN_FREE_KEPT")" "${VM_SYS}/min_free_kbytes"
      rm -f "$MIN_FREE_KEPT"
    fi ) 9>&- &
  MEMORY_CARE_PID=$!
}

stop_memory_care() {
  if [[ -n "$MEMORY_CARE_PID" ]]; then kill "$MEMORY_CARE_PID" 2>/dev/null || true; wait "$MEMORY_CARE_PID" 2>/dev/null || true; fi
  MEMORY_CARE_PID=""
  if [[ -n "$MIN_FREE_WAS" ]]; then poke "$MIN_FREE_WAS" "${VM_SYS}/min_free_kbytes"; fi
  MIN_FREE_WAS=""
  if (( MEMORY_CARE_ON )); then rm -f "$MIN_FREE_KEPT" 2>/dev/null || true; fi
  MEMORY_CARE_ON=0
}

# After a replace that stopped part-way, the output folder is put right again: the
# ISO back under its own name, no half copy beside it. The ISO can be under two
# other names: <ISO>.rename-probe (the look for "in use" was cut off between its two
# renames) and <ISO>.previous (replace_iso was cut off between its two renames).
settle_output_folder() {
  if [[ ! -e "$ISO" && -f "${ISO}.rename-probe" ]]; then mv -f "${ISO}.rename-probe" "$ISO" || true; fi
  if [[ ! -e "$ISO" && ! -e "${ISO}.rename-probe" && -f "${ISO}.previous" ]]; then mv -f "${ISO}.previous" "$ISO"; fi
  rm -f -- "${ISO}.new"
}

# replace_iso drops an older <ISO>.previous before it copies anything. Where drive C:
# has room for the new image without that, the older image is put aside for the time
# of the replace: it comes back if the replace does not go through, and goes when it
# has (one earlier image is kept). Without that room it has to go first.
PREVIOUS_HELD=0
hold_previous_aside() {
  local size_mb have=""
  PREVIOUS_HELD=0
  (( HAD_PREVIOUS )) || return 0
  if [[ -e "${ISO}.previous.held" ]]; then
    echo "ERROR: ${ISO}.previous.held is there: an earlier image that an interrupted replace had put aside." >&2
    echo "       Give it another name or delete it, then finish." >&2
    return 1
  fi
  size_mb=$(( ( $(stat -c %s "$NEW_ISO") + 1048575 ) / 1048576 ))
  if declare -F host_free_mb >/dev/null; then have="$(host_free_mb)"; fi
  if [[ "$have" =~ ^[0-9]+$ ]] && (( have >= size_mb + MIN_FREE_MB )); then
    mv -f "${ISO}.previous" "${ISO}.previous.held"
    PREVIOUS_HELD=1
    echo "  ${ISO##*/}.previous is the image before the current one: it is put aside for the time of the replace"
    echo "  and goes when the replace has gone through (one earlier image is kept)"
  else
    echo "  ${ISO##*/}.previous ($(du -h "${ISO}.previous" | awk '{print $1}')) is the image before the current one: drive C: has no room to keep"
    echo "  it while the new image is copied, so the replace drops it before it copies"
  fi
}

restore_held_previous() {   # the replace did not go through: the image that was put aside comes back
  if [[ -f "${ISO}.previous.held" && ! -e "${ISO}.previous" && -e "$ISO" ]]; then
    mv -f "${ISO}.previous.held" "${ISO}.previous"
  fi
  PREVIOUS_HELD=0
}

# The replace renames the ISO. An ISO that something has open (a virtual machine
# that boots from it) cannot be renamed; that is found out here, before anything
# is copied or dropped, by renaming it and renaming it back.
PROBE_ERROR=""
iso_in_use() {
  local probe="${ISO}.rename-probe"
  PROBE_ERROR=""
  if [[ -e "$probe" ]]; then
    echo "ERROR: ${probe} is there beside ${ISO}: left by an interrupted run. Look at both and remove the one" >&2
    echo "       that is not the ISO. Nothing was changed." >&2
    exit 1
  fi
  if ! PROBE_ERROR="$(mv -f "$ISO" "$probe" 2>&1)"; then return 0; fi
  if ! mv -f "$probe" "$ISO"; then
    echo "ERROR: ${ISO} was renamed to ${probe} to see whether it is in use, and could not be renamed back." >&2
    echo "       The ISO is whole, under that name. Rename it back:  mv \"${probe}\" \"${ISO}\"" >&2
    exit 1
  fi
  return 1
}

already_in_place() {   # the ISO in the output folder is the checked image already (an earlier try got that far)
  [[ -s "$CHECKED" && -f "$ISO" ]] || return 1
  [[ "$(stat -c %s "$ISO")" == "$(note_value size)" ]] || return 1
  image_matches_note "$ISO"
}

replace_and_sign() {
  local grow_mb tries=0
  PHASE="replace"
  ISO_STAMP="$(stat -c '%s.%Y' "$ISO")"
  HAD_PREVIOUS=0
  if [[ -f "${ISO}.previous" ]]; then HAD_PREVIOUS=1; fi
  stop_space_watch                            # from here a stopped copy would be worse than a finished one
  start_memory_care
  if (( ${KNOWN_IN_PLACE:-0} )) || already_in_place; then
    echo "  the ISO in the output folder is the checked image already; it is not copied again"
    rm -f -- "$NEW_ISO"
  else
    grow_mb=$(( ( $(stat -c %s "$NEW_ISO") - $(stat -c %s "$ISO") ) / 1048576 ))
    (( grow_mb > 0 )) || grow_mb=0
    # Even without room for a second copy, the copy over the old ISO must fit.
    require_host_room $(( MIN_FREE_MB + grow_mb + 1024 )) "replacing the ISO"
    if iso_in_use; then
      echo "ERROR: ${ISO} cannot be renamed now: something has it open (a virtual machine that boots from it?)." >&2
      if [[ -n "$PROBE_ERROR" ]]; then echo "       (${PROBE_ERROR})" >&2; fi
      echo "       Nothing in the output folder was changed. Close what uses it, then finish." >&2
      return 1
    fi
    hold_previous_aside || return 1
    note_replace_begun
    while true; do
      # replace_iso runs as a program of its own, so that a step failing inside it ends
      # it at once: called in the condition of a loop, the shell would let it run on.
      if bash -c 'set -euo pipefail; source <(sed "s/\r\$//" "$1"); replace_iso "$2" "$3"' replace-iso \
            "${SECURITY}/space-guard.sh" "$NEW_ISO" "$ISO"; then
        break
      fi
      tries=$(( tries + 1 ))
      settle_output_folder
      if [[ ! -s "$NEW_ISO" ]]; then
        restore_held_previous
        echo "ERROR: the replace failed and the checked image is no longer at ${NEW_ISO}" >&2; return 1
      fi
      # A try can end in a failure although the image is in place: only its last step, or the reading back, failed.
      if already_in_place; then
        echo "  the ISO in the output folder is the checked image all the same; it is not copied again"
        rm -f -- "$NEW_ISO"
        break
      fi
      if (( tries >= 3 )); then
        restore_held_previous
        echo "ERROR: the ISO could not be put in place in ${tries} tries" >&2; return 1
      fi
      echo "  the replace did not go through (the copy on drive C: could not be made or confirmed, or a rename"
      echo "  failed); trying again ($(( tries + 1 )) of 3)"
      sleep "${SPECTRANOX_RETRY_WAIT:-10}"
    done
    if (( PREVIOUS_HELD )); then
      rm -f -- "${ISO}.previous.held"
      PREVIOUS_HELD=0
      echo "  the image before the one that was replaced is dropped now (one earlier image is kept)"
    fi
  fi
  KNOWN_IN_PLACE=0
  PHASE="sign"
  if [[ -f "$RECORD" ]]; then cp "$RECORD" "${ISO}.packages-patch.txt" || true; fi
  find "$WORK" -xdev -mindepth 1 -delete 2>/dev/null || true
  trim_work
  # The lists were checked against this very image: go straight to signing.
  SPECTRANOX_LISTS_VERIFIED=1 bash "${SECURITY}/finish-iso.sh" "$ISO" "$KEYDIR"
  stop_memory_care
}

# --- the image that was written, held against what was built ------------------------
# Every check the new ISO must pass before it counts as checked. Uses what the run
# has set: NEW_ISO, MNT_NEW, NEW_SQ, NEW_INITRD, INITRD_NAME, NEW_PACKAGES,
# SYSTEM_AREA_OLD, LISTS (the checksum lists made for it) and MUST_HAVE (files the
# image must hold). Returns 1, with the reason, at the first check that fails.
check_new_image() {
  local boot area name list f listed
  local -a check=()
  boot="$(xorriso -indev "$NEW_ISO" -report_el_torito plain 2>/dev/null || true)"
  grep -q "BIOS" <<< "$boot" || { echo "ERROR: the new ISO lost its BIOS boot record" >&2; return 1; }
  grep -q "UEFI" <<< "$boot" || { echo "ERROR: the new ISO lost its UEFI boot record" >&2; return 1; }
  area="$(xorriso -indev "$NEW_ISO" -report_system_area plain 2>/dev/null | grep -E '^System area summary' || true)"
  [[ "$area" == "$SYSTEM_AREA_OLD" ]] \
    || { echo "ERROR: the new ISO's system area differs: '${area}' against '${SYSTEM_AREA_OLD}'" >&2; return 1; }
  mount -o loop,ro "$NEW_ISO" "$MNT_NEW" || { echo "ERROR: the new ISO could not be opened to check it" >&2; return 1; }
  cmp -s "$NEW_SQ" "${MNT_NEW}/live/filesystem.squashfs" \
    || { echo "ERROR: the squashfs inside the new ISO is not the one just built" >&2; return 1; }
  local -a initrds=(initrd.img)
  (( ${INITRD_KEPT:-1} )) && initrds+=("$INITRD_NAME")
  for name in "${initrds[@]}"; do
    cmp -s "$NEW_INITRD" "${MNT_NEW}/live/${name}" \
      || { echo "ERROR: /live/${name} inside the new ISO is not the initramfs just built" >&2; return 1; }
  done
  if [[ -n "${NEW_INITRD_LIGHT:-}" && -f "$NEW_INITRD_LIGHT" ]]; then
    cmp -s "$NEW_INITRD_LIGHT" "${MNT_NEW}/live/initrd-light.img" \
      || { echo "ERROR: /live/initrd-light.img inside the new ISO is not the light initramfs just built" >&2; return 1; }
  fi
  if [[ -f "${MNT_NEW}/live/filesystem.packages" ]]; then
    cmp -s "$NEW_PACKAGES" "${MNT_NEW}/live/filesystem.packages" \
      || { echo "ERROR: /live/filesystem.packages inside the new ISO is not the list just made" >&2; return 1; }
  fi
  if [[ -e "${MNT_NEW}/live/filesystem.packages-remove" ]]; then
    [[ ! -s "${MNT_NEW}/live/filesystem.packages-remove" ]] \
      || { echo "ERROR: /live/filesystem.packages-remove inside the new ISO still names packages for the installer to purge" >&2; return 1; }
  fi
  if (( ${#LISTS[@]} > 0 )); then
    for list in "${LISTS[@]}"; do check+=("${MNT_NEW}/$(basename "$list")"); done
    python3 "${SECURITY}/iso-checksum-lists.py" --root "$MNT_NEW" --check "${check[@]}" \
      || { echo "ERROR: the new ISO's checksum lists do not match its files" >&2; return 1; }
  fi
  # Nothing of the ISO's own files a user sees names the base system, the installer asks for
  # the account, and their checksum lines are true (debrand_iso.py).
  local left
  left="$(python3 "${SCRIPTS}/debrand_iso.py" --check "$MNT_NEW" "$NEW_ISO")" \
    || { echo "ERROR: the new ISO's files could not be looked at" >&2; umount "$MNT_NEW"; return 1; }
  if [[ -n "$left" ]]; then
    echo "ERROR: the new ISO's own files are not as they must be:" >&2
    sed 's/^/  /' <<< "$left" >&2
    umount "$MNT_NEW"
    return 1
  fi
  umount "$MNT_NEW"
  for f in "${MUST_HAVE[@]}"; do
    listed="$(unsquashfs -l "$NEW_SQ" "$f" 2>/dev/null || true)"
    grep -q "/$f\$" <<< "$listed" || { echo "ERROR: $f is missing from the new image" >&2; return 1; }
  done
  # The AI's rules (the guardrails and the ethics/legal policy) install root-owned and
  # only root can edit them, so a user cannot change them to get past the limits
  # (owner changes 22 and 27). image-checks.sh: protected_files. A real build has the
  # rules in MUST_HAVE (they are product_files); the check runs only then, so it is not
  # made of an image that was never meant to hold them.
  local edit_bad
  if printf '%s\n' "${MUST_HAVE[@]}" | grep -qx 'etc/spectranox/guardrails.json'; then
    edit_bad="$(protected_files_bad "$NEW_SQ")" || {
      echo "ERROR: the AI's rules in the new image could be edited by a user, or could not be read:" >&2
      sed 's/^/  /' <<< "$edit_bad" >&2
      return 1
    }
  fi
  local accounts
  accounts="$(ordinary_accounts_of_image "$NEW_SQ")" || return 1
  if [[ -n "$accounts" ]]; then
    echo "ERROR: the new image has an ordinary account ($(tr '\n' ' ' <<< "$accounts")): the installer would then make" >&2
    echo "       no account for the person installing, and with root locked no one could log in" >&2
    return 1
  fi
}

# The one place the note is written: after every check, never otherwise.
# The ISO's own files a user sees: boot menu lines, GRUB's version text, the installer's
# banner, the medium's label (debrand_iso.py, the owner's rule of 2026-12-23). Changed
# copies are mapped in; the versioned kernel and initramfs, whose names carry the base
# system's suffix, are left out (XRM), and the new initramfs is then held only under
# /live/initrd.img (INITRD_KEPT=0). Sets MAPS, OVERRIDES, XRM, APPEND and INITRD_KEPT.
iso_maps() {
  ISO_FILES="${WORK}/iso-files"
  rm -rf "$ISO_FILES"
  local want_light=0
  if [[ -n "${NEW_INITRD_LIGHT:-}" && -f "$NEW_INITRD_LIGHT" ]]; then want_light=1; fi
  # In an "if", so that a failure here says what failed instead of ending the run silently.
  if ! SPECTRANOX_WITH_LIGHT_ENTRY="$want_light" python3 "${SCRIPTS}/debrand_iso.py" "$MNT" "$ISO_FILES" "$HOME_UI" "${OS_VERSION_ID:-1.0}" | tee "${WORK}/iso-files.txt" \
     || [[ ! -f "${ISO_FILES}/.changed" || ! -f "${ISO_FILES}/.remove" ]]; then
    echo "ERROR: the ISO's own files could not be prepared (debrand_iso.py)" >&2
    exit 1
  fi
  local -a changed removed
  mapfile -t changed < <(grep -v '^$' "${ISO_FILES}/.changed" || true)
  mapfile -t removed < <(grep -v '^$' "${ISO_FILES}/.remove" || true)
  # The initramfs under the kernel's name only where the base ISO has that file and it stays.
  INITRD_KEPT=0
  if [[ -f "${MNT}/live/${INITRD_NAME}" ]]; then
    INITRD_KEPT=1
    if (( ${#removed[@]} )) && printf '%s\n' "${removed[@]}" | grep -q -x -F "live/${INITRD_NAME}"; then
      INITRD_KEPT=0
    fi
  fi
  MAPS=(-map "$NEW_SQ" /live/filesystem.squashfs
        -map "$NEW_INITRD" /live/initrd.img)
  OVERRIDES=(--override "./live/filesystem.squashfs=${NEW_SQ}"
             --override "./live/initrd.img=${NEW_INITRD}")
  if (( want_light )); then
    MAPS+=(-map "$NEW_INITRD_LIGHT" /live/initrd-light.img)
    OVERRIDES+=(--override "./live/initrd-light.img=${NEW_INITRD_LIGHT}")
  fi
  if (( INITRD_KEPT )); then
    MAPS+=(-map "$NEW_INITRD" "/live/${INITRD_NAME}")
    OVERRIDES+=(--override "./live/${INITRD_NAME}=${NEW_INITRD}")
  fi
  local rel
  for rel in "${changed[@]}"; do MAPS+=(-map "${ISO_FILES}/${rel}" "/${rel}"); done
  XRM=()
  if (( ${#removed[@]} )); then
    XRM=(-rm)
    for rel in "${removed[@]}"; do XRM+=("/${rel}"); done
    XRM+=(--)
  fi
  # A USB stick boots from the partition appended to the ISO (MBR partition 2), not from
  # /boot/grub/efi.img: "-boot_image any replay" copies that partition's old bytes, so a
  # changed efi.img goes there too (with the partition type the base ISO gives it).
  APPEND=()
  if (( ${#changed[@]} )) && printf '%s\n' "${changed[@]}" | grep -q -x -F "boot/grub/efi.img"; then
    local part_type
    part_type="$(xorriso -indev "$BASE_ISO" -report_el_torito cmd 2>/dev/null \
                 | sed -n 's/^-append_partition 2 \(0x[0-9a-fA-F]*\) .*/\1/p' | head -n 1)"
    if [[ -n "$part_type" ]]; then
      APPEND=(-append_partition 2 "$part_type" "${ISO_FILES}/boot/grub/efi.img")
    fi
  fi
}

note_if_checked() {
  check_new_image || return 1
  unlink "$NEW_SQ"
  unlink "$NEW_INITRD"
  if [[ -n "${NEW_INITRD_LIGHT:-}" && -f "$NEW_INITRD_LIGHT" ]]; then unlink "$NEW_INITRD_LIGHT"; fi
  trim_work
  write_checked_note
}

# --- when the script ends, however it ends ---------------------------------------------
# Releases what is mounted, puts the output folder right, deletes what this run made and
# may delete, and says in which state everything is. PHASE says how far the run got.
tidy() {
  local code=$?
  set +e                         # a failing unmount here must not end the tidying
  stop_space_watch
  stop_memory_care
  leave_root
  for m in "$MNT_NEW" "$MNT"; do
    if mountpoint -q "$m" 2>/dev/null; then umount "$m" 2>/dev/null || umount -l "$m" 2>/dev/null; fi
  done
  if [[ "$PHASE" == "start" ]]; then
    # Nothing of this run exists yet; what an earlier run left is not this run's to delete.
    if (( code != 0 )); then
      if [[ -f "$ISO" ]]; then echo "Stopped before anything was opened: ${ISO} is unchanged." >&2
      else echo "Stopped before anything was opened." >&2; fi
    fi
  elif [[ "$PHASE" == "finish-check" ]]; then
    # --finish, before the kept image was known to be whole: nothing is touched, nothing is deleted.
    (( code == 0 )) || echo "Stopped before the output folder was touched: ${ISO} is unchanged, and what is at ${WORK} was left as it is." >&2
  elif [[ "$PHASE" == "sign-only" ]]; then
    # --sign: the ISO itself is never written by this mode.
    (( code == 0 )) || echo "Signing did not go through: ${ISO} itself was not changed. Run the same command again when the cause is cleared." >&2
  elif grep -q " ${WORK}/" /proc/mounts; then
    # /dev of this container was bound inside the unpacked system: never delete through a mount.
    echo "WARNING: something under ${WORK} is still mounted, so its files were left in place:" >&2
    grep " ${WORK}/" /proc/mounts | awk '{print "  " $2}' >&2
  elif (( code != 0 )); then
    echo "" >&2
    if [[ ( "$PHASE" == "replace" || "$PHASE" == "checked" ) && -s "$NEW_ISO" ]]; then
      if [[ "$PHASE" == "replace" ]]; then
        # replace_iso stopped part-way: undo what it left on drive C:
        settle_output_folder
        restore_held_previous
        echo "Stopped while the ISO in the output folder was being replaced." >&2
      else
        echo "Stopped before the ISO in the output folder was touched." >&2
      fi
      echo "The new image was fully checked and is kept at ${NEW_ISO}." >&2
      if [[ ! -e "$ISO" && -e "${ISO}.rename-probe" ]]; then
        echo "The ISO is at ${ISO}.rename-probe: the look for \"in use\" renamed it and could not rename it back." >&2
        echo "Rename it back before anything else:  mv \"${ISO}.rename-probe\" \"${ISO}\"" >&2
      elif [[ -f "$ISO" && "$(stat -c '%s.%Y' "$ISO" 2>/dev/null)" == "${ISO_STAMP:-${ISO_STAMP_START:-none}}" ]]; then
        echo "${ISO} is still the one from before." >&2
      else
        echo "Do not use ${ISO} before this is settled: it may be incomplete." >&2
      fi
      if (( HAD_PREVIOUS )) && [[ ! -f "${ISO}.previous" ]]; then
        echo "The older ${ISO}.previous is gone: the replace drops it before it copies (one earlier image is kept)." >&2
      fi
      echo "When the cause is cleared, put the image in place with:" >&2
      echo "  bash ${SELF} --finish \"${ISO}\" \"${KEYDIR}\"" >&2
      find "$WORK" -xdev -mindepth 1 ! -path "$NEW_ISO" ! -path "$RECORD" ! -path "$CHECKED" -delete 2>/dev/null
    elif [[ "$PHASE" == "replace" || "$PHASE" == "sign" ]]; then
      if [[ -f "$RECORD" ]]; then cp "$RECORD" "${ISO}.packages-patch.txt"; fi
      echo "The ISO in the output folder is the new image and the copy was confirmed, but it is not signed." >&2
      echo "Sign it with:  bash ${SELF} --sign \"${ISO}\" \"${KEYDIR}\"" >&2
    else
      echo "Stopped in phase '${PHASE}', before the ISO in the output folder was touched: ${ISO} is unchanged." >&2
      find "$WORK" -xdev -mindepth 1 -delete 2>/dev/null
    fi
  fi
  trim_work
  exit "$code"
}

help_text() {    # the header of this file
  local src="$0"
  [[ -f "$src" ]] || src="$SELF"
  awk 'NR >= 4 && /^#/ { sub(/^# ?/, ""); print; next } NR > 4 { exit }' "$src"
}

case "${1:-}" in
  --print-lists) load_config; list_files; exit $? ;;
  --print-names) load_config; package_names; exit $? ;;
  --print-off-units) off_units; exit $? ;;
  -h|--help) help_text; exit 0 ;;
esac

# Read as a library (the tests do): the functions above, and nothing else.
if [[ "${BASH_SOURCE[0]}" != "$0" ]]; then return 0; fi

# --- the patch ------------------------------------------------------------------
MODE="run"
case "${1:-}" in
  --finish) MODE="finish"; shift ;;
  --sign)   MODE="sign"; shift ;;
esac
ISO_GIVEN="${1:-}"
KEYDIR_GIVEN="${2:-}"
ISO="${ISO_GIVEN:-/build/output/spectranox-1.0-amd64.iso}"
KEYDIR="${KEYDIR_GIVEN:-${GUARD_KEYDIR:-/build/keys}}"
set_work "$WORK_DIR"
PHASE="start"
HAD_PREVIOUS=0
KNOWN_IN_PLACE=0
BUILDER_NAME="$(cat /proc/sys/kernel/hostname 2>/dev/null || true)"

[[ -f "${SECURITY}/space-guard.sh" ]] || { echo "ERROR: missing ${SECURITY}/space-guard.sh" >&2; exit 1; }
# shellcheck source=../security/space-guard.sh
source <(sed 's/\r$//' "${SECURITY}/space-guard.sh")
declare -F trim_work require_host_room start_space_watch stop_space_watch replace_iso >/dev/null \
  || { echo "ERROR: ${SECURITY}/space-guard.sh did not load" >&2; exit 1; }
[[ -f "${SECURITY}/finish-iso.sh" ]] || { echo "ERROR: missing ${SECURITY}/finish-iso.sh" >&2; exit 1; }

if [[ "$MODE" == "run" ]]; then
  for t in xorriso unsquashfs mksquashfs openssl sha256sum md5sum flock chroot unshare python3 cpio zstd comm cmp realpath \
           dpkg-divert mdir mcopy gzip; do
    command -v "$t" >/dev/null || { echo "ERROR: $t required" >&2; exit 1; }
  done
  for f in guard-root.sh iso-checksum-lists.py; do
    [[ -f "${SECURITY}/${f}" ]] || { echo "ERROR: missing ${SECURITY}/${f}" >&2; exit 1; }
  done
  [[ -f "${SCRIPTS}/apply-image-rules.sh" ]] || { echo "ERROR: missing ${SCRIPTS}/apply-image-rules.sh" >&2; exit 1; }
  for f in apply-home-ui.sh apply-doomsday.sh apply-redevil.sh apply-astrarex.sh apply-fast-start.sh apply-bugbounty-tools.sh apply-boot-animation.sh install-plymouth-boot-sync.sh apply-on-demand-services.sh package_settings.py debrand_image.py debrand_iso.py; do
    [[ -f "${SCRIPTS}/${f}" ]] || { echo "ERROR: missing ${SCRIPTS}/${f}" >&2; exit 1; }
  done
  for f in spectranox-shell.py spectranox-shell astrarex/astrarex-launcher astrarex/astrarex-audit astrarex/astrarex.desktop \
           installer/finish-install-free-user-name.sh installer/spectranox-installer.templates; do
    [[ -f "${HOME_UI}/${f}" ]] || { echo "ERROR: missing ${HOME_UI}/${f}" >&2; exit 1; }
  done
  for f in "${PROGRAM_FILES[@]%%:*}" spectranox-protocol.py spectranox_doomsday.py; do
    [[ -f "${LLM_DIR}/${f}" ]] || { echo "ERROR: missing ${LLM_DIR}/${f}" >&2; exit 1; }
  done
  load_config
  package_names > /dev/null          # stops here, before anything is opened, if the lists are not usable
  off_units > /dev/null
else
  # Putting a kept image in place, or signing, needs none of the lists.
  for t in sha256sum flock realpath; do
    command -v "$t" >/dev/null || { echo "ERROR: $t required" >&2; exit 1; }
  done
fi

# One ISO job at a time. The lock is shared with apply-guard-to-iso.sh.
exec 9>"$JOB_LOCK"
if ! flock -n 9; then
  echo "Another ISO job is running; waiting for it to finish..."
  flock 9
fi

# The older patch scripts and the full build take no lock, so they are looked for:
# their tools, and the scripts themselves. An ended process that nobody collected
# keeps its name in /proc: only one that still has a program counts (see
# test-settings-ui.sh). This process, the ones that started it and its own children
# are not "another job".
OWN=" $$ "
up=$$
while [[ "$up" =~ ^[0-9]+$ ]] && (( up > 1 )); do
  up="$(awk '/^PPid:/ {print $2}' "/proc/${up}/status" 2>/dev/null || true)"
  OWN+="${up} "
done
for proc in /proc/[0-9]*; do
  pid="${proc#/proc/}"
  readlink "${proc}/exe" >/dev/null 2>&1 || continue
  [[ "$OWN" != *" ${pid} "* ]] || continue
  [[ "$(awk '/^PPid:/ {print $2}' "${proc}/status" 2>/dev/null || true)" != "$$" ]] || continue
  name="$(cat "${proc}/comm" 2>/dev/null || true)"
  exe="$(readlink "${proc}/exe" 2>/dev/null || true)"
  cmd="$(tr '\0' ' ' < "${proc}/cmdline" 2>/dev/null || true)"
  other=""
  case "$name" in
    mksquashfs|unsquashfs|xorriso) other="$name" ;;
  esac
  case "${exe##*/}" in
    bash|sh|dash)                 # a script: named by its command line (this script itself waits for the lock)
      if [[ "$cmd" =~ patch-iso-[a-z-]+\.sh && "$cmd" != *patch-iso-packages.sh* ]] \
         || [[ "$cmd" =~ (build-iso\.sh|build-custom-os|/usr/lib/live/build/) ]]; then other="${cmd:0:100}"; fi ;;
  esac
  if [[ -n "$other" ]]; then
    echo "ERROR: another ISO job is at work (process ${pid}: ${other}). Run this again when it has finished." >&2
    exit 1
  fi
done

settle_memory_care

# --finish: the note beside the kept image says which ISO it goes in place of, and
# with which keys. An ISO named on the command line must be that one. Keys named
# on the command line are used as given (the folder may have moved since).
if [[ "$MODE" == "finish" ]]; then
  [[ -s "$NEW_ISO" ]] \
    || { echo "ERROR: --finish puts in place the checked image an earlier run kept at ${NEW_ISO}; there is none." >&2; exit 1; }
  if [[ ! -s "$CHECKED" ]]; then
    echo "ERROR: ${NEW_ISO} has no note of a finished check beside it (${CHECKED}): a run was ended" >&2
    echo "       while it wrote or checked that image. It must not be put in place. Delete it and run the patch again." >&2
    exit 1
  fi
  NOTED_ISO="$(note_value iso)"
  NOTED_KEYDIR="$(note_value keydir)"
  if [[ -z "$ISO_GIVEN" && -n "$NOTED_ISO" ]]; then ISO="$NOTED_ISO"; fi
  if [[ -z "$KEYDIR_GIVEN" && -n "$NOTED_KEYDIR" ]]; then KEYDIR="$NOTED_KEYDIR"; fi
  if [[ -n "$NOTED_ISO" ]] && ! same_file "$ISO" "$NOTED_ISO"; then
    echo "ERROR: the kept image was built to replace ${NOTED_ISO}, not ${ISO}. Nothing was changed." >&2
    exit 1
  fi
  if [[ -n "$NOTED_KEYDIR" ]] && ! same_file "$KEYDIR" "$NOTED_KEYDIR"; then
    echo "  signing with the keys in ${KEYDIR}, as named (the run that kept the image had them in ${NOTED_KEYDIR})"
  fi
fi
# The image that is opened and built on. Normally the ISO in the output folder
# itself; SPECTRANOX_PATCH_BASE names another one (an earlier image put aside).
BASE_ISO="${SPECTRANOX_PATCH_BASE:-$ISO}"

# An interrupted run can have left the ISO under another name (see settle_output_folder),
# or an earlier image put aside: put back before anything looks for the ISO.
if [[ "$MODE" != "sign" && ! -e "$ISO" ]] && [[ -f "${ISO}.rename-probe" || -f "${ISO}.previous" ]]; then
  echo "  ${ISO} is missing and is there under another name (a replace was cut off part-way): put back"
  settle_output_folder
fi
if [[ "$MODE" != "sign" && -f "${ISO}.previous.held" ]]; then
  if [[ -e "${ISO}.previous" ]]; then
    echo "  NOTE: ${ISO}.previous.held is the image before ${ISO##*/}.previous; an interrupted replace had put it"
    echo "        aside. It is not needed by anything: keep it under another name, or delete it."
  else
    echo "  ${ISO}.previous.held (an earlier image an interrupted replace had put aside) is back as ${ISO##*/}.previous"
    restore_held_previous
  fi
fi
[[ -f "$ISO" ]] || { echo "ERROR: ISO not found: $ISO" >&2; exit 1; }
ISO_STAMP_START="$(stat -c '%s.%Y' "$ISO")"          # how the ISO looks as this run begins
if [[ "${SPECTRANOX_GUARD:-true}" == "true" && ! -f "${KEYDIR}/guard-private.pem" ]]; then
  echo "ERROR: the vendor key guard-private.pem is not in ${KEYDIR}, so the image could not be signed at the end." >&2
  echo "       Restore it from your backup of the keys folder. Nothing was changed." >&2
  exit 1
fi

if [[ "$MODE" == "run" ]]; then
  [[ -f "$BASE_ISO" ]] || { echo "ERROR: the ISO to build on was not found: $BASE_ISO" >&2; exit 1; }
  # The last step writes <ISO>.new and drops <ISO>.previous: neither may be what this run is built on.
  if same_file "$BASE_ISO" "${ISO}.new"; then
    echo "ERROR: the image to build on is ${ISO}.new, the name the last step writes its copy to. Nothing was changed." >&2
    exit 1
  fi
  if same_file "$BASE_ISO" "${ISO}.previous" && [[ "${SPECTRANOX_PATCH_KEEP:-0}" != "1" ]]; then
    echo "ERROR: the image to build on is ${ISO}.previous. The last step drops that file before it copies anything" >&2
    echo "       (one earlier image is kept: the current ISO takes that name), so this run would delete the image it" >&2
    echo "       is built on. Give it another name and build on that, or run with SPECTRANOX_PATCH_KEEP=1, which" >&2
    echo "       stops before the last step. Nothing was changed." >&2
    exit 1
  fi
  # An image an earlier run left on the work volume is never wiped by a new run.
  if [[ -e "$NEW_ISO" ]]; then
    if [[ -s "$CHECKED" ]]; then
      echo "ERROR: ${NEW_ISO} is there: the checked image an earlier run kept ($(note_value written)), built to replace $(note_value iso)." >&2
      echo "       Put it in place with:  bash ${SELF} --finish \"$(note_value iso)\" \"$(note_value keydir)\"" >&2
      echo "       or delete ${NEW_ISO} and ${CHECKED} to start over. Nothing was changed." >&2
    else
      echo "ERROR: ${NEW_ISO} is there without the note of a finished check: a run was ended while it wrote or" >&2
      echo "       checked it. It is not a checked image. Delete it to start over:  rm -f ${NEW_ISO}" >&2
      echo "       Nothing was changed." >&2
    fi
    exit 1
  fi
fi

trap tidy EXIT
trap 'exit 143' TERM INT

if [[ "$MODE" == "sign" ]]; then
  PHASE="sign-only"
  echo "=== Signing ${ISO} (the step an earlier run could not finish) ==="
  start_memory_care
  # Nothing vouches for the checksum lists inside it here: they are read again.
  bash "${SECURITY}/finish-iso.sh" "$ISO" "$KEYDIR"
  stop_memory_care
  echo "=== Signed: ${ISO} ==="
  exit 0
fi

if [[ "$MODE" == "finish" ]]; then
  PHASE="finish-check"           # until the kept image is known to be whole, nothing is touched or deleted
  echo "=== Finishing an earlier run: the checked image ${NEW_ISO} goes in place of ${ISO} ==="
  for m in "$MNT_NEW" "$MNT"; do
    if mountpoint -q "$m" 2>/dev/null; then umount "$m"; fi
  done
  trim_work
  if ! image_matches_note "$NEW_ISO"; then
    echo "ERROR: the kept image is not the image that was checked: its size or its SHA-256 differs from its note." >&2
    echo "       It is damaged. Delete ${NEW_ISO} and ${CHECKED}, then run the patch again." >&2
    exit 1
  fi
  echo "  the kept image is whole: its size and SHA-256 are those noted when it was checked ($(note_value written))"
  NOTED_BASE="$(note_value base)"
  if [[ -n "$NOTED_BASE" && -f "${ISO}.previous" ]] && same_file "$NOTED_BASE" "${ISO}.previous"; then
    echo "ERROR: the kept image was built on ${ISO}.previous, and putting it in place drops that file first" >&2
    echo "       (one earlier image is kept: the current ISO takes that name). Give ${ISO}.previous another" >&2
    echo "       name if it is to stay, or delete it, then run --finish again. Nothing was changed." >&2
    exit 1
  fi
  # An earlier try may have got as far as putting the image in place.
  if [[ "$(stat -c %s "$ISO")" == "$(note_value size)" ]]; then
    start_memory_care
    if already_in_place; then KNOWN_IN_PLACE=1; fi
  fi
  # An ISO that was written again since the run began is not written over, unless it was this
  # script's own replace that had begun to write it (then it must be finished: the note says so).
  if (( ! KNOWN_IN_PLACE )) && [[ -z "$(note_value replace_begun)" \
                                  && "$(stat -c '%s.%Y' "$ISO")" != "$(note_value iso_stamp)" \
                                  && "${SPECTRANOX_PATCH_OVER_CHANGED:-0}" != "1" ]]; then
    echo "ERROR: ${ISO} is not the ISO this image was built to replace: it was written again since" >&2
    echo "       (a build, or another patch). Putting the kept image in place would undo that. If that is" >&2
    echo "       what you want, run --finish with SPECTRANOX_PATCH_OVER_CHANGED=1. Nothing was changed." >&2
    exit 1
  fi
  replace_and_sign
  echo "=== Checked image put in place and signed: ${ISO} ($(du -h "$ISO" | awk '{print $1}')) ==="
  exit 0
fi

# The work folder only ever holds this script's own files. Refuse to wipe it while
# something has one of them mounted.
for m in "$MNT_NEW" "$MNT"; do
  if mountpoint -q "$m" 2>/dev/null; then umount "$m"; fi
done
if grep -q " ${WORK}/" /proc/mounts; then
  echo "ERROR: something under ${WORK} from an earlier run is still mounted. Unmount it, then run this again." >&2
  exit 1
fi
if [[ -d "$WORK" ]]; then
  while IFS= read -r f; do
    if losetup -j "$f" 2>/dev/null | grep -q .; then
      echo "ERROR: ${f} from an earlier run is still mounted somewhere. Unmount it, then run this again." >&2
      exit 1
    fi
  done < <(find "$WORK" -maxdepth 1 -type f \( -name '*.iso' -o -name '*.squashfs' \))
  find "$WORK" -xdev -mindepth 1 -delete
fi
mkdir -p "$WORK" "$MNT" "$MNT_NEW"

echo "=== [packages 1/8] Disk space, then opening the ISO ==="
STARTED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
STARTED_S="$(date -u +%s)"
echo "  started ${STARTED_AT}"
trim_work
require_host_room "$MIN_FREE_MB" "starting the package patch"
start_space_watch 9>&-
PHASE="unpack"
if [[ "$BASE_ISO" != "$ISO" ]]; then echo "  building on ${BASE_ISO} (it is ${ISO} that gets replaced at the end)"; fi
mount -o loop,ro "$BASE_ISO" "$MNT"
[[ -s "${MNT}/live/filesystem.squashfs" ]] || { echo "ERROR: ${BASE_ISO} holds no /live/filesystem.squashfs" >&2; exit 1; }
LISTS=()
for name in sha256sum.txt md5sum.txt; do
  if [[ -s "${MNT}/${name}" ]]; then cp "${MNT}/${name}" "${WORK}/${name}"; chmod 644 "${WORK}/${name}"; LISTS+=("${WORK}/${name}"); fi
done
# The kernel the ISO boots, and the initramfs it boots with. An ISO that this patch or a
# build has written since 2026-12-23 carries them as /live/vmlinuz and /live/initrd.img
# only: their versioned copies name the base system and are left out (debrand_iso.py).
# The kernel's number is then that of the one kernel in the image's /boot, and same_kernel
# holds /live/vmlinuz against that kernel once the image is unpacked (step 2).
mapfile -t LIVE_KERNELS < <(cd "${MNT}/live" && ls -1 vmlinuz-* 2>/dev/null || true)
VERSIONED_LIVE=1
if (( ${#LIVE_KERNELS[@]} == 0 )); then
  VERSIONED_LIVE=0
  mapfile -t LIVE_KERNELS < <(unsquashfs -l -d "" "${MNT}/live/filesystem.squashfs" 'boot/vmlinuz-*' 2>/dev/null \
                               | sed -n 's|^/boot/\(vmlinuz-[^/]*\)$|\1|p')
fi
(( ${#LIVE_KERNELS[@]} == 1 )) \
  || { echo "ERROR: the ISO should boot one kernel; it holds ${#LIVE_KERNELS[@]} ($( (( VERSIONED_LIVE )) && echo "/live/vmlinuz-<version>" || echo "in the image's /boot"))" >&2; exit 1; }
KVER="${LIVE_KERNELS[0]#vmlinuz-}"
INITRD_NAME="initrd.img-${KVER}"
if (( VERSIONED_LIVE )); then
  cmp -s "${MNT}/live/vmlinuz" "${MNT}/live/vmlinuz-${KVER}" \
    || { echo "ERROR: /live/vmlinuz, which the boot menu starts, is not kernel ${KVER}" >&2; exit 1; }
  [[ -f "${MNT}/live/initrd.img" && -f "${MNT}/live/${INITRD_NAME}" ]] \
    || { echo "ERROR: the ISO lacks /live/initrd.img or /live/${INITRD_NAME}" >&2; exit 1; }
else
  [[ -f "${MNT}/live/vmlinuz" && -f "${MNT}/live/initrd.img" ]] \
    || { echo "ERROR: the ISO lacks /live/vmlinuz or /live/initrd.img" >&2; exit 1; }
fi
list_initramfs "${MNT}/live/initrd.img" "${WORK}/initrd-old.list"
OLD_FRAMES="$(count_in 'plymouth/themes/spectranox/frames/boot-' "${WORK}/initrd-old.list")"
OLD_THEME="$(count_in 'plymouth/themes/spectranox/spectranox\.script$' "${WORK}/initrd-old.list")"
(( $(count_in '(^|/)scripts/live$' "${WORK}/initrd-old.list") >= 1 )) \
  || { echo "ERROR: the ISO's own initramfs could not be read (no live-boot found in it)" >&2; exit 1; }
SYSTEM_AREA_OLD="$(xorriso -indev "$BASE_ISO" -report_system_area plain 2>/dev/null | grep -E '^System area summary' || true)"
echo "  kernel ${KVER}; the ISO's initramfs: $(wc -l < "${WORK}/initrd-old.list") entries, loading animation ${OLD_THEME} (of the earlier one: ${OLD_FRAMES} pictures)"

echo "=== [packages 2/8] Unpacking ==="
unsquashfs -d "$SQ" "${MNT}/live/filesystem.squashfs" >/dev/null
root_kernels() { ( cd "${SQ}/boot" && ls -1 vmlinuz-* 2>/dev/null || true ) | tr '\n' ' '; }
same_kernel() {   # the image holds the kernel the ISO boots, and no other
  [[ "$(root_kernels)" == "vmlinuz-${KVER} " ]] && cmp -s "${MNT}/live/vmlinuz" "${SQ}/boot/vmlinuz-${KVER}"
}
same_kernel || { echo "ERROR: the ISO boots kernel ${KVER}, but the image inside holds: $(root_kernels)" >&2; exit 1; }
mount -t proc proc "${SQ}/proc"
mount -t sysfs sysfs "${SQ}/sys"
mount --bind /dev "${SQ}/dev"
mount -t devpts devpts "${SQ}/dev/pts"
mount -t tmpfs tmpfs "${SQ}/tmp"
mount -t tmpfs tmpfs "${SQ}/run"
in_root dpkg-query -W -f='${db:Status-Abbrev} ${Package} ${Version}\n' > "${WORK}/status-before.txt"
awk '$1 == "ii" || $1 == "hi" {print $2}' "${WORK}/status-before.txt" | sort -u > "${WORK}/packages-before.txt"
BEFORE_COUNT="$(wc -l < "${WORK}/packages-before.txt")"

echo "=== [packages 3/8] Installing what the build lists name ==="
PHASE="install"
package_names > "${WORK}/asked.txt"
off_units > "${WORK}/off-units.txt"
echo "  lists: $(list_files | sed 's|.*/||' | tr '\n' ' ')"
echo "  $(wc -l < "${WORK}/asked.txt") names asked; the image has ${BEFORE_COUNT} packages"
switched_on "${WORK}/on-before.txt"
echo "  noting how the build left the system (every packaged file is read once)..."
note_before
echo "  ${KEPT_COUNT} files are as the build changed them or took them out; they stay that way"
# What nothing needed before this run stays as it was found (step 3 takes out only
# what the install itself leaves unneeded). Asked after the look above, so that
# anything the question left behind would count as new and be cleared.
unneeded_now "${WORK}/unneeded-before.txt"
: > "${WORK}/superseded-gone.txt"

# For the time of the install only; all of it is taken back in steps 4 and 5.
if [[ -e "${SQ}/etc/resolv.conf" || -L "${SQ}/etc/resolv.conf" ]]; then
  cp -a --no-dereference "${SQ}/etc/resolv.conf" "$RESOLV_KEEP"
  rm -f "${SQ}/etc/resolv.conf"
fi
cp /etc/resolv.conf "${SQ}/etc/resolv.conf"
if [[ -e "${SQ}/usr/sbin/policy-rc.d" ]]; then
  echo "ERROR: the image has its own /usr/sbin/policy-rc.d; this script would have to replace it. Nothing was changed." >&2
  exit 1
fi
printf '#!/bin/sh\nexit 101\n' > "${SQ}/usr/sbin/policy-rc.d"
chmod +x "${SQ}/usr/sbin/policy-rc.d"
divert_for_install
mkdir -p "${SQ}/var/lib/apt/lists"
mv "${SQ}/var/lib/apt/lists" "$LISTS_KEEP"
mkdir -p "${SQ}/var/lib/apt/lists/partial" "${SQ}/etc/apt/preferences.d"
# The never-install rules go where live-build puts them, before the first package, and stay.
RULED_OUT=""
RULE_FILES=()
for pref in "${APT_RULES_DIR}"/*.pref; do
  [[ -f "$pref" ]] || continue
  sed 's/\r$//' "$pref" > "${SQ}/etc/apt/preferences.d/$(basename "$pref")"
  chmod 644 "${SQ}/etc/apt/preferences.d/$(basename "$pref")"
  RULE_FILES+=("etc/apt/preferences.d/$(basename "$pref")")
  RULED_OUT+=" $(sed 's/\r$//' "$pref" | sed -n 's/^Package:[[:space:]]*//p' | tr '\n' ' ')"
done
echo "  never installed (live-build/apt):${RULED_OUT:- (no rule)}"

# The image also names its own boot medium as a package source; that one is not
# there now, so "apt-get update" ends with an error although the Kali archive
# answered. What counts is that the archive's index is in place afterwards.
in_root apt-get update -qq 2>&1 | grep -v 'run/live/medium' | tail -n 3 || true
POLICY="$(in_root apt-cache policy 2>/dev/null || true)"
grep -q 'o=Kali' <<< "$POLICY" \
  || { echo "ERROR: the Kali archive could not be read from inside the image (no network?)" >&2; exit 1; }
# --no-remove: a package that can only come in by taking another out stops the run.
# shellcheck disable=SC2046
in_root env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-remove -o Dpkg::Options::=--force-confold \
  $(tr '\n' ' ' < "${WORK}/asked.txt") > "${WORK}/apt-install.log" 2>&1 \
  || { echo "ERROR: apt-get install failed; the end of its output:" >&2; tail -n 25 "${WORK}/apt-install.log" >&2; exit 1; }
grep -E '^[0-9]+ upgraded' "${WORK}/apt-install.log" | sed 's/^/  apt: /' || true

# Nothing half-installed, nothing gone, every name asked for present, nothing that is ruled out.
look_at_packages
# What the install's upgrades left installed with nothing needing it is taken out,
# and the same look is taken again.
settle_superseded
set -f
for name in $RULED_OUT; do
  if grep -q -x -F -- "$name" "${WORK}/installed.txt"; then
    echo "ERROR: ${name} is ruled out by live-build/apt but is installed in the image" >&2; exit 1
  fi
done
set +f
awk 'NR == FNR { if ($1 == "ii" || $1 == "hi") v[$2] = $3; next }
     ($1 == "ii" || $1 == "hi") && ($2 in v) && v[$2] != $3 { print $2 " " v[$2] " -> " $3 }' \
  "${WORK}/status-before.txt" "${WORK}/status-after.txt" | sort -u > "${WORK}/upgraded.txt"
in_root apt-get clean
AFTER_COUNT="$(wc -l < "${WORK}/installed.txt")"
TAKEN_OUT="$(wc -l < "${WORK}/superseded-gone.txt")"
echo "  packages: ${BEFORE_COUNT} before, ${AFTER_COUNT} now; $(wc -l < "${WORK}/upgraded.txt") that were there got a newer version; ${TAKEN_OUT} left unneeded by that and taken out"

echo "=== [packages 4/8] What the build changed stays changed; rebuilding and checking the initramfs ==="
PHASE="initramfs"
clear_root || { echo "ERROR: a process the install started is still alive inside the unpacked system" >&2; exit 1; }
undo_diversions
check_diversions_gone
purge_new_themes
keep_changes_after
echo "  put back or taken out again after the install: $(wc -l < "${KEPT}/restored.txt"); boot themes of new packages taken out: $(wc -l < "${KEPT}/themes-purged.txt")"
head -n 40 "${KEPT}/restored.txt" | sed 's/^/    /'
same_kernel || { echo "ERROR: the install changed the kernel: the ISO boots ${KVER}, the image now holds: $(root_kernels)" >&2; exit 1; }
# The rules every image meets once its packages are in, as hook 0600 applies them
# in a build. Before the initramfs: the LVM rule is copied into it.
# The loading animation and the wait before the login screen, as a build installs them.
# Before the rules (they set its permissions) and before the initramfs (it is copied in).
# Universal performance, low-RAM & cross-OS compatibility tuning (before initramfs so zstd-19 applies,
# and before apply-on-demand-services.sh so the AI engine stays started on first use).
bash <(sed 's/\r$//' "${SCRIPTS}/apply-os-optimizations.sh") "$SQ" | tee "${WORK}/os-optimizations.txt"
bash <(sed 's/\r$//' "${SCRIPTS}/apply-boot-animation.sh") "$SQ" "$BOOT_ANIMATION" | tee "${WORK}/boot-animation.txt"
bash <(sed 's/\r$//' "${SCRIPTS}/install-plymouth-boot-sync.sh") "$SQ" | tee -a "${WORK}/boot-animation.txt"
# The AI engine, ARTEX and its database start on first use, not at boot.
bash <(sed 's/\r$//' "${SCRIPTS}/apply-on-demand-services.sh") "$SQ" | tee -a "${WORK}/boot-animation.txt"
PIECES_WANTED="$(find "${SQ}/usr/share/plymouth/themes/spectranox" -maxdepth 1 -name '*.png' | wc -l)"
bash <(sed 's/\r$//' "${SCRIPTS}/apply-image-rules.sh") "$SQ" | tee "${WORK}/image-rules.txt"
enable_cryptsetup_in_initramfs
touch "${WORK}/before-initramfs"
# cryptsetup's hook looks for the root device and, in an unpacked image, finds none:
# those two lines are expected here and say nothing about the result.
in_root update-initramfs -u -k "$KVER" > "${WORK}/initramfs.log" 2>&1 \
  || { echo "ERROR: update-initramfs failed:" >&2; tail -n 20 "${WORK}/initramfs.log" >&2; exit 1; }
grep -v -E "^cryptsetup: (ERROR: Couldn't resolve device|WARNING: Couldn't determine root device)" "${WORK}/initramfs.log" \
  | tail -n 4 | sed 's/^/  /' || true
BUILT="${SQ}/boot/${INITRD_NAME}"
[[ -f "$BUILT" && "$BUILT" -nt "${WORK}/before-initramfs" ]] \
  || { echo "ERROR: update-initramfs ran but /boot/${INITRD_NAME} was not written again" >&2; exit 1; }
cp "$BUILT" "$NEW_INITRD"
list_initramfs "$NEW_INITRD" "${WORK}/initrd-new.list"
check_initramfs "${WORK}/initrd-old.list" "${WORK}/initrd-new.list" "$KVER"
check_live_disks_rule "$NEW_INITRD" "${WORK}/initrd-new.list" "$WORK" "$SQ"
echo "  ${LVM_NOTE}"
bash <(sed 's/\r$//' "${SCRIPTS}/build-light-initrd.sh") "$NEW_INITRD" "$NEW_INITRD_LIGHT" | tee -a "${WORK}/initramfs.log"
NEW_FRAMES="$(count_in 'plymouth/themes/spectranox/frames/boot-' "${WORK}/initrd-new.list")"
NEW_THEME="$(count_in 'plymouth/themes/spectranox/spectranox\.script$' "${WORK}/initrd-new.list")"
NEW_PIECES="$(count_in 'plymouth/themes/spectranox/[^/]+\.png$' "${WORK}/initrd-new.list")"
HAS_CRYPTSETUP="$(count_in '(^|/)s?bin/cryptsetup$' "${WORK}/initrd-new.list")"
HAS_DMCRYPT="$(count_in '/dm-crypt\.ko' "${WORK}/initrd-new.list")"
echo "  ${INITRD_NAME}: $(du -h "$NEW_INITRD" | awk '{print $1}'), $(wc -l < "${WORK}/initrd-new.list") entries, loading animation with ${NEW_PIECES} pieces, cryptsetup ${HAS_CRYPTSETUP}, dm-crypt module ${HAS_DMCRYPT}"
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

echo "=== [packages 5/8] Leaving the system as a build leaves it ==="
PHASE="finish"
rm -f "${SQ}/usr/sbin/policy-rc.d" "${SQ}/etc/resolv.conf"
if [[ -e "$RESOLV_KEEP" || -L "$RESOLV_KEEP" ]]; then cp -a --no-dereference "$RESOLV_KEEP" "${SQ}/etc/resolv.conf"; fi
# A name-server file the build machine left in an earlier image is not put back as it is (seen
# 2026-12-31 in an installed system: "Generated by Docker Engine", with the build machine's
# addresses). An empty one takes its place; the network manager fills it at the first connection.
if [[ -f "${SQ}/etc/resolv.conf" && ! -L "${SQ}/etc/resolv.conf" ]] && grep -q -i 'docker' "${SQ}/etc/resolv.conf"; then
  printf '# The network manager writes the name servers here when a connection is made.\n' > "${SQ}/etc/resolv.conf"
  chmod 0644 "${SQ}/etc/resolv.conf"
  echo "  /etc/resolv.conf held the build machine's name servers: emptied"
fi
rm -rf "${SQ:?}/var/lib/apt/lists"
mv "$LISTS_KEEP" "${SQ}/var/lib/apt/lists"
hold_kernel_packages
# What the new packages switched on by being installed. A unit the build switches
# off is switched off; the rest is shown, not judged: a list change that brings a
# daemon must be seen here, before the image is written.
switched_on "${WORK}/on-after.txt"
comm -13 "${WORK}/on-before.txt" "${WORK}/on-after.txt" > "${WORK}/on-made.txt"
switch_off_as_build "${WORK}/on-made.txt" "${WORK}/off-units.txt" "${WORK}/switched-off.txt"
switched_on "${WORK}/on-after.txt"
comm -13 "${WORK}/on-before.txt" "${WORK}/on-after.txt" > "${WORK}/on-new.txt"
echo "  switched off again, as the build does: $(wc -l < "${WORK}/switched-off.txt")"
sed 's/^/    /' "${WORK}/switched-off.txt"
echo "  newly switched on by the packages: $(wc -l < "${WORK}/on-new.txt") (enabled units, desktop autostart entries, cron jobs)"
sed 's/^/    /' "${WORK}/on-new.txt"
# A second look for what the initramfs rebuild or a trigger may have written over.
cp "${KEPT}/restored.txt" "${KEPT}/restored-first.txt"
keep_changes_after
cat "${KEPT}/restored.txt" >> "${KEPT}/restored-first.txt"
sort -u "${KEPT}/restored-first.txt" > "${KEPT}/restored.txt"
# The project's own parts (5a): after the look above, so that nothing put back undoes
# them; before the name rules look at the system and before the guard signs.
echo "  installing the project's home screen (apply-home-ui.sh)..."
install_home_screen
echo "  installing the project's programs (the AI command, protocol)..."
install_programs
echo "  installing the Redevil browser and AstraREx (apply-redevil.sh, apply-astrarex.sh)..."
install_browser_and_astrarex
# What a user sees names no other distribution (the owner, 2026-12-23). After the look
# above, so that a file the build changed and that this step changes again is not put
# back; before the guard signs the files it holds (step 6). Stops if anything is left.
echo "  keeping the base system's name out of what a user sees (apply-debranding.sh)..."
python3 "${SCRIPTS}/debrand_image.py" "$SQ" "$HOME_UI" "${MNT}/boot/grub/theme" | tee "${WORK}/debranding.txt"
OS_VERSION_ID="$(sed -n 's/^VERSION_ID="\{0,1\}\([^"]*\)"\{0,1\}$/\1/p' "${SQ}/etc/os-release" 2>/dev/null || true)"
OS_VERSION_ID="${OS_VERSION_ID:-1.0}"
clear_leftovers
clear_new_bytecode
# Updates never stop to ask about a package settings file the build changed, nor fail on
# what the build took out (5c, package_settings.py). After clear_leftovers: that takes out
# the certificate an install made, and the links to it must go with it.
echo "  keeping updates from stopping or failing (package_settings.py)..."
python3 -B "${SCRIPTS}/package_settings.py" "$SQ" | tee "${WORK}/package-settings.txt"
SETTINGS_LEFT="$(python3 -B "${SCRIPTS}/package_settings.py" --check "$SQ")" \
  || { echo "ERROR: the package settings check could not run" >&2; exit 1; }
if [[ -n "$SETTINGS_LEFT" ]]; then
  echo "ERROR: an update would still stop or fail on these:" >&2
  sed 's/^/  /' <<< "$SETTINGS_LEFT" >&2
  exit 1
fi
# The units package_settings.py installs depend on what is installed (its own conditions):
# xrdp's key and certificate units when xrdp is, the hold unit when an artwork package is.
installed_in_root() {
  [[ "$(dpkg-query --admindir "${SQ}/var/lib/dpkg" -W -f='${db:Status-Status}' "$1" 2>/dev/null || true)" == "installed" ]]
}
SETTINGS_UNITS=()
if installed_in_root xrdp; then
  SETTINGS_UNITS+=(spectranox-xrdp-key.service spectranox-xrdp-certificate.service)
fi
if installed_in_root kali-desktop-base || installed_in_root kali-themes || installed_in_root kali-themes-common; then
  SETTINGS_UNITS+=(spectranox-hold-artwork.service)
fi
logs_after
echo "  cleared, as a build clears it: $(wc -l < "${KEPT}/leftovers-new.txt") (host keys, identity, backup copies, caches, temporary files)"
head -n 40 "${KEPT}/leftovers-new.txt" | sed 's/^/    /'
echo "  compiled Python files the install made, deleted as a build deletes them: $(wc -l < "${KEPT}/pyc-new.txt")"
# The image as it goes out: nothing in it may be needed by nothing unless it was so
# before this run (that is listed in the record, and left as found).
nothing_left_unneeded
# Rule 4 of apply-image-rules.sh, held against the system as it goes into the image.
boot_files_are_their_own
name_leaks > "${KEPT}/leaks-after.txt"
LEAKS="$(comm -13 "${KEPT}/leaks-before.txt" "${KEPT}/leaks-after.txt" | head -n 10 || true)"
[[ -z "$LEAKS" ]] || { echo "ERROR: the install wrote the builder's name '${BUILDER_NAME}' into the image:" >&2; echo "$LEAKS" | sed 's/^/  /' >&2; exit 1; }
etc_changed > "${WORK}/etc-changed.txt"
# The "locate" database, as Kali's own hook makes it after the packages.
if in_root sh -c 'command -v updatedb' >/dev/null 2>&1; then
  in_root updatedb || { echo "ERROR: updatedb failed inside the image" >&2; exit 1; }
  echo "  the locate database was made again"
fi
# The ISO carries a list of the packages in its squashfs: keep it true.
in_root dpkg-query -W -f='${binary:Package}\t${Version}\n' > "$NEW_PACKAGES"
# The installer on the ISO purges, from a system it has installed, the packages
# named in /live/filesystem.packages-remove, then runs "apt-get autoremove"
# (live-installer, finish-install.d/14remove-live-packages). live-build fills that
# list with whatever came in after its "install" pass: in this image, the tools the
# build's hooks install (anonsurf, VS Codium, podman, zuluCrypt ...). Purging them
# takes along what depends on them, and with the tools gone "autoremove" takes most
# of the rest. An installed Spectranox keeps its tools: the list goes into the new
# ISO empty. (Empty, not missing: without the file the installer removes the
# live-boot packages instead, which this image never had it do.)
REMOVE_BEFORE=0
REMOVE_WOULD_TEXT="an install would have purged none"
if [[ -f "${MNT}/live/filesystem.packages-remove" ]]; then
  REMOVE_BEFORE="$(grep -c . "${MNT}/live/filesystem.packages-remove" || true)"
  LISTED="$(awk '{print $1}' "${MNT}/live/filesystem.packages-remove" | tr '\n' ' ')"
  if [[ -n "${LISTED// /}" ]]; then
    # The installer takes the kernel holds off before it purges, so the holds set above
    # do not count here. When apt cannot tell, that is what the record says.
    # shellcheck disable=SC2086
    if REMOVE_SIM="$(in_root apt-get -s --yes --allow-change-held-packages "${ASK_APT[@]}" purge $LISTED 2>&1)"; then
      REMOVE_WOULD_TEXT="an install would have purged $(grep -c '^Purg ' <<< "$REMOVE_SIM" || true) with what depends on them"
    else
      REMOVE_WOULD_TEXT="apt could not tell what an install would have purged: $(grep -m1 '^E:' <<< "$REMOVE_SIM" || echo 'no message')"
    fi
  fi
  : > "$NEW_REMOVE"
  echo "  the installer's remove list: ${REMOVE_BEFORE} packages (${REMOVE_WOULD_TEXT}); none in the new ISO"
fi
# Nothing after this line runs inside the unpacked system.
logs_are_as_before
leftovers_are_as_before
leave_root
if grep -q " ${SQ}/" /proc/mounts; then
  echo "ERROR: could not leave the unpacked system; still mounted:" >&2; grep " ${SQ}/" /proc/mounts | awk '{print "  " $2}' >&2; exit 1
fi
[[ -z "$(root_processes)" ]] || { echo "ERROR: a process is still alive inside the unpacked system" >&2; exit 1; }
[[ ! -e "${SQ}/usr/sbin/policy-rc.d" ]] || { echo "ERROR: policy-rc.d is still in the image" >&2; exit 1; }
if (( $(find "${SQ}/etc/ssh" -maxdepth 1 -name 'ssh_host_*_key' 2>/dev/null | wc -l) > 0 )) \
   && ! grep -q -E '^etc/ssh/ssh_host_.*_key$' "${KEPT}/leftovers-before.txt"; then
  echo "ERROR: SSH host keys are in the image that were not there before" >&2; exit 1
fi

# A short record of what this run did (kept beside the ISO; the work folder is not).
{
  echo "patch-iso-packages.sh, started ${STARTED_AT}, the system was ready to pack $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "lists: $(list_files | sed 's|.*/||' | tr '\n' ' ')"
  echo "never installed:${RULED_OUT:- (no rule)}"
  echo "packages: ${BEFORE_COUNT} before, ${AFTER_COUNT} after"
  echo "left needed by nothing by the upgrades of this run and taken out (${TAKEN_OUT}): $(tr '\n' ' ' < "${WORK}/superseded-gone.txt")"
  grep -E '^[0-9]+ upgraded' "${WORK}/apt-install.log" || true
  echo "kernel: ${KVER} (unchanged)"
  echo "initramfs: ${INITRD_NAME}, $(wc -l < "${WORK}/initrd-new.list") entries (before: $(wc -l < "${WORK}/initrd-old.list")), cryptsetup ${HAS_CRYPTSETUP}, dm-crypt module ${HAS_DMCRYPT}, boot animation frames ${NEW_FRAMES}, ${LVM_NOTE}"
  echo "newly switched on by the packages ($(wc -l < "${WORK}/on-new.txt")):"
  sed 's/^/  /' "${WORK}/on-new.txt"
  echo "switched off again, as the build does ($(wc -l < "${WORK}/switched-off.txt")):"
  sed 's/^/  /' "${WORK}/switched-off.txt"
  echo "what the build changed, put back after the install wrote over it ($(wc -l < "${KEPT}/restored.txt")):"
  sed 's/^/  /' "${KEPT}/restored.txt"
  echo "boot themes of new packages taken out ($(wc -l < "${KEPT}/themes-purged.txt")):"
  sed 's/^/  /' "${KEPT}/themes-purged.txt"
  echo "cleared, as a build clears it ($(wc -l < "${KEPT}/leftovers-new.txt")):"
  sed 's/^/  /' "${KEPT}/leftovers-new.txt"
  echo "compiled Python files the install made, deleted: $(wc -l < "${KEPT}/pyc-new.txt")"
  echo "image rules (apply-image-rules.sh):"
  sed 's/^ *\[rules\] /  /' "${WORK}/image-rules.txt"
  echo "the installer's remove list: ${REMOVE_BEFORE} packages before (${REMOVE_WOULD_TEXT}), none now"
  echo "the project's home screen (apply-home-ui.sh, from ${HOME_UI}): shell.py ${HOME_UI_SUM}"
  echo "the project's programs (from ${LLM_DIR}):"
  sed 's/^/  /' "${WORK}/programs.txt"
  echo "the Redevil browser and AstraREx (from ${REDEVIL_BIN} and ${ASTRAREX_SRC}):"
  sed 's/^/  /' "${WORK}/apps.txt"
  echo "what a user sees (apply-debranding.sh):"
  sed 's/^ *\[debrand\] /  /' "${WORK}/debranding.txt"
  echo "updates that must not stop or fail (package_settings.py):"
  sed 's/^/  /' "${WORK}/package-settings.txt"
  echo "needed by nothing before this run already, left as found ($(wc -l < "${WORK}/unneeded.txt")): $(tr '\n' ' ' < "${WORK}/unneeded.txt")"
  echo "files of /etc that were there before and read differently now ($(wc -l < "${WORK}/etc-changed.txt")):"
  sed 's/^/  /' "${WORK}/etc-changed.txt"
  echo "packages that were there and got a newer version ($(wc -l < "${WORK}/upgraded.txt")):"
  sed 's/^/  /' "${WORK}/upgraded.txt"
  echo "new packages:"
  comm -13 "${WORK}/packages-before.txt" "${WORK}/installed.txt" | tr '\n' ' '
  echo
} > "$RECORD"
echo "  files of /etc changed by the install: $(wc -l < "${WORK}/etc-changed.txt"); record: ${RECORD}"

if [[ "${SPECTRANOX_PATCH_HOLD:-0}" == "1" ]]; then
  PHASE="hold"
  echo "=== HOLD: the unpacked system is at ${SQ}, the record at ${RECORD}. The ISO is untouched. ==="
  echo "    touch ${WORK}/go    continues          touch ${WORK}/stop    ends here, ISO unchanged"
  touch "${WORK}/holding"
  waited=0
  while [[ ! -e "${WORK}/go" ]]; do
    if [[ -e "${WORK}/stop" ]]; then echo "Ended at the hold, as asked." >&2; exit 1; fi
    (( waited < HOLD_MAX )) || { echo "ERROR: nobody answered the hold in $(( HOLD_MAX / 60 )) minutes" >&2; exit 1; }
    sleep 5
    waited=$(( waited + 5 ))
  done
  rm -f "${WORK}/go" "${WORK}/holding"
  [[ -z "$(root_processes)" ]] || { echo "ERROR: a process is alive inside the unpacked system; end it and run this again" >&2; exit 1; }
  if grep -q " ${SQ}/" /proc/mounts; then echo "ERROR: something is mounted inside the unpacked system" >&2; exit 1; fi
fi

echo "=== [packages 6/8] Installing the guard and signing the manifest ==="
PHASE="guard"
bash "${SECURITY}/guard-root.sh" "$SQ" "$KEYDIR"
touch "${SQ}/etc/.updated" "${SQ}/var/.updated"
if [[ "${SPECTRANOX_GUARD:-true}" == "true" ]]; then
  # The signature was made after the project's parts went in: else every start would
  # report the system as changed.
  for pair in "spectranox-shell.py:usr/local/share/spectranox-shell/shell.py" "spectranox-cli.py:usr/local/bin/spectranox"; do
    signed="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1], encoding="utf-8")).get("files", {}).get(sys.argv[2], ""))' \
               "${SQ}/etc/spectranox/integrity-manifest.json" "/${pair#*:}" 2>/dev/null || true)"
    [[ "$signed" == "$(sha256sum < "${SQ}/${pair#*:}" | awk '{print $1}')" ]] \
      || { echo "ERROR: the signed manifest does not hold /${pair#*:} as it is in the image" >&2; exit 1; }
  done
fi

# Strip build-host-only settings from the shipped os-config.env (mirror of build hook 0300,
# which the full build runs but this patch path does not). The build password (also the
# documented login) and the build machine's C:\ paths must not ship in a customer image.
# os-config.env is NOT in the integrity manifest (sign-manifest.sh covers only guard.json +
# guard-public.pem in /etc/spectranox), so this does not affect the guard, hence after it.
if [[ -f "${SQ}/etc/spectranox/os-config.env" ]]; then
  sed -i \
    -e 's|^OLLAMA_HOST_URL=.*|OLLAMA_HOST_URL="http://127.0.0.1:11434"|' \
    -e '/^[[:space:]]*OS_PASSWORD=/d' \
    -e '/^[[:space:]]*BUILD_ROOT=/d' \
    -e '/^[[:space:]]*OLLAMA_MODELS_DIR=/d' \
    -e '/^# --- Host Storage Paths/d' \
    "${SQ}/etc/spectranox/os-config.env"
  if grep -qE '^[[:space:]]*(OS_PASSWORD|BUILD_ROOT|OLLAMA_MODELS_DIR)=' "${SQ}/etc/spectranox/os-config.env"; then
    echo "ERROR: build-host-only lines are still in the shipped os-config.env" >&2; exit 1
  fi
fi

echo "=== [packages 7/8] Repacking (${SPECTRANOX_SQUASHFS_COMP} level ${SPECTRANOX_SQUASHFS_LEVEL}, ${SPECTRANOX_SQUASHFS_BLOCK}B blocks), writing and checking the new ISO ==="
PHASE="repack"
spectranox_mksquashfs "$SQ" "$NEW_SQ" >/dev/null
echo "  squashfs: $(du -h "$NEW_SQ" | awk '{print $1}') (the ISO's was $(du -h "${MNT}/live/filesystem.squashfs" | awk '{print $1}'))"
[[ "$(unsquashfs -cat "$NEW_SQ" usr/local/share/spectranox-shell/shell.py 2>/dev/null | sha256sum | awk '{print $1}')" == "$HOME_UI_SUM" ]] \
  || { echo "ERROR: the new squashfs does not hold the project's home screen" >&2; exit 1; }
find "$SQ" -xdev -mindepth 1 -delete 2>/dev/null || true
trim_work                                   # the unpacked system is the biggest piece: give it back now

iso_maps
if [[ -f "${MNT}/live/filesystem.packages" ]]; then
  MAPS+=(-map "$NEW_PACKAGES" /live/filesystem.packages)
  OVERRIDES+=(--override "./live/filesystem.packages=${NEW_PACKAGES}")
fi
if [[ -f "${MNT}/live/filesystem.packages-remove" ]]; then
  MAPS+=(-map "$NEW_REMOVE" /live/filesystem.packages-remove)
  OVERRIDES+=(--override "./live/filesystem.packages-remove=${NEW_REMOVE}")
fi
if [[ ${#LISTS[@]} -gt 0 ]]; then
  python3 "${SECURITY}/iso-checksum-lists.py" --root "$MNT" "${OVERRIDES[@]}" "${LISTS[@]}"
  # That tool refreshes ./boot, ./isolinux and ./live; the files above are made true here.
  python3 "${SCRIPTS}/debrand_iso.py" --fix-lists "$ISO_FILES" "${LISTS[@]}"
  for list in "${LISTS[@]}"; do MAPS+=(-map "$list" "/$(basename "$list")"); done
fi

PHASE="write"
XRC=0
xorriso -indev "$BASE_ISO" -outdev "$NEW_ISO" -boot_image any replay -overwrite on "${MAPS[@]}" "${XRM[@]}" "${APPEND[@]}" \
  > "${WORK}/xorriso.log" 2>&1 || XRC=$?
grep -v -E "UPDATE : |^$" "${WORK}/xorriso.log" | tail -n 12 | sed 's/^/  /' || true
(( XRC == 0 )) || { echo "ERROR: xorriso ended with status ${XRC}; the ISO in the output folder was not touched" >&2; exit 1; }
grep -q "completed successfully" "${WORK}/xorriso.log" \
  || { echo "ERROR: xorriso did not report that the image was written completely" >&2; exit 1; }
[[ -s "$NEW_ISO" ]] || { echo "ERROR: xorriso produced no ISO" >&2; exit 1; }
umount "$MNT"

# Spectranox's own programs are held against the image each by its path: the list is
# product_files in image-checks.sh (the home screen and its launchers, the AI command and
# its libraries, the cover switch, the extra tool collection, the protocol command; with
# the guard also the control layer: scope, Settings, the conversation page, the remote
# link, the plans). make-dev-disk.sh reads these lines too: no comment inside them.
# (In the list below: the remote desktop key unit is switched on WITH remote desktop,
# package_settings.py XRDP_WANTS; the other settings units at every start.)
MUST_HAVE=("${RULE_FILES[@]}"
           usr/lib/spectranox-os/debrand_image.py usr/lib/spectranox-os/grub-clean-entries
           etc/apt/apt.conf.d/99spectranox-names etc/dpkg/dpkg.cfg.d/spectranox-before-dpkg
           etc/grub.d/10_linux etc/grub.d/20_linux_xen etc/grub.d/30_os-prober
           etc/default/grub.d/99-zz-spectranox-boot-menu.cfg usr/lib/spectranox-os/browser/master_preferences
           usr/share/spectranox/web/homepage.html boot/grub/themes/spectranox/theme.txt
           boot/grub/themes/spectranox/splash.png
           usr/local/share/spectranox-shell/shell.py usr/local/bin/spectranox-shell etc/xdg/autostart/spectranox-shell.desktop
           usr/local/bin/spectranox usr/local/bin/protocol usr/lib/spectranox-os/package_settings.py
           etc/apt/apt.conf.d/99spectranox-package-settings etc/dpkg/dpkg.cfg.d/spectranox-package-settings)
MUST_HAVE+=($(product_files))
MUST_HAVE+=("${APP_FILES[@]}")
for unit in "${SETTINGS_UNITS[@]}"; do
  case "$unit" in spectranox-xrdp-key.service) wants="xrdp.service.wants" ;; *) wants="multi-user.target.wants" ;; esac
  MUST_HAVE+=("etc/systemd/system/${unit}" "etc/systemd/system/${wants}/${unit}")
done
if [[ "${SPECTRANOX_GUARD:-true}" == "true" ]]; then
  MUST_HAVE+=($(product_files guard))
  MUST_HAVE+=(usr/local/bin/spectranox-guard usr/local/bin/spectranox-update
              usr/local/lib/spectranox/spectranox-activation.py
              usr/local/share/spectranox-activation/background.png
              usr/local/share/spectranox-activation/wordmark.png
              usr/local/share/spectranox-activation/shield.png
              etc/spectranox/guard.json etc/spectranox/integrity-manifest.json.sig
              etc/systemd/system/spectranox-activation.service)
fi
# Boot records, system area, squashfs, initramfs, package list, the installer's list,
# the checksum lists and the guard's files: every check, then the note (check_new_image).
note_if_checked
PHASE="checked"                 # from here a stop keeps the image, its note and its record
echo "  new ISO: written completely, boot records intact, squashfs and initramfs identical to what was built, checksum lists true"
echo "  noted as checked: $(note_value size) bytes, SHA-256 ${CHECKED_SUM}"
CHECKED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
TOOK_MIN="$(( ( $(date -u +%s) - STARTED_S + 30 ) / 60 ))"
echo "  image written and checked ${CHECKED_AT}, ${TOOK_MIN} minutes after the start"
echo "image written and checked: ${CHECKED_AT}, ${TOOK_MIN} minutes after the start" >> "$RECORD" || true

echo "=== [packages 8/8] Replacing the ISO and signing it ==="
if [[ "${SPECTRANOX_PATCH_KEEP:-0}" == "1" ]]; then
  # Asked for when the ISO in the output folder is in use (a virtual machine has it
  # open): everything is done but the last step.
  PHASE="kept"
  stop_space_watch
  echo "  not replaced, as asked (SPECTRANOX_PATCH_KEEP=1): the checked image is kept at ${NEW_ISO},"
  echo "  its record at ${RECORD}. ${ISO} is unchanged. Put the image in place with:"
  echo "    bash ${SELF} --finish \"${ISO}\" \"${KEYDIR}\""
  exit 0
fi
if [[ "$(stat -c '%s.%Y' "$ISO" 2>/dev/null || echo gone)" != "$ISO_STAMP_START" ]]; then
  echo "ERROR: ${ISO} was written again while this run worked (a build, or another patch): it is not replaced." >&2
  exit 1
fi
replace_and_sign
echo "=== Packages patched in and ISO signed: ${ISO} ($(du -h "$ISO" | awk '{print $1}'); packages ${BEFORE_COUNT} -> ${AFTER_COUNT}) ==="
