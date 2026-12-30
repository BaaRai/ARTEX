#!/bin/bash
# =============================================================================
# The real image, its real packages, its own apt and dpkg: does an update that no one
# watches go through, and do Spectranox's settings stay? (package_settings.py)
#
#   test-package-settings-update.sh ISO [WORK]            in the builder, as root
#   SETTLED=1 test-package-settings-update.sh ISO [WORK]  the same for an image that
#                                         already carries package_settings.py's changes
#
# The ISO is only read. Everything this writes lies under WORK (default
# /lb-work/pkg-settings-test): overlays of the image's squashfs, thrown away at the end,
# the image's own versions of the packages (downloaded once from the image's package
# source, Kali's archive, into WORK/debs) and newer versions made from them that change
# every configuration file the packages ship, the logs and WORK/results.txt (one line
# a check, OK or FAULT). No service starts in the overlays (policy-rc.d), as in a build.
#
# Rounds (an update is "apt-get install" of the newer versions, input closed,
# DEBIAN_FRONTEND=noninteractive, no --force-conf option, as an unattended update; a
# package dpkg holds is left out of it, as apt keeps it back in an unattended update):
#   0   (SETTLED=1 only) the image as it is: package_settings.py --check finds nothing,
#       the three desktop artwork packages are on hold, no xrdp key, the units are on
#   0a  the image as it is: the update stops at dpkg's question (SETTLED=1: it goes
#       through without one, the artwork packages kept back)
#   0b  the image as it is, the update with --force-confold: the files dpkg asks about,
#       and the two updates that fail besides (SETTLED=1: no file, nothing fails)
#   1   package_settings.py run on the image as the package patch runs it (SETTLED=1: it
#       changes nothing); the artwork packages on hold, xrdp's key out of the image; the
#       first start's xrdp key and certificate made with the units' own commands; the
#       update (it keeps them); what each setting does, looked at with the programs that
#       read it; apt's own upgrade keeps the held packages back, nothing else to do
#   2   a second update
#   3   the owner adds a line to torrc and deletes the VMware autostart entry; an update
#   4   apt purges earlyoom and installs it again
#   5   dpkg itself (no front end) purges tor and installs it again
#   6   an installed system's first start: the installer took every hold off; the unit's
#       own command holds the three again, once, and a hold the owner lifts stays lifted
# =============================================================================
set -uo pipefail

ISO="${1:?usage: [SETTLED=1] test-package-settings-update.sh ISO [WORK]}"
WORK="${2:-/lb-work/pkg-settings-test}"
SCRIPTS="$(cd "$(dirname "$0")" && pwd)"
MODULE="${SCRIPTS}/package_settings.py"
SETTLED="${SETTLED:-0}"          # 1: the image already carries package_settings.py's changes
[[ "$SETTLED" == 0 || "$SETTLED" == 1 ]] || { echo "ERROR: SETTLED is 0 or 1" >&2; exit 1; }
ARTWORK=(kali-desktop-base kali-themes kali-themes-common)      # held by package_settings.py
LOG=/var/log/spectranox-package-settings.log                     # what its hook could not do
KEY=/etc/xrdp/rsakeys.ini
KEY_UNIT=/etc/systemd/system/spectranox-xrdp-key.service
HOLD_UNIT=/etc/systemd/system/spectranox-hold-artwork.service
CERT_UNIT=/etc/systemd/system/spectranox-xrdp-certificate.service
[[ $EUID -eq 0 ]] || { echo "ERROR: run as root (the builder)" >&2; exit 1; }
for tool in squashfuse dpkg-deb dpkg-scanpackages apt-ftparchive unshare python3; do
  command -v "$tool" >/dev/null || { echo "ERROR: ${tool} is missing" >&2; exit 1; }
done
[[ -f "$MODULE" ]] || { echo "ERROR: missing $MODULE" >&2; exit 1; }
mkdir -p "$WORK"
RESULTS="${WORK}/results.txt"
: > "$RESULTS"
exec > >(tee "${WORK}/run.log") 2>&1
FAULTS=0
ok()    { echo "OK     $*" | tee -a "$RESULTS"; }
fault() { echo "FAULT  $*" | tee -a "$RESULTS"; FAULTS=$((FAULTS + 1)); }
step()  { echo; echo "=== $* ==="; }

MNT="${WORK}/iso"
LOWER="${WORK}/lower"
ROOT=""

# --- the image, read-only ---------------------------------------------------------------
mkdir -p "$MNT" "$LOWER"
mountpoint -q "$MNT" || mount -o loop,ro "$ISO" "$MNT" || { echo "ERROR: cannot mount $ISO" >&2; exit 1; }
mountpoint -q "$LOWER" || squashfuse "${MNT}/live/filesystem.squashfs" "$LOWER" || { echo "ERROR: cannot read the squashfs" >&2; exit 1; }
KVER="$(ls -1 "${LOWER}/lib/modules" | head -n 1)"
echo "image: ${ISO} ($(stat -c %s "$ISO") bytes), kernel ${KVER}"

in_root() {
  unshare --uts sh -c 'hostname localhost.localdomain 2>/dev/null; exec chroot "$@"' sh "$ROOT" "$@" 9>&-
}

root_processes() {
  local proc
  for proc in /proc/[0-9]*; do
    [[ "$(readlink "${proc}/root" 2>/dev/null || true)" == "$ROOT" ]] && echo "${proc#/proc/}"
  done
}

drop_root() {   # NAME: the overlay goes, with everything written into it
  local base="${WORK}/$1" r="${WORK}/$1/root" m try pids
  if [[ -d "$r" ]]; then
    ROOT="$r"
    for try in 1 2 3 4 5; do
      pids="$(root_processes)"; [[ -n "$pids" ]] || break
      # shellcheck disable=SC2086
      kill -9 $pids 2>/dev/null || true; sleep 1
    done
    for m in srv/sxtest/repo dev/pts dev sys proc ""; do
      mountpoint -q "${r}/${m}" && { umount "${r}/${m}" 2>/dev/null || umount -l "${r}/${m}"; }
    done
  fi
  rm -rf "$base"
}

new_root() {    # NAME: a fresh overlay of the image at WORK/NAME/root, ready for apt
  local base="${WORK}/$1"
  drop_root "$1"
  mkdir -p "${base}/upper" "${base}/work" "${base}/root"
  mount -t overlay overlay -o "lowerdir=${LOWER},upperdir=${base}/upper,workdir=${base}/work" "${base}/root" \
    || { echo "ERROR: cannot make the overlay" >&2; exit 1; }
  ROOT="${base}/root"
  mount -t proc proc "${ROOT}/proc"
  mount -t sysfs sysfs "${ROOT}/sys"
  mount --bind /dev "${ROOT}/dev"
  mount -t devpts devpts "${ROOT}/dev/pts"
  [[ -e "${ROOT}/usr/sbin/policy-rc.d" ]] && { echo "ERROR: the image has its own policy-rc.d" >&2; exit 1; }
  printf '#!/bin/sh\nexit 101\n' > "${ROOT}/usr/sbin/policy-rc.d"
  chmod +x "${ROOT}/usr/sbin/policy-rc.d"
  mkdir -p "${ROOT}/srv/sxtest/repo" "${ROOT}/srv/sxtest/no-parts"
  mount --bind "${WORK}/repo" "${ROOT}/srv/sxtest/repo"
  mount -o remount,bind,ro "${ROOT}/srv/sxtest/repo"
  cp "${WORK}/look.py" "${ROOT}/srv/sxtest/look.py"
}

cleanup() {
  local n
  for n in r0 r0a r0b fix; do drop_root "$n"; done
  mountpoint -q "$LOWER" && umount "$LOWER"
  mountpoint -q "$MNT" && umount "$MNT"
}
trap cleanup EXIT

# --- the packages ---------------------------------------------------------------------------
# The eleven files' packages, the fifteen diverted files' packages, and the installed
# packages that need one of them at its exact version (a real update brings both).
PKGS=(cryptsetup-initramfs earlyoom kali-defaults kali-menu kali-themes open-vm-tools-desktop tor tumbler-common
      zsh-common bash openssl xrdp lightdm-gtk-greeter thunar-data xfce4-helpers xfce4-panel xfce4-power-manager
      xfce4-session xfce4-settings xfce4-whiskermenu-plugin libgarcon-common)
# A real update brings every package built from the same source at the new version (an
# upload of kali-themes brings kali-themes-common, whose files include the
# /usr/share/grub/themes/kali that hook 0250 deletes and kali-themes' install script copies
# from), and with them every installed package that needs one of them at its exact version.
cat > "${WORK}/along.py" <<'PY'
"""along.py [--exact] STATUS PKG...: installed packages from the same source as PKG..., and
(closure) those that need one of the set at its exact version; PKG... themselves left out.
With --exact only the second part: what apt has to keep back with PKG... when they are held."""
import re, sys
args = sys.argv[1:]
exact_only = args[:1] == ["--exact"]
args = args[1:] if exact_only else args
stanzas = open(args[0], encoding="utf-8", errors="replace").read().split("\n\n")
wanted = set(args[1:])
pkgs = {}
for s in stanzas:
    f = dict(re.findall(r"(?m)^([A-Za-z-]+): (.*)$", s))
    if f.get("Package") and f.get("Status", "").endswith(" installed"):
        pkgs[f["Package"]] = f
source = {n: (f.get("Source") or n).split()[0] for n, f in pkgs.items()}
along = set() if exact_only else {n for n in pkgs if source[n] in {source.get(w, w) for w in wanted}}
changed = True
while changed:
    changed = False
    have = wanted | along
    for n, f in pkgs.items():
        if n in have:
            continue
        rels = " ".join(f.get(k, "") for k in ("Depends", "Pre-Depends"))
        if any(re.search(r"(?:^|[ ,|])%s(?::\S+)?\s*\(=\s*" % re.escape(h), rels) for h in have):
            along.add(n); changed = True
if along - wanted:                 # nothing at all when there is none (not an empty line)
    print("\n".join(sorted(along - wanted)))
PY
mapfile -t ALONG < <(python3 -I "${WORK}/along.py" "${LOWER}/var/lib/dpkg/status" "${PKGS[@]}")
echo "  along with them (same source, or an exact need): ${ALONG[*]}"

step "the image's own versions of the packages"
mkdir -p "${WORK}/debs" "${WORK}/apt-lists/partial" "${WORK}/apt-cache/archives/partial"
# The archive's index is read into WORK, so that the builder's own package lists stay as
# they are (other work reads them); the image may be newer than they are.
APT_OWN=(-o Dir::State::Lists="${WORK}/apt-lists" -o Dir::Cache="${WORK}/apt-cache"
         -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache=)
apt-get "${APT_OWN[@]}" update -qq > "${WORK}/apt-index.log" 2>&1 || echo "  NOTE: the archive's index could not be read again: $(tail -n 1 "${WORK}/apt-index.log")"
declare -A VER BASE      # the image's version; the version of the package the newer ones are made from
for pkg in "${PKGS[@]}" "${ALONG[@]}"; do
  VER[$pkg]="$(dpkg-query --admindir="${LOWER}/var/lib/dpkg" -W -f='${Version}' "$pkg" 2>/dev/null)"
  [[ -n "${VER[$pkg]}" ]] || { echo "ERROR: ${pkg} is not installed in the image" >&2; exit 1; }
  BASE[$pkg]=""
  for want in "${VER[$pkg]}" "$(apt-cache "${APT_OWN[@]}" policy "$pkg" 2>/dev/null | sed -n 's/^  Candidate: //p')"; do
    [[ -n "$want" && "$want" != "(none)" ]] || continue
    dpkg --compare-versions "$want" ge "${VER[$pkg]}" || continue
    for deb in "${WORK}/debs/${pkg}_"*.deb; do
      [[ -f "$deb" && "$(dpkg-deb -f "$deb" Package)" == "$pkg" && "$(dpkg-deb -f "$deb" Version)" == "$want" ]] && BASE[$pkg]="$want"
    done
    [[ -z "${BASE[$pkg]}" ]] && (cd "${WORK}/debs" && apt-get "${APT_OWN[@]}" download -q "${pkg}=${want}" >/dev/null 2>&1) && BASE[$pkg]="$want"
    [[ -n "${BASE[$pkg]}" ]] && break
  done
  [[ -n "${BASE[$pkg]}" ]] || { echo "ERROR: ${pkg} ${VER[$pkg]} (or newer) cannot be downloaded" >&2; exit 1; }
  if [[ "${BASE[$pkg]}" != "${VER[$pkg]}" ]]; then
    if [[ " ${PKGS[*]} " == *" ${pkg} "* ]]; then
      echo "ERROR: ${pkg} ${VER[$pkg]} is not in the archive any more (it has ${BASE[$pkg]}): its files would not be the image's" >&2; exit 1
    fi
    echo "  ${pkg}: the image has ${VER[$pkg]}, the archive ${BASE[$pkg]}; the newer versions are made from that"
  fi
done
chmod 644 "${WORK}/debs/"*.deb
echo "  $(ls "${WORK}/debs/"*.deb | wc -l) packages, $(du -sh "${WORK}/debs" | cut -f1)"

# --- newer versions of them -----------------------------------------------------------------
cat > "${WORK}/repack.py" <<'PY'
"""repack.py SUFFIX OUT CHANGED_PKGS DEB...: each package again as VERSION+SUFFIX. In the
packages named in CHANGED_PKGS every configuration file changes (a comment line at its
end, an XML comment in an XML file), and so does a base-system package's own copy of a
file it diverts (/usr/share/kali-*/etc/...). An exact dependency on another package of
the set follows that package's new version."""
import hashlib, os, re, shutil, subprocess, sys, tempfile

suffix, out, changed_pkgs, debs = sys.argv[1], sys.argv[2], set(sys.argv[3].split(",")), sys.argv[4:]
os.makedirs(out, exist_ok=True)
info = {}
for deb in debs:
    f = lambda k: subprocess.run(["dpkg-deb", "-f", deb, k], capture_output=True, text=True, check=True).stdout.strip()
    info[f("Package")] = (deb, f("Version"))
new_version = {pkg: v + "+" + suffix for pkg, (_, v) in info.items()}

def mark(path):
    with open(path, "rb") as fh:
        data = fh.read()
    head = data.lstrip()[:5]
    note = (f"<!-- {suffix}: a newer version of this file -->\n" if head.startswith(b"<")
            else f"# {suffix}: a newer version of this file\n").encode()
    with open(path, "wb") as fh:
        fh.write(data + (b"" if data.endswith(b"\n") or not data else b"\n") + note)

for pkg, (deb, version) in sorted(info.items()):
    tmp = tempfile.mkdtemp(dir=os.path.dirname(out))
    tree = os.path.join(tmp, "x")
    subprocess.run(["dpkg-deb", "-R", deb, tree], check=True)
    ctl_path = os.path.join(tree, "DEBIAN/control")
    ctl = open(ctl_path, encoding="utf-8").read()
    ctl = re.sub(r"(?m)^Version: .*$", "Version: " + new_version[pkg], ctl)
    for other, (_, v) in info.items():
        ctl = re.sub(r"(\b%s(?::\w+)?\s*\(=\s*)%s(\s*\))" % (re.escape(other), re.escape(v)), r"\g<1>%s\g<2>" % new_version[other], ctl)
    open(ctl_path, "w", encoding="utf-8").write(ctl)
    touched = []
    if pkg in changed_pkgs:
        conff = os.path.join(tree, "DEBIAN/conffiles")
        if os.path.exists(conff):
            for line in open(conff, encoding="utf-8"):
                parts = line.split()
                if parts and parts[0] != "remove-on-upgrade":
                    path = os.path.join(tree, parts[-1].lstrip("/"))
                    if os.path.isfile(path) and not os.path.islink(path):
                        mark(path); touched.append(parts[-1])
        share = os.path.join(tree, "usr/share", pkg, "etc")
        if pkg.startswith("kali-") and os.path.isdir(share):
            for dp, _ds, fs in os.walk(share):
                for name in fs:
                    path = os.path.join(dp, name)
                    if os.path.isfile(path) and not os.path.islink(path):
                        mark(path); touched.append("/" + os.path.relpath(path, tree))
    md5s = os.path.join(tree, "DEBIAN/md5sums")
    if touched and os.path.exists(md5s):
        lines = []
        for line in open(md5s, encoding="utf-8"):
            digest, _, rel = line.rstrip("\n").partition("  ")
            if "/" + rel in touched:
                digest = hashlib.md5(open(os.path.join(tree, rel), "rb").read()).hexdigest()
            lines.append(f"{digest}  {rel}\n")
        open(md5s, "w", encoding="utf-8").write("".join(lines))
    arch = re.search(r"(?m)^Architecture: (\S+)", ctl).group(1)
    name = f"{pkg}_{new_version[pkg].split(':')[-1]}_{arch}.deb"
    subprocess.run(["dpkg-deb", "-b", tree, os.path.join(out, name)], check=True, capture_output=True)
    shutil.rmtree(tmp)
    print(f"{pkg} {new_version[pkg]} {len(touched)}")
PY

step "newer versions of the packages (they change every configuration file they ship)"
rm -rf "${WORK}/repo"
CHANGED="$(IFS=,; echo "${PKGS[*]}")"
mapfile -t ALL_DEBS < <(for pkg in "${PKGS[@]}" "${ALONG[@]}"; do
  for deb in "${WORK}/debs/${pkg}_"*.deb; do
    [[ "$(dpkg-deb -f "$deb" Package)" == "$pkg" && "$(dpkg-deb -f "$deb" Version)" == "${BASE[$pkg]}" ]] && echo "$deb"
  done; done)
for suffix in sxupd1 sxupd2 sxupd3; do
  python3 -I "${WORK}/repack.py" "$suffix" "${WORK}/repo/${suffix}" "$CHANGED" "${ALL_DEBS[@]}" > "${WORK}/repack-${suffix}.txt" \
    || { echo "ERROR: repacking failed" >&2; exit 1; }
  (cd "${WORK}/repo/${suffix}" && dpkg-scanpackages --multiversion . > Packages 2>/dev/null && apt-ftparchive release . > Release)
  echo "  ${suffix}: $(ls "${WORK}/repo/${suffix}/"*.deb | wc -l) packages"
done
# Earlier rounds' versions must sort below later ones: sxupd1 < sxupd2 < sxupd3.
dpkg --compare-versions "1+sxupd1" lt "1+sxupd2" && dpkg --compare-versions "1+sxupd2" lt "1+sxupd3" || exit 1

BACK=()            # what the last update round left out: on hold in the root, or needing one of those
kept_back() {      # the packages of the set that apt keeps back in the root (one a line)
  local held
  mapfile -t held < <(dpkg-query --admindir="${ROOT}/var/lib/dpkg" -W -f='${Package} ${db:Status-Want}\n' \
                        "${PKGS[@]}" "${ALONG[@]}" 2>/dev/null | awk '$2 == "hold" {print $1}' | sort -u)
  (( ${#held[@]} )) || return 0
  { printf '%s\n' "${held[@]}"; python3 -I "${WORK}/along.py" --exact "${ROOT}/var/lib/dpkg/status" "${held[@]}"; } | sed '/^$/d' | sort -u
}

install_list() {   # SUFFIX [PKG...]: pkg=version for apt (all of them by default), without BACK: apt
                   # refuses a held package named on its command line, and keeps it back in an upgrade
  local suffix="$1" pkg list; shift
  list=("$@")
  (( ${#list[@]} )) || list=("${PKGS[@]}" "${ALONG[@]}")
  for pkg in "${list[@]}"; do
    [[ " ${BACK[*]} " == *" ${pkg} "* ]] && continue
    echo "${pkg}=${BASE[$pkg]}+${suffix}"
  done
}

apt_in() {         # SUFFIX ARGS...: apt-get in the root, only the test repository, input closed
  local suffix="$1"; shift
  printf 'deb [trusted=yes] file:/srv/sxtest/repo/%s ./\n' "$suffix" > "${ROOT}/srv/sxtest/sources-${suffix}.list"
  mkdir -p "${ROOT}/srv/sxtest/lists-${suffix}/partial"
  in_root env DEBIAN_FRONTEND=noninteractive APT_LISTCHANGES_FRONTEND=none timeout 3600 apt-get \
    -o Dir::Etc::SourceList="/srv/sxtest/sources-${suffix}.list" -o Dir::Etc::SourceParts=/srv/sxtest/no-parts \
    -o Dir::State::Lists="/srv/sxtest/lists-${suffix}" "$@" < /dev/null
}

update_round() {   # NAME SUFFIX [PKG...]: apt update and the install; the log in WORK/NAME.log
  local name="$1" suffix="$2"; shift 2
  mapfile -t BACK < <(kept_back)
  (( ${#BACK[@]} )) && echo "  ${name}: on hold in this system, left out of the update as apt keeps it back: ${BACK[*]}"
  apt_in "$suffix" update > "${WORK}/${name}-update.log" 2>&1 || { fault "${name}: apt-get update: $(tail -n 2 "${WORK}/${name}-update.log")"; return 1; }
  # shellcheck disable=SC2046
  apt_in "$suffix" install -y --no-remove "${EXTRA_APT[@]}" $(install_list "$suffix" "$@") > "${WORK}/${name}.log" 2>&1
}

asked_in() {       # LOG: the configuration files dpkg stopped at (or named, under --force-confold)
  grep -o "^Configuration file '[^']*'" "$1" | sed "s/^Configuration file '//; s/'\$//" | sort -u
}

# --- what is looked at inside the image ----------------------------------------------------
cat > "${WORK}/look.py" <<'PY'
"""look.py menu | exec FILE | key FILE GROUP KEY   (runs inside the image, with its python3)"""
import os, sys
if sys.argv[1] == "menu":
    # The applications menu as Xfce shows it: garcon (libgarcon-1), the library that
    # xfce4-appfinder, the Whisker menu and xfdesktop read it with, called through ctypes.
    # (pyxdg is no stand-in: it looks for xfce-applications-merged, garcon and the menu
    # rules read applications-merged, where Kali's menu and Spectranox's folders are.)
    import ctypes
    garcon = ctypes.CDLL("libgarcon-1.so.0")
    gobject = ctypes.CDLL("libgobject-2.0.so.0")
    class GList(ctypes.Structure):
        pass
    GList._fields_ = [("data", ctypes.c_void_p), ("next", ctypes.POINTER(GList)), ("prev", ctypes.POINTER(GList))]
    for name, res, args in (
            ("garcon_set_environment", None, [ctypes.c_char_p]),
            ("garcon_menu_new_applications", ctypes.c_void_p, []),
            ("garcon_menu_load", ctypes.c_int, [ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]),
            ("garcon_menu_get_elements", ctypes.POINTER(GList), [ctypes.c_void_p]),
            ("garcon_menu_element_get_name", ctypes.c_char_p, [ctypes.c_void_p]),
            ("garcon_menu_element_get_visible", ctypes.c_int, [ctypes.c_void_p]),
            ("garcon_menu_item_get_desktop_id", ctypes.c_char_p, [ctypes.c_void_p]),
            ("garcon_menu_get_type", ctypes.c_size_t, []),
            ("garcon_menu_item_get_type", ctypes.c_size_t, []),
            ("garcon_menu_separator_get_type", ctypes.c_size_t, [])):
        fn = getattr(garcon, name)
        fn.restype, fn.argtypes = res, args
    gobject.g_type_check_instance_is_a.restype = ctypes.c_int
    gobject.g_type_check_instance_is_a.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    MENU, ITEM, SEP = garcon.garcon_menu_get_type(), garcon.garcon_menu_item_get_type(), garcon.garcon_menu_separator_get_type()
    def walk(menu, depth):
        node = garcon.garcon_menu_get_elements(menu)
        while node:
            el = node.contents.data
            if gobject.g_type_check_instance_is_a(el, MENU):
                if garcon.garcon_menu_element_get_visible(el):
                    print("  " * depth + "[" + garcon.garcon_menu_element_get_name(el).decode() + "]")
                    walk(el, depth + 1)
            elif gobject.g_type_check_instance_is_a(el, ITEM):
                if garcon.garcon_menu_element_get_visible(el):
                    print("  " * depth + garcon.garcon_menu_item_get_desktop_id(el).decode())
            elif gobject.g_type_check_instance_is_a(el, SEP):
                print("  " * depth + "----")
            node = node.contents.next
    garcon.garcon_set_environment(b"XFCE")
    menu = garcon.garcon_menu_new_applications()
    err = ctypes.c_void_p()
    if not garcon.garcon_menu_load(menu, None, ctypes.byref(err)):
        raise SystemExit("garcon could not load the menu")
    walk(menu, 0)
elif sys.argv[1] == "exec":
    from xdg.DesktopEntry import DesktopEntry
    print(DesktopEntry(sys.argv[2]).getExec())
elif sys.argv[1] == "key":
    from gi.repository import GLib
    k = GLib.KeyFile()
    k.load_from_file(sys.argv[2], GLib.KeyFileFlags.NONE)
    print(k.get_value(sys.argv[3], sys.argv[4]))
PY

ELEVEN=(/etc/default/earlyoom /etc/skel/.zshrc /etc/skel/.face /etc/tor/torrc /etc/zsh/zshenv
        /etc/xdg/autostart/vmware-user.desktop /etc/xdg/tumbler/tumbler.rc /etc/default/grub.d/kali-themes.cfg
        /etc/cryptsetup-initramfs/conf-hook /etc/xdg/menus/applications-merged/kali-applications.menu
        /etc/xdg/xdg-kali-purple/menus/applications-merged/kali-applications.menu)
KEPT=(/etc/default/earlyoom /etc/skel/.zshrc /etc/skel/.face /etc/tor/torrc /etc/zsh/zshenv
      /etc/xdg/autostart/vmware-user.desktop /etc/xdg/tumbler/tumbler.rc)
PUT_BACK=(/etc/cryptsetup-initramfs/conf-hook /etc/xdg/menus/applications-merged/kali-applications.menu
          /etc/xdg/xdg-kali-purple/menus/applications-merged/kali-applications.menu)
FIFTEEN=(/etc/skel/.bashrc /etc/ssl/openssl.cnf /etc/xrdp/xrdp.ini /etc/zsh/newuser.zshrc.recommended /etc/zsh/zprofile
         /etc/lightdm/lightdm-gtk-greeter.conf /etc/xdg/Thunar/uca.xml /etc/xdg/xfce4/helpers.rc /etc/xdg/xfce4/panel/default.xml
         /etc/xdg/xfce4/xfconf/xfce-perchannel-xml/xfce4-power-manager.xml /etc/xdg/xfce4/xfconf/xfce-perchannel-xml/xfce4-session.xml
         /etc/xdg/menus/xfce-settings-manager.menu /etc/xdg/xfce4/xfconf/xfce-perchannel-xml/xsettings.xml
         /etc/xdg/xfce4/whiskermenu/defaults.rc /etc/xdg/menus/xfce-applications.menu)
STORE=/usr/lib/spectranox-os/package-versions

owner_of() {       # PATH: the package whose configuration file PATH is (not the one diverting it)
  local path="$1" pkg
  for pkg in "${PKGS[@]}"; do
    grep -q -x -F "$path" "${LOWER}/var/lib/dpkg/info/${pkg}.conffiles" 2>/dev/null && { echo "$pkg"; return; }
  done
}

in_deb() {         # SUFFIX PKG PATH: the file as the newer package ships it, on stdout
  local deb
  deb="$(ls "${WORK}/repo/$1/$2_"*.deb | head -n 1)"
  dpkg-deb --fsys-tarfile "$deb" | tar -xO ".$3"
}

recorded() {       # PATH: the md5s dpkg holds for it
  awk -v f="$1" '/^Conffiles:/{c=1; next} /^[^ ]/{c=0} c && $1 == f {print $2}' "${ROOT}/var/lib/dpkg/status" | sort -u | tr '\n' ' '
}

grub_vars() {
  in_root sh -c '[ -f /etc/default/grub ] && . /etc/default/grub; for x in /etc/default/grub.d/*.cfg; do [ -e "$x" ] && . "$x"; done
    echo "GRUB_THEME=$GRUB_THEME"; echo "GRUB_GFXMODE=$GRUB_GFXMODE"; echo "GRUB_DISTRIBUTOR=$GRUB_DISTRIBUTOR"
    echo "GRUB_CMDLINE_LINUX_DEFAULT=$GRUB_CMDLINE_LINUX_DEFAULT"'
}

run_unit() {       # UNIT: its ExecStart lines in the root, with its UMask, as systemd runs them
  # (no systemd runs in the overlay; the unit's conditions are looked at by the caller)
  local unit="${ROOT}$1" mask cmd
  [[ -f "$unit" ]] || { echo "no unit $1"; return 1; }
  mask="$(sed -n 's/^UMask=//p' "$unit" | tail -n 1)"
  while IFS= read -r cmd; do
    in_root sh -c "umask ${mask:-0022}; exec ${cmd}" < /dev/null || return 1
  done < <(sed -n 's/^ExecStart=//p' "$unit")
}

selection_of() {   # PKG: "version selection state" as dpkg holds it in the root
  dpkg-query --admindir="${ROOT}/var/lib/dpkg" -W -f='${Version} ${db:Status-Want} ${db:Status-Status}' "$1" 2>/dev/null
}

artwork_held() {   # ROUND: the three artwork packages are at the image's version and on hold
  local round="$1" pkg now
  for pkg in "${ARTWORK[@]}"; do
    now="$(selection_of "$pkg")"
    [[ -n "$now" ]] || { echo "NOTE   ${round}: ${pkg} is not in this image" | tee -a "$RESULTS"; continue; }
    [[ "$now" == "${VER[$pkg]:-} hold installed" ]] && ok "${round}: ${pkg} stays at the image's version ${VER[$pkg]:-} and on hold" \
      || fault "${round}: ${pkg}: ${now} (expected ${VER[$pkg]:-?} hold installed)"
  done
}

units_on() {      # ROUND: the units in place and switched on, as package_settings.py writes them
  local round="$1" unit
  for unit in "$KEY_UNIT" "$CERT_UNIT" "$HOLD_UNIT"; do
    python3 -I -B - "$MODULE" "$ROOT" "$unit" <<'PY' && ok "${round}: ${unit} is in place and switched on" || fault "${round}: ${unit} is not as package_settings.py writes it, or not switched on"
import importlib.util, os, sys
spec = importlib.util.spec_from_file_location("package_settings", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
sys.path.insert(0, os.path.dirname(sys.argv[1]))
spec.loader.exec_module(mod)
text = {mod.KEY_UNIT: mod.KEY_UNIT_TEXT, mod.CERT_UNIT: mod.CERT_UNIT_TEXT, mod.HOLD_UNIT: mod.HOLD_UNIT_TEXT}[sys.argv[3]]
sys.exit(0 if mod.unit_in_place(sys.argv[2], sys.argv[3], text) else 1)
PY
  done
}

menu_now() {       # the applications menu as Xfce shows it (garcon), one line an element
  in_root env -i PATH=/usr/bin:/bin HOME=/root PYTHONDONTWRITEBYTECODE=1 python3 /srv/sxtest/look.py menu
}

look_after() {     # ROUND SUFFIX all|PKG...: every check after an update of those packages
  local round="$1" suffix="$2" path pkg left which
  shift 2
  which=" $* "
  # This system has its own xrdp key now (made by the unit's commands in round 1, as a
  # computer makes it at its first start, with its note naming the computer's machine-id):
  # --check tells it from a key an image carries, so nothing at all may be left.
  left="$(python3 -I -B "$MODULE" --check "$ROOT" || true)"
  [[ -z "$left" ]] && ok "${round}: package_settings.py --check finds nothing an update would stop or fail on" || fault "${round}: ${left}"
  left="$(in_root dpkg --audit 2>&1)"
  [[ -z "$left" ]] && ok "${round}: dpkg --audit finds nothing half installed" || fault "${round}: dpkg --audit: ${left}"
  artwork_held "$round"
  for path in "${KEPT[@]}"; do
    pkg="$(owner_of "$path")"
    if [[ "$round" == r3 && ( "$path" == /etc/tor/torrc || "$path" == /etc/xdg/autostart/vmware-user.desktop ) ]]; then
      :   # the owner's now (round 3 looks at them itself)
    else
      cmp -s "${ROOT}${path}" "${WORK}/before${path}" && ok "${round}: ${path} is still Spectranox's" || fault "${round}: ${path} changed"
    fi
    if [[ " ${BACK[*]} " == *" ${pkg} "* ]]; then
      # On hold: not updated, so package-versions still holds the copy made when it was settled.
      cmp -s "${ROOT}${STORE}${path}" "${WORK}/before${path}" \
        && ok "${round}: ${path}: ${pkg} is on hold and was not updated; package-versions holds what it held" \
        || fault "${round}: ${path}: package-versions changed although ${pkg} is on hold"
    elif [[ "$which" == *" all "* || "$which" == *" ${pkg} "* ]]; then
      cmp -s <(in_deb "$suffix" "$pkg" "$path") "${ROOT}${STORE}${path}" \
        && ok "${round}: ${path}: the ${pkg} update's version is kept in package-versions" \
        || fault "${round}: ${path}: package-versions does not hold the ${pkg} update's version"
    fi
    [[ "$(recorded "$path")" == "$(md5sum < "${ROOT}${STORE}${path}" | cut -c1-32) " ]] \
      && ok "${round}: ${path}: dpkg's record is the version it keeps" || fault "${round}: ${path}: dpkg's record $(recorded "$path")"
  done
  [[ ! -e "${ROOT}/etc/default/grub.d/kali-themes.cfg" ]] && ok "${round}: kali-themes.cfg stays out of /etc/default/grub.d" \
    || fault "${round}: kali-themes.cfg is back in /etc/default/grub.d"
  diff -q <(grub_vars) "${WORK}/grub-before.txt" >/dev/null && ok "${round}: GRUB reads the same settings as in the image: $(grep THEME "${WORK}/grub-before.txt")" \
    || fault "${round}: GRUB's settings changed: $(diff <(grub_vars) "${WORK}/grub-before.txt" | tr '\n' ' ')"
  for path in "${FIFTEEN[@]}"; do
    cmp -s "${ROOT}${path}" "${WORK}/before${path}" && ok "${round}: ${path} (diverted by the base system) is as it was" \
      || fault "${round}: ${path} (diverted by the base system) changed"
  done
  diff -q <(menu_now 2>&1) "${WORK}/menu-before.txt" >/dev/null \
    && ok "${round}: the applications menu is as in the image ($(grep -c . "${WORK}/menu-before.txt") lines, SkillsUprise and AI Tools folders: $(grep -c -e '^\[SkillsUprise\]' -e '^\[AI Tools & Frameworks\]' "${WORK}/menu-before.txt"))" \
    || fault "${round}: the applications menu changed: $(diff <(menu_now 2>&1) "${WORK}/menu-before.txt" | head -n 8 | tr '\n' ' ')"
  [[ -z "$(cat "${ROOT}${LOG}" 2>/dev/null)" ]] && ok "${round}: the package settings hook ran without a fault" \
    || fault "${round}: ${LOG}: $(tail -n 3 "${ROOT}${LOG}")"
  [[ ! -e "${ROOT}/usr/lib/spectranox-os/__pycache__" ]] && ok "${round}: no __pycache__ in /usr/lib/spectranox-os" \
    || fault "${round}: /usr/lib/spectranox-os/__pycache__ was made: $(ls "${ROOT}/usr/lib/spectranox-os/__pycache__" | tr '\n' ' ')"
  # The name rules' hook (debrand_image.py) runs after the same updates; what it noted, if anything.
  [[ -s "${ROOT}/var/log/spectranox-names.log" ]] && echo "NOTE   ${round}: spectranox-names.log: $(tail -n 3 "${ROOT}/var/log/spectranox-names.log" | tr '\n' ' ')" | tee -a "$RESULTS"
  return 0
}

look_at_effects() {   # [owner]: the programs that read the settings (after round 3: the owner's entry is gone)
  local out after_owner="${1:-}"
  out="$(in_root tor --defaults-torrc /usr/share/tor/tor-service-defaults-torrc -f /etc/tor/torrc --verify-config 2>&1 | tail -n 1)"
  [[ "$out" == *"Configuration was valid"* ]] && ok "tor reads its configuration: ${out##*] }" || fault "tor --verify-config: ${out}"
  out="$(in_root tor --defaults-torrc /usr/share/tor/tor-service-defaults-torrc -f /etc/tor/torrc --dump-config full 2>/dev/null | grep -E '^(ControlPort|CookieAuthentication) ' | tr '\n' ' ')"
  [[ "$out" == *"ControlPort 9051"* && "$out" == *"CookieAuthentication 1"* ]] && ok "tor's control port is on: ${out}" || fault "tor's settings: ${out}"
  out="$(in_root env -i PATH=/usr/bin:/bin HOME=/root zsh -c 'print -r -- "$OLLAMA_HOST $OS_CONFIG_FILE"' 2>&1)"
  [[ "$out" == "http://127.0.0.1:11434 /etc/spectranox/os-config.env" ]] && ok "zsh reads Spectranox's environment: ${out}" || fault "zsh: ${out}"
  if [[ "$after_owner" == owner ]]; then
    [[ ! -e "${ROOT}/etc/xdg/autostart/vmware-user.desktop" ]] && ok "the VMware autostart entry the owner deleted stays deleted" || fault "vmware-user.desktop came back"
  else
    out="$(in_root python3 /srv/sxtest/look.py exec /etc/xdg/autostart/vmware-user.desktop 2>&1)"
    [[ "$out" == *"grep -qi vmware /sys/class/dmi/id/sys_vendor"* ]] && ok "the VMware agent's autostart entry runs only in VMware: ${out}" || fault "vmware-user.desktop: ${out}"
  fi
  out=""
  for group in GstThumbnailer FontThumbnailer PopplerThumbnailer OdfThumbnailer; do
    out+="${group}=$(in_root python3 /srv/sxtest/look.py key /etc/xdg/tumbler/tumbler.rc "$group" Disabled 2>&1) "
  done
  [[ "$(grep -o "=true" <<< "$out" | wc -l)" == 4 ]] && ok "tumbler: ${out}" || fault "tumbler: ${out}"
  out="$(in_root sh -c '. /etc/default/earlyoom; echo "$EARLYOOM_ARGS"')"
  [[ "$out" == "-r 3600 -m 5 -s 10 "* ]] && grep -q '^EnvironmentFile=-/etc/default/earlyoom' "${ROOT}/usr/lib/systemd/system/earlyoom.service" \
    && ok "earlyoom.service reads Spectranox's limits: ${out:0:60}..." || fault "earlyoom: ${out}"
}

# --- round 0 (SETTLED=1): the image as it was made ------------------------------------------
if (( SETTLED )); then
  step "0: the image as it is already carries package_settings.py's changes"
  new_root r0
  left="$(python3 -I -B "$MODULE" --check "$ROOT")"
  [[ -z "$left" ]] && ok "r0: package_settings.py --check finds nothing in the image" || fault "r0: --check: ${left}"
  artwork_held r0
  [[ ! -e "${ROOT}${KEY}" ]] && ok "r0: the image carries no xrdp key (each computer makes its own)" || fault "r0: the image carries ${KEY}"
  units_on r0
  cmp -s "${ROOT}/usr/lib/spectranox-os/package_settings.py" "$MODULE" && ok "r0: the image carries this package_settings.py" \
    || fault "r0: the image's /usr/lib/spectranox-os/package_settings.py is not ${MODULE}"
  for f in /etc/apt/apt.conf.d/99spectranox-package-settings /etc/dpkg/dpkg.cfg.d/spectranox-package-settings; do
    [[ -f "${ROOT}${f}" ]] && ok "r0: ${f} is there" || fault "r0: ${f} is missing"
  done
  for f in /etc/apt/apt.conf.d/99spectranox-settings /etc/dpkg/dpkg.cfg.d/spectranox-settings; do
    [[ ! -e "${ROOT}${f}" ]] || fault "r0: ${f} (the hook's earlier name) is still there"
  done
  drop_root r0
fi

# --- round 0a: the image as it is ---------------------------------------------------------
EXTRA_APT=()
step "0a: the image as it is, an update with its input closed"
new_root r0a
update_round r0a sxupd1
rc=$?
asked="$(asked_in "${WORK}/r0a.log" | tr '\n' ' ')"
if (( SETTLED )); then
  (( rc == 0 )) && [[ -z "${asked// /}" ]] \
    && ok "r0a: the update went through without a question ($(grep -c '^Setting up' "${WORK}/r0a.log") packages set up; kept back, on hold: ${BACK[*]:-none})" \
    || fault "r0a: status ${rc}, asked about: ${asked} $(tail -n 3 "${WORK}/r0a.log" | tr '\n' ' ')"
  artwork_held r0a
elif (( rc != 0 )) && grep -q "end of file on <standard input> at conffile prompt" "${WORK}/r0a.log"; then
  ok "r0a: as expected, the update stops at dpkg's question and fails (apt status ${rc}): ${asked}"
else
  fault "r0a: the update of the unchanged image did not stop at the question (status ${rc})"
fi
grep -A3 "^Errors were encountered" "${WORK}/r0a.log" | head -n 12 | sed 's/^/    /'
drop_root r0a

# --- round 0b: which files it stops at --------------------------------------------------------
EXTRA_APT=(-o Dpkg::Options::=--force-confold)
step "0b: the image as it is, the update with --force-confold (dpkg names each file it would ask about)"
new_root r0b
update_round r0b sxupd1
rc=$?
asked="$(asked_in "${WORK}/r0b.log")"
failed="$(sed -n '/^Errors were encountered while processing:/,$p' "${WORK}/r0b.log" | tr -d '\r' \
          | sed -n 's/^ \([a-z0-9][a-z0-9.+-]*\)$/\1/p' | sort | tr '\n' ' ')"
if (( SETTLED )); then
  (( rc == 0 )) && [[ -z "$failed" && -z "$asked" ]] && ok "r0b: with --force-confold too, dpkg names no file and nothing fails" \
    || fault "r0b: status ${rc}, failed: ${failed:-none}, named: $(tr '\n' ' ' <<< "$asked")"
else
  # The image as it is has two more faults, which no --force-conf option helps: xrdp's links
  # to the certificate the build removed (package_settings.py takes them out), and the
  # pictures kali-desktop-base's install script names (/usr/share/backgrounds/kali-16x9/default
  # and others), which the build deleted (apply-desktop-branding.sh, step 5) and the name
  # rules delete again after every update (debrand_image.py): package_settings.py holds the
  # three artwork packages (the owner's decision, 2026-12-23), so their updates never run.
  if (( rc != 0 )) && [[ "$failed" == "kali-desktop-base xrdp " ]] \
     && grep -q "ln: failed to create symbolic link '/etc/xrdp/cert.pem': File exists" "${WORK}/r0b.log" \
     && grep -q "alternative path /usr/share/backgrounds/kali-16x9/default does not exist" "${WORK}/r0b.log"; then
    ok "r0b: as expected, two more updates fail in the image as it is: xrdp (its link to the certificate the image does not carry) and kali-desktop-base (the pictures the build deleted; held from round 1 on)"
  else
    fault "r0b: status ${rc}, failed: ${failed:-none} ($(tail -n 3 "${WORK}/r0b.log" | tr '\n' ' '))"
  fi
  if [[ "$asked" == "$(printf '%s\n' "${ELEVEN[@]}" | sort -u)" ]]; then
    ok "r0b: dpkg would ask about exactly the eleven files: $(tr '\n' ' ' <<< "$asked")"
  else
    fault "r0b: dpkg would ask about: $(tr '\n' ' ' <<< "$asked") (not the eleven)"
  fi
fi
drop_root r0b
EXTRA_APT=()

# --- round 1: the rules, then the update --------------------------------------------------------
step "1: package_settings.py on the image (as the package patch runs it), then the update"
new_root fix
rm -rf "${WORK}/before"
for path in "${ELEVEN[@]}" "${FIFTEEN[@]}"; do
  [[ -e "${ROOT}${path}" ]] || continue
  mkdir -p "$(dirname "${WORK}/before${path}")"
  cp -a "${ROOT}${path}" "${WORK}/before${path}"
done
grub_vars > "${WORK}/grub-before.txt"
menu_now > "${WORK}/menu-before.txt" 2>&1
echo "  in the image: $(grep THEME "${WORK}/grub-before.txt"); menu: $(wc -l < "${WORK}/menu-before.txt") lines"
[[ -f "${LOWER}${KEY}" ]] && echo "  in the image: ${KEY} ($(stat -c '%s bytes, mode %a' "${LOWER}${KEY}")), made when the image was built"
touch "${WORK}/settle-mark"
python3 -I -B "$MODULE" "$ROOT" > "${WORK}/settle.log" 2>&1 && ok "package_settings.py settled the image: $(grep -c '\[settings\]' "${WORK}/settle.log") lines" \
  || fault "package_settings.py: $(tail -n 5 "${WORK}/settle.log" | tr '\n' ' ')"
sed 's/^/    /' "${WORK}/settle.log"
if (( SETTLED )); then
  # A second run changes nothing: no file of the overlay is written (dpkg's lock is only opened).
  changed="$(cd "${WORK}/fix/upper" && find . -type f -newer "${WORK}/settle-mark" ! -path ./var/lib/dpkg/lock | tr '\n' ' ')"
  [[ -z "$changed" ]] && ok "r1: on the image that already carries them, package_settings.py changes nothing" \
    || fault "r1: package_settings.py changed: ${changed}"
fi
diff -q <(menu_now 2>&1) "${WORK}/menu-before.txt" >/dev/null \
  && ok "r1: with the Kali menus as the package ships them, the menu is the same" || fault "r1: the menu changed when the Kali menus were put back"
# What GRUB would read if the package's kali-themes.cfg were where it was (why it is kept away).
in_deb sxupd1 kali-themes /etc/default/grub.d/kali-themes.cfg > "${ROOT}/etc/default/grub.d/kali-themes.cfg"
echo "  with the package's kali-themes.cfg in /etc/default/grub.d, GRUB would read: $(grub_vars | grep THEME)"
rm -f "${ROOT}/etc/default/grub.d/kali-themes.cfg"
artwork_held r1
[[ ! -e "${ROOT}${KEY}" ]] && ok "r1: the image carries no xrdp key any more (every computer made from it would have shared it)" \
  || fault "r1: ${KEY} is still in the image"
units_on r1

# The first start of a computer made from the image: systemd gives it its machine-id before
# any unit runs (the image's is empty), then the key unit's own commands run (the key is
# missing, xrdp-keygen is there).
[[ -x "${ROOT}/usr/bin/xrdp-keygen" ]] || fault "r1: the image has no /usr/bin/xrdp-keygen"
[[ -s "${ROOT}/etc/machine-id" ]] && fault "r1: the image carries a machine-id: $(cat "${ROOT}/etc/machine-id")"
rm -f "${ROOT}/etc/machine-id"
printf '%s\n' "$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')" > "${ROOT}/etc/machine-id"
run_unit "$KEY_UNIT" > "${WORK}/r1-first-start.log" 2>&1 || fault "r1: the key unit's commands failed: $(tail -n 3 "${WORK}/r1-first-start.log" | tr '\n' ' ')"
grep -qx "machine-id $(cat "${ROOT}/etc/machine-id")" "${ROOT}/var/lib/spectranox-os/xrdp-key-made-here" 2>/dev/null \
  && ok "r1: the key unit noted that this computer made its own key (its machine-id)" \
  || fault "r1: no note of this computer's own key: $(cat "${ROOT}/var/lib/spectranox-os/xrdp-key-made-here" 2>&1 | tr '\n' ' ')"
KEY_MODE="$(in_root stat -c '%U:%G %a' "$KEY" 2>/dev/null)"
if [[ "$KEY_MODE" == "root:xrdp 640" ]] && grep -q '^\[keys\]' "${ROOT}${KEY}" && ! cmp -s "${ROOT}${KEY}" "${LOWER}${KEY}"; then
  ok "r1: the first start made this computer's own xrdp key (${KEY_MODE}, as xrdp's install script makes it; not the image's)"
else
  fault "r1: the first start's key: ${KEY_MODE:-none}, [keys] sections: $(grep -c '^\[keys\]' "${ROOT}${KEY}" 2>/dev/null), the image's own: $(cmp -s "${ROOT}${KEY}" "${LOWER}${KEY}" && echo yes || echo no)"
fi
KEY_MD5="$(md5sum < "${ROOT}${KEY}" 2>/dev/null)"
[[ ! -e "${ROOT}/etc/xrdp/cert.pem" ]] || fault "r1: /etc/xrdp/cert.pem is in the image (the certificate unit would not run)"
run_unit "$CERT_UNIT" > "${WORK}/r1-first-start-cert.log" 2>&1 || fault "r1: the certificate unit's commands failed: $(tail -n 3 "${WORK}/r1-first-start-cert.log" | tr '\n' ' ')"
cert="$(readlink "${ROOT}/etc/xrdp/cert.pem")"; key="$(readlink "${ROOT}/etc/xrdp/key.pem")"
if [[ "$cert" == /etc/ssl/certs/ssl-cert-snakeoil.pem && "$key" == /etc/ssl/private/ssl-cert-snakeoil.key ]] \
   && in_root openssl x509 -noout -in /etc/xrdp/cert.pem >/dev/null 2>&1 && [[ -f "${ROOT}${key}" ]]; then
  ok "r1: the first start made this computer's own certificate and xrdp's links: cert.pem -> ${cert}, key.pem -> ${key} ($(in_root stat -c '%U:%G %a' "$key"))"
else
  fault "r1: after the certificate unit: cert.pem -> ${cert:-none}, key.pem -> ${key:-none}"
fi
CERT_MD5="$(md5sum < "${ROOT}/etc/ssl/certs/ssl-cert-snakeoil.pem" 2>/dev/null)"

update_round r1 sxupd1
rc=$?
asked="$(asked_in "${WORK}/r1.log")"
(( rc == 0 )) && [[ -z "$asked" ]] && ok "r1: the update went through without a question ($(grep -c '^Setting up' "${WORK}/r1.log") packages set up)" \
  || fault "r1: status ${rc}, asked about: ${asked} $(tail -n 3 "${WORK}/r1.log" | tr '\n' ' ')"
[[ "$(md5sum < "${ROOT}${KEY}" 2>/dev/null)" == "$KEY_MD5" && "$(in_root stat -c '%U:%G %a' "$KEY" 2>/dev/null)" == "root:xrdp 640" ]] \
  && ok "r1: the xrdp update keeps this computer's own key" || fault "r1: the xrdp update changed this computer's key"
look_after r1 sxupd1 all
# An unattended upgrade as apt makes it (simulated): the held packages stay back, nothing else is left.
out="$(apt_in sxupd1 --simulate dist-upgrade 2>&1)"
rc=$?
kept="$(sed -n '/^The following packages have been kept back:/,/^[^ ]/{/^  /p}' <<< "$out" | tr ' ' '\n' | grep . | sort | tr '\n' ' ')"
want="$(printf '%s\n' "${BACK[@]}" | grep . | sort | tr '\n' ' ')"
if (( rc == 0 )) && [[ -n "$want" && "$kept" == "$want" ]] && grep -q '^0 upgraded, 0 newly installed, 0 to remove' <<< "$out"; then
  ok "r1: apt's own upgrade keeps back ${kept}and has nothing else to do; it does not fail"
else
  fault "r1: apt's upgrade: status ${rc}, kept back: ${kept:-none} (expected ${want:-the held packages}) $(grep -E '^[0-9]+ upgraded' <<< "$out")"
fi
for path in "${PUT_BACK[@]}"; do
  cmp -s <(in_deb sxupd1 "$(owner_of "$path")" "$path") "${ROOT}${path}" \
    && ok "r1: ${path} is the update's new version" || fault "r1: ${path} is not the update's version"
done
look_at_effects
cert="$(readlink "${ROOT}/etc/xrdp/cert.pem")"; key="$(readlink "${ROOT}/etc/xrdp/key.pem")"
if [[ -f "${ROOT}${cert}" && -f "${ROOT}${key}" ]] && in_root openssl x509 -noout -in /etc/xrdp/cert.pem >/dev/null 2>&1 \
   && [[ "$(md5sum < "${ROOT}/etc/ssl/certs/ssl-cert-snakeoil.pem" 2>/dev/null)" == "$CERT_MD5" ]]; then
  ok "r1: the xrdp update keeps this computer's certificate and its links: cert.pem -> ${cert}, key.pem -> ${key}"
else
  fault "r1: xrdp's certificate links after the update: cert.pem -> ${cert:-none}, key.pem -> ${key:-none}"
fi
in_root useradd -m -s /bin/zsh sxsettingstest
for f in .zshrc .face .bashrc; do
  cmp -s "${ROOT}/home/sxsettingstest/${f}" "${WORK}/before/etc/skel/${f}" && ok "a new account gets Spectranox's ${f}" || fault "a new account's ${f} differs"
done
in_root userdel -r sxsettingstest 2>/dev/null

# The initramfs with the package's conf-hook and with "CRYPTSETUP=y" added: the same files.
cp "${ROOT}/etc/cryptsetup-initramfs/conf-hook" "${WORK}/conf-hook.pkg"
in_root mkinitramfs -o /tmp/initrd.package "$KVER" > "${WORK}/initrd-package.log" 2>&1
echo "CRYPTSETUP=y" >> "${ROOT}/etc/cryptsetup-initramfs/conf-hook"
in_root mkinitramfs -o /tmp/initrd.cryptsetup-y "$KVER" > "${WORK}/initrd-y.log" 2>&1
cp "${WORK}/conf-hook.pkg" "${ROOT}/etc/cryptsetup-initramfs/conf-hook"
in_root lsinitramfs /tmp/initrd.package | sort > "${WORK}/initrd-package.list"
in_root lsinitramfs /tmp/initrd.cryptsetup-y | sort > "${WORK}/initrd-y.list"
n_crypt="$(grep -c -E '(^|/)s?bin/cryptsetup$' "${WORK}/initrd-package.list")"
n_dm="$(grep -c 'dm-crypt\.ko' "${WORK}/initrd-package.list")"
if (( n_crypt >= 1 && n_dm >= 1 )) && diff -q "${WORK}/initrd-package.list" "${WORK}/initrd-y.list" >/dev/null; then
  ok "initramfs with the package's conf-hook: cryptsetup ${n_crypt}, dm-crypt ${n_dm}, $(wc -l < "${WORK}/initrd-package.list") entries, the same as with CRYPTSETUP=y"
else
  fault "initramfs: cryptsetup ${n_crypt}, dm-crypt ${n_dm}; differs from CRYPTSETUP=y: $(diff "${WORK}/initrd-package.list" "${WORK}/initrd-y.list" | head -n 5 | tr '\n' ' ')"
fi
rm -f "${ROOT}/tmp/initrd.package" "${ROOT}/tmp/initrd.cryptsetup-y"
cmp -s "${ROOT}/etc/cryptsetup-initramfs/conf-hook" <(in_deb sxupd1 cryptsetup-initramfs /etc/cryptsetup-initramfs/conf-hook) || fault "conf-hook not put back after the initramfs test"

# --- round 2: the next update ----------------------------------------------------------------
step "2: a second update"
update_round r2 sxupd2
rc=$?
asked="$(asked_in "${WORK}/r2.log")"
(( rc == 0 )) && [[ -z "$asked" ]] && ok "r2: the second update went through without a question" || fault "r2: status ${rc}, asked about: ${asked}"
look_after r2 sxupd2 all

# --- round 3: what the owner changes ----------------------------------------------------------
step "3: the owner changes torrc and deletes the VMware autostart entry; an update of both packages"
printf '# the owner'"'"'s own line\nAvoidDiskWrites 1\n' >> "${ROOT}/etc/tor/torrc"
cp "${ROOT}/etc/tor/torrc" "${WORK}/torrc.owner"
rm -f "${ROOT}/etc/xdg/autostart/vmware-user.desktop"
update_round r3 sxupd3 tor open-vm-tools-desktop
rc=$?
asked="$(asked_in "${WORK}/r3.log")"
(( rc == 0 )) && [[ -z "$asked" ]] && ok "r3: the update went through without a question" || fault "r3: status ${rc}, asked about: ${asked}"
cmp -s "${ROOT}/etc/tor/torrc" "${WORK}/torrc.owner" && ok "r3: the owner's torrc is kept as the owner left it" || fault "r3: the owner's torrc changed"
[[ ! -e "${ROOT}/etc/xdg/autostart/vmware-user.desktop" ]] && ok "r3: the entry the owner deleted is not made again" || fault "r3: the deleted entry came back"
look_after r3 sxupd3 tor open-vm-tools-desktop

# --- round 4: apt purges earlyoom and installs it again ------------------------------------------
step "4: apt purges earlyoom, then installs it again"
apt_in sxupd3 purge -y earlyoom > "${WORK}/r4-purge.log" 2>&1 && ok "r4: apt purged earlyoom" || fault "r4: apt purge: $(tail -n 3 "${WORK}/r4-purge.log" | tr '\n' ' ')"
[[ ! -e "${ROOT}${STORE}/etc/default/earlyoom" ]] && ok "r4: the purged package's version left package-versions (the hook)" \
  || fault "r4: ${STORE}/etc/default/earlyoom is still there after the purge"
update_round r4 sxupd3 earlyoom
rc=$?
asked="$(asked_in "${WORK}/r4.log")"
(( rc == 0 )) && [[ -z "$asked" ]] && ok "r4: earlyoom installed again without a question" || fault "r4: status ${rc}, asked about: ${asked}"
cmp -s "${ROOT}/etc/default/earlyoom" "${WORK}/before/etc/default/earlyoom" && ok "r4: Spectranox's earlyoom settings are in force at once" || fault "r4: /etc/default/earlyoom changed"
cmp -s <(in_deb sxupd3 earlyoom /etc/default/earlyoom) "${ROOT}${STORE}/etc/default/earlyoom" && ok "r4: the package's version is kept in package-versions again" \
  || fault "r4: package-versions does not hold earlyoom's version"

# --- round 5: dpkg itself purges tor and installs it again -----------------------------------------
step "5: dpkg (no front end) purges tor, then installs it again"
in_root dpkg --purge --force-depends tor > "${WORK}/r5-purge.log" 2>&1 < /dev/null && ok "r5: dpkg purged tor" || fault "r5: dpkg --purge: $(tail -n 3 "${WORK}/r5-purge.log" | tr '\n' ' ')"
[[ ! -e "${ROOT}${STORE}/etc/tor/torrc" ]] && ok "r5: the purged package's version left package-versions (dpkg's own post-invoke hook)" \
  || fault "r5: ${STORE}/etc/tor/torrc is still there after dpkg's purge"
TOR_DEB="$(ls "${WORK}/repo/sxupd3/tor_"*.deb | head -n 1)"
in_root dpkg -i "/srv/sxtest/repo/sxupd3/$(basename "$TOR_DEB")" > "${WORK}/r5.log" 2>&1 < /dev/null
rc=$?
asked="$(asked_in "${WORK}/r5.log")"
(( rc == 0 )) && [[ -z "$asked" ]] && ok "r5: tor installed again by dpkg without a question" || fault "r5: status ${rc}, asked about: ${asked}"
cmp -s "${ROOT}/etc/tor/torrc" "${WORK}/torrc.owner" && ok "r5: /etc/tor/torrc is still in force as it was" || fault "r5: /etc/tor/torrc changed"
look_at_effects owner

# --- round 6: an installed system's first start ------------------------------------------------
step "6: an installed system's first start: the installer took every hold off; the unit holds the three again, once"
# The installer's own step (live-installer.d/unhold), word for word.
in_root sh -c 'apt-mark showhold | while read pkg; do apt-mark unhold $pkg; done' > "${WORK}/r6-unhold.log" 2>&1 < /dev/null
[[ -z "$(in_root apt-mark showhold 2>/dev/null)" ]] && ok "r6: the installer's step took every hold off" \
  || fault "r6: still held after the installer's step: $(in_root apt-mark showhold 2>/dev/null | tr '\n' ' ')"
grep -q -x 'ConditionKernelCommandLine=!boot=live' "${ROOT}${HOLD_UNIT}" \
  && ok "r6: the unit runs only on a computer that does not start live (no boot=live)" || fault "r6: ${HOLD_UNIT} has no live-start condition"
stamp="$(sed -n 's/^ConditionPathExists=!//p' "${ROOT}${HOLD_UNIT}")"
[[ -n "$stamp" && ! -e "${ROOT}${stamp}" ]] && ok "r6: the unit has not run on this system yet (${stamp} is not there)" \
  || fault "r6: the unit's note: ${stamp:-none in the unit} $( [[ -n "$stamp" && -e "${ROOT}${stamp}" ]] && echo 'is there already')"
run_unit "$HOLD_UNIT" > "${WORK}/r6-first-start.log" 2>&1 && ok "r6: the unit's command ran: $(tail -n 1 "${WORK}/r6-first-start.log")" \
  || fault "r6: the unit's command failed: $(tail -n 3 "${WORK}/r6-first-start.log" | tr '\n' ' ')"
for pkg in "${ARTWORK[@]}"; do
  [[ "$(selection_of "$pkg")" == *" hold installed" ]] && ok "r6: ${pkg} is on hold again" || fault "r6: ${pkg}: $(selection_of "$pkg")"
done
held="$(in_root apt-mark showhold 2>/dev/null | sort | tr '\n' ' ')"
[[ "$held" == "$(printf '%s\n' "${ARTWORK[@]}" | sort | tr '\n' ' ')" ]] \
  && ok "r6: only the three are held; the kernel packages stay as the installer left them" || fault "r6: held now: ${held}"
[[ -n "$stamp" && -s "${ROOT}${stamp}" ]] && ok "r6: the unit noted that it ran, so it never runs again: $(cat "${ROOT}${stamp}")" \
  || fault "r6: no note at ${stamp:-?}"
# The owner lifts one hold: the next start (the unit's command run anyway) and the next update leave it lifted.
in_root apt-mark unhold kali-themes > /dev/null 2>&1 < /dev/null
run_unit "$HOLD_UNIT" > "${WORK}/r6-second-start.log" 2>&1 || fault "r6: the unit's command failed the second time: $(tail -n 3 "${WORK}/r6-second-start.log" | tr '\n' ' ')"
apt_in sxupd3 install -y --reinstall "tor=${BASE[tor]}+sxupd3" > "${WORK}/r6-update.log" 2>&1 \
  || fault "r6: apt could not install tor again: $(tail -n 3 "${WORK}/r6-update.log" | tr '\n' ' ')"
[[ "$(selection_of kali-themes)" == *" install installed" ]] \
  && ok "r6: the hold the owner lifted stays lifted after the next start and an update ($(tail -n 1 "${WORK}/r6-second-start.log"))" \
  || fault "r6: kali-themes: $(selection_of kali-themes)"
[[ -z "$(cat "${ROOT}${LOG}" 2>/dev/null)" ]] && ok "r6: the package settings hook ran without a fault" || fault "r6: ${LOG}: $(tail -n 3 "${ROOT}${LOG}")"

step "result"
echo "  $(grep -c '^OK' "$RESULTS") checks OK, ${FAULTS} FAULT (${RESULTS})"
(( FAULTS == 0 ))
