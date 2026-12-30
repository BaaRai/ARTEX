#!/usr/bin/env python3
"""Spectranox Security OS shows no other distribution's name where a user can see it.

The owner, 2026-12-23: "not mention kali in any part of our os, it should be like a
custom built os"; asked how far, the owner chose "everything users see". The image is
built on another distribution's packages; that distribution's name stays only where
the package system and the logs look (package names and versions, the package
source, file names under /etc, the kernel's own version string) and in the licence
notices, which must stay. Everywhere a user looks it is gone:

  1. the Applications menu: an entry of the base system's own (its websites, its
     settings tools, its desktop "modes") is hidden by an override in
     /usr/local/share/applications that says NoDisplay=true, which the menu and the
     application finder honour; a description that names the base system loses it;
  2. autostart entries (Session and Startup) and menu folders that name it are
     renamed or hidden;
  3. desktop themes and the colour schemes of editors, terminals and Qt/KDE programs
     carry Spectranox names: folders and files are renamed, their own name lines
     follow, and every setting that names them follows; when an update brings a
     theme back under its old name, its new files become the Spectranox copy;
  4. the browsers open Spectranox's own start page and carry Spectranox bookmarks;
  5. an installed system's boot menu is the ISO's themed menu; its entries name
     Spectranox and a kernel number only, and GRUB's version text drops the base
     system's suffix, kept so after every package update by an apt hook;
  6. the messages its own programs print in a terminal ("Message from Kali
     developers" when a renamed tool or a service helper starts, a policy note
     during an install) name Spectranox;
  7. the kernel line of the login message (text and SSH logins) names no other system,
     and the menus' favourites list no entry the menu hides.

  debrand_image.py ROOT ASSETS [BOOT_THEME]   change the unpacked system ROOT
  debrand_image.py --after-update ROOT        the same rules again after a package
                                              change (the apt hook, in the image)
  debrand_image.py --check ROOT               print what a user would still see

ASSETS is the project's home-ui folder (activation/ artwork, web/ start page).
BOOT_THEME is the folder of the ISO's GRUB theme (theme.txt and its pictures).
A second run changes nothing more. The image carries this script in
/usr/lib/spectranox-os, and an apt hook runs it after every package change, so that an
update does not bring a name back (Spectranox's own signed files under
/usr/local/lib/spectranox are left alone then: the guard holds them against their
signature). --check prints one finding a line and nothing when there is none; the
package patch stops on any.

A package's configuration file (a dpkg conffile) is changed where it lies, and dpkg is
told that the changed version is the one it installed (the md5 in its database), so an
update neither stops to ask nor keeps an old version: it puts its new version there, and
the apt hook names the themes in it again. This is done only over the package's own
version or the rules' own earlier one: a file the owner changed or deleted is the
owner's, and dpkg gets the package's md5 back for it, so that it behaves as without
these rules. Purging a package and a configuration file its package drops work as dpkg
does them. dpkg's database is changed only under dpkg's own lock. The files that say
which system this is (/etc/os-release, /usr/lib/os-release, /etc/issue, /etc/issue.net)
stay Spectranox's: a base-files update puts its versions under
/usr/lib/spectranox-os/package-versions.
"""
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import time

# The base system's names, as a word: "SiriKali" is another program and stays.
BASE = re.compile(r"(?<![A-Za-z0-9])(kali|offsec|backtrack)(?![A-Za-z0-9])", re.I)
BASE_URL = re.compile(r"https?://[^\s\"']*(kali\.org|offsec\.com)", re.I)
SHOWN_KEYS = ("Name", "GenericName", "Comment", "X-GNOME-FullName")
SPECTRANOX = "Spectranox"

# Files and folders a user picks from a list by their name, and how they are found.
RENAMES = [
    ("usr/share/themes", r"Kali-[^/]+", "dir"),
    ("usr/share/gtksourceview-2.0/styles", r"Kali-[^/]*\.xml", "file"),
    ("usr/share/gtksourceview-3.0/styles", r"Kali-[^/]*\.xml", "file"),
    ("usr/share/gtksourceview-4/styles", r"Kali-[^/]*\.xml", "file"),
    ("usr/share/gtksourceview-5/styles", r"Kali-[^/]*\.xml", "file"),
    ("usr/share/qtermwidget5/color-schemes", r"Kali-[^/]*\.colorscheme", "file"),
    ("usr/share/qtermwidget6/color-schemes", r"Kali-[^/]*\.colorscheme", "file"),
    ("usr/share/konsole", r"Kali-[^/]*\.(colorscheme|profile)", "file"),
    ("usr/share/color-schemes", r"Kali[^/]*\.colors", "file"),
    ("usr/share/xfce4/terminal/colorschemes", r"Kali[^/]*\.theme", "file"),
    ("usr/share/qt5ct/colors", r"Kali-[^/]*\.conf", "file"),
    ("usr/share/qt6ct/colors", r"Kali-[^/]*\.conf", "file"),
    ("usr/share/plasma/look-and-feel", r"org\.kali\.[^/]+", "dir"),
    ("usr/share/yakuake/skins", r"Kali[^/]*", "dir"),
]
# What the references to the renamed names are looked for in.
REFERENCE_ROOTS = ["etc", "root", "usr/local/lib/spectranox", "usr/share/lightdm", "usr/share/xfce4"]
REFERENCE_SKIP = ("etc/apt/", "etc/dpkg/", "etc/ssl/", "etc/alternatives/", "etc/spectranox/")
# Signed by the guard: renamed in a build or a patch, before the signature is made, never after.
SIGNED_ROOTS = ("usr/local/lib/spectranox",)

# What the base system's programs print in a terminal, and where those programs are. The
# links name pages of the base system's site: they become Spectranox's (guard.json).
MESSAGES = (
    ("Message from Kali developers", "Message from Spectranox"),
    ("As per Kali policy", "As per Spectranox policy"),
    ("Kali Linux: sudo apt", "Spectranox Security OS: sudo apt"),
)
MESSAGE_LINKS = (
    ("https://www.kali.org/docs/general-use/kali-apt-sources/", "docs_url"),     # kali-check-apt-sources
    ("https://bugs.kali.org/bug_report_page.php", "support_url"),                # command-not-found
)
MESSAGE_DIRS = ("usr/bin", "usr/sbin")
MESSAGE_FILES = ("usr/share/kali-menu/install-packages",       # what the menu's "(installer)" entries run
                 "usr/share/command-not-found/command-not-found")  # its bug report link
# The pictures of the base system's logo that the build replaced with Spectranox's shield
# (apply-desktop-branding.sh, step 3): an update of an icon theme writes them back, and
# the apt hook puts Spectranox's back from this copy. Wallpapers named after the base
# system, which the build removed, go again when an update brings them back.
LOGO_STEMS = ("kali-menu", "kali-panel-menu", "kali-panel-menu-symbolic", "start-here", "start-here-kali",
              "start-here-symbolic", "xfce4-whiskermenu", "org.xfce.panel.whiskermenu", "distributor-logo",
              "distributor-logo-kali", "kali-logo", "kali-logo-blue", "kali-tweaks", "kali-www")
LOGOS = "usr/lib/spectranox-os/logos"
WALLPAPER_DIRS = ("usr/share/backgrounds", "usr/share/wallpapers")
# The faint mark the GTK themes draw at the left of every header bar (make-headerbar-logo.py).
THEME_ART = "usr/lib/spectranox-os/theme-art"
# A package's own version of a file whose Spectranox copy is made from it, and the
# versions a package brings of a file Spectranox keeps as its own (local diversions).
VERSIONS = "usr/lib/spectranox-os/package-versions"
IDENTITY = ("etc/os-release", "usr/lib/os-release", "etc/issue", "etc/issue.net")
# What these rules wrote, so that later runs tell their own work from the owner's:
ADOPTED = "var/lib/spectranox-os/adopted"            # conffile -> "<md5 written here> <the package's own md5>"
EDITED = "usr/lib/spectranox-os/edited-files"         # package files changed where they lie (messages, settings)
RENAMED = "usr/lib/spectranox-os/renamed"             # old name -> Spectranox name of each renamed theme or scheme
# GSettings defaults that name a renamed scheme (Mousepad's colour scheme) get their new name here.
SCHEMAS = "usr/share/glib-2.0/schemas"
OUR_OVERRIDE = "99_spectranox-names.gschema.override"
# When the apt hook last looked: it then reads only files written since.
STAMP = "var/lib/spectranox-os/names-checked"

WEB = "usr/share/spectranox/web"
FIREFOX_DIST = "usr/share/firefox-esr/distribution"
DEFAULT_SITE = {
    "site_url": "https://spectranox.in/securityos",
    "docs_url": "https://spectranox.in/securityos/documentation",
    "support_url": "https://spectranox.in/securityos/support",
    "license_url": "https://spectranox.in/securityos/license",
    "verify_url": "https://spectranox.in/securityos/verify",
}
TOOLS = "usr/lib/spectranox-os"     # this script's helpers in the image

said = []
# Files the guard signed (etc/spectranox/integrity-manifest.json): after the image is made the
# apt hook never writes them, or the tamper check would see a change it did not sign.
PROTECTED = set()


def say(msg):
    said.append(msg)
    print(f"  [debrand] {msg}")


def p(root, rel):
    return os.path.join(root, rel)


def read_text(path):
    with open(path, encoding="utf-8", errors="surrogateescape") as fh:
        return fh.read()


def signed_paths(root):
    try:
        with open(p(root, "etc/spectranox/integrity-manifest.json"), encoding="utf-8") as fh:
            files = json.load(fh).get("files", {})
    except (OSError, ValueError, AttributeError):
        return set()
    return {os.path.normpath(os.path.join(root, f.lstrip("/"))) for f in files}


def protected(path):
    return bool(PROTECTED) and os.path.normpath(path) in PROTECTED


def write_text(path, text, mode=None, like=None):
    """Writes PATH; keeps the mode and owner of LIKE (or of PATH as it was)."""
    if protected(path):
        return
    ref = like if like and os.path.exists(like) else (path if os.path.exists(path) else None)
    st = os.stat(ref) if ref else None
    if os.path.isfile(path) and not os.path.islink(path):
        try:
            same = read_text(path) == text
        except OSError:
            same = False
        want = mode if mode is not None else (stat.S_IMODE(st.st_mode) if st else 0o644)
        if same and stat.S_IMODE(os.stat(path).st_mode) == want:
            return
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".spectranox-new"
    with open(tmp, "w", encoding="utf-8", errors="surrogateescape", newline="") as fh:
        fh.write(text)
    if mode is not None:
        os.chmod(tmp, mode)
    elif st:
        os.chmod(tmp, stat.S_IMODE(st.st_mode))
    else:
        os.chmod(tmp, 0o644)
    if st and os.geteuid() == 0:
        os.chown(tmp, st.st_uid, st.st_gid)
    os.replace(tmp, path)


def copy_if_differs(src, dst, mode=0o644):
    if protected(dst):
        return
    if os.path.isfile(dst) and not os.path.islink(dst):
        with open(src, "rb") as a, open(dst, "rb") as b:
            if a.read() == b.read():
                os.chmod(dst, mode)
                return
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    shutil.copyfile(src, dst)
    os.chmod(dst, mode)


_CONFFILES = {}


def conffiles(root):
    """The paths dpkg holds as configuration files (in any package): path -> "live", or
    "obsolete" when no installed version ships it any more (dpkg-maintscript-helper)."""
    if root not in _CONFFILES:
        found, inside = {}, False
        try:
            for line in read_text(p(root, "var/lib/dpkg/status")).splitlines():
                if line.startswith("Conffiles:"):
                    inside = True
                elif inside and line.startswith(" ") and line.split():
                    parts = line.split()
                    state = "obsolete" if "obsolete" in parts[2:] or "remove-on-upgrade" in parts[2:] else "live"
                    if found.get(parts[0]) != "live":
                        found[parts[0]] = state
                else:
                    inside = False
        except OSError:
            pass
        _CONFFILES[root] = found
    return _CONFFILES[root]


def read_records(root, rel):
    """VALUE  PATH lines -> {PATH: VALUE}."""
    out = {}
    try:
        for line in read_text(p(root, rel)).splitlines():
            value, sep, path = line.partition("  ")
            if sep and path:
                out[path] = value
    except OSError:
        pass
    return out


def write_records(root, rel, records):
    text = "".join(f"{v}  {k}\n" for k, v in sorted(records.items()))
    if text:
        write_text(p(root, rel), text, mode=0o644)
    elif os.path.exists(p(root, rel)):
        os.unlink(p(root, rel))


def note_record(root, rel, path, value):
    records = read_records(root, rel)
    if records.get(path) != value:
        records[path] = value
        write_records(root, rel, records)


def dpkg_tool(args, check=False):
    """A dpkg tool in the C locale: its output is read, and a translation would not match."""
    env = dict(os.environ, LC_ALL="C", LANG="C", LANGUAGE="")
    return subprocess.run(args, capture_output=True, text=True, env=env, check=check)


class DpkgLock:
    """dpkg's own lock (an fcntl lock on var/lib/dpkg/lock), held for a whole run: while it
    is held here, no dpkg runs. apt holds only its front-end lock while it runs its
    DPkg::Pre-Invoke and Post-Invoke hooks, and dpkg runs its own pre-invoke hook before
    it takes the lock. fcntl locks belong to the process, so it is taken once (a second
    descriptor closed would let it go)."""
    held = None          # the root it is held for

    def __init__(self, root):
        self.root = root
        self.fd = None

    def __enter__(self):
        import fcntl
        if DpkgLock.held is not None:
            raise RuntimeError("dpkg's lock is taken once a run")
        updates = p(self.root, "var/lib/dpkg/updates")
        self.fd = os.open(p(self.root, "var/lib/dpkg/lock"), os.O_RDWR | os.O_CREAT, 0o640)
        try:
            fcntl.lockf(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(self.fd)
            self.fd = None
            raise RuntimeError("dpkg is running (its lock is held): nothing was changed")
        if os.path.isdir(updates) and [f for f in os.listdir(updates) if not f.startswith(".")]:
            self.__exit__()
            raise RuntimeError("dpkg has a journal waiting in var/lib/dpkg/updates (an interrupted run): nothing was changed")
        DpkgLock.held = self.root
        return self

    def __exit__(self, *exc):
        import fcntl
        if self.fd is not None:
            fcntl.lockf(self.fd, fcntl.LOCK_UN)
            os.close(self.fd)
            self.fd = None
        DpkgLock.held = None
        return False


def diverted_by(root, path):
    """Who diverts PATH (a path in the system): "LOCAL", a package's name, or ""."""
    return dpkg_tool(["dpkg-divert", "--root", root, "--listpackage", path]).stdout.strip()


def true_name(root, path):
    """Where dpkg puts PATH's package file (the diverted name), or PATH when nothing diverts it."""
    return dpkg_tool(["dpkg-divert", "--root", root, "--truename", path]).stdout.strip() or path


def system_diversion(path, to):
    """A local diversion the system made, not the owner: these rules and package_settings.py
    put a package's version of a file Spectranox keeps into package-versions, the rules put a
    GRUB script aside for its wrapper, and the base system's menu package hides a program's
    menu entry under "*.disabled-by-kali-menu"."""
    grub = {"/etc/grub.d/" + name for name, _what, _entries in GRUB_SCRIPTS}
    return (to.startswith("/" + VERSIONS + "/") or (path in grub and to == path + ".dpkg-base")
            or to == path + ".disabled-by-kali-menu")


def owners_diversion(root, path):
    """PATH is under a local diversion the owner made (dpkg-divert --local): the file there is the
    owner's, and no rule writes it."""
    return diverted_by(root, path) == "LOCAL" and not system_diversion(path, true_name(root, path))


def diverted_names(root):
    """The names dpkg keeps diverted files under (dpkg's record of its diversions: the path, the
    name it is diverted to and who diverts it, a line each)."""
    try:
        lines = read_text(p(root, "var/lib/dpkg/diversions")).split("\n")
    except OSError:
        return set()
    return {lines[i + 1] for i in range(0, len(lines) - 2, 3) if lines[i]}


def leaves(root, path):
    """True when the rules leave the file at PATH whatever it holds: signed by the guard (after
    the image is made), its package unpacked and not yet configured (apt runs the hook after a
    failure too: the next run does it), under the owner's own diversion, or a package's version
    dpkg keeps under a diverted name (no program reads it there, and dpkg would see a change to
    it as the owner's at the next update)."""
    if protected(path) or os.path.lexists(path + ".dpkg-new"):
        return True
    sys_path = "/" + os.path.relpath(path, root).replace(os.sep, "/")
    return sys_path in diverted_names(root) or owners_diversion(root, sys_path)


def divert(root, path, to, rename):
    os.makedirs(os.path.dirname(p(root, to.lstrip("/"))), exist_ok=True)
    args = ["dpkg-divert", "--root", root, "--local", "--divert", to, "--add", path]
    if rename:
        args.insert(4, "--rename")
    dpkg_tool(args, check=True)


def md5_of(path):
    import hashlib
    with open(path, "rb") as fh:
        return hashlib.md5(fh.read()).hexdigest()       # noqa: S324 (dpkg's own conffile hash)


def accept_as_installed(root, sys_path, store_path):
    """dpkg asks about a configuration file that differs from the version it installed. A
    file the build had already changed (the console's login text) is recorded as the
    installed version once it lies aside, so that an update puts its own version there
    without asking."""
    return set_recorded_hash(root, sys_path, md5_of(store_path))


def set_recorded_hash(root, sys_path, want, only=None):
    """The md5 dpkg holds for configuration file SYS_PATH (its live lines, not an obsolete
    one of another package), set to WANT; with ONLY, only on lines that hold that md5 (two
    instances of a Multi-Arch package each have a line). Only under this run's lock."""
    if DpkgLock.held != root:
        raise RuntimeError("dpkg's database is changed only under dpkg's lock")
    return _set_recorded_hash(root, sys_path, want, only=only)


def live_line(parts):
    """A Conffiles line that is in force: neither obsolete nor to go on upgrade, with a hash."""
    return len(parts) >= 2 and parts[1] != "newconffile" and not {"obsolete", "remove-on-upgrade"} & set(parts[2:])


def _set_recorded_hash(root, sys_path, want, only=None):
    status = p(root, "var/lib/dpkg/status")
    updates = p(root, "var/lib/dpkg/updates")
    if os.path.isdir(updates) and [f for f in os.listdir(updates) if not f.startswith(".")]:
        raise RuntimeError("dpkg has a journal waiting in var/lib/dpkg/updates: its database is not changed now")
    lines = read_text(status).split("\n")
    inside, changed = False, False
    for i, line in enumerate(lines):
        if line.startswith("Conffiles:"):
            inside = True
            continue
        if inside and line.startswith(" "):
            parts = line.split()
            if parts and parts[0] == sys_path and live_line(parts) and parts[1] != want and only in (None, parts[1]):
                lines[i] = line.replace(" " + parts[1], " " + want, 1)
                changed = True
            continue
        inside = False
    if changed:
        write_text(status, "\n".join(lines))        # a temporary file, then renamed: never half written
        _CONFFILES.pop(root, None)
        _RECORDED.pop(root, None)
    return changed


_RECORDED = {}


def recorded_hash(root, sys_path):
    """The md5 dpkg holds for SYS_PATH on its live Conffiles line (read once a run)."""
    if root not in _RECORDED:
        found, inside = {}, False
        try:
            for line in read_text(p(root, "var/lib/dpkg/status")).splitlines():
                if line.startswith("Conffiles:"):
                    inside = True
                elif inside and line.startswith(" "):
                    parts = line.split()
                    if parts and live_line(parts):
                        found[parts[0]] = parts[1]
                else:
                    inside = False
        except OSError:
            pass
        _RECORDED[root] = found
    return _RECORDED[root].get(sys_path)


def adoption(root, sys_path):
    """(ours, pristine, earlier): the md5s the rules' record keeps for SYS_PATH, None where none."""
    return tuple((read_records(root, ADOPTED).get(sys_path, "").split() + [None, None, None])[:3])


def writable(root, path):
    """How write_own would write PATH now: "plain" (where it lies, noted for the package patch),
    "conffile" (a package's configuration file that holds the package's own version or the
    rules' own earlier one), or None when the rules leave it (see leaves(); a configuration
    file the owner changed or deleted, or one its package dropped)."""
    if leaves(root, path):
        return None
    sys_path = "/" + os.path.relpath(path, root).replace(os.sep, "/")
    state = conffiles(root).get(sys_path)
    if state is None or diverted_by(root, sys_path):
        # Not a configuration file; or one diverted by a package (kali-themes does this for the
        # login screen's and the desktop's settings) or by Spectranox's own rules: dpkg keeps the
        # package's version under the other name, and the file here is what the diverting side
        # puts here. It is written like any other file.
        return "plain"
    if state != "live" or not os.path.isfile(path) or os.path.islink(path):
        return None     # dropped by its package, or deleted by the owner: dpkg's and the owner's business
    ours, _pristine, earlier = adoption(root, sys_path)
    now = md5_of(path)
    if now != recorded_hash(root, sys_path) and not (ours is not None and now in (ours, earlier)):
        return None     # the owner's version
    return "conffile"


def write_own(root, path, text, like=None):
    """Writes PATH, a package's file, so that the package's updates neither ask about it
    nor keep an older version of it. A configuration file is written only over the
    package's own version or over the version these rules wrote; dpkg then records the
    new version as the one it installed. Another file is written where it lies and noted
    (the package patch leaves it to these rules after an upgrade). What the owner took over
    (writable) is left."""
    how = writable(root, path)
    if how is None:
        return False
    sys_path = "/" + os.path.relpath(path, root).replace(os.sep, "/")
    if how == "plain":
        write_text(path, text, like=like)
        if os.path.isfile(path):
            note_record(root, EDITED, sys_path, "edited")
        return True
    ours, pristine, earlier = adoption(root, sys_path)
    pkg = recorded_hash(root, sys_path)
    now = md5_of(path)
    rules_own = ours is not None and now in (ours, earlier)
    if DpkgLock.held != root:
        raise RuntimeError("a configuration file is written only under dpkg's lock")
    import hashlib
    new = hashlib.md5(text.encode("utf-8", "surrogateescape")).hexdigest()      # noqa: S324
    # The package's own md5: what dpkg holds now over the package's version, the one the
    # record keeps over the rules' earlier version (a second rewrite must not lose it).
    base = (pristine or pkg) if rules_own else pkg
    # In this order, so that an interrupted run heals at the next one: the record (with the
    # text that stands until the file is written), dpkg's md5, the file, the record again.
    note_record(root, ADOPTED, sys_path, f"{new} {base} {now}")
    _set_recorded_hash(root, sys_path, new, only=pkg)
    write_text(path, text, like=like)
    note_record(root, ADOPTED, sys_path, f"{new} {base}")
    return True


def release_adoptions(root):
    """The configuration files these rules wrote, held against what dpkg and the owner did:
      - still the rules' version: dpkg holds its md5 (finishing a run cut off before);
      - the text from before a rewrite that was cut off: dpkg gets that text's md5 back;
      - changed or deleted by the owner: dpkg gets the package's own md5 back, so that it
        treats the file as it would without these rules (the record stays: if the owner
        puts the rules' text back, it is the rules' again);
      - the package's new version (after an update): left for the rules to name again;
      - its package purged, or the file dropped by its package: the record goes.
    A file diverted since (dpkg-divert --rename moves the rules' text to the diverted name) is
    looked at where dpkg looks at it: under the diverted name."""
    adopted = read_records(root, ADOPTED)
    changed = False
    for sys_path, value in sorted(adopted.items()):
        ours, pristine, earlier = (value.split() + [None, None, None])[:3]
        state = conffiles(root).get(sys_path)
        path = p(root, true_name(root, sys_path).lstrip("/"))
        now = md5_of(path) if os.path.isfile(path) and not os.path.islink(path) else None
        rec = recorded_hash(root, sys_path)
        if state != "live" or rec is None:
            adopted.pop(sys_path)
            changed = True
            continue
        if now == ours:
            if rec != ours:
                set_recorded_hash(root, sys_path, ours, only=rec)
            if earlier:
                adopted[sys_path] = f"{ours} {pristine}"
                changed = True
            continue
        if earlier and now == earlier:
            if rec == ours:
                set_recorded_hash(root, sys_path, earlier, only=ours)
            adopted[sys_path] = f"{earlier} {pristine}"
            changed = True
            continue
        if rec == ours:
            if pristine:
                set_recorded_hash(root, sys_path, pristine, only=ours)
            continue
        if now is not None and now == rec:
            continue
        if pristine and rec == pristine:
            continue
        adopted.pop(sys_path)
        changed = True
    if changed:
        write_records(root, ADOPTED, adopted)


def keep_identity(root):
    """The files that say which system this is stay Spectranox's: base-files' versions of
    them go to package-versions (dpkg sees a configuration file that is not there as one
    the owner removed, and leaves it so without asking)."""
    owned = dpkg_tool(["dpkg-query", "--admindir", p(root, "var/lib/dpkg"), "-S"] + ["/" + r for r in IDENTITY]).stdout
    owned = {line.split(": ", 1)[1].strip() for line in owned.splitlines() if ": " in line}
    kept = 0
    for rel in IDENTITY:
        sys_path = "/" + rel
        here = p(root, rel)
        if sys_path not in owned or not os.path.exists(here) or diverted_by(root, sys_path):
            continue
        store = p(root, VERSIONS + sys_path)
        if sys_path in conffiles(root) and os.path.isfile(here) and not os.path.islink(here):
            # A configuration file: it goes aside under the package's name for it, recorded as
            # the version dpkg installed, and the system's own copy stays where it is read.
            divert(root, sys_path, "/" + VERSIONS + sys_path, rename=True)
            shutil.copy2(store, here)
            accept_as_installed(root, sys_path, store)
        else:
            divert(root, sys_path, "/" + VERSIONS + sys_path, rename=False)
        kept += 1
    say(f"files that say which system this is, kept as Spectranox's through updates: {kept} newly")


def changed_since(path, when):
    """True when WHEN is None, or PATH was written after it (a package unpack sets the
    change time to the time of the unpack, whatever modification time it gives)."""
    if when is None:
        return True
    try:
        return os.lstat(path).st_ctime >= when
    except OSError:
        return False


def is_text(path, limit=2 * 1024 * 1024):
    try:
        if os.path.islink(path) or not os.path.isfile(path) or os.path.getsize(path) > limit:
            return False
        with open(path, "rb") as fh:
            return b"\0" not in fh.read(8192)
    except OSError:
        return False


# --- desktop entries ---------------------------------------------------------------
def entry_bounds(lines):
    """The [Desktop Entry] group: index of its header and of the line after it."""
    start = next((i for i, l in enumerate(lines) if l.strip() == "[Desktop Entry]"), None)
    if start is None:
        return None, None
    end = next((i for i in range(start + 1, len(lines)) if lines[i].startswith("[")), len(lines))
    return start, end


def entry_value(lines, key):
    start, end = entry_bounds(lines)
    if start is None:
        return None
    for line in lines[start + 1:end]:
        k, sep, v = line.partition("=")
        if sep and k.strip() == key:
            return v.strip()
    return None


def shown_lines(lines):
    """(index, key, value) of the lines a user reads: Name, GenericName, Comment in any language."""
    start, end = entry_bounds(lines)
    out = []
    if start is None:
        return out
    for i in range(start + 1, end):
        k, sep, v = lines[i].partition("=")
        if not sep:
            continue
        base = k.strip().split("[", 1)[0]
        if base in SHOWN_KEYS:
            out.append((i, k.strip(), v.strip()))
    return out


def is_hidden(lines):
    return (entry_value(lines, "NoDisplay") or "").lower() == "true" or (entry_value(lines, "Hidden") or "").lower() == "true"


def set_key(lines, key, value):
    start, end = entry_bounds(lines)
    for i in range(start + 1, end):
        k, sep, _ = lines[i].partition("=")
        if sep and k.strip() == key:
            lines[i] = f"{key}={value}"
            return lines
    lines.insert(start + 1, f"{key}={value}")
    return lines


def base_entry(lines):
    """An entry of the base system's own: its name names it, or it opens one of its websites."""
    name = entry_value(lines, "Name") or ""
    return bool(BASE.search(name) or BASE_URL.search(entry_value(lines, "Exec") or "") or BASE_URL.search(entry_value(lines, "URL") or ""))


def debrand_menu(root):
    hidden = cleaned = 0
    src_dir = p(root, "usr/share/applications")
    over_dir = p(root, "usr/local/share/applications")
    for dirpath, _dirs, files in os.walk(src_dir):
        for f in sorted(files):
            if not f.endswith(".desktop"):
                continue
            src = os.path.join(dirpath, f)
            rel = os.path.relpath(src, src_dir)
            over = os.path.join(over_dir, rel)
            current = over if os.path.exists(over) else src
            try:
                lines = read_text(current).split("\n")
            except OSError:
                continue
            if entry_bounds(lines)[0] is None or is_hidden(lines):
                continue
            if base_entry(lines):
                new = set_key(list(lines), "NoDisplay", "true")
                hidden += 1
            else:
                drop = {i for i, k, v in shown_lines(lines) if BASE.search(v) and k != "Name"}
                if not drop:
                    continue
                new = [l for i, l in enumerate(lines) if i not in drop]
                cleaned += 1
            write_text(over, "\n".join(new), like=src)
    say(f"menu: {hidden} entries of the base system hidden, {cleaned} descriptions that named it shortened "
        f"(overrides in /usr/local/share/applications)")

    dirs_hidden = 0
    ddir = p(root, "usr/share/desktop-directories")
    odir = p(root, "usr/local/share/desktop-directories")
    if os.path.isdir(ddir):
        for f in sorted(os.listdir(ddir)):
            if not f.endswith(".directory"):
                continue
            over = os.path.join(odir, f)
            current = over if os.path.exists(over) else os.path.join(ddir, f)
            try:
                lines = read_text(current).split("\n")
                source = read_text(os.path.join(ddir, f)).split("\n")
            except OSError:
                continue
            if entry_bounds(lines)[0] is None or is_hidden(lines):
                continue
            fixed = folder_fixed(source, lines)
            if fixed is not None:
                write_text(over, "\n".join(fixed), like=os.path.join(ddir, f))
                dirs_hidden += 1
    say(f"menu folders that named the base system renamed: {dirs_hidden} (a folder is not hidden: what else is in it "
        "stays in the menu, and a folder left empty is not shown)")

    renamed = 0
    adir = p(root, "etc/xdg/autostart")
    if os.path.isdir(adir):
        for f in sorted(os.listdir(adir)):
            path = os.path.join(adir, f)
            if not f.endswith(".desktop") or not os.path.isfile(path):
                continue
            try:
                lines = read_text(path).split("\n")
            except OSError:
                continue
            fixed = autostart_fixed(lines)
            if fixed is not None:
                write_own(root, path, "\n".join(fixed))
                renamed += 1
    say(f"autostart entries that named the base system renamed: {renamed}")


def without_base(text):
    """TEXT without the base system's names: "Update Kali's config" reads "Update config",
    "• Kali & OffSec Links" reads "• Links"."""
    text = re.sub(r"(?<![A-Za-z0-9])(kali|offsec|backtrack)(?:'s|\u2019s)?(?![A-Za-z0-9])", "", text, flags=re.I)
    text = re.sub(r"(^|[^\w\s])\s*(?:&|and)\s+", r"\1 ", text)      # "& Links" after a removed name
    text = re.sub(r"\s+(?:&|and)\s*$", "", text)
    return re.sub(r"\s{2,}", " ", text).strip(" -:")


def folder_fixed(source, lines):
    """A menu folder's lines (LINES: as the menu reads them now; SOURCE: as its package
    made them) without the base system's name, or None if nothing is to change."""
    if entry_bounds(lines)[0] is None or is_hidden(lines):
        return None
    named = BASE.search(entry_value(source, "Name") or "") if entry_bounds(source)[0] is not None else None
    name = entry_value(lines, "Name") or ""
    drop = {i for i, k, v in shown_lines(lines) if BASE.search(v) and k != "Name"}
    new = [l for i, l in enumerate(lines) if i not in drop]
    if BASE.search(name):
        new = set_key(new, "Name", without_base(name) or "Other")
    # A folder named after the base system has its picture too ("kali-kali-offsec-links"):
    # a standard one. The other folders keep theirs ("01 - Information Gathering").
    if (named or BASE.search(name)) and BASE.search((entry_value(new, "Icon") or "").replace("-", " ")):
        new = set_key(new, "Icon", "applications-other")
    return new if new != lines else None


def autostart_fixed(lines):
    """An autostart entry's lines without the base system's name, or None if none names it.
    "Update Kali's config for genmon plugin" reads "Update config for genmon plugin"."""
    if entry_bounds(lines)[0] is None:
        return None
    changed = False
    name = entry_value(lines, "Name") or ""
    if BASE.search(name):
        clean = without_base(name)
        clean = (clean[:1].upper() + clean[1:]) if clean else "Startup task"
        lines = set_key(list(lines), "Name", clean)
        changed = True
    drop = {i for i, k, v in shown_lines(lines) if BASE.search(v) and k != "Name"}
    if drop:
        lines = [l for i, l in enumerate(lines) if i not in drop]
        changed = True
    return lines if changed else None


# --- themes and colour schemes ---------------------------------------------------------
def new_name(old):
    return old.replace("Kali", SPECTRANOX).replace("kali", SPECTRANOX.lower())


def debrand_text(text):
    """A renamed theme's own text: its names follow the new name ("Kali-Dark" becomes
    "Spectranox-Dark", "KaliDark" "SpectranoxDark", "org.kali.kalidark" "org.spectranox.spectranoxdark").
    "SiriKali" is another program's name and stays."""
    text = re.sub(r"(?<![A-Za-z0-9])KALI(?![A-Za-z0-9])", SPECTRANOX.upper(), text)
    text = re.sub(r"(?<![A-Za-z0-9])Kali(?![a-z0-9])", SPECTRANOX, text)
    return re.sub(r"(?<![A-Za-z0-9])kali(?=dark|light|purple|green|orange|pink|red|slate|teal|yellow|[^A-Za-z0-9]|$)",
                  SPECTRANOX.lower(), text)


def rename_themes(root):
    """The base system's themes and schemes under Spectranox names. Only what a package
    ships: a theme the owner put there under such a name is the owner's and stays."""
    tokens = {}          # old stem -> new stem, for the settings that name them
    count = 0
    found = []
    for rel, pattern, kind in RENAMES:
        base = p(root, rel)
        if os.path.isdir(base):
            found += [(rel, name) for name in sorted(os.listdir(base)) if re.fullmatch(pattern, name)]
    shipped = owned_paths(root, ["/" + rel + "/" + name for rel, name in found]) if found else set()
    for rel, pattern, kind in RENAMES:
        base = p(root, rel)
        for name in [n for r, n in found if r == rel]:
            if "/" + rel + "/" + name not in shipped:
                continue
            old = os.path.join(base, name)
            target_name = new_name(name)
            new = os.path.join(base, target_name)
            stem_old = re.sub(r"\.(xml|colorscheme|profile|colors|theme|conf)$", "", name)
            stem_new = re.sub(r"\.(xml|colorscheme|profile|colors|theme|conf)$", "", target_name)
            if "-" in stem_old or stem_old.lower() != "kali":
                tokens[stem_old] = stem_new
            # The inside first, under the old name, the new name last: a run cut off half way
            # leaves the old name, and the next run does it all again.
            paths = []
            if os.path.isdir(old) and not os.path.islink(old):
                for dp, _d, fs in os.walk(old):
                    for f in fs:
                        path = os.path.join(dp, f)
                        # A file inside named as its text names it ("assets/kali-headerbar-logo.png"
                        # is "assets/spectranox-headerbar-logo.png" in the theme's CSS now).
                        renamed = debrand_text(f)
                        if renamed != f and not os.path.lexists(os.path.join(dp, renamed)):
                            os.rename(path, os.path.join(dp, renamed))
                            path = os.path.join(dp, renamed)
                        paths.append(path)
            else:
                paths = [old]
            for path in paths:
                if os.path.islink(path):
                    continue
                if is_text(path):
                    text = read_text(path)
                    fixed = debrand_text(text)
                    if fixed != text:
                        write_text(path, fixed)
                art = header_art(root, os.path.basename(path))
                if art:
                    copy_if_differs(art, path)
            if os.path.lexists(new):
                # An update brought the theme back under its old name: its new files
                # become the Spectranox copy.
                if os.path.isdir(new) and not os.path.islink(new):
                    shutil.rmtree(new)
                else:
                    os.unlink(new)
            note_record(root, RENAMED, "/" + rel + "/" + target_name, "/" + rel + "/" + name)
            os.rename(old, new)
            count += 1
    say(f"themes and colour schemes renamed to Spectranox names: {count}")
    return tokens


def header_art(root, name):
    """Spectranox's header bar mark for a theme file of that name, if there is one."""
    m = re.fullmatch(r"spectranox-(headerbar-logo(?:-dark)?(?:@2)?\.png)", name)
    if m and os.path.isfile(p(root, THEME_ART + "/" + m.group(1))):
        return p(root, THEME_ART + "/" + m.group(1))
    return None


def store_theme_art(root, assets):
    src = os.path.join(assets, "theme")
    if os.path.isdir(src):
        for f in sorted(os.listdir(src)):
            if f.endswith(".png"):
                copy_if_differs(os.path.join(src, f), p(root, THEME_ART + "/" + f))


def renamed_part(part):
    for _rel, pattern, _kind in RENAMES:
        if re.fullmatch(pattern, part):
            return new_name(part)
    return part


def retarget_links(root):
    """Links inside the renamed folders that point at another renamed name (a light theme's
    assets are its dark sibling's; Qt5's colour schemes are Qt6's) point at the new name."""
    fixed = 0
    for rel, _pattern, _kind in RENAMES:
        base = p(root, rel)
        if not os.path.isdir(base):
            continue
        for dp, ds, fs in os.walk(base):
            for name in ds + fs:
                path = os.path.join(dp, name)
                if not os.path.islink(path):
                    continue
                target = os.readlink(path)
                new = "/".join(renamed_part(part) for part in target.split("/"))
                if new != target:
                    tmp = path + ".spectranox-new"
                    if os.path.lexists(tmp):
                        os.unlink(tmp)
                    os.symlink(new, tmp)
                    os.replace(tmp, path)
                    fixed += 1
    if fixed:
        say(f"links between the renamed themes and schemes pointed at their new names: {fixed}")
    return fixed


def owned_paths(root, paths):
    """Which of PATHS (system paths) a package lists (dpkg's database, not the disk). One
    query for all of them (dpkg-query reads every file list once). Anything but "no path
    found" from dpkg-query stops the caller: a database it cannot read must never make
    the themes and logos look as if no package shipped them."""
    owned = set()
    for i in range(0, len(paths), 4000):
        res = dpkg_tool(["dpkg-query", "--admindir", p(root, "var/lib/dpkg"), "-S"] + paths[i:i + 4000])
        other = [l for l in res.stderr.splitlines() if l.strip() and "no path found matching pattern" not in l]
        if res.returncode not in (0, 1) or other:
            raise RuntimeError("dpkg-query could not say which packages ship these files: " + "; ".join(other[:3]))
        for line in res.stdout.splitlines():
            if ": " in line:
                for one in line.split(": ", 1)[1].split(", "):
                    owned.add(one.strip())
    return owned


def packages_went(root, since):
    """Did dpkg remove or replace a package since SINCE? Its log, read back to SINCE (in
    time order; a log that begins after SINCE was rotated: yes)."""
    if since is None:
        return True
    try:
        with open(p(root, "var/log/dpkg.log"), encoding="utf-8", errors="replace") as fh:
            lines = fh.readlines()
    except OSError:
        return True
    oldest = None
    for line in reversed(lines):
        parts = line.split()
        if len(parts) < 3:
            continue
        try:
            when = time.mktime(time.strptime(parts[0] + " " + parts[1], "%Y-%m-%d %H:%M:%S"))
        except ValueError:
            continue
        if when < since:
            return False
        oldest = when
        if parts[2] in ("remove", "purge", "upgrade"):
            return True
    return oldest is not None and oldest >= since


def drop_orphans(root):
    """A renamed theme or scheme, or a kept logo, whose package no longer ships it (the
    package dropped it, or was removed) goes as the package's own file would have gone."""
    gone = 0
    renamed = read_records(root, RENAMED)               # new path -> old path
    if renamed:
        owned = owned_paths(root, sorted(set(renamed.values())))
        for new, old in sorted(renamed.items()):
            if old in owned:
                continue
            path = p(root, new.lstrip("/"))
            if os.path.isdir(path) and not os.path.islink(path):
                shutil.rmtree(path)
            elif os.path.lexists(path):
                os.unlink(path)
            renamed.pop(new)
            gone += 1
        write_records(root, RENAMED, renamed)
    base = p(root, LOGOS)
    stored = []
    for dp, _ds, fs in os.walk(base):
        stored += ["/" + os.path.relpath(os.path.join(dp, f), base).replace(os.sep, "/") for f in fs]
    if stored:
        owned = owned_paths(root, stored)
        for sys_path in stored:
            if sys_path not in owned:
                os.unlink(p(root, LOGOS + sys_path))
                gone += 1
    return gone


def known_tokens(root):
    """Old name -> Spectranox name for what is renamed already (a second run, the apt hook)."""
    tokens = {}
    for rel, pattern, _kind in RENAMES:
        base = p(root, rel)
        old_rx = re.compile(pattern)
        if not os.path.isdir(base):
            continue
        for name in os.listdir(base):
            old = name.replace(SPECTRANOX, "Kali").replace(SPECTRANOX.lower(), "kali")
            if old != name and old_rx.fullmatch(old):
                stem_old = re.sub(r"\.(xml|colorscheme|profile|colors|theme|conf)$", "", old)
                stem_new = re.sub(r"\.(xml|colorscheme|profile|colors|theme|conf)$", "", name)
                if "-" in stem_old or stem_old.lower() != "kali":
                    tokens[stem_old] = stem_new
    return tokens


def reference_regex(tokens):
    # Longest first, so that "Kali-Dark-xHiDPI" is not read as "Kali-Dark" and a rest.
    keys = sorted(tokens, key=len, reverse=True)
    return re.compile(r"(?<![A-Za-z0-9_-])(" + "|".join(re.escape(k) for k in keys) + r")(?![A-Za-z0-9_])")


def rewrite_references(root, tokens, signed_too=True, newer_than=None):
    if not tokens:
        return 0
    rx = reference_regex(tokens)
    changed = 0
    for top in REFERENCE_ROOTS:
        base = p(root, top)
        if not os.path.isdir(base) or (not signed_too and top in SIGNED_ROOTS):
            continue
        for dp, _d, fs in os.walk(base):
            for f in fs:
                path = os.path.join(dp, f)
                rel = os.path.relpath(path, root).replace(os.sep, "/")
                if (rel.startswith(REFERENCE_SKIP) or ".dpkg-" in f or not changed_since(path, newer_than)
                        or not is_text(path)):
                    continue
                text = read_text(path)
                fixed = rx.sub(lambda m: tokens[m.group(1)], text)
                if fixed != text and write_own(root, path, fixed):
                    changed += 1
    say(f"settings that named a renamed theme or scheme now name the Spectranox one: {changed} files")
    return changed


def drop_excludes(root):
    """An earlier form of this script told dpkg to leave the old names out; that froze the
    themes at the version of the build. Updates now come in and are renamed."""
    path = p(root, "etc/dpkg/dpkg.cfg.d/spectranox-names")
    if os.path.isfile(path) and "apply-debranding.sh" in read_text(path):
        os.unlink(path)


def forget_purged(root):
    """GRUB purged: dpkg leaves the scripts it diverted (/etc/grub.d/*.dpkg-base), and a
    later install would then stop to ask about them. They go as dpkg would take them; the
    wrapper and the diversion stay for a reinstall."""
    res = dpkg_tool(["dpkg-divert", "--root", root, "--list"])
    gone = 0
    for line in res.stdout.splitlines():
        m = re.match(r"local diversion of (\S+) to (\S+)$", line.strip())
        if not m:
            continue
        orig, to = m.group(1), m.group(2)
        if not (orig.startswith("/etc/grub.d/") and to == orig + ".dpkg-base") or orig in conffiles(root):
            continue
        for suffix in ("", ".dpkg-new", ".dpkg-old", ".dpkg-dist", ".dpkg-tmp"):
            leftover = p(root, to.lstrip("/") + suffix)
            if os.path.isfile(leftover) or os.path.islink(leftover):
                os.unlink(leftover)
                gone += 1
    return gone


# --- GSettings defaults ---------------------------------------------------------------------------
def schema_entries(root, tokens):
    """(section, key) -> value with the Spectranox names, for each default in the base
    system's GSettings overrides that names a renamed theme or scheme."""
    folder = p(root, SCHEMAS)
    entries = {}
    if not os.path.isdir(folder) or not tokens:
        return entries
    rx = reference_regex(tokens)
    final = {}
    # In byte order, as glib-compile-schemas reads them: a later file has the last word.
    for f in sorted(os.listdir(folder), key=lambda n: n.encode()):
        if not f.endswith(".gschema.override") or f == OUR_OVERRIDE:
            continue
        section = None
        try:
            lines = read_text(os.path.join(folder, f)).splitlines()
        except OSError:
            continue
        for line in lines:
            s = line.strip()
            if s.startswith("[") and s.endswith("]"):
                section = s[1:-1].strip()
            elif section and s and not s.startswith("#") and "=" in s:
                key, value = (x.strip() for x in s.split("=", 1))
                final[(section, key)] = value
    for where, value in final.items():
        new = rx.sub(lambda m: tokens[m.group(1)], value)
        if new != value:
            entries[where] = new
    return entries


def compile_schemas(root):
    test_tool = os.environ.get("SPECTRANOX_COMPILE_SCHEMAS")       # a stand-in, only for a test
    if test_tool:
        return subprocess.run([test_tool, p(root, SCHEMAS)], capture_output=True).returncode == 0
    tools = ("usr/lib/x86_64-linux-gnu/glib-2.0/glib-compile-schemas", "usr/bin/glib-compile-schemas")
    tool = next((t for t in tools if os.path.isfile(p(root, t))), None)
    if not tool:
        return False
    if root == "/":
        cmd = ["/" + tool, "/" + SCHEMAS]
    else:
        cmd = ["chroot", root, "/" + tool, "/" + SCHEMAS]
    return subprocess.run(cmd, capture_output=True, text=True).returncode == 0


def debrand_gschemas(root, tokens):
    entries = schema_entries(root, tokens)
    path = p(root, SCHEMAS + "/" + OUR_OVERRIDE)
    if not entries:
        if os.path.exists(path):
            os.unlink(path)
            compile_schemas(root)
        return 0
    text = ["# Spectranox Security OS (apply-debranding.sh): the defaults of the base system's",
            "# overrides that name a renamed theme or scheme, under the Spectranox names (this file",
            "# sorts after theirs, so it has the last word)."]
    for section in sorted({s for s, _k in entries}):
        text.append("")
        text.append(f"[{section}]")
        text += [f"{k}={v}" for (s, k), v in sorted(entries.items()) if s == section]
    text = "\n".join(text) + "\n"
    old = read_text(path) if os.path.isfile(path) else None
    if old != text:
        write_text(path, text, mode=0o644)
    compiled = p(root, SCHEMAS + "/gschemas.compiled")
    if old != text or not os.path.isfile(compiled) or os.path.getmtime(compiled) < os.path.getmtime(path):
        if compile_schemas(root):
            say(f"GSettings defaults that named a renamed scheme: {len(entries)} (compiled)")
        else:
            say(f"GSettings defaults that named a renamed scheme: {len(entries)} (NOT compiled: no glib-compile-schemas)")
    return len(entries)


# --- logos and wallpapers -----------------------------------------------------------------------
def logo_files(root):
    for top in ("usr/share/icons", "usr/share/pixmaps"):
        base = p(root, top)
        if not os.path.isdir(base):
            continue
        for dp, _ds, fs in os.walk(base):
            for f in fs:
                stem, ext = os.path.splitext(f)
                if stem in LOGO_STEMS and ext.lower() in (".png", ".svg"):
                    path = os.path.join(dp, f)
                    if os.path.isfile(path) and not os.path.islink(path):
                        yield path


def record_logos(root):
    """The build's Spectranox pictures of these names, as they are now (a build or a patch
    records them again, so that the copy follows the branding kit). Only at paths a package
    ships: those are what an update writes back."""
    n = 0
    files = list(logo_files(root))
    shipped = owned_paths(root, ["/" + os.path.relpath(f, root).replace(os.sep, "/") for f in files]) if files else set()
    for path in files:
        if "/" + os.path.relpath(path, root).replace(os.sep, "/") in shipped:
            copy_if_differs(path, p(root, LOGOS + "/" + os.path.relpath(path, root)), mode=0o644)
            n += 1
    say(f"Spectranox's logo pictures kept for after updates: {n}")


def restore_logos(root):
    n = 0
    base = p(root, LOGOS)
    for dp, _ds, fs in os.walk(base):
        for f in fs:
            copy = os.path.join(dp, f)
            target = p(root, os.path.relpath(copy, base))
            if os.path.isdir(os.path.dirname(target)):
                if os.path.islink(target):
                    os.unlink(target)
                with open(copy, "rb") as a:
                    same = os.path.isfile(target) and open(target, "rb").read() == a.read()
                if not same:
                    shutil.copyfile(copy, target)
                    os.chmod(target, 0o644)
                    n += 1
    return n


def neutral_tool_icons(root):
    """Tools of others never carry Spectranox's shield. The menu gives a tool without a picture of
    its own the base system's menu logo, which is Spectranox's shield here: that would say
    Spectranox wrote the tool. Such an entry gets the plain terminal picture. Run again after
    every update, because a package brings its entry back. Returns how many were changed."""
    base, n = p(root, "usr/share/applications"), 0
    for dp, _ds, fs in os.walk(base):
        for f in fs:
            path = os.path.join(dp, f)
            if not f.endswith(".desktop") or os.path.islink(path) or not os.path.isfile(path):
                continue
            with open(path, "rb") as fh:
                old = fh.read()
            new = re.sub(rb"(?m)^Icon=kali-menu[ \t]*(\r?)$", rb"Icon=utilities-terminal\1", old)
            if new != old:
                with open(path, "wb") as fh:
                    fh.write(new)
                n += 1
    return n


def base_wallpapers(root):
    for top in WALLPAPER_DIRS:
        base = p(root, top)
        if os.path.isdir(base):
            for f in sorted(os.listdir(base)):
                if BASE.search(f.replace("_", "-")) or f.lower().startswith("kali"):
                    yield os.path.join(base, f)


def drop_wallpapers(root):
    n = 0
    for path in base_wallpapers(root):
        if os.path.isdir(path) and not os.path.islink(path):
            shutil.rmtree(path)
        else:
            os.unlink(path)
        n += 1
    return n


# --- messages in a terminal ------------------------------------------------------------------
def message_files(root, newer_than=None):
    for rel in MESSAGE_FILES:
        path = p(root, rel)
        if os.path.isfile(path) and not os.path.islink(path) and changed_since(path, newer_than):
            yield path
    for d in MESSAGE_DIRS:
        base = p(root, d)
        if not os.path.isdir(base):
            continue
        with os.scandir(base) as entries:
            for e in entries:
                if e.is_file(follow_symlinks=False) and changed_since(e.path, newer_than):
                    yield e.path


def messages(root):
    urls = site(root)
    return list(MESSAGES) + [(old, urls[key]) for old, key in MESSAGE_LINKS]


def old_messages(path, pairs=None):
    """The base system's message phrases in a text program, or an empty list."""
    if not is_text(path):
        return []
    with open(path, "rb") as fh:
        data = fh.read()
    if b"Kali" not in data and b"kali.org" not in data:
        return []
    text = data.decode("utf-8", "surrogateescape")
    return [old for old, _new in (pairs or list(MESSAGES) + [(o, "") for o, _k in MESSAGE_LINKS]) if old in text]


# The login message's kernel line (base-files' update-motd script): "uname -snrvm" prints the
# kernel's build line, which names the base system ("... PREEMPT_DYNAMIC Kali 7.2.15-1kali1 ...").
# Spectranox's prints the version as the boot menu and the About window show it. It takes the
# place of base-files' version however that prints the kernel (an update may change it), and
# of the rules' own earlier text; an owner's own script stays (login_message_to_write).
MOTD_UNAME = "etc/update-motd.d/10-uname"
MOTD_TEXT = ("#!/bin/sh\n"
             "# Spectranox Security OS: the kernel line at login, without the base system's name.\n"
             "r=$(uname -r | sed 's/+kali[0-9]*//')\n"
             'echo "$(uname -s) $(uname -n) ${r} $(uname -m)"\n')
# Menu favourites that name entries the rules hide (Whisker menu, KDE's kicker): key and separator.
FAVOURITES = (("etc/xdg/xfce4/whiskermenu/defaults.rc", "favorites", ","),
              ("etc/xdg/kicker-extra-favoritesrc", "Prepend", ";"))


def login_message_to_write(root):
    """The login message's kernel script, when the rules would write Spectranox's line over it,
    else None. Only over base-files' own version, whatever way it prints the kernel (the md5
    dpkg holds for the version it installed), or over the rules' own earlier text (their
    record, ADOPTED: a newer MOTD_TEXT replaces it); never over an owner's edit, nor under the
    owner's own diversion. The check names the file exactly when this gives it: as a run sees
    it once the record has handed an owner's change back to dpkg (release_adoptions)."""
    path = p(root, MOTD_UNAME)
    sys_path = "/" + MOTD_UNAME
    if not os.path.isfile(path) or os.path.islink(path):
        return None
    try:
        if read_text(path) == MOTD_TEXT:
            return None
        now = md5_of(path)
    except OSError:
        return None
    if conffiles(root).get(sys_path) != "live" or leaves(root, path):
        return None     # not a package's configuration file (someone's own script), or left to the owner
    ours, pristine, earlier = adoption(root, sys_path)
    rec = recorded_hash(root, sys_path)
    if now == rec or (ours is not None and (now in (ours, earlier) or (rec == ours and now == pristine))):
        return path
    return None


def debrand_login_message(root):
    path = login_message_to_write(root)
    return 1 if path and write_own(root, path, MOTD_TEXT, like=path) else 0


def hidden_entries(root):
    """The desktop file IDs of the entries the rules hide (a file in a subfolder has the ID
    "sub-name.desktop", as the menu spec makes it). Only the overrides the rules write, plain
    files: a link there (one pointing nowhere, too) or a file that cannot be read is skipped,
    as the menu's own loop skips it."""
    over = p(root, "usr/local/share/applications")
    names = set()
    for dp, _ds, fs in os.walk(over):
        for f in fs:
            path = os.path.join(dp, f)
            if not f.endswith(".desktop") or os.path.islink(path) or not os.path.isfile(path):
                continue
            try:
                text = read_text(path)
            except OSError:
                continue
            if re.search(r"(?m)^NoDisplay\s*=\s*true\s*$", text):
                names.add(os.path.relpath(path, over).replace(os.sep, "-"))
    return names


def favourite_id(item):
    """The desktop file ID a favourite names: a bare ID, "scheme:ID" (KDE's "applications:ID"),
    or the entry's file by its path or a file:// link, whose ID is the part after
    .../applications/ with subfolders joined by "-" (the menu spec's IDs). None for anything
    else (preferred://browser, a file outside a menu folder)."""
    s = item.strip()
    if s.startswith("file:"):
        from urllib.parse import unquote, urlsplit
        s = unquote(urlsplit(s).path)
    if s.startswith("/"):
        m = re.search(r"/applications/(.+)$", s)
        return m.group(1).replace("/", "-") if m else None
    return s.split(":")[-1]


def favourites_fixed(text, key, sep, hidden):
    """TEXT without the favourites (KEY's list, items split by SEP) that name an entry in HIDDEN.
    The key may be spaced ("Prepend = ") and may carry KDE's flags or a language
    ("Prepend[$e]=", "Prepend[de][$i]=")."""
    rx = re.compile(r"^(\s*" + re.escape(key) + r"(?:\[[^\]]*\])*\s*=\s*)(.*)$")
    out = []
    for line in text.split("\n"):
        m = rx.match(line)
        if m:
            items = [i for i in m.group(2).split(sep) if i.strip()]
            kept = [i for i in items if favourite_id(i) not in hidden]
            if kept != items:
                line = m.group(1) + sep.join(kept)
        out.append(line)
    return "\n".join(out)


def favourites_to_fix(root):
    """[(path, fixed text)]: the favourites lists that name entries the rules hide, which the
    rules would write now. A link (as for the login message), a file that cannot be read and
    one the rules leave to the owner are not among them; the check names exactly these."""
    hidden = hidden_entries(root)
    found = []
    if not hidden:
        return found
    for rel, key, sep in FAVOURITES:
        path = p(root, rel)
        if not os.path.isfile(path) or os.path.islink(path):
            continue
        try:
            text = read_text(path)
        except OSError:
            continue
        fixed = favourites_fixed(text, key, sep, hidden)
        if fixed != text and writable(root, path):
            found.append((path, fixed))
    return found


def debrand_favourites(root):
    return sum(1 for path, fixed in favourites_to_fix(root) if write_own(root, path, fixed, like=path))


def debrand_messages(root, newer_than=None):
    n = 0
    pairs = messages(root)
    news = [new.encode() for _old, new in MESSAGES]
    for path in message_files(root, newer_than):
        if old_messages(path, pairs):
            text = read_text(path)
            for old, new in pairs:
                text = text.replace(old, new)
            write_own(root, path, text)
            n += 1
        elif newer_than is None and is_text(path) and any(x in open(path, "rb").read() for x in news):
            # Done by an earlier run (an image made before the record was kept): recorded all the same.
            note_record(root, EDITED, "/" + os.path.relpath(path, root).replace(os.sep, "/"), "edited")
    say(f"programs whose terminal messages named the base system: {n}")
    return n


# --- browsers ------------------------------------------------------------------------------
def site(root):
    urls = dict(DEFAULT_SITE)
    gj = p(root, "etc/spectranox/guard.json")
    try:
        with open(gj, encoding="utf-8") as fh:
            data = json.load(fh)
        for k in urls:
            if isinstance(data.get(k), str) and data[k].startswith("http"):
                urls[k] = data[k]
    except (OSError, ValueError):
        pass
    return urls


def os_version(root):
    for rel in ("etc/os-release", "usr/lib/os-release"):
        try:
            for line in read_text(p(root, rel)).splitlines():
                if line.startswith("VERSION_ID="):
                    return line.split("=", 1)[1].strip().strip('"')
        except OSError:
            continue
    return "1.0"


def browser_store(root):
    return p(root, TOOLS + "/browser")


def debrand_browsers(root, assets):
    urls = site(root)
    version = os_version(root)
    web = p(root, WEB)
    os.makedirs(web, exist_ok=True)
    page = read_text(os.path.join(assets, "web", "homepage.html"))
    for key, marker in (("docs_url", "@DOCS_URL@"), ("support_url", "@SUPPORT_URL@"),
                        ("license_url", "@LICENSE_URL@"), ("verify_url", "@VERIFY_URL@")):
        page = page.replace(marker, urls[key])
    write_text(os.path.join(web, "homepage.html"), page.replace("@VERSION@", version), mode=0o644)
    for art in ("shield.png", "wordmark.png"):
        copy_if_differs(os.path.join(assets, "activation", art), os.path.join(web, art))
    home = "file:///" + WEB + "/homepage.html"
    marks = [("Spectranox", urls["site_url"]), ("Documentation", urls["docs_url"]), ("Support", urls["support_url"]),
             ("License", urls["license_url"]), ("Verify a download", urls["verify_url"])]
    html = ("<!DOCTYPE NETSCAPE-Bookmark-file-1>\n<META HTTP-EQUIV=\"Content-Type\" CONTENT=\"text/html; charset=UTF-8\">\n"
            "<TITLE>Bookmarks</TITLE>\n<H1>Bookmarks</H1>\n<DL><p>\n"
            + "".join(f"    <DT><A HREF=\"{u}\">{t}</A>\n" for t, u in marks) + "</DL><p>\n")
    write_text(os.path.join(web, "bookmarks.html"), html, mode=0o644)

    dist = p(root, FIREFOX_DIST)
    if os.path.isdir(dist):
        policies = {"policies": {}}
        live_pol = os.path.join(dist, "policies.json")
        if os.path.isfile(live_pol):
            try:
                policies = json.loads(read_text(live_pol))
            except ValueError:
                pass
        pol = policies.setdefault("policies", {})
        pol["Homepage"] = {"URL": home, "Locked": False, "StartPage": "homepage"}
        pol["NoDefaultBookmarks"] = True
        pol["DisplayBookmarksToolbar"] = True
        ini = ["[Global]", f"id={SPECTRANOX}", f"version={version}", f"about={SPECTRANOX} Security OS", "", "[BookmarksToolbar]"]
        for n, (t, u) in enumerate(marks, start=1):
            ini += [f"item.{n}.title={t}", f"item.{n}.link={u}"]
        store = browser_store(root)
        write_text(os.path.join(store, "policies.json"), json.dumps(policies, indent=2) + "\n", mode=0o644)
        write_text(os.path.join(store, "distribution.ini"), "\n".join(ini) + "\n", mode=0o644)
        restore_browsers(root)
        say(f"Firefox: start page {home}, {len(marks)} Spectranox bookmarks (kept in /{TOOLS}/browser and "
            f"put back by the apt hook if a package update writes over them)")

    mp = p(root, "etc/chromium/master_preferences")
    if os.path.isfile(mp):
        text = read_text(mp)
        try:
            prefs = json.loads(text)
            prefs["homepage"] = home
            prefs["homepage_is_newtabpage"] = False
            prefs.setdefault("session", {})["startup_urls"] = [home]
            prefs.setdefault("distribution", {})["import_bookmarks_from_file"] = "/" + WEB + "/bookmarks.html"
            fixed = json.dumps(prefs, indent=2) + "\n"
        except ValueError:
            fixed = re.sub(r"file:///usr/share/kali-defaults/web/homepage\.html", home, text)
            fixed = fixed.replace("/usr/share/chromium/initial_bookmarks.html", "/" + WEB + "/bookmarks.html")
        write_text(os.path.join(browser_store(root), "master_preferences"), fixed, mode=0o644)
        restore_browsers(root)
        say("Chromium: the same start page and bookmarks (kept and put back the same way)")


def restore_browsers(root):
    """Spectranox's browser files where the browsers read them: the base system's desktop
    package installs its own again with every update of it (install_config_file --force)."""
    store = browser_store(root)
    for name, where in (("distribution.ini", FIREFOX_DIST), ("policies.json", FIREFOX_DIST),
                        ("master_preferences", "etc/chromium")):
        if os.path.isfile(os.path.join(store, name)) and os.path.isdir(p(root, where)):
            copy_if_differs(os.path.join(store, name), p(root, where + "/" + name))


# --- the boot menu of an installed system ---------------------------------------------------
CLEAN_VERSION = r"s/+kali-/-/; s/+kali$//"

GRUB_WRAPPER = """#!/bin/sh
# Spectranox Security OS (apply-debranding.sh): the base system's @NAME@ (moved to
# @NAME@.dpkg-base, which grub-mkconfig does not run by itself) @WHAT@. A link to the
# base system's site in its messages names Spectranox's documentation instead.
set -e
base=/etc/grub.d/@NAME@.dpkg-base
[ -f "$base" ] || exit 0
err="$(mktemp)"
trap 'rm -f "$err"' EXIT
rc=0
out="$(sh "$base" "$@" 2>"$err")" || rc=$?
sed -e 's|https\\{0,1\\}://[A-Za-z0-9.]*kali\\.org/[^ ]*|@DOCS@|g' "$err" >&2
[ "$rc" -eq 0 ] || exit "$rc"
[ -n "$out" ] || exit 0
printf '%s\\n' "$out" | @FILTER@
"""
# Which of the base system's scripts are wrapped, and how: the entries of the installed
# kernels (also with Xen) are named as Spectranox names them; os-prober's entries are
# other systems' and pass as they are.
GRUB_SCRIPTS = (
    ("10_linux", "makes the boot entries of the installed kernels; they are named as Spectranox names them", True),
    ("20_linux_xen", "makes the entries that start the kernels with Xen; they are named as Spectranox names them", True),
    ("30_os-prober", "adds the other systems on the disks; their entries pass as they are", False),
)

GRUB_CLEAN = r'''#!/usr/bin/python3
"""Spectranox Security OS (apply-debranding.sh): reads the base system's GRUB entries on
standard input and writes them as Spectranox names them: titles say "Spectranox Security
OS" and a kernel number without the base system's suffix, so do the messages, and a
kernel is booted through its Spectranox-named link in /boot when that link is there."""
import os
import re
import sys

VER = re.compile(r"(\d[0-9A-Za-z.~_-]*?)\+kali(-[0-9A-Za-z.~_-]+)?(?=[\s'\"]|$)")
# An entry's title, then its options; only the title is shown. Its id ($menuentry_id_option)
# stays as GRUB made it, so that a saved default or grub-reboot still finds it.
HEAD = re.compile(r"^(\s*(?:menuentry|submenu)\s+)(.*?)(\s+(?:--|\$menuentry_id_option).*|\s*\{\s*)$")
BOOT = os.environ.get("SPECTRANOX_BOOT", "/boot")     # another folder only for a test


def clean(m):
    return m.group(1) + (m.group(2) or "")


for line in sys.stdin.read().split("\n"):
    s = line.lstrip()
    if s.startswith(("menuentry ", "submenu ")):
        head = HEAD.match(line)
        if head:
            title = head.group(2).replace(" GNU/Linux", "").replace(", with Linux ", ", Linux ")
            line = head.group(1) + VER.sub(clean, title) + head.group(3)
    elif s.startswith("echo"):
        line = VER.sub(clean, line)
    elif s.startswith(("linux", "initrd", "module", "xen_module")):
        def link(m):
            prefix, kind, version = m.group(1), m.group(2), m.group(3)
            v = VER.match(version)
            if not v:
                return m.group(0)
            name = ("spectranox-linux-" if kind == "vmlinuz" else "spectranox-initrd-") + clean(v)
            return prefix + name if os.path.lexists(os.path.join(BOOT, name)) else m.group(0)
        line = re.sub(r"((?:/boot)?/)(vmlinuz|initrd\.img)-(\S+)", link, line)
    print(line)
'''

KERNEL_POSTINST = """#!/bin/sh
# Spectranox Security OS (apply-debranding.sh): names for the kernel and its initramfs
# without the base system's suffix, for the boot menu's entries.
set -e
version="$1"
[ -n "$version" ] || exit 0
clean="$(printf '%s' "$version" | sed '""" + CLEAN_VERSION + """')"
[ "$clean" != "$version" ] || exit 0
# Optional: on a /boot that cannot hold links (FAT) the entries keep the versioned names.
ln -sfn "vmlinuz-$version" "/boot/spectranox-linux-$clean" 2>/dev/null || true
ln -sfn "initrd.img-$version" "/boot/spectranox-initrd-$clean" 2>/dev/null || true
exit 0
"""

KERNEL_POSTRM = """#!/bin/sh
# Spectranox Security OS (apply-debranding.sh): the kernel's Spectranox names go with it,
# when it is removed: not on an upgrade or an upgrade that is undone, after which the
# kernel is still there (as initramfs-tools and zz-update-grub do).
set -e
version="$1"
[ -n "$version" ] || exit 0
if [ -n "${DEB_MAINT_PARAMS:-}" ]; then
    eval set -- "$DEB_MAINT_PARAMS"
    case "${1:-}" in remove|purge) ;; *) exit 0 ;; esac
fi
clean="$(printf '%s' "$version" | sed '""" + CLEAN_VERSION + """')"
[ "$clean" != "$version" ] || exit 0
rm -f "/boot/spectranox-linux-$clean" "/boot/spectranox-initrd-$clean"
exit 0
"""

# Only where the version ends a C string, where GRUB prints it (see debrand_iso.py).
GRUB_VERSION = re.compile(rb"(\d+\.\d+(?:\.\d+)*(?:[-~][0-9A-Za-z.~]+)?)\+kali\d+(?=\0)")
GRUB_FILES = ("usr/lib/grub/*/*.mod", "usr/lib/grub/*/*.img", "usr/lib/grub/*/*.efi",
              "boot/grub/*/*.mod", "boot/grub/*/*.img", "boot/grub/*/*.efi",
              "boot/efi/EFI/*/*.efi", "boot/efi/EFI/*/*.EFI")


def grub_names(root):
    """GRUB's version text without the base system's suffix ("2.14-5+kali1" becomes "2.14-5";
    the rest of those bytes are zero, so nothing else in the files moves), in GRUB's modules and
    images and in what grub-install copied to /boot. Signed images are left alone."""
    import glob
    n = 0
    for pattern in GRUB_FILES:
        for path in glob.glob(os.path.join(root, pattern)):
            if "-signed" in path or os.path.islink(path) or not os.path.isfile(path):
                continue
            with open(path, "rb") as fh:
                data = fh.read()
            new = GRUB_VERSION.sub(lambda m: m.group(1) + b"\0" * (len(m.group(0)) - len(m.group(1))), data)
            if new != data:
                tmp = path + ".spectranox-new"
                with open(tmp, "wb") as fh:
                    fh.write(new)
                os.chmod(tmp, os.stat(path).st_mode & 0o7777)
                os.replace(tmp, path)
                n += 1
    return n


# What the hooks could not do is noted in a file that only root can read (the owner,
# 2026-12-24: no error tells about the OS's own data; the notes carry file paths and the
# text of the fault). LOG_FIRST stands before each hook's command: it makes the file itself,
# closed, before the first line goes in (the umask holds for that one step only: the rules
# write the system's files with their own rights), and closes a file that an earlier hook
# left open to every user.
LOG = "/var/log/spectranox-names.log"
LOG_FIRST = f"(umask 077; : >>{LOG}) 2>/dev/null; chmod 600 {LOG} 2>/dev/null; "


def root_only_log(root, log=LOG):
    """The hooks' log, if it is there and open to others, is closed (0600): for a computer whose
    hooks are still the earlier ones, and for an image an earlier build wrote the file into.
    Never through a link, and never a reason to stop."""
    path = p(root, log.lstrip("/"))
    try:
        st = os.lstat(path)
        if stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode) != 0o600:
            os.chmod(path, 0o600)
            return True
    except OSError:
        pass
    return False


APT_HOOK = ('// Spectranox Security OS (apply-debranding.sh): after every package change the rules\n'
            '// that keep the base system\'s name out of sight are applied again (menu, themes,\n'
            '// browsers, GRUB\'s version text). What did not go through is noted in\n'
            '// ' + LOG + ', which only root can read.\n'
            'DPkg::Post-Invoke { "if [ -f /' + TOOLS + '/debrand_image.py ]; then ' + LOG_FIRST + '/usr/bin/python3 /' + TOOLS
            + '/debrand_image.py --after-update / >/dev/null 2>>' + LOG + ' || true; fi"; };\n')
DPKG_HOOK = ('# Spectranox Security OS (apply-debranding.sh): before dpkg looks at the configuration\n'
             '# files, one the owner changed or deleted is handed back to it (its own md5), so that\n'
             '# dpkg treats it as it would without the name rules.\n'
             'pre-invoke=if [ -f /' + TOOLS + '/debrand_image.py ]; then ' + LOG_FIRST + '/usr/bin/python3 /' + TOOLS
             + '/debrand_image.py --before-dpkg / >/dev/null 2>>' + LOG + ' || true; fi\n'
             '# After a dpkg run that no front end (apt) holds: apt runs the rules itself (its\n'
             '# DPkg::Post-Invoke), a plain "dpkg -i" or "dpkg --configure -a" gets them here.\n'
             'post-invoke=if [ -z "$DPKG_FRONTEND_LOCKED" ] && [ -f /' + TOOLS + '/debrand_image.py ]; then ' + LOG_FIRST
             + '/usr/bin/python3 /' + TOOLS + '/debrand_image.py --after-update / >/dev/null 2>>' + LOG + ' || true; fi\n')


def clean_version(v):
    return re.sub(r"\+kali$", "", v.replace("+kali-", "-"))


def debrand_boot_menu(root, theme_src):
    tools = p(root, TOOLS)
    os.makedirs(tools, exist_ok=True)
    write_text(os.path.join(tools, "grub-clean-entries"), GRUB_CLEAN, mode=0o755)
    write_text(os.path.join(tools, "debrand_image.py"), read_text(os.path.abspath(__file__)), mode=0o644)
    write_text(p(root, "etc/apt/apt.conf.d/99spectranox-names"), APT_HOOK, mode=0o644)
    write_text(p(root, "etc/dpkg/dpkg.cfg.d/spectranox-before-dpkg"), DPKG_HOOK, mode=0o644)
    root_only_log(root)
    write_text(p(root, "etc/kernel/postinst.d/zz-spectranox-names"), KERNEL_POSTINST, mode=0o755)
    write_text(p(root, "etc/kernel/postrm.d/zz-spectranox-names"), KERNEL_POSTRM, mode=0o755)
    # Links for the kernels the image has (an installation copies them with the system).
    links = 0
    boot = p(root, "boot")
    if os.path.isdir(boot):
        for f in sorted(os.listdir(boot)):
            if f.startswith("vmlinuz-") and not os.path.islink(os.path.join(boot, f)):
                version = f[len("vmlinuz-"):]
                clean = clean_version(version)
                if clean == version:
                    continue
                for kind, target in (("linux", "vmlinuz-" + version), ("initrd", "initrd.img-" + version)):
                    link = os.path.join(boot, f"spectranox-{kind}-{clean}")
                    if os.path.islink(link) and os.readlink(link) == target:
                        continue
                    if os.path.lexists(link):
                        os.unlink(link)
                    os.symlink(target, link)
                links += 1
    # The base system's scripts go aside; the wrappers take their places.
    docs = site(root)["docs_url"]
    for name, what, entries in GRUB_SCRIPTS:
        target = "/etc/grub.d/" + name
        if not diverted_by(root, target):
            divert(root, target, target + ".dpkg-base", rename=os.path.lexists(p(root, target.lstrip("/"))))
        text = (GRUB_WRAPPER.replace("@NAME@", name).replace("@WHAT@", what).replace("@DOCS@", docs)
                .replace("@FILTER@", "/usr/bin/python3 /" + TOOLS + "/grub-clean-entries" if entries else "cat"))
        write_text(p(root, target.lstrip("/")), text, mode=0o755)
    themed = False
    if theme_src and os.path.isfile(os.path.join(theme_src, "theme.txt")):
        dest = p(root, "boot/grub/themes/spectranox")
        os.makedirs(dest, exist_ok=True)
        for f in sorted(os.listdir(theme_src)):
            src = os.path.join(theme_src, f)
            if os.path.isfile(src) and f != "theme.txt":
                copy_if_differs(src, os.path.join(dest, f))
        text = read_text(os.path.join(theme_src, "theme.txt"))
        # The ISO's theme finds its picture one folder up. GRUB cannot follow "../.." (it
        # drops both parts and looks in the theme's own folder, then shows its plain menu), so
        # the installed theme keeps its picture in its own folder.
        text = self_contained_theme(root, text, theme_src, dest)
        # The ISO's heading says how the ISO was started ("(UEFI Boot)"); an installed
        # system may start either way, so its heading names the system only.
        text = re.sub(r'(text\s*=\s*"[^"]*?)\s*\((?:UEFI|BIOS|Legacy)[^)"]*\)', r'\1', text)
        # Nor does it name a version: an update of the system would leave an old number there.
        text = re.sub(r'(text\s*=\s*")Spectranox Security OS[ 0-9.]*(")', r'\1Spectranox Security OS\2', text)
        write_text(os.path.join(dest, "theme.txt"), debrand_text(text), mode=0o644)
        themed = True
    elif os.path.isfile(p(root, "boot/grub/themes/spectranox/theme.txt")):
        themed = True           # a run without the ISO's theme keeps the one the image has
        dest = p(root, "boot/grub/themes/spectranox")
        old = read_text(os.path.join(dest, "theme.txt"))
        new = self_contained_theme(root, old, dest, dest)
        if new != old:          # an image made before the picture moved into the folder
            write_text(os.path.join(dest, "theme.txt"), new, mode=0o644)
    cfg = ['# Spectranox Security OS (apply-debranding.sh): the boot menu of an installed system',
           '# is the ISO\'s themed menu (it sorts after 99-spectranox.cfg and so has the last word).',
           'GRUB_DISTRIBUTOR="Spectranox Security OS"']
    if themed:
        cfg.append('GRUB_THEME="/boot/grub/themes/spectranox/theme.txt"')
    write_text(p(root, "etc/default/grub.d/99-zz-spectranox-boot-menu.cfg"), "\n".join(cfg) + "\n", mode=0o644)
    # GRUB itself is not in a live image; an installation adds it, and the apt hook then runs.
    grub_names(root)
    say(f"boot menu of an installed system: {'themed, ' if themed else ''}entries named Spectranox, "
        f"kernel links {links}, GRUB's version text kept clean by an apt hook")


THEME_FILE_KEYS = ("desktop-image",)


def self_contained_theme(root, text, src_dir, dest):
    """TEXT of a GRUB theme with each picture it names by a path copied into DEST and named
    by its file name alone. A path is read from SRC_DIR (where the text came from); a picture
    that is not there is taken from the installed system's /boot/grub."""
    def fix(m):
        name = m.group(2)
        base = os.path.basename(name)
        if "/" in name:
            found = os.path.normpath(os.path.join(src_dir, name))
            if not os.path.isfile(found):
                found = p(root, "boot/grub/" + base)
            if os.path.isfile(found):
                copy_if_differs(found, os.path.join(dest, base), mode=0o644)
        if not os.path.isfile(os.path.join(dest, base)):
            return ""            # no picture at all: the menu keeps its theme on desktop-color
        return m.group(1) + base + m.group(3) + m.group(4)
    keys = "|".join(re.escape(k) for k in THEME_FILE_KEYS)
    return re.sub(r'((?:' + keys + r')\s*:\s*")([^"]+)(")(\n?)', fix, text)


def theme_faults(root):
    """What would make GRUB drop the installed theme and show its plain menu: a picture the
    theme names that is not in its own folder, or a path GRUB cannot follow."""
    dest = p(root, "boot/grub/themes/spectranox")
    path = os.path.join(dest, "theme.txt")
    if not os.path.isfile(path):
        return []
    found = []
    text = read_text(path)
    for m in re.finditer(r'(?:desktop-image|[a-z_]*pixmap_style)\s*[:=]\s*"([^"]+)"', text):
        name = m.group(1)
        if "/" in name:
            found.append(f"installed boot theme names {name!r}: GRUB cannot follow a path, only a file in its folder")
            continue
        pattern = name.replace("*", "c")       # a pixmap style names a set: select_*.png
        if not os.path.isfile(os.path.join(dest, pattern)):
            found.append(f"installed boot theme names {name!r}, which is not in /boot/grub/themes/spectranox")
    return found


# --- the check: what a user would still see ------------------------------------------------------
def check(root):
    found = []

    def effective(src_dir, over_dir, suffix):
        seen = {}
        for d in (src_dir, over_dir):
            if os.path.isdir(d):
                for dp, _ds, fs in os.walk(d):
                    for f in fs:
                        if f.endswith(suffix):
                            seen[os.path.relpath(os.path.join(dp, f), d)] = os.path.join(dp, f)
        return seen

    for rel, path in sorted(effective(p(root, "usr/share/applications"), p(root, "usr/local/share/applications"), ".desktop").items()):
        try:
            lines = read_text(path).split("\n")
        except OSError:
            continue
        if entry_bounds(lines)[0] is None or is_hidden(lines):
            continue
        for _i, k, v in shown_lines(lines):
            if BASE.search(v):
                found.append(f"menu entry {rel}: {k}={v}")
        if BASE_URL.search(entry_value(lines, "Exec") or ""):
            found.append(f"menu entry {rel} opens the base system's website: {entry_value(lines, 'Exec')}")
    for rel, path in sorted(effective(p(root, "usr/share/desktop-directories"), p(root, "usr/local/share/desktop-directories"), ".directory").items()):
        try:
            lines = read_text(path).split("\n")
        except OSError:
            continue        # a link pointing nowhere, as in the menu's loop
        if entry_bounds(lines)[0] is not None and not is_hidden(lines) and BASE.search(entry_value(lines, "Name") or ""):
            found.append(f"menu folder {rel}: Name={entry_value(lines, 'Name')}")
    adir = p(root, "etc/xdg/autostart")
    if os.path.isdir(adir):
        for f in sorted(os.listdir(adir)):
            path = os.path.join(adir, f)
            if f.endswith(".desktop") and os.path.isfile(path):
                lines = read_text(path).split("\n")
                for _i, k, v in shown_lines(lines):
                    if BASE.search(v):
                        found.append(f"autostart entry {f}: {k}={v}")
    for rel, pattern, _kind in RENAMES:
        base = p(root, rel)
        if os.path.isdir(base):
            for name in sorted(os.listdir(base)):
                if re.fullmatch(pattern, name):
                    found.append(f"listed by name: /{rel}/{name}")
    # Settings that still name a theme or scheme by the base system's name. Not a package's
    # version that dpkg keeps under a diverted name: no program reads it there, and the rules
    # leave it (leaves).
    aside = diverted_names(root)
    for top in ("etc/skel", "etc/xdg", "etc/lightdm", "etc/gtk-2.0", "etc/gtk-3.0"):
        base = p(root, top)
        if not os.path.isdir(base):
            continue
        for dp, _ds, fs in os.walk(base):
            for f in fs:
                path = os.path.join(dp, f)
                if is_text(path) and "/" + os.path.relpath(path, root).replace(os.sep, "/") not in aside:
                    for n, line in enumerate(read_text(path).splitlines(), 1):
                        if re.search(r"(?<![A-Za-z0-9_-])Kali(-[A-Za-z]|[A-Z][a-z])", line):
                            found.append(f"setting {os.path.relpath(path, root)}:{n}: {line.strip()[:120]}")
    for rel in (FIREFOX_DIST + "/distribution.ini", FIREFOX_DIST + "/policies.json", "etc/chromium/master_preferences"):
        path = p(root, rel)
        if os.path.isfile(path):
            for n, line in enumerate(read_text(path).splitlines(), 1):
                if BASE.search(line) or BASE_URL.search(line):
                    found.append(f"browser {rel}:{n}: {line.strip()[:120]}")
    for path in message_files(root):
        for old in old_messages(path):
            found.append(f"message in /{os.path.relpath(path, root)}: {old}")
    for rel in ("etc/os-release", "usr/lib/os-release", "etc/lsb-release", "etc/issue", "etc/issue.net", "etc/motd"):
        path = p(root, rel)
        if os.path.isfile(path):
            for n, line in enumerate(read_text(path).splitlines(), 1):
                if BASE.search(line):
                    found.append(f"identity {rel}:{n}: {line.strip()[:120]}")
    gd = p(root, "etc/default/grub.d")
    if os.path.isdir(gd):
        for f in sorted(os.listdir(gd)):
            path = os.path.join(gd, f)
            if os.path.isfile(path):
                for n, line in enumerate(read_text(path).splitlines(), 1):
                    if line.startswith("GRUB_") and BASE.search(line):
                        found.append(f"boot menu setting {f}:{n}: {line.strip()}")
    if os.path.isdir(p(root, "boot")) and any(f.startswith("vmlinuz-") and "+kali" in f for f in os.listdir(p(root, "boot"))):
        for name, _what, entries in GRUB_SCRIPTS:
            path = p(root, "etc/grub.d/" + name)
            if (not os.path.isfile(path) or "apply-debranding.sh" not in read_text(path)
                    or (entries and "grub-clean-entries" not in read_text(path))):
                found.append(f"boot menu: /etc/grub.d/{name} is not Spectranox's (the installed system's entries or "
                             "messages would name the base system)")
    for rel, _pattern, _kind in RENAMES:
        base = p(root, rel)
        if os.path.isdir(base):
            for dp, ds, fs in os.walk(base):
                for name in ds + fs:
                    path = os.path.join(dp, name)
                    if os.path.islink(path) and not os.path.exists(path) and re.search(r"(?i)kali|spectranox", os.readlink(path)):
                        found.append(f"broken link /{os.path.relpath(path, root)} -> {os.readlink(path)}")
    for new_path in sorted(read_records(root, RENAMED)):
        path = p(root, new_path.lstrip("/"))
        files = []
        if os.path.isdir(path) and not os.path.islink(path):
            for dp, _ds, fs in os.walk(path):
                files += [os.path.join(dp, f) for f in fs]
        elif os.path.isfile(path):
            files = [path]
        for f in files:
            if not os.path.islink(f) and is_text(f) and debrand_text(read_text(f)) != read_text(f):
                found.append(f"renamed {new_path}: {os.path.relpath(f, root)} still names the base system")
                break
    themes = p(root, "usr/share/themes")
    if os.path.isdir(themes):
        for t_name in sorted(os.listdir(themes)):
            if not t_name.startswith(SPECTRANOX + "-"):
                continue
            for dp, _ds, fs in os.walk(os.path.join(themes, t_name)):
                for f in fs:
                    if f.endswith(".css") and os.path.isfile(os.path.join(dp, f)):
                        css = read_text(os.path.join(dp, f))
                        for ref in sorted(set(re.findall(r'url\("([^"]*spectranox[^"]*)"\)', css))):
                            if not os.path.exists(os.path.join(dp, ref)):
                                found.append(f"theme {t_name}: {os.path.relpath(os.path.join(dp, f), themes)} names {ref}, "
                                             "which is not there")
    for path in logo_files(root):
        copy = p(root, LOGOS + "/" + os.path.relpath(path, root))
        if os.path.isfile(copy) and open(copy, "rb").read() != open(path, "rb").read():
            found.append(f"logo /{os.path.relpath(path, root)} is not Spectranox's picture")
    for path in base_wallpapers(root):
        found.append(f"wallpaper /{os.path.relpath(path, root)} is the base system's")
    for sys_path, value in sorted(read_records(root, ADOPTED).items()):
        path = p(root, true_name(root, sys_path).lstrip("/"))      # where dpkg looks at it
        if os.path.isfile(path) and md5_of(path) == value.split()[0] and recorded_hash(root, sys_path) != value.split()[0]:
            found.append(f"configuration file {sys_path}: dpkg does not hold Spectranox's version as installed "
                         "(an update would stop to ask)")
    wanted = schema_entries(root, known_tokens(root))
    if wanted:
        ours = p(root, SCHEMAS + "/" + OUR_OVERRIDE)
        have = read_text(ours) if os.path.isfile(ours) else ""
        for (section, key), value in sorted(wanted.items()):
            if f"{key}={value}" not in have:
                found.append(f"GSettings default [{section}] {key} names a renamed scheme (no Spectranox override)")
        compiled = p(root, SCHEMAS + "/gschemas.compiled")
        if have and (not os.path.isfile(compiled) or os.path.getmtime(compiled) < os.path.getmtime(ours)):
            found.append(f"GSettings: /{SCHEMAS}/gschemas.compiled is older than the Spectranox override")
    for rel in IDENTITY:
        if os.path.exists(p(root, rel)) and os.path.isfile(p(root, "var/lib/dpkg/status")) \
                and diverted_by(root, "/" + rel) != "LOCAL" and rel_owned(root, rel):
            found.append(f"identity /{rel}: an update of its package would write the base system's version over it")
    found.extend(theme_faults(root))
    if login_message_to_write(root):
        found.append(f"login message /{MOTD_UNAME} is not Spectranox's kernel line (the package's version prints the "
                     "kernel's build line, which names the base system)")
    for path, _fixed in favourites_to_fix(root):
        found.append(f"menu favourites /{os.path.relpath(path, root)} name entries the menu hides")
    return found


def rel_owned(root, rel):
    res = dpkg_tool(["dpkg-query", "--admindir", p(root, "var/lib/dpkg"), "-S", "/" + rel])
    return res.returncode == 0


def rules_version():
    """The rules this file applies: a newer file (an update of Spectranox) reads every file once."""
    import hashlib
    with open(os.path.abspath(__file__), "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def stamp_time(root):
    """When the rules of this very file were last applied, or None (then everything is read)."""
    try:
        with open(p(root, STAMP), encoding="utf-8") as fh:
            if rules_version() not in fh.read():
                return None
        return os.stat(p(root, STAMP)).st_mtime - 2      # a margin for a coarse clock
    except OSError:
        return None


def set_stamp(root, when):
    path = p(root, STAMP)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("When debrand_image.py last applied the name rules (apply-debranding.sh), and which rules:\n"
                 f"rules {rules_version()}\n")
    os.utime(path, (when, when))


def after_update(root):
    """The rules again after a package change, under dpkg's lock (taken once): if dpkg runs,
    or an interrupted dpkg run left its journal, nothing is changed. Each step on its own:
    one that fails leaves the others to run, and nothing here ever stops the package tool.
    Only files written since the last look are read, unless a theme had to be renamed again."""
    root_only_log(root)
    try:
        with DpkgLock(root):
            return _after_update(root)
    except RuntimeError as exc:
        print(f"spectranox: the name rules did not run: {exc}", file=sys.stderr)
        return 0


def before_dpkg(root):
    """dpkg's pre-invoke hook: a configuration file the owner changed or deleted since the
    last run is handed back to dpkg before dpkg looks at it (else the first update after
    the change would ask about a file the package did not change)."""
    root_only_log(root)
    try:
        with DpkgLock(root):
            release_adoptions(root)
    except Exception as exc:      # noqa: BLE001 (dpkg must never be stopped by this)
        print(f"spectranox: configuration files were not handed back: {exc}", file=sys.stderr)
    return 0


def _after_update(root):
    started = time.time()
    failed = []

    def step(name, fn, *args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except Exception as exc:      # noqa: BLE001 (an update must never fail because of this)
            failed.append(f"{name}: {exc}")
            return None

    step("signed files", lambda: PROTECTED.update(signed_paths(root)))
    since = step("stamp", stamp_time, root)
    step("configuration files the owner took over", release_adoptions, root)
    step("menu", debrand_menu, root)
    tokens = step("themes", rename_themes, root) or {}
    renamed_now = bool(tokens)
    tokens.update(step("theme names", known_tokens, root) or {})
    step("theme links", retarget_links, root)
    step("settings", rewrite_references, root, tokens, signed_too=False, newer_than=None if renamed_now else since)
    step("purged GRUB", forget_purged, root)
    step("GSettings defaults", debrand_gschemas, root, tokens)
    step("old excludes", drop_excludes, root)
    step("messages", debrand_messages, root, newer_than=since)
    step("login message", debrand_login_message, root)
    step("menu favourites", debrand_favourites, root)
    step("browsers", restore_browsers, root)
    if step("package changes", packages_went, root, since):
        step("what packages took away", drop_orphans, root)
    step("logos", restore_logos, root)
    step("tool pictures", neutral_tool_icons, root)
    step("wallpapers", drop_wallpapers, root)
    step("GRUB", grub_names, root)
    if failed:
        for line in failed:
            print(f"spectranox: a name rule was not applied again ({line})", file=sys.stderr)
    else:
        step("stamp", set_stamp, root, started)
    return 0


def main(argv):
    if len(argv) >= 2 and argv[0] == "--check":
        for line in check(argv[1].rstrip("/") or "/"):
            print(line)
        return 0
    if len(argv) >= 2 and argv[0] == "--after-update":
        return after_update(argv[1].rstrip("/") or "/")
    if len(argv) >= 2 and argv[0] == "--before-dpkg":
        return before_dpkg(argv[1].rstrip("/") or "/")
    if len(argv) < 2:
        print(__doc__)
        return 2
    root, assets = argv[0].rstrip("/") or "/", argv[1]
    theme = argv[2] if len(argv) > 2 else ""
    try:
        with DpkgLock(root):
            return build_run(root, assets, theme)
    except RuntimeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


def build_run(root, assets, theme):
    started = time.time()
    store_theme_art(root, assets)
    debrand_menu(root)
    tokens = rename_themes(root)
    tokens.update(known_tokens(root))
    retarget_links(root)
    rewrite_references(root, tokens)
    release_adoptions(root)
    forget_purged(root)
    debrand_gschemas(root, tokens)
    drop_excludes(root)
    keep_identity(root)
    debrand_messages(root)
    if debrand_login_message(root):
        say("the login message's kernel line names no other system")
    fav = debrand_favourites(root)
    if fav:
        say(f"menu favourites without the hidden entries: {fav}")
    debrand_browsers(root, assets)
    record_logos(root)
    say(f"tools of others with the plain picture in place of Spectranox's shield: {neutral_tool_icons(root)}")
    gone = drop_wallpapers(root)
    if gone:
        say(f"wallpapers named after the base system removed: {gone}")
    debrand_boot_menu(root, theme)
    left = check(root)
    if left:
        print("ERROR: the base system's name is still where a user sees it:", file=sys.stderr)
        for line in left[:40]:
            print("  " + line, file=sys.stderr)
        return 1
    set_stamp(root, started)
    print("  [debrand] nothing a user sees names the base system")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
