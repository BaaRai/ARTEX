#!/usr/bin/env python3
"""Updates of the image never stop to ask about a package's settings file, nor fail.

dpkg keeps a record of every configuration file a package installs (a "conffile": its
md5 in /var/lib/dpkg/status). When the file on the system no longer matches that record
and a new version of the package brings a new version of the file, dpkg stops and asks
"keep your version or install the package maintainer's?". An update with no one at a
terminal (apt run by a program, or with its input closed) ends at that question with
an error. The image of 2026-12-23 (run 15) had eleven such files: the build changed ten
and deleted one without telling dpkg. Each of them is settled here, in one of three ways:

  kept     The file is Spectranox's from then on. dpkg's record of it moves to a copy in
           /usr/lib/spectranox-os/package-versions (a local dpkg-divert, the same store
           /etc/os-release uses, see debrand_image.py): at first the copy holds
           Spectranox's own text, and every later update writes the package's new
           version there, without a question. The file that is read stays Spectranox's
           and no update touches it; a change the owner makes to it is the owner's, and
           no update asks about it either.
  away     The build deleted the file and it must stay out of the way: dpkg's record
           moves to package-versions in the same way (a short note stands in for the
           file there at first), so the package's version never comes back where it is
           read.
  package  The package's own text is put back, because what the build added has no
           effect, or another file of Spectranox's does the same. Only a text whose md5
           is exactly the one dpkg recorded is written; anything else is left and named.

The 15 other files that looked changed are diverted by the base system's own packages
(kali-defaults, kali-themes, kali-menu): dpkg checks the package's version under the
diverted name, the copy that is read belongs to no package, and those packages put
their copy in place only when none is there. No update asks about them.

Purging a package: dpkg leaves a diverted configuration file alone (both names), by
design. The package's version it kept in package-versions would then make a new install
of the package ask ("created by you or by a script"), so a hook that runs after every
dpkg run (apt's DPkg::Post-Invoke, and dpkg's own post-invoke for a dpkg run no front end
holds) takes that copy out once no package has a record of the file any more, and does
nothing else. Spectranox's file and the diversion stay, as the files Kali's packages put
in place of a package's stay: a new install puts the package's version under the
diversion again, without a question, and Spectranox's setting is in force at once.

Links to the system's self-signed certificate: the build takes the certificate and its
key out of the image (live-build's hook 8090, the package patch), so that no two machines
share a key, and xrdp's links to them (/etc/xrdp/cert.pem, key.pem) were left pointing at
nothing. xrdp's install script tests the link ("test -e" is false for it), makes a new
certificate and then cannot make the link, because the old one is still there: every
xrdp update failed on the image of 2026-12-23. Such links are taken out; the script then
makes the certificate for that machine and both links (and so does a unit at the
computer's start, see xrdp's certificate below).

The three desktop artwork packages are held (the owner's decision, 2026-12-23):
kali-desktop-base, kali-themes and kali-themes-common. The build deleted the base
system's pictures, and kali-desktop-base's install script names them as the system's
default pictures (update-alternatives on /usr/share/backgrounds/kali-16x9/default and
others), which fails when they are not there: every update of these packages failed. A
package on hold is not updated (dpkg --set-selections, as "apt-mark hold" does): apt keeps
the three back, updates everything else, and nothing fails. Only an installed package is
held. The hook after a dpkg run never puts a package on hold again, so an owner who lifts
a hold keeps that choice. The installer takes every hold off when it installs the system
(its "unhold" step, meant for the kernel's holds), so spectranox-hold-artwork.service
holds the three again at the first start of an installed system, once (it notes that in
/var/lib/spectranox-os and never runs again; a live start never runs it).

xrdp's key: xrdp's install script made /etc/xrdp/rsakeys.ini when the image was built,
so every computer made from the image would share that remote desktop key. It is taken
out of the image (only when xrdp is installed and the file is a plain file that no
package ships, as xrdp's install script makes it), and spectranox-xrdp-key.service makes
each computer's own key at its first start, before xrdp starts, with the commands, owner,
group and mode of xrdp's install script; it runs only while the file is missing.

xrdp's certificate: each computer gets its own self-signed certificate (the one PostgreSQL
uses too): live-config's 1090-ssl-cert makes it at a live start, and the installer's
live-installer.d/ssl-cert step runs the same script in a system it installs. With the
links above taken out, xrdp would have no links to it until its next update.
spectranox-xrdp-certificate.service runs xrdp's install script's own certificate step at a
start that finds no /etc/xrdp/cert.pem, before xrdp starts: xrdp's two links to the
computer's certificate, and the certificate itself only when none was made.

A computer's own notes: the key unit notes the computer's machine-id when it has made the
key (/var/lib/spectranox-os/xrdp-key-made-here), and so does the hold unit in its note.
--check then tells a computer's own key and note from ones an image carries: a note counts
as the computer's only when it names the root's /etc/machine-id, which an image leaves
empty.

  package_settings.py ROOT                settle all of this in the unpacked system ROOT,
                                          and install the hook and the units
  package_settings.py --check ROOT        print every configuration file an update would
                                          stop at (changed or deleted since dpkg installed
                                          it), every other thing an update would fail on,
                                          an artwork package not on hold, a shared xrdp key
                                          and a unit that is missing: one a line; nothing
                                          when all is well
  package_settings.py --after-dpkg ROOT   the hook (in the image, after a dpkg run)
  package_settings.py --hold-after-install ROOT
                                          spectranox-hold-artwork.service (the first start
                                          of an installed system)
  package_settings.py --note-key ROOT     spectranox-xrdp-key.service, once it made the key

The changes are made under dpkg's own lock (debrand_image.DpkgLock), and never while an
interrupted dpkg run's journal waits; the holds are made by dpkg itself, which takes the
lock for them, after this run has let it go. A second run changes nothing. A run cut off
at any point is finished by the next one. In the image the script runs with python3 -B,
so that it leaves no __pycache__ in /usr/lib/spectranox-os.
"""
import hashlib
import os
import re
import shutil
import stat
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import debrand_image as names     # noqa: E402  (dpkg's lock and status record, shared with the name rules)

VERSIONS = names.VERSIONS            # usr/lib/spectranox-os/package-versions

# path, how, what the build changed and why it is settled so
RULES = (
    ("/etc/default/earlyoom", "kept",
     "apply-os-optimizations.sh: earlyoom's memory limits and the programs it spares"),
    ("/etc/skel/.zshrc", "kept",
     "hook 0100: the zsh settings every new account starts with"),
    ("/etc/skel/.face", "kept",
     "apply-desktop-branding.sh: the Spectranox picture of a new account"),
    ("/etc/tor/torrc", "kept",
     "hook 0350: Tor's control port (ControlPort 9051, CookieAuthentication 1)"),
    ("/etc/zsh/zshenv", "kept",
     "hook 0100: every zsh reads Spectranox's environment (/etc/profile.d/spectranox-env.sh)"),
    ("/etc/xdg/autostart/vmware-user.desktop", "kept",
     "apply-os-optimizations.sh: the VMware agent starts only in a VMware machine"),
    ("/etc/xdg/tumbler/tumbler.rc", "kept",
     "apply-os-optimizations.sh: four heavy thumbnailers switched off"),
    ("/etc/default/grub.d/kali-themes.cfg", "away",
     "hook 0250 deletes it: GRUB reads it after Spectranox's 99-*.cfg (digits sort before letters), "
     "so it would bring back the base system's boot theme"),
    ("/etc/cryptsetup-initramfs/conf-hook", "package",
     "CRYPTSETUP=y (live-build's hook 1010, Kali's kali-hacks, the package patch): cryptsetup 2.8's "
     "hook reads no such setting and puts cryptsetup into every initramfs"),
    ("/etc/xdg/menus/applications-merged/kali-applications.menu", "package",
     "the SkillsUprise and AI Tools & Frameworks folders (apply-desktop-branding.sh, apply-hacker-terminal.sh): "
     "skillsuprise.menu and ai-tools-frameworks.menu in the same folder make them"),
    ("/etc/xdg/xdg-kali-purple/menus/applications-merged/kali-applications.menu", "package",
     "the same two folders, in the menu of a Kali Purple session (the image has no such session)"),
)

TOOLS = names.TOOLS                  # usr/lib/spectranox-os: this script in the image
# What the hook could not do is noted in LOG, which only root can read (the owner, 2026-12-24:
# no error tells about the OS's own data; the notes carry file paths and the text of the
# fault). The hook makes the file itself, closed, before the first line goes in (the umask
# holds for that one step only), and closes a file an earlier hook left open to every user.
LOG = "/var/log/spectranox-package-settings.log"
HOOK_RUN = (f"(umask 077; : >>{LOG}) 2>/dev/null; chmod 600 {LOG} 2>/dev/null; "
            f"/usr/bin/python3 -B /{TOOLS}/package_settings.py --after-dpkg / >/dev/null 2>>{LOG} || true")
APT_HOOK = ("// Spectranox Security OS (package_settings.py): after every package change, the package's\n"
            "// version of a configuration file Spectranox keeps as its own goes from\n"
            f"// /{VERSIONS} once the package is purged, so that a new\n"
            f"// install of it does not stop to ask. What did not go through is noted in {LOG},\n"
            "// which only root can read.\n"
            f'DPkg::Post-Invoke {{ "if [ -f /{TOOLS}/package_settings.py ]; then {HOOK_RUN}; fi"; }};\n')
DPKG_HOOK = ("# Spectranox Security OS (package_settings.py): the same after a dpkg run that no front\n"
             "# end holds (\"dpkg -i\", \"dpkg --purge\"); apt runs it itself (its DPkg::Post-Invoke).\n"
             f'post-invoke=if [ -z "$DPKG_FRONTEND_LOCKED" ] && [ -f /{TOOLS}/package_settings.py ]; then {HOOK_RUN}; fi\n')
# Their names sort after the name rules' own hooks (debrand_image.py: 99spectranox-names,
# spectranox-before-dpkg), so that apt and dpkg run this hook after those.
APT_HOOK_FILE = "/etc/apt/apt.conf.d/99spectranox-package-settings"
DPKG_HOOK_FILE = "/etc/dpkg/dpkg.cfg.d/spectranox-package-settings"
# The same hooks under the names an earlier version of this script gave them: taken out.
OLD_HOOK_FILES = ("/etc/apt/apt.conf.d/99spectranox-settings", "/etc/dpkg/dpkg.cfg.d/spectranox-settings")
# What dpkg makes beside a configuration file and takes out with it on a purge.
DPKG_SIBLINGS = (".dpkg-old", ".dpkg-new", ".dpkg-dist", ".dpkg-bak", ".dpkg-tmp")

PLACEHOLDER = ("# Not the package's text. Spectranox Security OS keeps the package's own version of\n"
               "# {path} here, where it is not read (package_settings.py).\n"
               "# The package's next update puts its own text here.\n")

# What apply-desktop-branding.sh (step 4) and apply-hacker-terminal.sh put into every
# *applications.menu, character for character.
MENU_SNIPPETS = (
    "\n  <Menu>\n    <Name>AI Tools &amp; Frameworks</Name>\n    <Directory>ai-tools-frameworks.directory</Directory>\n"
    "    <Include>\n      <Category>X-AIToolsFrameworks</Category>\n    </Include>\n  </Menu>\n",
    "\n  <Menu>\n    <Name>SkillsUprise</Name>\n    <Directory>skillsuprise.directory</Directory>\n"
    "    <Include>\n      <Category>X-SkillsUprise</Category>\n    </Include>\n  </Menu>\n",
)
MENU_FOLDER = re.compile(r"\n?[ \t]*<Menu>\s*<Name>(?:SkillsUprise|AI Tools &amp; Frameworks)</Name>.*?</Menu>[ \t]*\n?",
                         re.S)

# The desktop artwork packages whose updates fail (see above): held, the owner's decision.
HELD = ("kali-desktop-base", "kali-themes", "kali-themes-common")
GONE = ("not-installed", "config-files")         # dpkg's states of a package that is not there
WHY_HELD = "its install script needs pictures the build deleted, so every update of it fails"

UNITS = "/etc/systemd/system"
WANTS = UNITS + "/multi-user.target.wants"       # switched on as the image's own units are
# The remote desktop KEY unit is started WITH remote desktop (xrdp), not at every start.
# Measured on a real start with one processor (2026-12-30): at every live start a key and a
# certificate were made for a service that is switched off, 4.7 of the 18.5 seconds.
# The CERTIFICATE unit stays at every start, because the database (PostgreSQL, ssl = on) reads
# the same certificate and a machine image is shipped without one; but it only makes one
# when there is none, so a live start (live-config has just made it) costs it nothing.
XRDP_WANTS = UNITS + "/xrdp.service.wants"
HOLD_UNIT = UNITS + "/spectranox-hold-artwork.service"
HOLD_STAMP = "/var/lib/spectranox-os/artwork-held-after-install"
HOLD_UNIT_TEXT = (
    "# Spectranox Security OS (package_settings.py): the installer takes every hold off when it\n"
    "# installs the system, so the three desktop artwork packages, whose updates fail, are put\n"
    "# on hold again at the first start of an installed system. Only once: an owner who lifts\n"
    "# a hold later keeps that choice. A live start never runs this.\n"
    "[Unit]\n"
    "Description=Keep the desktop artwork packages from updating (once, after installation)\n"
    "ConditionKernelCommandLine=!boot=live\n"
    f"ConditionPathExists=!{HOLD_STAMP}\n"
    "Before=apt-daily.service apt-daily-upgrade.service unattended-upgrades.service packagekit.service\n"
    "\n"
    "[Service]\n"
    "Type=oneshot\n"
    f"ExecStart=/usr/bin/python3 -B /{TOOLS}/package_settings.py --hold-after-install /\n"
    "\n"
    "[Install]\n"
    "WantedBy=multi-user.target\n")

XRDP_KEY = "/etc/xrdp/rsakeys.ini"
KEY_UNIT = UNITS + "/spectranox-xrdp-key.service"
KEY_NOTE = "/var/lib/spectranox-os/xrdp-key-made-here"
MACHINE_ID = "/etc/machine-id"
# xrdp's install script: test -e /etc/xrdp/rsakeys.ini || (umask 027; xrdp-keygen xrdp auto;
# chown root:xrdp /etc/xrdp/rsakeys.ini), and on a first install chmod 0640 as well.
KEY_UNIT_TEXT = (
    "# Spectranox Security OS (package_settings.py): each computer makes its own key for remote\n"
    "# desktop (xrdp) at its first start, before xrdp starts. The image carries none, so that no\n"
    "# two computers share one. The same commands, owner, group and mode as xrdp's install script.\n"
    "[Unit]\n"
    "Description=Make this computer's own remote desktop key\n"
    f"ConditionPathExists=!{XRDP_KEY}\n"
    "ConditionFileIsExecutable=/usr/bin/xrdp-keygen\n"
    "Before=xrdp.service\n"
    "\n"
    "[Service]\n"
    "Type=oneshot\n"
    "UMask=0027\n"
    "ExecStart=/usr/bin/xrdp-keygen xrdp auto\n"
    f"ExecStart=/bin/chown root:xrdp {XRDP_KEY}\n"
    f"ExecStart=/bin/chmod 0640 {XRDP_KEY}\n"
    f"ExecStart=/usr/bin/python3 -B /{TOOLS}/package_settings.py --note-key /\n"
    "\n"
    "[Install]\n"
    "WantedBy=xrdp.service\n")

SNAKEOIL_CERT = "/etc/ssl/certs/ssl-cert-snakeoil.pem"        # the system's self-signed certificate
SNAKEOIL_KEY = "/etc/ssl/private/ssl-cert-snakeoil.key"
XRDP_CERT = "/etc/xrdp/cert.pem"
CERT_UNIT = UNITS + "/spectranox-xrdp-certificate.service"
# xrdp's install script: test -e /etc/xrdp/cert.pem || (make-ssl-cert generate-default-snakeoil;
# ln -s /etc/ssl/certs/ssl-cert-snakeoil.pem /etc/xrdp/cert.pem; ln -s ...snakeoil.key /etc/xrdp/key.pem).
CERT_UNIT_TEXT = (
    "# Spectranox Security OS (package_settings.py): xrdp's links to this computer's own\n"
    "# certificate for secure remote desktop connections, made at a start that finds none,\n"
    "# before xrdp starts, as xrdp's install script makes them. The image carries no\n"
    "# certificate, so that no two computers share one: live-config makes it at a live start,\n"
    "# the installer for an installed system; this makes it only when neither did (a machine\n"
    "# image is shipped without one). The database reads the same certificate.\n"
    "[Unit]\n"
    "Description=Make this computer's own remote desktop certificate\n"
    f"ConditionPathExists=!{XRDP_CERT}\n"
    "ConditionFileIsExecutable=/usr/sbin/xrdp\n"
    "ConditionFileIsExecutable=/usr/sbin/make-ssl-cert\n"
    "After=live-config.service\n"
    "Before=xrdp.service\n"
    "\n"
    "[Service]\n"
    "Type=oneshot\n"
    f"ExecStart=/bin/sh -c 'test -s {SNAKEOIL_KEY} || exec /usr/sbin/make-ssl-cert generate-default-snakeoil'\n"
    f"ExecStart=/bin/ln -sf {SNAKEOIL_CERT} {XRDP_CERT}\n"
    f"ExecStart=/bin/ln -sf {SNAKEOIL_KEY} /etc/xrdp/key.pem\n"
    "\n"
    "[Install]\n"
    "WantedBy=multi-user.target\n")

said = []


def say(msg):
    said.append(msg)
    print(f"  [settings] {msg}")


def p(root, sys_path):
    return os.path.join(root, sys_path.lstrip("/"))


def md5_bytes(data):
    return hashlib.md5(data).hexdigest()       # noqa: S324 (dpkg's own conffile hash)


def read_bytes(path):
    with open(path, "rb") as fh:
        return fh.read()


# --- what dpkg holds ----------------------------------------------------------------------
def live_conffiles(root):
    """Every configuration file dpkg holds in force: [(package, path, md5)], in the order
    of the status file. Obsolete ones, ones to go on upgrade and ones of an interrupted
    unpack ("newconffile") are left out: dpkg asks about none of them."""
    out, pkg, inside = [], None, False
    for line in names.read_text(p(root, "/var/lib/dpkg/status")).split("\n"):
        if line.startswith("Package: "):
            pkg, inside = line.split(None, 1)[1].strip(), False
        elif line.startswith("Conffiles:"):
            inside = True
        elif inside and line.startswith(" "):
            parts = line.split()
            if names.live_line(parts):
                out.append((pkg, parts[0], parts[1]))
        else:
            inside = False
    return out


DIVERSION = re.compile(r"^(local )?diversion of (.+) to (.+?)(?: by (\S+))?$")


def diversions(root):
    """{path: (diverted-to, package that diverts it or "LOCAL")}."""
    res = names.dpkg_tool(["dpkg-divert", "--root", root, "--list"])
    if res.returncode != 0:
        raise RuntimeError(f"dpkg-divert --list failed: {res.stderr.strip()}")
    out = {}
    for line in res.stdout.splitlines():
        m = DIVERSION.match(line.strip())
        if m:
            out[m.group(2)] = (m.group(3), "LOCAL" if m.group(1) else (m.group(4) or "LOCAL"))
    return out


def package_states(root, packages):
    """[(name, selection, state)] of every instance of PACKAGES that dpkg knows: the name as
    dpkg --set-selections takes it (with ":arch" for a package of two architectures), the
    selection (install, hold, deinstall, purge) and the state (installed, config-files...).
    A package dpkg does not know is left out."""
    res = names.dpkg_tool(["dpkg-query", "--admindir", p(root, "/var/lib/dpkg"), "--show",
                           "--showformat", "${binary:Package} ${db:Status-Want} ${db:Status-Status}\n", *packages])
    if res.returncode not in (0, 1):            # 1: one of them is not known, which is no fault
        raise RuntimeError(f"dpkg-query failed: {res.stderr.strip()}")
    return [tuple(line.split()) for line in res.stdout.splitlines() if len(line.split()) == 3]


def installed(states, package):
    """Whether PACKAGE is there (in STATES, from package_states)."""
    return any(name.split(":")[0] == package and state not in GONE for name, _sel, state in states)


def not_held(states):
    """The artwork packages (each instance) that are installed and not on hold."""
    return sorted(name for name, sel, state in states
                  if name.split(":")[0] in HELD and state not in GONE and sel != "hold")


def where_dpkg_looks(sys_path, pkg, diverted):
    """The file dpkg compares with its record for PKG's conffile SYS_PATH: a diversion holds
    for every package but the one that made it (a local one for every package)."""
    if sys_path in diverted:
        to, by = diverted[sys_path]
        if by == "LOCAL" or by != pkg.split(":")[0]:
            return to
    return sys_path


def content_md5(root, sys_path):
    """The md5 dpkg would find at SYS_PATH, or None when nothing is there (a link is followed
    inside ROOT, as dpkg follows it on the system)."""
    path = p(root, sys_path)
    for _ in range(16):
        if not os.path.islink(path):
            break
        target = os.readlink(path)
        path = p(root, target) if target.startswith("/") else os.path.join(os.path.dirname(path), target)
    if not os.path.isfile(path):
        return None
    return md5_bytes(read_bytes(path))


SNAKEOIL = (SNAKEOIL_CERT, SNAKEOIL_KEY)


def snakeoil_links(root):
    """Links under /etc to the self-signed certificate or key that the system does not carry
    (the target is looked for inside ROOT, never on the machine that runs this)."""
    found = []
    for dp, ds, fs in os.walk(p(root, "/etc")):
        for name in ds + fs:
            path = os.path.join(dp, name)
            if not os.path.islink(path):
                continue
            target = os.readlink(path)
            here = "/" + os.path.relpath(dp, root).replace(os.sep, "/")
            sys_target = os.path.normpath(target if target.startswith("/") else os.path.join(here, target))
            if sys_target in SNAKEOIL and not os.path.lexists(p(root, sys_target)):
                found.append((here.rstrip("/") + "/" + name, target))
    return sorted(found)


def machine_id(root):
    """The root's /etc/machine-id: empty in an image (the build clears it), the computer's
    own on a running computer."""
    try:
        text = names.read_text(p(root, MACHINE_ID)).strip()
    except (OSError, UnicodeDecodeError):
        return ""
    return "" if text in ("", "uninitialized") else text


def made_here(root, note):
    """True when NOTE is the computer's own: it names the root's machine-id."""
    mid = machine_id(root)
    try:
        text = names.read_text(p(root, note))
    except (OSError, UnicodeDecodeError):
        return False
    return bool(mid) and mid in re.findall(r"^machine-id (\S+)$", text, re.M)


def note_key(root):
    """spectranox-xrdp-key.service, once it has made the computer's key: the note that says so."""
    names.write_text(p(root, KEY_NOTE), f"this computer made its remote desktop key at its first start\n"
                     f"machine-id {machine_id(root)}\n", mode=0o644)
    return 0


def shared_key(root, states):
    """The xrdp key the image carries, when xrdp is installed: None when there is none,
    True for a plain file no package ships (xrdp's install script made it: it may go),
    False for anything else there (a link, a package's file: it is left)."""
    path = p(root, XRDP_KEY)
    if not os.path.lexists(path) or not installed(states, "xrdp"):
        return None
    if os.path.islink(path) or not os.path.isfile(path):
        return False
    res = names.dpkg_tool(["dpkg-query", "--admindir", p(root, "/var/lib/dpkg"), "--search", XRDP_KEY])
    if res.returncode not in (0, 1):
        raise RuntimeError(f"dpkg-query --search failed: {res.stderr.strip()}")
    return res.returncode == 1                  # 1: no package ships it


def unit_link(unit):
    wants = XRDP_WANTS if unit == KEY_UNIT else WANTS
    return (f"{wants}/{os.path.basename(unit)}", "../" + os.path.basename(unit))


def unit_old_link(unit):
    """A place a unit was switched on in by an earlier image and must not be any more: the key unit
    at every start (run 36 and earlier), the certificate unit only with remote desktop (run 38)."""
    if unit == KEY_UNIT:
        return f"{WANTS}/{os.path.basename(unit)}"
    if unit == CERT_UNIT:
        return f"{XRDP_WANTS}/{os.path.basename(unit)}"
    return None


def unit_in_place(root, unit, text):
    """UNIT is there as this script writes it, and switched on (its link in WANTS)."""
    path = p(root, unit)
    link, target = unit_link(unit)
    try:
        same = os.path.isfile(path) and not os.path.islink(path) and names.read_text(path) == text
    except OSError:
        same = False
    old = unit_old_link(unit)
    if old and os.path.lexists(p(root, old)):
        return False                                # still started at every start: not as written
    return same and os.path.islink(p(root, link)) and os.readlink(p(root, link)) == target


def check(root):
    """The configuration files an update would stop at, the other things an update would
    fail on, a shared remote desktop key and a missing unit: one line each."""
    diverted = diversions(root)
    states = package_states(root, HELD + ("xrdp",))
    found, seen = [], set()
    for link, target in snakeoil_links(root):
        found.append(f"{link} points to {target}, which the image does not carry: xrdp's install script stops "
                     "at such a link (it makes the certificate, then cannot make the link)")
    for pkg, sys_path, recorded in live_conffiles(root):
        looked_at = where_dpkg_looks(sys_path, pkg, diverted)
        if (looked_at, recorded) in seen:
            continue                                    # the other architecture's line
        seen.add((looked_at, recorded))
        now = content_md5(root, looked_at)
        where = sys_path if looked_at == sys_path else f"{sys_path} (dpkg holds it as {looked_at})"
        if now is None:
            found.append(f"{where} of {pkg} was deleted since dpkg installed it: "
                         "an update that brings a new version of it would stop and ask")
        elif now != recorded:
            found.append(f"{where} of {pkg} was changed since dpkg installed it: "
                         "an update that brings a new version of it would stop and ask")
    for name in not_held(states):
        found.append(f"{name} is installed and not on hold: {WHY_HELD}")
    if any(installed(states, pkg) for pkg in HELD) and not unit_in_place(root, HOLD_UNIT, HOLD_UNIT_TEXT):
        found.append(f"{HOLD_UNIT} is missing, not as package_settings.py writes it, or not switched on: "
                     "an installed system would update the artwork packages, and those updates fail")
    key = shared_key(root, states)
    if key is not None and not (key and made_here(root, KEY_NOTE)):
        found.append(f"{XRDP_KEY} is in the image: every computer made from it would share this remote desktop key"
                     + ("" if key else " (not a plain file that xrdp's install script made: left as it is)"))
    for note, what in ((HOLD_STAMP, "a computer installed from it would never put the artwork packages on hold "
                                    "again after the installer took the holds off"),
                       (KEY_NOTE, "it belongs to the computer that made its remote desktop key")):
        if os.path.lexists(p(root, note)) and not made_here(root, note):
            found.append(f"{note} is in the image: {what}")
    if installed(states, "xrdp") and not unit_in_place(root, KEY_UNIT, KEY_UNIT_TEXT):
        found.append(f"{KEY_UNIT} is missing, not as package_settings.py writes it, or not switched on: "
                     "a computer made from the image would get no remote desktop key of its own")
    if installed(states, "xrdp") and not unit_in_place(root, CERT_UNIT, CERT_UNIT_TEXT):
        found.append(f"{CERT_UNIT} is missing, not as package_settings.py writes it, or not switched on: "
                     "a computer made from the image would get no remote desktop certificate until xrdp's next update")
    return found


# --- settling the files -------------------------------------------------------------------
def copy_atomic(src, dst):
    """DST becomes a copy of SRC (content, mode, owner, times); never half written."""
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    tmp = dst + ".spectranox-new"
    shutil.copy2(src, tmp, follow_symlinks=False)
    st = os.lstat(src)
    if os.geteuid() == 0:
        os.chown(tmp, st.st_uid, st.st_gid)
    os.replace(tmp, dst)


def write_atomic(dst, data, mode=0o644):
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    tmp = dst + ".spectranox-new"
    with open(tmp, "wb") as fh:
        fh.write(data)
    os.chmod(tmp, mode)
    os.replace(tmp, dst)


def divert_locally(root, sys_path, store):
    names.dpkg_tool(["dpkg-divert", "--root", root, "--local", "--no-rename", "--divert", store, "--add", sys_path],
                    check=True)


def recorded_for(conffiles, sys_path):
    """(packages, md5s) dpkg holds for SYS_PATH."""
    pkgs = sorted({pkg for pkg, path, _ in conffiles if path == sys_path})
    md5s = sorted({md5 for _, path, md5 in conffiles if path == sys_path})
    return pkgs, md5s


def accept(root, sys_path, store):
    """dpkg's record of SYS_PATH becomes the md5 of what lies in STORE, so that dpkg sees
    the version it keeps there as the one it installed and writes the next one over it."""
    names.set_recorded_hash(root, sys_path, md5_bytes(read_bytes(p(root, store))))


def settle_kept(root, sys_path, diverted, conffiles):
    """The file is Spectranox's; dpkg's record moves to a copy in package-versions."""
    store = "/" + VERSIONS + sys_path
    pkgs, md5s = recorded_for(conffiles, sys_path)
    if not pkgs:
        return "no package ships it"
    if sys_path in diverted:
        to, by = diverted[sys_path]
        if (to, by) != (store, "LOCAL"):
            return f"diverted by {by} to {to}: left to it"
        if not os.path.isfile(p(root, store)):
            # A store that is gone (deleted by hand): what is read now stands for the
            # package's version, else dpkg would see its file deleted and ask.
            if not os.path.isfile(p(root, sys_path)):
                return "neither the file nor the package's version is there: left as it is"
            copy_atomic(p(root, sys_path), p(root, store))
        if md5s != [md5_bytes(read_bytes(p(root, store)))]:
            accept(root, sys_path, store)               # a run cut off after the diversion
            return "kept (finished a run that was cut off)"
        return "already kept"
    here = p(root, sys_path)
    if os.path.islink(here) or not os.path.isfile(here):
        return "not a plain file here: left as it is"
    if md5s == [md5_bytes(read_bytes(here))]:
        return "as the package installed it: nothing to keep"
    # In this order, so that a run cut off at any point is finished by the next: the copy
    # (the file that is read is never moved), the diversion, dpkg's record.
    copy_atomic(here, p(root, store))
    divert_locally(root, sys_path, store)
    accept(root, sys_path, store)
    return "kept"


def settle_away(root, sys_path, diverted, conffiles):
    """The build deleted the file: dpkg's record moves to package-versions."""
    store = "/" + VERSIONS + sys_path
    pkgs, md5s = recorded_for(conffiles, sys_path)
    if not pkgs:
        return "no package ships it"
    if sys_path in diverted:
        to, by = diverted[sys_path]
        if (to, by) != (store, "LOCAL"):
            return f"diverted by {by} to {to}: left to it"
        if not os.path.isfile(p(root, store)):
            write_atomic(p(root, store), PLACEHOLDER.format(path=sys_path).encode())
        if md5s != [md5_bytes(read_bytes(p(root, store)))]:
            accept(root, sys_path, store)
            return "kept away (finished a run that was cut off)"
        return "already kept away"
    if os.path.lexists(p(root, sys_path)):
        return "present: the build did not take it out, nothing to keep away"
    write_atomic(p(root, store), PLACEHOLDER.format(path=sys_path).encode())
    divert_locally(root, sys_path, store)
    accept(root, sys_path, store)
    return "kept away"


def crypt_candidates(text):
    # live-build's hook 1010 and kali-hacks append "CRYPTSETUP=y" (or turn a commented
    # "#CRYPTSETUP=" line into it, in files that had one: then nothing is known to put back).
    lines = text.split("\n")
    yield "\n".join(line for line in lines if line != "CRYPTSETUP=y")


def menu_candidates(text):
    out = text
    for snippet in MENU_SNIPPETS:
        if snippet in out:
            out = out.replace(snippet, "", 1)
    yield out
    yield MENU_FOLDER.sub("\n", text)
    yield MENU_FOLDER.sub("", text)


CANDIDATES = {
    "/etc/cryptsetup-initramfs/conf-hook": crypt_candidates,
    "/etc/xdg/menus/applications-merged/kali-applications.menu": menu_candidates,
    "/etc/xdg/xdg-kali-purple/menus/applications-merged/kali-applications.menu": menu_candidates,
}


def settle_package(root, sys_path, diverted, conffiles):
    """The package's own text is put back, when the build's change is known exactly."""
    pkgs, md5s = recorded_for(conffiles, sys_path)
    if not pkgs:
        return "no package ships it"
    if sys_path in diverted:
        return f"diverted by {diverted[sys_path][1]}: left to it"
    here = p(root, sys_path)
    if os.path.islink(here) or not os.path.isfile(here):
        return "not a plain file here: left as it is"
    data = read_bytes(here)
    if [md5_bytes(data)] == md5s:
        return "as the package installed it"
    text = data.decode("utf-8", "surrogateescape")
    for candidate in CANDIDATES[sys_path](text):
        raw = candidate.encode("utf-8", "surrogateescape")
        if [md5_bytes(raw)] == md5s:
            st = os.stat(here)
            write_atomic(here, raw, mode=stat.S_IMODE(st.st_mode))
            if os.geteuid() == 0:
                os.chown(here, st.st_uid, st.st_gid)
            return "put back as the package has it"
    return "changed in a way these rules do not know: left as it is (the check names it)"


SETTLE = {"kept": settle_kept, "away": settle_away, "package": settle_package}


def install_unit(root, unit, text):
    """UNIT written and switched on, as the image's own units are (a link in WANTS).
    Returns what was done."""
    was = unit_in_place(root, unit, text)
    names.write_text(p(root, unit), text, mode=0o644)
    link, target = unit_link(unit)
    path = p(root, link)
    if not (os.path.islink(path) and os.readlink(path) == target):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        if os.path.lexists(path):
            os.unlink(path)
        os.symlink(target, path)
    old = unit_old_link(unit)
    if old and os.path.lexists(p(root, old)):
        os.unlink(p(root, old))
    return "already in place" if was else "installed and switched on"


def root_only_log(root):
    """The hook's log, if it is there and open to others, is closed (0600): for a computer whose
    hooks are still the earlier ones, and for an image an earlier build wrote the file into.
    Never through a link, and never a reason to stop."""
    path = p(root, LOG)
    try:
        st = os.lstat(path)
        if stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode) != 0o600:
            os.chmod(path, 0o600)
            return True
    except OSError:
        pass
    return False


def install_hook(root):
    """This script in the image, and the apt and dpkg hooks that run it after a dpkg run."""
    root_only_log(root)
    names.write_text(p(root, f"/{TOOLS}/package_settings.py"), names.read_text(os.path.abspath(__file__)), mode=0o644)
    names.write_text(p(root, APT_HOOK_FILE), APT_HOOK, mode=0o644)
    names.write_text(p(root, DPKG_HOOK_FILE), DPKG_HOOK, mode=0o644)
    for old in OLD_HOOK_FILES:
        path = p(root, old)
        if os.path.isfile(path) and "package_settings.py" in names.read_text(path):
            os.unlink(path)


def hold_artwork(root):
    """The artwork packages that are installed and not on hold yet are put on hold by dpkg
    (dpkg --set-selections, as "apt-mark hold" does); dpkg takes its own lock for it, so
    this runs outside this run's lock. Returns the packages it held."""
    todo = not_held(package_states(root, HELD))
    if todo:
        res = subprocess.run(["dpkg", "--root", root, "--set-selections"], input="".join(f"{n} hold\n" for n in todo),
                             capture_output=True, text=True, env=dict(os.environ, LC_ALL="C", LANG="C", LANGUAGE=""))
        left = not_held(package_states(root, HELD))
        if res.returncode != 0 or left:
            raise RuntimeError(f"dpkg did not put {' '.join(left or todo)} on hold: {res.stderr.strip()}")
    return todo


def settle(root):
    """Every rule, under dpkg's lock, then the holds. Returns {path or package: what was done}."""
    done = {}
    with names.DpkgLock(root):
        diverted = diversions(root)
        conffiles = live_conffiles(root)
        for sys_path, how, _why in RULES:
            done[sys_path] = SETTLE[how](root, sys_path, diverted, conffiles)
            if done[sys_path].startswith(("kept", "put back")):
                diverted = diversions(root)
                conffiles = live_conffiles(root)
        for link, target in snakeoil_links(root):
            os.unlink(p(root, link))
            done[link] = (f"link to {target} taken out (the image carries no such certificate; the computer's "
                          "start makes it and xrdp's links, and so does xrdp's install script)")
        states = package_states(root, HELD + ("xrdp",))
        key = shared_key(root, states)
        if key:
            os.unlink(p(root, XRDP_KEY))
            done[XRDP_KEY] = ("taken out (xrdp's install script made it when the image was built, so every computer "
                              "made from the image would share it; each one makes its own at its first start)")
        elif key is False:
            done[XRDP_KEY] = "not a plain file that xrdp's install script made: left as it is (the check names it)"
        if installed(states, "xrdp"):
            done[KEY_UNIT] = (install_unit(root, KEY_UNIT, KEY_UNIT_TEXT)
                              + " (makes each computer's own remote desktop key at its first start, before xrdp)")
            done[CERT_UNIT] = (install_unit(root, CERT_UNIT, CERT_UNIT_TEXT)
                               + " (makes xrdp's certificate links, and the computer's own certificate when it has "
                               "none, at a start that finds no /etc/xrdp/cert.pem, before xrdp and PostgreSQL)")
        if any(installed(states, pkg) for pkg in HELD):
            done[HOLD_UNIT] = (install_unit(root, HOLD_UNIT, HOLD_UNIT_TEXT)
                               + " (holds the artwork packages again once at the first start of an installed system: "
                               "the installer takes every hold off)")
        for note in (HOLD_STAMP, KEY_NOTE):
            if os.path.lexists(p(root, note)):
                os.unlink(p(root, note))             # a computer's note, not the image's
                done[note] = "taken out (it belongs to a computer, not to an image)"
        install_hook(root)
    # dpkg changes a selection under its own lock: after this run has let it go.
    states = package_states(root, HELD)
    newly = hold_artwork(root)
    for pkg in HELD:
        mine = [name for name, _sel, state in states if name.split(":")[0] == pkg and state not in GONE]
        if not mine:
            done[pkg] = "not installed: nothing to hold"
        elif set(mine) & set(newly):
            done[pkg] = f"put on hold ({WHY_HELD}; apt keeps it back and updates the rest)"
        else:
            done[pkg] = "already on hold"
    return done


def recorded_paths(root):
    """Every path dpkg has a configuration file record of, in any state (in force, obsolete,
    to go on upgrade, of an interrupted unpack)."""
    paths, inside = set(), False
    for line in names.read_text(p(root, "/var/lib/dpkg/status")).split("\n"):
        if line.startswith("Conffiles:"):
            inside = True
        elif inside and line.startswith(" "):
            parts = line.split()
            if parts:
                paths.add(parts[0])
        else:
            inside = False
    return paths


def after_dpkg(root):
    """The hook, after a dpkg run: the package's version of a file kept here, which dpkg left
    in package-versions when it purged the package, goes once no package has a record of the
    file. Nothing else is changed (no package is put on hold again: a hold the owner lifts
    stays lifted); nothing here ever stops the package tool."""
    root_only_log(root)
    try:
        with names.DpkgLock(root):
            recorded = recorded_paths(root)
            diverted = diversions(root)
            for sys_path, how, _why in RULES:
                store = "/" + VERSIONS + sys_path
                if how == "package" or sys_path in recorded or diverted.get(sys_path) != (store, "LOCAL"):
                    continue
                for leftover in (store,) + tuple(store + ext for ext in DPKG_SIBLINGS):
                    path = p(root, leftover)
                    if os.path.lexists(path) and not os.path.isdir(path):
                        os.unlink(path)
    except Exception as exc:      # noqa: BLE001 (an update must never fail because of this)
        print(f"spectranox: package settings after dpkg: {exc}", file=sys.stderr)
    return 0


# The guard, for its detail log: the copy of the source tree when this script runs from there
# (the tests; that copy never writes the real log of the machine), then the installed one.
GUARD_FILES = (os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "llm", "spectranox_guard.py"),
               "/usr/local/lib/spectranox/spectranox_guard.py")
HOLD_FAILED_LINE = ("The desktop artwork packages could not be kept from updating. "
                    "This is tried again at the next start of the computer.")
HOLD_DONE_LINE = "The desktop artwork packages are now kept from updating."


def _detail(code, detail):
    """One line for root's own log (the guard's detail_log, part "packages"): what a tool said,
    the names of packages, paths. Never raises and prints nothing; without the guard the line
    is dropped. True when the line was stored."""
    try:
        import importlib.util
        guard = sys.modules.get("spectranox_guard")
        if guard is None:
            path = next((f for f in GUARD_FILES if os.path.isfile(f)), None)
            if path is None:
                return False
            spec = importlib.util.spec_from_file_location("spectranox_guard", path)
            guard = importlib.util.module_from_spec(spec)
            sys.modules["spectranox_guard"] = guard
            try:
                spec.loader.exec_module(guard)
            except BaseException:
                sys.modules.pop("spectranox_guard", None)
                raise
        return bool(guard.detail_log("packages", code, detail))
    except Exception:      # noqa: BLE001 (keeping a detail must never stop the work)
        return False


def hold_after_install(root):
    """spectranox-hold-artwork.service, at the first start of an installed system: the
    installer took every hold off, so the artwork packages are put on hold again, once (the
    note in HOLD_STAMP keeps this from ever running again). Returns the exit status.

    What this prints goes to the system journal, which the desktop user can read: fixed plain
    lines only (docs/ERROR-MESSAGES.md). What dpkg said, its paths and the names of the
    packages go to root's own log."""
    if os.path.lexists(p(root, HOLD_STAMP)):
        print("  [settings] the artwork packages were put on hold after the installation already: nothing to do")
        return 0
    try:
        held = hold_artwork(root)
    except (RuntimeError, OSError) as exc:
        _detail("hold_failed", f"putting the artwork packages on hold after the installation: {type(exc).__name__}: {exc}")
        print(HOLD_FAILED_LINE, file=sys.stderr)
        return 1
    names.write_text(p(root, HOLD_STAMP), "the desktop artwork packages were put on hold after the installation: "
                     + (" ".join(held) or "none was installed and not on hold") + f"\nmachine-id {machine_id(root)}\n",
                     mode=0o644)
    _detail("held", "put on hold after the installation: " + (" ".join(held) or "nothing (none was installed and not on hold)"))
    print(HOLD_DONE_LINE)
    return 0


def main(argv):
    if len(argv) == 2 and argv[0] == "--check":
        for line in check(argv[1].rstrip("/") or "/"):
            print(line)
        return 0
    if len(argv) == 2 and argv[0] == "--after-dpkg":
        return after_dpkg(argv[1].rstrip("/") or "/")
    if len(argv) == 2 and argv[0] == "--hold-after-install":
        return hold_after_install(argv[1].rstrip("/") or "/")
    if len(argv) == 2 and argv[0] == "--note-key":
        return note_key(argv[1].rstrip("/") or "/")
    if len(argv) != 1 or argv[0].startswith("-"):
        print(__doc__)
        return 2
    root = argv[0].rstrip("/") or "/"
    try:
        done = settle(root)
    except (RuntimeError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    why = {path: reason for path, _how, reason in RULES}
    for sys_path, what in done.items():
        say(f"{sys_path}: {what}" + (f" ({why[sys_path]})" if sys_path in why else ""))
    left = check(root)
    if left:
        print("ERROR: an update would still stop or fail on these:", file=sys.stderr)
        for line in left[:40]:
            print("  " + line, file=sys.stderr)
        return 1
    print("  [settings] nothing is left that would stop an update to ask or make it fail, "
          "and no two computers share a remote desktop key")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
