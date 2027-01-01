#!/usr/bin/env python3
"""The ISO's own files that a user sees, without the base system's name (the owner,
2026-12-23: "everything users see"; the system inside is handled by debrand_image.py).

  - the boot menus' kernel lines name /live/vmlinuz and /live/initrd.img, and the
    versioned copies whose names carry the base system's suffix are left out;
  - GRUB's version text in the EFI boot loader, in its copy inside efi.img and in the
    GRUB modules drops the base system's suffix ("2.14-5+kali1" shows as "2.14-5": the
    rest of those bytes become zero, so nothing in the files moves);
  - the graphical installer shows Spectranox's banner;
  - no installer fills in the account (the owner, 2026-12-23): the answer file inside both
    installer start files (/preseed.cfg in install/initrd.gz and install/gtk/initrd.gz) gives no
    full name, user name or password, so the installer asks for them; root stays locked (the
    base system's "passwd/root-login boolean false" stays), and a user name the copied system
    already uses for a service account or group is refused (finish-install.d/05spectranox-...);
  - the installer names its steps in plain words: where it would show a step's file name
    ("Running kali-finish-install..." while it finishes the installation), Spectranox's texts
    stand in (var/lib/dpkg/info/spectranox-installer.templates, loaded when it starts). The
    same file gives the line it shows while it loads its components ("Retrieving <package>",
    "Configuring <package>": many of those packages carry the base system's name) one plain
    text without a name;
  - the computer's name is the one the build chose, whatever the network says: next to the
    answer to netcfg/get_hostname the answer file gets "d-i netcfg/hostname string <name>".
    Without it a name handed out by the network replaces the answer, and after one the
    installer cannot use, its network program falls back to a name built into it: the base
    system's;
  - the installer's texts name Spectranox where they named the system the base is built from
    (the owner, 2026-12-24: "Debian installer main menu", "Insert Debian installation media"
    and the like, in every language): in the start files and in every package the installer
    loads from the medium (pool-udeb), whose new size and checksums go into the medium's
    package index and its Release file (see rewrite_templates and rename_medium_packages);
  - the medium's label (.disk/info), which the installer names, is Spectranox's.

  debrand_iso.py SRC OUT ASSETS VERSION       patched copies under OUT (same relative
                                              paths); OUT/.remove lists what to leave out
  debrand_iso.py --fix-lists OUT LIST...      the ISO's checksum lists, true again for
                                              what OUT changes and removes
  debrand_iso.py --check TREE [ISO]           what a user would still see; nothing if none.
                                              For the installer also what it loads from the
                                              medium (pool-udeb): a step, a text or a main-menu
                                              item that names the base system, a text in any
                                              language that names the system the base is built
                                              from (with the template's name), a package that
                                              is not what the package index says. With ISO, also
                                              the partition a USB stick boots from (MBR
                                              partition 2): it must be TREE's efi.img

SRC and TREE are the ISO's files (a read-only mount is fine).
"""
import datetime
import glob
import gzip
import hashlib
import io
import lzma
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unicodedata

# Only where the version ends a C string, which is where GRUB prints it (the console's
# header, the module list): its SBAT rows (",") and the User-Agent of http.mod, which is
# copied with a fixed length ("\r\n"), are not shown text and stay as they are.
GRUB_VERSION = re.compile(rb"(\d+\.\d+(?:\.\d+)*(?:[-~][0-9A-Za-z.~]+)?)\+kali\d+(?=\0)")
VERSIONED = re.compile(r"/live/(vmlinuz|initrd\.img)-(\S*kali\S*)")
BASE = re.compile(r"(?<![A-Za-z0-9])(kali|offsec|backtrack)(?![A-Za-z0-9])", re.I)
BANNERS = ("logo_installer.png", "logo_installer_dark.png", "logo_debian.png", "logo_debian_dark.png", "logo_debian_purple.png")
MARKER = "usr/share/graphics/spectranox-installer-banner"
INSTALLER_INITRDS = ("install/initrd.gz", "install/gtk/initrd.gz", "install.amd/initrd.gz", "install.amd/gtk/initrd.gz")
GTK_INITRDS = tuple(r for r in INSTALLER_INITRDS if "/gtk/" in r)
# The account answers the build once gave every installation (one name, one password for all),
# under any owner: the installer takes the answer whatever the line's first word is.
ACCOUNT = ("passwd/user-fullname", "passwd/username", "passwd/user-password", "passwd/user-password-again",
           "passwd/user-password-crypted")
OLD_HEADER = "# Spectranox OS default credentials & hostname"
NEW_HEADER = "# Spectranox OS hostname (the installer asks for the account's name and password)"
NAME_CHECK_SRC = "installer/finish-install-free-user-name.sh"
NAME_CHECK = "usr/lib/finish-install.d/05spectranox-free-user-name"
# The texts the installer shows for its steps (it loads every templates file in /var/lib/dpkg/info
# when it starts): without one it shows "Running <the step's file name>...".
TEXTS_SRC = "installer/spectranox-installer.templates"
TEXTS = "var/lib/dpkg/info/spectranox-installer.templates"
# Says before the disk is touched that the largest disk is too small (see the file itself);
# the installer runs it through DISK_CHECK_ANSWER in its answer file.
DISK_CHECK_SRC = "installer/disk-size-check.sh"
DISK_CHECK = "usr/lib/spectranox/disk-size-check"
DISK_CHECK_ASKED = "partman/early_command"
# Where the installer's steps lie, and the texts it looks for before that fallback, by the step's
# file name without its leading number (finish-install, live-installer, base-installer).
STEP_TEXTS = (("usr/lib/finish-install.d", ("finish-install/progress/",)),
              ("usr/lib/live-installer.d", ("live-installer/progress/",)),
              ("usr/lib/base-installer.d", ("base-installer/progress/",)),
              ("usr/lib/post-base-installer.d", ("base-installer/progress/", "finish-install/progress/")))
# The line the installer shows for each component it loads from the medium: its own texts end
# in the package's name, and Spectranox's texts (TEXTS_SRC), read after them, have none.
LOADING = ("anna/progress_step_retr", "anna/progress_step_conf")
# The computer's name. The build answers the question (HOSTNAME_ASKED); the installer's network
# program takes that answer only until the network hands out a name, and after a name it
# cannot use it puts the base system's name there (the word is built into the program).
# HOSTNAME_FORCED is the installer's own way to fix the name: it then ignores the network's.
HOSTNAME_ASKED = "netcfg/get_hostname"
HOSTNAME_FORCED = "netcfg/hostname"
SPACE = " \t\n\v\f\r"         # [[:space:]], as the installer's own tools read a line


def read_answers(text):
    """The answer file as the installer's own debconf-set-selections reads it (tried with the
    run 15 installer's programs): ([(physical line numbers, owner, question, type, value)], the
    number of the first line it cannot read, or None). A line that starts with "#" and a blank
    line are dropped before anything else (an indented "#d-i ..." line is an answer, its owner
    "#d-i"); a line that ends in a backslash goes on in the next one; CRs and leading blanks
    are dropped; the value is what follows the type, without the blanks at its end. At a line
    without an owner, a question and a type it stops with an error and takes nothing after it
    (the list still holds what can be read there: those lines are taken out of the file too)."""
    found, bad, joined, numbers = [], None, "", []
    for n, raw in enumerate(text.split("\n")):
        if raw.startswith("#") or not raw.strip(SPACE):
            continue
        line = raw.replace("\r", "").lstrip(SPACE)
        numbers.append(n)
        if line.endswith("\\"):
            joined = (joined + " " if joined else "") + line[:-1].rstrip(SPACE)
            continue
        if joined:
            line, joined = joined + " " + line, ""
        fields, rest = [], line
        for _ in range(2):                   # the owner and the question: each needs a blank after it
            word = re.match(r"[^" + SPACE + r"]*", rest).group(0)
            if len(word) == len(rest):
                break
            fields.append(word)
            rest = rest[len(word):].lstrip(SPACE)
        if len(fields) == 2 and rest:
            word = re.match(r"[^" + SPACE + r"]*", rest).group(0)
            found.append((numbers, fields[0], fields[1], word, rest[len(word):].strip(SPACE)))
        elif bad is None:
            bad = numbers[0]
        numbers = []
    return found, bad


def answers(text):
    """Every answer of an answer file that can be read (see read_answers)."""
    return read_answers(text)[0]


def taken_answers(text):
    """The answers the installer takes: those before the first line it cannot read."""
    found, bad = read_answers(text)
    return [answer for answer in found if bad is None or answer[0][0] < bad]


def without_account(text):
    """TEXT without the lines that answer the account's questions (a continued answer with all
    its lines)."""
    drop = {n for numbers, _owner, question, _type, _value in answers(text) if question in ACCOUNT for n in numbers}
    return "\n".join(line for n, line in enumerate(text.split("\n")) if n not in drop)


def last_answer(text, question):
    """(the physical lines, the value) of the last answer to QUESTION that the installer takes
    (a "seen" line is no answer), or None."""
    found = None
    for numbers, _owner, name, kind, value in taken_answers(text):
        if name == question and kind != "seen":
            found = (numbers, value)
    return found


def with_forced_hostname(text):
    """TEXT with the computer's name forced (HOSTNAME_FORCED) to the name it answers
    HOSTNAME_ASKED with: one line after that answer, unless a name is forced already. Without
    an answer to copy nothing is added (--check then names what the installer would show)."""
    asked, forced = last_answer(text, HOSTNAME_ASKED), last_answer(text, HOSTNAME_FORCED)
    if asked is None or not asked[1] or (forced is not None and forced[1]):
        return text
    lines = text.split("\n")
    after = max(asked[0][-1], forced[0][-1] if forced else -1)
    end = "\r" if lines[after].endswith("\r") else ""
    lines.insert(after + 1, f"d-i {HOSTNAME_FORCED} string {asked[1]}{end}")
    if after + 2 == len(lines):              # the answer was the file's last line, without a line end
        lines.append("")
    return "\n".join(lines)


NETWORK_SETUP = "netcfg/enable"
NETWORK_SETUP_NOTE = ("# The installer does not set up the network. It needs none (everything is on the disc),\n"
                      "# and with one it asks for a domain name and offers the router's own: a name such as\n"
                      "# \"hgu_lan\" it then refuses as invalid, and the person is stuck on that screen\n"
                      "# (seen on a real installation, 2026-12-31). The installed system finds its network\n"
                      "# by itself at its first start.")


def with_no_network_setup(text):
    """TEXT with the installer's network set-up switched off (NETWORK_SETUP false): added at the
    end, unless the file answers that question already. A second run adds nothing."""
    if last_answer(text, NETWORK_SETUP) is not None or f"d-i {NETWORK_SETUP} boolean false" in text:
        return text                    # (the second: written already, behind a line the installer cannot read)
    end = "\r\n" if "\r\n" in text else "\n"
    body = text if text.endswith(("\n", "\r")) or not text else text + end
    return body + end + NETWORK_SETUP_NOTE.replace("\n", end) + end + f"d-i {NETWORK_SETUP} boolean false" + end


def with_disk_check(text):
    """TEXT with the disk size check run before the installer's disk step (DISK_CHECK_ASKED),
    added at the end unless the file already gives that step a command. A second run adds nothing."""
    if last_answer(text, DISK_CHECK_ASKED) is not None or f"d-i {DISK_CHECK_ASKED} string /{DISK_CHECK}" in text:
        return text
    end = "\r\n" if "\r\n" in text else "\n"
    body = text if text.endswith(("\n", "\r")) or not text else text + end
    return (body + end + "# Before the disk step: say so when the largest disk is too small for the system." + end
            + f"d-i {DISK_CHECK_ASKED} string /{DISK_CHECK}" + end)


BOOT_LOADER_ASKED = ("grub-installer/only_debian", "grub-installer/bootdev")
BOOT_LOADER_ANSWERS = ("d-i grub-installer/only_debian boolean true", "d-i grub-installer/bootdev string default")


def with_boot_loader_answers(text):
    """TEXT with the two boot loader questions of a BIOS installation answered: yes, on the disk
    the system is on. Seen on a real installation (2026-12-31): the second question comes with
    "Enter device manually" chosen, so pressing Continue leads to a box that asks for a device
    name. A computer with another system on it is still asked (that is a third question, left
    alone). Nothing is added when the file answers either question itself, or on a second run."""
    if any(last_answer(text, q) is not None for q in BOOT_LOADER_ASKED) or BOOT_LOADER_ANSWERS[1] in text:
        return text
    end = "\r\n" if "\r\n" in text else "\n"
    body = text if text.endswith(("\n", "\r")) or not text else text + end
    return (body + end + "# The boot loader goes onto the disk the system is on, without two questions about it." + end
            + end.join(BOOT_LOADER_ANSWERS) + end)


def network_setup_faults(text, templates=None):
    """The installer would set up the network and ask for a domain name: it has the network
    program (it knows NETWORK_SETUP; TEMPLATES as in hostname_faults, None: do not look) and its
    answer file does not switch the set-up off."""
    if templates is not None and NETWORK_SETUP not in templates:
        return []
    answer = last_answer(text, NETWORK_SETUP)
    if answer is not None and answer[1].strip() == "false":
        return []
    return [f"sets up the network and asks for a domain name, where a router's own name stops the installation "
            f"(no 'd-i {NETWORK_SETUP} boolean false' in /preseed.cfg)"]


def hostname_faults(text, templates):
    """The computer's name left to the network: the installer has the network program (it knows
    HOSTNAME_FORCED, TEMPLATES: the template names it has or loads) and its answer file forces
    no name."""
    forced = last_answer(text, HOSTNAME_FORCED)
    if HOSTNAME_FORCED not in templates or (forced is not None and forced[1]):
        return []
    return [f"lets the network name the computer, and after a name it cannot use falls back to the base system's name "
            f"(no '{HOSTNAME_FORCED} string <name>' answer in /preseed.cfg)"]


def loading_faults(templates, packages):
    """The line shown for each component the installer loads, when it ends in the package's name
    (TEMPLATES: {template: {field: text}} as the installer has them at its start) and packages on
    the medium (PACKAGES: their names) carry the base system's name."""
    named = sorted(name for name in packages if BASE.search(name))
    found = []
    for name in LOADING:
        text = templates.get(name, {}).get("Description", "").split("\n")[0]
        if "${" in text and named:
            found.append(f"shows '{text}' for each component it loads ({name}), and {len(named)} of those on the medium "
                         f"carry the base system's name (the first: {named[0]})")
    return found


def root_faults(text):
    """What would let the installer ask for a root password: root is locked only when the last
    answer to passwd/root-login that it takes is exactly "false" (the last one wins), and no
    later line marks the question unseen (it would then be asked, at expert priority). A
    "seen" line goes by its first word: "true" marks the question seen, another word unseen,
    and without a word nothing changes."""
    value, unseen = None, False
    for _numbers, _owner, question, kind, val in taken_answers(text):
        if question != "passwd/root-login":
            continue
        if kind == "seen":
            word = re.match(r"[^" + SPACE + r"]*", val).group(0)
            if word:
                unseen = word != "true"
        else:
            value, unseen = val, False
    if value != "false":
        return ["would ask for a root password (no 'passwd/root-login boolean false' as its last answer)"]
    if unseen:
        return ["would ask whether to allow a root login (passwd/root-login is marked unseen after its answer)"]
    return []


def template_fields(text):
    """{template: {field: text}} of a debconf templates file (extended lines joined in)."""
    found, name, field = {}, None, None
    for line in text.split("\n"):
        if not line.strip():
            name = field = None
        elif line[0] in " \t":
            if name and field:
                found[name][field] += "\n" + line.strip()
        else:
            key, sep, value = line.partition(":")
            if not sep:
                continue
            if key.strip() == "Template":
                name, field = value.strip(), None
                found.setdefault(name, {})
            elif name:
                field = key.strip()
                found[name][field] = value.strip()
    return found


def control_fields(text):
    """{field: value} of a package's control stanza (the first one in TEXT); lines that go on
    are joined in, a line each."""
    found, field = {}, None
    for line in text.split("\n"):
        if not line.strip():
            if found:
                break
        elif line[0] in " \t":
            if field:
                found[field] += "\n" + line.strip()
        elif ":" in line:
            field, _sep, value = line.partition(":")
            found[field] = value.strip()
    return found


def step_faults(rel, names, templates, where=""):
    """Steps of the installer (NAMES: paths in it) shown as "Running <name>..." with a name that
    is the base system's, or Spectranox's own step without its text (TEMPLATES: the template
    names the installer has)."""
    found = []
    for folder, prefixes in STEP_TEXTS:
        for name in sorted(n[len(folder) + 1:] for n in names if n.startswith(folder + "/")):
            if not name or "/" in name:
                continue
            base = re.sub(r"^[0-9]*", "", name)
            if (BASE.search(base) or folder + "/" + name == NAME_CHECK) and not any(x + base in templates for x in prefixes):
                found.append(f"the installer ({rel}) shows its step {folder}/{name}{where} as 'Running {base}...' "
                             "(no text for it)")
    return found


def text_faults(rel, templates, answered, where=""):
    """The installer's own texts that name the base system (the English ones: titles,
    questions, choices, what a question fills in). What a question fills in (its Default) is
    never shown when the answer file answers that question (ANSWERED): the answer stands there."""
    found = []
    for name, fields in sorted(templates.items()):
        for field in ("Description", "Choices", "Default"):
            if field == "Default" and name in answered:
                continue
            line = next((line for line in fields.get(field, "").split("\n") if BASE.search(line)), None)
            if line is not None:
                found.append(f"the installer ({rel}) shows {name} ({field}){where}: {line[:100]}")
    return found


def menu_faults(rel, packages, templates, where=""):
    """Items of the installer's main menu named after the base system. The menu lists a package
    that has a menu item by the text of debian-installer/<package>/title (a text like any
    other: text_faults), and without that text by the package's own short description."""
    found = []
    for control in packages:
        name = control.get("Package", "")
        short = control.get("Description", "").split("\n")[0]
        if control.get("Installer-Menu-Item") and f"debian-installer/{name}/title" not in templates \
                and (BASE.search(short) or names_base(short)):
            found.append(f"the installer ({rel}) lists {name}{where} in its main menu as '{short[:100]}'")
    return found


# ---------------------------------------------------------------------------------------------
# The installer's texts name Spectranox (the owner, 2026-12-24: the few screens that still said
# "Debian", the system the base is built from, in every language). Its texts are debconf
# templates: the start files hold var/lib/dpkg/info/*.templates, and each package it loads from
# the medium (pool-udeb/*.udeb) brings its own, which replace earlier ones of the same name. So
# both are rewritten: the text of every Description field (English and every Description-<language>
# one). A package that changes gets its new size and checksums into the medium's package index
# (dists/.../debian-installer/binary-*/Packages*, which the installer holds each package against
# before it unpacks it) and that index's lines in dists/<suite>/Release.
# Never changed: what a question fills in (Default: a host name, a folder, a group are values the
# installer works with), its choices (the answer is the English choice itself), names of
# templates, anything outside the templates.
PRODUCT = "Spectranox"
NAME = re.compile(r"debian", re.I)
# The name alone, as a word: not inside a host name, a path or another name (debian-tor).
NAME_WORD = re.compile(r"(?<![A-Za-z0-9._/@$-])debian(?![A-Za-z0-9._/@-])", re.I)
# The name written in other scripts, as the installer's translations write it (each with the
# spellings found on the run 19 medium).
NAME_OTHER_SCRIPTS = (
    "\u12f0[\u1262\u1265]\u12eb\u1295",                                # Amharic
    "\u062f[\u064a\u06cc\u06d0]?\u0628[\u064a\u06cc\u0649]{1,2}\u0627\u0646", "\u062f\u06cc\u0628\u0627\u0646",   # Arabic, Persian, Uyghur
    "\u05d3\u05d1\u05d9\u05d0\u05df",                                  # Hebrew
    "[\u0414\u0434]\u0435\u0431[\u0438\u0456]\u0430\u043d",            # Cyrillic
    "\u09a1\u09c7\u09ac\u09bf(?:\u09df|\u09af\u09bc)\u09be\u09a8",     # Bengali
    "\u0921[\u0947\u093f][\u092c\u0935][\u093f\u0940][\u092f\u0905]\u093e?\u0928",    # Hindi, Marathi, Nepali
    "\u0aa1\u0ac7\u0aac[\u0abf\u0ac0][\u0aaf\u0a85]\u0aa8",            # Gujarati
    "\u0a21[\u0a47\u0a48]\u0a2c[\u0a40\u0a3f][\u0a05\u0a2f]\u0a28",    # Punjabi
    "\u0b9f[\u0bbf\u0bc6]\u0baa\u0bbf\u0baf\u0bbe?\u0ba9",             # Tamil
    "\u0c21\u0c46\u0c2c\u0c3f\u0c2f\u0c28",                            # Telugu
    "[\u0ca1\u0ca6][\u0cc6\u0cc7]\u0cac[\u0cbf\u0cc1][\u0caf\u0c85]\u0ca8",    # Kannada
    "\u0d21\u0d46\u0d2c\u0d3f\u0d2f(?:\u0d7b|\u0d28)",                 # Malayalam
    "\u178a\u17c1\u1794\u17c0\u1793",                                  # Khmer
    "\u0ec0\u0e94\u0e9a\u0ebd\u0e99",                                  # Lao
    "\u0e40\u0e14\u0e40\u0e1a\u0e35\u0e22\u0e19",                      # Thai
    "\ub370\ube44\uc548",                                              # Korean
    "\u0f4c[\u0f72\u0f7a]\u0f0b\u0f56[\u0f72\u0f7a]?\u0f0b\u0f61\u0f71\u0f53",    # Dzongkha
    "\u30c7\u30d3\u30a2\u30f3",                                        # Japanese
)
# Signs that hang on the letter before them (Devanagari to Malayalam, and the joiners): after
# the Latin name they would hang on nothing.
_HANGING = "".join(chr(c) for c in range(0x0900, 0x0D80) if unicodedata.category(chr(c)).startswith("M")) + "\u200c\u200d"
NAME_OTHER = re.compile("(?:" + "|".join(NAME_OTHER_SCRIPTS) + ")(?P<hanging>[" + _HANGING + "]*)")
# A vowel sign and the same vowel as a letter of its own lie the same distance apart in each of
# those scripts.
_VOWEL_SIGNS = {0x3E: 0x06, 0x3F: 0x07, 0x40: 0x08, 0x41: 0x09, 0x42: 0x0A, 0x43: 0x0B, 0x46: 0x0E, 0x47: 0x0F,
                0x48: 0x10, 0x4A: 0x12, 0x4B: 0x13, 0x4C: 0x14}
# An address of the base project: a host name, a web page, a mail address.
ADDRESS = re.compile(r"(?:[A-Za-z][A-Za-z0-9+.-]*://)?(?:[A-Za-z0-9._%+-]+@)?(?:[A-Za-z0-9-]+\.)*debian\.(?:org|net)"
                     r"(?:/(?:[A-Za-z0-9/_~%#?=&.-]*[A-Za-z0-9/_~%#?=&-])?)?", re.I)
# The texts that advise such an address, and how each loses it (looked at in every language of
# the run 19 medium). "paragraph": the advice is the text's last paragraph, which goes.
# "sentence": it is the second of a paragraph's two sentences, which goes. "clause": it ends a
# sentence (", preferably <address>."), and that end goes. A translation built another way is
# left as it is, and the check lets these texts' translations keep the address: nobody here can
# reword a sentence in every language without breaking it.
REWORDED = {"anna/no_kernel_modules": "clause", "mirror/http/mirror": "paragraph", "preseed/url": "paragraph",
            "partman-partitioning/unknown_label": "sentence"}
_WORD = r"[^\s,\uff0c\u060c\u3001;.()]+"
_ADDR = r"[^\s,\uff0c\u060c\u3001;()]*?" + ADDRESS.pattern + "[\"'\u201c\u201d\u00bb\u00ab\u201e\u2019>]*"
CLAUSE = re.compile(r"\s*(?P<d>[,\uff0c\u060c\u3001;]|(?<=\S)\.(?=\s))\s*(?:" + _WORD + r"\s+){0,4}" + _ADDR
                    + r"(?P<e>[.\u3002\u0964]?)\s*$", re.I)
BRACKETED = re.compile(r"\s*\((?:" + _WORD + r"\s+){0,3}" + _ADDR + r"(?:\s+" + _WORD + r"){0,3}\)", re.I)
SENTENCE_END = re.compile(r"(?<=[.!?\u3002\u0964\u1362\u061f])(?:\s+|(?=[^\x00-\x7f]))")
TEXT_FIELD = re.compile(r"Description(?:-[A-Za-z0-9_@.-]+)?$")
SHOWN_FIELD = re.compile(r"(?:Description|Choices)(?:-[A-Za-z0-9_@.-]+)?$")
FILLED_IN = re.compile(r"Default(?:-[A-Za-z0-9_@.-]+)?$")


# "debian-installer", the installer's own name for itself, where a translation keeps it in
# Latin letters. With the product's name it would read as a program that does not exist
# ("Spectranox-installer"): a translation gets the words its own language has for "the
# installer" on the same medium (its main menu's title, or the same sentence in its other
# text), where the sentence around it stays right (each looked at on the run 19 medium, in
# both texts that have it: debian-installer/terminal-plugin-unavailable and
# partman-crypto/tools_missing). Any other, and a sentence built another way, gets the two
# plain words "Spectranox installer", with what the language joined to the word. A longer
# word of the language that only begins so (Norwegian "Debian-installeringsmediet") is none.
INSTALLER = re.compile(r"(?<![\w/.-])(?:debian-installer|Debian-installer\b)(?!/|-[a-z])")
_DI = "debian-installer"


def _installer_in(*pairs):
    return tuple((re.compile(pattern, re.I), new) for pattern, new in pairs)


INSTALLER_IN = {
    "ast": _installer_in((r"\bdel? " + _DI + r"\b", "del instalador " + PRODUCT)),
    "be": _installer_in((r"(?<=\u0437\u0431\u043e\u0440\u043a\u0430 )" + _DI + r"\b",
                         "\u043f\u0440\u0430\u0433\u0440\u0430\u043c\u044b \u045e\u0441\u0442\u0430\u043b\u044f\u0432\u0430\u043d\u043d\u044f " + PRODUCT)),
    "ca": _installer_in((r"\bdel " + _DI + r"\b", "de l'instal\u00b7lador de " + PRODUCT)),
    "cy": _installer_in((r"\bo " + _DI + r"\b", "o'r sefydlydd-" + PRODUCT)),
    "de": _installer_in((_DI, PRODUCT + "-Installer")),                # a German noun, joined and with its capital
    "el": _installer_in((r"(?<=\u03c4\u03bf\u03c5 )" + _DI + r"\b",
                         "\u03b5\u03b3\u03ba\u03b1\u03c4\u03b1\u03c3\u03c4\u03ac\u03c4\u03b7 \u03c4\u03bf\u03c5 " + PRODUCT)),
    "es": _installer_in((r"\bdel? \u00ab" + _DI + "\u00bb", "del instalador de " + PRODUCT)),
    "et": _installer_in((_DI + r"'?i\b", PRODUCT + "i paigaldaja")),
    "eu": _installer_in((_DI + r"(?= bertsio\b)", PRODUCT + " instalatzailearen")),
    "fi": _installer_in((r"\bOhjelman " + _DI + r"\b", PRODUCT + "in asentimen")),
    "gl": _installer_in((r"\bde " + _DI + r"\b", "do instalador de " + PRODUCT)),
    "hr": _installer_in((r"\s*\(" + _DI + r"a\)", "")),              # said twice: the Croatian words stand before it
    "id": _installer_in((r"\bProgram " + _DI + r"\b", "Program instalasi " + PRODUCT),
                        (r"\bVersi " + _DI + r"\b", "Versi program instalasi " + PRODUCT)),
    "is": _installer_in((r"(?<=\baf )" + _DI + r"\b", PRODUCT + "-uppsetningarkerfinu")),
    "it": _installer_in((r"\bdi " + _DI + r"\b", "del programma d'installazione " + PRODUCT),
                        (r"^(\s*)" + _DI + r"(?= \u00e8 )", r"\1Il programma d'installazione " + PRODUCT)),
    "ja": _installer_in((_DI + " ?", PRODUCT + " \u30a4\u30f3\u30b9\u30c8\u30fc\u30e9")),
    # The words end in a consonant: the topic particle is the one for that.
    "ko": _installer_in((_DI + "\ub294", PRODUCT + " \uc124\uce58 \ud504\ub85c\uadf8\ub7a8\uc740"),
                        (_DI + r"\b", PRODUCT + " \uc124\uce58 \ud504\ub85c\uadf8\ub7a8")),
    "lv": _installer_in((_DI + r"(?= versij)", PRODUCT + " instalatora")),
    "nb": _installer_in((r"(?<=\bav )" + _DI + r"\b", PRODUCT + "-installasjonsprogrammet")),
    "pa": _installer_in((_DI + r"\b", PRODUCT + " \u0a07\u0a70\u0a38\u0a1f\u0a3e\u0a32\u0a30")),
    "pt": _installer_in((r"\bdo " + _DI + r"\b", "do instalador " + PRODUCT)),
    "ru": _installer_in((r"(?<=\u0441\u0431\u043e\u0440\u043a[\u0435\u0438] )" + _DI + r"\b",
                         "\u043f\u0440\u043e\u0433\u0440\u0430\u043c\u043c\u044b \u0443\u0441\u0442\u0430\u043d\u043e\u0432\u043a\u0438 " + PRODUCT)),
    "sk": _installer_in((r"(?<=zostavenie )" + _DI + r"\b", "in\u0161tala\u010dn\u00e9ho programu " + PRODUCT + "u")),
    "sq": _installer_in((r"(?<=\bi )" + _DI + r"\b", "instaluesit " + PRODUCT)),
    "sr": _installer_in(("\u201e" + _DI + "\u201c-\u0430", PRODUCT + " \u0438\u043d\u0441\u0442\u0430\u043b\u0435\u0440\u0430")),
    # Swedish gives a name that ends in x no possessive s.
    "sv": _installer_in((r"(?<=\bav )" + _DI + r"\b", PRODUCT + " installationsprogram")),
    "tg": _installer_in((r"(?<=\u0441\u043e\u0445\u0442\u0438 )" + _DI + r"\b",
                         "\u043d\u0430\u0441\u0431\u043a\u0443\u043d\u0430\u043d\u0434\u0430\u0438 \u043d\u0438\u0437\u043e\u043c\u0438 " + PRODUCT)),
    "tl": _installer_in((r"(?<=\bng )" + _DI + r"\b", "Tagaluklok ng " + PRODUCT)),
    "vi": _installer_in((_DI + r" \(b\u1ed9 c\u00e0i \u0111\u1eb7t Debian\)", "b\u1ed9 c\u00e0i \u0111\u1eb7t " + PRODUCT)),
    "zh_CN": _installer_in((_DI + " ?", PRODUCT + " \u5b89\u88c5\u7a0b\u5e8f")),
    "zh_TW": _installer_in((_DI + " ?", PRODUCT + " \u5b89\u88dd\u7a0b\u5f0f")),
}
INSTALLER_IN["no"] = INSTALLER_IN["nn"] = INSTALLER_IN["nb"]
INSTALLER_IN["pt_BR"] = INSTALLER_IN["pt"]
# What a language joins to the name, or puts before it, by the name's sound: the translations
# chose it for the old name, and the product's name ends in another sound ("x", said "ks"; in
# Korean it is read with a vowel at its end) and begins with "sp".
_KOREAN = {"\uc73c\ub85c": "\ub85c", "\uc740": "\ub294", "\uc744": "\ub97c", "\uc774": "\uac00", "\uacfc": "\uc640"}
JOINED = {
    # The particle after a name that ends in a vowel sound (a pair each: eun/neun, eul/reul,
    # i/ga, gwa/wa, euro/ro). The one-letter ones only where they end the word: the same
    # letter also begins words written on to the name ("iyongja", a user).
    "ko": ((re.compile(PRODUCT + "(\uc73c\ub85c|\uacfc|(?:\uc740|\uc744|\uc774)(?![\uac00-\ud7a3]))"),
            lambda found: PRODUCT + _KOREAN[found.group(1)]),),
    # "with" before a word that begins with s: Slovak "so", Czech "se".
    "sk": ((re.compile(r"\b([sS]) (?=" + PRODUCT + ")"), r"\1o "),),
    "cs": ((re.compile(r"\b([sS]) (?=" + PRODUCT + ")"), r"\1e "),),
    # The possessive of a name that ends in x: Danish an apostrophe, Swedish nothing.
    "da": ((re.compile(PRODUCT + r"s\b"), PRODUCT + "'"),),
    "sv": ((re.compile(PRODUCT + r"s\b"), PRODUCT),),
    # Turkish: the vowel of an ending follows the name's last vowel (o: u, not the dotless i).
    "tr": ((re.compile(PRODUCT + "(['\u2019])\u0131(n?)(?![a-z\u00e7\u011f\u0131\u00f6\u015f\u00fc])"), PRODUCT + r"\1u\2"),),
    # Serbian in Cyrillic: a foreign name left in Latin letters takes its ending after a hyphen.
    "sr": ((re.compile(PRODUCT + "(?=[\u0400-\u04ff])"), PRODUCT + "-"),),
}


def _latin_name(match):
    before = match.string[max(0, match.start() - 5):match.start()]
    if before.endswith(("_", "$")) or (match.group(0) == "debian" and before.endswith("boot ")):
        return PRODUCT.lower()              # a name the text itself gives a variable: boot_debian
    return PRODUCT.upper() if match.group(0).isupper() else PRODUCT


def _other_script_name(match):
    hanging = match.group("hanging")
    if match.group(0)[:len(match.group(0)) - len(hanging)].endswith("\u0d28"):
        # Malayalam: the name's last letter (n) is also the first of an ending joined to it
        # (the possessive n + virama + rra + e, the dative nu + virama). Taken away with the
        # name it would leave an ending that is none, so it stays, after a hyphen. The name
        # alone ends in n + virama, with a joiner or before a space: nothing follows that.
        after = match.string[match.end():match.end() + 1]
        if (hanging == "\u0d4d" and "\u0d15" <= after <= "\u0d39") or hanging.startswith("\u0d41\u0d4d"):
            return PRODUCT + "-\u0d28" + hanging
    if hanging:
        code = ord(hanging[0])
        letter = _VOWEL_SIGNS.get(code & 0x7F)
        if letter is not None and code < 0x0D80:
            vowel = chr((code & ~0x7F) | letter)
            if unicodedata.category(vowel) == "Lo":
                return PRODUCT + "-" + vowel + hanging[1:]      # an ending that began with a vowel sign
    return PRODUCT


def renamed(line, english, lang=""):
    """LINE of a text with the product's name where the base system's stood; an address stays
    as it is (ADDRESS: the texts that advise one are reworded, see REWORDED). LANG: the
    language of a translation ("de", "pt_BR"), for INSTALLER_IN and JOINED."""
    out, at = [], 0
    for found in list(ADDRESS.finditer(line)) + [None]:
        part = line[at:found.start() if found else len(line)]
        part = re.sub(r"Debian GNU/[A-Za-z]+", PRODUCT, part)
        if english:
            part = re.sub(r"(?:(?<=\bthe )|(?<=\bThe ))debian-installer\b", PRODUCT + " installer", part)
            part = re.sub(r"\bdebian-installer\b", "the " + PRODUCT + " installer", part)
        else:
            for pattern, new in INSTALLER_IN.get(lang, ()):
                part = pattern.sub(new, part)
            part = INSTALLER.sub(PRODUCT + " installer", part)
        part = NAME_OTHER.sub(_other_script_name, NAME.sub(_latin_name, part))
        for pattern, new in JOINED.get(lang, ()):
            part = pattern.sub(new, part)
        out.append(part)
        if found:
            out.append(found.group(0))
            at = found.end()
    return "".join(out)


def _paragraphs(body):
    """The paragraphs of a long text (BODY: its lines), each a list of line numbers; a line
    with only "." parts them."""
    found, now = [], []
    for n, line in enumerate(body):
        if line.strip() == ".":
            found.append(now)
            now = []
        else:
            now.append(n)
    found.append(now)
    return found


def without_address(how, body, paragraphs_in_english):
    """BODY (the lines of a text's long part) without the advice that names an address, taken
    out as HOW says; BODY itself when the text is not built the way that needs."""
    paragraphs = _paragraphs(body)
    hit = [p for p in paragraphs if any(ADDRESS.search(body[n]) for n in p)]
    if len(hit) != 1 or not hit[0]:
        return body
    first, last = hit[0][0], hit[0][-1]
    if how == "paragraph":
        if hit[0] is paragraphs[-1] and len(paragraphs) >= 2 and len(hit[0]) <= 3 \
                and paragraphs_in_english in (None, len(paragraphs)):
            return body[:first - 1]
        return body
    text = "\n".join(body[first:last + 1])
    if how == "sentence":
        parts = [part for part in SENTENCE_END.split(text) if part.strip()]
        if len(parts) != 2 or ADDRESS.search(parts[0]) or not ADDRESS.search(parts[1]):
            return body
        new = parts[0].rstrip()
    else:
        found = CLAUSE.search(text)
        if found:
            new = text[:found.start()] + ("." if found.group("d") == "." else found.group("e"))
        else:
            found = BRACKETED.search(text)
            if not found or len(ADDRESS.findall(text)) != 1:
                return body
            new = text[:found.start()] + text[found.end():]
    if not new.strip() or ADDRESS.search(new):
        return body
    return body[:first] + [line for line in new.split("\n") if line.strip()] + body[last + 1:]


def rewrite_templates(text):
    """(TEXT, a debconf templates file, with the product's name in every text a person can be
    shown; how many texts changed; [(template, field)] that still name the base system)."""
    out, changed, left = [], 0, []
    stanza = []                         # [key or None, [lines]] of the stanza being read

    def flush():
        nonlocal changed
        name = next((lines[0].partition(":")[2].strip() for key, lines in stanza if key == "Template"), "")
        english = next((lines for key, lines in stanza if key == "Description"), None)
        in_english = len(_paragraphs(english[1:])) if english else None
        for key, lines in stanza:
            if key is not None and TEXT_FIELD.match(key):
                head, sep, short = lines[0].partition(":")
                body = lines[1:]
                if name in REWORDED:
                    body = without_address(REWORDED[name], body, in_english)
                is_english = key == "Description"
                lang = key.partition("-")[2].partition(".")[0]
                new = [head + sep + renamed(short, is_english, lang)] + [renamed(line, is_english, lang) for line in body]
                if new != lines:
                    changed += 1
                if any(names_base(line) for line in new):
                    left.append((name, key))
                lines = new
            out.extend(lines)
        del stanza[:]

    for line in text.split("\n"):
        if not line.strip():
            flush()
            out.append(line)
        elif line[0] in " \t":
            if stanza:
                stanza[-1][1].append(line)
            else:
                out.append(line)
        else:
            key, sep, _value = line.partition(":")
            stanza.append([key.strip() if sep else None, [line]])
    flush()
    return "\n".join(out), changed, left


def names_base(text, word_only=False, addresses_stay=False):
    """The first line of TEXT that names the system the base is built from, or None.
    WORD_ONLY: only the name as a word of its own (what a question fills in is a value: a host
    name or a folder that holds the name is none). ADDRESSES_STAY: an address is let be."""
    for line in text.split("\n"):
        probe = ADDRESS.sub(" ", line) if addresses_stay else line
        if (NAME_WORD if word_only else NAME).search(probe) or NAME_OTHER.search(probe):
            return line
    return None


def name_faults(rel, templates, answered, where=""):
    """The installer's texts a person can be shown that name the system the base is built from,
    in any language: one line a template. Not looked at: a text for the installer's own use
    ("for internal use"), what a question fills in when the answer file answers it, and an
    address in a translation of the texts REWORDED names."""
    found = []
    for name, fields in sorted(templates.items()):
        if fields.get("Description", "").lower().startswith("for internal use"):
            continue
        named = []
        for field, text in fields.items():
            if SHOWN_FIELD.match(field):
                line = names_base(text, addresses_stay=name in REWORDED and field.startswith("Description-"))
            elif FILLED_IN.match(field) and name not in answered:
                line = names_base(text, word_only=True)
            else:
                continue
            if line is not None:
                named.append((field, line))
        if named:
            named.sort(key=lambda item: (item[0] not in ("Description", "Choices", "Default"), item[0]))
            more = f" and {len(named) - 1} more" if len(named) > 1 else ""
            found.append(f"the installer ({rel}) shows {name} ({named[0][0]}{more}){where} with the name of the system "
                         f"the base is built from: {named[0][1][:100]}")
    return found


class Unreadable(Exception):
    """A package or an index built in a way this script does not read."""


def ar_members(data):
    """[(the 60 bytes of its header, its name, its content)] of an ar archive (a package)."""
    if data[:8] != b"!<arch>\n":
        raise Unreadable("not a package (no ar archive)")
    found, at = [], 8
    while at < len(data):
        header = data[at:at + 60]
        if len(header) < 60 or header[58:60] != b"`\n":
            raise Unreadable("a damaged ar archive")
        try:
            size = int(header[48:58].decode("ascii").strip())
        except ValueError:
            raise Unreadable("a damaged ar archive") from None
        content = data[at + 60:at + 60 + size]
        if len(content) != size:
            raise Unreadable("a cut-off ar archive")
        found.append((header, header[:16].decode("ascii", "replace").strip().rstrip("/"), content))
        at += 60 + size + (size & 1)
    return found


def ar_archive(members):
    out = [b"!<arch>\n"]
    for header, _name, content in members:
        out.append(header[:48] + b"%-10d" % len(content) + header[58:60] + content + (b"\n" if len(content) & 1 else b""))
    return b"".join(out)


def unpacked(name, data):
    """The tar archive inside a package's member NAME (control.tar, .gz, .xz or .zst)."""
    try:
        if name.endswith(".xz"):
            return lzma.decompress(data)
        if name.endswith(".gz"):
            return gzip.decompress(data)
        if name.endswith(".zst"):
            from compression import zstd            # Python 3.14 and later
            return zstd.decompress(data)
    except ImportError:
        raise Unreadable(f"{name} cannot be unpacked here") from None
    except Exception as err:                         # noqa: BLE001 (each library has its own error)
        raise Unreadable(f"{name} cannot be unpacked ({type(err).__name__})") from None
    if name.endswith(".tar"):
        return data
    raise Unreadable(f"{name}: a compression this script does not know")


def packed(name, tar, like):
    """TAR compressed for the member NAME the way LIKE, the member it replaces, is: the
    installer's own small tools unpack it."""
    if name.endswith(".xz"):
        # The same integrity check as the package's own member has (the stream header's flags).
        check = like[7] & 0x0F if len(like) > 7 and like[:6] == b"\xfd7zXZ\0" else lzma.CHECK_CRC64
        return lzma.compress(tar, format=lzma.FORMAT_XZ, check=check, preset=6)
    if name.endswith(".gz"):
        return gzip.compress(tar, compresslevel=9, mtime=0)
    if name.endswith(".zst"):
        from compression import zstd
        return zstd.compress(tar)
    return tar


def tar_file(tar, wanted):
    """(where its header starts, where its content starts, its size) of the plain file WANTED
    in the tar archive TAR, or None. Everything else in the archive is never touched."""
    at, named_elsewhere = 0, False
    while at + 512 <= len(tar):
        header = tar[at:at + 512]
        if not header.strip(b"\0"):
            break
        field = header[124:136]
        if field[:1] >= b"\x80":
            raise Unreadable("a tar archive with a size this script does not read")
        try:
            size = int(field.strip(b"\0 ") or b"0", 8)
        except ValueError:
            raise Unreadable("a damaged tar archive") from None
        kind = header[156:157]
        name = header[:100].split(b"\0")[0].decode("utf-8", "replace")
        if kind in (b"0", b"\0") and not named_elsewhere and (name[2:] if name.startswith("./") else name) == wanted:
            return at, at + 512, size
        named_elsewhere = kind in (b"L", b"x")           # the next entry's name is in this one
        at += 512 + (size + 511) // 512 * 512
    return None


def tar_with(tar, where, content):
    """TAR with CONTENT as the file found at WHERE (tar_file): its header gets the new size
    and its own checksum, written the way the archive writes them; nothing else changes."""
    at, start, size = where
    header = bytearray(tar[at:at + 512])
    header[124:136] = b"%011o\0" % len(content)
    old = bytes(header[148:156])
    header[148:156] = b" " * 8
    total = sum(header)
    header[148:156] = (b"%07o\0" % total) if old[6:7] not in (b"\0", b" ") else (b"%06o\0 " % total)
    return (tar[:at] + bytes(header) + content + b"\0" * (-len(content) % 512)
            + tar[start + (size + 511) // 512 * 512:])


def package_control(data):
    """(the package's ar members, the number of its control member, that member's tar archive)."""
    members = ar_members(data)
    for n, (_header, name, content) in enumerate(members):
        if name.startswith("control.tar"):
            return members, n, unpacked(name, content)
    raise Unreadable("a package without a control member")


def rewrite_package(data):
    """(the installer package DATA with its texts rewritten, or None when nothing in it
    changes; how many texts changed; [(template, field)] left)."""
    members, n, tar = package_control(data)
    where = tar_file(tar, "templates")
    if where is None:
        return None, 0, []
    old = tar[where[1]:where[1] + where[2]]
    try:
        text = old.decode("utf-8")
    except UnicodeDecodeError:
        return None, 0, []                  # not text this script may rewrite: the check names it
    new, changed, left = rewrite_templates(text)
    if new == text:
        return None, 0, left
    header, name, content = members[n]
    members[n] = (header, name, packed(name, tar_with(tar, where, new.encode("utf-8")), content))
    return ar_archive(members), changed, left


INDEX_FIELDS = (("MD5sum", 32), ("SHA1", 40), ("SHA256", 64), ("SHA512", 128))
INDEX_FORMS = ("", ".gz", ".xz")


def package_indices(tree):
    """The medium's package indices: {folder under TREE: (its text, [the forms it is held in:
    "", ".gz", ".xz"])}. dists/<name> that is a link to another is that other one."""
    found = {}
    for dp, _ds, fs in os.walk(os.path.join(tree, "dists")):
        forms = [form for form in INDEX_FORMS if "Packages" + form in fs and os.path.isfile(os.path.join(dp, "Packages" + form))]
        if not forms:
            continue
        with open(os.path.join(dp, "Packages" + forms[0]), "rb") as fh:
            data = fh.read()
        try:
            data = gzip.decompress(data) if forms[0] == ".gz" else lzma.decompress(data) if forms[0] == ".xz" else data
            found[os.path.relpath(dp, tree).replace(os.sep, "/")] = (data.decode("utf-8"), forms)
        except Exception:                            # noqa: BLE001
            found[os.path.relpath(dp, tree).replace(os.sep, "/")] = (None, forms)
    return found


def index_form(text, form):
    data = text.encode("utf-8")
    return gzip.compress(data, compresslevel=9, mtime=0) if form == ".gz" else lzma.compress(data) if form == ".xz" else data


def index_with(text, new):
    """The index TEXT with the size and the checksums of the packages NEW names
    ({path on the medium: its bytes}); (the text, the paths it holds)."""
    stanzas, held = text.split("\n\n"), set()
    for n, stanza in enumerate(stanzas):
        path = next((line[len("Filename:"):].strip() for line in stanza.split("\n") if line.startswith("Filename:")), None)
        if path not in new:
            continue
        held.add(path)
        sums = all_digests(new[path])
        lines = []
        for line in stanza.split("\n"):
            key = line.partition(":")[0]
            if key == "Size":
                line = f"Size: {len(new[path])}"
            elif key in dict(INDEX_FIELDS):
                line = f"{key}: {sums[dict(INDEX_FIELDS)[key]]}"
            lines.append(line)
        stanzas[n] = "\n".join(lines)
    return "\n\n".join(stanzas), held


def release_with(text, new):
    """A Release file's TEXT with the lines of the files NEW names ({path as the file names
    it: its bytes}) made true."""
    lines = []
    for line in text.split("\n"):
        found = re.match(r"^ ([0-9a-fA-F]+)(\s+)(\d+)(\s+)(\S+)\s*$", line)
        if found and found.group(5) in new:
            data = new[found.group(5)]
            digest = all_digests(data).get(len(found.group(1)))
            if digest:
                width = len(found.group(2)) + len(found.group(3))
                line = " " + digest + str(len(data)).rjust(max(width, len(str(len(data))) + 1)) + found.group(4) + found.group(5)
        lines.append(line)
    return "\n".join(lines)


def all_digests(data):
    return {32: hashlib.md5(data).hexdigest(), 40: hashlib.sha1(data).hexdigest(),      # noqa: S324 (the index's own fields)
            64: hashlib.sha256(data).hexdigest(), 128: hashlib.sha512(data).hexdigest()}


def rename_medium_packages(src, out):
    """The installer's packages on the medium (SRC/pool-udeb) with their texts rewritten, and
    the package index and Release lines that hold them, written under OUT; (the paths written,
    how many texts changed, [(package file, template, field)] left). Stops the run rather than
    leave a package the installer would refuse (one that no longer matches its index)."""
    written, texts, left, new = [], 0, [], {}
    pool = os.path.join(src, "pool-udeb")
    for dp, _ds, fs in os.walk(pool) if os.path.isdir(pool) else []:
        for f in sorted(fs):
            path = os.path.join(dp, f)
            if not f.endswith(".udeb") or not os.path.isfile(path):
                continue
            with open(path, "rb") as fh:
                data = fh.read()
            try:
                changed, count, still = rewrite_package(data)
            except Unreadable:
                continue                     # the check names a package that cannot be read
            left += [(f, name, field) for name, field in still]
            if changed is not None:
                new[os.path.relpath(path, src).replace(os.sep, "/")] = changed
                texts += count
    if not new:
        return written, texts, left
    indexed = set()
    for folder, (text, forms) in sorted(package_indices(src).items()):
        if text is None:
            raise SystemExit(f"ERROR: the medium's package index {folder}/Packages{forms[0]} cannot be read: the installer's "
                             "packages cannot be given their new checksums")
        text_new, held = index_with(text, new)
        if not held:
            continue
        indexed |= held
        files = {folder + "/Packages" + form: index_form(text_new, form) for form in forms}
        suite = "/".join(folder.split("/")[:2])                 # dists/<suite>
        release = os.path.join(src, suite, "Release")
        if os.path.isfile(release):
            if any(os.path.exists(os.path.join(src, suite, signed)) for signed in ("Release.gpg", "InRelease")):
                raise SystemExit(f"ERROR: {suite}/Release is signed, and the installer's packages with their new texts "
                                 "need new lines in it: this script cannot sign it")
            with open(release, encoding="utf-8") as fh:
                old = fh.read()
            files[suite + "/Release"] = release_with(old, {rel[len(suite) + 1:]: data for rel, data in files.items()}).encode("utf-8")
        for rel, data in files.items():
            new[rel] = data
    for rel, data in sorted(new.items()):
        put(out, rel, data)
        written.append(rel)
    missing = sorted(rel for rel in new if rel.endswith(".udeb") and rel not in indexed)
    if missing:
        print(f"  [debrand] note: {len(missing)} installer package(s) with new texts are in no package index of the medium "
              f"(the first: {missing[0]})")
    return written, texts, left


def index_faults(tree):
    """An installer package that is not what the medium's package index says (the installer
    refuses it then), an index held in two forms that differ, a Release line that is not true
    for such an index."""
    found = []
    for folder, (text, forms) in sorted(package_indices(tree).items()):
        if text is None:
            found.append(f"the medium's package index {folder}/Packages{forms[0]} cannot be read")
            continue
        udebs = False
        for stanza in text.split("\n\n"):
            fields = control_fields(stanza)
            path = fields.get("Filename", "")
            if not path.startswith("pool-udeb/"):
                continue
            udebs = True
            full = os.path.join(tree, path)
            if not os.path.isfile(full):
                found.append(f"the package index {folder} names {path}, which is not on the medium")
                continue
            with open(full, "rb") as fh:
                data = fh.read()
            sums = all_digests(data)
            wrong = [key for key, length in INDEX_FIELDS if key in fields and fields[key].lower() != sums[length]]
            if fields.get("Size", str(len(data))) != str(len(data)):
                wrong.insert(0, "Size")
            if wrong:
                found.append(f"the installer would refuse {path}: it is not what the package index {folder} says "
                             f"({', '.join(wrong)})")
        if not udebs:
            continue
        held = {}
        for form in forms:
            with open(os.path.join(tree, folder, "Packages" + form), "rb") as fh:
                held[folder + "/Packages" + form] = fh.read()
            if form and index_form(text, "") != (gzip.decompress if form == ".gz" else lzma.decompress)(held[folder + "/Packages" + form]):
                found.append(f"the package index {folder}/Packages{form} does not hold what {folder}/Packages{forms[0]} holds")
        suite = "/".join(folder.split("/")[:2])
        release = os.path.join(tree, suite, "Release")
        if os.path.isfile(release):
            with open(release, encoding="utf-8", errors="replace") as fh:
                for line in fh.read().split("\n"):
                    m = re.match(r"^ ([0-9a-fA-F]+)\s+(\d+)\s+(\S+)\s*$", line)
                    data = held.get(suite + "/" + m.group(3)) if m else None
                    if data is not None and (int(m.group(2)) != len(data)
                                             or all_digests(data).get(len(m.group(1)), m.group(1).lower()) != m.group(1).lower()):
                        found.append(f"{suite}/Release: a line for {m.group(3)} does not match the file")
    return found


def patch_version(data):
    return GRUB_VERSION.sub(lambda m: m.group(1) + b"\0" * (len(m.group(0)) - len(m.group(1))), data)


def cfg_files(tree):
    found = []
    for top in ("boot/grub", "isolinux"):
        base = os.path.join(tree, top)
        if os.path.isdir(base):
            for dp, _ds, fs in os.walk(base):
                found += [os.path.join(dp, f) for f in fs if f.endswith(".cfg")]
    return sorted(found)


def grub_binaries(tree):
    found = []
    for pattern in ("EFI/boot/*.efi", "EFI/boot/*.EFI", "boot/grub/x86_64-efi/*", "boot/grub/i386-efi/*", "boot/grub/i386-pc/*"):
        found += [f for f in glob.glob(os.path.join(tree, pattern)) if os.path.isfile(f) and not os.path.islink(f)]
    return sorted(found)


def put(out, rel, data):
    path = os.path.join(out, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(data)
    os.chmod(path, 0o644)


def mtools(*args):
    return subprocess.run(list(args), capture_output=True, check=True)


LIGHT_MASK_UNITS = (
    "ollama.service", "spectranox-ai-door.socket",
    "ModemManager.service", "bluetooth.service",
    "cups.service", "cups.path", "cups-browsed.service",
    "avahi-daemon.service", "avahi-daemon.socket",
    "pcscd.service", "pcscd.socket",
    "accounts-daemon.service", "colord.service",
    "packagekit.service", "fwupd.service",
)
LIGHT_CMDLINE_FLAGS = "spectranox-light " + " ".join(f"systemd.mask={u}" for u in LIGHT_MASK_UNITS)


def with_light_entry(rel, text):
    """Inject the 'Spectranox (Light)' low-RAM boot entry idempotently into GRUB and ISOLINUX."""
    norm = rel.replace("\\", "/")
    if "spectranox-light" in text:
        return text
    if norm == "boot/grub/grub.cfg":
        entry = (
            '\nmenuentry "Spectranox (Light)" --hotkey=g {\n'
            f'\tlinux\t/live/vmlinuz boot=live components username=spectranox hostname=spectranox quiet splash '
            f'nowatchdog nmi_watchdog=0 zswap.enabled=0 noeject {LIGHT_CMDLINE_FLAGS} findiso=${{iso_path}}\n'
            '\tinitrd\t/live/initrd-light.img\n'
            '}\n'
        )
        m = re.search(r'(menuentry\s+"[^"]*Live[^"]*"[^\n]*\{[^}]*?initrd\s+/live/initrd(?:-light)?\.img\s*\n\})', text)
        if m:
            return text[:m.end()] + entry + text[m.end():]
    elif norm == "isolinux/live.cfg":
        entry = (
            "\nlabel live-amd64-light\n"
            "        menu label Spectranox (^Light)\n"
            "        linux /live/vmlinuz\n"
            "        initrd /live/initrd-light.img\n"
            f"        append boot=live components username=spectranox hostname=spectranox quiet splash "
            f"nowatchdog nmi_watchdog=0 zswap.enabled=0 noeject {LIGHT_CMDLINE_FLAGS}\n"
        )
        m = re.search(r'(label\s+live-amd64\b.*?\n(?:[ \t]+[^\n]+\n)+)', text)
        if m:
            return text[:m.end()].rstrip("\n") + "\n" + entry + text[m.end():]
    return text


ALL_DRIVERS_TITLE = "Spectranox (all drivers at start)"
ALL_DRIVERS_LABEL = "live-amd64-alldrivers"
_PLAIN_INITRD = re.compile(r"(?m)^([ \t]*initrd[ \t]+)/live/initrd\.img[ \t]*$")


def with_light_default(rel, text):
    """Every live entry starts the light start-up file, and one entry is added that starts
    the full one. Measured on a real start (2026-12-30): with the full file (390 MB unpacked)
    a computer with 1 GB of memory stops in the kernel ("No working init found") on the very
    entry the menu offers first; with the light one it reaches the desktop. What the light
    file leaves out (light-initrd-trim.sh) is loaded a moment later from the system itself,
    so the full file is only for a computer that cannot start without one of those drivers.
    Does nothing a second time, and nothing where the menu is not the one it knows."""
    norm = rel.replace("\\", "/")
    if norm == "boot/grub/grub.cfg":
        if ALL_DRIVERS_TITLE in text:
            return text
        m = re.search(r'menuentry\s+"[^"]*Live[^"]*"[^\n]*\{\s*\n[ \t]*linux[ \t]+([^\n]+)\n'
                      r'[ \t]*initrd[ \t]+/live/initrd\.img[ \t]*\n\}\n?', text)
        if not m:
            return text
        entry = ('menuentry "%s" {\n\tlinux\t%s\n\tinitrd\t/live/initrd.img\n}\n'
                 % (ALL_DRIVERS_TITLE, m.group(1).rstrip()))
        new = _PLAIN_INITRD.sub(lambda i: i.group(1) + "/live/initrd-light.img", text)
        at = re.search(r'menuentry\s+"Spectranox \(Light\)".*?\n\}\n', new, re.S) \
            or re.search(r'menuentry\s+"[^"]*Live[^"]*".*?\n\}\n', new, re.S)
        return new[:at.end()] + entry + new[at.end():]
    if norm == "isolinux/live.cfg":
        if ALL_DRIVERS_LABEL in text:
            return text
        block = r'label\s+%s[ \t]*\n(?:[ \t]+[^\n]+\n)+'
        m = re.search(block % "live-amd64", text)
        ap = re.search(r"(?m)^[ \t]+append[ \t]+([^\n]+)$", m.group(0)) if m else None
        if not ap or not _PLAIN_INITRD.search(m.group(0)):
            return text
        entry = ("\nlabel %s\n        menu label Spectranox (all ^drivers at start)\n        linux /live/vmlinuz\n"
                 "        initrd /live/initrd.img\n        append %s\n" % (ALL_DRIVERS_LABEL, ap.group(1).rstrip()))
        new = _PLAIN_INITRD.sub(lambda i: i.group(1) + "/live/initrd-light.img", text)
        at = re.search(block % "live-amd64-light", new) or re.search(block % "live-amd64", new)
        return new[:at.end()].rstrip("\n") + "\n" + entry + new[at.end():]
    return text


def debrand(src, out, assets, version):
    # What goes into every installer start file: without one of them nothing is begun.
    missing = [rel for rel in (NAME_CHECK_SRC, TEXTS_SRC, DISK_CHECK_SRC) if not os.path.isfile(os.path.join(assets, rel))]
    if missing:
        raise SystemExit("ERROR: missing in " + assets + ": " + ", ".join(missing) + " (the installer's user-name check "
                         "and the texts for its steps)")
    os.makedirs(out, exist_ok=True)
    changed, removed = [], []
    live = os.path.join(src, "live")
    plain = {k: os.path.isfile(os.path.join(live, n)) for k, n in (("vmlinuz", "vmlinuz"), ("initrd.img", "initrd.img"))}
    want_light = os.path.isfile(os.path.join(live, "initrd-light.img")) or os.environ.get("SPECTRANOX_WITH_LIGHT_ENTRY") == "1"
    # 1. The boot menus' kernel lines (and the Light entry when initrd-light.img is present).
    referenced = set()
    for path in cfg_files(src):
        rel = os.path.relpath(path, src)
        text = open(path, encoding="utf-8", errors="surrogateescape").read()
        new = VERSIONED.sub(lambda m: f"/live/{m.group(1)}" if plain[m.group(1)] else m.group(0), text)
        if want_light:
            new = with_light_entry(rel, new)
            new = with_light_default(rel, new)
        referenced.update(m.group(0) for m in VERSIONED.finditer(new))
        if new != text:
            put(out, rel, new.encode("utf-8", "surrogateescape"))
            changed.append(rel)
    if os.path.isdir(live):
        for f in sorted(os.listdir(live)):
            if re.fullmatch(r"(vmlinuz|initrd\.img)-\S*kali\S*", f) and f"/live/{f}" not in referenced:
                removed.append(f"live/{f}")
    # 2. GRUB's version text.
    for path in grub_binaries(src):
        rel = os.path.relpath(path, src)
        data = open(path, "rb").read()
        new = patch_version(data)
        if new != data:
            put(out, rel, new)
            changed.append(rel)
    efi = os.path.join(src, "boot/grub/efi.img")
    if os.path.isfile(efi):
        with tempfile.TemporaryDirectory() as tmp:
            img = os.path.join(tmp, "efi.img")
            shutil.copyfile(efi, img)
            listing = mtools("mdir", "-/", "-b", "-i", img, "::").stdout.decode("utf-8", "replace").split()
            touched = False
            for inner in listing:
                inner = inner.strip()
                if not inner or inner.endswith("/") or not re.search(r"\.(efi|EFI|mod|img)$", inner):
                    continue
                local = os.path.join(tmp, "f")
                mtools("mcopy", "-n", "-i", img, inner, local)
                data = open(local, "rb").read()
                new = patch_version(data)
                if new != data:
                    open(local, "wb").write(new)
                    mtools("mcopy", "-o", "-i", img, local, inner)
                    touched = True
            if touched:
                put(out, "boot/grub/efi.img", open(img, "rb").read())
                changed.append("boot/grub/efi.img")
    # 3. The installers: the graphical ones show Spectranox's banner; none fills in the
    #    account; each refuses a user name the copied system already uses, and names its
    #    steps in plain words.
    ours_in_installer = []
    renamed_texts, left_texts = 0, []
    for src_rel, dest_rel, mode in ((NAME_CHECK_SRC, NAME_CHECK, 0o755), (TEXTS_SRC, TEXTS, 0o644), (DISK_CHECK_SRC, DISK_CHECK, 0o755)):
        with open(os.path.join(assets, src_rel), "rb") as fh:
            ours_in_installer.append((dest_rel, fh.read().replace(b"\r\n", b"\n"), mode))
    for rel in INSTALLER_INITRDS:
        path = os.path.join(src, rel)
        if not os.path.isfile(path):
            continue
        with tempfile.TemporaryDirectory() as tmp:
            tree = os.path.join(tmp, "t")
            os.makedirs(tree)
            with gzip.open(path, "rb") as fh:
                subprocess.run(["cpio", "-idm", "--quiet", "--no-absolute-filenames"], input=fh.read(), cwd=tree, check=True)
            touched = False
            graphics = os.path.join(tree, "usr/share/graphics")
            if rel in GTK_INITRDS and os.path.isdir(graphics):
                placed = 0
                for name in BANNERS:
                    ours = os.path.join(assets, "installer", name)
                    if os.path.isfile(ours):
                        shutil.copyfile(ours, os.path.join(graphics, name))
                        os.chmod(os.path.join(graphics, name), 0o644)
                        placed += 1
                if placed:
                    with open(os.path.join(tree, MARKER), "w") as fh:
                        fh.write("Spectranox Security OS installer banner\n")
                    touched = True
            preseed = os.path.join(tree, "preseed.cfg")
            if os.path.isfile(preseed) and not os.path.islink(preseed):
                with open(preseed, encoding="utf-8", errors="surrogateescape", newline="") as fh:
                    old = fh.read()
                new = with_boot_loader_answers(with_disk_check(with_no_network_setup(
                    with_forced_hostname(without_account(old).replace(OLD_HEADER, NEW_HEADER)))))
                if new != old:
                    with open(preseed, "w", encoding="utf-8", errors="surrogateescape", newline="") as fh:
                        fh.write(new)
                    touched = True
            info = os.path.join(tree, "var/lib/dpkg/info")
            for f in sorted(os.listdir(info)) if os.path.isdir(info) else []:
                texts = os.path.join(info, f)
                if not f.endswith(".templates") or os.path.islink(texts) or not os.path.isfile(texts):
                    continue
                with open(texts, "rb") as fh:
                    raw = fh.read()
                try:
                    old = raw.decode("utf-8")
                except UnicodeDecodeError:
                    continue                     # not text this script may rewrite: the check names it
                new, count, still = rewrite_templates(old)
                left_texts += [(rel, name, field) for name, field in still]
                if new != old:
                    with open(texts, "wb") as fh:
                        fh.write(new.encode("utf-8"))
                    renamed_texts += count
                    touched = True
            for dest_rel, data, mode in ours_in_installer:
                dest = os.path.join(tree, dest_rel)
                if os.path.islink(dest):
                    os.unlink(dest)             # never written through a link
                if not os.path.isfile(dest) or open(dest, "rb").read() != data:
                    os.makedirs(os.path.dirname(dest), exist_ok=True)
                    with open(dest, "wb") as fh:
                        fh.write(data)
                    touched = True
                if stat.S_IMODE(os.lstat(dest).st_mode) != mode:
                    os.chmod(dest, mode)        # a start file that has the right text without run permission
                    touched = True
            if not touched:
                continue
            # "." too: the archive's root record gives the installer's / its mode (0755).
            names = subprocess.run("find . | LC_ALL=C sort", shell=True, cwd=tree, capture_output=True, check=True).stdout
            archive = subprocess.run(["cpio", "-o", "-H", "newc", "--quiet"], input=names, cwd=tree, capture_output=True, check=True).stdout
            put(out, rel, gzip.compress(archive, compresslevel=9, mtime=0))
            changed.append(rel)
    # 3b. The installer's packages on the medium: their texts name Spectranox too, and the
    #     package index holds them as they now are.
    written, count, still = rename_medium_packages(src, out)
    changed += written
    renamed_texts += count
    left_texts += still
    # 4. The medium's label.
    info = os.path.join(src, ".disk/info")
    if os.path.isfile(info):
        old = open(info, encoding="utf-8", errors="replace").read()
        stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d-%H:%M")
        new = f"Spectranox Security OS {version} - Live/Install amd64 {stamp}"
        if BASE.search(old) or "Debian" in old:
            put(out, ".disk/info", new.encode())
            changed.append(".disk/info")
    with open(os.path.join(out, ".remove"), "w") as fh:
        fh.write("".join(r + "\n" for r in removed))
    with open(os.path.join(out, ".changed"), "w") as fh:
        fh.write("".join(c + "\n" for c in changed))
    print(f"  [debrand] ISO files: {len(changed)} changed ({', '.join(changed)}); "
          f"{len(removed)} left out ({', '.join(removed) or 'none'})")
    print(f"  [debrand] installer texts: {renamed_texts} given the product's name")
    if left_texts:
        by_text = {}
        for where, name, field in left_texts:
            by_text.setdefault(name, set()).add(field)
        print(f"  [debrand] installer texts left as they are, with an address of the base project ({len(by_text)}): "
              + "; ".join(f"{name} ({', '.join(sorted(fields))})" for name, fields in sorted(by_text.items())))


def digests(path):
    sha, md5 = hashlib.sha256(), hashlib.md5()      # noqa: S324 (md5 only for the legacy list)
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(4 * 1024 * 1024), b""):
            sha.update(chunk)
            md5.update(chunk)
    return {64: sha.hexdigest(), 32: md5.hexdigest()}


def fix_lists(out, lists):
    changed = [l for l in open(os.path.join(out, ".changed")).read().splitlines() if l]
    removed = set(l for l in open(os.path.join(out, ".remove")).read().splitlines() if l)
    cache = {}
    for name in lists:
        if not os.path.isfile(name):
            continue
        lines, n = [], 0
        for line in open(name, encoding="utf-8").read().splitlines():
            digest, sep, rel = line.partition("  ")
            key = rel[2:] if rel.startswith("./") else rel
            if sep and key in removed:
                n += 1
                continue
            if sep and key in changed:
                if key not in cache:
                    cache[key] = digests(os.path.join(out, key))
                new = cache[key].get(len(digest), digest)
                if new != digest:
                    n += 1
                line = new + sep + rel
            lines.append(line)
        with open(name, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
        print(f"  {os.path.basename(name)}: {n} entries made true for the Spectranox files")


def boot_partition(iso):
    """(start, length) in bytes of the partition appended to ISO (MBR partition 2), or None."""
    report = subprocess.run(["xorriso", "-indev", iso, "-report_system_area", "plain"],
                            capture_output=True, text=True).stdout
    for line in report.splitlines():
        m = re.match(r"MBR partition\s*:\s*2\s+0x[0-9a-fA-F]+\s+0x[0-9a-fA-F]+\s+(\d+)\s+(\d+)\s*$", line)
        if m:
            return int(m.group(1)) * 512, int(m.group(2)) * 512
    return None


def check_partition(tree, iso):
    found = []
    where = boot_partition(iso)
    efi = os.path.join(tree, "boot/grub/efi.img")
    if where is None or not os.path.isfile(efi):
        return found
    with open(efi, "rb") as fh:
        img = fh.read()
    with open(iso, "rb") as fh:
        fh.seek(where[0])
        part = fh.read(where[1])
    if part[:len(img)] != img or part[len(img):].strip(b"\0"):
        found.append("the partition a USB stick boots from (MBR partition 2) is not the ISO's /boot/grub/efi.img")
    return found


def medium_packages(tree):
    """The installer's packages on the medium (pool-udeb), which it loads as it goes:
    ([(file name, control fields, its paths, its templates)], [what could not be read])."""
    pool = os.path.join(tree, "pool-udeb")
    udebs = []
    if os.path.isdir(pool):
        for dp, _ds, fs in os.walk(pool):
            udebs += [os.path.join(dp, f) for f in fs if f.endswith(".udeb") and os.path.isfile(os.path.join(dp, f))]
    if udebs and not shutil.which("dpkg-deb"):
        return [], ["the installer's packages on the medium (pool-udeb) cannot be read here (no dpkg-deb): their steps, "
                    "texts and menu items are not checked"]
    found, unread = [], []
    for path in sorted(udebs):
        f = os.path.basename(path)
        listing = subprocess.run(["dpkg-deb", "-c", path], capture_output=True)
        control = subprocess.run(["dpkg-deb", "--ctrl-tarfile", path], capture_output=True)
        texts = {}
        try:
            with tarfile.open(fileobj=io.BytesIO(control.stdout)) as tar:
                for member in tar:
                    name = member.name[2:] if member.name.startswith("./") else member.name
                    if name in ("control", "templates") and member.isfile():
                        texts[name] = tar.extractfile(member).read().decode("utf-8", "replace")
        except (tarfile.TarError, EOFError, OSError):
            texts = {}
        if listing.returncode or control.returncode or "control" not in texts:
            unread.append(f"the installer's package {os.path.relpath(path, tree)} cannot be read: its steps, texts and menu "
                          "item are not checked")
            continue
        names = []
        for line in listing.stdout.decode("utf-8", "replace").splitlines():
            parts = line.split(None, 5)
            if len(parts) == 6:
                name = parts[5]
                if parts[0][:1] in "lh":            # a link: "name -> target", "name link to target"
                    name = name.split(" -> " if parts[0][0] == "l" else " link to ")[0]
                names.append(name[2:] if name.startswith("./") else name)
        found.append((f, control_fields(texts["control"]), names, template_fields(texts.get("templates", ""))))
    return found, unread


def check(tree, iso=None):
    found = []
    for path in cfg_files(tree):
        text = open(path, encoding="utf-8", errors="surrogateescape").read()
        for m in VERSIONED.finditer(text):
            found.append(f"boot menu {os.path.relpath(path, tree)} names {m.group(0)}")
        if "/live/initrd-light.img" in text and not os.path.isfile(os.path.join(tree, "live/initrd-light.img")):
            found.append(f"boot menu {os.path.relpath(path, tree)} names /live/initrd-light.img, which is not on the ISO")
        norm = os.path.relpath(path, tree).replace("\\", "/")
        if norm in ("boot/grub/grub.cfg", "isolinux/live.cfg") and os.path.isfile(os.path.join(tree, "live/initrd-light.img")):
            first = re.search(r"(?m)^[ \t]*initrd[ \t]+(/live/\S+)", text)
            if first and first.group(1) != "/live/initrd-light.img":
                found.append(f"boot menu {norm}: its first entry starts {first.group(1)}, which a computer with "
                             "1 GB of memory cannot start (the light start-up file is on the ISO)")
    live = os.path.join(tree, "live")
    if os.path.isdir(live):
        found += [f"file /live/{f}" for f in sorted(os.listdir(live)) if "kali" in f.lower()]
    for path in grub_binaries(tree):
        if GRUB_VERSION.search(open(path, "rb").read()):
            found.append(f"GRUB version text with the base system's suffix in {os.path.relpath(path, tree)}")
    efi = os.path.join(tree, "boot/grub/efi.img")
    if os.path.isfile(efi):
        with tempfile.TemporaryDirectory() as tmp:
            for inner in mtools("mdir", "-/", "-b", "-i", efi, "::").stdout.decode("utf-8", "replace").split():
                if re.search(r"\.(efi|EFI)$", inner):
                    local = os.path.join(tmp, "f")
                    mtools("mcopy", "-n", "-i", efi, inner, local)
                    if GRUB_VERSION.search(open(local, "rb").read()):
                        found.append(f"GRUB version text with the base system's suffix in efi.img:{inner}")
    medium, unread = medium_packages(tree)
    found += unread
    for rel in INSTALLER_INITRDS:
        path = os.path.join(tree, rel)
        if not os.path.isfile(path):
            continue
        try:
            with gzip.open(path, "rb") as fh:
                data = fh.read()
        except (OSError, EOFError):
            found.append(f"the installer image ({rel}) is not a readable gzip file")
            continue
        listing = subprocess.run(["cpio", "-it", "--quiet"], input=data, capture_output=True).stdout.decode("utf-8", "replace")
        names = [n[2:] if n.startswith("./") else n for n in listing.split("\n") if n]
        if rel in GTK_INITRDS and MARKER not in names:
            found.append(f"the graphical installer ({rel}) shows the base system's banner")
        answered, own, answer_text = set(), [], None
        with tempfile.TemporaryDirectory() as tmp:
            wanted = ("preseed.cfg", NAME_CHECK, "var/lib/dpkg/info/*.templates", "var/lib/dpkg/status")
            subprocess.run(["cpio", "-idm", "--quiet", "--no-absolute-filenames", *wanted, *("./" + w for w in wanted)],
                           input=data, cwd=tmp, capture_output=True)
            preseed = os.path.join(tmp, "preseed.cfg")
            if not os.path.isfile(preseed) or os.path.islink(preseed):
                found.append(f"the installer ({rel}) has no answer file (/preseed.cfg): nothing locks root, and it would "
                             "ask for a root password")
            else:
                text = open(preseed, encoding="utf-8", errors="replace", newline="").read()
                every, bad = read_answers(text)
                if bad is not None:
                    found.append(f"the installer ({rel}) cannot read line {bad + 1} of its answer file (/preseed.cfg): it "
                                 "stops there with an error and takes none of the answers after that line")
                if any(question in ACCOUNT for _n, _o, question, _t, _v in every):
                    found.append(f"the installer ({rel}) fills in the account itself (passwd/ answers in /preseed.cfg)")
                found += [f"the installer ({rel}) {fault}" for fault in root_faults(text)]
                answered = {question for _n, _o, question, kind, _v in taken_answers(text) if kind != "seen"}
                answer_text = text
            check = os.path.join(tmp, NAME_CHECK)
            if not os.path.isfile(check) or os.path.islink(check) or not os.stat(check).st_mode & 0o100:
                found.append(f"the installer ({rel}) lacks the check that refuses a user name the system already uses")
            templates = {}
            info = os.path.join(tmp, "var/lib/dpkg/info")
            for f in sorted(os.listdir(info)) if os.path.isdir(info) else []:
                if f.endswith(".templates") and os.path.isfile(os.path.join(info, f)):
                    templates.update(template_fields(open(os.path.join(info, f), encoding="utf-8", errors="replace").read()))
            status = os.path.join(tmp, "var/lib/dpkg/status")
            if os.path.isfile(status) and not os.path.islink(status):
                own = [control_fields(stanza) for stanza in
                       re.split(r"\n[ \t]*\n", open(status, encoding="utf-8", errors="replace").read()) if stanza.strip()]
        # What it shows of its own: its steps, its texts, the items of its main menu; then the
        # same for each package it loads from the medium.
        titles = set(templates).union(*(texts for _f, _control, _paths, texts in medium))
        found += step_faults(rel, names, templates)
        found += text_faults(rel, templates, answered)
        found += name_faults(rel, templates, answered)
        found += menu_faults(rel, own, titles)
        if answer_text is not None:
            found += [f"the installer ({rel}) {fault}" for fault in hostname_faults(answer_text, titles)]
            found += [f"the installer ({rel}) {fault}" for fault in network_setup_faults(answer_text, titles)]
        found += [f"the installer ({rel}) {fault}" for fault in
                  loading_faults(templates, [control.get("Package", "") or udeb for udeb, control, _paths, _texts in medium])]
        for udeb, control, paths, texts in medium:
            where = f" (from {udeb})"
            found += step_faults(rel, paths, set(templates) | set(texts), where=where)
            found += text_faults(rel, texts, answered, where=where)
            found += name_faults(rel, texts, answered, where=where)
            found += menu_faults(rel, [control], titles, where=where)
    found += index_faults(tree)
    info = os.path.join(tree, ".disk/info")
    if os.path.isfile(info) and BASE.search(open(info, encoding="utf-8", errors="replace").read()):
        found.append("the medium's label (.disk/info) names the base system")
    # The ISO's checksum lists: no line for a file that is not there, and a true line for
    # every file this script may change (the big files are held elsewhere).
    mine = re.compile(r"(boot/grub/.*\.cfg|isolinux/.*\.cfg|EFI/boot/[^/]+|boot/grub/[^/]+-(efi|pc)/[^/]+|"
                      r"boot/grub/efi\.img|install[^/]*/(gtk/)?initrd\.gz|\.disk/info|pool-udeb/.*\.udeb|dists/.*)")
    for name in ("sha256sum.txt", "md5sum.txt"):
        listing = os.path.join(tree, name)
        if not os.path.isfile(listing):
            continue
        for line in open(listing, encoding="utf-8", errors="replace").read().splitlines():
            digest, sep, rel = line.partition("  ")
            if not sep:
                continue
            key = rel[2:] if rel.startswith("./") else rel
            path = os.path.join(tree, key)
            if not os.path.isfile(path):
                found.append(f"{name} names {rel}, which is not on the ISO")
            elif mine.fullmatch(key) and digests(path).get(len(digest)) != digest:
                found.append(f"{name}: the line for {rel} does not match the file")
    if iso:
        found += check_partition(tree, iso)
    return found


def main(argv):
    if argv[:1] == ["--check"] and len(argv) in (2, 3):
        for line in check(argv[1], argv[2] if len(argv) == 3 else None):
            print(line)
        return 0
    if argv[:1] == ["--fix-lists"] and len(argv) >= 3:
        fix_lists(argv[1], argv[2:])
        return 0
    if len(argv) == 4:
        debrand(*argv)
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
