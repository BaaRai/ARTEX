#!/usr/bin/env python3
"""Builds llm/arsenal/tools.json, the tool list that spectranox-arsenal reads.

Inputs (a folder given with --src, by default reports/tool-collections-2027-01-01/sources):
  catalog/<system>.json        the tool lists read from each system's official sources
  recipes/<group>.json         install recipes, each one tried for real in a test copy of the OS
  recipes/*-features.json      features of other systems and what Spectranox has for them
  analysis/installed.txt       packages in the image the list is built for
  analysis/available.txt       package names the package source offers
  analysis/commands.txt        commands in the image
  analysis/kali-meta-members.txt, kali-tool-desc.txt   the members of the full tool sets

The collections are named by purpose. Which system a collection mirrors is written in the report
(reports/tool-collections-2027-01-01), not in the file the OS ships.
"""
from __future__ import annotations

import argparse
import collections
import json
import re
import sys
from pathlib import Path

COLLECTIONS = {
    "pentest":    {"title": "Penetration testing, the full set", "src": "kali"},
    "pentest-2":  {"title": "Penetration testing, second set", "src": "parrot"},
    "malware":    {"title": "Malware analysis and reverse engineering", "src": "remnux"},
    "lab":        {"title": "Security lab and teaching tools", "src": "fedora-lab"},
    "audit":      {"title": "Security audit and assessment", "src": "backbox"},
    "privacy":    {"title": "Privacy and anonymity", "src": "tails"},
    "isolation":  {"title": "Compartments and isolation", "src": "qubes"},
    "monitoring": {"title": "Network monitoring and defence", "src": "security-onion"},
    "system":     {"title": "System security and administration", "src": "arch"},
}
BY_SRC = {v["src"]: k for k, v in COLLECTIONS.items()}
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9.+_-]{0,80}$")
FETCH_ROUTES = ("pip", "npm", "gem", "go", "git", "script", "binary")
RECIPE_KEYS = ("pip", "pip_extra", "npm", "gem", "gem_version", "go", "git", "git_ref", "build", "url", "sha256",
               "unpack", "entry", "interpreter", "apt_deps", "commands", "check", "check_rc", "size_mb", "note",
               "extra_files", "files", "needs_recipe")


# Found by starting every newly installed tool in the test copy (2027-01-01).
START_TEST = {
    "sqlsus": {"apt_extra": ["libswitch-perl"]},
    "multiforcer": {"limits": "Does not start: its package needs an old screen library that the package source no longer has."},
    "ftester": {"limits": "Its sending part starts; its listening part (ftestd) needs a Perl module that is not packaged."},
    "witnessme": {"limits": "The main command works; its small database viewer (wmdb) needs a Python module that is not packaged."},
    "tftpd32": {"limits": "A Windows program: it needs Wine, which Spectranox does not install by itself."},
    "hunt": {"limits": "The main command works; its old helper transproxy needs a firewall program that no longer exists."},
}

# Packages the test install kept out or could not take (2027-01-01), by reason.
SERVICE = "Not in the tested set: it switches on a service or a daily job by itself. You can still install it yourself."
DESKTOP = "Not in the tested set: it replaces a part of the Spectranox desktop (the sign-in screen, the screen lock or the start-up files)."
APT_NOTES = {
    **{p: {"limits": SERVICE} for p in ("apparmor-profiles", "chkrootkit", "clamav", "clamtk", "fail2ban", "ferm", "memlockd",
                                         "ntpsec", "ollydbg", "psad", "rkhunter", "tripwire", "usbguard", "logwatch")},
    **{p: {"limits": DESKTOP} for p in ("cinnamon-screensaver", "gdm3", "gnome-control-center", "gnome-shell", "gtklock",
                                         "i3lock", "light-locker", "mate-screensaver", "xscreensaver", "dracut")},
    "suricata": {"limits": "Cannot be on the computer together with unblob: the two need different versions of one library."},
    "unblob": {"limits": "Cannot be on the computer together with suricata: the two need different versions of one library."},
    "ettercap-text-only": {"apt": "ettercap-graphical"},
    "iputils-arping": {"apt": "arping"},
    "krbrelayx": {"none": "its package clashes with a program that is already part of the system"},
    "zeditor": {"none": "its package clashes with a program that is already part of the system"},
    "sip-tester": {"none": "its package clashes with a program that is already part of the system"},
    "zeek": {"none": "the package in the package source cannot be installed on this system; get zeek-8.0 instead"},
    "libvirt-daemon-system": {"none": "its package cannot be installed beside the system's current virtual-machine programs"},
    "mkosi": {"none": "its package needs start-up files that would replace the system's own"},
    "xen-hypervisor-4.20-amd64": {"none": "it replaces the way the computer starts; Spectranox does not run on it"},
}

PROOF_REASONS = {
    "clamui": "it needs a virus scanner service that Spectranox keeps out of the system",
    "osquery--osquery-manager": "it only installs as a system package of its maker, outside the tool folder",
}


def norm(text: str) -> str:
    return re.sub(r"[^a-z0-9+.-]", "-", (text or "").strip().lower()).strip("-")[:80]


def load(path: Path):
    if not path.exists():
        return []
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except ValueError as exc:
        print(f"WARNING: {path.name} is not valid JSON ({exc}); left out", file=sys.stderr)
        return []


def plain_reason(verified: str) -> str:
    reason = re.sub(r"^(failed|skipped|needs-apt)\s*:\s*", "", verified or "").strip()
    return (reason[:1].lower() + reason[1:])[:160] if reason else "it could not be brought over"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--src", default=str(Path(__file__).resolve().parents[2] / "reports" / "tool-collections-2027-01-01" / "sources"))
    parser.add_argument("--out", default=str(Path(__file__).resolve().parents[2] / "llm" / "arsenal" / "tools.json"))
    args = parser.parse_args()
    src = Path(args.src)
    installed = set((src / "analysis/installed.txt").read_text().split())
    available = set((src / "analysis/available.txt").read_text().split())
    commands = set((src / "analysis/commands.txt").read_text().split())
    after = src / "analysis/pkgs-after.txt"          # the packages in the test copy after the full install
    tested = set(after.read_text().split()) if after.exists() else set()
    tools: dict[str, dict] = {}

    def add(system: str, name: str, desc: str, guesses: list, extra: dict | None = None) -> dict | None:
        key = norm(name)
        if not key or not NAME_RE.fullmatch(key):
            return None
        tool = tools.setdefault(key, {"desc": "", "in": []})
        group = BY_SRC[system]
        if group not in tool["in"]:
            tool["in"].append(group)
        if desc and not tool["desc"]:
            tool["desc"] = " ".join(desc.split())[:180]
        for guess in guesses:
            guess = norm(guess or "")
            if guess and guess in available and "apt" not in tool:
                tool["apt"] = guess
        for a, b in (("upstream", "home"), ("home", "home"), ("licence", "licence")):
            value = (extra or {}).get(a)
            if value and value != "unknown" and b not in tool:
                tool[b] = value
        cmds = (extra or {}).get("commands")
        if isinstance(cmds, list) and cmds and "cmds" not in tool:
            tool["cmds"] = [c for c in cmds if isinstance(c, str)][:12]
        return tool

    # the full tool sets: every member package of the meta packages
    desc, home = {}, {}
    for line in (src / "analysis/kali-tool-desc.txt").read_text(encoding="utf-8", errors="replace").splitlines():
        parts = line.split("\t")
        if len(parts) == 3 and parts[1] == "HOME":
            home[parts[0]] = parts[2]
        elif len(parts) == 2:
            desc[parts[0]] = parts[1]
    for line in (src / "analysis/kali-meta-members.txt").read_text().splitlines():
        meta, _, member = line.partition(" ")
        if not member or member.startswith("kali-") or member not in available:
            continue
        add("kali", member, desc.get(member, ""), [member], {"home": home.get(member)})
    lists = Path(__file__).resolve().parents[1] / "package-lists"
    for name in ("parrot-compat-core.list.chroot", "parrot-compat-extra.list.chroot"):
        for line in (lists / name).read_text().splitlines():
            line = line.split("#")[0].strip()
            if line:
                add("parrot", line, desc.get(line, ""), [line])
    for rec in load(src / "catalog/remnux.json"):
        if rec.get("role") in ("dependency", "docs-only"):
            continue
        add("remnux", rec["name"], rec.get("what"), [rec.get("apt"), rec["name"]], rec)
    for system, file in (("fedora-lab", "fedora-security-lab.json"), ("backbox", "backbox.json")):
        for rec in load(src / "catalog" / file):
            if rec.get("current") is False:
                continue
            add(system, rec["name"], rec.get("what"), [rec.get("debian_guess"), rec.get("native_pkg"), rec["name"]], rec)
    for system, file in (("security-onion", "security-onion.json"), ("arch", "arch.json")):
        for rec in load(src / "catalog" / file):
            tool = add(system, rec["name"], rec.get("what"), [rec.get("debian_guess"), rec["name"]], rec)
            if tool is not None and rec.get("type") == "command" and system == "security-onion":
                tool["_so_command"] = True
    for system, file in (("tails", "tails.json"), ("qubes", "qubes.json")):
        for rec in load(src / "catalog" / file):
            tool = add(system, rec["name"], rec.get("what"), [rec.get("debian_pkg"), rec["name"]], rec)
            if tool is not None and rec.get("type") == "feature":
                tool["_feature"] = True

    # recipes that were tried for real
    recipe_count = collections.Counter()
    for file in sorted((src / "recipes").glob("*.json")):
        if file.name.endswith("-features.json") or file.name == "so-commands.json":
            continue
        for rec in load(file):
            if not isinstance(rec, dict) or not rec.get("name"):
                continue
            key = norm(rec["name"])
            tool = tools.get(key)
            if tool is None and rec.get("extra_entry") and NAME_RE.fullmatch(key):
                groups = [BY_SRC[s] for s in rec.get("from", []) if s in BY_SRC]
                if groups:                      # a tool the recipes need that no list named
                    tool = tools.setdefault(key, {"desc": rec.get("desc", "")[:180], "in": groups})
            if tool is None:
                continue
            verified = str(rec.get("verified", ""))
            route = rec.get("route")
            if rec.get("desc") and not tool["desc"]:
                tool["desc"] = rec["desc"][:180]
            for a in ("home", "licence"):
                if rec.get(a) and rec[a] != "unknown":
                    tool.setdefault(a, rec[a])
            if route == "apt" and norm(rec.get("apt", "")) in available:
                tool["apt"] = norm(rec["apt"])
                recipe_count["package under another name"] += 1
            elif route in FETCH_ROUTES and verified.startswith("ok"):
                tool["route"] = route
                for k in RECIPE_KEYS:
                    if rec.get(k) not in (None, "", [], {}):
                        tool[k] = rec[k]
                # a fetched tool's commands come from its recipe (a name -> target map); a command-less
                # library keeps none, so drop any list the catalogue left behind
                if not isinstance(tool.get("commands"), dict):
                    tool["commands"] = {}
                recipe_count["recipe proven"] += 1
            else:
                tool["_why"] = plain_reason(verified) if verified else "no working way to install it was found"
                if rec.get("note"):
                    tool["note"] = str(rec["note"])[:200]
                recipe_count["recipe not working"] += 1

    # the proof run: every recipe was fetched with the real engine in the test copy; one that
    # did not fetch and start there is not offered
    proof_failed = {}
    for file in sorted((src / "proof").glob("result-*.tsv")):
        for line in file.read_text(encoding="utf-8").splitlines():
            parts = line.split("\t")
            if len(parts) >= 6:
                proof_failed[parts[0]] = parts[1] != "ok"
    for key, tool in tools.items():
        if tool.get("route") in FETCH_ROUTES and proof_failed.get(key, True):
            for k in RECIPE_KEYS + ("route",):
                tool.pop(k, None)
            tool["_why"] = PROOF_REASONS.get(key, "its recipe did not fetch and start in the test of the whole list")
            recipe_count["recipe proven"] -= 1
            recipe_count["recipe failed the engine proof"] += 1

    # features of other systems
    for file in sorted((src / "recipes").glob("*-features.json")):
        for rec in load(file):
            if not isinstance(rec, dict) or not rec.get("name"):
                continue
            tool = tools.get(norm(rec["name"]))
            if tool is None:
                continue
            status = rec.get("status")
            if rec.get("what") and not tool["desc"]:
                tool["desc"] = rec["what"][:180]
            if status in ("already-there", "built-now", "partly") and rec.get("spectranox"):
                tool["route"] = "feature"
                tool["spectranox"] = str(rec["spectranox"])[:160]
                if rec.get("differs"):
                    tool["differs"] = str(rec["differs"])[:240]
            else:
                tool["_why"] = (rec.get("differs") or "it needs the other system's own base")[:200]
    so_commands = {norm(r.get("name", "")): r for r in load(src / "recipes/so-commands.json") if isinstance(r, dict)}

    # decide the route of everything that has none yet
    for key, tool in tools.items():
        so = so_commands.get(key)
        if "route" in tool:
            pass
        elif tool.get("apt"):
            tool["route"] = "apt"
        elif key in commands or any(c in commands for c in tool.get("cmds", [])):
            tool["route"] = "base"
        elif so is not None and so.get("portable") == "yes" and so.get("equivalent"):
            tool["route"] = "feature"
            tool["spectranox"] = str(so["equivalent"])[:160]
            tool["differs"] = "The same job with plain commands on one computer, without the server platform."
        else:
            tool["route"] = "none"
            if tool.get("_so_command"):
                tool["why"] = "it only manages the server platform it comes from"
            elif tool.get("_feature"):
                tool["why"] = tool.get("_why") or "it needs the other system's own base"
            else:
                tool["why"] = tool.get("_why") or "it is not in the package source and no working recipe exists yet"
        if tool.get("route") == "apt" and tool.get("apt") in installed:
            tool["shipped"] = True
        if "cmds" in tool and "commands" not in tool:
            tool["commands"] = tool["cmds"]
        for junk in ("cmds", "_why", "_feature", "_so_command"):
            tool.pop(junk, None)
        if not tool["desc"]:
            tool["desc"] = key
        for k, v in START_TEST.get(key, {}).items():
            tool[k] = v
        if tool.get("route") == "apt":
            note = APT_NOTES.get(tool["apt"], {})
            if "none" in note:
                tool["route"], tool["why"] = "none", note["none"]
                tool.pop("apt", None)
            else:
                tool.update(note)
                if tool["apt"] in installed:
                    tool["shipped"] = True
                elif tested and tool["apt"] not in tested and "limits" not in tool:
                    tool["limits"] = "Not tried in the test install."
        # the base system's name is not shown where users look
        for field in ("desc", "note", "differs", "why", "spectranox"):
            if isinstance(tool.get(field), str):
                tool[field] = re.sub(r"\bKali(?: Linux)?\b", "the base system", tool[field])

    # Words of other systems, in what a user reads: a rebuilt feature is described in Spectranox's own
    # words (a "box", not a "qube"), and no entry carries the base system's name.
    words = [(r"\bQubes OS\b", "the compartment system"), (r"\bQubes\b", "the compartment system"),
             (r"\bqubes\b", "boxes"), (r"\bqube\b", "box"), (r"\bfull dom0 access\b", "full access to the main system"), (r"\bdom0\b", "the main system"),
             (r"\bTails\b", "the original live system"), (r"\bWhonix\b", "the Tor gateway system"),
             (r"\bSecurity Onion\b", "the monitoring platform")]
    renames = [("for-qubes", "for-boxes"), ("qubes-", "boxes-"), ("-qubes", "-boxes"), ("qube", "box"),
               ("dom0", "main-system"), ("whonix", "tor-gateway"), ("about-tails", "about-the-system"),
               ("tails-cloner", "system-cloner"), ("tails-upgrader", "system-upgrader")]
    cleaned: dict[str, dict] = {}
    for key, tool in tools.items():
        if re.search(r"(^|-)kali(-|$)", key):
            continue                              # a part of the base system, not a tool
        for field in ("desc", "differs", "why", "spectranox", "limits"):
            if isinstance(tool.get(field), str):
                for pattern, word in words:
                    tool[field] = re.sub(pattern, word, tool[field])
                tool[field] = tool[field][:1].upper() + tool[field][1:] if field == "desc" else tool[field]
        new_key = key
        if tool["route"] not in FETCH_ROUTES and key != "tailscale":
            for a, b in renames:
                new_key = new_key.replace(a, b)
        if new_key in cleaned or (new_key != key and new_key in tools):
            new_key = key
        cleaned[new_key] = tool
    tools = cleaned

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    shipped = {"collections": {k: {"title": v["title"]} for k, v in COLLECTIONS.items()},
               "tools": dict(sorted(tools.items()))}
    out.write_text(json.dumps(shipped, indent=0, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8", newline="\n")

    # the count table for the report
    print(f"{'collection':12} {'mirrors':15} {'tools':>6} {'in image':>9} {'package':>8} {'recipe':>7} {'feature':>8} {'cannot':>7}")
    total = collections.Counter()
    for key, group in COLLECTIONS.items():
        c = collections.Counter()
        for tool in tools.values():
            if key in tool["in"]:
                r = tool["route"]
                c["image" if (r == "base" or tool.get("shipped")) else "package" if r == "apt" else
                  "recipe" if r in FETCH_ROUTES else "feature" if r == "feature" else "cannot"] += 1
        n = sum(c.values())
        print(f"{key:12} {group['src']:15} {n:6} {c['image']:9} {c['package']:8} {c['recipe']:7} {c['feature']:8} {c['cannot']:7}")
    c = collections.Counter()
    for tool in tools.values():
        r = tool["route"]
        c["image" if (r == "base" or tool.get("shipped")) else "package" if r == "apt" else
          "recipe" if r in FETCH_ROUTES else "feature" if r == "feature" else "cannot"] += 1
    print(f"{'all, each tool once':28} {len(tools):6} {c['image']:9} {c['package']:8} {c['recipe']:7} {c['feature']:8} {c['cannot']:7}")
    print("recipes:", dict(recipe_count), "| file:", out, f"{out.stat().st_size // 1024} KB")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
