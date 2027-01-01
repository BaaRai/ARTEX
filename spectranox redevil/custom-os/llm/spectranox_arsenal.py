#!/usr/bin/env python3
"""
Spectranox OS: the tool collections ("arsenal")
===============================================

One list of every security tool that the well-known security systems ship, and one way to get any
of them onto this computer. A tool is either already in the system, comes from the system's own
package source, or is fetched from its makers by a recipe (a Python package, a Node package, a Ruby
gem, a Go program, a source repository, a single script, a release file). Tools that cannot run
here are in the list too, with the reason.

    spectranox-arsenal collections            the collections and how much of each is here
    spectranox-arsenal list [COLLECTION]      the tools of a collection
    spectranox-arsenal search WORD            find a tool by name or purpose
    spectranox-arsenal info TOOL              everything known about one tool
    spectranox-arsenal install TOOL...        get tools (needs sudo and the internet)
    spectranox-arsenal install --collection C get a whole collection
    spectranox-arsenal remove TOOL            take a fetched tool away again
    spectranox-arsenal status                 what was fetched on this computer

Rules of the engine
- A recipe is data in a root-owned file that ships with the system. Nothing is fetched until the
  user asks. Every download has a fixed version; single files and release files also have a
  SHA-256 that must match, or the file is thrown away.
- Everything fetched lives in one folder per tool under /opt/spectranox-tools and is never mixed
  into the system's own Python, Node, Ruby or Go. Commands are small starters in
  /opt/spectranox-tools/bin, which is on the PATH.
- What a user sees is plain words. Paths, addresses and error texts of the system go to the
  root-only detail log.

Standard library only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import urllib.request
import zipfile
from pathlib import Path
from typing import Any, Callable

DATA_DIRS = [
    Path(os.environ["SPECTRANOX_ARSENAL_DATA"]) if os.environ.get("SPECTRANOX_ARSENAL_DATA") else None,
    Path("/usr/local/lib/spectranox/arsenal"),
    Path(__file__).resolve().parent / "arsenal",
]
TOOLS_ROOT = Path(os.environ.get("SPECTRANOX_TOOLS_ROOT", "/opt/spectranox-tools"))
STATE_FILE = Path(os.environ.get("SPECTRANOX_ARSENAL_STATE", "/var/lib/spectranox/arsenal/fetched.json"))

NAME_RE = re.compile(r"^[a-z0-9][a-z0-9.+_-]{0,80}$")
COMMAND_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+_-]{0,80}$")
ROUTES = ("apt", "pip", "npm", "gem", "go", "git", "script", "binary")

MSG_LIST_MISSING = "The tool list is missing on this computer. Update or reinstall Spectranox."
MSG_LIST_DAMAGED = "The tool list is damaged on this computer. Update or reinstall Spectranox."
MSG_NOT_KNOWN = "No tool with that name is in the collections. Try: spectranox-arsenal search WORD"
MSG_NEEDS_ROOT = "Getting or removing tools changes the system. Run the same command with sudo in front."
MSG_NO_INTERNET = "The download did not work. Check the internet connection and try again."
MSG_WRONG_FILE = "The downloaded file is not the one this tool was checked with, so it was thrown away."
MSG_STOPPED = "That did not work because of a problem on this computer. Try again."
MSG_TOO_SLOW = "This step took too long and was stopped. Check the internet connection and try again."


class ArsenalError(Exception):
    """A fault whose text is one plain sentence that may be shown to the user."""


_GUARD: list = []


def _detail(code: str, detail: str = "") -> None:
    """Keep the detail of a fault for root. Never raises, never prints."""
    try:
        if not _GUARD:
            import importlib.util
            found = None
            for folder in (Path("/usr/local/lib/spectranox"), Path(__file__).resolve().parent):
                candidate = folder / "spectranox_guard.py"
                if candidate.is_file():
                    spec = importlib.util.spec_from_file_location("spectranox_guard", candidate)
                    found = importlib.util.module_from_spec(spec)
                    spec.loader.exec_module(found)
                    break
            _GUARD.append(found)
        if _GUARD[0] is not None:
            _GUARD[0].detail_log("arsenal", code, detail[-4000:])
    except Exception:
        pass


# ---------------------------------------------------------------------------------------------
# The list
# ---------------------------------------------------------------------------------------------
_CACHE: dict[str, Any] = {}


def data_dir() -> Path:
    for folder in DATA_DIRS:
        if folder and (folder / "tools.json").is_file():
            return folder
    _detail("list_missing", "tools.json not found in: " + ", ".join(str(f) for f in DATA_DIRS if f))
    raise ArsenalError(MSG_LIST_MISSING)


def _load(name: str) -> Any:
    if name not in _CACHE:
        path = data_dir() / name
        try:
            with open(path, encoding="utf-8") as handle:
                _CACHE[name] = json.load(handle)
        except (OSError, ValueError) as exc:
            _detail("list_damaged", f"{path}: {type(exc).__name__}: {exc}")
            raise ArsenalError(MSG_LIST_DAMAGED) from None
    return _CACHE[name]


def tools() -> dict[str, dict]:
    loaded = _load("tools.json")
    if not isinstance(loaded, dict) or not isinstance(loaded.get("tools"), dict):
        raise ArsenalError(MSG_LIST_DAMAGED)
    return loaded["tools"]


def collections() -> dict[str, dict]:
    loaded = _load("tools.json")
    return loaded.get("collections", {}) if isinstance(loaded, dict) else {}


def state() -> dict[str, Any]:
    try:
        with open(STATE_FILE, encoding="utf-8") as handle:
            loaded = json.load(handle)
        return loaded if isinstance(loaded, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_state(new: dict[str, Any]) -> None:
    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    tmp = STATE_FILE.with_suffix(".tmp")
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(new, handle, indent=1, sort_keys=True)
    os.replace(tmp, STATE_FILE)
    try:                                    # every user may read what was fetched
        STATE_FILE.parent.chmod(0o755)
        STATE_FILE.chmod(0o644)
    except OSError:
        pass


def _open_for_all(folder: Path) -> None:
    """Root fetched it; every user of the computer must be able to read and start it (seen on a real
    start of run 42: with root's strict file rights a fetched tool gave "Permission denied")."""
    try:
        for base in (TOOLS_ROOT, TOOLS_ROOT / "bin"):
            if base.is_dir():
                base.chmod(0o755)
        for root, dirs, files in os.walk(folder):
            for name in dirs + files:
                path = os.path.join(root, name)
                if os.path.islink(path):
                    continue
                mode = os.stat(path).st_mode & 0o777
                wanted = (mode | 0o444 | (0o111 if mode & 0o100 or os.path.isdir(path) else 0)) & ~0o022
                if wanted != mode:
                    os.chmod(path, wanted)
        folder.chmod(0o755)
    except OSError as exc:
        _detail("rights", f"{folder}: {type(exc).__name__}: {exc}")


_INSTALLED: set[str] | None = None


def _installed_packages() -> set[str]:
    """Every installed package, asked once (asking the package system about each tool on its own took
    177 seconds for the overview on a one-processor computer: seen on a real start of run 42)."""
    global _INSTALLED
    if _INSTALLED is None:
        found: set[str] = set()
        try:
            done = subprocess.run(["dpkg-query", "-W", "-f", "${db:Status-Abbrev} ${Package}\n"],
                                  capture_output=True, text=True, timeout=120)
            for line in done.stdout.splitlines():
                state_letters, _, package = line.partition(" ")
                if state_letters.startswith("ii") or state_letters.startswith("hi"):
                    found.add(package.strip())
        except (OSError, subprocess.SubprocessError):
            pass
        _INSTALLED = found
    return _INSTALLED


def _package_installed(package: str) -> bool:
    return package in _installed_packages()


def _forget_installed() -> None:
    global _INSTALLED
    _INSTALLED = None


def where(name: str, record: dict, fetched: dict | None = None) -> str:
    """One of: here, package, fetch, feature, no. ("here" = usable on this computer now)"""
    fetched = state() if fetched is None else fetched
    route = record.get("route")
    if name in fetched:
        return "here"
    if route == "base":
        return "here"
    if route == "apt":
        return "here" if _package_installed(record.get("apt", "")) else "package"
    if route == "feature":
        return "feature"
    if route in ROUTES:
        return "fetch"
    return "no"


WHERE_WORDS = {"here": "on this computer", "package": "ready to install", "fetch": "ready to fetch",
               "feature": "part of Spectranox", "no": "cannot run here"}


def search(word: str, limit: int = 60) -> list[tuple[str, dict]]:
    needle = (word or "").strip().lower()
    if not needle:
        return []
    first, rest = [], []
    for name, record in tools().items():
        if needle in name:
            first.append((name, record))
        elif needle in (record.get("desc") or "").lower():
            rest.append((name, record))
    first.sort(key=lambda item: (item[0] != needle, len(item[0]), item[0]))
    return (first + sorted(rest))[:limit]


# ---------------------------------------------------------------------------------------------
# Running things
# ---------------------------------------------------------------------------------------------
def _run(command: list[str], *, cwd: str | None = None, env: dict | None = None,
         timeout: int = 1800) -> tuple[int, str]:
    try:
        done = subprocess.run(command, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout,
                              stdin=subprocess.DEVNULL, errors="replace")
        return done.returncode, ((done.stdout or "") + (done.stderr or ""))[-4000:]
    except subprocess.TimeoutExpired:
        return 124, "timeout"
    except OSError as exc:
        return 127, f"{type(exc).__name__}: {exc}"


def _must(step: str, command: list[str], **kw: Any) -> None:
    code, output = _run(command, **kw)
    if code != 0:
        _detail("step_failed", f"{step}: {' '.join(command)} -> {code}\n{output}")
        if code == 124:
            raise ArsenalError(MSG_TOO_SLOW)
        if code == 127:
            raise ArsenalError(f"A program needed for this step ({os.path.basename(command[0])}) is not on this computer.")
        raise ArsenalError(f"The step \"{step}\" did not work. Check the internet connection and try again.")


def _clean_env(tool_dir: Path) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k in ("PATH", "HOME", "LANG", "LC_ALL", "http_proxy",
                                                       "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "no_proxy")}
    env.setdefault("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
    env.update({"HOME": str(tool_dir / ".home"), "PIP_DISABLE_PIP_VERSION_CHECK": "1", "PIP_NO_INPUT": "1",
                "GOBIN": str(tool_dir / "bin"), "GOPATH": str(tool_dir / "gopath"), "GOFLAGS": "-mod=mod",
                "GOCACHE": str(tool_dir / ".gocache"), "GEM_HOME": str(tool_dir / "gems"),
                "npm_config_cache": str(tool_dir / ".npm"), "npm_config_update_notifier": "false",
                "DEBIAN_FRONTEND": "noninteractive", "GIT_TERMINAL_PROMPT": "0"})
    return env


def _download(url: str, target: Path, sha256: str) -> None:
    if not re.match(r"^https://[^\s]+$", url or ""):
        _detail("bad_url", f"recipe address refused: {url!r}")
        raise ArsenalError(MSG_STOPPED)
    if not re.fullmatch(r"[0-9a-f]{64}", sha256 or ""):
        _detail("no_hash", f"recipe has no SHA-256 for {url}")
        raise ArsenalError("This tool's recipe is not complete, so nothing was downloaded.")
    target.parent.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256()
    try:
        request = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (X11; Linux x86_64)"})
        with urllib.request.urlopen(request, timeout=120) as reply, open(target, "wb") as out:
            while True:
                block = reply.read(1 << 16)
                if not block:
                    break
                digest.update(block)
                out.write(block)
    except Exception as exc:
        target.unlink(missing_ok=True)
        _detail("download", f"{url}: {type(exc).__name__}: {exc}")
        raise ArsenalError(MSG_NO_INTERNET) from None
    if digest.hexdigest() != sha256:
        target.unlink(missing_ok=True)
        _detail("wrong_hash", f"{url}: got {digest.hexdigest()}, recipe says {sha256}")
        raise ArsenalError(MSG_WRONG_FILE)


def _inside(base: Path, relative: str) -> Path:
    """A path inside the tool folder; a recipe can never point outside it."""
    target = (base / relative).resolve()
    if base.resolve() not in target.parents and target != base.resolve():
        _detail("path_escape", f"{relative!r} leaves {base}")
        raise ArsenalError(MSG_STOPPED)
    return target


def _unpack(archive: Path, tool_dir: Path, kind: str) -> None:
    root = tool_dir.resolve()
    try:
        if kind == "zip":
            with zipfile.ZipFile(archive) as bundle:
                for member in bundle.namelist():
                    _inside(root, member)
                bundle.extractall(root)
        elif kind == "tar":
            with tarfile.open(archive) as bundle:
                for member in bundle.getmembers():
                    _inside(root, member.name)
                    if member.issym() or member.islnk():
                        _inside(root, os.path.join(os.path.dirname(member.name), member.linkname))
                bundle.extractall(root)
        else:
            return
    except ArsenalError:
        raise
    except Exception as exc:
        _detail("unpack", f"{archive}: {type(exc).__name__}: {exc}")
        raise ArsenalError("The downloaded file could not be unpacked.") from None
    archive.unlink(missing_ok=True)


def _starter(command: str, target: Path, interpreter: str, tool_dir: Path, gem_home: bool = False) -> Path:
    """Write the small start program of one command into TOOLS_ROOT/bin."""
    if not COMMAND_RE.fullmatch(command):
        _detail("bad_command", f"command name refused: {command!r}")
        raise ArsenalError(MSG_STOPPED)
    bin_dir = TOOLS_ROOT / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    lines = ["#!/bin/sh", "# Made by spectranox-arsenal. Starts a fetched tool."]
    if gem_home:
        lines.append(f'export GEM_HOME="{tool_dir / "gems"}"')
    runner = (interpreter or "").strip()
    lines.append(f'exec {runner + " " if runner else ""}"{target}" "$@"')
    path = bin_dir / command
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    path.chmod(0o755)
    public = Path("/usr/local/bin") / command
    if os.environ.get("SPECTRANOX_TOOLS_ROOT") is None and shutil.which(command) in (None, str(path)):
        try:
            if not public.exists():
                public.symlink_to(path)
        except OSError:
            pass
    return path


def _target(tool_dir: Path, default_dir: str, script: str) -> Path:
    """Where a command of a recipe points: a bare name is in the route's own folder of programs,
    a name with a slash is a path inside the tool folder."""
    return _inside(tool_dir, script if "/" in script else default_dir + "/" + script)


def _install_fetched(name: str, record: dict) -> list[str]:
    """Do one recipe. Returns the commands it made."""
    route = record["route"]
    tool_dir = TOOLS_ROOT / name
    if tool_dir.exists():
        shutil.rmtree(tool_dir, ignore_errors=True)
    tool_dir.mkdir(parents=True)
    (tool_dir / ".home").mkdir()
    env = _clean_env(tool_dir)
    wanted: dict[str, str] = dict(record.get("commands") or {})
    made: list[str] = []
    interpreter = record.get("interpreter", "")

    missing = [p for p in record.get("apt_deps") or [] if not _package_installed(p)]
    if missing:
        _forget_installed()
        needs = ["apt-get", "install", "-y", "--no-install-recommends", "-o", "DPkg::Lock::Timeout=300", "--", *missing]
        if _run(needs, env=dict(os.environ, DEBIAN_FRONTEND="noninteractive"), timeout=3600)[0] != 0:
            _run(["apt-get", "update", "-o", "DPkg::Lock::Timeout=300"], timeout=900)
            _must("install what the tool needs", needs, env=dict(os.environ, DEBIAN_FRONTEND="noninteractive"))

    if route == "pip":
        _must("make a private Python", [sys.executable, "-m", "venv", str(tool_dir / "venv")], env=env)
        _must("fetch the Python package", [str(tool_dir / "venv/bin/pip"), "install", "--no-input",
                                           record["pip"], *record.get("pip_extra", [])], env=env)
        for command, script in wanted.items():
            made.append(_starter(command, _target(tool_dir, "venv/bin", script), "", tool_dir).name)
    elif route == "npm":
        _must("fetch the Node package", ["npm", "install", "--no-audit", "--no-fund", "--prefix", str(tool_dir),
                                         record["npm"]], env=env)
        for command, script in wanted.items():
            made.append(_starter(command, _target(tool_dir, "node_modules/.bin", script), "", tool_dir).name)
    elif route == "gem":
        command_line = ["gem", "install", "--no-document", "--bindir", str(tool_dir / "bin"), record["gem"]]
        if record.get("gem_version"):
            command_line += ["-v", record["gem_version"]]
        _must("fetch the Ruby gem", command_line, env=env)
        for command, script in wanted.items():
            made.append(_starter(command, _target(tool_dir, "bin", script), "", tool_dir, gem_home=True).name)
    elif route == "go":
        _must("build the Go program", ["go", "install", record["go"]], env=env, timeout=2400)
        for command, script in wanted.items():
            made.append(_starter(command, _target(tool_dir, "bin", script), "", tool_dir).name)
    elif route == "git":
        source = tool_dir / "src"
        _must("fetch the source", ["git", "clone", "--quiet", record["git"], str(source)], env=env)
        if record.get("git_ref"):
            _must("pick the checked version", ["git", "-C", str(source), "checkout", "--quiet", record["git_ref"]], env=env)
        for line in record.get("build", []):
            _must("build the tool", ["/bin/bash", "-c", line], cwd=str(source), env=env, timeout=2400)
        for command, script in wanted.items():
            target = _inside(tool_dir, script)
            if target.is_file() and not interpreter:
                target.chmod(0o755)
            made.append(_starter(command, target, interpreter, tool_dir).name)
    elif route in ("script", "binary"):
        unpack = record.get("unpack", "none")
        entry = record.get("entry") or os.path.basename(record["url"].split("?")[0])
        written = record.get("files") or {}
        if unpack in ("zip", "tar"):
            archive = tool_dir / (".download." + unpack)
            _download(record["url"], archive, record.get("sha256", ""))
            _unpack(archive, tool_dir, unpack)
        elif entry in written or record.get("extra_files"):
            # the program itself is made by the set-up lines: the download is kept as their input
            _download(record["url"], _inside(tool_dir, "dl/" + os.path.basename(record["url"].split("?")[0])),
                      record.get("sha256", ""))
        else:
            _download(record["url"], _inside(tool_dir, entry), record.get("sha256", ""))
        for extra in record.get("extra_files") or []:
            _download(extra.get("url", ""), _inside(tool_dir, "dl/" + os.path.basename(extra.get("url", "").split("?")[0])),
                      extra.get("sha256", ""))
        for line in record.get("build", []):
            _must("set the tool up", ["/bin/bash", "-c", line], cwd=str(tool_dir), env=env, timeout=1800)
        for relative, text in written.items():
            target = _inside(tool_dir, relative)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8")
            target.chmod(0o755)
        shutil.rmtree(tool_dir / "dl", ignore_errors=True) if record.get("drop_downloads") else None
        if not wanted:
            wanted = {name: entry}
        for command, script in wanted.items():
            target = _inside(tool_dir, script)
            if target.is_file() and not interpreter:
                target.chmod(0o755)
            made.append(_starter(command, target, interpreter, tool_dir).name)
    else:
        raise ArsenalError(MSG_STOPPED)
    for junk in (".home", ".npm", ".gocache"):
        shutil.rmtree(tool_dir / junk, ignore_errors=True)
    _open_for_all(tool_dir)
    return made


def _check(record: dict, folder: Path | None = None) -> bool:
    """Run the recipe's own start check (for example `tool --help`). True when it passes or none is given."""
    check = record.get("check")
    if not check:
        return True
    env = dict(os.environ, PATH=str(TOOLS_ROOT / "bin") + os.pathsep + os.environ.get("PATH", ""))
    code, output = _run(["/bin/sh", "-c", check], env=env, timeout=180,
                        cwd=str(folder) if folder and folder.is_dir() else None)
    allowed = record.get("check_rc") or [0]
    if code not in allowed:
        _detail("check_failed", f"{check} -> {code}\n{output}")
    return code in allowed


def find_name(asked: str) -> str:
    """The list's name for what the person typed: the tool's name, its package, or one of its commands."""
    listed = tools()
    if asked in listed:
        return asked
    for name, record in listed.items():
        if record.get("apt") == asked:
            return name
    for name, record in listed.items():
        commands = record.get("commands") or []
        if asked in (commands if isinstance(commands, list) else list(commands)):
            return name
    return asked


def install_one(name: str, _depth: int = 0) -> tuple[bool, str]:
    """Get one tool. Returns (worked, one plain sentence)."""
    name = find_name(name)
    record = tools().get(name)
    if record is None:
        try:                                   # the older extra collection has many more names
            import spectranox_blackarch as older
            if older.info(name):
                result = older.install(name)
                return bool(result.get("ok")), ("fetched from the extra collection" if result.get("ok")
                                                else str(result.get("error") or "could not be fetched"))
        except Exception:
            pass
        return False, MSG_NOT_KNOWN
    route = record.get("route")
    if route in ("base", "feature"):
        return True, "already part of Spectranox" + (f": {record['spectranox']}" if record.get("spectranox") else "")
    if route == "apt":
        package = record.get("apt", "")
        if _package_installed(package):
            return True, "already on this computer"
        command = ["apt-get", "install", "-y", "-o", "DPkg::Lock::Timeout=300", "--", package,
                   *[extra for extra in record.get("apt_extra") or [] if isinstance(extra, str)]]
        code, output = _run(command, env=dict(os.environ, DEBIAN_FRONTEND="noninteractive"), timeout=3600)
        if code != 0:
            # a system that was just started may not have the package source's list yet: fetch it once
            _detail("apt", f"{package} -> {code}\n{output}")
            _run(["apt-get", "update", "-o", "DPkg::Lock::Timeout=300"], timeout=900)
            code, output = _run(command, env=dict(os.environ, DEBIAN_FRONTEND="noninteractive"), timeout=3600)
        _forget_installed()
        if code != 0:
            _detail("apt", f"{package} (after refreshing the list) -> {code}\n{output}")
            return False, "the package could not be installed. Check the internet connection and try again."
        return True, "installed"
    if route not in ROUTES:
        return False, record.get("why") or "this tool cannot run on Spectranox"
    needed = record.get("needs_recipe")
    if needed and needed != name and needed not in state() and not _depth:
        worked, sentence = install_one(needed, _depth=1)
        if not worked:
            return False, f"it needs {needed} first, and that could not be fetched: {sentence}"
    try:
        made = _install_fetched(name, record)
        if not _check(record, TOOLS_ROOT / name):
            shutil.rmtree(TOOLS_ROOT / name, ignore_errors=True)
            for command in made:
                _remove_starter(command)
            return False, "it was fetched but did not start, so it was taken away again"
    except ArsenalError as exc:
        shutil.rmtree(TOOLS_ROOT / name, ignore_errors=True)
        return False, str(exc)
    except Exception as exc:
        _detail("install", f"{name}: {type(exc).__name__}: {exc}")
        shutil.rmtree(TOOLS_ROOT / name, ignore_errors=True)
        return False, MSG_STOPPED
    now = state()
    now[name] = {"route": route, "commands": made}
    _save_state(now)
    return True, "fetched" + (": start it with " + ", ".join(made) if made else "")


def _remove_starter(command: str) -> None:
    starter = TOOLS_ROOT / "bin" / command
    public = Path("/usr/local/bin") / command
    try:
        if public.is_symlink() and os.readlink(public) == str(starter):
            public.unlink()
    except OSError:
        pass
    starter.unlink(missing_ok=True)


def remove_one(name: str) -> tuple[bool, str]:
    name = find_name(name)
    now = state()
    if name not in now:
        record = tools().get(name)
        if record and record.get("route") == "apt":
            return False, f"this tool is a system package. Remove it with: sudo apt remove {record.get('apt')}"
        return False, "this tool was not fetched on this computer"
    for command in now[name].get("commands", []):
        _remove_starter(command)
    shutil.rmtree(TOOLS_ROOT / name, ignore_errors=True)
    del now[name]
    _save_state(now)
    return True, "removed"


def install_many(names: list[str], say: Callable[[str], None] = print) -> int:
    """Get several tools, saying how far it is. Returns the number that did not work."""
    failed = 0
    total = len(names)
    for index, name in enumerate(names, 1):
        say(f"[{index}/{total}  {index * 100 // total:3d}%] {name} ...")
        worked, sentence = install_one(name)
        say(f"      {'done' if worked else 'NOT DONE'}: {sentence}")
        failed += 0 if worked else 1
    return failed


# ---------------------------------------------------------------------------------------------
# The command
# ---------------------------------------------------------------------------------------------
def _print_table(rows: list[tuple[str, dict]], fetched: dict) -> None:
    for name, record in rows:
        print(f"{name:30.30} {WHERE_WORDS[where(name, record, fetched)]:18} {(record.get('desc') or '')[:90]}")


def _main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="spectranox-arsenal",
                                     description="Find and get the security tools of the tool collections.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("collections", help="the collections and how much of each is on this computer")
    one = sub.add_parser("list", help="the tools of one collection"); one.add_argument("collection", nargs="?")
    one = sub.add_parser("search", help="find a tool by name or purpose"); one.add_argument("word")
    one = sub.add_parser("info", help="everything known about one tool"); one.add_argument("tool")
    one = sub.add_parser("install", help="get tools (needs sudo)")
    one.add_argument("tools", nargs="*"); one.add_argument("--collection"); one.add_argument("--yes", action="store_true")
    one = sub.add_parser("remove", help="take a fetched tool away"); one.add_argument("tool")
    sub.add_parser("status", help="what was fetched on this computer")
    args = parser.parse_args(argv)
    try:
        all_tools = tools()
        fetched = state()
        if args.cmd == "collections":
            print(f"{'collection':22} {'tools':>6} {'here':>6} {'ready':>6} {'not here':>9}   what it is")
            for key, group in collections().items():
                members = [(n, r) for n, r in all_tools.items() if key in r.get("in", [])]
                places = [where(n, r, fetched) for n, r in members]
                here = sum(p in ("here", "feature") for p in places)
                ready = sum(p in ("package", "fetch") for p in places)
                print(f"{key:22} {len(members):6} {here:6} {ready:6} {places.count('no'):9}   {group.get('title', '')}")
            return 0
        if args.cmd == "list":
            if not args.collection:
                print("Name a collection. The collections are: " + ", ".join(collections()))
                return 1
            if args.collection not in collections():
                print("There is no collection with that name. The collections are: " + ", ".join(collections()), file=sys.stderr)
                return 1
            _print_table(sorted((n, r) for n, r in all_tools.items() if args.collection in r.get("in", [])), fetched)
            return 0
        if args.cmd == "search":
            found = search(args.word)
            if not found:
                print("Nothing found for that word.")
                return 1
            _print_table(found, fetched)
            return 0
        if args.cmd == "info":
            args.tool = find_name(args.tool)
            record = all_tools.get(args.tool)
            if record is None:
                print(MSG_NOT_KNOWN, file=sys.stderr)
                return 1
            titles = [collections().get(k, {}).get("title", k) for k in record.get("in", [])]
            print(f"{args.tool}: {record.get('desc', '')}")
            print(f"  state      {WHERE_WORDS[where(args.tool, record, fetched)]}")
            print(f"  found in   {', '.join(titles)}")
            for label, key in (("home page ", "home"), ("licence   ", "licence"), ("commands  ", "commands"),
                               ("in Spectranox as", "spectranox"), ("differs   ", "differs"), ("why not   ", "why"),
                               ("limits    ", "limits")):
                value = record.get(key)
                if value:
                    print(f"  {label} {', '.join(value) if isinstance(value, (list, dict)) else value}")
            return 0
        if args.cmd == "status":
            if not fetched:
                print("No tool was fetched on this computer yet.")
            for name, entry in sorted(fetched.items()):
                print(f"{name:30} {', '.join(entry.get('commands', []))}")
            return 0
        if os.geteuid() != 0:
            print(MSG_NEEDS_ROOT, file=sys.stderr)
            return 1
        os.umask(0o022)
        if args.cmd == "remove":
            worked, sentence = remove_one(args.tool)
            print(f"{args.tool}: {sentence}")
            return 0 if worked else 1
        names = list(args.tools)
        if args.collection:
            if args.collection not in collections():
                print("There is no collection with that name. The collections are: " + ", ".join(collections()), file=sys.stderr)
                return 1
            names += sorted(n for n, r in all_tools.items() if args.collection in r.get("in", [])
                            and where(n, r, fetched) in ("package", "fetch"))
            if not names:
                print("Every tool of this collection that can run here is already on this computer.")
                return 0
            if not args.yes:
                print(f"This gets {len(names)} tools from the internet. It can take a long time and several GB.")
                if input("Go on? Type yes: ").strip().lower() != "yes":
                    print("Nothing was changed.")
                    return 1
        if not names:
            print("Name at least one tool, or use --collection NAME.", file=sys.stderr)
            return 1
        bad = [n for n in names if not NAME_RE.fullmatch(n)]
        if bad:
            print("That is not a tool name: " + ", ".join(bad), file=sys.stderr)
            return 1
        failed = install_many(names)
        print(f"Finished: {len(names) - failed} of {len(names)} done." + (f" {failed} did not work." if failed else ""))
        return 1 if failed else 0
    except ArsenalError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nStopped.", file=sys.stderr)
        return 130
    except Exception as exc:
        _detail("stopped", f"{args.cmd}: {type(exc).__name__}: {exc}")
        print(MSG_STOPPED, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(_main())
