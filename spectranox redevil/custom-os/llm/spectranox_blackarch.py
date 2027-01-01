#!/usr/bin/env python3
"""
Spectranox OS — BlackArch bridge (on-demand tool pack)
======================================================

BlackArch Linux ships ~2,900 security tools, but it is an Arch/pacman distro:
those tools cannot be `apt install`ed on Spectranox's Debian/Kali base. This
module bridges the gap WITHOUT bloating the ISO. It ships one data file,
`blackarch-pack.json` (a manifest describing every BlackArch tool and how to
obtain it on Debian), and installs a named tool on demand, choosing the right
method from the manifest:

    apt          the tool is already packaged for Debian/Kali/Parrot -> apt-get
    pip          a PyPI package                                      -> private venv + pip
    git-pip      a Python project on git                             -> clone + private venv + pip install .
    git-py2      a Python-2 project (EOL)                            -> clone + private venv, flagged risky
    go-install   a Go program                                        -> go install
    git-bundle   a Ruby project with a Gemfile/gemspec               -> clone + bundle/gem
    gem          a RubyGem                                           -> gem install
    npm-git      a Node project                                      -> clone + npm install
    git-make     a C/C++ project                                     -> clone + make
    excluded     Arch-only / not portable                            -> refused with reason

NOTHING here is baked into the image. The manifest is data; a tool is fetched
only when the user (or the AI, under the usual manage_packages gate) asks for
it by name. Each tool keeps its upstream URL and BlackArch group so its license
and attribution travel with it.

Measured basis (see reports/blackarch-bridge.md): of 2,902 BlackArch tools,
~518 are already apt-reachable (measured); ~2,091 are classified portable by
dependency/source analysis (PROJECTED, not build-verified in CI); 293 are
Arch-only and excluded.

Standard library only. Designed to be imported by spectranox_os_actions
(manage_packages) and run as a CLI.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Manifest location: shipped beside this module, or under /usr/local/lib.
# ---------------------------------------------------------------------------
_MANIFEST_CANDIDATES = [
    Path(__file__).resolve().parent / "blackarch-pack.json",
    Path("/usr/local/lib/spectranox/blackarch-pack.json"),
    Path("/opt/spectranox/blackarch-pack.json"),
]

TOOLS_ROOT = Path(os.environ.get("SPECTRANOX_TOOLS_ROOT", "/opt/spectranox-tools"))
BIN_DIR = Path(os.environ.get("SPECTRANOX_TOOLS_BIN", "/usr/local/bin"))
PACK_NAME = "blackarch"

_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+_-]{0,80}$")
_COMMAND_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,60}$")
_ARCH_ONLY = "excluded_arch_only"


# What a user may see when the collection itself does not work (docs/ERROR-MESSAGES.md): fixed
# plain sentences. Where the list was looked for and the system's own error text go to the
# root-only detail log. The output of an installer the user asked to run (apt, git, pip) is the
# user's own and stays as it is.
MSG_LIST_MISSING = "The list of extra tools is missing on this computer."
MSG_LIST_DAMAGED = "The list of extra tools is damaged on this computer. Update or reinstall Spectranox."
MSG_NOT_IN_LIST = "No tool with that name is in the collection. Try: search <word>"
MSG_TOOK_TOO_LONG = "This step took too long and was stopped. Check the internet connection and try again."
MSG_STOPPED = "The extra tool collection could not do that because of a problem on this computer. Try again."
_GUARD: list = []


class PackError(Exception):
    """A problem with the collection itself. Its text is one fixed plain sentence, safe to show."""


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
            _GUARD[0].detail_log("tools", code, detail)
    except Exception:
        pass


def manifest_path() -> Path:
    for p in _MANIFEST_CANDIDATES:
        if p.is_file():
            return p
    _detail("list_missing", "the tool list was not found; looked in: "
            + ", ".join(str(p) for p in _MANIFEST_CANDIDATES))
    raise PackError(MSG_LIST_MISSING)


_CACHE: dict[str, Any] | None = None


def load_manifest() -> dict[str, Any]:
    global _CACHE
    if _CACHE is None:
        path = manifest_path()
        try:
            with open(path, encoding="utf-8") as fh:
                loaded = json.load(fh)
            if not isinstance(loaded, dict):
                raise ValueError("the list is not a JSON object")
        except (OSError, ValueError) as exc:
            _detail("list_damaged", f"{path} could not be read: {type(exc).__name__}: {exc}")
            raise PackError(MSG_LIST_DAMAGED) from None
        _CACHE = loaded
    return _CACHE


def tools() -> dict[str, Any]:
    return load_manifest().get("tools", {})


def meta() -> dict[str, Any]:
    return load_manifest().get("_meta", {})


# ---------------------------------------------------------------------------
# Query helpers
# ---------------------------------------------------------------------------
# The list file names each tool's group with a key of its own, and one of those keys carries the
# name of the base system. Every answer (search, info, stats) shows these words instead; the
# file and the code keep the keys.
_CATEGORY_SHOWN = {
    "a_present_base": "base_system_package",
    "b_apt": "apt_package",
    "c_portable_script": "portable_source",
    "d_arch_only": "not_portable",
}


def _shown_category(key: Any) -> Any:
    return _CATEGORY_SHOWN.get(key, "other") if isinstance(key, str) else key


def info(name: str) -> dict[str, Any] | None:
    """The record of one tool as it is shown (a copy; its group in the words of _CATEGORY_SHOWN)."""
    rec = tools().get(name)
    if not isinstance(rec, dict):
        return rec
    return {**rec, "cat": _shown_category(rec.get("cat"))} if "cat" in rec else dict(rec)


def search(query: str, limit: int = 40) -> list[dict[str, Any]]:
    q = (query or "").strip().lower()
    out = []
    for name, rec in tools().items():
        hay = name + " " + (rec.get("desc") or "") + " " + " ".join(rec.get("groups", []))
        if q in hay.lower():
            out.append({"name": name, "cat": _shown_category(rec.get("cat")), "method": rec.get("method"),
                        "desc": (rec.get("desc") or "")[:90], "groups": rec.get("groups", [])})
        if len(out) >= limit:
            break
    return out


def stats() -> dict[str, Any]:
    from collections import Counter
    t = tools()
    cats = Counter(r.get("cat") for r in t.values())
    methods = Counter(r.get("method") for r in t.values())
    installable = sum(1 for r in t.values() if r.get("method") != _ARCH_ONLY)
    return {
        "pack": PACK_NAME,
        "total_blackarch_tools": len(t),
        "by_category": {str(_shown_category(k)): n for k, n in cats.items()},
        "by_method": dict(methods),
        "installable_on_debian": installable,
        "arch_only_excluded": cats.get("d_arch_only", 0),
        "source": meta().get("source"),
    }


# ---------------------------------------------------------------------------
# Installer
# ---------------------------------------------------------------------------
def _run(cmd: list[str], timeout: int = 600, cwd: str | None = None,
         env: dict | None = None) -> tuple[int, str]:
    try:
        p = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True,
                           text=True, timeout=timeout)
        return p.returncode, ((p.stdout or "") + (p.stderr or ""))[-3000:]
    except subprocess.TimeoutExpired:
        _detail("too_slow", f"{' '.join(cmd)} was stopped after {timeout} seconds")
        return 124, MSG_TOOK_TOO_LONG
    except FileNotFoundError as e:
        _detail("program_missing", f"{' '.join(cmd)}: {type(e).__name__}: {e}")
        return 127, _needs_program(cmd[0])
    except OSError as e:
        _detail("not_started", f"{' '.join(cmd)}: {type(e).__name__}: {e}")
        return 126, f"{os.path.basename(str(cmd[0]))} could not be started."


def _needs_program(program: str) -> str:
    name = os.path.basename(str(program))
    if name.startswith("python"):
        return "Python is needed for this and could not be started."
    package = {"bundle": "ruby-bundler", "gem": "ruby", "go": "golang", "npm": "npm", "git": "git",
               "bash": "bash", "apt-get": "apt"}.get(name, name)
    return f"{name} is needed for this and is not installed. Install it with: sudo apt install {package}"


def _apt(pkgs: list[str], timeout: int = 900) -> tuple[int, str]:
    env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
    return _run(["apt-get", "install", "-y", "--no-install-recommends", "--", *pkgs],
                timeout=timeout, env=env)


def _git_clone(url: str, dst: Path, timeout: int = 300) -> tuple[int, str]:
    u = url.strip()
    if not u:
        return 1, "no url"
    if dst.exists():
        shutil.rmtree(dst, ignore_errors=True)
    dst.parent.mkdir(parents=True, exist_ok=True)
    cand = u if u.endswith(".git") else u + ".git"
    rc, o = _run(["git", "clone", "--depth", "1", "--recurse-submodules", cand, str(dst)],
                 timeout=timeout)
    if rc != 0:
        rc, o = _run(["git", "clone", "--depth", "1", u, str(dst)], timeout=timeout)
    return rc, o


def _venv_bin_entries(venv: Path) -> set[str]:
    """Names of the programs in a venv's bin folder (empty set if none)."""
    bin_dir = venv / "bin"
    try:
        return {p.name for p in bin_dir.iterdir()}
    except OSError:
        return set()


def _shim(command: str, target: Path) -> str | None:
    """Write a tiny start program for one command into TOOLS_ROOT/bin (on the PATH) that runs the
    program inside the tool's private folder. Mirrors spectranox_arsenal so both share one bin dir.
    Returns the command name, or None if the name is refused."""
    if not _COMMAND_RE.fullmatch(command):
        _detail("bad_command", f"command name refused: {command!r}")
        return None
    bin_dir = TOOLS_ROOT / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    path = bin_dir / command
    path.write_text("#!/bin/sh\n# Made by spectranox-blackarch. Starts a fetched tool.\n"
                    f'exec "{target}" "$@"\n', encoding="utf-8")
    path.chmod(0o755)
    # Also put it on the plain PATH, but never shadow a program that is already there, and not when
    # a test points TOOLS_ROOT elsewhere (SPECTRANOX_TOOLS_ROOT set) -> no writes under /usr/local.
    if os.environ.get("SPECTRANOX_TOOLS_ROOT") is None and shutil.which(command) in (None, str(path)):
        public = Path("/usr/local/bin") / command
        try:
            if not public.exists():
                public.symlink_to(path)
        except OSError:
            pass
    return command


def _venv_python_install(dst: Path, targets: list[str], env: dict,
                         timeout: int = 1800) -> tuple[int, str, list[str]]:
    """Install Python packages into a PRIVATE venv under the tool folder — never into the system
    Python, so no --break-system-packages and no clash with the OS's own Python. Each console
    program the install creates gets a starter on the PATH. Returns (code, output, [command names])."""
    venv = dst / "venv"
    rc, out = _run([sys.executable, "-m", "venv", str(venv)], env=env, timeout=300)
    if rc != 0:
        return rc, out, []
    vpip = venv / "bin" / "pip"
    before = _venv_bin_entries(venv)
    rc, out = _run([str(vpip), "install", "--no-input", *targets], env=env, timeout=timeout)
    shims: list[str] = []
    for script in sorted(_venv_bin_entries(venv) - before):   # only the programs THIS install added
        made = _shim(script, venv / "bin" / script)
        if made:
            shims.append(made)
    shutil.rmtree(dst / ".home", ignore_errors=True)          # drop the private pip cache
    return rc, out, shims


def install(name: str, dry_run: bool = False) -> dict[str, Any]:
    """Install one BlackArch tool on Debian via its manifest recipe."""
    if not _NAME_RE.fullmatch(name or ""):
        return {"ok": False, "error": f"{name!r} is not a tool name. Use letters, digits, dots and dashes."}
    rec = info(name)
    if rec is None:
        return {"ok": False, "error": f"'{name}' is not in the extra tool collection.",
                "hint": "use `search` to find the right name"}
    method = rec.get("method")
    url = rec.get("url") or ""
    steps: list[str] = []

    if method == _ARCH_ONLY:
        return {"ok": False, "tool": name, "method": method,
                "error": f"'{name}' was made for another system and cannot be installed here.",
                "groups": rec.get("groups"), "url": url}

    if method == "apt":
        pkg = rec.get("apt")
        steps.append(f"apt-get install {pkg}")
        if dry_run:
            return {"ok": True, "tool": name, "method": method, "dry_run": True, "steps": steps}
        rc, out = _apt([pkg])
        return {"ok": rc == 0, "tool": name, "method": method, "apt": pkg, "output": out}

    # everything below needs the toolchain + network and lands under TOOLS_ROOT/<name>
    apt_deps = rec.get("apt_deps", [])
    pip_deps = rec.get("pip_deps", [])
    dst = TOOLS_ROOT / name
    src = dst / "src"
    # env for native builds (Go/Ruby/Node/C). No system-Python override: every Python package goes
    # into a private venv below, so --break-system-packages is never needed and never set.
    env = dict(os.environ, GOBIN=str(BIN_DIR), GOFLAGS="-mod=mod", GIT_TERMINAL_PROMPT="0")
    venv_env = dict(os.environ, PIP_DISABLE_PIP_VERSION_CHECK="1", PIP_NO_INPUT="1",
                    GIT_TERMINAL_PROMPT="0", HOME=str(dst / ".home"))

    if apt_deps:
        steps.append("apt-get install " + " ".join(apt_deps))
    if method in ("git-pip", "git-py2", "go-install", "git-bundle", "npm-git", "git-make"):
        steps.append(f"git clone {url} -> {dst}")
    if method in ("git-pip", "git-py2"):
        steps.append("pip install . (or -r requirements.txt)")
    if pip_deps:
        steps.append("pip install " + " ".join(pip_deps))
    if method == "pip":
        steps.append(f"pip install {name}")
    if method == "go-install":
        steps.append(f"go install {url.split('//')[-1]}@latest")
    if method == "git-bundle":
        steps.append("bundle install / gem build")
    if method == "gem":
        steps.append(f"gem install {name}")
    if method == "npm-git":
        steps.append("npm install")
    if method == "git-make":
        steps.append("make")
    if method == "git-py2":
        steps.insert(0, "WARNING: depends on EOL python2; may not run on modern Debian")

    if dry_run:
        return {"ok": True, "tool": name, "method": method, "dry_run": True,
                "url": url, "steps": steps}

    # real install
    if apt_deps:
        rc, out = _apt(apt_deps)
        if rc != 0:
            return {"ok": False, "tool": name, "method": method,
                    "error": "The programs this tool needs could not be installed. Its output says why.",
                    "output": out, "steps": steps}

    if method == "pip":
        # Install from the tool's own source, never a bare name on PyPI: a different project can
        # own the same name there (e.g. "dissector" is a font tool), so a name install fetches the
        # wrong program. The manifest's url is the real project.
        if url and ("github.com" in url or "gitlab.com" in url or url.endswith(".git")):
            target = "git+" + url
        else:
            target = name
        if dst.exists():
            shutil.rmtree(dst, ignore_errors=True)
        dst.mkdir(parents=True, exist_ok=True)
        rc, out, shims = _venv_python_install(dst, [target, *pip_deps], venv_env)
        return {"ok": rc == 0, "tool": name, "method": method, "path": str(dst),
                "commands": shims, "output": out, "steps": steps}
    if method == "gem":
        rc, out = _run(["gem", "install", "--no-document", name], env=env)
        return {"ok": rc == 0, "tool": name, "method": method, "output": out, "steps": steps}

    # clone-based methods: the source lands in <name>/src, a private venv (if needed) in <name>/venv
    if dst.exists():
        shutil.rmtree(dst, ignore_errors=True)
    dst.mkdir(parents=True, exist_ok=True)
    rc, out = _git_clone(url, src)
    if rc != 0:
        return {"ok": False, "tool": name, "method": method,
                "error": "The tool could not be downloaded. Check the internet connection; its output says why.",
                "output": out, "steps": steps}

    if method in ("git-pip", "git-py2"):
        # Build the checkout into a private venv — never the system Python.
        if (src / "setup.py").exists() or (src / "pyproject.toml").exists():
            targets = [str(src)]
        else:
            reqs = next(iter(src.glob("requirements*.txt")), None)
            targets = ["-r", str(reqs)] if reqs else []
        targets += list(pip_deps)
        if targets:
            rc, out, shims = _venv_python_install(dst, targets, venv_env)
        else:                                             # a bare script repo: nothing to build
            rc, out, shims = 0, "cloned (standalone script repo)", []
        return {"ok": rc == 0, "tool": name, "method": method, "path": str(src),
                "commands": shims, "output": out, "steps": steps}

    # Go / Ruby-bundle / Node / C. Any Python helper deps still go into a private venv, not system.
    shims: list[str] = []
    if pip_deps:
        _, _, shims = _venv_python_install(dst, list(pip_deps), venv_env)

    if method == "go-install":
        rc, out = _run(["go", "install", url.split("//")[-1] + "@latest"], env=env)
        if rc != 0:
            rc, out = _run(["bash", "-c", "go build ./..."], cwd=str(src), env=env)
    elif method == "git-bundle":
        if (src / "Gemfile").exists():
            _run(["gem", "install", "bundler", "--no-document"], env=env)
            rc, out = _run(["bundle", "install"], cwd=str(src), env=env)
        else:
            gs = next(iter(src.glob("*.gemspec")), None)
            rc, out = _run(["gem", "build", gs.name], cwd=str(src), env=env) if gs else (0, "cloned")
    elif method == "npm-git":
        rc, out = _run(["npm", "install", "--no-audit", "--no-fund"], cwd=str(src), env=env)
    elif method == "git-make":
        rc, out = _run(["bash", "-c", "make || make all || (./configure && make)"], cwd=str(src), env=env)
    else:
        rc, out = 0, "cloned"

    return {"ok": rc == 0, "tool": name, "method": method, "path": str(src),
            "commands": shims, "output": out, "steps": steps}


# ---------------------------------------------------------------------------
# Entry point used by manage_packages (spectranox_os_actions)
# ---------------------------------------------------------------------------
def handle(action: str, package: str = "", *, dry_run: bool = False) -> dict[str, Any]:
    """One action for manage_packages. Never raises: a problem of the collection itself comes
    back as {"ok": False, "error": one plain sentence}."""
    try:
        return _handle(action, package, dry_run=dry_run)
    except PackError as exc:
        return {"ok": False, "error": str(exc)}
    except Exception as exc:
        _detail("stopped", f"{action} {package}: {type(exc).__name__}: {exc}")
        return {"ok": False, "error": MSG_STOPPED}


def _handle(action: str, package: str = "", *, dry_run: bool = False) -> dict[str, Any]:
    act = (action or "").strip().lower()
    if act in ("stats", "count"):
        return {"ok": True, **stats()}
    if act == "search":
        return {"ok": True, "pack": PACK_NAME, "query": package, "matches": search(package)}
    if act == "info":
        rec = info(package)
        return {"ok": bool(rec), "tool": package, "info": rec} if rec else \
            {"ok": False, "error": f"'{package}' is not in the extra tool collection."}
    if act == "install":
        return install(package, dry_run=dry_run)
    return {"ok": False, "error": f"The extra tool collection cannot do '{act}'.",
            "hint": "use search|info|install|stats"}


def _main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="spectranox-blackarch",
                                 description="Spectranox BlackArch on-demand tool pack")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("stats")
    sp = sub.add_parser("search"); sp.add_argument("query")
    ip = sub.add_parser("info"); ip.add_argument("tool")
    ins = sub.add_parser("install"); ins.add_argument("tool"); ins.add_argument("--dry-run", action="store_true")
    args = ap.parse_args(argv)
    try:
        if args.cmd == "stats":
            print(json.dumps(stats(), indent=2))
        elif args.cmd == "search":
            for m in search(args.query):
                print(f"{m['name']:28} [{m['cat']:16}] {m['method']:12} {m['desc']}")
        elif args.cmd == "info":
            rec = info(args.tool)
            if rec is None:               # said in words, not as "null"
                print(MSG_NOT_IN_LIST, file=sys.stderr)
                return 1
            print(json.dumps(rec, indent=2))
        elif args.cmd == "install":
            res = install(args.tool, dry_run=args.dry_run)
            print(json.dumps(res, indent=2))
            return 0 if res.get("ok") else 1
    except PackError as exc:              # never a traceback: the sentence of the fault
        print(str(exc), file=sys.stderr)
        return 1
    except Exception as exc:
        _detail("stopped", f"{args.cmd}: {type(exc).__name__}: {exc}")
        print(MSG_STOPPED, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
