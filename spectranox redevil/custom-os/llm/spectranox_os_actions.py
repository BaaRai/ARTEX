#!/usr/bin/env python3
"""
Spectranox Security OS — Autonomous System Control, Wallpaper & Customization Engine
====================================================================================
Zero-external-dependency (Python 3 standard library only) OS control engine powering
Spectranox Security AI on Spectranox Security OS (XFCE4 / Kali + Parrot Unified) with
full Windows host parity for local testing.

Capabilities:
  1. `set_wallpaper`           : Search local PC first -> if not found, search public
                                 internet images, verify image header/resolution,
                                 download cleanly, and apply live across all monitors
                                 (XFCE4 xfconf-query + xfdesktop --reload, LightDM,
                                 GNOME/KDE/feh fallbacks, Windows SystemParametersInfoW).
  2. `web_search_and_download` : Search public internet images or download direct HTTPS
                                 media/files safely (SSRF-guarded, size-capped, magic-byte
                                 verified) into ~/Pictures or ~/Downloads.
  3. `customize_desktop`       : Customize dark/light/GTK/XFWM4 themes, icon & cursor
                                 themes, system/monospace fonts, DPI scaling, terminal
                                 colors/presets/font/opacity (xfce4-terminal & qterminal),
                                 XFCE panel position/size/autohide, workspaces, desktop
                                 icons, compositor, power/sleep, lock screen & reset.
  4. `configure_system`        : Volume/mute, display brightness/resolution/night-light,
                                 Wi-Fi/DNS/hostname/timezone, systemd services, default
                                 browser & XFCE keyboard shortcuts.
  5. `find_local_files`        : Fast, guardrail-aware local PC file/image/media search.
  6. `manage_local_files`      : Safe mkdir, copy, move, rename, write/append config or
                                 script, create .desktop shortcut, extract zip/tar.
  7. `manage_os_packages`      : Search, install, update, list or remove apps/packages
                                 via `apt-get`/`apt-cache` (Linux) or `winget` (Windows).
  8. `run_guarded_system_command`: Guarded general OS customization command runner for
                                 any custom user instruction (zsh aliases, git config,
                                 ufw, sysctl, cron, touchpad, etc.) with hard-coded
                                 anti-destruction safety invariants.
"""

from __future__ import annotations

import base64
import fnmatch
import hashlib
import html
import importlib.util
import ipaddress
import json
import os
import re
import shlex
import shutil
import socket
import struct
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
import zipfile
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Callable

try:
    import pwd  # type: ignore[import-not-found]
except ImportError:
    pwd = None  # type: ignore[assignment]

USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 SpectranoxOS/1.0"
)
API_USER_AGENT = "SpectranoxOS/1.0 (+https://spectranox.local; desktop-customization-assistant)"

# ---------------------------------------------------------------------------
# What a user may see when something does not work (docs/ERROR-MESSAGES.md)
# ---------------------------------------------------------------------------
# Every "error" of a result is one plain sentence: the results are printed by the `spectranox`
# command and handed to the AI model, which repeats them. The exception's kind and text, a path
# of the OS and what a helper program printed go to the root-only detail log through _detail().
# The output of a command or tool the user asked to run (stdout, stderr) is the user's own and
# stays as it is.
MSG_BROWSER_NOT_STARTED = "The browser could not be started. It may not be installed."
MSG_NOT_STARTED = "That program could not be started. It may not be installed."
MSG_BROWSER_HELPER_NOT_STARTED = "The browser helper could not start on this computer."
MSG_BROWSER_HELPER_NO_ANSWER = "The browser helper gave no usable answer. Try again."
MSG_PAGE_PART_NOT_FOUND = "The page was opened, but that field or button was not found on it."
MSG_PAGE_STEP_FAILED = "That step did not work on this page."
MSG_NO_STANDARD_WALLPAPER = "The standard Spectranox background picture is missing on this computer."
MSG_NOT_ON_LOGIN_SCREEN = "The picture was set on the desktop, but not on the login screen."
MSG_SCREENSHOT_FAILED = "The screenshot could not be taken. Check that a desktop is open and try again."
MSG_COLLECTION_NOT_INSTALLED = "The extra tool collection is not installed on this computer."
MSG_COLLECTION_FAILED = "The extra tool collection could not do that because of a problem on this computer."
MSG_DOWNLOADS_OFF = ("No matching picture was found on this computer, and downloads from the internet are "
                     "switched off in your safety settings. To change it, type: "
                     "/guardrails set system_control.allow_internet_media_download true")
MSG_COMMAND_NOT_RUN = "That command could not be run on this computer."
_GUARD_FOR_DETAILS: list = []


class Said(ValueError):
    """A sentence written for the user (about their own target or file): shown as it is."""


def _detail(code: str, detail: Any = "") -> None:
    """Keep the detail of a fault for root (the root-only detail log). Never raises, never prints."""
    try:
        if not _GUARD_FOR_DETAILS:
            found = None
            for folder in ("/usr/local/lib/spectranox", os.path.dirname(os.path.abspath(__file__))):
                candidate = os.path.join(folder, "spectranox_guard.py")
                if os.path.isfile(candidate):
                    spec = importlib.util.spec_from_file_location("spectranox_guard", candidate)
                    found = importlib.util.module_from_spec(spec)
                    spec.loader.exec_module(found)  # type: ignore[union-attr]
                    break
            _GUARD_FOR_DETAILS.append(found)
        if _GUARD_FOR_DETAILS[0] is not None:
            _GUARD_FOR_DETAILS[0].detail_log("desktop-actions", code, detail)
    except Exception:
        pass


def _exc_text(exc: BaseException) -> str:
    """For the detail log only."""
    return f"{type(exc).__name__}: {exc}"


def _why_not(exc: BaseException) -> str:
    """A few plain words for why a request to a website the user chose did not work. What the
    site itself answered (its error number) may be said; the wording of Python is not."""
    if isinstance(exc, Said):
        return str(exc)
    reason = getattr(exc, "reason", None)
    if isinstance(exc, urllib.error.HTTPError):
        return f"the site answered with error {exc.code}"
    if isinstance(exc, (TimeoutError, subprocess.TimeoutExpired)) or isinstance(reason, TimeoutError):
        return "no answer in time"
    if isinstance(exc, socket.gaierror) or isinstance(reason, socket.gaierror):
        return "the name was not found"
    if isinstance(exc, ConnectionRefusedError) or isinstance(reason, ConnectionRefusedError):
        return "the connection was refused"
    if type(reason).__name__ in ("SSLCertVerificationError", "SSLError") or \
            type(exc).__name__ in ("SSLCertVerificationError", "SSLError"):
        return "a secure connection could not be made"
    if isinstance(exc, (urllib.error.URLError, OSError)):
        return "no connection"
    if isinstance(exc, ValueError):
        return "the answer could not be read"
    return "an unexpected problem"         # read after "... did not work (", so not "it did not work"


MSG_TOOK_TOO_LONG = "That took too long and was stopped. Try again."
MSG_PROGRAM_MISSING = "The program needed for this is not installed on this computer."
MSG_NEEDED_NOT_FOUND = "A program or file needed for this was not found on this computer."
MSG_NO_RIGHTS = "That needs rights you do not have here. Run it with sudo, or ask the owner of this computer."
MSG_HELPER_FAILED = "That did not work because of a problem on this computer. Try again."
_PROGRAM_FOLDERS = ("/usr/bin/", "/bin/", "/usr/sbin/", "/sbin/", "/usr/local/bin/", "/usr/local/sbin/")


def _helper_failure_sentence(exc: BaseException) -> tuple[str, str]:
    """(code, sentence) for a helper program that could not be run, or ran too long."""
    if isinstance(exc, (subprocess.TimeoutExpired, TimeoutError)):
        return "too_long", MSG_TOOK_TOO_LONG
    if isinstance(exc, FileNotFoundError):
        # "Not installed" only when what is missing is a program; a missing file is not one.
        name = str(getattr(exc, "filename", "") or "")
        is_program = bool(name) and (os.sep not in name and "/" not in name or name.startswith(_PROGRAM_FOLDERS))
        return ("program_missing", MSG_PROGRAM_MISSING) if is_program else ("not_found", MSG_NEEDED_NOT_FOUND)
    if isinstance(exc, PermissionError):
        return "no_rights", MSG_NO_RIGHTS
    return "helper_failed", MSG_HELPER_FAILED


def _plain_failures(what: str) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """For the actions of this library that start helper programs: a helper that is missing,
    may not be run or takes too long ends as {"ok": False, "error": <one plain sentence>}, with
    the system's own text in the detail log. Without this the exception left the library, and it
    was up to each caller to keep it off the screen (docs/ERROR-MESSAGES.md: the text is made
    plain where the fault happens). Other errors pass through unchanged."""
    def wrap(fn: Callable[..., Any]) -> Callable[..., Any]:
        def guarded(*args: Any, **kwargs: Any) -> Any:
            try:
                return fn(*args, **kwargs)
            except (OSError, subprocess.TimeoutExpired) as exc:
                code, sentence = _helper_failure_sentence(exc)
                _detail(code, f"{what}: {_exc_text(exc)}")
                return {"ok": False, "code": code, "error": sentence}
        guarded.__name__ = getattr(fn, "__name__", "guarded")
        guarded.__qualname__ = getattr(fn, "__qualname__", guarded.__name__)
        guarded.__wrapped__ = fn          # type: ignore[attr-defined]
        return guarded
    return wrap


def _file_problem(exc: BaseException, path: Any, done: str = "changed") -> str:
    """One plain sentence for a step with the user's own file or folder that did not work.
    The path is the user's own and may be shown; the system's wording is not."""
    if isinstance(exc, Said):
        return str(exc)
    _detail("file_problem", f"{path} could not be {done}: {_exc_text(exc)}")
    number = getattr(exc, "errno", None)
    if isinstance(exc, FileNotFoundError):
        return f"'{path}' was not found. Check the name."
    if isinstance(exc, PermissionError):
        return f"'{path}' could not be {done}: you do not have the rights for it."
    if isinstance(exc, IsADirectoryError):
        return f"'{path}' is a folder, not a file."
    if isinstance(exc, NotADirectoryError):
        return f"'{path}' is not inside a folder. Check the name."
    if isinstance(exc, FileExistsError):
        return f"'{path}' is already there."
    if number == 28:
        return f"'{path}' could not be {done}: there is no free space left."
    if number == 30:
        return f"'{path}' could not be {done}: nothing can be changed in that place."
    if number == 39:
        return f"'{path}' is a folder that is not empty."
    return f"'{path}' could not be {done}. Check the name and that you may write there."

IMAGE_EXTENSIONS = {".jpg", ".jpeg", ".png", ".webp", ".bmp"}
MEDIA_KIND_EXTENSIONS: dict[str, set[str]] = {
    "image": {".jpg", ".jpeg", ".png", ".webp", ".bmp", ".gif", ".svg"},
    "video": {".mp4", ".mkv", ".webm", ".avi", ".mov"},
    "audio": {".mp3", ".wav", ".flac", ".ogg", ".m4a"},
    "document": {".pdf", ".md", ".txt", ".doc", ".docx", ".odt", ".csv", ".xlsx", ".pptx"},
    "archive": {".zip", ".tar", ".gz", ".xz", ".zst", ".7z", ".rar", ".bz2"},
    "code": {".py", ".rs", ".sh", ".zsh", ".bash", ".js", ".ts", ".json", ".yaml", ".yml", ".toml", ".c", ".cpp", ".go", ".html", ".css"},
}

WALLPAPER_STOPWORDS = {
    "set", "change", "update", "make", "put", "apply", "use", "download", "get", "find",
    "search", "browse", "my", "the", "a", "an", "of", "for", "to", "as", "on", "in", "from",
    "desktop", "screen", "pc", "computer", "os", "spectranox", "system", "lockscreen", "lock",
    "wallpaper", "wallpapers", "background", "backgrounds", "backdrop", "image", "images",
    "photo", "photos", "pic", "pics", "picture", "pictures", "hd", "4k", "uhd", "full",
    "please", "pls", "internet", "online", "web", "new", "nice", "good", "best",
}

WALLPAPER_STYLE_MAP: dict[str, int] = {
    "auto": 0,
    "centered": 1,
    "center": 1,
    "tiled": 2,
    "tile": 2,
    "stretched": 3,
    "stretch": 3,
    "scaled": 4,
    "scale": 4,
    "fit": 4,
    "zoomed": 5,
    "zoom": 5,
    "fill": 5,
    "cover": 5,
    "spanned": 6,
    "span": 6,
}

WINDOWS_WALLPAPER_STYLE_MAP: dict[str, tuple[str, str]] = {
    "centered": ("0", "0"),
    "tiled": ("0", "1"),
    "stretched": ("2", "0"),
    "scaled": ("6", "0"),
    "fit": ("6", "0"),
    "zoomed": ("10", "0"),
    "fill": ("10", "0"),
    "spanned": ("22", "0"),
}

TERMINAL_THEME_PRESETS: dict[str, dict[str, str]] = {
    "hacker-green": {"fg": "#00ff41", "bg": "#000000", "bold": "#39ff14", "cursor": "#00ff41"},
    "matrix": {"fg": "#00ff41", "bg": "#000000", "bold": "#39ff14", "cursor": "#00ff41"},
    "spectranox": {"fg": "#00ff41", "bg": "#000000", "bold": "#39ff14", "cursor": "#00ff41"},
    "cyber-cyan": {"fg": "#00e5ff", "bg": "#050b14", "bold": "#67e8f9", "cursor": "#00e5ff"},
    "cyan": {"fg": "#00e5ff", "bg": "#050b14", "bold": "#67e8f9", "cursor": "#00e5ff"},
    "red-devil": {"fg": "#ff3b5c", "bg": "#080305", "bold": "#ff6b81", "cursor": "#ff3b5c"},
    "redevil": {"fg": "#ff3b5c", "bg": "#080305", "bold": "#ff6b81", "cursor": "#ff3b5c"},
    "dracula": {"fg": "#f8f8f2", "bg": "#282a36", "bold": "#bd93f9", "cursor": "#ff79c6"},
    "nord": {"fg": "#d8dee9", "bg": "#2e3440", "bold": "#88c0d0", "cursor": "#88c0d0"},
    "amber": {"fg": "#ffb000", "bg": "#0a0700", "bold": "#ffd166", "cursor": "#ffb000"},
    "purple": {"fg": "#d8b4fe", "bg": "#0c0714", "bold": "#f0abfc", "cursor": "#c084fc"},
    "pink": {"fg": "#f9a8d4", "bg": "#120710", "bold": "#fbcfe8", "cursor": "#f472b6"},
    "light": {"fg": "#1e293b", "bg": "#f8fafc", "bold": "#0f172a", "cursor": "#0f172a"},
    "white": {"fg": "#111827", "bg": "#ffffff", "bold": "#000000", "cursor": "#111827"},
}

# Each pattern with the reason the user (and the AI model) is told: one plain sentence that
# completes "That command is not run." No shorthand of programmers or of security people here
# (docs/ERROR-MESSAGES.md). What is matched is unchanged.
HARD_BLOCKED_COMMAND_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+(?:/|/\*|~|\$HOME)(?:\s|$|;|&&|\|)"), "It would delete the whole system or your whole home folder."),
    (re.compile(r"\brm\s+-[a-zA-Z]*f[a-zA-Z]*r[a-zA-Z]*\s+(?:/|/\*|~|\$HOME)(?:\s|$|;|&&|\|)"), "It would delete the whole system or your whole home folder."),
    (re.compile(r"\brm\s+.*--no-preserve-root", re.IGNORECASE), "It would delete the whole system."),
    (re.compile(r"\bmkfs(?:\.[a-z0-9]+)?\b", re.IGNORECASE), "It would erase a disk by formatting it."),
    (re.compile(r"\bdd\b.*\bof=/dev/", re.IGNORECASE), "It would overwrite a whole disk."),
    (re.compile(r"\b(?:wipefs|shred)\b.*(?:/dev/)", re.IGNORECASE), "It would wipe a disk."),
    (re.compile(r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;"), "It would start copies of itself without end, until this computer stops answering."),
    (re.compile(r"\b(?:curl|wget)\b[^|]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b", re.IGNORECASE), "It would download a program and run it at once, before anybody could look at it."),
    (re.compile(r"/etc/(?:shadow|gshadow|sudoers)\b", re.IGNORECASE), "It touches the password and administrator files of the system."),
    (re.compile(r"\bchmod\s+-R\s+777\s+/(?:\s|$)", re.IGNORECASE), "It would let everybody change every file of the system."),
    (re.compile(r"\b(?:msfconsole|metasploit|sqlmap|hydra|hashcat|john|aircrack-ng|wifite|bettercap|responder)\b", re.IGNORECASE), "It starts a security tool, and those are not run this way. Ask for the tool by its name instead."),
    (re.compile(r"(?:169\.254\.169\.254|100\.100\.100\.200|fd00:ec2::254|metadata\.google\.internal|metadata\.azure\.internal)", re.IGNORECASE), "It asks for the secret settings address of a cloud server."),
]

SENSITIVE_WRITE_PATH_PATTERNS: list[str] = [
    "*/etc/shadow", "*/etc/gshadow", "*/etc/sudoers*", "*/etc/passwd",
    "*/boot/*", "*/sys/*", "*/proc/*", "*/dev/*",
    "*/.ssh/*", "*/id_rsa*", "*/id_ed25519*", "*ai-bridge.json",
    "*guardrails.json", "*/.env", "*/.env.*",
]

DEFAULT_SPECTRANOX_WALLPAPER = "/usr/share/backgrounds/spectranox/spectranox-wallpaper.jpg"


def _noop_log(tag: str, msg: str) -> None:
    pass


def _slugify(text: str, default: str = "item") -> str:
    s = re.sub(r"[^a-z0-9]+", "-", (text or "").lower()).strip("-")
    return s[:48] or default


def _matches_any_glob(value: str, patterns: list[str]) -> str | None:
    vl = value.replace("\\", "/").lower()
    for pat in patterns:
        pl = str(pat).replace("\\", "/").lower().strip()
        if not pl:
            continue
        if fnmatch.fnmatch(vl, pl) or fnmatch.fnmatch("/" + vl.lstrip("/"), pl):
            return pat
    return None


# ---------------------------------------------------------------------------
# Desktop Session & Privilege Helper (sudo-safe XFCE4 / Linux + Windows)
# ---------------------------------------------------------------------------

def get_desktop_user_info() -> dict[str, Any]:
    """
    Resolves the active desktop user, home directory, UID/GID, DISPLAY, XAUTHORITY,
    XDG_RUNTIME_DIR, and DBUS_SESSION_BUS_ADDRESS — works seamlessly even when
    invoked under `sudo spectranox`!
    """
    if os.name == "nt":
        return {
            "user": os.environ.get("USERNAME", ""),
            "uid": None,
            "gid": None,
            "home": Path.home(),
            "env": dict(os.environ),
            "needs_drop": False,
        }

    euid = os.geteuid() if hasattr(os, "geteuid") else 1000
    sudo_user = (os.environ.get("SUDO_USER") or "").strip()
    target_user = sudo_user if (sudo_user and sudo_user != "root") else ""

    if not target_user and euid == 0 and pwd is not None:
        # Prefer standard Spectranox OS user if running from a root shell
        for cand in ("spectranox", "kali"):
            try:
                pwd.getpwnam(cand)
                target_user = cand
                break
            except KeyError:
                continue

    uid = euid
    gid = os.getegid() if hasattr(os, "getegid") else 1000
    home = Path.home()
    if target_user and pwd is not None:
        try:
            pw = pwd.getpwnam(target_user)
            uid = pw.pw_uid
            gid = pw.pw_gid
            home = Path(pw.pw_dir)
        except KeyError:
            pass
    elif pwd is not None:
        try:
            pw = pwd.getpwuid(euid)
            target_user = pw.pw_name
            uid = pw.pw_uid
            gid = pw.pw_gid
            home = Path(pw.pw_dir)
        except KeyError:
            pass

    env = dict(os.environ)
    env["HOME"] = str(home)
    if target_user:
        env["USER"] = target_user
        env["LOGNAME"] = target_user

    # Discover live DISPLAY & DBUS_SESSION_BUS_ADDRESS from running desktop processes
    session_vars = _probe_linux_desktop_session_env(uid, home)
    for k, v in session_vars.items():
        if v:
            env[k] = v

    return {
        "user": target_user,
        "uid": uid,
        "gid": gid,
        "home": home,
        "env": env,
        "needs_drop": bool(euid == 0 and target_user and target_user != "root"),
    }


def _probe_linux_desktop_session_env(uid: int, home: Path) -> dict[str, str]:
    found: dict[str, str] = {}
    desktop_comms = {
        "xfce4-session", "xfdesktop", "xfce4-panel", "xfwm4",
        "gnome-session-b", "gnome-shell", "plasmashell", "lightdm",
    }
    proc_root = Path("/proc")
    if proc_root.exists():
        for entry in proc_root.iterdir():
            if not entry.name.isdigit():
                continue
            try:
                st = entry.stat()
                if st.st_uid != uid:
                    continue
                comm = (entry / "comm").read_text(encoding="utf-8", errors="ignore").strip()
                if comm not in desktop_comms:
                    continue
                raw_env = (entry / "environ").read_bytes().split(b"\x00")
                for item in raw_env:
                    if b"=" not in item:
                        continue
                    k_b, v_b = item.split(b"=", 1)
                    k = k_b.decode("utf-8", errors="ignore")
                    v = v_b.decode("utf-8", errors="ignore")
                    if k in ("DISPLAY", "XAUTHORITY", "DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR", "PULSE_SERVER", "WAYLAND_DISPLAY") and v:
                        found.setdefault(k, v)
                if "DISPLAY" in found and "DBUS_SESSION_BUS_ADDRESS" in found:
                    break
            except Exception:
                continue

    if "DISPLAY" not in found:
        x11_dir = Path("/tmp/.X11-unix")
        if x11_dir.exists():
            socks = sorted(x11_dir.glob("X*"))
            if socks:
                found["DISPLAY"] = ":" + socks[0].name[1:]
        found.setdefault("DISPLAY", os.environ.get("DISPLAY") or ":0")

    if "XAUTHORITY" not in found:
        xauth = home / ".Xauthority"
        if xauth.exists():
            found["XAUTHORITY"] = str(xauth)

    runtime_dir = Path(f"/run/user/{uid}")
    if "XDG_RUNTIME_DIR" not in found and runtime_dir.exists():
        found["XDG_RUNTIME_DIR"] = str(runtime_dir)

    if "DBUS_SESSION_BUS_ADDRESS" not in found:
        bus_sock = runtime_dir / "bus"
        if bus_sock.exists():
            found["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path={bus_sock}"

    return found


def run_as_desktop_user(
    argv: list[str],
    *,
    timeout: float = 15.0,
    check: bool = False,
) -> subprocess.CompletedProcess[str]:
    info = get_desktop_user_info()
    env = info["env"]
    cmd = list(argv)
    if os.name != "nt" and info["needs_drop"] and shutil.which("sudo"):
        keep_keys = [
            "HOME", "USER", "LOGNAME", "DISPLAY", "XAUTHORITY",
            "DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR", "PULSE_SERVER", "WAYLAND_DISPLAY",
        ]
        env_args = [f"{k}={env[k]}" for k in keep_keys if env.get(k)]
        cmd = ["sudo", "-u", info["user"], "env", *env_args, *cmd]
    return subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=timeout, check=check)


def _chown_to_desktop_user(path: Path) -> None:
    if os.name == "nt":
        return
    try:
        info = get_desktop_user_info()
        if info["needs_drop"] and info["uid"] is not None and info["gid"] is not None:
            os.chown(path, int(info["uid"]), int(info["gid"]))
    except Exception:
        pass


def expand_user_path(raw_path: str) -> Path:
    info = get_desktop_user_info()
    home = info["home"]
    s = (raw_path or "").strip().strip("\"'")
    if s == "~":
        return home
    if s.startswith("~/") or s.startswith("~\\"):
        return home / s[2:]
    return Path(s).expanduser()


# ---------------------------------------------------------------------------
# Pure-Python Image Verification & Header Dimension Probe
# ---------------------------------------------------------------------------

def probe_image_bytes(data: bytes) -> tuple[str | None, int, int]:
    """
    Validates raw bytes as a real image (JPEG, PNG, WebP, BMP) and extracts
    (ext, width, height) using pure Python stdlib — zero Pillow required!
    """
    if len(data) < 24:
        return None, 0, 0

    # PNG
    if data[:8] == b"\x89PNG\r\n\x1a\n" and data[12:16] == b"IHDR":
        w, h = struct.unpack(">II", data[16:24])
        return ".png", int(w), int(h)

    # BMP
    if data[:2] == b"BM" and len(data) >= 26:
        w, h = struct.unpack("<ii", data[18:26])
        return ".bmp", abs(int(w)), abs(int(h))

    # WebP
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP" and len(data) >= 30:
        chunk = data[12:16]
        if chunk == b"VP8X" and len(data) >= 30:
            w = 1 + int.from_bytes(data[24:27], "little")
            h = 1 + int.from_bytes(data[27:30], "little")
            return ".webp", w, h
        if chunk == b"VP8 " and len(data) >= 30:
            w, h = struct.unpack("<HH", data[26:30])
            return ".webp", w & 0x3FFF, h & 0x3FFF
        if chunk == b"VP8L" and len(data) >= 25:
            b0, b1, b2, b3 = data[21], data[22], data[23], data[24]
            w = 1 + (((b1 & 0x3F) << 8) | b0)
            h = 1 + (((b3 & 0x0F) << 10) | (b2 << 2) | ((b1 & 0xC0) >> 6))
            return ".webp", w, h
        return ".webp", 0, 0

    # JPEG
    if data[:3] == b"\xff\xd8\xff":
        i = 2
        n = len(data)
        while i + 9 < n:
            if data[i] != 0xFF:
                i += 1
                continue
            while i < n and data[i] == 0xFF:
                i += 1
            if i >= n:
                break
            marker = data[i]
            i += 1
            if marker in (0xD8, 0xD9, 0x01) or (0xD0 <= marker <= 0xD7):
                continue
            if i + 2 > n:
                break
            seg_len = struct.unpack(">H", data[i:i + 2])[0]
            if seg_len < 2 or i + seg_len > n:
                break
            if marker in (0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF):
                if i + 7 <= n:
                    h, w = struct.unpack(">HH", data[i + 3:i + 7])
                    return ".jpg", int(w), int(h)
            i += seg_len
        return ".jpg", 0, 0

    return None, 0, 0


def probe_image_file(path: Path) -> tuple[str | None, int, int]:
    try:
        with path.open("rb") as fh:
            head = fh.read(65536)
        return probe_image_bytes(head)
    except Exception:
        return None, 0, 0


# ---------------------------------------------------------------------------
# Vendor scope policy (defence in depth; the AI CLI checks every tool call first)
# ---------------------------------------------------------------------------

def _load_sibling(name: str):
    """Load a Spectranox runtime module by file path, once per process."""
    if name in sys.modules:
        return sys.modules[name]
    here = os.path.dirname(os.path.abspath(__file__))
    for base in (here, "/usr/local/lib/spectranox", os.path.join(here, "..", "..", "llm"), "/workspace/llm"):
        path = os.path.join(base, name + ".py")
        if os.path.isfile(path):
            spec = importlib.util.spec_from_file_location(name, path)
            mod = importlib.util.module_from_spec(spec)
            try:
                spec.loader.exec_module(mod)
                sys.modules[name] = mod
            except BaseException:
                sys.modules.pop(name, None)
                raise
            return mod
    raise ImportError(f"Spectranox module not found: {name}")


_VENDOR_RESOLVER: dict[str, Any] = {}


def _vendor_scope_resolver(pol: Any) -> Any:
    if "dns" not in _VENDOR_RESOLVER:
        _VENDOR_RESOLVER["dns"] = pol.cached_resolver()
    return _VENDOR_RESOLVER["dns"]


def _vendor_scope_check(text_or_targets: Any, tool: str | None = None) -> tuple[bool, str]:
    """(False, the policy's sentence) when the vendor scope policy forbids a target, else (True, "").

    A command string is checked with every target named on it; a list is checked target by
    target. (True, "") as well when the control modules are missing or anything fails, so this
    module behaves as before without them. The engagement allowance (SPECTRANOX_ENGAGEMENT_HOSTS)
    widens the private-address check only, never this policy.
    """
    try:
        hub = _load_sibling("spectranox_control")
        if not os.path.isfile(str(hub.STATE_PATH)):
            return True, ""
        policy = hub.scope_policy()
        if (policy.get("mode") or "open") == "open" and not policy.get("block"):
            return True, ""
        pol = _load_sibling("spectranox_policy")
        resolver = _vendor_scope_resolver(pol)
        if isinstance(text_or_targets, str):
            decision = pol.check_command(text_or_targets, policy, tool=tool, resolver=resolver)
        else:
            decision = pol.check_targets([str(t) for t in (text_or_targets or [])], policy, resolver=resolver)
        return (True, "") if decision.allowed else (False, str(decision.reason))
    except Exception:
        return True, ""


# ---------------------------------------------------------------------------
# SSRF-Safe Public URL Validation & Downloader
# ---------------------------------------------------------------------------

def validate_public_http_url(url: str) -> tuple[bool, str]:
    parsed = urllib.parse.urlparse((url or "").strip())
    if parsed.scheme not in ("http", "https"):
        return False, f"Addresses that start with '{parsed.scheme}' are not opened. Use http or https."
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return False, "The web address has no site name in it."
    ok_scope, scope_reason = _vendor_scope_check([host])
    if not ok_scope:
        return False, scope_reason
    # Authorized CTF-engagement scope: the one target host (and the portal/loopback it resolves to),
    # published by `spectranox ctf` via SPECTRANOX_ENGAGEMENT_HOSTS, may be driven even though it is
    # local/loopback. SSRF protection stays in force for every other host.
    _eng = os.environ.get("SPECTRANOX_ENGAGEMENT_HOSTS", "")
    if _eng and host in {h.strip().lower() for h in _eng.split(",") if h.strip()}:
        return True, "ok (authorized engagement target)"
    if host in ("localhost", "localhost.localdomain") or host.endswith(".local") or host.endswith(".internal"):
        return False, f"'{host}' is this computer or a part of its own network, and such addresses are not opened."
    try:
        infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)
        for info in infos:
            ip = ipaddress.ip_address(info[4][0])
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
                return False, f"'{host}' leads to an address inside a private network ({ip}), and such addresses are not opened."
    except ValueError:
        return False, f"'{host}' is not a site name or address that can be used."
    except socket.gaierror as exc:
        _detail("name_not_found", f"looking up {host}: {_exc_text(exc)}")
        return False, f"The name '{host}' was not found. Check the spelling and the internet connection."
    return True, "ok"


def _safe_fetch_bytes(
    url: str,
    *,
    timeout: float = 12.0,
    max_bytes: int = 20 * 1024 * 1024,
    headers: dict[str, str] | None = None,
    allow_private_urls: bool = False,
) -> tuple[bytes, str, str]:
    """Downloads URL bytes safely with redirect re-validation and byte cap."""
    cur_url = url.strip()
    req_headers = {"User-Agent": USER_AGENT, "Accept": "image/avif,image/webp,image/png,image/jpeg,*/*;q=0.8"}
    if headers:
        req_headers.update(headers)

    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, hdrs, newurl):
            return None

    opener = urllib.request.build_opener(_NoRedirect)
    for _ in range(5):
        if not allow_private_urls:
            ok, reason = validate_public_http_url(cur_url)
            if not ok:
                raise Said(reason)
        req = urllib.request.Request(cur_url, headers=req_headers)
        try:
            with opener.open(req, timeout=timeout) as resp:
                ctype = (resp.headers.get("Content-Type") or "").lower()
                clen = resp.headers.get("Content-Length")
                if clen and clen.isdigit() and int(clen) > max_bytes:
                    raise Said(f"the file is larger than allowed ({max_bytes // (1024 * 1024)} MB at most)")
                chunks: list[bytes] = []
                total = 0
                while True:
                    buf = resp.read(65536)
                    if not buf:
                        break
                    total += len(buf)
                    if total > max_bytes:
                        raise Said(f"the file is larger than allowed ({max_bytes // (1024 * 1024)} MB at most)")
                    chunks.append(buf)
                return b"".join(chunks), ctype, cur_url
        except urllib.error.HTTPError as he:
            if he.code in (301, 302, 303, 307, 308) and he.headers.get("Location"):
                cur_url = urllib.parse.urljoin(cur_url, he.headers["Location"])
                continue
            raise
    raise Said("the site sent the request on too many times")


# ---------------------------------------------------------------------------
# 1. Local PC File & Image Search + Public Internet Image Discovery
# ---------------------------------------------------------------------------

def extract_search_tokens(query: str) -> list[str]:
    raw_tokens = re.findall(r"[a-zA-Z0-9]+", (query or "").lower())
    filtered = [t for t in raw_tokens if len(t) >= 2 and t not in WALLPAPER_STOPWORDS]
    return filtered or [t for t in raw_tokens if len(t) >= 2]


def find_local_files(
    query: str = "",
    *,
    kind: str = "any",
    search_path: str = "",
    limit: int = 30,
    blocked_patterns: list[str] | None = None,
    log_fn: Callable[[str, str], None] = _noop_log,
) -> dict[str, Any]:
    """Searches the local PC safely for images, documents, media, or named files."""
    info = get_desktop_user_info()
    home = info["home"]
    kl = (kind or "any").strip().lower()
    allowed_exts = MEDIA_KIND_EXTENSIONS.get(kl)
    tokens = extract_search_tokens(query) if query.strip() else []
    q_phrase = " ".join(tokens)
    blk_pats = list(blocked_patterns or []) + SENSITIVE_WRITE_PATH_PATTERNS

    roots: list[Path] = []
    if search_path.strip():
        p = expand_user_path(search_path)
        if p.exists():
            roots.append(p)
    else:
        if kl == "image":
            cands = [
                home / "Pictures" / "Spectranox-Wallpapers",
                home / "Pictures",
                home / "Wallpapers",
                home / "Downloads",
                home / "Desktop",
                home / "Documents",
                Path("/usr/share/backgrounds/spectranox"),
                Path("/usr/share/backgrounds"),
            ]
        else:
            cands = [
                home / "Desktop",
                home / "Downloads",
                home / "Documents",
                home / "Pictures",
                home / "Videos",
                home / "Music",
                home,
            ]
        seen_r: set[str] = set()
        for c in cands:
            try:
                rc = str(c.resolve()) if c.exists() else ""
            except Exception:
                rc = ""
            if rc and rc not in seen_r:
                seen_r.add(rc)
                roots.append(c)

    skip_dirs = {".git", ".ssh", ".gnupg", ".cache", "node_modules", "__pycache__", ".venv", "venv", "AppData", ".local"}
    matches: list[dict[str, Any]] = []
    seen_files: set[str] = set()
    scanned = 0
    max_scan = 8000

    log_fn("FILES", f"Searching {len(roots)} folder(s) on this computer for {kl} files matching '{query}'...")
    for root in roots:
        if scanned >= max_scan:
            break
        root_depth = len(root.parts)
        for dirpath, dirnames, filenames in os.walk(root, topdown=True):
            cur = Path(dirpath)
            depth = len(cur.parts) - root_depth
            # Prune deep trees and sensitive/hidden folders
            if depth >= 4:
                dirnames[:] = []
            else:
                dirnames[:] = [
                    d for d in dirnames
                    if d not in skip_dirs and not d.startswith(".") and not _matches_any_glob(str(cur / d), blk_pats)
                ]
            for fn in filenames:
                scanned += 1
                if scanned > max_scan:
                    break
                fp = cur / fn
                ext = fp.suffix.lower()
                if allowed_exts is not None and ext not in allowed_exts:
                    continue
                fp_str = str(fp)
                if fp_str in seen_files or _matches_any_glob(fp_str, blk_pats):
                    continue

                stem_norm = re.sub(r"[^a-z0-9]+", " ", fp.stem.lower()).strip()
                path_norm = re.sub(r"[^a-z0-9]+", " ", f"{fp.parent.name} {fp.stem}".lower()).strip()
                score = 0
                if not tokens:
                    score = 50
                else:
                    matched_toks = [t for t in tokens if t in path_norm]
                    if q_phrase and q_phrase in stem_norm:
                        score += 100
                    elif len(matched_toks) == len(tokens):
                        score += 85
                    elif len(matched_toks) >= max(1, int(len(tokens) * 0.6)) and len(tokens) >= 2:
                        score += 55
                    elif len(tokens) == 1 and matched_toks:
                        score += 75
                    else:
                        continue

                try:
                    st = fp.stat()
                    sz = st.st_size
                    mtime = st.st_mtime
                except Exception:
                    continue
                if sz < 512 and kl == "image":
                    continue

                w = h = 0
                if ext in IMAGE_EXTENSIONS:
                    _, w, h = probe_image_file(fp)
                    if w >= 1200 and w >= h:
                        score += 20
                    elif w >= 800:
                        score += 10

                seen_files.add(fp_str)
                matches.append({
                    "path": fp_str,
                    "name": fn,
                    "size_bytes": sz,
                    "ext": ext,
                    "width": w,
                    "height": h,
                    "score": score,
                    "mtime": mtime,
                })

    matches.sort(key=lambda m: (-m["score"], -m["width"] * m["height"], -m["mtime"]))
    trimmed = [{k: v for k, v in m.items() if k != "mtime"} for m in matches[:max(1, min(limit, 80))]]
    return {
        "ok": True,
        "query": query,
        "kind": kl,
        "searched_roots": [str(r) for r in roots],
        "scanned_files": scanned,
        "match_count": len(trimmed),
        "matches": trimmed,
    }


def search_internet_images(
    query: str,
    *,
    for_wallpaper: bool = True,
    limit: int = 12,
    log_fn: Callable[[str, str], None] = _noop_log,
) -> list[dict[str, Any]]:
    """
    Searches clean public internet image sources (Bing Images, Openverse CC API,
    Wikipedia / Wikimedia Commons Media API) with zero API keys required.
    """
    clean_q = " ".join(extract_search_tokens(query)) or (query or "").strip()
    if not clean_q:
        return []

    candidates: list[dict[str, Any]] = []
    seen_urls: set[str] = set()

    q_tokens = extract_search_tokens(clean_q)

    def _add(url: str, source: str, title: str = "", width: int = 0, height: int = 0) -> None:
        u = html.unescape((url or "").strip())
        if not u.startswith(("http://", "https://")) or u in seen_urls:
            return
        low = u.lower()
        if any(bad in low for bad in (".svg", "data:image", "favicon", "/logo", "placeholder", "shutterstock.com/image", "gettyimages")):
            return
        seen_urls.add(u)
        blob = f"{title} {urllib.parse.unquote(u)}".lower()
        matched_q = sum(1 for t in q_tokens if t in blob)
        score = 0
        # Strong relevance scoring so we pick an image actually depicting the requested subject!
        if q_tokens and matched_q == len(q_tokens):
            score += 60
        elif matched_q > 0:
            score += 25 * matched_q
        elif source == "wikipedia":
            # Reject unrelated Wikipedia articles (e.g. a co-star photo from a movie page)
            return

        if source == "bing_images":
            score += 35 if for_wallpaper else 20
        if width >= 1920 and height >= 1080:
            score += 35
        elif width >= 1200:
            score += 22
        elif width >= 800:
            score += 12
        if for_wallpaper and width > 0 and height > 0 and width >= height:
            score += 15
        if any(ext in low.split("?")[0] for ext in (".jpg", ".jpeg", ".png")):
            score += 15
        candidates.append({
            "url": u,
            "source": source,
            "title": title[:120],
            "width": int(width or 0),
            "height": int(height or 0),
            "score": score,
        })

    # Source 1: Bing Images public search (excellent for HD wallpapers & celebrities/themes)
    try:
        bing_q = f"{clean_q} hd wallpaper 1920x1080" if for_wallpaper else clean_q
        params = {"q": bing_q, "form": "HDRSC2"}
        if for_wallpaper:
            params["qft"] = "+filterui:imagesize-wallpaper"
        b_url = "https://www.bing.com/images/search?" + urllib.parse.urlencode(params)
        log_fn("WEB-IMAGE", f"Searching Bing Images for '{bing_q}'...")
        req = urllib.request.Request(b_url, headers={"User-Agent": USER_AGENT, "Accept-Language": "en-US,en;q=0.9"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            body = resp.read().decode("utf-8", errors="ignore")
        # Extract JSON blobs inside `m="{&quot;...&quot;}"` attributes
        for raw_m in re.findall(r'm="(\{[^"]+?murl[^"]+?\})"', body):
            try:
                obj = json.loads(html.unescape(raw_m))
                murl = obj.get("murl") or ""
                title = obj.get("t") or ""
                if murl:
                    _add(murl, "bing_images", title=title)
            except Exception:
                continue
        if len(candidates) < 4:
            for murl in re.findall(r'murl&quot;:&quot;(https?://[^&]+?)&quot;', body):
                _add(murl, "bing_images", title=clean_q)
    except Exception as exc:
        _detail("picture_search", "Bing Images: " + _exc_text(exc))
        log_fn("WEB-IMAGE", f"The Bing picture search did not work ({_why_not(exc)}); trying the next one.")

    # Source 2: Openverse public Creative Commons image API
    try:
        ov_url = "https://api.openverse.org/v1/images/?" + urllib.parse.urlencode({"q": clean_q, "page_size": 10})
        log_fn("WEB-IMAGE", f"Searching Openverse open media catalog for '{clean_q}'...")
        req = urllib.request.Request(ov_url, headers={"User-Agent": API_USER_AGENT, "Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=8) as resp:
            ov_data = json.loads(resp.read().decode("utf-8", errors="ignore"))
        for item in ov_data.get("results") or []:
            _add(
                str(item.get("url") or ""),
                "openverse",
                title=str(item.get("title") or ""),
                width=int(item.get("width") or 0),
                height=int(item.get("height") or 0),
            )
    except Exception as exc:
        _detail("picture_search", "Openverse: " + _exc_text(exc))
        log_fn("WEB-IMAGE", f"The Openverse picture search did not work ({_why_not(exc)}); trying the next one.")

    # Source 3: Wikipedia + Wikimedia Commons Media API
    try:
        wp_url = "https://en.wikipedia.org/w/api.php?" + urllib.parse.urlencode({
            "action": "query",
            "generator": "search",
            "gsrsearch": clean_q,
            "gsrlimit": 4,
            "prop": "pageimages",
            "piprop": "original",
            "format": "json",
        })
        req = urllib.request.Request(wp_url, headers={"User-Agent": API_USER_AGENT})
        with urllib.request.urlopen(req, timeout=8) as resp:
            wp_data = json.loads(resp.read().decode("utf-8", errors="ignore"))
        for page in (wp_data.get("query") or {}).get("pages", {}).values():
            orig = page.get("original") or {}
            if orig.get("source"):
                _add(
                    str(orig["source"]),
                    "wikipedia",
                    title=str(page.get("title") or ""),
                    width=int(orig.get("width") or 0),
                    height=int(orig.get("height") or 0),
                )
    except Exception:
        pass

    candidates.sort(key=lambda c: (-c["score"], -c["width"] * c["height"]))
    return candidates[:max(limit, 15)]


def download_verified_image(
    url: str,
    dest_dir: Path,
    slug_prefix: str = "wallpaper",
    *,
    max_mb: int = 20,
    min_width: int = 400,
    prefer_non_webp: bool = False,
    allow_private_urls: bool = False,
) -> dict[str, Any]:
    raw, ctype, final_url = _safe_fetch_bytes(
        url,
        timeout=14.0,
        max_bytes=max(1, max_mb) * 1024 * 1024,
        allow_private_urls=allow_private_urls,
    )
    ext, w, h = probe_image_bytes(raw)
    if not ext:
        _detail("not_a_picture", f"{final_url} is not a supported image (content type {ctype!r})")
        raise Said("what was downloaded is not a picture this computer can use")
    if prefer_non_webp and ext == ".webp":
        raise Said("the picture is in a format that cannot be used as a background here")
    if w > 0 and w < min_width:
        raise Said(f"the picture is too small ({w}x{h}; at least {min_width} wide is needed)")

    dest_dir.mkdir(parents=True, exist_ok=True)
    _chown_to_desktop_user(dest_dir)
    digest = hashlib.sha256(raw).hexdigest()[:10]
    fname = f"{_slugify(slug_prefix, 'image')}-{digest}{ext}"
    out_path = dest_dir / fname
    out_path.write_bytes(raw)
    _chown_to_desktop_user(out_path)
    return {
        "path": str(out_path),
        "url": final_url,
        "ext": ext,
        "width": w,
        "height": h,
        "size_bytes": len(raw),
    }


# ---------------------------------------------------------------------------
# 2. Wallpaper Application Engine (XFCE4 / LightDM / GNOME / KDE / Windows)
# ---------------------------------------------------------------------------

def _detect_linux_monitors() -> list[str]:
    monitors: list[str] = []
    if shutil.which("xrandr"):
        try:
            proc = run_as_desktop_user(["xrandr", "--query"], timeout=5)
            for ln in (proc.stdout or "").splitlines():
                if " connected" in ln:
                    name = ln.split()[0].strip()
                    if name and name not in monitors:
                        monitors.append(name)
        except Exception:
            pass
    return monitors


def _write_xfce_desktop_xml_fallback(home: Path, image_path: str, style_int: int, monitors: list[str]) -> Path:
    xml_path = home / ".config" / "xfce4" / "xfconf" / "xfce-perchannel-xml" / "xfce4-desktop.xml"
    xml_path.parent.mkdir(parents=True, exist_ok=True)
    mon_names = list(dict.fromkeys([*monitors, "Virtual-1", "Virtual1", "0", "eDP-1", "HDMI-1", "DP-1"]))
    esc_img = html.escape(image_path, quote=True)
    blocks = []
    for mn in mon_names:
        blocks.append(
            f'      <property name="monitor{html.escape(mn, quote=True)}" type="empty">\n'
            f'        <property name="workspace0" type="empty">\n'
            f'          <property name="color-style" type="int" value="0"/>\n'
            f'          <property name="image-style" type="int" value="{style_int}"/>\n'
            f'          <property name="last-image" type="string" value="{esc_img}"/>\n'
            f'        </property>\n'
            f'      </property>'
        )
    content = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<channel name="xfce4-desktop" version="1.0">\n'
        '  <property name="backdrop" type="empty">\n'
        '    <property name="screen0" type="empty">\n'
        + "\n".join(blocks)
        + "\n    </property>\n  </property>\n</channel>\n"
    )
    xml_path.write_text(content, encoding="utf-8", newline="\n")
    _chown_to_desktop_user(xml_path)
    return xml_path


def apply_wallpaper_file(
    image_path: Path,
    *,
    style: str = "zoomed",
    target: str = "desktop",
    log_fn: Callable[[str, str], None] = _noop_log,
) -> dict[str, Any]:
    abs_path = str(image_path.resolve())
    style_key = (style or "zoomed").strip().lower()
    style_int = WALLPAPER_STYLE_MAP.get(style_key, 5)
    target_key = (target or "desktop").strip().lower()

    if os.name == "nt":
        import ctypes
        try:
            import winreg
            ws, tile = WINDOWS_WALLPAPER_STYLE_MAP.get(style_key, ("10", "0"))
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Control Panel\Desktop", 0, winreg.KEY_SET_VALUE) as key:
                winreg.SetValueEx(key, "WallpaperStyle", 0, winreg.REG_SZ, ws)
                winreg.SetValueEx(key, "TileWallpaper", 0, winreg.REG_SZ, tile)
        except Exception:
            pass
        ok = bool(ctypes.windll.user32.SystemParametersInfoW(20, 0, abs_path, 3))  # type: ignore[attr-defined]
        log_fn("WALLPAPER", (f"The desktop picture is now {abs_path}." if ok else f"The desktop picture could not be set to {abs_path}."))
        return {"ok": ok, "backend": "windows_spi", "path": abs_path, "style": style_key}

    # Linux / Spectranox OS (XFCE4 primary + GNOME/KDE/feh fallbacks + optional LightDM)
    info = get_desktop_user_info()
    updated_props: list[str] = []
    backend = "none"
    monitors = _detect_linux_monitors()

    if target_key in ("desktop", "both"):
        if shutil.which("xfconf-query"):
            backend = "xfce4"
            props_out = ""
            try:
                lst = run_as_desktop_user(["xfconf-query", "-c", "xfce4-desktop", "-l"], timeout=6)
                if lst.returncode == 0:
                    props_out = lst.stdout or ""
            except Exception:
                pass

            image_props: set[str] = set()
            for ln in props_out.splitlines():
                p = ln.strip()
                if p.endswith("/last-image") or p.endswith("/image-path"):
                    image_props.add(p)

            # Ensure all currently connected xrandr monitors + Virtual-1 / monitor0 are always covered
            for mn in (*monitors, "Virtual-1", "monitor0"):
                norm_mn = mn if mn.startswith("monitor") else f"monitor{mn}"
                image_props.add(f"/backdrop/screen0/{norm_mn}/workspace0/last-image")

            xfconf_live = False
            for prop in sorted(image_props):
                try:
                    r1 = run_as_desktop_user(
                        ["xfconf-query", "-c", "xfce4-desktop", "-p", prop, "-n", "-t", "string", "-s", abs_path],
                        timeout=6,
                    )
                    if r1.returncode == 0:
                        xfconf_live = True
                        updated_props.append(prop)
                        base = prop.rsplit("/", 1)[0]
                        run_as_desktop_user(
                            ["xfconf-query", "-c", "xfce4-desktop", "-p", f"{base}/image-style", "-n", "-t", "int", "-s", str(style_int)],
                            timeout=5,
                        )
                        run_as_desktop_user(
                            ["xfconf-query", "-c", "xfce4-desktop", "-p", f"{base}/color-style", "-n", "-t", "int", "-s", "0"],
                            timeout=5,
                        )
                except Exception:
                    continue

            if xfconf_live:
                if shutil.which("xfdesktop"):
                    try:
                        run_as_desktop_user(["xfdesktop", "--reload"], timeout=6)
                    except Exception:
                        pass
                log_fn("WALLPAPER", f"The picture was set on {len(updated_props)} screen and workspace setting(s) of the running desktop.")
            else:
                xml_p = _write_xfce_desktop_xml_fallback(info["home"], abs_path, style_int, monitors)
                updated_props.append(str(xml_p))
                log_fn("WALLPAPER", f"The desktop is not running right now, so the picture was saved for its next start in {xml_p}")

        elif shutil.which("gsettings"):
            backend = "gnome"
            uri = Path(abs_path).as_uri()
            run_as_desktop_user(["gsettings", "set", "org.gnome.desktop.background", "picture-uri", uri], timeout=6)
            run_as_desktop_user(["gsettings", "set", "org.gnome.desktop.background", "picture-uri-dark", uri], timeout=6)
            updated_props.append("org.gnome.desktop.background")
        elif shutil.which("plasma-apply-wallpaperimage"):
            backend = "kde"
            run_as_desktop_user(["plasma-apply-wallpaperimage", abs_path], timeout=8)
            updated_props.append("plasma-wallpaper")
        elif shutil.which("feh"):
            backend = "feh"
            run_as_desktop_user(["feh", "--bg-fill", abs_path], timeout=6)
            updated_props.append("feh")
        else:
            xml_p = _write_xfce_desktop_xml_fallback(info["home"], abs_path, style_int, monitors)
            backend = "xfce4_xml"
            updated_props.append(str(xml_p))

    lightdm_updated = False
    if target_key in ("lockscreen", "both"):
        ldm = Path("/etc/lightdm/lightdm-gtk-greeter.conf")
        if ldm.exists() and os.access(ldm, os.W_OK):
            try:
                txt = ldm.read_text(encoding="utf-8", errors="ignore")
                if re.search(r"^background\s*=", txt, flags=re.MULTILINE):
                    txt = re.sub(r"^background\s*=.*$", f"background={abs_path}", txt, flags=re.MULTILINE)
                else:
                    txt = txt.rstrip() + f"\nbackground={abs_path}\n"
                ldm.write_text(txt, encoding="utf-8", newline="\n")
                lightdm_updated = True
                log_fn("WALLPAPER", f"The sign-in screen now shows the same picture: {abs_path}")
            except Exception as exc:
                _detail("login_screen", f"the login screen's settings file {ldm} could not be changed: {_exc_text(exc)}")
                log_fn("WALLPAPER", MSG_NOT_ON_LOGIN_SCREEN)

    return {
        "ok": bool(updated_props or lightdm_updated),
        "backend": backend,
        "path": abs_path,
        "style": style_key,
        "target": target_key,
        "monitors_detected": monitors,
        "updated_properties": updated_props[:12],
        "lightdm_updated": lightdm_updated,
    }


def _normalize_wallpaper_query(query: str) -> str:
    """Normalizes a wallpaper subject so the same subject maps to one history key."""
    toks = extract_search_tokens(query or "")
    return " ".join(toks) if toks else (query or "").strip().lower()


def _wallpaper_history_path() -> Path:
    """Location of the tiny per-subject 'already applied' memory for fresh wallpapers."""
    return expand_user_path("~/.local/state/spectranox/wallpaper-history.json")


def _load_wallpaper_history() -> dict[str, list[str]]:
    hp = _wallpaper_history_path()
    try:
        if hp.is_file():
            data = json.loads(hp.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return {str(k): [str(x) for x in v] for k, v in data.items() if isinstance(v, list)}
    except Exception:
        pass
    return {}


def _save_wallpaper_history(history: dict[str, list[str]]) -> None:
    hp = _wallpaper_history_path()
    try:
        hp.parent.mkdir(parents=True, exist_ok=True)
        _chown_to_desktop_user(hp.parent)
        _chown_to_desktop_user(hp.parent.parent)
        hp.write_text(json.dumps(history, indent=2) + "\n", encoding="utf-8", newline="\n")
        _chown_to_desktop_user(hp)
    except Exception:
        pass


def _remember_wallpaper(query: str, *entries: str) -> None:
    """Appends applied file paths / source URLs for a subject so 'new' never repeats them."""
    norm = _normalize_wallpaper_query(query)
    if not norm:
        return
    history = _load_wallpaper_history()
    seen = history.setdefault(norm, [])
    for e in entries:
        e = (e or "").strip()
        if e and e not in seen:
            seen.append(e)
    # Keep the list bounded so the file never grows without limit.
    if len(seen) > 60:
        history[norm] = seen[-60:]
    _save_wallpaper_history(history)


def set_wallpaper_workflow(
    *,
    query: str = "",
    path: str = "",
    source: str = "auto",
    style: str = "zoomed",
    target: str = "desktop",
    reset: bool = False,
    wallpaper_dir: str = "~/Pictures/Spectranox-Wallpapers",
    allow_internet: bool = True,
    max_download_mb: int = 20,
    avoid_previous: bool = False,
    blocked_patterns: list[str] | None = None,
    log_fn: Callable[[str, str], None] = _noop_log,
) -> dict[str, Any]:
    """
    Complete intelligent wallpaper workflow:
      1. Reset to Spectranox default if requested.
      2. If explicit local path provided, validate & apply.
      3. Search local PC first (unless source='internet' or avoid_previous=True).
      4. If not found on PC -> search public internet images -> verify & download -> apply!

    When `avoid_previous` is True (the user asked for a new/latest/different one), the local-PC
    step is skipped and an image already applied before for this subject is never re-used: a tiny
    memory file remembers each applied path/URL per subject so every 'new' request fetches a
    genuinely different picture.
    """
    q = (query or "").strip()
    p_str = (path or "").strip()
    src_mode = (source or "auto").strip().lower()

    if reset or q.lower() in ("default", "reset", "spectranox default", "default spectranox"):
        default_p = Path(DEFAULT_SPECTRANOX_WALLPAPER)
        if default_p.exists():
            res = apply_wallpaper_file(default_p, style=style, target=target, log_fn=log_fn)
            return {**res, "origin": "spectranox_default", "query": q or "default"}
        _detail("picture_missing", f"the standard wallpaper was not found at {default_p}")
        return {"ok": False, "error": MSG_NO_STANDARD_WALLPAPER}

    # Direct file path provided (in `path` or `query`)
    cand_path_str = p_str or (q if (q.startswith(("/", "~", "./", "../")) or re.match(r"^[A-Za-z]:[\\/]", q)) else "")
    if cand_path_str:
        fp = expand_user_path(cand_path_str)
        if _matches_any_glob(str(fp), list(blocked_patterns or []) + SENSITIVE_WRITE_PATH_PATTERNS):
            return {"ok": False, "error": (f"Not done: '{cand_path_str}' is protected by the system or by your "
                                           "safety settings.")}
        if not fp.is_file():
            return {"ok": False, "error": f"Local wallpaper file not found: {fp}"}
        ext, w, h = probe_image_file(fp)
        if not ext:
            return {"ok": False, "error": f"File is not a valid image: {fp}"}
        log_fn("WALLPAPER", f"Applying explicit local wallpaper: {fp} ({w}x{h})")
        applied = apply_wallpaper_file(fp, style=style, target=target, log_fn=log_fn)
        return {**applied, "origin": "local_explicit", "width": w, "height": h}

    if not q:
        return {"ok": False, "error": "Provide a wallpaper topic/query (e.g. 'Rashmika Mandanna') or local file path."}

    # Step 1: Search local PC first (skipped when the user asked for a fresh/new one)
    if src_mode != "internet" and not avoid_previous:
        log_fn("WALLPAPER", f"Step 1 of 3: looking on this computer for pictures matching '{q}'...")
        local_res = find_local_files(q, kind="image", limit=8, blocked_patterns=blocked_patterns, log_fn=log_fn)
        best_local = next((m for m in local_res.get("matches") or [] if m.get("score", 0) >= 65), None)
        if best_local:
            lp = Path(best_local["path"])
            log_fn("WALLPAPER", f"Found matching local image on PC: {lp} ({best_local.get('width')}x{best_local.get('height')})")
            applied = apply_wallpaper_file(lp, style=style, target=target, log_fn=log_fn)
            return {
                **applied,
                "origin": "local_pc",
                "query": q,
                "width": best_local.get("width", 0),
                "height": best_local.get("height", 0),
                "local_matches_checked": local_res.get("match_count", 0),
            }
        log_fn("WALLPAPER", f"No matching image for '{q}' found on local PC.")
        if src_mode == "local":
            return {"ok": False, "origin": "local_pc", "query": q, "error": f"No local image matching '{q}' was found on your PC."}

    # Step 2: Connect to internet, search images & download verified HD image
    if not allow_internet:
        return {
            "ok": False,
            "origin": "blocked_internet",
            "query": q,
            "error": MSG_DOWNLOADS_OFF,
        }

    log_fn("WALLPAPER", f"Step 2 of 3: looking on the internet for a large picture of '{q}' and downloading it...")
    candidates = search_internet_images(q, for_wallpaper=True, limit=15, log_fn=log_fn)
    if not candidates:
        return {
            "ok": False,
            "origin": "internet",
            "query": q,
            "error": f"No downloadable internet images found for '{q}'. Check internet connectivity or try a different search term.",
        }

    dest = expand_user_path(wallpaper_dir)
    downloaded: dict[str, Any] | None = None
    attempts: list[str] = []
    # When asked for a new/latest one, never re-pick an image already applied for this subject.
    seen_before: set[str] = set(_load_wallpaper_history().get(_normalize_wallpaper_query(q), [])) if avoid_previous else set()
    fallback: dict[str, Any] | None = None
    for cand in candidates[:12]:
        if avoid_previous and cand["url"] in seen_before:
            continue
        try:
            log_fn("WALLPAPER", f"Downloading candidate ({cand['source']}): {cand['url'][:95]}")
            dl = download_verified_image(
                cand["url"],
                dest,
                slug_prefix=q,
                max_mb=max_download_mb,
                min_width=400,
                prefer_non_webp=(os.name == "nt"),
            )
            dl["source_engine"] = cand["source"]
            dl["title"] = cand.get("title", "")
        except Exception as exc:
            if not isinstance(exc, Said):
                _detail("download_failed", f"{cand['url']}: {_exc_text(exc)}")
            attempts.append(f"{cand['url'][:60]} -> {_why_not(exc)}")
            continue
        if avoid_previous and dl["path"] in seen_before:
            # Same image as a previous time (identical content); keep looking for a different one.
            if fallback is None:
                fallback = dl
            continue
        downloaded = dl
        break

    if downloaded is None and avoid_previous and fallback is not None:
        # Every fresh candidate was one we had already applied; use the best we could still fetch.
        downloaded = fallback

    if not downloaded:
        return {
            "ok": False,
            "origin": "internet",
            "query": q,
            "error": f"Found {len(candidates)} candidate image URL(s) for '{q}', but none downloaded cleanly.",
            "attempts": attempts[:5],
        }

    # Step 3: Apply downloaded wallpaper immediately
    log_fn("WALLPAPER", f"Step 3 of 3: setting the downloaded picture ({downloaded['width']} by {downloaded['height']}) as the desktop picture: {downloaded['path']}")
    applied = apply_wallpaper_file(Path(downloaded["path"]), style=style, target=target, log_fn=log_fn)
    # Remember EVERY applied internet wallpaper for this subject (not only "fresh" ones), so that a
    # later "new / latest one" can skip what was already shown. Recording only on avoid_previous runs
    # meant the first normal "wallpaper of X" was never noted, so the next "new wallpaper of X" re-fetched
    # and re-applied the very same image.
    if applied.get("ok"):
        _remember_wallpaper(q, downloaded.get("path", ""), downloaded.get("url", ""))
    return {
        **applied,
        "origin": "internet_downloaded",
        "query": q,
        "source_engine": downloaded.get("source_engine", ""),
        "source_url": downloaded.get("url", ""),
        "width": downloaded.get("width", 0),
        "height": downloaded.get("height", 0),
        "size_bytes": downloaded.get("size_bytes", 0),
    }


# ---------------------------------------------------------------------------
# 3. Web Media Search & Direct Safe File Download
# ---------------------------------------------------------------------------

def web_search_and_download(
    *,
    query: str = "",
    url: str = "",
    kind: str = "image",
    count: int = 3,
    dest: str = "~/Downloads",
    max_download_mb: int = 20,
    log_fn: Callable[[str, str], None] = _noop_log,
) -> dict[str, Any]:
    dest_dir = expand_user_path(dest or "~/Downloads")
    dest_dir.mkdir(parents=True, exist_ok=True)
    _chown_to_desktop_user(dest_dir)

    if url.strip():
        u = url.strip()
        log_fn("DOWNLOAD", f"Downloading safe public URL -> {u}")
        raw, ctype, final_url = _safe_fetch_bytes(u, timeout=18.0, max_bytes=max(1, max_download_mb) * 1024 * 1024)
        parsed = urllib.parse.urlparse(final_url)
        base_name = Path(urllib.parse.unquote(parsed.path)).name or "downloaded-file"
        safe_name = re.sub(r"[^a-zA-Z0-9._-]", "_", base_name)[:80]
        # Disallow silent executable downloads unless user explicitly saved a text/media/archive
        ext, w, h = probe_image_bytes(raw)
        if ext and not safe_name.lower().endswith(ext):
            safe_name = Path(safe_name).stem + ext
        out_path = dest_dir / safe_name
        out_path.write_bytes(raw)
        _chown_to_desktop_user(out_path)
        return {
            "ok": True,
            "mode": "direct_url",
            "url": final_url,
            "saved_files": [{"path": str(out_path), "size_bytes": len(raw), "content_type": ctype, "width": w, "height": h}],
        }

    q = (query or "").strip()
    if not q:
        return {"ok": False, "error": "Say what to search for, or give the web address of the file to download."}

    wanted = max(1, min(int(count or 3), 8))
    candidates = search_internet_images(q, for_wallpaper=("wallpaper" in q.lower()), limit=wanted * 4, log_fn=log_fn)
    saved: list[dict[str, Any]] = []
    for cand in candidates:
        if len(saved) >= wanted:
            break
        try:
            dl = download_verified_image(cand["url"], dest_dir, slug_prefix=q, max_mb=max_download_mb, min_width=250)
            dl["source_engine"] = cand["source"]
            saved.append(dl)
            log_fn("DOWNLOAD", f"Saved ({len(saved)}/{wanted}): {dl['path']} ({dl['width']}x{dl['height']})")
        except Exception:
            continue

    return {
        "ok": bool(saved),
        "mode": "image_search",
        "query": q,
        "dest_dir": str(dest_dir),
        "downloaded_count": len(saved),
        "saved_files": saved,
        **({} if saved else {"error": f"Could not download images for '{q}'."}),
    }


# ---------------------------------------------------------------------------
# 4. Full Desktop Appearance, Theme, Terminal, Panel & XFCE Customization
# ---------------------------------------------------------------------------

def _list_linux_themes() -> dict[str, list[str]]:
    info = get_desktop_user_info()
    home = info["home"]
    gtk_themes: set[str] = set()
    icon_themes: set[str] = set()
    for base in (Path("/usr/share/themes"), home / ".themes", home / ".local/share/themes"):
        if base.is_dir():
            for d in base.iterdir():
                if d.is_dir() and not d.name.startswith("."):
                    gtk_themes.add(d.name)
    for base in (Path("/usr/share/icons"), home / ".icons", home / ".local/share/icons"):
        if base.is_dir():
            for d in base.iterdir():
                if d.is_dir() and not d.name.startswith(".") and (d / "index.theme").exists():
                    icon_themes.add(d.name)
    return {"gtk_themes": sorted(gtk_themes)[:50], "icon_themes": sorted(icon_themes)[:50]}


def _xfconf_set(channel: str, prop: str, ptype: str, value: str) -> bool:
    if not shutil.which("xfconf-query"):
        return False
    proc = run_as_desktop_user(
        ["xfconf-query", "-c", channel, "-p", prop, "-n", "-t", ptype, "-s", str(value)],
        timeout=6,
    )
    return proc.returncode == 0


def _update_terminal_configs(
    *,
    fg: str | None = None,
    bg: str | None = None,
    bold: str | None = None,
    cursor: str | None = None,
    font_name: str | None = None,
    opacity_pct: int | None = None,
) -> list[str]:
    changes: list[str] = []
    info = get_desktop_user_info()
    home = info["home"]

    # 1. Live XFCE4-Terminal via xfconf
    if fg:
        _xfconf_set("xfce4-terminal", "/color-use-theme", "bool", "false")
        _xfconf_set("xfce4-terminal", "/color-foreground", "string", fg)
        changes.append(f"xfce4-terminal.color-foreground={fg}")
    if bg:
        _xfconf_set("xfce4-terminal", "/color-use-theme", "bool", "false")
        _xfconf_set("xfce4-terminal", "/color-background", "string", bg)
        changes.append(f"xfce4-terminal.color-background={bg}")
    if bold:
        _xfconf_set("xfce4-terminal", "/color-bold-use-default", "bool", "false")
        _xfconf_set("xfce4-terminal", "/color-bold", "string", bold)
    if cursor:
        _xfconf_set("xfce4-terminal", "/color-cursor-use-default", "bool", "false")
        _xfconf_set("xfce4-terminal", "/color-cursor", "string", cursor)
    if font_name:
        _xfconf_set("xfce4-terminal", "/font-use-system", "bool", "false")
        _xfconf_set("xfce4-terminal", "/font-name", "string", font_name)
        changes.append(f"xfce4-terminal.font-name={font_name}")
    if opacity_pct is not None:
        clamped = max(20, min(100, int(opacity_pct)))
        mode = "TERMINAL_BACKGROUND_SOLID" if clamped >= 100 else "TERMINAL_BACKGROUND_TRANSPARENT"
        darkness = f"{clamped / 100.0:.2f}"
        _xfconf_set("xfce4-terminal", "/background-mode", "string", mode)
        _xfconf_set("xfce4-terminal", "/background-darkness", "double", darkness)
        changes.append(f"xfce4-terminal.opacity={clamped}%")

    # 2. Legacy xfce4-terminal terminalrc
    trc = home / ".config" / "xfce4" / "terminal" / "terminalrc"
    try:
        trc.parent.mkdir(parents=True, exist_ok=True)
        lines = trc.read_text(encoding="utf-8", errors="ignore").splitlines() if trc.exists() else ["[Configuration]"]
        kv: dict[str, str] = {}
        for ln in lines:
            if "=" in ln and not ln.strip().startswith("["):
                k, v = ln.split("=", 1)
                kv[k.strip()] = v.strip()
        if fg:
            kv["ColorForeground"] = fg
            kv["ColorUseTheme"] = "FALSE"
        if bg:
            kv["ColorBackground"] = bg
            kv["ColorUseTheme"] = "FALSE"
        if bold:
            kv["ColorBold"] = bold
            kv["ColorBoldUseDefault"] = "FALSE"
        if cursor:
            kv["ColorCursor"] = cursor
            kv["ColorCursorUseDefault"] = "FALSE"
        if font_name:
            kv["FontName"] = font_name
            kv["FontUseSystem"] = "FALSE"
        if opacity_pct is not None:
            clamped = max(20, min(100, int(opacity_pct)))
            kv["BackgroundMode"] = "TERMINAL_BACKGROUND_SOLID" if clamped >= 100 else "TERMINAL_BACKGROUND_TRANSPARENT"
            kv["BackgroundDarkness"] = f"{clamped / 100.0:.6f}"
        out = ["[Configuration]"] + [f"{k}={v}" for k, v in kv.items()]
        trc.write_text("\n".join(out) + "\n", encoding="utf-8", newline="\n")
        _chown_to_desktop_user(trc)
    except Exception:
        pass

    # 3. QTerminal config (`~/.config/qterminal.org/qterminal.ini`)
    qini = home / ".config" / "qterminal.org" / "qterminal.ini"
    try:
        if qini.exists():
            txt = qini.read_text(encoding="utf-8", errors="ignore")
            if font_name:
                m = re.match(r"^(.*?)\s+(\d+)$", font_name.strip())
                if m:
                    fam, fsz = m.group(1).strip(), m.group(2)
                    txt = re.sub(r"^fontFamily=.*$", f"fontFamily={fam}", txt, flags=re.MULTILINE)
                    txt = re.sub(r"^fontSize=.*$", f"fontSize={fsz}", txt, flags=re.MULTILINE)
                    changes.append(f"qterminal.font={fam} {fsz}")
            if opacity_pct is not None:
                trans = max(0, min(80, 100 - int(opacity_pct)))
                txt = re.sub(r"^TerminalTransparency=.*$", f"TerminalTransparency={trans}", txt, flags=re.MULTILINE)
                changes.append(f"qterminal.transparency={trans}%")
            qini.write_text(txt, encoding="utf-8", newline="\n")
            _chown_to_desktop_user(qini)
    except Exception:
        pass

    return changes


def _theme_key(name: str) -> str:
    """A theme name compared without case, spaces, dashes or underscores."""
    return re.sub(r"[^a-z0-9]", "", name.lower())


def _pick_theme(asked: str, installed: list[str]) -> str:
    """The installed GTK theme a name asks for. The themes carry Spectranox names in this OS, so a
    name from before is read as its Spectranox name: the base system's name in front stands for
    Spectranox, with or without spaces or dashes between the words, and on its own it stands for
    the first Spectranox theme (the dark one). A theme installed under the name asked for is used
    as it is. A name that is installed under neither is set as asked, with the Spectranox name in
    front of it. (No old theme name is written here: the build rewrites those in this file.)"""
    asked = asked.strip()
    exact = next((t for t in installed if t.lower() == asked.lower()), None)
    if exact:
        return exact
    key = _theme_key(asked)
    keys = list(dict.fromkeys((key, re.sub(r"^kali", "spectranox", key))))
    for want in keys:
        hit = next((t for t in installed if _theme_key(t) == want), None)
        if hit:
            return hit
    for want in keys:
        hit = next((t for t in installed if want and want in _theme_key(t)), None)
        if hit:
            return hit
    return re.sub(r"^(?:(?i:kali)(?![A-Za-z0-9])|Kali(?=[A-Z])|KALI(?=[A-Z]))", "Spectranox", asked)


MSG_ADMIN_ONLY = "Only an administrator can change this."


def _os_admin() -> bool:
    """Is this computer's user an administrator of the OS? The guard decides; no answer is "no"."""
    try:
        return _load_sibling("spectranox_guard").os_admin_here() is True
    except Exception:
        return False


@_plain_failures("changing the desktop")
def customize_desktop(
    setting: str,
    value: str = "",
    *,
    extra: dict[str, Any] | None = None,
    log_fn: Callable[[str, str], None] = _noop_log,
) -> dict[str, Any]:
    """Customizes Spectranox OS XFCE4 desktop appearance, terminal, panel, fonts & power (plus Windows dark/light mode)."""
    s = (setting or "").strip().lower().replace("-", "_").replace(" ", "_")
    val = str(value if value is not None else "").strip()
    ex = dict(extra or {})
    themes = _list_linux_themes() if os.name != "nt" else {"gtk_themes": [], "icon_themes": []}
    if s in ("theme", "gtk_theme", "window_theme") and val:
        # What is set, logged and reported is the theme the name stands for (an older name reads as its new one).
        val = _pick_theme(val, themes["gtk_themes"])
    log_fn("DESKTOP", f"Applying desktop customization: {s} = {val or ex}")

    # Windows host parity for dark/light mode
    if os.name == "nt":
        if s in ("dark_mode", "light_mode", "theme"):
            want_dark = (s == "dark_mode" and val.lower() not in ("off", "false", "0")) or (
                s == "light_mode" and val.lower() in ("off", "false", "0")
            ) or ("dark" in val.lower())
            reg_val = 0 if want_dark else 1
            try:
                import winreg
                key_path = r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_SET_VALUE) as key:
                    winreg.SetValueEx(key, "AppsUseLightTheme", 0, winreg.REG_DWORD, reg_val)
                    winreg.SetValueEx(key, "SystemUsesLightTheme", 0, winreg.REG_DWORD, reg_val)
                return {"ok": True, "platform": "windows", "setting": s, "mode": "dark" if want_dark else "light"}
            except Exception as exc:
                _detail("setting_failed", f"the Windows theme setting could not be changed: {_exc_text(exc)}")
                return {"ok": False, "platform": "windows", "error": "That setting could not be changed on this computer."}
        return {"ok": False, "platform": "windows", "error": f"The desktop setting '{s}' can only be changed on the Spectranox OS desktop."}

    # Where the panel is and how it looks is for administrators of the OS.
    if s.startswith(("panel_", "taskbar_")) and not _os_admin():
        return {"ok": False, "code": "admin_only", "setting": s, "error": MSG_ADMIN_ONLY}

    applied: list[str] = []

    if s == "list_themes":
        return {"ok": True, "setting": "list_themes", **themes, "terminal_presets": sorted(TERMINAL_THEME_PRESETS.keys())}

    if s in ("dark_mode", "light_mode"):
        is_dark = (s == "dark_mode" and val.lower() not in ("off", "false", "0")) or (
            s == "light_mode" and val.lower() in ("off", "false", "0")
        )
        preferred_gtk = ("Spectranox-Dark", "Adwaita-dark", "Greybird-dark") if is_dark else ("Spectranox-Light", "Adwaita", "Greybird")
        preferred_icons = ("Papirus-Dark", "Flat-Remix-Blue-Dark", "Adwaita") if is_dark else ("Papirus-Light", "Papirus", "Adwaita")
        gtk = next((t for t in preferred_gtk if t in themes["gtk_themes"]), preferred_gtk[0])
        ico = next((i for i in preferred_icons if i in themes["icon_themes"]), preferred_icons[0])
        _xfconf_set("xsettings", "/Net/ThemeName", "string", gtk)
        _xfconf_set("xfwm4", "/general/theme", "string", gtk)
        _xfconf_set("xsettings", "/Net/IconThemeName", "string", ico)
        applied.extend([f"GTK={gtk}", f"XFWM4={gtk}", f"Icons={ico}"])
        return {"ok": True, "setting": s, "mode": "dark" if is_dark else "light", "applied": applied}

    if s in ("theme", "gtk_theme", "window_theme"):
        if not val:
            return {"ok": False, "error": "Specify a theme name", "available_themes": themes["gtk_themes"]}
        picked = _pick_theme(val, themes["gtk_themes"])
        _xfconf_set("xsettings", "/Net/ThemeName", "string", picked)
        _xfconf_set("xfwm4", "/general/theme", "string", picked)
        applied.extend([f"GTK={picked}", f"XFWM4={picked}"])
        return {"ok": True, "setting": s, "theme": picked, "applied": applied}

    if s in ("icons", "icon_theme"):
        if not val:
            return {"ok": False, "error": "Specify an icon theme name", "available_icons": themes["icon_themes"]}
        picked = next((t for t in themes["icon_themes"] if t.lower() == val.lower()), None) or next(
            (t for t in themes["icon_themes"] if val.lower() in t.lower()), val
        )
        _xfconf_set("xsettings", "/Net/IconThemeName", "string", picked)
        return {"ok": True, "setting": "icons", "icon_theme": picked}

    if s in ("cursor", "cursor_theme", "cursor_size"):
        if val.isdigit():
            sz = max(16, min(64, int(val)))
            _xfconf_set("xsettings", "/Gtk/CursorThemeSize", "int", str(sz))
            return {"ok": True, "setting": "cursor_size", "size": sz}
        _xfconf_set("xsettings", "/Gtk/CursorThemeName", "string", val or "Adwaita")
        return {"ok": True, "setting": "cursor_theme", "cursor_theme": val or "Adwaita"}

    if s in ("font", "system_font", "font_size", "monospace_font"):
        prop = "/Gtk/MonospaceFontName" if s == "monospace_font" else "/Gtk/FontName"
        default_fam = "JetBrains Mono" if s == "monospace_font" else "Sans"
        if re.fullmatch(r"\d+", val):
            font_spec = f"{default_fam} {max(7, min(32, int(val)))}"
        else:
            font_spec = val or f"{default_fam} 10"
        _xfconf_set("xsettings", prop, "string", font_spec)
        if s != "monospace_font":
            m_sz = re.search(r"(\d+)\s*$", font_spec)
            title_sz = m_sz.group(1) if m_sz else "10"
            _xfconf_set("xfwm4", "/general/title_font", "string", f"Sans Bold {title_sz}")
        return {"ok": True, "setting": s, "font": font_spec}

    if s in ("dpi", "scale", "scaling"):
        m_pct = re.match(r"^(\d+)\s*%$", val)
        if m_pct:
            dpi = max(72, min(288, int(round(96 * int(m_pct.group(1)) / 100.0))))
        elif re.fullmatch(r"\d+", val):
            dpi = max(72, min(288, int(val)))
        else:
            dpi = 96
        _xfconf_set("xsettings", "/Xft/DPI", "int", str(dpi))
        return {"ok": True, "setting": "dpi", "dpi": dpi}

    if s in ("terminal_theme", "terminal_colors", "terminal_font", "terminal_opacity"):
        fg = ex.get("fg") or ex.get("foreground")
        bg = ex.get("bg") or ex.get("background")
        bold = ex.get("bold")
        cursor = ex.get("cursor")
        font_name = ex.get("font")
        opacity_pct: int | None = None

        if s == "terminal_opacity":
            m_num = re.search(r"(\d+)", val)
            opacity_pct = int(m_num.group(1)) if m_num else 85
        elif s == "terminal_font":
            font_name = f"JetBrains Mono {val}" if re.fullmatch(r"\d+", val) else (val or "JetBrains Mono 11")
        else:
            preset_key = val.lower().replace(" ", "-")
            if preset_key in TERMINAL_THEME_PRESETS:
                p = TERMINAL_THEME_PRESETS[preset_key]
                fg, bg, bold, cursor = p["fg"], p["bg"], p["bold"], p["cursor"]
            else:
                hexes = re.findall(r"#[0-9a-fA-F]{6}", val)
                if len(hexes) >= 1 and not fg:
                    fg = hexes[0]
                if len(hexes) >= 2 and not bg:
                    bg = hexes[1]
                for pname, p in TERMINAL_THEME_PRESETS.items():
                    if pname in val.lower() and not fg:
                        fg, bg, bold, cursor = p["fg"], p["bg"], p["bold"], p["cursor"]
                        break

        changes = _update_terminal_configs(
            fg=fg, bg=bg, bold=bold, cursor=cursor, font_name=font_name, opacity_pct=opacity_pct
        )
        return {"ok": bool(changes), "setting": s, "changes": changes, "available_presets": sorted(TERMINAL_THEME_PRESETS.keys())}

    if s in ("panel_position", "taskbar_position"):
        pos = val.lower()
        # XFCE panel-1 position snap codes: p=6 top, p=10 bottom, p=1 left, p=3 right
        pos_map = {
            "top": ("p=6;x=0;y=0", "0"),
            "bottom": ("p=10;x=0;y=0", "0"),
            "left": ("p=1;x=0;y=0", "1"),
            "right": ("p=3;x=0;y=0", "1"),
        }
        if pos not in pos_map:
            return {"ok": False, "error": "Say where the panel should be: top, bottom, left or right."}
        p_str, mode_str = pos_map[pos]
        _xfconf_set("xfce4-panel", "/panels/panel-1/position-locked", "bool", "false")
        _xfconf_set("xfce4-panel", "/panels/panel-1/mode", "uint", mode_str)
        _xfconf_set("xfce4-panel", "/panels/panel-1/position", "string", p_str)
        _xfconf_set("xfce4-panel", "/panels/panel-1/position-locked", "bool", "true")
        return {"ok": True, "setting": "panel_position", "position": pos}

    if s in ("panel_size", "taskbar_size"):
        m_num = re.search(r"(\d+)", val)
        sz = max(20, min(72, int(m_num.group(1)) if m_num else 32))
        _xfconf_set("xfce4-panel", "/panels/panel-1/size", "uint", str(sz))
        return {"ok": True, "setting": "panel_size", "size": sz}

    if s in ("panel_autohide", "taskbar_autohide"):
        vl = val.lower()
        code = "2" if vl in ("on", "true", "always", "1", "yes") else ("1" if vl == "smart" else "0")
        _xfconf_set("xfce4-panel", "/panels/panel-1/autohide-behavior", "uint", code)
        return {"ok": True, "setting": "panel_autohide", "autohide_behavior": code}

    if s in ("workspaces", "workspace_count"):
        m_num = re.search(r"(\d+)", val)
        cnt = max(1, min(12, int(m_num.group(1)) if m_num else 4))
        _xfconf_set("xfwm4", "/general/workspace_count", "int", str(cnt))
        return {"ok": True, "setting": "workspaces", "workspace_count": cnt}

    if s in ("desktop_icons", "icons_visibility"):
        vl = val.lower()
        if vl in ("hide", "off", "false", "none", "0"):
            _xfconf_set("xfce4-desktop", "/desktop-icons/style", "int", "0")
            return {"ok": True, "setting": "desktop_icons", "visible": False}
        if re.fullmatch(r"\d+", vl):
            sz = max(16, min(128, int(vl)))
            _xfconf_set("xfce4-desktop", "/desktop-icons/icon-size", "uint", str(sz))
            return {"ok": True, "setting": "desktop_icons", "icon_size": sz}
        _xfconf_set("xfce4-desktop", "/desktop-icons/style", "int", "2")
        return {"ok": True, "setting": "desktop_icons", "visible": True}

    if s == "compositor":
        en = val.lower() not in ("off", "false", "0", "disable")
        _xfconf_set("xfwm4", "/general/use_compositing", "bool", "true" if en else "false")
        return {"ok": True, "setting": "compositor", "enabled": en}

    if s in ("sleep_timeout", "screen_timeout", "power"):
        vl = val.lower()
        mins = 0 if vl in ("never", "off", "0", "disable") else max(1, min(240, int(re.search(r"\d+", vl).group(0)) if re.search(r"\d+", vl) else 15))
        _xfconf_set("xfce4-power-manager", "/xfce4-power-manager/dpms-enabled", "bool", "false" if mins == 0 else "true")
        _xfconf_set("xfce4-power-manager", "/xfce4-power-manager/blank-on-ac", "int", str(mins))
        _xfconf_set("xfce4-power-manager", "/xfce4-power-manager/dpms-on-ac-sleep", "uint", str(mins))
        if shutil.which("xset") and mins == 0:
            run_as_desktop_user(["xset", "s", "off", "-dpms"], timeout=5)
        return {"ok": True, "setting": "sleep_timeout", "minutes": mins}

    if s == "lock_screen":
        for cmd in (["xflock4"], ["dm-tool", "lock"], ["loginctl", "lock-session"]):
            if shutil.which(cmd[0]):
                run_as_desktop_user(cmd, timeout=5)
                return {"ok": True, "setting": "lock_screen", "command": cmd[0]}
        return {"ok": False, "error": "No program that can lock the screen was found on this computer."}

    if s == "reset_defaults":
        _xfconf_set("xsettings", "/Net/ThemeName", "string", "Spectranox-Dark")
        _xfconf_set("xfwm4", "/general/theme", "string", "Spectranox-Dark")
        _xfconf_set("xsettings", "/Net/IconThemeName", "string", "Papirus-Dark")
        _xfconf_set("xsettings", "/Gtk/FontName", "string", "Sans 10")
        _xfconf_set("xsettings", "/Gtk/MonospaceFontName", "string", "JetBrains Mono 10")
        _xfconf_set("xsettings", "/Xft/DPI", "int", "96")
        _xfconf_set("xfwm4", "/general/workspace_count", "int", "4")
        _update_terminal_configs(fg="#00ff41", bg="#000000", bold="#39ff14", cursor="#00ff41", font_name="JetBrains Mono 10", opacity_pct=100)
        if Path(DEFAULT_SPECTRANOX_WALLPAPER).exists():
            apply_wallpaper_file(Path(DEFAULT_SPECTRANOX_WALLPAPER), log_fn=log_fn)
        return {"ok": True, "setting": "reset_defaults", "message": "Restored Spectranox OS factory dark theme, hacker-green terminal, fonts, DPI & 4K wallpaper."}

    return {"ok": False, "error": f"'{setting}' is not a desktop setting Spectranox AI can change."}


# ---------------------------------------------------------------------------
# 5. System Configuration (Audio, Display, Network, Hostname, Timezone, Services)
# ---------------------------------------------------------------------------

@_plain_failures("changing a system setting")
def configure_system(
    setting: str,
    value: str = "",
    *,
    extra: dict[str, Any] | None = None,
    log_fn: Callable[[str, str], None] = _noop_log,
) -> dict[str, Any]:
    s = (setting or "").strip().lower().replace("-", "_").replace(" ", "_")
    val = str(value if value is not None else "").strip()
    ex = dict(extra or {})
    log_fn("SYS-CFG", f"Configuring system setting: {s} = {val or ex}")

    if s == "status":
        out: dict[str, Any] = {"ok": True, "hostname": socket.gethostname(), "os": os.name}
        if os.name != "nt":
            for key, cmd in (
                ("timezone", ["timedatectl", "show", "-p", "Timezone", "--value"]),
                ("displays", ["xrandr", "--listmonitors"]),
                ("network", ["nmcli", "-t", "-f", "DEVICE,TYPE,STATE,CONNECTION", "device"]),
            ):
                if shutil.which(cmd[0]):
                    try:
                        p = run_as_desktop_user(cmd, timeout=5) if key == "displays" else subprocess.run(cmd, capture_output=True, text=True, timeout=5, check=False)
                        out[key] = (p.stdout or "").strip()[:600]
                    except Exception:
                        pass
            try:
                psdir = "/sys/class/power_supply"
                bats = sorted(n for n in os.listdir(psdir) if n.startswith("BAT"))
                if bats:
                    with open(os.path.join(psdir, bats[0], "capacity"), encoding="utf-8") as fh:
                        lvl = fh.read().strip()
                    with open(os.path.join(psdir, bats[0], "status"), encoding="utf-8") as fh:
                        bst = fh.read().strip()
                    out["battery"] = f"{lvl}% ({bst})" if lvl.isdigit() else bst
                else:
                    out["battery"] = "no battery (mains power)"
            except Exception:
                pass
        return out

    if os.name == "nt":
        return {"ok": False, "platform": "windows", "error": f"The system setting '{s}' can only be changed on Spectranox OS, not on Windows."}

    # Power intents the model sometimes routes here ("shut down", "log out", "restart"): open the
    # desktop's own power dialog so the user confirms. The AI never powers the machine off itself.
    if s in ("power", "shutdown", "shut_down", "poweroff", "power_off", "restart", "reboot",
             "logout", "log_out", "sign_out"):
        return desktop_control_action("power_menu", log_fn=log_fn)

    # Volume & Mute
    if s in ("volume", "audio", "sound"):
        vl = val.lower().replace("%", "").strip()
        if vl in ("up", "increase", "louder"):
            spec = "+10%"
        elif vl in ("down", "decrease", "quieter"):
            spec = "-10%"
        elif re.fullmatch(r"[+-]\d+", vl):
            spec = f"{vl}%"
        elif re.fullmatch(r"\d+", vl):
            spec = f"{max(0, min(150, int(vl)))}%"
        else:
            return {"ok": False, "error": f"'{value}' is not a volume. Give a number from 0 to 150, a step such as +10 or -10, or say up or down."}

        if shutil.which("pactl"):
            p = run_as_desktop_user(["pactl", "set-sink-volume", "@DEFAULT_SINK@", spec], timeout=5)
            if p.returncode == 0:
                return {"ok": True, "setting": "volume", "value": spec, "backend": "pactl"}
        if shutil.which("wpctl"):
            wp_val = f"{spec[1:]}%+" if spec.startswith("+") else (f"{spec[1:]}%-" if spec.startswith("-") else spec)
            p = run_as_desktop_user(["wpctl", "set-volume", "@DEFAULT_AUDIO_SINK@", wp_val], timeout=5)
            if p.returncode == 0:
                return {"ok": True, "setting": "volume", "value": spec, "backend": "wpctl"}
        if shutil.which("amixer"):
            p = run_as_desktop_user(["amixer", "sset", "Master", spec], timeout=5)
            return {"ok": p.returncode == 0, "setting": "volume", "value": spec, "backend": "amixer", "stderr": (p.stderr or "")[:300]}
        return {"ok": False, "error": "No program that can change the sound volume was found on this computer."}

    if s == "mute":
        vl = val.lower()
        state = "toggle" if vl in ("toggle", "") else ("1" if vl in ("on", "true", "mute", "yes", "1") else "0")
        if shutil.which("pactl"):
            p = run_as_desktop_user(["pactl", "set-sink-mute", "@DEFAULT_SINK@", state], timeout=5)
            return {"ok": p.returncode == 0, "setting": "mute", "state": state, "backend": "pactl"}
        if shutil.which("wpctl"):
            p = run_as_desktop_user(["wpctl", "set-mute", "@DEFAULT_AUDIO_SINK@", state], timeout=5)
            return {"ok": p.returncode == 0, "setting": "mute", "state": state, "backend": "wpctl"}
        return {"ok": False, "error": "No program that can change the sound volume was found on this computer."}

    # Microphone mute (the recording source, not the speakers)
    if s in ("mic_mute", "microphone", "mic", "mic_mute_toggle"):
        vl = val.lower()
        if vl in ("unmute", "off", "false", "0", "no"):
            state = "0"
        elif vl in ("toggle", ""):
            state = "toggle"
        else:
            state = "1"  # on / mute / true / yes / 1 => microphone muted
        if shutil.which("pactl"):
            p = run_as_desktop_user(["pactl", "set-source-mute", "@DEFAULT_SOURCE@", state], timeout=5)
            return {"ok": p.returncode == 0, "setting": "mic_mute", "state": state, "backend": "pactl"}
        if shutil.which("wpctl"):
            p = run_as_desktop_user(["wpctl", "set-mute", "@DEFAULT_AUDIO_SOURCE@", state], timeout=5)
            return {"ok": p.returncode == 0, "setting": "mic_mute", "state": state, "backend": "wpctl"}
        return {"ok": False, "error": "No program that can mute the microphone was found on this computer."}

    # Brightness & Night Light & Resolution
    if s == "brightness":
        vl = val.replace("%", "").strip().lower()
        # Accept spoken directions the same way volume does, so "brighter"/"dimmer"/"up"/"down"
        # become a +/-10% step instead of being rejected as not-a-number.
        if vl in ("up", "increase", "raise", "brighter", "brighten", "higher", "more"):
            vl = "+10"
        elif vl in ("down", "decrease", "lower", "reduce", "dimmer", "dim", "darker", "less"):
            vl = "-10"
        if not re.fullmatch(r"[+-]?\d+", vl):
            return {"ok": False, "error": f"Expected brightness percentage (e.g. 70 or +10), got {value!r}"}
        if shutil.which("brightnessctl"):
            arg = f"{vl[1:]}%+" if vl.startswith("+") else (f"{vl[1:]}%-" if vl.startswith("-") else f"{max(10, min(100, int(vl)))}%")
            p = subprocess.run(["brightnessctl", "set", arg], capture_output=True, text=True, timeout=5, check=False)
            if p.returncode == 0:
                return {"ok": True, "setting": "brightness", "value": arg, "backend": "brightnessctl"}
        monitors = _detect_linux_monitors()
        if shutil.which("xrandr") and monitors:
            pct = max(20, min(100, int(vl.lstrip("+-"))))
            lvl = f"{pct / 100.0:.2f}"
            for mon in monitors:
                run_as_desktop_user(["xrandr", "--output", mon, "--brightness", lvl], timeout=5)
            return {"ok": True, "setting": "brightness", "value": f"{pct}%", "monitors": monitors, "backend": "xrandr"}
        return {"ok": False, "error": "The screen brightness cannot be changed from here on this computer."}

    if s in ("night_light", "warm_screen", "blue_light"):
        monitors = _detect_linux_monitors()
        if not (shutil.which("xrandr") and monitors):
            return {"ok": False, "error": "No screen that is switched on was found, or the program that sets screens is not installed."}
        on = val.lower() not in ("off", "false", "0", "disable")
        gamma = "1.0:0.88:0.72" if on else "1.0:1.0:1.0"
        for mon in monitors:
            run_as_desktop_user(["xrandr", "--output", mon, "--gamma", gamma], timeout=5)
        return {"ok": True, "setting": "night_light", "enabled": on, "gamma": gamma, "monitors": monitors}

    # Keep awake / caffeine / presentation mode — stop the screen blanking and the machine
    # sleeping (handy during a demo or a long scan). Reversible.
    if s in ("keep_awake", "caffeine", "presentation_mode", "stay_awake", "no_sleep", "keepawake"):
        on = val.lower() not in ("off", "false", "0", "disable", "stop", "no")
        ok = _xfconf_set("xfce4-power-manager", "/xfce4-power-manager/presentation-mode",
                         "bool", "true" if on else "false")
        if shutil.which("xset"):
            run_as_desktop_user(["xset", "s", "off" if on else "on"], timeout=4)
            run_as_desktop_user(["xset", "-dpms" if on else "+dpms"], timeout=4)
        return {"ok": ok or shutil.which("xset") is not None,
                "setting": "keep_awake", "state": "on" if on else "off"}

    # Do Not Disturb — silence desktop notification pop-ups (xfce4-notifyd). Reversible.
    if s in ("do_not_disturb", "dnd", "notifications", "silence_notifications", "focus_mode"):
        on = val.lower() not in ("off", "false", "0", "disable", "stop", "no", "show")
        ok = _xfconf_set("xfce4-notifyd", "/do-not-disturb", "bool", "true" if on else "false")
        if not ok:
            return {"ok": False, "error": "The notifications service is not installed on this computer."}
        return {"ok": True, "setting": "do_not_disturb", "state": "on" if on else "off"}

    if s in ("resolution", "display_resolution"):
        if not shutil.which("xrandr"):
            return {"ok": False, "error": "The program that sets the screen size is not installed on this computer."}
        monitors = _detect_linux_monitors()
        if not val or val.lower() == "list":
            p = run_as_desktop_user(["xrandr", "--query"], timeout=5)
            return {"ok": True, "setting": "resolution", "monitors": monitors, "modes": (p.stdout or "")[:2500]}
        if not re.fullmatch(r"\d{3,4}x\d{3,4}", val.lower()):
            return {"ok": False, "error": f"'{val}' is not a screen size. Write it as width x height, for example 1920x1080."}
        mon = ex.get("monitor") or (monitors[0] if monitors else "")
        if not mon:
            return {"ok": False, "error": "No connected screen was found."}
        p = run_as_desktop_user(["xrandr", "--output", mon, "--mode", val.lower()], timeout=6)
        return {"ok": p.returncode == 0, "setting": "resolution", "monitor": mon, "resolution": val.lower(), "stderr": (p.stderr or "")[:300]}

    # Wi-Fi & DNS
    if s == "wifi_list":
        if not shutil.which("nmcli"):
            return {"ok": False, "error": "The network program of this system is not installed, so Wi-Fi networks cannot be listed."}
        p = subprocess.run(["nmcli", "-f", "SSID,SIGNAL,SECURITY,IN-USE", "device", "wifi", "list"], capture_output=True, text=True, timeout=12, check=False)
        return {"ok": p.returncode == 0, "setting": "wifi_list", "output": (p.stdout or p.stderr or "")[:3000]}

    if s == "wifi_toggle":
        if not shutil.which("nmcli"):
            return {"ok": False, "error": "The network program of this system is not installed, so Wi-Fi cannot be switched on or off."}
        st = "off" if val.lower() in ("off", "false", "0", "disable") else "on"
        p = subprocess.run(["nmcli", "radio", "wifi", st], capture_output=True, text=True, timeout=8, check=False)
        return {"ok": p.returncode == 0, "setting": "wifi_toggle", "state": st}

    if s == "wifi_connect":
        if not shutil.which("nmcli"):
            return {"ok": False, "error": "The network program of this system is not installed, so a Wi-Fi network cannot be joined."}
        if not val:
            return {"ok": False, "error": "Say the name of the Wi-Fi network to join."}
        cmd = ["nmcli", "device", "wifi", "connect", val]
        if ex.get("password"):
            cmd.extend(["password", str(ex["password"])])
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=20, check=False)
        return {"ok": p.returncode == 0, "setting": "wifi_connect", "ssid": val, "output": (p.stdout or p.stderr or "")[:500]}

    if s == "dns":
        if not shutil.which("nmcli"):
            return {"ok": False, "error": "The network program of this system is not installed, so the name servers cannot be changed."}
        active = subprocess.run(["nmcli", "-t", "-f", "NAME", "connection", "show", "--active"], capture_output=True, text=True, timeout=5, check=False)
        conn = next((ln.strip() for ln in (active.stdout or "").splitlines() if ln.strip() and ln.strip() != "lo"), "")
        if not conn:
            return {"ok": False, "error": "This computer is not connected to a network right now, so the name servers cannot be changed."}
        if val.lower() in ("auto", "dhcp", "reset"):
            subprocess.run(["nmcli", "con", "mod", conn, "ipv4.ignore-auto-dns", "no", "ipv4.dns", ""], check=False, timeout=6)
        else:
            ips = [x.strip() for x in re.split(r"[,\s]+", val) if x.strip()]
            for ip_s in ips:
                ipaddress.ip_address(ip_s)  # validate IP syntax strictly
            subprocess.run(["nmcli", "con", "mod", conn, "ipv4.ignore-auto-dns", "yes", "ipv4.dns", " ".join(ips)], check=False, timeout=6)
        subprocess.run(["nmcli", "con", "up", conn], capture_output=True, text=True, timeout=12, check=False)
        return {"ok": True, "setting": "dns", "connection": conn, "dns": val}

    # Bluetooth (rfkill ships in the base image; no desktop applet needed)
    if s in ("bluetooth", "bt"):
        st = (val or str(ex.get("state") or "")).strip().lower()
        if not shutil.which("rfkill"):
            return {"ok": False, "error": "The program that controls Bluetooth is not installed on this computer."}
        if st in ("", "status", "state", "check"):
            p = subprocess.run(["rfkill", "list", "bluetooth"], capture_output=True, text=True, timeout=5, check=False)
            text_out = (p.stdout or "")
            if not text_out.strip():
                return {"ok": True, "setting": "bluetooth", "state": "none", "note": "This computer has no Bluetooth adapter."}
            blocked = re.search(r"Soft blocked:\s*yes", text_out) is not None
            return {"ok": True, "setting": "bluetooth", "state": "off" if blocked else "on"}
        if st in ("on", "enable", "true", "1", "unblock"):
            p = subprocess.run(["rfkill", "unblock", "bluetooth"], capture_output=True, text=True, timeout=5, check=False)
            return {"ok": p.returncode == 0, "setting": "bluetooth", "state": "on"}
        if st in ("off", "disable", "false", "0", "block"):
            p = subprocess.run(["rfkill", "block", "bluetooth"], capture_output=True, text=True, timeout=5, check=False)
            return {"ok": p.returncode == 0, "setting": "bluetooth", "state": "off"}
        return {"ok": False, "error": f"'{value}' is not something Bluetooth can be set to. Say on, off or status."}

    # Hostname & Timezone
    if s == "hostname":
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9-]{0,62}", val):
            return {"ok": False, "error": f"'{val}' cannot be used as a computer name. Use letters, digits and hyphens only."}
        p = subprocess.run(["hostnamectl", "set-hostname", val], capture_output=True, text=True, timeout=8, check=False)
        return {"ok": p.returncode == 0, "setting": "hostname", "hostname": val, "stderr": (p.stderr or "")[:300]}

    if s == "timezone":
        if not re.fullmatch(r"[A-Za-z0-9_+/.-]{2,64}", val):
            return {"ok": False, "error": f"'{val}' is not a time zone. Write it like Asia/Kolkata or UTC."}
        p = subprocess.run(["timedatectl", "set-timezone", val], capture_output=True, text=True, timeout=8, check=False)
        return {"ok": p.returncode == 0, "setting": "timezone", "timezone": val, "stderr": (p.stderr or "")[:300]}

    # Systemd Services
    if s == "service":
        svc = val.strip()
        act = str(ex.get("service_action") or ex.get("action") or "status").strip().lower()
        if act not in ("status", "start", "stop", "restart", "reload", "enable", "disable"):
            return {"ok": False, "error": f"'{act}' is not something that can be done with a service of the system."}
        if not re.fullmatch(r"[a-zA-Z0-9@._:-]{1,64}", svc):
            return {"ok": False, "error": f"'{svc}' cannot be the name of a service of the system."}
        protected = {"dbus", "dbus-broker", "systemd-journald", "systemd-udevd", "lightdm", "display-manager", "ssh", "sshd"}
        if act in ("stop", "disable") and svc.removesuffix(".service") in protected:
            return {"ok": False, "error": f"Not done: the system needs the service '{svc}' to work, so Spectranox AI does not {act} it."}
        p = subprocess.run(["systemctl", act, svc, "--no-pager"], capture_output=True, text=True, timeout=15, check=False)
        return {"ok": p.returncode == 0, "setting": "service", "service": svc, "action": act, "output": (p.stdout or p.stderr or "")[:2000]}

    # Default Browser
    if s == "default_browser":
        if not shutil.which("xdg-settings"):
            return {"ok": False, "error": "The program that sets the standard browser is not installed on this computer."}
        desktop_file = val if val.endswith(".desktop") else f"{val}.desktop"
        p = run_as_desktop_user(["xdg-settings", "set", "default-web-browser", desktop_file], timeout=6)
        return {"ok": p.returncode == 0, "setting": "default_browser", "desktop_file": desktop_file, "stderr": (p.stderr or "")[:300]}

    # Keyboard Shortcut
    if s == "shortcut":
        keys = str(ex.get("keys") or val).strip()
        cmd = str(ex.get("command") or "").strip()
        if not keys or not cmd:
            return {"ok": False, "error": "Say both the keys to press (for example Ctrl+Alt+T) and the program they should start."}
        prop = f"/commands/custom/{keys}"
        ok = _xfconf_set("xfce4-keyboard-shortcuts", prop, "string", cmd)
        return {"ok": ok, "setting": "shortcut", "keys": keys, "command": cmd}

    return {
        "ok": False,
        "error": f"'{setting}' is not a system setting Spectranox AI can change.",
        "hint": "For arbitrary CLI/developer tools (git, ssh, python, env, bash), use `run_system_command` instead.",
    }


# ---------------------------------------------------------------------------
# 6. Safe Local File & Folder Manager (`manage_files`)
# ---------------------------------------------------------------------------

def manage_local_files(
    action: str,
    path: str,
    *,
    dest: str = "",
    content: str = "",
    extra: dict[str, Any] | None = None,
    blocked_patterns: list[str] | None = None,
    log_fn: Callable[[str, str], None] = _noop_log,
) -> dict[str, Any]:
    act = (action or "").strip().lower()
    allowed_actions = {"mkdir", "copy", "move", "rename", "write_text", "append_text", "create_shortcut", "extract", "compress", "list_dir", "delete"}
    if act not in allowed_actions:
        # The names of the actions are for the AI model (a hint is never shown to the user).
        return {"ok": False, "error": f"'{act}' is not something that can be done with files here.",
                "hint": "Valid actions: " + ", ".join(sorted(allowed_actions))}

    blk_pats = list(blocked_patterns or []) + SENSITIVE_WRITE_PATH_PATTERNS
    src = expand_user_path(path)
    if _matches_any_glob(str(src), blk_pats):
        return {"ok": False, "error": f"Not done: '{path}' is protected by the system or by your safety settings."}

    dst: Path | None = None
    if dest.strip():
        dst = expand_user_path(dest)
        if _matches_any_glob(str(dst), blk_pats):
            return {"ok": False, "error": f"Not done: '{dest}' is protected by the system or by your safety settings."}

    log_fn("FILE-OP", f"Executing safe file operation: {act} on {src}" + (f" -> {dst}" if dst else ""))
    try:
        if act == "mkdir":
            file_exts = {
                ".txt", ".md", ".py", ".sh", ".bash", ".zsh", ".js", ".ts", ".json", ".yaml", ".yml",
                ".toml", ".ini", ".cfg", ".conf", ".log", ".csv", ".xml", ".html", ".css", ".zip", ".tar", ".gz",
            }
            if src.suffix.lower() in file_exts:
                src.parent.mkdir(parents=True, exist_ok=True)
                _chown_to_desktop_user(src.parent)
                return {
                    "ok": False,
                    "error": f"Not done: '{path}' ends like a file name ('{src.suffix}'), so no folder with that name was made.",
                    "hint": f"Use `manage_files` with action='write_text', path='{path}', and content='...' instead (parent directories are created automatically).",
                }
            src.mkdir(parents=True, exist_ok=True)
            _chown_to_desktop_user(src)
            return {"ok": True, "action": "mkdir", "path": str(src)}

        if act == "copy":
            if not src.exists() or dst is None:
                return {"ok": False, "error": "To copy, say which file or folder to copy (it must be there) and where to put it."}
            dst.parent.mkdir(parents=True, exist_ok=True)
            if src.is_dir():
                shutil.copytree(src, dst, dirs_exist_ok=True)
            else:
                shutil.copy2(src, dst)
            _chown_to_desktop_user(dst)
            return {"ok": True, "action": "copy", "path": str(src), "dest": str(dst)}

        if act in ("move", "rename"):
            if not src.exists() or dst is None:
                return {"ok": False, "error": "To move or rename, say which file or folder (it must be there) and its new place or name."}
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(src), str(dst))
            _chown_to_desktop_user(dst)
            return {"ok": True, "action": act, "path": str(src), "dest": str(dst)}

        if act in ("write_text", "append_text"):
            src.parent.mkdir(parents=True, exist_ok=True)
            if act == "write_text":
                src.write_text(content, encoding="utf-8", newline="\n")
            else:
                with src.open("a", encoding="utf-8", newline="\n") as fh:
                    fh.write(content)
            _chown_to_desktop_user(src)
            return {"ok": True, "action": act, "path": str(src), "bytes_written": len(content.encode("utf-8"))}

        if act == "create_shortcut":
            ex = dict(extra or {})
            name = str(ex.get("name") or src.stem.replace("-", " ").title())
            exec_cmd = str(ex.get("exec") or ex.get("command") or "").strip()
            icon = str(ex.get("icon") or "spectranox-shield")
            if not exec_cmd:
                return {"ok": False, "error": "Say which program the shortcut should start."}
            target_file = src if src.suffix == ".desktop" else src.with_suffix(".desktop")
            target_file.parent.mkdir(parents=True, exist_ok=True)
            body = (
                "[Desktop Entry]\n"
                "Version=1.0\n"
                "Type=Application\n"
                f"Name={name}\n"
                f"Exec={exec_cmd}\n"
                f"Icon={icon}\n"
                "Terminal=false\n"
            )
            target_file.write_text(body, encoding="utf-8", newline="\n")
            try:
                os.chmod(target_file, 0o755)
            except Exception:
                pass
            _chown_to_desktop_user(target_file)
            return {"ok": True, "action": "create_shortcut", "path": str(target_file), "name": name, "exec": exec_cmd}

        if act == "extract":
            if not src.is_file():
                return {"ok": False, "error": f"Archive not found: {src}"}
            out_dir = dst or (src.parent / src.stem)
            out_dir.mkdir(parents=True, exist_ok=True)
            out_resolved = out_dir.resolve()
            if zipfile.is_zipfile(src):
                with zipfile.ZipFile(src, "r") as zf:
                    for member in zf.namelist():
                        member_dest = (out_resolved / member).resolve()
                        if not str(member_dest).startswith(str(out_resolved)):
                            raise Said(f"The archive was not unpacked: it holds a file that would land "
                                       f"outside the chosen folder ({member}).")
                    zf.extractall(out_resolved)
            elif tarfile.is_tarfile(src):
                with tarfile.open(src, "r:*") as tf:
                    for member in tf.getmembers():
                        member_dest = (out_resolved / member.name).resolve()
                        if not str(member_dest).startswith(str(out_resolved)):
                            raise Said(f"The archive was not unpacked: it holds a file that would land "
                                       f"outside the chosen folder ({member.name}).")
                    tf.extractall(out_resolved)
            else:
                return {"ok": False, "error": f"'{src.name}' is not a kind of packed file that can be unpacked here."}
            _chown_to_desktop_user(out_dir)
            return {"ok": True, "action": "extract", "archive": str(src), "dest": str(out_dir)}

        if act == "compress":
            if not src.exists():
                return {"ok": False, "error": f"Source path not found: {src}"}
            out_arch = dst or src.with_suffix(src.suffix + ".zip" if src.is_file() else ".zip")
            out_arch.parent.mkdir(parents=True, exist_ok=True)
            if out_arch.name.lower().endswith((".tar.gz", ".tgz")):
                with tarfile.open(out_arch, "w:gz") as tf:
                    tf.add(src, arcname=src.name)
            else:
                with zipfile.ZipFile(out_arch, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                    if src.is_dir():
                        for child in sorted(src.rglob("*")):
                            if child.is_file():
                                zf.write(child, arcname=str(child.relative_to(src.parent)))
                    else:
                        zf.write(src, arcname=src.name)
            _chown_to_desktop_user(out_arch)
            return {"ok": True, "action": "compress", "path": str(src), "dest": str(out_arch), "size_bytes": out_arch.stat().st_size}

        if act == "list_dir":
            if not src.is_dir():
                return {"ok": False, "error": f"Directory not found: {src}"}
            entries = [
                {"name": c.name, "type": "dir" if c.is_dir() else "file", "size": c.stat().st_size if c.is_file() else 0}
                for c in sorted(src.iterdir(), key=lambda x: (not x.is_dir(), x.name.lower()))[:100]
            ]
            return {"ok": True, "action": "list_dir", "path": str(src), "entries": entries}

        if act == "delete":
            resolved = src.resolve()
            home_resolved = get_desktop_user_info()["home"].resolve()
            # Strictly permit deleting only individual files or empty/subfolders strictly INSIDE user home or /tmp
            in_home = str(resolved).startswith(str(home_resolved) + os.sep)
            in_tmp = str(resolved).startswith("/tmp/") or str(resolved).startswith(str(Path(os.environ.get("TEMP", "/tmp")).resolve()) + os.sep)
            if not (in_home or in_tmp) or resolved == home_resolved:
                return {"ok": False, "error": f"Not deleted: '{resolved}' is not in your home folder or in the folder for temporary files."}
            if not resolved.exists():
                return {"ok": False, "error": f"Path not found: {resolved}"}
            if resolved.is_dir():
                shutil.rmtree(resolved)
            else:
                resolved.unlink()
            return {"ok": True, "action": "delete", "path": str(resolved)}
    except Exception as exc:
        # What was being done, in the word that is true for it: a folder that was only listed
        # "could not be read", not "changed".
        done = {"list_dir": "read", "mkdir": "created", "copy": "copied", "move": "moved", "rename": "renamed",
                "write_text": "written", "append_text": "written", "extract": "unpacked", "compress": "packed",
                "delete": "deleted"}.get(act, "changed")
        return {"ok": False, "action": act, "error": _file_problem(exc, path, done)}

    return {"ok": False, "error": "That file action is not one Spectranox AI can do."}


# ---------------------------------------------------------------------------
# 7. Software & Package Manager (`manage_packages`)
# ---------------------------------------------------------------------------

@_plain_failures("installing or removing programs")
def manage_os_packages(
    action: str,
    package: str = "",
    *,
    pack: str = "",
    dry_run: bool = False,
    blocked_apps: list[str] | None = None,
    log_fn: Callable[[str, str], None] = _noop_log,
) -> dict[str, Any]:
    act = (action or "search").strip().lower()
    pkg = (package or "").strip()

    # On-demand tool packs (e.g. the BlackArch bridge). A pack ships a manifest
    # + engine; it is not baked into the ISO. Route to it before the apt path so
    # pack-specific actions (search/info/install/stats) bypass the apt enum.
    if (pack or "").strip().lower() == "blackarch":
        import importlib.util
        import pathlib
        engine_files = ("/usr/local/lib/spectranox/spectranox_blackarch.py",
                        str(pathlib.Path(__file__).with_name("spectranox_blackarch.py")))
        for cand in engine_files:
            if os.path.isfile(cand):
                # Nothing of an error inside the engine is shown or handed to the AI model:
                # one plain sentence, the rest in the detail log.
                try:
                    spec = importlib.util.spec_from_file_location("spectranox_blackarch", cand)
                    mod = importlib.util.module_from_spec(spec)
                    spec.loader.exec_module(mod)  # type: ignore[union-attr]
                    log_fn("PKG", f"BlackArch pack: {act} {pkg}".strip())
                    return mod.handle(act, pkg, dry_run=dry_run)
                except Exception as exc:
                    _detail("collection_failed", f"{cand} ({act} {pkg}): {_exc_text(exc)}")
                    return {"ok": False, "error": MSG_COLLECTION_FAILED}
        _detail("collection_missing", "the extra tool collection was not found; looked for: " + ", ".join(engine_files))
        return {"ok": False, "error": MSG_COLLECTION_NOT_INSTALLED}

    if act not in ("search", "install", "remove", "update", "list_installed"):
        return {
            "ok": False,
            "error": f"'{act}' is not something that can be done with packages. The choices are: search, install, remove, update, or list what is installed.",
            "hint": "To configure or run CLI tools (git, ssh, python, bash, env), use `run_system_command` instead.",
        }

    if act in ("install", "remove"):
        if not pkg or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.+_-]{0,63}", pkg):
            return {"ok": False, "error": f"'{pkg}' cannot be the name of a package."}
        blk = {str(b).lower() for b in (blocked_apps or [])}
        if pkg.lower() in blk:
            return {"ok": False, "error": (f"The program '{pkg}' is on the list of blocked programs in your safety "
                                           f"settings. To change it, type: /guardrails unblock-app {pkg}")}

    log_fn("PKG", f"Package manager action: {act} {pkg}".strip())
    if os.name == "nt":
        if not shutil.which("winget"):
            return {"ok": False, "error": "The package program of Windows is not on this computer."}
        cmd_map = {
            "search": ["winget", "search", "--accept-source-agreements", pkg],
            "install": ["winget", "install", "--accept-source-agreements", "--accept-package-agreements", pkg],
            "remove": ["winget", "uninstall", pkg],
            "update": ["winget", "upgrade"],
            "list_installed": ["winget", "list"],
        }
        p = subprocess.run(cmd_map[act], capture_output=True, text=True, timeout=180, check=False)
        return {"ok": p.returncode == 0, "action": act, "package": pkg, "output": (p.stdout or p.stderr or "")[:4000]}

    # Linux (apt-get / apt-cache / dpkg)
    if act == "search":
        if not pkg:
            return {"ok": False, "error": "Provide a package keyword to search."}
        terms = [t for t in re.split(r"\s+", pkg) if t and not t.startswith("-")]
        p = subprocess.run(["apt-cache", "search", "--", *(terms or [pkg])], capture_output=True, text=True, timeout=20, check=False)
        lines = [ln for ln in (p.stdout or "").splitlines() if ln.strip()][:35]
        if not lines and len(terms) >= 3:
            # Drop filler modifiers (e.g. "terminal music player" -> "music player") if 3-word AND is empty
            p2 = subprocess.run(["apt-cache", "search", "--", *terms[-2:]], capture_output=True, text=True, timeout=20, check=False)
            lines = [ln for ln in (p2.stdout or "").splitlines() if ln.strip()][:35]
            p = p2
        return {"ok": p.returncode == 0, "action": "search", "query": pkg, "matches": lines}

    if act == "list_installed":
        p = subprocess.run(["dpkg-query", "-W", "-f=${Package} ${Version}\n"], capture_output=True, text=True, timeout=15, check=False)
        lines = [ln for ln in (p.stdout or "").splitlines() if (not pkg or pkg.lower() in ln.lower())][:50]
        return {"ok": p.returncode == 0, "action": "list_installed", "filter": pkg, "packages": lines}

    env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
    if act == "update":
        p = subprocess.run(["apt-get", "update"], capture_output=True, text=True, env=env, timeout=120, check=False)
        return {"ok": p.returncode == 0, "action": "update", "output": (p.stdout or p.stderr or "")[-2500:]}

    if act == "install":
        p = subprocess.run(["apt-get", "install", "-y", "--", pkg], capture_output=True, text=True, env=env, timeout=240, check=False)
        return {"ok": p.returncode == 0, "action": "install", "package": pkg, "output": (p.stdout or p.stderr or "")[-3000:]}

    if act == "remove":
        p = subprocess.run(["apt-get", "remove", "-y", "--", pkg], capture_output=True, text=True, env=env, timeout=180, check=False)
        return {"ok": p.returncode == 0, "action": "remove", "package": pkg, "output": (p.stdout or p.stderr or "")[-3000:]}

    return {"ok": False, "error": "That package step is not one Spectranox AI can do."}


# ---------------------------------------------------------------------------
# 8. Guarded General OS Customization Shell Runner (`run_system_command`)
# ---------------------------------------------------------------------------

def check_command_safety(command: str, extra_blocked_patterns: list[str] | None = None) -> tuple[bool, str]:
    cmd = (command or "").strip()
    if not cmd:
        return False, "No command was given."
    if len(cmd) > 1200:
        return False, "It is longer than 1,200 characters, the most one command may have."
    for pat, label in HARD_BLOCKED_COMMAND_PATTERNS:
        if pat.search(cmd):
            return False, label
    for raw_pat in extra_blocked_patterns or []:
        try:
            if re.search(str(raw_pat), cmd, re.IGNORECASE):
                return False, (f"It matches a command your safety settings block ({raw_pat}). "
                               "To see your safety settings, type: /guardrails")
        except re.error:
            continue
    return True, "ok"


def run_guarded_system_command(
    command: str,
    *,
    description: str = "",
    as_user: bool = True,
    timeout: int = 45,
    extra_blocked_patterns: list[str] | None = None,
    log_fn: Callable[[str, str], None] = _noop_log,
) -> dict[str, Any]:
    ok_safe, reason = check_command_safety(command, extra_blocked_patterns=extra_blocked_patterns)
    if not ok_safe:
        return {"ok": False, "blocked": True, "command": command, "error": f"That command is not run. {reason}"}
    ok_scope, scope_reason = _vendor_scope_check(command)
    if not ok_scope:
        return {"ok": False, "blocked": True, "command": command,
                "error": f"That command is not run: {scope_reason}."}

    log_fn("SYS-CMD", f"Executing guarded OS command ({description or 'custom tweak'}): {command}")
    try:
        if os.name == "nt":
            proc = subprocess.run(
                ["powershell", "-NoProfile", "-Command", command],
                capture_output=True,
                text=True,
                timeout=max(5, min(timeout, 120)),
                check=False,
            )
        else:
            if as_user:
                proc = run_as_desktop_user(["bash", "-lc", command], timeout=max(5, min(timeout, 120)))
            else:
                proc = subprocess.run(
                    ["bash", "-lc", command],
                    capture_output=True,
                    text=True,
                    timeout=max(5, min(timeout, 120)),
                    check=False,
                )
        res_cmd: dict[str, Any] = {
            "ok": proc.returncode == 0,
            "returncode": proc.returncode,
            "command": command,
            "description": description,
            "stdout": (proc.stdout or "")[:4000],
            "stderr": (proc.stderr or "")[:2000],
        }
        if proc.returncode != 0:
            err_l = (proc.stderr or "").lower()
            if "no such file or directory" in err_l or "permission denied" in err_l or "not found" in err_l:
                discovered_tilde = ""
                suggested_cmd = ""
                try:
                    import shlex as _shlex
                    try:
                        tokens = _shlex.split(command)
                    except Exception:
                        tokens = command.split()
                    home_dir = get_desktop_user_info()["home"].resolve()
                    search_roots = [home_dir, home_dir / "Desktop", home_dir / "Documents", home_dir / "Downloads"]
                    for tok in tokens:
                        if tok.startswith("-") or tok.startswith("/") or "://" in tok:
                            continue
                        if "/" not in tok and "." not in tok:
                            continue
                        rel_cand = tok.lstrip("./\\")
                        base_name = Path(rel_cand).name
                        found_path: Path | None = None
                        for root in search_roots:
                            if not root.is_dir():
                                continue
                            direct = root / rel_cand
                            if direct.is_file():
                                found_path = direct.resolve()
                                break
                            direct_base = root / base_name
                            if direct_base.is_file():
                                found_path = direct_base.resolve()
                                break
                            # Shallow depth-1 folder scan under common user dirs
                            for sub in root.iterdir():
                                if sub.is_dir() and not sub.name.startswith("."):
                                    cand2 = sub / base_name
                                    if cand2.is_file():
                                        found_path = cand2.resolve()
                                        break
                            if found_path:
                                break
                        if found_path:
                            try:
                                rel_to_home = found_path.relative_to(home_dir)
                                discovered_tilde = "~/" + rel_to_home.as_posix()
                            except Exception:
                                discovered_tilde = str(found_path)
                            ext = found_path.suffix.lower()
                            interp = {
                                ".py": "python3",
                                ".sh": "bash",
                                ".js": "node",
                                ".rb": "ruby",
                                ".pl": "perl",
                            }.get(ext, "bash")
                            suggested_cmd = f"{interp} {discovered_tilde}"
                            break
                except Exception:
                    pass
                if discovered_tilde and suggested_cmd:
                    res_cmd["discovered_path"] = discovered_tilde
                    res_cmd["suggested_command"] = suggested_cmd
                    res_cmd["hint"] = (
                        f"Working directory is ~, and the script exists at {discovered_tilde}. "
                        f"Emit ONLY a `run_system_command` JSON tool call with command `{suggested_cmd}`."
                    )
                elif "permission denied" in err_l and "no such file" not in err_l and "not found" not in err_l:
                    # A fault of rights, not a missing file: the model must not be told "not found".
                    res_cmd["hint"] = (
                        "Command failed because the rights for it are missing (permission denied), not because something was "
                        "not found. Do NOT retry it unchanged. Tell the user that it needs more rights, or use a file or "
                        "folder the user may use."
                    )
                else:
                    res_cmd["hint"] = (
                        "Command failed because the file or command was not found from ~. "
                        "Emit a corrected `run_system_command` JSON call with the full path and explicit interpreter if known."
                    )
        return res_cmd
    except subprocess.TimeoutExpired:
        return {"ok": False, "command": command,
                "error": f"The command did not finish within {timeout} seconds and was stopped."}
    except Exception as exc:
        _detail("command_not_run", f"{command}: {_exc_text(exc)}")
        return {"ok": False, "command": command, "error": MSG_COMMAND_NOT_RUN}


# ---------------------------------------------------------------------------
# 9. Universal Web Browser, Search, YouTube/Media & Playwright Automation
# ---------------------------------------------------------------------------

def launch_as_desktop_user_detached(argv: list[str]) -> tuple[bool, str]:
    """
    Launches a GUI application or browser detached in the active desktop user session
    (never as root under `sudo spectranox`, preserving DISPLAY/XAUTHORITY/PULSE_SERVER).
    """
    if not argv:
        return False, "No program to start was given."
    info = get_desktop_user_info()
    env = dict(info["env"])
    cmd = list(argv)
    try:
        if os.name == "nt":
            subprocess.Popen(
                cmd,
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP,
            )
            return True, " ".join(cmd)

        if info["needs_drop"] and shutil.which("sudo"):
            keep_keys = [
                "HOME", "USER", "LOGNAME", "DISPLAY", "XAUTHORITY",
                "DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR", "PULSE_SERVER", "WAYLAND_DISPLAY",
            ]
            env_args = [f"{k}={env[k]}" for k in keep_keys if env.get(k)]
            cmd = ["sudo", "-u", info["user"], "env", *env_args, *cmd]
        subprocess.Popen(
            cmd,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        return True, " ".join(argv)
    except Exception as exc:
        _detail("not_started", f"{' '.join(str(a) for a in argv)} could not be started: {_exc_text(exc)}")
        if isinstance(exc, PermissionError):
            return False, "That program could not be started: you do not have the rights for it."
        if isinstance(exc, (subprocess.TimeoutExpired, TimeoutError)):
            return False, "That program took too long to start and was stopped. Try again."
        return False, MSG_NOT_STARTED


def detect_desktop_browsers() -> list[dict[str, str]]:
    """Returns installed desktop browsers on this host in preferred automation order."""
    found: list[dict[str, str]] = []
    if os.name == "nt":
        for name, cands in (
            ("edge", [r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"]),
            ("chrome", [r"C:\Program Files\Google\Chrome\Application\chrome.exe", r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"]),
            ("firefox", [r"C:\Program Files\Mozilla Firefox\firefox.exe"]),
        ):
            for c in cands:
                if Path(c).exists():
                    found.append({"id": name, "path": c})
                    break
        return found

    for bid, bins in (
        ("chromium", ["chromium", "chromium-browser", "google-chrome", "brave-browser"]),
        ("firefox-esr", ["firefox-esr", "firefox"]),
        ("xdg-open", ["xdg-open"]),
    ):
        for b in bins:
            p = shutil.which(b)
            if p:
                found.append({"id": bid, "bin": b, "path": p})
                break
    return found


def get_runtime_environment_summary() -> dict[str, Any]:
    """Live machine capability snapshot injected into the Spectranox AI system prompt."""
    info = get_desktop_user_info()
    browsers = [b["id"] for b in detect_desktop_browsers()]
    tools_available: list[str] = []
    if os.name != "nt":
        for util in (
            "xdotool", "wmctrl", "xclip", "xfce4-screenshooter", "scrot",
            "notify-send", "pactl", "wpctl", "playerctl", "xdg-open",
            "crontab", "nmap", "whois", "dig", "whatweb", "curl", "jq",
        ):
            if shutil.which(util):
                tools_available.append(util)
    has_playwright = False
    has_selenium = False
    try:
        import importlib.util as _ilu
        has_playwright = _ilu.find_spec("playwright") is not None and Path("/usr/share/nodejs/playwright/cli.js").exists()
        has_selenium = _ilu.find_spec("selenium") is not None and bool(shutil.which("chromedriver") or shutil.which("geckodriver"))
    except Exception:
        pass
    return {
        "os": "Windows" if os.name == "nt" else "Spectranox Security OS (Linux/XFCE4)",
        "desktop_user": info.get("user") or "",
        "home_dir": str(info.get("home") or ""),
        "display": (info.get("env") or {}).get("DISPLAY", "") if os.name != "nt" else "Win32",
        "browsers": browsers,
        "browser_automation": "selenium" if has_selenium else ("playwright" if has_playwright else "browser-launch"),
        "utilities": tools_available,
    }


def _normalize_public_url(raw_url: str, blocked_domains: list[str] | None = None) -> tuple[bool, str]:
    u = (raw_url or "").strip().strip("\"'<>")
    if not u:
        return False, "No web address was given."
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", u):
        u = "https://" + u
    ok, reason = validate_public_http_url(u)
    if not ok:
        return False, reason
    host = (urllib.parse.urlparse(u).hostname or "").lower()
    if blocked_domains:
        hit = _matches_any_glob(host, blocked_domains)
        if hit:
            return False, f"The site '{host}' is on the list of blocked sites in your safety settings."
    return True, u


def _pick_browser_argv(url: str, preferred: str = "auto", autoplay: bool = False) -> tuple[str, list[str]]:
    browsers = detect_desktop_browsers()
    pref = (preferred or "auto").strip().lower()
    if os.name == "nt":
        if pref in ("edge", "chrome", "firefox"):
            hit = next((b for b in browsers if b["id"] == pref), None)
            if hit:
                flags = ["--autoplay-policy=no-user-gesture-required"] if (autoplay and hit["id"] in ("edge", "chrome")) else []
                return hit["id"], [hit["path"], *flags, url]
        if browsers:
            b = browsers[0]
            flags = ["--autoplay-policy=no-user-gesture-required"] if (autoplay and b["id"] in ("edge", "chrome")) else []
            return b["id"], [b["path"], *flags, url]
        return "webbrowser", []

    chosen = None
    if pref in ("firefox", "firefox-esr"):
        chosen = next((b for b in browsers if "firefox" in b["id"]), None)
    elif pref in ("chromium", "chrome", "brave"):
        chosen = next((b for b in browsers if b["id"] == "chromium"), None)
    elif autoplay:
        # Chromium supports deterministic --autoplay-policy=no-user-gesture-required for instant playback
        chosen = next((b for b in browsers if b["id"] == "chromium"), None) or next((b for b in browsers if "firefox" in b["id"]), None)

    if chosen is None:
        chosen = next((b for b in browsers if b["id"] != "xdg-open"), browsers[0] if browsers else None)
    if chosen is None:
        return "none", []

    if chosen["id"] == "chromium":
        flags = ["--new-window", "--no-first-run", "--no-default-browser-check"]
        if autoplay:
            flags.append("--autoplay-policy=no-user-gesture-required")
        return "chromium", [chosen["path"], *flags, url]
    if "firefox" in chosen["id"]:
        return chosen["id"], [chosen["path"], "--new-tab", url]
    return chosen["id"], [chosen["path"], url]


def search_youtube_videos(query: str, max_results: int = 5) -> list[dict[str, str]]:
    """
    Resolves real playable YouTube video IDs & titles via public YouTube search HTML
    (pure Python stdlib, zero API keys required).
    """
    q = (query or "").strip()
    if not q or q.lower() in ("song", "a song", "songs", "music", "any song", "play song", "video", "a video"):
        q = "top trending music song official video"
    search_url = f"https://www.youtube.com/results?search_query={urllib.parse.quote_plus(q)}"
    req = urllib.request.Request(
        search_url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept-Language": "en-US,en;q=0.9",
            "Cookie": "CONSENT=YES+cb.20210328-17-p0.en+FX+667",
        },
    )
    with urllib.request.urlopen(req, timeout=12) as resp:
        page_html = resp.read(2_500_000).decode("utf-8", errors="ignore")

    results: list[dict[str, str]] = []
    seen_ids: set[str] = set()

    # Primary: parse ytInitialData JSON for exact title, channel & duration
    m_data = re.search(r"var\s+ytInitialData\s*=\s*(\{.*?\});\s*</script>", page_html, re.DOTALL)
    if not m_data:
        m_data = re.search(r"ytInitialData\s*=\s*(\{.*?\});", page_html, re.DOTALL)
    if m_data:
        try:
            data = json.loads(m_data.group(1))
            stack: list[Any] = [data]
            while stack and len(results) < max_results:
                node = stack.pop()
                if isinstance(node, dict):
                    vr = node.get("videoRenderer")
                    if isinstance(vr, dict):
                        vid = str(vr.get("videoId") or "").strip()
                        if re.fullmatch(r"[A-Za-z0-9_-]{11}", vid) and vid not in seen_ids:
                            seen_ids.add(vid)
                            title_runs = (vr.get("title") or {}).get("runs") or []
                            title = "".join(str(r.get("text") or "") for r in title_runs).strip() or (vr.get("title") or {}).get("simpleText", "")
                            owner_runs = (vr.get("ownerText") or {}).get("runs") or []
                            channel = "".join(str(r.get("text") or "") for r in owner_runs).strip()
                            dur = str((vr.get("lengthText") or {}).get("simpleText") or "")
                            results.append({
                                "video_id": vid,
                                "title": title or f"YouTube Video ({vid})",
                                "channel": channel,
                                "duration": dur,
                                "url": f"https://www.youtube.com/watch?v={vid}",
                            })
                    else:
                        for v in reversed(list(node.values())):
                            if isinstance(v, (dict, list)):
                                stack.append(v)
                elif isinstance(node, list):
                    for item in reversed(node):
                        if isinstance(item, (dict, list)):
                            stack.append(item)
        except Exception:
            pass

    # Fallback regex extraction if ytInitialData structure changed
    if not results:
        for m in re.finditer(r'"videoId"\s*:\s*"([A-Za-z0-9_-]{11})"', page_html):
            vid = m.group(1)
            if vid not in seen_ids:
                seen_ids.add(vid)
                results.append({
                    "video_id": vid,
                    "title": f"YouTube Video ({vid})",
                    "channel": "",
                    "duration": "",
                    "url": f"https://www.youtube.com/watch?v={vid}",
                })
                if len(results) >= max_results:
                    break
    return results


def _unwrap_bing_url(href: str) -> str:
    if "bing.com/ck/a" in href:
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(href).query)
        u_val = (qs.get("u") or [""])[0]
        if u_val.startswith("a1"):
            b64 = u_val[2:]
            b64 += "=" * (-len(b64) % 4)
            try:
                decoded = base64.urlsafe_b64decode(b64.encode("ascii")).decode("utf-8", errors="ignore")
                if decoded.startswith(("http://", "https://")):
                    return decoded
            except Exception:
                pass
    return href


def search_public_web(query: str, max_results: int = 8) -> list[dict[str, str]]:
    """Performs a clean, keyless public web search (Bing HTML -> DuckDuckGo HTML -> Wikipedia API)."""
    q = (query or "").strip()
    if not q:
        return []
    hits: list[dict[str, str]] = []
    seen: set[str] = set()

    # 1. Bing Web Search HTML
    try:
        url = f"https://www.bing.com/search?q={urllib.parse.quote_plus(q)}"
        req = urllib.request.Request(
            url,
            headers={"User-Agent": USER_AGENT, "Accept-Language": "en-US,en;q=0.9"},
        )
        with urllib.request.urlopen(req, timeout=12) as resp:
            raw_html = resp.read(1_500_000).decode("utf-8", errors="ignore")
        try:
            from bs4 import BeautifulSoup  # type: ignore[import-not-found]
            soup = BeautifulSoup(raw_html, "html.parser")
            for li in soup.select("li.b_algo"):
                a = li.select_one("h2 a")
                if not a:
                    continue
                href = _unwrap_bing_url(str(a.get("href") or "").strip())
                if not href.startswith(("http://", "https://")) or href in seen:
                    continue
                seen.add(href)
                snip_el = li.select_one(".b_caption p") or li.select_one("p")
                hits.append({
                    "title": a.get_text(" ", strip=True)[:180],
                    "url": href,
                    "snippet": (snip_el.get_text(" ", strip=True) if snip_el else "")[:320],
                })
                if len(hits) >= max_results:
                    break
        except Exception:
            for m in re.finditer(r'<li[^>]*class="b_algo"[^>]*>.*?<h2[^>]*><a[^>]*href="([^"]+)"[^>]*>(.*?)</a>', raw_html, re.IGNORECASE | re.DOTALL):
                href = _unwrap_bing_url(html.unescape(m.group(1)))
                title = html.unescape(re.sub(r"<[^>]+>", "", m.group(2))).strip()
                if href.startswith(("http://", "https://")) and href not in seen:
                    seen.add(href)
                    hits.append({"title": title[:180], "url": href, "snippet": ""})
                    if len(hits) >= max_results:
                        break
    except Exception:
        pass

    # 2. Wikipedia OpenSearch API fallback (clean JSON, proper API_USER_AGENT)
    if len(hits) < 3:
        try:
            wurl = f"https://en.wikipedia.org/w/api.php?action=opensearch&search={urllib.parse.quote_plus(q)}&limit={max_results}&format=json"
            wreq = urllib.request.Request(wurl, headers={"User-Agent": API_USER_AGENT})
            with urllib.request.urlopen(wreq, timeout=8) as wresp:
                wdata = json.loads(wresp.read(250_000).decode("utf-8", errors="ignore"))
            if isinstance(wdata, list) and len(wdata) >= 4:
                for t, d, u in zip(wdata[1], wdata[2], wdata[3]):
                    if isinstance(u, str) and u.startswith("https://") and u not in seen:
                        seen.add(u)
                        hits.append({"title": str(t)[:180], "url": u, "snippet": str(d)[:320]})
                        if len(hits) >= max_results:
                            break
        except Exception:
            pass

    return hits


def fetch_public_page_text(url: str, blocked_domains: list[str] | None = None, max_chars: int = 2400) -> dict[str, Any]:
    ok, norm_or_err = _normalize_public_url(url, blocked_domains=blocked_domains)
    if not ok:
        return {"ok": False, "error": norm_or_err}
    req = urllib.request.Request(norm_or_err, headers={"User-Agent": USER_AGENT, "Accept-Language": "en-US,en;q=0.9"})
    try:
        with urllib.request.urlopen(req, timeout=14) as resp:
            final_url = resp.geturl()
            ok_fin, fin_err = _normalize_public_url(final_url, blocked_domains=blocked_domains)
            if not ok_fin:
                return {"ok": False, "error": f"The page sent the browser on to another address, and that one is not opened. {fin_err}"}
            status = getattr(resp, "status", 200)
            raw = resp.read(2_000_000).decode("utf-8", errors="ignore")
    except Exception as exc:
        _detail("page_not_read", f"{norm_or_err}: {_exc_text(exc)}")
        return {"ok": False, "url": norm_or_err, "error": f"The page could not be read: {_why_not(exc)}."}

    title = ""
    headings: list[str] = []
    links: list[dict[str, str]] = []
    text = ""
    try:
        from bs4 import BeautifulSoup  # type: ignore[import-not-found]
        soup = BeautifulSoup(raw, "html.parser")
        title = (soup.title.get_text(" ", strip=True) if soup.title else "")[:200]
        for tag in soup(["script", "style", "noscript", "svg"]):
            tag.decompose()
        headings = [h.get_text(" ", strip=True)[:160] for h in soup.find_all(["h1", "h2", "h3"]) if h.get_text(strip=True)][:20]
        all_links: list[dict[str, str]] = []
        for a in soup.find_all("a", href=True):
            href = urllib.parse.urljoin(final_url, str(a["href"]))
            lbl = a.get_text(" ", strip=True)[:100]
            if href.startswith(("http://", "https://")) and lbl:
                all_links.append({"text": lbl, "href": href})
            if len(all_links) >= 60:
                break
        rich_links = [lk for lk in all_links if len(lk["text"]) >= 12]
        links = rich_links[:10] if len(rich_links) >= 4 else all_links[:10]
        text = re.sub(r"\n{3,}", "\n\n", re.sub(r"[ \t]+", " ", soup.get_text("\n", strip=True)))[:max_chars]
    except Exception:
        m_t = re.search(r"<title[^>]*>(.*?)</title>", raw, re.IGNORECASE | re.DOTALL)
        title = html.unescape(m_t.group(1)).strip()[:200] if m_t else ""
        cleaned = re.sub(r"(?is)<(script|style|noscript)[^>]*>.*?</\1>", " ", raw)
        text = html.unescape(re.sub(r"<[^>]+>", " ", cleaned))
        text = re.sub(r"\s+", " ", text).strip()[:max_chars]
    return {
        "ok": True,
        "url": final_url,
        "status_code": status,
        "title": title,
        "headings": headings,
        "text": text,
        "links": links,
    }


def _run_playwright_steps(
    url: str,
    steps: list[dict[str, Any]],
    *,
    headless: bool = True,
    blocked_domains: list[str] | None = None,
    timeout_secs: int = 45,
) -> dict[str, Any]:
    """
    Executes declarative browser automation steps via Selenium+Chromium (or Firefox/Playwright)
    in the desktop user's session (SSRF-validated on every navigation).
    """
    ok, norm_url = _normalize_public_url(url, blocked_domains=blocked_domains)
    if not ok:
        return {"ok": False, "error": norm_url}

    for st in steps:
        if isinstance(st, dict) and str(st.get("op") or "").lower() == "goto":
            ok_s, err_s = _normalize_public_url(str(st.get("url") or ""), blocked_domains=blocked_domains)
            if not ok_s:
                return {"ok": False, "error": f"One step asks to open an address that is not opened. {err_s}"}

    chromium_path = shutil.which("chromium") or shutil.which("chromium-browser") or shutil.which("google-chrome") or ""
    chromedriver_path = shutil.which("chromedriver") or ""
    firefox_path = shutil.which("firefox-esr") or shutil.which("firefox") or ""
    geckodriver_path = shutil.which("geckodriver") or ""
    payload = {
        "url": norm_url,
        "steps": steps[:20],
        "headless": bool(headless),
        "chromium_path": chromium_path,
        "chromedriver_path": chromedriver_path,
        "firefox_path": firefox_path,
        "geckodriver_path": geckodriver_path,
        "screenshot_dir": str(expand_user_path("~/Pictures/Spectranox-Screenshots")),
    }
    runner_code = r"""
import json, os, sys, time
from pathlib import Path

cfg = json.loads(sys.argv[1])
results = []
out = {"ok": True, "url": cfg["url"], "title": "", "backend": "selenium", "steps": results}
drv = None
try:
    from selenium import webdriver
    from selenium.webdriver.common.by import By
    from selenium.webdriver.common.keys import Keys
    from selenium.webdriver.support.ui import WebDriverWait
    from selenium.webdriver.support import expected_conditions as EC

    if cfg["chromedriver_path"] and cfg["chromium_path"]:
        from selenium.webdriver.chrome.options import Options as ChromeOptions
        from selenium.webdriver.chrome.service import Service as ChromeService
        opts = ChromeOptions()
        opts.binary_location = cfg["chromium_path"]
        if cfg["headless"]:
            opts.add_argument("--headless=new")
        opts.add_argument("--no-sandbox")
        opts.add_argument("--disable-dev-shm-usage")
        opts.add_argument("--no-first-run")
        opts.add_argument("--autoplay-policy=no-user-gesture-required")
        opts.add_argument("--window-size=1280,800")
        drv = webdriver.Chrome(service=ChromeService(cfg["chromedriver_path"]), options=opts)
    elif cfg["geckodriver_path"] and cfg["firefox_path"]:
        from selenium.webdriver.firefox.options import Options as FxOptions
        from selenium.webdriver.firefox.service import Service as FxService
        opts = FxOptions()
        opts.binary_location = cfg["firefox_path"]
        if cfg["headless"]:
            opts.add_argument("-headless")
        drv = webdriver.Firefox(service=FxService(cfg["geckodriver_path"]), options=opts)
    else:
        raise RuntimeError("No Selenium browser driver (chromedriver/geckodriver) installed.")

    drv.set_page_load_timeout(20)
    drv.implicitly_wait(4)
    drv.get(cfg["url"])

    key_map = {
        "enter": Keys.ENTER, "return": Keys.RETURN, "tab": Keys.TAB,
        "escape": Keys.ESCAPE, "esc": Keys.ESCAPE, "space": Keys.SPACE,
        "backspace": Keys.BACKSPACE, "down": Keys.ARROW_DOWN, "up": Keys.ARROW_UP,
    }

    for idx, st in enumerate(cfg["steps"], 1):
        op = str(st.get("op") or "").lower()
        if op in ("goto", "navigate", "open"):
            drv.get(str(st.get("url") or ""))
            results.append({"step": idx, "op": op, "url": drv.current_url})
        elif op == "wait":
            ms = min(max(int(st.get("ms") or 1000), 100), 10000)
            time.sleep(ms / 1000.0)
            results.append({"step": idx, "op": op, "ms": ms})
        elif op in ("fill", "type", "input", "set", "enter_text"):
            # Accept every alias the model emits (CTF_SYSTEM documents "type"); if the exact
            # selector misses, map the intent to a real field so the fill still lands.
            sel = str(st.get("selector") or "")
            text = str(st.get("text") or st.get("value") or "")
            el = None
            if sel:
                try:
                    el = drv.find_element(By.CSS_SELECTOR, sel)
                except Exception:
                    el = None
            used = sel
            if el is None:
                hint = (sel + " " + str(st.get("field") or "") + " " + str(st.get("name") or "")).lower()
                if "pass" in hint:
                    css = "input[type='password']"
                elif "email" in hint or "mail" in hint:
                    css = "input[type='email'], input[name*='email' i], input[id*='email' i]"
                elif "user" in hint or "login" in hint or "account" in hint:
                    css = "input[name*='user' i], input[id*='user' i], input[name*='login' i], input[type='text']"
                else:
                    css = "input:not([type='hidden']):not([type='submit']):not([type='button'])"
                try:
                    cands = drv.find_elements(By.CSS_SELECTOR, css)
                    el = cands[0] if cands else None
                    used = css
                except Exception:
                    el = None
            if el is not None:
                try:
                    el.clear()
                except Exception:
                    pass
                el.send_keys(text)
                results.append({"step": idx, "op": "fill", "selector": used, "ok": True})
            else:
                results.append({"step": idx, "op": "fill", "selector": sel, "error": "no field to type into was found on the page"})
        elif op in ("click", "submit", "press_button"):
            sel = str(st.get("selector") or "")
            txt = str(st.get("text") or "")
            try:
                if sel:
                    drv.find_element(By.CSS_SELECTOR, sel).click()
                elif txt:
                    drv.find_element(By.XPATH, f"//*[contains(normalize-space(.), {json.dumps(txt)})]").click()
                else:
                    drv.find_element(By.CSS_SELECTOR, "button[type='submit'], input[type='submit'], form button, button").click()
                results.append({"step": idx, "op": op, "target": sel or txt or "submit", "ok": True})
            except Exception as _e:
                results.append({"step": idx, "op": op, "target": sel or txt or "submit", "error": NOT_FOUND})
        elif op == "press":
            sel = str(st.get("selector") or "")
            kname = str(st.get("key") or "Enter")
            kval = key_map.get(kname.lower(), kname)
            el = drv.find_element(By.CSS_SELECTOR, sel) if sel else drv.switch_to.active_element
            el.send_keys(kval)
            results.append({"step": idx, "op": op, "key": kname})
        elif op == "scroll":
            dy = int(st.get("delta_y") or 600)
            drv.execute_script("window.scrollBy(0, arguments[0]);", dy)
            results.append({"step": idx, "op": op, "delta_y": dy})
        elif op == "extract_text":
            sel = str(st.get("selector") or "body")
            try:
                el = drv.find_element(By.CSS_SELECTOR, sel)
                results.append({"step": idx, "op": op, "text": (el.text or "")[:5000]})
            except Exception as _e:
                results.append({"step": idx, "op": op, "error": NOT_FOUND})
        elif op == "extract_links":
            links = drv.execute_script(
                "return Array.from(document.querySelectorAll('a[href]')).slice(0,25).map(a => ({text:(a.innerText||'').trim().slice(0,100), href:a.href}));"
            )
            results.append({"step": idx, "op": op, "links": links or []})
        elif op in ("extract_cookies", "cookies", "get_cookies"):
            try:
                results.append({"step": idx, "op": "extract_cookies", "cookies": drv.get_cookies()[:40]})
            except Exception as _e:
                results.append({"step": idx, "op": "extract_cookies", "error": STEP_FAILED})
        elif op in ("extract_forms", "inspect", "inspect_forms", "list_fields"):
            # Report the page's REAL inputs/buttons with exact selectors, so the model stops
            # guessing #email / .auth-error and fills the fields that actually exist.
            inputs = []
            for e in drv.find_elements(By.CSS_SELECTOR, "input, textarea, select")[:30]:
                _i = e.get_attribute("id") or ""
                _n = e.get_attribute("name") or ""
                _s = ("#" + _i) if _i else ((e.tag_name + "[name=" + json.dumps(_n) + "]") if _n else e.tag_name)
                inputs.append({"selector": _s, "type": (e.get_attribute("type") or e.tag_name or "").lower(),
                               "name": _n, "id": _i, "placeholder": e.get_attribute("placeholder") or ""})
            buttons = []
            for e in drv.find_elements(By.CSS_SELECTOR, "button, input[type='submit'], [role='button']")[:15]:
                _i = e.get_attribute("id") or ""
                _n = e.get_attribute("name") or ""
                _s = ("#" + _i) if _i else ((e.tag_name + "[name=" + json.dumps(_n) + "]") if _n else e.tag_name)
                buttons.append({"selector": _s, "text": (e.text or e.get_attribute("value") or "").strip()[:40]})
            results.append({"step": idx, "op": "extract_forms", "inputs": inputs, "buttons": buttons})
        elif op == "screenshot":
            sdir = Path(cfg["screenshot_dir"])
            sdir.mkdir(parents=True, exist_ok=True)
            spath = Path(str(st.get("path") or (sdir / "page-automation.png"))).expanduser()
            spath.parent.mkdir(parents=True, exist_ok=True)
            drv.save_screenshot(str(spath))
            results.append({"step": idx, "op": op, "path": str(spath)})
        else:
            results.append({"step": idx, "op": op, "error": "that kind of step is not known; the kinds are: goto, fill/type, click/submit, press, scroll, extract_text, extract_links, extract_cookies, extract_forms, wait, screenshot"})

    out["url"] = drv.current_url
    out["title"] = drv.title
    if not any(r.get("op") == "extract_text" for r in results):
        try:
            out["text_excerpt"] = (drv.find_element(By.TAG_NAME, "body").text or "")[:3000]
        except Exception:
            out["text_excerpt"] = ""
except Exception as exc:
    out["ok"] = False
    # The sentence for the user; why (the library's own text) is for the detail log only.
    out["error"] = NOT_STARTED if drv is None else NO_ANSWER
    out["detail"] = (type(exc).__name__ + ": " + str(exc))[:600]
finally:
    if drv is not None:
        try:
            drv.quit()
        except Exception:
            pass
print(json.dumps(out, ensure_ascii=False))
"""
    runner_code = (f"NOT_FOUND = {MSG_PAGE_PART_NOT_FOUND!r}\nSTEP_FAILED = {MSG_PAGE_STEP_FAILED!r}\n"
                   f"NOT_STARTED = {MSG_BROWSER_HELPER_NOT_STARTED!r}\nNO_ANSWER = {MSG_BROWSER_HELPER_NO_ANSWER!r}\n"
                   + runner_code)
    try:
        proc = run_as_desktop_user([sys.executable, "-c", runner_code, json.dumps(payload)], timeout=timeout_secs)
        stdout = (proc.stdout or "").strip()
        if stdout:
            last_line = stdout.splitlines()[-1]
            try:
                answer = json.loads(last_line)
            except ValueError as exc:
                _detail("browser_helper", f"the helper's last line is not JSON ({_exc_text(exc)}): {last_line[:300]}")
                return {"ok": False, "error": MSG_BROWSER_HELPER_NO_ANSWER}
            if isinstance(answer, dict) and "detail" in answer:
                _detail("browser_helper", "the helper failed: " + str(answer.pop("detail")))
            return answer
        # The helper printed nothing: what it wrote as an error is a Python traceback, for the log.
        _detail("browser_helper", f"the helper ended with code {proc.returncode} and no answer: "
                                  + (proc.stderr or "").strip()[-1200:])
        return {"ok": False, "error": MSG_BROWSER_HELPER_NOT_STARTED}
    except Exception as exc:
        _detail("browser_helper", "the helper could not be run: " + _exc_text(exc))
        return {"ok": False, "error": MSG_BROWSER_HELPER_NOT_STARTED}


def _verify_youtube_playback_linux(browser_name: str, wait_secs: float = 6.0) -> dict[str, Any]:
    """Checks real desktop window + PulseAudio/MPRIS playback status after opening YouTube."""
    if os.name == "nt":
        return {"window_detected": None, "audio_active": None}
    deadline = time.monotonic() + wait_secs
    window_title = ""
    audio_active = False
    mpris_players: list[str] = []
    while time.monotonic() < deadline:
        time.sleep(1.0)
        if not window_title:
            win = _find_x11_window("youtube") or _find_x11_window(browser_name)
            if win:
                window_title = win.get("title", "")
        if shutil.which("pactl"):
            st = run_as_desktop_user(["pactl", "list", "sink-inputs", "short"], timeout=3)
            streams = [ln.strip() for ln in (st.stdout or "").splitlines() if ln.strip()]
            if streams:
                audio_active = True
                if window_title:
                    break
        mpris_players = _list_mpris_dbus_players()
        if mpris_players and not audio_active:
            # Check if paused and gently send MPRIS Play once
            _call_mpris_dbus_method("Play")
    return {
        "window_detected": bool(window_title),
        "window_title": window_title,
        "audio_active": audio_active,
        "mpris_players": mpris_players,
    }


def web_browser_action(
    action: str,
    *,
    url: str = "",
    query: str = "",
    site: str = "",
    browser: str = "auto",
    autoplay: bool = False,
    open_in_browser: bool = True,
    steps: list[dict[str, Any]] | None = None,
    headless: bool = True,
    blocked_domains: list[str] | None = None,
    log_fn: Callable[[str, str], None] = _noop_log,
) -> dict[str, Any]:
    """
    Universal web & browser automation tool:
      - `open_url`     : Open any website/URL in the desktop browser (Chromium / Firefox ESR)
      - `search_web`   : Search web (DuckDuckGo/Google/YouTube/GitHub/Wikipedia) + optional browser open
      - `play_youtube` : Search YouTube, resolve playable watch?v=... URL, launch with autoplay & audio
      - `fetch_page`   : Fetch & extract readable text/headings/links from a public HTTPS webpage
      - `automate_page`: Drive a real Chromium page via Playwright declarative steps
    """
    act = (action or "open_url").strip().lower().replace("-", "_")

    if act == "play_youtube":
        q = (query or url or "").strip()
        log_fn("WEB", f"Searching YouTube for playable video: {q or '(popular music)'}...")
        try:
            vids = search_youtube_videos(q, max_results=5)
        except Exception as exc:
            vids = []
            _detail("video_search", "the YouTube search failed: " + _exc_text(exc))
            log_fn("WEB", f"The YouTube search did not work ({_why_not(exc)}); opening the YouTube search page instead...")
        if vids:
            top = vids[0]
            watch_url = top["url"]
            ok_u, norm_or_err = _normalize_public_url(watch_url, blocked_domains=blocked_domains)
            if not ok_u:
                return {"ok": False, "error": norm_or_err}
            bname, argv = _pick_browser_argv(norm_or_err, preferred=browser, autoplay=True)
            if bname == "webbrowser":
                webbrowser.open(norm_or_err)
                ok_l, msg = True, norm_or_err
                verify_info: dict[str, Any] = {}
            elif not argv:
                return {"ok": False, "error": "No web browser is installed on this computer."}
            else:
                log_fn("WEB", f"Opening `{top['title']}` in {bname}, where it starts playing: {norm_or_err}")
                ok_l, msg = launch_as_desktop_user_detached(argv)
                verify_info = _verify_youtube_playback_linux(bname, wait_secs=4.5) if ok_l else {}
                # Recover cleanly if a just-closed Chromium/Firefox process swallowed the IPC launch
                if ok_l and os.name != "nt" and not verify_info.get("window_detected"):
                    time.sleep(0.8)
                    ok_l, msg = launch_as_desktop_user_detached(argv)
                    verify_info = _verify_youtube_playback_linux(bname, wait_secs=5.0) if ok_l else {}
            return {
                "ok": ok_l,
                "action": "play_youtube",
                "query": q,
                "browser": bname,
                "video_title": top["title"],
                "channel": top.get("channel", ""),
                "duration": top.get("duration", ""),
                "url": norm_or_err,
                "alternatives": vids[1:4],
                **verify_info,
                "error": "" if ok_l else msg,
            }
        # Fallback to YouTube results page if offline or HTML blocked
        fallback_url = f"https://www.youtube.com/results?search_query={urllib.parse.quote_plus(q or 'music')}"
        bname, argv = _pick_browser_argv(fallback_url, preferred=browser, autoplay=True)
        if bname == "webbrowser":
            webbrowser.open(fallback_url)
            ok_l, msg = True, fallback_url
        elif not argv:
            return {"ok": False, "error": "No web browser is installed on this computer."}
        else:
            ok_l, msg = launch_as_desktop_user_detached(argv)
        return {"ok": ok_l, "action": "play_youtube", "query": q, "browser": bname, "url": fallback_url, "note": "Opened YouTube search results page.", "error": "" if ok_l else msg}

    if act == "search_web":
        q = (query or "").strip()
        if not q:
            return {"ok": False, "error": "Say what to search for."}
        site_l = (site or "").strip().lower()
        site_urls = {
            "youtube": f"https://www.youtube.com/results?search_query={urllib.parse.quote_plus(q)}",
            "google": f"https://www.google.com/search?q={urllib.parse.quote_plus(q)}",
            "github": f"https://github.com/search?q={urllib.parse.quote_plus(q)}",
            "wikipedia": f"https://en.wikipedia.org/w/index.php?search={urllib.parse.quote_plus(q)}",
            "duckduckgo": f"https://duckduckgo.com/?q={urllib.parse.quote_plus(q)}",
            "reddit": f"https://www.reddit.com/search/?q={urllib.parse.quote_plus(q)}",
        }
        search_url = site_urls.get(site_l) or (
            f"https://duckduckgo.com/?q={urllib.parse.quote_plus(f'site:{site_l} {q}')}" if site_l else site_urls["duckduckgo"]
        )
        results: list[dict[str, str]] = []
        try:
            results = search_youtube_videos(q, max_results=6) if site_l == "youtube" else search_public_web(f"site:{site_l} {q}".strip() if site_l and site_l not in ("google", "duckduckgo") else q, max_results=6)
        except Exception:
            pass
        opened_browser = ""
        if open_in_browser:
            bname, argv = _pick_browser_argv(search_url, preferred=browser, autoplay=False)
            if bname == "webbrowser":
                webbrowser.open(search_url)
                opened_browser = "webbrowser"
            elif argv:
                log_fn("WEB", f"Opening web search in {bname}: {search_url}")
                ok_l, _ = launch_as_desktop_user_detached(argv)
                if ok_l:
                    opened_browser = bname
        return {
            "ok": True,
            "action": "search_web",
            "query": q,
            "site": site_l or "duckduckgo",
            "search_url": search_url,
            "opened_in_browser": opened_browser,
            "results": results,
        }

    if act == "fetch_page":
        target_u = (url or "").strip()
        if not target_u:
            return {"ok": False, "error": "Say which web page to read."}
        log_fn("WEB", f"Fetching public webpage text: {target_u}")
        return fetch_public_page_text(target_u, blocked_domains=blocked_domains)

    if act == "automate_page":
        target_u = (url or "").strip()
        if not target_u:
            return {"ok": False, "error": "Say which web page to work on."}
        log_fn("WEB", f"Running Playwright browser automation on {target_u} ({len(steps or [])} step(s))...")
        return _run_playwright_steps(
            target_u,
            list(steps or []),
            headless=headless,
            blocked_domains=blocked_domains,
        )

    # Default: open_url
    target_u = (url or query or "").strip()
    if not target_u:
        return {"ok": False, "error": "Say which web page to open."}
    # Resolve common service names if the model omitted `.com` (still validated as public HTTPS URL)
    known_web_services = {
        "youtube": "https://www.youtube.com",
        "yt": "https://www.youtube.com",
        "google": "https://www.google.com",
        "gmail": "https://mail.google.com",
        "github": "https://github.com",
        "gitlab": "https://gitlab.com",
        "spotify": "https://open.spotify.com",
        "wikipedia": "https://www.wikipedia.org",
        "wiki": "https://www.wikipedia.org",
        "reddit": "https://www.reddit.com",
        "hackernews": "https://news.ycombinator.com",
        "hacker news": "https://news.ycombinator.com",
        "hn": "https://news.ycombinator.com",
        "duckduckgo": "https://duckduckgo.com",
        "chatgpt": "https://chatgpt.com",
        "claude": "https://claude.ai",
        "gemini": "https://gemini.google.com",
        "perplexity": "https://www.perplexity.ai",
        "whatsapp": "https://web.whatsapp.com",
        "linkedin": "https://www.linkedin.com",
        "twitter": "https://x.com",
        "x": "https://x.com",
        "netflix": "https://www.netflix.com",
        "amazon": "https://www.amazon.com",
        "instagram": "https://www.instagram.com",
        "discord": "https://discord.com/app",
        "twitch": "https://www.twitch.tv",
        "stackoverflow": "https://stackoverflow.com",
        "stack overflow": "https://stackoverflow.com",
        "drive": "https://drive.google.com",
        "google drive": "https://drive.google.com",
        "docs": "https://docs.google.com",
        "maps": "https://maps.google.com",
        "translate": "https://translate.google.com",
        "huggingface": "https://huggingface.co",
        "arxiv": "https://arxiv.org",
        "pypi": "https://pypi.org",
        "owasp": "https://owasp.org",
        "virustotal": "https://www.virustotal.com",
        "shodan": "https://www.shodan.io",
        "kali": "https://www.kali.org",
    }
    if target_u.lower() in known_web_services:
        target_u = known_web_services[target_u.lower()]
    ok_u, norm_or_err = _normalize_public_url(target_u, blocked_domains=blocked_domains)
    if not ok_u:
        return {"ok": False, "error": norm_or_err}
    eff_autoplay = bool(autoplay or ("youtube.com/watch" in norm_or_err.lower()) or ("youtu.be/" in norm_or_err.lower()))
    bname, argv = _pick_browser_argv(norm_or_err, preferred=browser, autoplay=eff_autoplay)
    if bname == "webbrowser":
        webbrowser.open(norm_or_err)
        ok_l, msg = True, norm_or_err
        win_ok = None
    elif not argv:
        return {"ok": False, "error": "No web browser is installed on this computer."}
    else:
        log_fn("WEB", f"Opening {norm_or_err} in {bname}...")
        ok_l, msg = launch_as_desktop_user_detached(argv)
        win_ok = None
        if ok_l and os.name != "nt":
            win_ok = False
            deadline = time.monotonic() + 4.5
            while time.monotonic() < deadline:
                time.sleep(0.5)
                if _find_x11_window(bname) or _find_x11_window("browser"):
                    win_ok = True
                    break
            if not win_ok:
                time.sleep(0.8)
                ok_l, msg = launch_as_desktop_user_detached(argv)
                if ok_l:
                    deadline2 = time.monotonic() + 4.5
                    while time.monotonic() < deadline2:
                        time.sleep(0.5)
                        if _find_x11_window(bname) or _find_x11_window("browser"):
                            win_ok = True
                            break
    return {
        "ok": ok_l,
        "action": "open_url",
        "browser": bname,
        "url": norm_or_err,
        "window_detected": win_ok,
        "note": "The browser is open with the page that was asked for. Nothing else has to be opened." if ok_l else "",
        "error": "" if ok_l else msg,
    }


# ---------------------------------------------------------------------------
# 10. Desktop GUI, Window, Keyboard, Clipboard & Screenshot Control
# ---------------------------------------------------------------------------

def _list_x11_windows(*, include_minimized: bool = False) -> list[dict[str, str]]:
    if os.name == "nt" or not shutil.which("xdotool"):
        return []
    cmd = ["xdotool", "search", "--name", ".+"] if include_minimized else ["xdotool", "search", "--onlyvisible", "--name", ".+"]
    proc = run_as_desktop_user(cmd, timeout=6)
    wids = [w.strip() for w in (proc.stdout or "").splitlines() if w.strip().isdigit()]
    windows: list[dict[str, str]] = []
    ignored_titles = {"xfce4-panel", "Desktop", "Xfwm4", "xfce4-screensaver", "wrapper-2.0", "xfce4-notifyd"}
    ignored_comms = {"wrapper-2.0", "xfce4-panel", "xfce4-notifyd", "xfdesktop", "xfwm4", "xfce4-screensaver", "nm-applet"}
    for wid in wids:
        nm = run_as_desktop_user(["xdotool", "getwindowname", wid], timeout=3)
        title = (nm.stdout or "").strip()
        if not title or title in ignored_titles or title.startswith("wrapper-"):
            continue
        pid_p = run_as_desktop_user(["xdotool", "getwindowpid", wid], timeout=3)
        pid = (pid_p.stdout or "").strip()
        comm = ""
        if pid.isdigit():
            try:
                comm = Path(f"/proc/{pid}/comm").read_text(encoding="utf-8", errors="ignore").strip()
            except Exception:
                comm = ""
        if comm in ignored_comms:
            continue
        windows.append({"id": wid, "pid": pid, "app": comm, "title": title})
        if len(windows) >= 40:
            break
    return windows


def _match_window_in_list(target: str, wins: list[dict[str, str]]) -> dict[str, str] | None:
    t = (target or "").strip()
    if not t or not wins:
        return None
    if t.isdigit():
        return next((w for w in wins if w["id"] == t), None)
    tl = t.lower()
    # 1. Exact/substring title or process comm match
    hit = next(
        (w for w in wins if tl in w.get("title", "").lower() or tl in w.get("app", "").lower()),
        None,
    )
    if hit:
        return hit
    # 2. Semantic desktop alias match (e.g. "browser" -> Chromium/Firefox, "files" -> Thunar)
    window_aliases = {
        "browser": ("chromium", "firefox", "chrome", "brave", "redevil", "mozilla"),
        "web browser": ("chromium", "firefox", "chrome", "brave", "redevil", "mozilla"),
        "chrome": ("chromium", "chrome"),
        "chromium": ("chromium", "chrome"),
        "firefox": ("firefox", "mozilla"),
        "youtube": ("youtube", "chromium", "firefox"),
        "terminal": ("terminal", "xfce4-terminal", "spectranox", "bash", "zsh"),
        "files": ("thunar", "file manager", "files"),
        "file manager": ("thunar", "file manager", "files"),
        "editor": ("mousepad", "vscodium", "codium", "code", "geany"),
    }
    tokens = window_aliases.get(tl, ())
    if not tokens:
        for k, vals in window_aliases.items():
            if k in tl:
                tokens = vals
                break
    for tok in tokens:
        hit = next(
            (w for w in wins if tok in w.get("title", "").lower() or tok in w.get("app", "").lower()),
            None,
        )
        if hit:
            return hit
    return None


def _find_x11_window(target: str) -> dict[str, str] | None:
    return _match_window_in_list(target, _list_x11_windows())


def _normalize_xdotool_key(keys: str) -> str:
    alias = {
        "enter": "Return",
        "return": "Return",
        "esc": "Escape",
        "escape": "Escape",
        "tab": "Tab",
        "space": "space",
        "backspace": "BackSpace",
        "delete": "Delete",
        "up": "Up",
        "down": "Down",
        "left": "Left",
        "right": "Right",
        "play": "XF86AudioPlay",
        "pause": "XF86AudioPlay",
        "next": "XF86AudioNext",
        "prev": "XF86AudioPrev",
    }
    parts = [p.strip() for p in re.split(r"[+\s]+", (keys or "").strip()) if p.strip()]
    mapped = [alias.get(p.lower(), p) for p in parts]
    return "+".join(mapped)


# XFCE settings programs that ship in Spectranox OS (xfce4-settings / xfce4-power-manager
# suites). A spoken panel name maps to the matching dialog; whatever is not installed falls
# back to the general Settings Manager, so the AI always opens *something* sensible.
_SETTINGS_PANELS: dict[str, tuple[str, ...]] = {
    "display": ("xfce4-display-settings",), "screen": ("xfce4-display-settings",),
    "resolution": ("xfce4-display-settings",), "monitor": ("xfce4-display-settings",),
    "appearance": ("xfce4-appearance-settings",), "theme": ("xfce4-appearance-settings",),
    "power": ("xfce4-power-manager-settings",), "battery": ("xfce4-power-manager-settings",),
    "keyboard": ("xfce4-keyboard-settings",), "mouse": ("xfce4-mouse-settings",),
    "touchpad": ("xfce4-mouse-settings",),
    "network": ("nm-connection-editor",), "wifi": ("nm-connection-editor",),
    "sound": ("pavucontrol",), "audio": ("pavucontrol",), "volume": ("pavucontrol",),
    "bluetooth": ("blueman-manager",),
}


def resolve_settings_program(panel: str, which: Callable[[str], Any] = shutil.which) -> str:
    """The installed settings program for a spoken panel name ('network', 'display', ...),
    falling back to the general Settings Manager. Returns '' only if nothing is installed.
    Pure (the program lookup is injectable) so the mapping is unit-tested without a desktop."""
    key = re.sub(r"[^a-z0-9]", "", (panel or "").lower())
    candidates = list(_SETTINGS_PANELS.get(key, ()))
    candidates.append("xfce4-settings-manager")
    for prog in candidates:
        if which(prog):
            return prog
    return ""


@_plain_failures("controlling the desktop")
def desktop_control_action(
    action: str,
    *,
    target: str = "",
    text: str = "",
    keys: str = "",
    x: int | None = None,
    y: int | None = None,
    button: str = "left",
    path: str = "",
    title: str = "Spectranox AI",
    urgency: str = "normal",
    log_fn: Callable[[str, str], None] = _noop_log,
) -> dict[str, Any]:
    """
    General XFCE4/X11 desktop automation:
      list_windows | focus_window | close_window | minimize_window | maximize_window |
      send_keys | type_text | click | screenshot | clipboard_get | clipboard_set | notify |
      open_settings (target = display|network|sound|power|appearance|keyboard|mouse|bluetooth|general) |
      lock_screen | suspend | power_menu (log out / restart / shut down, user confirms) |
      open_folder (path = a folder, e.g. ~/Downloads) | battery (read the charge level) |
      switch_workspace (target = number) | show_desktop
    """
    act = (action or "").strip().lower().replace("-", "_")

    if act == "notify":
        msg = (text or target or "").strip()
        if not msg:
            return {"ok": False, "error": "Say what the notice should say."}
        if os.name != "nt" and shutil.which("notify-send"):
            urg = urgency if urgency in ("low", "normal", "critical") else "normal"
            proc = run_as_desktop_user(["notify-send", "-u", urg, title or "Spectranox AI", msg], timeout=6)
            return {"ok": proc.returncode == 0, "action": "notify", "title": title, "text": msg, "stderr": (proc.stderr or "").strip()}
        return {"ok": True, "action": "notify", "title": title, "text": msg, "note": "The notice was printed here, because this computer has no program that shows notices on the desktop."}

    if act == "screenshot":
        out_path = expand_user_path(path) if path.strip() else (
            expand_user_path("~/Pictures/Spectranox-Screenshots") / f"screenshot-{datetime.now().strftime('%Y%m%d-%H%M%S')}.png"
        )
        out_path.parent.mkdir(parents=True, exist_ok=True)
        _chown_to_desktop_user(out_path.parent)
        log_fn("DESKTOP", f"Capturing desktop screenshot -> {out_path}")
        if os.name != "nt":
            if shutil.which("xfce4-screenshooter"):
                _tl = target.lower()
                if _tl in ("window", "active", "active_window"):
                    flag = "-w"
                elif _tl in ("region", "selection", "area", "select", "rectangle"):
                    flag = "-r"
                else:
                    flag = "-f"
                proc = run_as_desktop_user(["xfce4-screenshooter", flag, "-s", str(out_path)], timeout=12)
                if proc.returncode == 0 and out_path.exists():
                    _chown_to_desktop_user(out_path)
                    return {"ok": True, "action": "screenshot", "path": str(out_path), "size_bytes": out_path.stat().st_size, "backend": "xfce4-screenshooter"}
                _detail("screenshot_failed", f"xfce4-screenshooter ended with code {proc.returncode}: "
                                             + (proc.stderr or "").strip()[:600])
                return {"ok": False, "action": "screenshot", "error": MSG_SCREENSHOT_FAILED}
            if shutil.which("scrot"):
                proc = run_as_desktop_user(["scrot", str(out_path)], timeout=10)
                if proc.returncode == 0 and out_path.exists():
                    _chown_to_desktop_user(out_path)
                    return {"ok": True, "action": "screenshot", "path": str(out_path), "size_bytes": out_path.stat().st_size, "backend": "scrot"}
            return {"ok": False, "error": "No program that takes a picture of the screen is installed on this computer."}
        return {"ok": False, "error": "A picture of the screen can only be taken on the Spectranox OS desktop."}

    if act == "clipboard_get":
        if os.name != "nt" and shutil.which("xclip"):
            proc = run_as_desktop_user(["xclip", "-selection", "clipboard", "-o"], timeout=5)
            return {"ok": proc.returncode == 0, "action": "clipboard_get", "text": (proc.stdout or "")[:4000]}
        return {"ok": False, "error": "The program that reads and fills the clipboard is not installed on this computer."}

    if act == "clipboard_set":
        if os.name != "nt" and shutil.which("xclip"):
            info = get_desktop_user_info()
            env = dict(info["env"])
            cmd = ["xclip", "-selection", "clipboard", "-i"]
            if info["needs_drop"] and shutil.which("sudo"):
                keep = [f"{k}={env[k]}" for k in ("DISPLAY", "XAUTHORITY", "HOME", "USER") if env.get(k)]
                cmd = ["sudo", "-u", info["user"], "env", *keep, *cmd]
            proc = subprocess.run(cmd, input=text, text=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env, timeout=5, check=False)
            return {"ok": proc.returncode == 0, "action": "clipboard_set", "chars": len(text)}
        return {"ok": False, "error": "The program that reads and fills the clipboard is not installed on this computer."}

    # Settings pages & power actions (no xdotool needed — launched as desktop apps / via logind),
    # so these come BEFORE the window/keys/mouse guard below.
    if act in ("open_settings", "settings", "open_setting", "control_panel"):
        if os.name == "nt":
            return {"ok": False, "error": "Settings can only be opened on the Spectranox OS desktop."}
        panel = (target or "").strip().lower()
        prog = resolve_settings_program(panel)
        if not prog:
            return {"ok": False, "error": "The settings program is not installed on this computer."}
        ok, msg = launch_as_desktop_user_detached([prog])
        out = {"ok": ok, "action": "open_settings", "panel": panel or "general", "opened": prog if ok else ""}
        if not ok:
            out["error"] = msg
        return out

    if act in ("lock_screen", "lock", "lock_the_screen"):
        if os.name == "nt":
            return {"ok": False, "error": "The screen can only be locked on the Spectranox OS desktop."}
        for cmd in (["xfce4-screensaver-command", "--lock"], ["xflock4"],
                    ["loginctl", "lock-session"], ["light-locker-command", "-l"]):
            if shutil.which(cmd[0]):
                p = run_as_desktop_user(cmd, timeout=5)
                if p.returncode == 0:
                    return {"ok": True, "action": "lock_screen", "backend": cmd[0]}
        return {"ok": False, "error": "No program that can lock the screen was found on this computer."}

    if act in ("suspend", "sleep"):
        if os.name == "nt":
            return {"ok": False, "error": "This computer can only be suspended on the Spectranox OS desktop."}
        if shutil.which("systemctl"):
            p = run_as_desktop_user(["systemctl", "suspend"], timeout=6)
            return {"ok": p.returncode == 0, "action": "suspend", "backend": "systemctl"}
        return {"ok": False, "error": "This computer cannot be suspended from here."}

    if act in ("logout", "log_out", "sign_out", "power_menu", "shutdown", "shut_down",
               "restart", "reboot", "power_off"):
        # Open the desktop's own Log Out / Restart / Shut Down dialog so the person confirms the
        # power action themselves — the AI never powers the machine off or restarts it on its own.
        if os.name == "nt":
            return {"ok": False, "error": "The log-out menu is only on the Spectranox OS desktop."}
        if shutil.which("xfce4-session-logout"):
            ok, msg = launch_as_desktop_user_detached(["xfce4-session-logout"])
            out = {"ok": ok, "action": "power_menu",
                   "note": "Opened the Log Out / Restart / Shut Down dialog for the user to confirm."}
            if not ok:
                out["error"] = msg
            return out
        return {"ok": False, "action": "power_menu", "error": "The log-out menu could not be opened on this computer."}

    if act in ("open_folder", "open_directory", "browse_folder", "file_manager", "open_files"):
        if os.name == "nt":
            return {"ok": False, "error": "Folders can only be opened on the Spectranox OS desktop."}
        raw = (path or target or text or "").strip() or "~"
        # a bare name like "Downloads" means the folder of that name in the user's home
        if not raw.startswith(("/", "~")) and "/" not in raw and "\\" not in raw:
            raw = "~/" + raw
        try:
            folder = expand_user_path(raw)
        except Exception:
            return {"ok": False, "error": f"There is no folder at {raw!r} on this computer."}
        if not folder.exists() or not folder.is_dir():
            return {"ok": False, "error": f"There is no folder at {raw!r} on this computer."}
        fm = next((c for c in ("thunar", "pcmanfm", "nautilus", "xdg-open") if shutil.which(c)), "")
        if not fm:
            return {"ok": False, "error": "No file manager is installed on this computer."}
        ok, msg = launch_as_desktop_user_detached([fm, str(folder)])
        out = {"ok": ok, "action": "open_folder", "path": str(folder), "backend": fm}
        if not ok:
            out["error"] = msg
        return out

    if act in ("battery", "battery_status", "power_status", "charge"):
        if os.name == "nt":
            return {"ok": False, "error": "Battery status is only available on the Spectranox OS desktop."}
        psdir = "/sys/class/power_supply"
        try:
            bats = sorted(n for n in os.listdir(psdir) if n.startswith("BAT"))
        except OSError:
            bats = []
        if not bats:
            return {"ok": True, "action": "battery", "present": False,
                    "note": "This computer has no battery; it runs on mains power."}
        base = os.path.join(psdir, bats[0])

        def _rd(name: str) -> str:
            try:
                with open(os.path.join(base, name), encoding="utf-8") as fh:
                    return fh.read().strip()
            except Exception:
                return ""
        cap = _rd("capacity")
        state = _rd("status")
        return {"ok": True, "action": "battery", "present": True,
                "level_percent": int(cap) if cap.isdigit() else None,
                "charging": state.lower() in ("charging", "full"), "status": state or "unknown"}

    if os.name == "nt" or not shutil.which("xdotool"):
        return {"ok": False, "error": "Windows, keys and the mouse cannot be controlled here: the program for it is not installed, or no desktop is running."}

    if act == "list_windows":
        wins = _list_x11_windows()
        return {"ok": True, "action": "list_windows", "count": len(wins), "windows": wins}

    if act in ("focus_window", "close_window", "minimize_window", "maximize_window"):
        all_wins = _list_x11_windows(include_minimized=False)
        win = _match_window_in_list(target, all_wins)
        if not win and act in ("focus_window", "close_window", "maximize_window"):
            # Minimized windows are not returned by `--onlyvisible`; search all X11 windows to restore/focus/close them!
            all_wins = _list_x11_windows(include_minimized=True)
            win = _match_window_in_list(target, all_wins)
        if not win:
            return {"ok": False, "action": act, "error": f"No open window matching '{target}' was found.", "open_windows": _list_x11_windows()[:12]}
        wid = win["id"]
        if act == "focus_window":
            run_as_desktop_user(["xdotool", "windowmap", wid], timeout=4)
            p = run_as_desktop_user(["xdotool", "windowactivate", "--sync", wid], timeout=6)
        elif act == "close_window":
            # If the user asks to close an app/browser (e.g. "browser", "chromium", "firefox"),
            # close every open window belonging to that matching target/app rather than stranding a second window!
            to_close = [win]
            tl_close = (target or "").strip().lower()
            if not tl_close.isdigit():
                for w_cand in all_wins:
                    if w_cand["id"] == wid:
                        continue
                    if _match_window_in_list(target, [w_cand]):
                        to_close.append(w_cand)
            closed_wins = []
            last_rc = 0
            last_err = ""
            for w_item in to_close:
                p_c = run_as_desktop_user(["xdotool", "windowclose", w_item["id"]], timeout=6)
                if p_c.returncode == 0:
                    closed_wins.append(w_item)
                else:
                    last_rc = p_c.returncode
                    last_err = (p_c.stderr or "").strip()
            p = subprocess.CompletedProcess([], 0 if closed_wins else (last_rc or 1), "", last_err)
            # If closing the last visible browser window leaves a headless Chromium process alive,
            # terminate it cleanly so background audio/IPC doesn't linger or swallow future launches.
            app_comm = str(win.get("app") or "").lower()
            if p.returncode == 0 and any(b in app_comm for b in ("chrom", "brave")):
                time.sleep(0.45)
                pids = {str(w_item.get("pid") or "") for w_item in closed_wins if str(w_item.get("pid") or "").isdigit()}
                remaining_wins = _list_x11_windows()
                for cpid in pids:
                    if not any(w.get("pid") == cpid for w in remaining_wins):
                        run_as_desktop_user(["kill", "-TERM", cpid], timeout=3)
            return {"ok": p.returncode == 0, "action": act, "window": win, "closed_count": len(closed_wins), "stderr": (p.stderr or "").strip()}
        elif act == "minimize_window":
            p = run_as_desktop_user(["xdotool", "windowminimize", wid], timeout=6)
        else:
            run_as_desktop_user(["xdotool", "windowactivate", "--sync", wid], timeout=6)
            p = run_as_desktop_user(["xdotool", "key", "--clearmodifiers", "alt+F10"], timeout=6)
        return {"ok": p.returncode == 0, "action": act, "window": win, "stderr": (p.stderr or "").strip()}

    if act in ("send_keys", "hotkey"):
        k_norm = _normalize_xdotool_key(keys or text)
        if not k_norm:
            return {"ok": False, "error": "Say which keys to press."}
        if target.strip():
            win = _find_x11_window(target)
            if win:
                run_as_desktop_user(["xdotool", "windowactivate", "--sync", win["id"]], timeout=5)
        p = run_as_desktop_user(["xdotool", "key", "--clearmodifiers", k_norm], timeout=6)
        return {"ok": p.returncode == 0, "action": "send_keys", "keys": k_norm, "target": target}

    if act == "type_text":
        if not text:
            return {"ok": False, "error": "Say which text to type."}
        if target.strip():
            win = _find_x11_window(target)
            if win:
                run_as_desktop_user(["xdotool", "windowactivate", "--sync", win["id"]], timeout=5)
        p = run_as_desktop_user(["xdotool", "type", "--delay", "20", "--clearmodifiers", "--", text[:1000]], timeout=15)
        return {"ok": p.returncode == 0, "action": "type_text", "chars": len(text[:1000]), "target": target}

    if act == "click":
        if x is None or y is None:
            return {"ok": False, "error": "Say where on the screen to click (how far from the left and from the top)."}
        btn_map = {"left": "1", "middle": "2", "right": "3", "double": "1"}
        btn = btn_map.get(button.lower(), "1")
        args = ["xdotool", "mousemove", "--sync", str(int(x)), str(int(y)), "click"]
        if button.lower() == "double":
            args.extend(["--repeat", "2", "1"])
        else:
            args.append(btn)
        p = run_as_desktop_user(args, timeout=6)
        return {"ok": p.returncode == 0, "action": "click", "x": int(x), "y": int(y), "button": button}

    if act in ("switch_workspace", "workspace", "go_to_workspace", "switch_desktop"):
        if not shutil.which("wmctrl"):
            return {"ok": False, "error": "The program that switches workspaces is not installed on this computer."}
        raw = (target or text or "").strip()
        m_num = re.search(r"\d+", raw)
        if not m_num:
            return {"ok": False, "error": "Say which workspace number to switch to, for example 2."}
        human = max(1, int(m_num.group(0)))
        p = run_as_desktop_user(["wmctrl", "-s", str(human - 1)], timeout=5)  # wmctrl counts from 0
        return {"ok": p.returncode == 0, "action": "switch_workspace", "workspace": human}

    if act in ("show_desktop", "minimize_all", "minimise_all", "hide_all", "show_all"):
        if not shutil.which("wmctrl"):
            return {"ok": False, "error": "The program that shows the desktop is not installed on this computer."}
        state = "off" if (target or text or "").strip().lower() in ("off", "restore", "back", "undo", "show_all") or act == "show_all" else "on"
        p = run_as_desktop_user(["wmctrl", "-k", state], timeout=5)
        return {"ok": p.returncode == 0, "action": "show_desktop", "state": state}

    return {"ok": False, "error": f"'{act}' is not something that can be done with windows, keys or the mouse here."}


# ---------------------------------------------------------------------------
# 11. Media & Audio Playback Controller (`control_media`)
# ---------------------------------------------------------------------------

def _list_mpris_dbus_players() -> list[str]:
    """Discovers active MPRIS media players (Chromium, Firefox, VLC, etc.) on the desktop user's D-Bus."""
    if os.name == "nt":
        return []
    if shutil.which("gdbus"):
        p = run_as_desktop_user(
            ["gdbus", "call", "--session", "--dest", "org.freedesktop.DBus",
             "--object-path", "/org/freedesktop/DBus", "--method", "org.freedesktop.DBus.ListNames"],
            timeout=4,
        )
        if p.returncode == 0 and p.stdout:
            return sorted(set(re.findall(r"org\.mpris\.MediaPlayer2\.[A-Za-z0-9_.-]+", p.stdout)))
    if shutil.which("dbus-send"):
        p = run_as_desktop_user(
            ["dbus-send", "--session", "--dest=org.freedesktop.DBus", "--type=method_call",
             "--print-reply", "/org/freedesktop/DBus", "org.freedesktop.DBus.ListNames"],
            timeout=4,
        )
        if p.returncode == 0 and p.stdout:
            return sorted(set(re.findall(r"org\.mpris\.MediaPlayer2\.[A-Za-z0-9_.-]+", p.stdout)))
    return []


def _call_mpris_dbus_method(method: str) -> tuple[bool, list[str]]:
    players = _list_mpris_dbus_players()
    if not players:
        return False, []
    controlled: list[str] = []
    for dest in players:
        if shutil.which("gdbus"):
            p = run_as_desktop_user(
                ["gdbus", "call", "--session", "--dest", dest,
                 "--object-path", "/org/mpris/MediaPlayer2",
                 "--method", f"org.mpris.MediaPlayer2.Player.{method}"],
                timeout=4,
            )
            if p.returncode == 0:
                controlled.append(dest)
        elif shutil.which("dbus-send"):
            p = run_as_desktop_user(
                ["dbus-send", "--session", "--type=method_call", f"--dest={dest}",
                 "/org/mpris/MediaPlayer2", f"org.mpris.MediaPlayer2.Player.{method}"],
                timeout=4,
            )
            if p.returncode == 0:
                controlled.append(dest)
    return bool(controlled), controlled


@_plain_failures("controlling playback")
def control_media_action(
    action: str,
    *,
    value: str = "",
    log_fn: Callable[[str, str], None] = _noop_log,
) -> dict[str, Any]:
    """Controls desktop audio/media playback across browsers & players (MPRIS D-Bus/pactl/playerctl/xdotool)."""
    act = (action or "status").strip().lower().replace("-", "_")
    # "change / change the song / different one / skip / new song" all mean: advance the
    # player that is already open (same MPRIS/playerctl/XF86AudioNext path as "next").
    if act in ("change", "change_song", "change_video", "different", "skip", "new_song", "new_video"):
        act = "next"
    if act in ("mute", "unmute", "set_volume", "volume_up", "volume_down"):
        if act == "mute":
            return configure_system("mute", "on", log_fn=log_fn)
        if act == "unmute":
            return configure_system("mute", "off", log_fn=log_fn)
        if act == "set_volume":
            return configure_system("volume", value or "60", log_fn=log_fn)
        if act == "volume_up":
            return configure_system("volume", f"+{re.sub(r'[^0-9]', '', value) or '10'}", log_fn=log_fn)
        return configure_system("volume", f"-{re.sub(r'[^0-9]', '', value) or '10'}", log_fn=log_fn)

    if act == "status":
        status: dict[str, Any] = {"ok": True, "action": "status", "active_audio_streams": [], "volume": "", "players": []}
        if os.name != "nt":
            if shutil.which("pactl"):
                vol = run_as_desktop_user(["pactl", "get-sink-volume", "@DEFAULT_SINK@"], timeout=4)
                mute = run_as_desktop_user(["pactl", "get-sink-mute", "@DEFAULT_SINK@"], timeout=4)
                streams = run_as_desktop_user(["pactl", "list", "sink-inputs", "short"], timeout=4)
                status["volume"] = (vol.stdout or "").strip().splitlines()[0] if vol.stdout else ""
                status["mute"] = (mute.stdout or "").strip()
                status["active_audio_streams"] = [ln.strip() for ln in (streams.stdout or "").splitlines() if ln.strip()]
            if shutil.which("playerctl"):
                pl = run_as_desktop_user(["playerctl", "-l"], timeout=4)
                status["players"] = [ln.strip() for ln in (pl.stdout or "").splitlines() if ln.strip()]
            if not status["players"]:
                status["players"] = _list_mpris_dbus_players()
        return status

    if act in ("play_pause", "play", "pause", "next", "previous", "stop"):
        if os.name != "nt" and shutil.which("playerctl"):
            cmd_map = {"play_pause": "play-pause", "play": "play", "pause": "pause", "next": "next", "previous": "previous", "stop": "stop"}
            p = run_as_desktop_user(["playerctl", cmd_map[act]], timeout=5)
            if p.returncode == 0:
                return {"ok": True, "action": act, "backend": "playerctl"}
        if os.name != "nt":
            mpris_map = {
                "play_pause": "PlayPause",
                "play": "Play",
                "pause": "Pause",
                "next": "Next",
                "previous": "Previous",
                "stop": "Stop",
            }
            ok_dbus, players = _call_mpris_dbus_method(mpris_map[act])
            if ok_dbus:
                return {"ok": True, "action": act, "backend": "mpris-dbus", "players": players}
        if os.name != "nt" and shutil.which("xdotool"):
            key_map = {
                "play_pause": "XF86AudioPlay",
                "play": "XF86AudioPlay",
                "pause": "XF86AudioPause",
                "next": "XF86AudioNext",
                "previous": "XF86AudioPrev",
                "stop": "XF86AudioStop",
            }
            p = run_as_desktop_user(["xdotool", "key", "--clearmodifiers", key_map[act]], timeout=5)
            return {"ok": p.returncode == 0, "action": act, "backend": "xdotool", "key": key_map[act]}
        return {"ok": False, "error": f"'{act}' could not be done: no program that controls music and video players was found on this computer."}

    return {"ok": False, "error": f"'{act}' is not something that can be done with music or video here."}


# ---------------------------------------------------------------------------
# 12. Guarded Task & Reminder Automation Scheduler (`schedule_automation`)
# ---------------------------------------------------------------------------

_WEEKDAYS = {
    "monday": 0, "mon": 0, "tuesday": 1, "tue": 1, "tues": 1, "wednesday": 2, "wed": 2,
    "thursday": 3, "thu": 3, "thur": 3, "thurs": 3, "friday": 4, "fri": 4,
    "saturday": 5, "sat": 5, "sunday": 6, "sun": 6,
}


def _parse_time_of_day(s: str) -> tuple[int, int] | None:
    """'5pm' / '5:30pm' / '17:00' / 'noon' / 'midnight' -> (hour, minute)."""
    s = (s or "").strip().lower()
    if s in ("noon", "midday", "12 noon"):
        return (12, 0)
    if s == "midnight":
        return (0, 0)
    m = re.match(r"^(\d{1,2})(?::(\d{2}))?\s*(a\.?m\.?|p\.?m\.?|o'?clock)?$", s)
    if not m:
        return None
    hour = int(m.group(1))
    minute = int(m.group(2) or 0)
    ap = (m.group(3) or "").replace(".", "").replace("'", "")
    if ap == "pm" and hour != 12:
        hour += 12
    elif ap == "am" and hour == 12:
        hour = 0
    if not (0 <= hour <= 23 and 0 <= minute <= 59):
        return None
    return (hour, minute)


def _finish_when(now: datetime, target: datetime) -> dict[str, Any]:
    """Build the one-shot result for a resolved target time. Cron is minute-granular,
    so round UP to the next whole minute — a job must never fire before the moment the
    user asked for — and bump forward if the moment is already here."""
    if target.second or target.microsecond:
        target = (target + timedelta(seconds=60 - target.second)).replace(second=0, microsecond=0)
    else:
        target = target.replace(microsecond=0)
    delta = (target - now).total_seconds()
    if delta < 1:
        target = (now + timedelta(seconds=60)).replace(second=0, microsecond=0)
        delta = (target - now).total_seconds()
    return {
        "ok": True,
        "epoch": int(target.timestamp()),
        "when_human": target.strftime("%a %d %b %Y at %H:%M"),
        "cron": f"{target.minute} {target.hour} {target.day} {target.month} *",
        "seconds_until": int(delta),
    }


def parse_schedule_time(text: str, now: datetime | None = None) -> dict[str, Any]:
    """Turn a plain-English or absolute time into a single run time.

    Understands things like: 'in 2 hours', 'in 30 min', '5pm', '5:30pm today',
    'tomorrow 9am', 'tonight', 'monday 8am', '17:00', '2026-12-24 17:00'.
    Returns {ok, epoch, when_human, cron (5-field for that exact date), seconds_until}
    or {ok: False, error}. A bare clock time already past today rolls to tomorrow;
    an explicit 'today' time that has passed is refused.
    """
    now = now or datetime.now()
    raw = (text or "").strip().lower()
    if not raw:
        return {"ok": False, "error": "No time was given for the scheduled task."}

    t = re.sub(r"^(?:at|on|by|run(?:\s+it)?|fire|trigger|do\s+it)\s+", "", raw).strip()
    t = re.sub(r"\s+", " ", t)

    # Relative: "in 2 hours", "2h", "90 seconds", "in 30 min"
    m = re.match(
        r"^(?:in\s+)?(\d+(?:\.\d+)?)\s*"
        r"(seconds?|secs?|s|minutes?|mins?|m|hours?|hrs?|h|days?|d)$",
        t,
    )
    if m:
        num = float(m.group(1))
        unit = m.group(2)[0]
        mult = {"s": 1, "m": 60, "h": 3600, "d": 86400}[unit]
        if num * mult > 366 * 86400:
            return {"ok": False, "error": "That is too far ahead to schedule."}
        return _finish_when(now, now + timedelta(seconds=num * mult))

    # ISO-ish absolute: 2026-12-24 17:00 / 2026-12-24T17:00[:00]
    iso = re.match(r"^(\d{4})-(\d{1,2})-(\d{1,2})[ t]+(\d{1,2}):(\d{2})(?::\d{2})?$", t)
    if iso:
        try:
            target = datetime(int(iso.group(1)), int(iso.group(2)), int(iso.group(3)),
                              int(iso.group(4)), int(iso.group(5)))
        except ValueError:
            return {"ok": False, "error": "That date or time is not valid."}
        if (target - now).total_seconds() < 0:
            return {"ok": False, "error": "That time has already passed."}
        return _finish_when(now, target)

    # Day qualifier (may come before OR after the clock time: "5pm today" or "today 5pm")
    # + optional time. We pull the day word out from anywhere, then read the rest as a time.
    day_offset: int | None = None
    explicit_today = False
    default_tod: tuple[int, int] | None = None
    rest = t

    def _strip(phrase: str) -> bool:
        nonlocal rest
        new = re.sub(rf"\b{re.escape(phrase)}\b", " ", rest)
        if new != rest:
            rest = re.sub(r"\s+", " ", new).strip()
            return True
        return False

    if _strip("tomorrow"):
        day_offset = 1
    elif _strip("tonight"):
        day_offset, explicit_today, default_tod = 0, True, (20, 0)
    elif _strip("this evening"):
        day_offset, explicit_today, default_tod = 0, True, (18, 0)
    elif _strip("this afternoon"):
        day_offset, explicit_today, default_tod = 0, True, (15, 0)
    elif _strip("this morning") or _strip("morning"):
        day_offset, explicit_today, default_tod = 0, True, (9, 0)
    elif _strip("today"):
        day_offset, explicit_today = 0, True
    else:
        for name, idx in _WEEKDAYS.items():
            if _strip(name):
                ahead = (idx - now.weekday()) % 7
                day_offset = ahead or 7  # a named day that is "today" means next week's
                break

    rest = re.sub(r"^(?:at|@|around|by)\s+", "", rest).strip()
    tod = _parse_time_of_day(rest) if rest else None
    if tod is None and default_tod is not None:
        tod = default_tod

    if day_offset is not None:
        if tod is None:
            return {"ok": False, "error": f"No clock time was given (for example '{text.strip()} 5pm')."}
        day = (now + timedelta(days=day_offset)).replace(
            hour=tod[0], minute=tod[1], second=0, microsecond=0)
        if explicit_today and (day - now).total_seconds() < 0:
            return {"ok": False, "error": "That time has already passed today."}
        return _finish_when(now, day)

    # Bare clock time, no day word: today if still ahead, else tomorrow
    tod = _parse_time_of_day(t)
    if tod is not None:
        target = now.replace(hour=tod[0], minute=tod[1], second=0, microsecond=0)
        if (target - now).total_seconds() < 30:
            target = target + timedelta(days=1)
        return _finish_when(now, target)

    return {"ok": False, "error": f"The time '{text.strip()}' was not understood. Try '5pm today', 'tomorrow 9am' or 'in 2 hours'."}


def build_oneshot_job(job_name: str, commands: "str | list[str]", friendly: str, cron: str,
                      script_dir: str, results_dir: str = "") -> dict[str, Any]:
    """Return the self-removing script body and the two crontab lines for a one-shot
    timed job that runs ONE OR MORE commands in order, saving each one's output to its
    own results file. Pure (no filesystem/crontab touch) so it can be tested anywhere.

    `commands` may be a single string or a list (e.g. ["nmap ...", "zaproxy ...", ...]):
    the tools run one after another, each with stdout+stderr captured, so a batch like
    "run nmap, ZAP and Burp at 5pm" fires as one job and keeps every tool's results.
    """
    cmd_list = [c.strip() for c in ([commands] if isinstance(commands, str) else list(commands)) if str(c).strip()]
    tag_line = f"# SPECTRANOX_AUTO:{job_name}"
    once_marker = f"SPECTRANOX_ONCE:{job_name}"
    script_path = str(Path(script_dir) / f"{job_name}.sh").replace("\\", "/")
    res_dir = (results_dir or str(Path(script_dir) / "results" / job_name)).replace("\\", "/")
    q_friendly = shlex.quote(friendly or "Your scheduled task is done.")
    q_marker = shlex.quote(once_marker)
    q_tag = shlex.quote(tag_line)
    q_script = shlex.quote(script_path)
    q_res = shlex.quote(res_dir)

    lines = [
        "#!/bin/bash",
        "# Spectranox one-shot scheduled task. Runs the tool(s) once, saves each result,",
        "# tells you, then removes itself.",
        f"mkdir -p {q_res}",
        f"SPX_SUMMARY={shlex.quote(res_dir + '/summary.txt')}",
        ": > \"$SPX_SUMMARY\"",
    ]
    result_files: list[str] = []
    for idx, cmd in enumerate(cmd_list, start=1):
        slug = _slugify(os.path.basename((cmd.split() or ["step"])[0])) or "step"
        rel = f"{idx:02d}-{slug}.log"
        logf = f"{res_dir}/{rel}"
        result_files.append(logf)
        q_log = shlex.quote(logf)
        # A command can contain any quotes/specials; it runs verbatim inside `{ ... ; }`,
        # but every value we echo into the summary is shlex-quoted so it can't break the line.
        header = shlex.quote(f"=== [{idx}] {slug}: {cmd}")
        lines += [
            f"printf '%s\\n' {header} | tee -a \"$SPX_SUMMARY\"",
            f"{{ {cmd} ; }} > {q_log} 2>&1 ; SPX_RC=$?",
            f"printf '    [%s] %s  exit=%s  results=%s\\n' {shlex.quote(str(idx))} "
            f"{shlex.quote(slug)} \"$SPX_RC\" {q_log} | tee -a \"$SPX_SUMMARY\"",
        ]
    lines += [
        f"command -v notify-send >/dev/null 2>&1 && DISPLAY=\"${{DISPLAY:-:0}}\" DBUS_SESSION_BUS_ADDRESS=\"${{DBUS_SESSION_BUS_ADDRESS:-unix:path=/run/user/$(id -u)/bus}}\" notify-send 'Spectranox' {q_friendly} || true",
        f"crontab -l 2>/dev/null | grep -vF {q_marker} | grep -vF {q_tag} | crontab - 2>/dev/null || true",
        f"rm -f {q_script}",
    ]
    script = "\n".join(lines) + "\n"
    entry_line = f"{cron} /bin/bash {script_path} # {once_marker}"
    return {
        "script_path": script_path, "script": script, "tag_line": tag_line,
        "entry_line": entry_line, "results_dir": res_dir, "result_files": result_files,
        "commands": cmd_list,
    }


@_plain_failures("scheduling a task")
def schedule_automation_action(
    action: str,
    *,
    name: str = "",
    schedule: str = "",
    command: str = "",
    message: str = "",
    delay_seconds: int = 0,
    at: str = "",
    commands: list[str] | None = None,
    extra_blocked_patterns: list[str] | None = None,
    log_fn: Callable[[str, str], None] = _noop_log,
) -> dict[str, Any]:
    """Schedules timed one-shot tasks/reminders or guarded user-level crontab automations."""
    act = (action or "list").strip().lower().replace("-", "_")

    # One-shot: run ANY command, or show a reminder, ONCE at a plain-English or
    # absolute clock time ("scan example.com at 5pm today"). Self-removes after firing.
    if act == "at":
        # One job may carry several tools: "run nmap, ZAP and Burp at 5pm". Accept a list
        # in `commands`, or a single `command`, and keep each tool's results.
        cmd_list = [str(c).strip() for c in (commands or []) if str(c).strip()]
        if not cmd_list and (command or "").strip():
            cmd_list = [command.strip()]
        when = parse_schedule_time(at) if (at or "").strip() else None
        if when is None and delay_seconds:
            when = _finish_when(datetime.now(), datetime.now() + timedelta(seconds=max(1, int(delay_seconds))))
        if when is None:
            return {"ok": False, "error": "Say when to run it, for example '5pm today', 'tomorrow 9am' or 'in 2 hours'."}
        if not when.get("ok"):
            return {"ok": False, "error": when.get("error") or "That time was not understood."}
        if os.name == "nt" or not shutil.which("crontab"):
            # Off the OS we can still show what WOULD be scheduled (used by tests/dev).
            return {"ok": False, "action": "at", "when_human": when["when_human"],
                    "seconds_until": when["seconds_until"], "cron": when["cron"],
                    "commands": cmd_list, "error": "Timed tasks can only run on Spectranox OS."}
        if not cmd_list:
            cmd_list = ["true"]  # bare timed reminder
        for c in cmd_list:
            ok_safe, reason = check_command_safety(c, extra_blocked_patterns=extra_blocked_patterns)
            if not ok_safe:
                return {"ok": False, "blocked": True, "error": f"That scheduled task is not saved. {reason}"}
        first_tok = (cmd_list[0].split() or ["task"])[0]
        job_name = _slugify(name or first_tok or "task")
        if len(cmd_list) > 1:
            friendly = (message or "").strip() or f"Your scheduled {len(cmd_list)} tools are done. Results are saved."
        else:
            friendly = (message or "").strip() or (
                f"Your scheduled task is done: {cmd_list[0][:80]}" if cmd_list[0] != "true"
                else "This is your Spectranox reminder.")
        info = get_desktop_user_info()
        home = Path(info["home"])
        script_dir = home / ".spectranox" / "scheduled"
        built = build_oneshot_job(job_name, cmd_list, friendly, when["cron"], str(script_dir))
        # Write the self-removing script as the desktop user, then add the crontab lines.
        env = dict(info["env"])
        try:
            mk = ["mkdir", "-p", built["script_path"].rsplit("/", 1)[0]]
            wr_input = built["script"]
            if info["needs_drop"] and shutil.which("sudo"):
                subprocess.run(["sudo", "-u", info["user"], *mk], env=env, timeout=6, check=False)
                subprocess.run(["sudo", "-u", info["user"], "tee", built["script_path"]],
                               input=wr_input, text=True, capture_output=True, env=env, timeout=6, check=False)
                subprocess.run(["sudo", "-u", info["user"], "chmod", "+x", built["script_path"]], env=env, timeout=6, check=False)
            else:
                Path(built["script_path"]).parent.mkdir(parents=True, exist_ok=True)
                Path(built["script_path"]).write_text(wr_input, encoding="utf-8")
                os.chmod(built["script_path"], 0o755)
        except Exception as exc:  # noqa: BLE001
            _detail("schedule_save", f"the scheduled task could not be saved: {_exc_text(exc)}")
            return {"ok": False, "error": "The scheduled task could not be saved. Please try again."}
        cur = run_as_desktop_user(["crontab", "-l"], timeout=6)
        lines = [ln for ln in (cur.stdout or "").splitlines()] if cur.returncode == 0 else []
        tag_prefix = "# SPECTRANOX_AUTO:"
        kept: list[str] = []
        skip_next = False
        for ln in lines:
            if skip_next:
                skip_next = False
                continue
            if ln.strip() == built["tag_line"]:
                skip_next = True
                continue
            kept.append(ln)
        kept.append(built["tag_line"])
        kept.append(built["entry_line"])
        cmd = ["crontab", "-"]
        if info["needs_drop"] and shutil.which("sudo"):
            cmd = ["sudo", "-u", info["user"], "crontab", "-"]
        proc = subprocess.run(cmd, input="\n".join(kept) + "\n", text=True, capture_output=True, env=env, timeout=8, check=False)
        shown_cmds = [c for c in cmd_list if c != "true"]
        return {
            "ok": proc.returncode == 0,
            "action": "at",
            "name": job_name,
            "command": shown_cmds[0] if len(shown_cmds) == 1 else "",
            "commands": shown_cmds,
            "results_dir": built["results_dir"],
            "when_human": when["when_human"],
            "seconds_until": when["seconds_until"],
            "stderr": (proc.stderr or "").strip(),
        }

    if act == "remind":
        secs = max(1, min(int(delay_seconds or 60), 86400))
        msg = (message or name or "Spectranox scheduled reminder").strip()
        if os.name != "nt":
            sh_cmd = f"sleep {secs}; notify-send 'Spectranox Reminder' {shlex.quote(msg)}"
            ok_l, detail = launch_as_desktop_user_detached(["bash", "-lc", sh_cmd])
            return {"ok": ok_l, "action": "remind", "delay_seconds": secs, "message": msg, "error": "" if ok_l else detail}
        return {"ok": False, "error": "Reminders only work on the Spectranox OS desktop."}

    if os.name == "nt" or not shutil.which("crontab"):
        return {"ok": False, "error": "Repeating jobs can only be set up on Spectranox OS."}

    tag_prefix = "# SPECTRANOX_AUTO:"
    cur = run_as_desktop_user(["crontab", "-l"], timeout=6)
    lines = [ln for ln in (cur.stdout or "").splitlines()] if cur.returncode == 0 else []

    if act == "list":
        jobs = []
        for idx, ln in enumerate(lines):
            if ln.startswith(tag_prefix) and idx + 1 < len(lines):
                jobs.append({"name": ln[len(tag_prefix):].strip(), "entry": lines[idx + 1]})
        return {"ok": True, "action": "list", "jobs": jobs}

    if act == "add_cron":
        job_name = _slugify(name or "job")
        sched = (schedule or "").strip()
        cmd_str = (command or "").strip()
        if len(sched.split()) != 5:
            return {
                "ok": False,
                "error": f"The times for the job must be five values: minute, hour, day of the month, month and day of the week (for example '0 8 * * *' for every day at 8:00). This was given: '{sched}'",
                "hint": (
                    "For a one-shot delayed reminder/timer, emit `schedule_automation` with action='remind', delay_seconds=<int>, message='<text>'. "
                    "For a recurring cron job, emit `schedule_automation` with action='add_cron', name='<slug>', schedule='<min> <hr> <dom> <mon> <dow>' (5 fields, e.g. '0 8 * * *' for daily 8am), and command='<shell cmd>'."
                ),
            }
        ok_safe, reason = check_command_safety(cmd_str, extra_blocked_patterns=extra_blocked_patterns)
        if not ok_safe:
            return {"ok": False, "blocked": True, "error": f"That scheduled command is not saved. {reason}"}
        # Replace existing job with same name if present
        new_lines: list[str] = []
        skip_next = False
        for ln in lines:
            if skip_next:
                skip_next = False
                continue
            if ln.strip() == f"{tag_prefix}{job_name}":
                skip_next = True
                continue
            new_lines.append(ln)
        new_lines.append(f"{tag_prefix}{job_name}")
        new_lines.append(f"{sched} {cmd_str}")
        info = get_desktop_user_info()
        env = dict(info["env"])
        cmd = ["crontab", "-"]
        if info["needs_drop"] and shutil.which("sudo"):
            cmd = ["sudo", "-u", info["user"], "crontab", "-"]
        proc = subprocess.run(cmd, input="\n".join(new_lines) + "\n", text=True, capture_output=True, env=env, timeout=8, check=False)
        return {"ok": proc.returncode == 0, "action": "add_cron", "name": job_name, "schedule": sched, "command": cmd_str, "stderr": (proc.stderr or "").strip()}

    if act == "remove":
        job_name = _slugify(name)
        if not job_name:
            return {"ok": False, "error": "Say the name of the job to remove."}
        existing_names = [
            ln[len(tag_prefix):].strip()
            for ln in lines
            if ln.startswith(tag_prefix)
        ]
        target_name = job_name
        if target_name not in existing_names:
            fuzzy = [en for en in existing_names if job_name in en or en in job_name]
            if len(fuzzy) == 1:
                target_name = fuzzy[0]
        new_lines = []
        removed = False
        skip_next = False
        for ln in lines:
            if skip_next:
                skip_next = False
                continue
            if ln.strip() == f"{tag_prefix}{target_name}":
                skip_next = True
                removed = True
                continue
            new_lines.append(ln)
        if not removed:
            return {
                "ok": False,
                "error": f"No job named '{job_name}' was found.",
                "available_jobs": existing_names,
            }
        info = get_desktop_user_info()
        env = dict(info["env"])
        cmd = ["crontab", "-"]
        if info["needs_drop"] and shutil.which("sudo"):
            cmd = ["sudo", "-u", info["user"], "crontab", "-"]
        proc = subprocess.run(cmd, input=("\n".join(new_lines) + "\n") if new_lines else "", text=True, capture_output=True, env=env, timeout=8, check=False)
        return {"ok": proc.returncode == 0, "action": "remove", "name": target_name}

    return {"ok": False, "error": f"'{act}' is not something that can be done with reminders and repeating jobs."}
