#!/usr/bin/env python3
"""
Spectranox OS — signed remote (OTA) component updates
=====================================================

Lets the vendor push updates to a running or installed Spectranox OS without a
new ISO: the OS checks a channel URL, downloads a bundle, **verifies it against
the same vendor Ed25519 key that signs the image**, and installs it. A bundle
that is not signed by the vendor, or was changed after signing, is refused.

What it updates: the Spectranox layer — the CLI, guard and AI tooling under
`/usr/local`, `/etc/spectranox`, `/opt/spectranox-*`. It does not replace the
kernel or the base system; those still ship as a new ISO. On a live system the
update lasts until shutdown (the system is rebuilt from the ISO at every boot);
on an installed system it stays.

Channel layout at `<update_url>/<channel>/`:
    latest.json   {"version":"1.1.0","bundle":"spectranox-1.1.0.tar.zst",
                   "sha256":"...","sig":"spectranox-1.1.0.sha256.sig"}
    <bundle>      tar.zst holding a VERSION file and the files to install,
                  laid out from the filesystem root (usr/..., etc/..., opt/...)
    <sig>         Ed25519 signature over the ASCII sha256 hex of the bundle

`latest.json` is not signed, so nothing in it is trusted: the version that is
compared and recorded is the VERSION file *inside* the signed bundle, and a
bundle that is not newer than the installed version is refused (no rollback).

A second source is the control plane (`spectranox_control`, loaded lazily): a
release record from its verified, signed state names the bundle, its sha256,
the embedded signature (base64) and download links. The record is validated
again here, the bundle is streamed from the mirrors until one matches the
signed sha256, and from unpacking onward the same code path installs it.
Without the control plane module the updater works exactly as before.

Every answer of check() and apply() carries a "code" for programs and a "reason"
that is one fixed plain sentence (REASONS below), safe to show as it is. What
really went wrong (an exception, a path, an address, a server reply) is never put
into an answer: it goes to the root-only detail log (guard.detail_log) and nowhere
else. The rule and the codes are written down in docs/ERROR-MESSAGES.md.

Standard library only; signature checks reuse the guard (openssl CLI).
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import importlib.util
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit
from typing import Any

try:
    import ssl
except ImportError:                              # a Python built without it
    ssl = None  # type: ignore[assignment]

for _cand in ("/usr/local/lib/spectranox/spectranox_guard.py",
              str(Path(__file__).resolve().parent / "spectranox_guard.py"),
              "/workspace/llm/spectranox_guard.py"):
    if os.path.isfile(_cand):
        _spec = importlib.util.spec_from_file_location("spectranox_guard", _cand)
        guard = importlib.util.module_from_spec(_spec)
        _spec.loader.exec_module(guard)  # type: ignore[union-attr]
        break
else:  # pragma: no cover
    raise SystemExit("A part of Spectranox is missing on this computer. "
                     "Update or reinstall Spectranox Security OS.")

BACKUP_DIR = guard.VAR_DIR.parent / "update-backup"
INSTALL_ROOT = Path(os.environ.get("SPECTRANOX_UPDATE_ROOT", "/"))

# An update may only write below these top-level directories.
ALLOWED_TOP = {"usr", "etc", "opt"}
MAX_BUNDLE_BYTES = 512 * 1024 * 1024
MAX_UNPACKED_BYTES = 2 * 1024 * 1024 * 1024
MAX_MEMBERS = 50000
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,200}$")
# At most nine digits in each part: a version number is never longer, and a text of thousands
# of digits (a faulty or hostile server) must be refused here, before anything turns it into
# a number.
_VERSION_RE = re.compile(r"^[0-9]{1,9}(\.[0-9]{1,9}){0,3}$")


class BundleError(Exception):
    """The bundle is unsafe or malformed and must not be installed."""


class TooLarge(Exception):
    """A reply or a download is larger than allowed. Its own class: not a network fault."""


# ---------------------------------------------------------------------------
# What an answer says: a code for programs, one fixed sentence for people
# ---------------------------------------------------------------------------
# "reason" is always one of these sentences, unchanged, so it can be shown as it is.
# Programs compare "code", never the sentence. Nothing else about a fault leaves this
# module: the detail is written to the root-only detail log by _detail().
REASONS: dict[str, str] = {
    # what a check found
    "up_to_date": "Spectranox Security OS is up to date.",
    "available": "A new version of Spectranox Security OS is ready to install.",
    # a check that could not be done
    "offline": "Could not check for updates. Check the internet connection and try again.",
    "server_problem": ("The update service is not ready right now. Nothing is wrong with your computer. "
                       "Try again later."),
    "not_set_up": "Updates are not set up on this computer.",
    "setup_problem": "Updates are not set up correctly on this computer. Contact support.",
    # an update that was not started
    "auto_off": ("Automatic updates are switched off, so nothing was installed. "
                 "To install an update now, run 'sudo spectranox-update apply --force' in a terminal."),
    "license_revoked": ("Updates are paused because the license on this computer is no longer valid. "
                        "Open Settings > License to see why."),
    "license_place": ("Updates are paused because this computer has no place in your license. "
                      "Open Settings > License to see what to do."),
    "license_expired": ("Updates are paused because the license on this computer has run out. "
                        "Open Settings > License to see what to do."),
    "license_stale": ("Updates are paused because this computer has been offline for too long. "
                      "Connect to the internet and try again."),
    "needs_root": "Run this command with sudo.",
    # an update that was started and not installed
    "download_offline": "The update could not be downloaded. Check the internet connection and try again.",
    "download_problem": ("The update could not be downloaded because the update service is not ready right now. "
                         "Nothing is wrong with your computer. Try again later."),
    "not_confirmed": ("The update was not installed because it could not be confirmed as a real "
                      "Spectranox update. Nothing was changed."),
    "faulty_update": ("The update was not installed because the update file is faulty. Nothing was changed. "
                      "Try again later."),
    "install": ("The update could not be installed, so nothing was changed. Free some disk space or restart "
                "the computer, then try again."),
    "restore": ("The update could not be installed, and some files could not be put back as they were. "
                "Restart the computer, then check for updates again."),
    # an update that was installed
    "updated": "Spectranox Security OS was updated.",
    "updated_unconfirmed": ("Spectranox Security OS was updated, but the system files could not be confirmed as original "
                            "afterwards. Restart the computer. If Settings > About still shows a problem, "
                            "contact support."),
}


def _answer(out: dict[str, Any], code: str) -> dict[str, Any]:
    """Put the code and its fixed sentence into an answer."""
    out["code"] = code
    out["reason"] = REASONS[code]
    return out


def _detail(code: str, text: str) -> None:
    """The detail of a fault: into the root-only detail log, and nowhere else."""
    try:
        guard.detail_log("update", code, text)
    except Exception:                            # a guard file without the log: the detail is dropped
        pass


def _exc_text(exc: BaseException) -> str:
    return f"{type(exc).__name__}: {exc}"


def _is_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


def _needs_root(exc: BaseException) -> bool:
    """A write that failed only because this program does not run as root."""
    return isinstance(exc, PermissionError) and not _is_root()


def _can_write_below(path: Path) -> bool:
    """Could *path* be made and written to? Looks only; nothing is created."""
    for cand in (path, *path.parents):
        if cand.exists():
            return cand.is_dir() and os.access(cand, os.W_OK | os.X_OK)
    return False


def installed_version() -> str:
    """The installed OS version. A version file that cannot be read as text (damaged, not
    UTF-8) must not stop the updater: the version of the settings is used then."""
    try:
        return guard.os_version()
    except (OSError, ValueError) as exc:         # UnicodeDecodeError is a ValueError
        _detail("version_unreadable", f"the version file {guard.OS_VERSION_PATH}: {_exc_text(exc)}")
        try:
            fallback = str(guard.DEFAULT_CONFIG.get("version") or "")
        except Exception:
            fallback = ""
        return fallback if _VERSION_RE.fullmatch(fallback) else "1.0.0"


def _ver_tuple(v: str) -> tuple:
    return tuple(int(p) for p in str(v).strip().split("."))


def is_newer(candidate: str, current: str) -> bool:
    """Strictly newer, comparing dotted numbers. Anything unparsable is not newer."""
    if not _VERSION_RE.match(str(candidate).strip()):
        return False
    cur = str(current).strip()
    if not _VERSION_RE.match(cur):
        cur = "0"
    try:
        a, b = _ver_tuple(candidate), _ver_tuple(cur)
    except ValueError:                           # a number Python refuses to read: not newer
        return False
    width = max(len(a), len(b))
    return a + (0,) * (width - len(a)) > b + (0,) * (width - len(b))


def _http_get(url: str, timeout: int, limit: int, seen: dict[str, Any] | None = None) -> bytes:
    """GET *url*, at most *limit* bytes. *seen*, when given, is told the status and the content
    type of the reply (for the detail log)."""
    req = urllib.request.Request(url, method="GET", headers={"User-Agent": "spectranox-update"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (configured URL)
            if seen is not None:
                seen["status"] = getattr(resp, "status", None)
                seen["type"] = resp.headers.get("Content-Type", "")
            data = resp.read(limit + 1)
    except urllib.error.HTTPError as exc:
        exc.close()                             # same error, without leaving its connection open
        raise
    if len(data) > limit:
        raise TooLarge(f"the reply is larger than the {limit} bytes allowed")
    return data


# Nothing answered, or the connection failed (a mirror that drops the connection early raises
# http.client.IncompleteRead). ValueError is NOT in this list: a malformed address or setting is
# a fault of the set-up, and a reply that cannot be read is a fault of the server; neither is
# "no network".
_NET_ERRORS = (urllib.error.URLError, OSError, TimeoutError, http.client.HTTPException)
# Everything a request can fail with: those, and a reply over the size limit.
_REQUEST_ERRORS = _NET_ERRORS + (TooLarge,)


def _why(exc: BaseException) -> tuple[bool, str]:
    """(answered, cause) of a failed request.

    answered is True when a server did answer, only not with what was asked for: an HTTP error
    of any status, or a reply over the size limit. That is a fault on the vendor's side, not
    "no network". False means nothing answered: no internet, the name was not found, the
    connection was refused, dropped or not made securely, or no answer came in time.
    cause is one short word for the detail log and the report to the vendor; it is never shown."""
    if isinstance(exc, urllib.error.HTTPError):
        return True, "http_error"
    if isinstance(exc, TooLarge):
        return True, "too_large"
    inner: Any = exc
    if isinstance(exc, urllib.error.URLError) and isinstance(exc.reason, BaseException):
        inner = exc.reason
    if ssl is not None and isinstance(inner, ssl.SSLError):
        return False, "secure_connection"
    if isinstance(inner, socket.gaierror):
        return False, "name_lookup"
    if isinstance(inner, TimeoutError):
        return False, "no_answer_in_time"
    if isinstance(inner, ConnectionRefusedError):
        return False, "refused"
    if isinstance(inner, (ConnectionError, http.client.HTTPException)):
        return False, "dropped"
    return False, "no_connection"


_TIMEOUT_NOTED = False


def _timeout(cfg: dict[str, Any]) -> int:
    """The time limit of one request, in seconds. A setting that is not a usable number is not a
    network fault: the standard 6 seconds are used, and the odd value is noted for root once."""
    global _TIMEOUT_NOTED
    raw = cfg.get("network_timeout_sec", 6)
    try:
        value = int(raw)
    except (TypeError, ValueError, OverflowError):
        value = 0
    if 1 <= value <= 600:
        return value
    if not _TIMEOUT_NOTED:
        _TIMEOUT_NOTED = True
        _detail("setting", f"network_timeout_sec is {raw!r}, not a number from 1 to 600: 6 is used")
    return 6


def _address_ok(url: str) -> bool:
    """An update address is http or https, with a host and nothing odd in it. A user name or
    a password inside the address is not usable: the request would fail as if there were no
    internet, although the fault is the address."""
    if not url or len(url) > 2048 or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in url):
        return False
    try:
        parts = urlsplit(url)
        _ = parts.port                         # raises ValueError on a malformed port
        if parts.username is not None or parts.password is not None:
            return False
    except ValueError:
        return False
    return parts.scheme in ("http", "https") and bool(parts.hostname)

# ---------------------------------------------------------------------------
# Release records from the control plane
# ---------------------------------------------------------------------------

_CONTROL_CANDIDATES = ("/usr/local/lib/spectranox/spectranox_control.py",
                       str(Path(__file__).resolve().parent / "spectranox_control.py"),
                       "/workspace/llm/spectranox_control.py")
_SHA256_RE = re.compile(r"[0-9a-f]{64}")
_MAX_URLS = 16
_MAX_NOTES = 2000
# http is accepted only towards these (loopback and RFC 1918); everything else must be https.
_PRIVATE_NETS = tuple(ipaddress.ip_network(n) for n in
                      ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


def _control_module():
    """The control-plane hub, loaded by path on first use. None when it is absent or broken,
    so the updater then behaves exactly as it did before the control plane existed."""
    mod = sys.modules.get("spectranox_control")
    if mod is not None:
        return mod
    for cand in _CONTROL_CANDIDATES:
        if not os.path.isfile(cand):
            continue
        try:
            spec = importlib.util.spec_from_file_location("spectranox_control", cand)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)  # type: ignore[union-attr]
            sys.modules["spectranox_control"] = mod
            return mod
        except (Exception, SystemExit):
            sys.modules.pop("spectranox_control", None)
            return None
    return None


def _private_host(host: str) -> bool:
    host = (host or "").lower().rstrip(".")
    if host == "localhost":
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    if ip.version == 6:
        return ip == ipaddress.ip_address("::1")
    return any(ip in net for net in _PRIVATE_NETS)


def _url_allowed(url: Any) -> bool:
    """https anywhere; plain http only to a loopback or private (RFC 1918) host."""
    if not isinstance(url, str) or not url or len(url) > 2048:
        return False
    if any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in url):
        return False
    try:
        parts = urlsplit(url)
        host = parts.hostname
        _ = parts.port                         # raises ValueError on a malformed port
        if parts.username is not None or parts.password is not None:
            return False                       # as _address_ok: never a name or password in it
    except ValueError:
        return False
    if not host:
        return False
    if parts.scheme == "https":
        return True
    return parts.scheme == "http" and _private_host(host)


def _machine() -> str:
    try:
        return str(guard.machine_id())
    except Exception:
        return ""


def in_rollout(version: str, percent: int, machine: str | None = None) -> bool:
    """The contract's bucket rule: a stable per-machine, per-version bucket 0..99."""
    machine = _machine() if machine is None else machine
    bucket = int(hashlib.sha256((machine + ":" + version).encode()).hexdigest()[:8], 16) % 100
    return bucket < percent


def _device_channel(hub: Any, state: dict, cfg: dict[str, Any]) -> str:
    """The channel this device follows: the hub's entitlement (a license may pin one),
    else the configured update_channel."""
    try:
        ch = hub.entitlements(state).get("update_channel")
    except Exception:
        ch = None
    if not (isinstance(ch, str) and _NAME_RE.fullmatch(ch)):
        ch = str(cfg.get("update_channel", "stable"))
    return ch


def _valid_release(rec: dict, channel: str) -> dict[str, Any] | None:
    """Validate a release record again, field by field. None when anything is off."""
    version, bundle = rec.get("version"), rec.get("bundle")
    sha, sig, urls = rec.get("sha256"), rec.get("sig"), rec.get("urls")
    if not (isinstance(version, str) and _VERSION_RE.fullmatch(version)):
        return None
    if not (isinstance(bundle, str) and _NAME_RE.fullmatch(bundle)):
        return None
    if not (isinstance(sha, str) and _SHA256_RE.fullmatch(sha.lower())):
        return None
    if not isinstance(sig, str):
        return None
    try:
        if len(base64.b64decode(sig, validate=True)) != 64:
            return None
    except ValueError:                           # binascii.Error is a ValueError
        return None
    if not (isinstance(urls, list) and 0 < len(urls) <= _MAX_URLS and all(_url_allowed(x) for x in urls)):
        return None
    rollout = rec.get("rollout")
    percent: Any = 100
    if rollout is not None:
        if not isinstance(rollout, dict):
            return None
        percent = rollout.get("percent", 100)
    if isinstance(percent, bool) or not isinstance(percent, int) or not 0 <= percent <= 100:
        return None
    notes = rec.get("notes")
    return {"version": version, "bundle": bundle, "sha256": sha.lower(), "sig_b64": sig,
            "urls": list(urls), "mandatory": rec.get("mandatory") is True,
            "notes": notes[:_MAX_NOTES] if isinstance(notes, str) else "",
            "rollout": percent, "channel": channel}


def control_release(cfg: dict[str, Any] | None = None) -> dict[str, Any] | None:
    """The control plane's release for this device's channel, validated, or None.

    None when the hub module is missing or broken, when there is no release for
    the channel, when the record fails validation, or when this machine is not
    in the rollout.
    """
    cfg = cfg or guard.load_config()
    hub = _control_module()
    if hub is None:
        return None
    try:
        state = hub.load_state()
        channel = _device_channel(hub, state, cfg)
        rec = hub.release(channel, state)
    except Exception:
        return None
    if not isinstance(rec, dict):
        return None
    rel = _valid_release(rec, channel)
    if rel is None or not in_rollout(rel["version"], rel["rollout"]):
        return None
    return rel


def _control_result(rel: dict[str, Any], current: str) -> dict[str, Any]:
    """check()'s answer for a control-plane release."""
    available = is_newer(rel["version"], current)
    meta = {"version": rel["version"], "bundle": rel["bundle"], "sig": rel["bundle"] + ".sig",
            "sha256": rel["sha256"], "urls": list(rel["urls"]), "sig_b64": rel["sig_b64"],
            "source": "control", "mandatory": rel["mandatory"], "notes": rel["notes"]}
    return _answer({"available": available, "current": current, "latest": rel["version"], "meta": meta,
                    "checked": True, "source": "control"}, "available" if available else "up_to_date")


def check(cfg: dict[str, Any] | None = None) -> dict[str, Any]:
    """What is offered: the control plane's release or the legacy channel's latest.json.

    The control release is chosen when it exists and is at least as new as what
    the legacy channel offers, or when the legacy channel offers nothing (not
    configured, unreachable or malformed). Returns {available, current, latest,
    meta, checked, code, reason, source}; source is "control", "channel" or None.

    code says what happened (the keys of REASONS) and reason is its fixed plain
    sentence. checked is True when the check really learned which version is
    offered. Never raises for anything the network or the server does.
    """
    return _check(cfg or guard.load_config())[0]


def _check(cfg: dict[str, Any]) -> tuple[dict[str, Any], str]:
    """check(), with the short cause word of a failed request for the report to the vendor."""
    legacy, cause = _ask_channel(cfg)
    rel = control_release(cfg)
    if rel is not None and (legacy["latest"] is None or not is_newer(legacy["latest"], rel["version"])):
        out = _control_result(rel, legacy["current"])
        if legacy["latest"] is None and legacy["code"] != "not_set_up":
            # The other source failed. The answer stays true (the release is known), so no
            # sentence about it is added; programs can still see it, as a code.
            out["channel_code"] = legacy["code"]
        return out, ""
    legacy["source"] = "channel" if legacy["meta"] else None
    return legacy, cause


def _check_channel(cfg: dict[str, Any] | None = None) -> dict[str, Any]:
    """The answer of the update address alone (see _ask_channel)."""
    return _ask_channel(cfg or guard.load_config())[0]


def _ask_channel(cfg: dict[str, Any]) -> tuple[dict[str, Any], str]:
    """Ask the update address what it offers. Returns (answer, cause).

    The answer is {available, current, latest, meta, checked, code, reason} and is only a hint:
    the decision to install is made again from the signed bundle itself. Three things are told
    apart, because they mean different things to the person and to the timer:
      offline          nothing answered (no internet); "unreachable" is set as well
      server_problem   something answered, but not with an update list: an HTTP error of any
                       status, a web page, an empty or too large reply, text that is not UTF-8
                       or not JSON, JSON of the wrong shape or with unusable fields
      not_set_up       no update address;  setup_problem: an address or channel name that
                       cannot be used
    cause is one short word for the report to the vendor ("" when nothing went wrong).
    """
    out: dict[str, Any] = {"available": False, "current": installed_version(), "latest": None,
                           "meta": None, "checked": False, "code": "", "reason": ""}
    base = str(cfg.get("update_url") or "").strip().rstrip("/")
    if not base:
        return _answer(out, "not_set_up"), ""
    channel = str(cfg.get("update_channel", "stable"))
    if not _address_ok(base):
        # A name or password inside the address is not for the log either.
        _detail("setup_problem", "bad_address: the update address is not a usable http or https address: "
                                 + repr(re.sub(r"(://)[^/\s@]*@", r"\1[hidden]@", base)))
        return _answer(out, "setup_problem"), "bad_address"
    if not _NAME_RE.fullmatch(channel):
        _detail("setup_problem", f"bad_channel_name: the update channel name is not usable: {channel!r}")
        return _answer(out, "setup_problem"), "bad_channel_name"
    url = f"{base}/{channel}/latest.json"
    seen: dict[str, Any] = {}
    try:
        raw = _http_get(url, _timeout(cfg), 64 * 1024, seen)
    except _REQUEST_ERRORS as exc:
        answered, cause = _why(exc)
        code = "server_problem" if answered else "offline"
        _detail(code, f"{cause}: GET {url}: {_exc_text(exc)}")
        if not answered:
            # No network is the everyday case, not a fault of the machine: it is said apart
            # from the code as well, for apply() and for the exit code of the timer's run.
            out["unreachable"] = True
        return _answer(out, code), cause
    except ValueError as exc:                    # an address the check above did not see through
        _detail("setup_problem", f"bad_address: GET {url}: {_exc_text(exc)}")
        return _answer(out, "setup_problem"), "bad_address"

    def unusable(cause: str, why: str) -> tuple[dict[str, Any], str]:
        _detail("server_problem", f"{cause}: GET {url}: HTTP {seen.get('status')}, "
                                  f"{seen.get('type') or 'no content type'}, {len(raw)} bytes, "
                                  f"begins {raw[:200]!r}; {why}")
        return _answer(out, "server_problem"), cause

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        return unusable("not_text", _exc_text(exc))
    try:
        meta = json.loads(text)
    except (ValueError, RecursionError) as exc:
        return unusable("not_json", _exc_text(exc))
    if not isinstance(meta, dict):
        return unusable("wrong_shape", f"the reply is a JSON {type(meta).__name__}, not an object")
    version, bundle = str(meta.get("version", "")), str(meta.get("bundle", ""))
    sig = str(meta.get("sig") or (bundle + ".sig"))
    sha = str(meta.get("sha256", "")).lower()
    wrong = [name for name, good in (("version", _VERSION_RE.fullmatch(version)), ("bundle", _NAME_RE.fullmatch(bundle)),
                                     ("sig", _NAME_RE.fullmatch(sig)), ("sha256", _SHA256_RE.fullmatch(sha)))
             if not good]
    if wrong:
        return unusable("wrong_fields", "unusable fields: " + ", ".join(wrong))
    out["meta"] = {"version": version, "bundle": bundle, "sig": sig, "sha256": sha}
    out["latest"] = version
    out["available"] = is_newer(version, out["current"])
    out["checked"] = True
    return _answer(out, "available" if out["available"] else "up_to_date"), ""


def _verify_bundle(bundle: bytes, meta: dict[str, Any], base: str, channel: str,
                   cfg: dict[str, Any]) -> tuple[str, str, str]:
    """Check a downloaded bundle against the announced checksum and the vendor's signature.

    Returns ("", "", "") when it is the vendor's, else (failed stage, code, cause). A signature
    file that could not be downloaded is a download fault, not a wrong signature."""
    digest = hashlib.sha256(bundle).hexdigest()
    if digest != meta["sha256"]:
        _detail("not_confirmed", f"checksum: {meta['bundle']} has sha256 {digest}, "
                                 f"the update list says {meta['sha256']}")
        return "verify", "not_confirmed", "checksum"
    url = f"{base}/{channel}/{meta['sig']}"
    try:
        sig = _http_get(url, _timeout(cfg), 4096)
    except _REQUEST_ERRORS as exc:
        answered, cause = _why(exc)
        code = "download_problem" if answered else "download_offline"
        _detail(code, f"{cause}: GET {url} (the signature): {_exc_text(exc)}")
        return "download", code, cause
    except ValueError as exc:
        _detail("download_problem", f"bad_address: GET {url} (the signature): {_exc_text(exc)}")
        return "download", "download_problem", "bad_address"
    ok, msg = guard.verify_signature(digest.encode("ascii"), sig, guard.PUBLIC_KEY_PATH)
    if not ok:
        _detail("not_confirmed", f"sign_check: {meta['bundle']} with the signature from {url}: {msg}")
        return "verify", "not_confirmed", "signature"
    return "", "", ""


def _clean_member_name(raw: str) -> str:
    """Validate a member name exactly as stored and return its relative path."""
    if not raw or "\x00" in raw or "\\" in raw:
        raise BundleError(f"unsafe name in bundle: {raw!r}")
    path = PurePosixPath(raw)
    if path.is_absolute() or ".." in path.parts:
        raise BundleError(f"unsafe path in bundle: {raw!r}")
    parts = [p for p in path.parts if p != "."]
    return "/".join(parts)


def _open_tar(bundle_path: Path, workdir: Path) -> tarfile.TarFile:
    """Open a .tar.zst: natively when this Python can, else through the zstd CLI."""
    try:
        return tarfile.open(bundle_path, "r:*")
    except tarfile.ReadError:
        pass
    plain = workdir / "bundle.tar"
    if not plain.exists():
        zstd = shutil.which("zstd")
        if not zstd:
            raise OSError("zstd is not installed, so the bundle cannot be unpacked")
        with open(plain, "wb") as out:
            proc = subprocess.run([zstd, "-d", "-q", "-c", str(bundle_path)], stdout=out,
                                  stderr=subprocess.DEVNULL, timeout=600)
        if proc.returncode != 0:
            raise BundleError("the bundle is not a valid zstd archive")
    return tarfile.open(plain, "r:")


def _unpack(bundle_path: Path, stage: Path, workdir: Path) -> list[str]:
    """Unpack the verified bundle into *stage*. Returns the relative file paths.

    Only plain files and directories are accepted; links, devices and anything
    outside ALLOWED_TOP are refused. Files are written by this code, one by
    one, so nothing can be created outside *stage*.
    """
    files: list[str] = []
    total = 0
    stage_real = stage.resolve()
    with _open_tar(bundle_path, workdir) as tf:
        members = tf.getmembers()
        if len(members) > MAX_MEMBERS:
            raise BundleError("bundle has too many entries")
        for m in members:
            rel = _clean_member_name(m.name)
            if not rel:
                continue                                # the "." entry
            if not (m.isreg() or m.isdir()):
                raise BundleError(f"bundle contains a link or special file: {m.name!r}")
            top = rel.split("/", 1)[0]
            if rel != "VERSION" and top not in ALLOWED_TOP:
                raise BundleError(f"bundle writes outside the allowed directories: {m.name!r}")
            dest = (stage / rel)
            if stage_real not in dest.resolve().parents and dest.resolve() != stage_real:
                raise BundleError(f"bundle entry escapes the staging area: {m.name!r}")
            if m.isdir():
                dest.mkdir(parents=True, exist_ok=True)
                continue
            total += m.size
            if total > MAX_UNPACKED_BYTES:
                raise BundleError("bundle unpacks to more than allowed")
            dest.parent.mkdir(parents=True, exist_ok=True)
            src = tf.extractfile(m)
            if src is None:
                raise BundleError(f"unreadable bundle entry: {m.name!r}")
            with src, open(dest, "wb") as out:
                shutil.copyfileobj(src, out)
            # Keep only rwx bits: no setuid/setgid/sticky, never group/world writable.
            os.chmod(dest, (m.mode & 0o755) | 0o600)
            files.append(rel)
    return files


def _install(files: list[str], stage: Path, backup: Path) -> tuple[bool, str, int]:
    """Copy staged files into place atomically. On any error, undo everything.

    Returns (done, code, number of files). After a failure the code says whether every file
    was put back ("install"; "needs_root" when only root rights were missing) or not
    ("restore"). The detail of each failure is in the detail log."""
    touched: list[tuple[str, bool]] = []          # (relative path, had a previous version)

    def rollback() -> bool:
        """Put every touched file back. False when one of them could not be put back."""
        clean = True
        for rel, had_previous in reversed(touched):
            dst = INSTALL_ROOT / rel
            try:
                if had_previous:
                    tmp = dst.with_name(dst.name + ".spx-rollback")
                    shutil.copy2(backup / rel, tmp)
                    os.replace(tmp, dst)
                elif dst.exists():
                    dst.unlink()
            except OSError as exc:
                clean = False
                _detail("restore", f"could not put back {rel}: {_exc_text(exc)}")
        return clean

    for rel in sorted(files):
        if rel == "VERSION":
            continue
        src, dst = stage / rel, INSTALL_ROOT / rel
        tmp = dst.with_name(dst.name + ".spx-new")
        try:
            had_previous = dst.is_file()
            if dst.exists() and not had_previous:
                raise OSError("target exists and is not a regular file")
            if had_previous:
                (backup / rel).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(dst, backup / rel)
            touched.append((rel, had_previous))     # recorded before the write
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, tmp)
            os.replace(tmp, dst)                    # atomic: never a half-written file
        except OSError as exc:
            try:
                tmp.unlink()
            except OSError:
                pass
            _detail("install", f"failed writing {rel}: {_exc_text(exc)}")
            if not rollback():
                return False, "restore", 0
            return False, ("needs_root" if _needs_root(exc) else "install"), 0
    return True, "", len(touched)


class _HttpsOnlyRedirect(urllib.request.HTTPRedirectHandler):
    """Follow a redirect only to https: never down to http or to another scheme."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urlsplit(newurl).scheme != "https":
            raise urllib.error.HTTPError(newurl, code, "redirect to a non-https address refused",
                                         headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class LocalFault(Exception):
    """A step failed on this computer (a full disk, missing rights): not the network's fault."""


def _download_to(url: str, dest: Path, timeout: int, limit: int) -> str:
    """Stream *url* into *dest* (at most *limit* bytes). Returns the sha256 hex.
    On any error *dest* is removed and the error is raised: TooLarge for a download over the
    limit, LocalFault when *dest* could not be written, else what the request raised."""
    opener = urllib.request.build_opener(_HttpsOnlyRedirect)
    req = urllib.request.Request(url, method="GET", headers={"User-Agent": "spectranox-update"})
    digest = hashlib.sha256()
    total = 0
    try:
        with opener.open(req, timeout=timeout) as resp:  # noqa: S310
            declared = resp.headers.get("Content-Length", "")
            if declared.isdigit() and int(declared) > limit:
                raise TooLarge(f"the download is larger than the {limit} bytes allowed")
            try:
                out = open(dest, "wb")
            except OSError as exc:
                raise LocalFault(_exc_text(exc)) from exc
            with out:
                while True:
                    chunk = resp.read(1024 * 1024)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > limit:
                        raise TooLarge(f"the download is larger than the {limit} bytes allowed")
                    digest.update(chunk)
                    try:
                        out.write(chunk)
                        out.flush()
                    except OSError as exc:
                        raise LocalFault(_exc_text(exc)) from exc
    except BaseException as exc:
        if isinstance(exc, urllib.error.HTTPError):
            exc.close()                         # an error page holds the connection open
        try:
            os.unlink(dest)
        except OSError:
            pass
        raise
    return digest.hexdigest()


def _fetch_control_bundle(meta: dict[str, Any], dest: Path, work: Path,
                          cfg: dict[str, Any]) -> tuple[str, str, str]:
    """Download a control-plane bundle into *dest* and verify it.

    Mirrors from the hub's links("os--<version>") come first, then the record's
    urls. A mirror whose bytes do not match the signed sha256 is skipped. Returns
    ("", "", "") when the bundle is the vendor's, else (failed stage, code, cause).

    When no mirror gave the signed bundle, the answer says what really happened: a file
    that did not match the signed checksum is "not confirmed" (not a download fault); a
    mirror that answered with an error is a fault of the service; only when no mirror
    answered at all is it the connection.
    """
    candidates: list[str] = []
    hub = _control_module()
    if hub is not None:
        try:
            candidates.extend(hub.links(hub.artifact_id("os", meta["version"])))
        except Exception:
            pass
    candidates.extend(meta.get("urls") or [])
    mirrors: list[str] = []
    for url in candidates:
        if _url_allowed(url) and url not in mirrors:
            mirrors.append(url)
    if not mirrors:
        _detail("download_problem", f"no_link: the release {meta['version']} names no usable download link")
        return "download", "download_problem", "no_link"

    timeout = _timeout(cfg) * 10
    part = work / "download.part"
    digest = ""
    wrong_file = False
    service_cause = connection_cause = ""
    for url in mirrors:
        try:
            digest = _download_to(url, part, timeout, MAX_BUNDLE_BYTES)
        except LocalFault as exc:
            _detail("install", f"download: could not keep the download from {url}: {exc}")
            return "download", "install", "local_write"
        except _REQUEST_ERRORS as exc:
            answered, cause = _why(exc)
            if answered:
                service_cause = service_cause or cause
            else:
                connection_cause = connection_cause or cause
            _detail("download_problem" if answered else "download_offline", f"{cause}: GET {url}: {_exc_text(exc)}")
            continue
        except ValueError as exc:
            service_cause = service_cause or "bad_address"
            _detail("download_problem", f"bad_address: GET {url}: {_exc_text(exc)}")
            continue
        if digest != meta["sha256"]:
            wrong_file = True
            _detail("not_confirmed", f"checksum: {url} gave a file with sha256 {digest}, "
                                     f"the signed release says {meta['sha256']}")
            try:
                part.unlink()
            except OSError:
                pass
            continue
        os.replace(part, dest)
        break
    else:
        if wrong_file:
            return "verify", "not_confirmed", "checksum"
        if service_cause:
            return "download", "download_problem", service_cause
        return "download", "download_offline", connection_cause

    try:
        sig = base64.b64decode(meta["sig_b64"], validate=True)
    except ValueError as exc:
        _detail("not_confirmed", f"sign_check: the signature of release {meta['version']} is not base64: "
                                 f"{_exc_text(exc)}")
        return "verify", "not_confirmed", "signature"
    ok, msg = guard.verify_signature(digest.encode("ascii"), sig, guard.PUBLIC_KEY_PATH)
    if not ok:
        _detail("not_confirmed", f"sign_check: the bundle of release {meta['version']}: {msg}")
        return "verify", "not_confirmed", "signature"
    return "", "", ""


# A check that fails for a reason outside this computer fails again at every run of the timer
# (every 12 hours, and after every start). The vendor is told once, not every time: the report
# for the stage "check" is sent again only when the code or the cause changes, or after a day.
CHECK_REPORT_NAME = "update-check-report.json"
CHECK_REPORT_EVERY = 24 * 3600


def _check_report_path() -> Path:
    return guard.VAR_DIR / CHECK_REPORT_NAME


def _last_check_report() -> dict[str, Any]:
    try:
        with open(_check_report_path(), "rb") as fh:
            data = json.loads(fh.read(4096).decode("utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _report_check_failure(code: str, cause: str, cfg: dict[str, Any], now: float | None = None) -> bool:
    """Tell the vendor that the check failed, at most once a day while the code and the cause
    stay the same, and again at once when either changes. True when a report was made.

    What was reported last is kept in the guard's own folder (root's). When that note cannot
    be written, nothing is sent: without it this computer would report at every run."""
    now = time.time() if now is None else now
    last = _last_check_report()
    at = last.get("at")
    if (last.get("code") == code and last.get("cause") == cause
            and isinstance(at, (int, float)) and not isinstance(at, bool)
            and 0 <= now - at < CHECK_REPORT_EVERY):
        return False
    path = _check_report_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + ".spx-new")
        with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as fh:
            json.dump({"code": code, "cause": cause, "at": int(now)}, fh)
        os.replace(tmp, path)
    except OSError as exc:
        if _is_root():                           # without root rights nothing can be reported anyway
            _detail("report_not_noted", f"the note about the last report could not be written to {path}: "
                                        f"{_exc_text(exc)}")
        return False
    guard.report_event("update_failed", {"stage": "check", "code": code, "cause": cause,
                                         "to": None, "source": "channel"}, cfg)
    return True


def _forget_check_report() -> None:
    """The check works again (or updates are not set up): a later fault is a new one."""
    try:
        _check_report_path().unlink()
    except OSError:
        pass


def apply(cfg: dict[str, Any] | None = None, force: bool = False) -> dict[str, Any]:
    """Download, verify and install the latest update. Returns a status dict
    {ok, applied, from, to, code, reason, ...}: code is a key of REASONS and reason
    its fixed plain sentence. "offline" is set when nothing was offered because
    nothing answered (no network).

    *force* runs even when auto_update is off (a manual update). It never
    installs an unsigned bundle or an older version.
    """
    cfg = cfg or guard.load_config()
    res: dict[str, Any] = {"ok": False, "applied": False, "from": installed_version(),
                           "to": None, "code": "", "reason": ""}

    def done(code: str, ok: bool = False) -> dict[str, Any]:
        res["ok"] = ok
        return _answer(res, code)

    mandatory_rel = None
    if not force and not cfg.get("auto_update", True):
        # A mandatory control-plane release installs even with automatic updates off.
        rel = control_release(cfg)
        if not (rel and rel["mandatory"] and is_newer(rel["version"], res["from"])):
            return done("auto_off", ok=True)
        mandatory_rel = rel

    lic = guard.license_status(cfg)
    if lic.get("code") in guard.PLACE_CODES:          # the license is fine; this computer is not on it
        return done("license_place")
    if lic["status"] in ("revoked", "expired", "stale"):
        return done("license_" + lic["status"])

    info, cause = (_control_result(mandatory_rel, res["from"]), "") if mandatory_rel else _check(cfg)
    meta = info["meta"]
    if not meta:
        # Nothing is offered. When nothing answered (no network) that is not "ok" (nothing was
        # checked), but not a failure either: the command turns it into its own exit code,
        # which the timer's service counts as success. An update address that answers with
        # something else is a fault on the vendor's side, not of this computer: the vendor is
        # told (once a day while the cause stays the same), and the command ends with another
        # exit code of its own, which the timer's service does not count as a failure either.
        res["offline"] = bool(info.get("unreachable"))
        if info["code"] in ("server_problem", "setup_problem"):
            _report_check_failure(info["code"], cause, cfg)
        elif info["code"] == "not_set_up":
            _forget_check_report()
        return done(info["code"], ok=info["code"] == "not_set_up")
    if not mandatory_rel and info.get("checked") and not info.get("channel_code"):
        _forget_check_report()
    if not info["available"]:
        return done(info["code"], ok=True)
    base = str(cfg.get("update_url") or "").strip().rstrip("/")
    channel = str(cfg.get("update_channel", "stable"))
    res["to"] = meta["version"]
    source = meta.get("source", "channel")
    res["source"] = source

    def fail(stage_name: str, code: str, cause: str) -> dict[str, Any]:
        # The vendor learns the stage, the code and one short cause word; the detail stays in
        # the detail log of this computer.
        guard.report_event("update_failed", {"stage": stage_name, "code": code, "cause": cause,
                                             "to": res["to"], "source": source}, cfg)
        return done(code)

    if not _is_root() and not _can_write_below(BACKUP_DIR):
        return done("needs_root")                # typed without sudo: said before anything is downloaded

    bundle = b""
    if source != "control":
        url = f"{base}/{channel}/{meta['bundle']}"
        try:
            bundle = _http_get(url, _timeout(cfg) * 10, MAX_BUNDLE_BYTES)
        except _REQUEST_ERRORS as exc:
            answered, cause = _why(exc)
            code = "download_problem" if answered else "download_offline"
            _detail(code, f"{cause}: GET {url}: {_exc_text(exc)}")
            return fail("download", code, cause)
        except ValueError as exc:
            _detail("download_problem", f"bad_address: GET {url}: {_exc_text(exc)}")
            return fail("download", "download_problem", "bad_address")

        stage_name, code, cause = _verify_bundle(bundle, meta, base, channel, cfg)
        if code:
            return fail(stage_name, code, cause)

    try:
        holder = tempfile.TemporaryDirectory(prefix="spx-update-", ignore_cleanup_errors=True)
    except OSError as exc:
        _detail("install", f"work_folder: {_exc_text(exc)}")
        return fail("unpack", "install", "work_folder")
    with holder as td:
        work = Path(td)
        bundle_path = work / "bundle.tar.zst"
        if source == "control":
            # Streamed to disk mirror by mirror; never the whole bundle in memory.
            stage_name, code, cause = _fetch_control_bundle(meta, bundle_path, work, cfg)
            if code:
                return fail(stage_name, code, cause)
        stage = work / "stage"
        try:
            if source != "control":
                bundle_path.write_bytes(bundle)
            stage.mkdir()
            files = _unpack(bundle_path, stage, work)
        except (OSError, subprocess.TimeoutExpired) as exc:      # this computer: disk, rights, a missing tool
            _detail("install", f"unpack: {_exc_text(exc)}")
            return fail("unpack", "install", "unpack")
        except Exception as exc:                                 # the file itself: unsafe or broken contents
            _detail("faulty_update", f"contents: {_exc_text(exc)}")
            return fail("unpack", "faulty_update", "contents")

        # The version comes from the signed bundle, never from latest.json.
        try:
            bundle_version = (stage / "VERSION").read_text(encoding="utf-8").strip()
        except (OSError, ValueError) as exc:                     # missing, or not text
            _detail("faulty_update", f"no_version: the bundle has no readable VERSION file: {_exc_text(exc)}")
            return fail("unpack", "faulty_update", "no_version")
        if not _VERSION_RE.fullmatch(bundle_version):
            _detail("faulty_update", f"bad_version: the VERSION in the bundle is not a version number: "
                                     f"{bundle_version[:80]!r}")
            return fail("unpack", "faulty_update", "bad_version")
        if bundle_version != meta["version"]:
            _detail("not_confirmed", f"other_version: the bundle is version {bundle_version}, "
                                     f"not the announced {meta['version']}")
            return fail("verify", "not_confirmed", "other_version")
        if not is_newer(bundle_version, res["from"]):
            _detail("not_confirmed", f"not_newer: the bundle is version {bundle_version}, "
                                     f"not newer than the installed {res['from']}")
            return fail("verify", "not_confirmed", "not_newer")
        res["to"] = bundle_version

        backup = BACKUP_DIR / res["from"]
        try:
            backup.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            _detail("install", f"backup: could not prepare the backup folder {backup}: {_exc_text(exc)}")
            if _needs_root(exc):
                return done("needs_root")
            return fail("write", "install", "backup")
        installed, code, count = _install(files, stage, backup)
        if not installed:
            if code == "needs_root":
                return done(code)
            return fail("write", code, "write")

    try:
        version_path = guard.OS_VERSION_PATH           # the one file both modules read
        version_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = version_path.with_name(version_path.name + ".spx-new")
        tmp.write_text(res["to"] + "\n", encoding="utf-8")
        os.replace(tmp, version_path)
    except OSError as exc:
        _detail("version_not_saved", f"the new version {res['to']} could not be written to "
                                     f"{guard.OS_VERSION_PATH}: {_exc_text(exc)}")

    integ = guard.verify_integrity()
    if not integ["ok"]:
        _detail("updated_unconfirmed", f"the integrity check after the update says {integ.get('reason')!r}; "
                                       f"changed: {list(integ.get('mismatches') or [])[:20]}; "
                                       f"missing: {list(integ.get('missing') or [])[:20]}")
    res.update(applied=True, files=count, integrity_after=integ["ok"])
    guard.report_event("update_applied", {"from": res["from"], "to": res["to"], "files": count,
                                          "integrity_ok": integ["ok"], "source": source}, cfg)
    return done("updated" if integ["ok"] else "updated_unconfirmed", ok=True)
