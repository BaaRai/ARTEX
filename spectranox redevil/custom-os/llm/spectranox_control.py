#!/usr/bin/env python3
"""
Spectranox control plane hub
============================

Everything on the OS reads the vendor control plane through this module:

- configuration: baked defaults (DEFAULTS), the baked file control.json, and the
  vendor's signed remote config, merged in that order;
- the Firebase Realtime Database client (plain REST and Server-Sent Events, no SDK);
- trust: Ed25519 envelopes for config, model catalog and OS releases, verified
  against the vendor public key baked in the image (through the guard, which uses
  the openssl command);
- the state file (state.json) every other program reads, and the views derived
  from it: entitlements, features, scope policy, catalog, releases, download
  links, endpoints, notices and pending vendor actions;
- telemetry: error reports, user feedback, diagnostics snapshots and presence,
  all queued through the guard outbox and all honouring the diagnostics level;
- a small client for the control daemon socket.

Import time needs only the standard library and the guard. The policy and
hardware modules are loaded lazily, inside try/except, because they may be absent.

Local limits (tiers, scope) are a deterrent with an audit trail: the user is root
on their own machine. Real enforcement for anything of value is server-side.
"""

from __future__ import annotations

import base64
import copy
import errno
import hashlib
import importlib.util

import json
import os
import pathlib
import platform
import re
import socket
import ssl
import sys
import tempfile
import threading
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
import http.client
from datetime import datetime, timezone
from typing import Any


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


guard = _load_sibling("spectranox_guard")

VERSION = "1.0.0"

# --------------------------------------------------------------------------- #
# What a person is told when something fails (docs/ERROR-MESSAGES.md)
# --------------------------------------------------------------------------- #
# An answer that leaves this module carries a short code and one of these fixed sentences.
# What really happened (the exception, the path, the address, the server's answer) goes to
# the root-only detail log through _detail(), and nowhere else.
MSG_SERVICE_DOWN = "The Spectranox settings service is not running. Restart the computer and try again."
MSG_SERVICE_SLOW = "The Spectranox settings service did not answer in time. Try again."
MSG_SERVICE_ANSWER = "The Spectranox settings service gave an answer that could not be read. Try again."
MSG_FAILED = "That did not work, and nothing was changed. Try again. If it keeps happening, restart the computer."
MSG_OFFLINE = "Could not connect to Spectranox. Check the internet connection and try again."
MSG_SERVER = "Spectranox answered, but the answer could not be used. Try again later."
MSG_NOT_SET_UP = "The connection to Spectranox is not set up on this computer."
MSG_NOT_SAVED = "The answer from Spectranox could not be saved on this computer. Restart the computer and try again."
MSG_DISK_FULL = ("The answer from Spectranox could not be saved because the disk is full. Free some disk space "
                 "and try again.")
MSG_SYNC_FAILED = "The sync did not work. Try again."
MSG_FEEDBACK_EMPTY = "The feedback is empty, so nothing was sent."
MSG_FEEDBACK_NOT_SAVED = "Your feedback could not be saved. Try again."
MSG_REPORT_OFF = "Diagnostics are switched off, so no report was sent."
MSG_REPORT_FAILED = "The report could not be saved."
MSG_REPORT_UNREADABLE = "The report could not be read."
MSG_REPORT_REPEATED = "This problem was already reported three times today."
MSG_REPORT_LIMIT = "The limit of reports for one day is reached."
# The codes sync_once() and DbError use, each with its sentence.
DB_REASONS = {"offline": MSG_OFFLINE, "server_problem": MSG_SERVER, "not_set_up": MSG_NOT_SET_UP,
              "not_saved": MSG_NOT_SAVED, "disk_full": MSG_DISK_FULL, "failed": MSG_SYNC_FAILED}


def _save_code(exc) -> str:
    """The code for an answer that could not be stored: "disk_full" only when the system says
    the disk (or the user's share of it) is full, else "not_saved". Freeing disk space helps
    with the first and with nothing else."""
    return "disk_full" if getattr(exc, "errno", None) in (errno.ENOSPC, errno.EDQUOT) else "not_saved"


def _detail(code, detail="") -> None:
    """Keep the detail of a fault for root (the root-only detail log). Never raises."""
    try:
        guard.detail_log("control", code, detail)
    except Exception:
        pass


def _exc_text(exc) -> str:
    """Kind and text of an exception, for the detail log only."""
    return f"{type(exc).__name__}: {exc}"


TIER_IDS = ("1.5b", "2b", "4b", "8b", "16b", "24b", "48b", "72b", "92b")


# --------------------------------------------------------------------------- #
# Paths
# --------------------------------------------------------------------------- #

class _SPath(str):
    """A path that is a plain string (so it works with os.path, json and string
    formatting) and also answers the pathlib methods (``/``, ``.parent``,
    ``.is_file()``, ``.read_text()`` ...)."""

    __slots__ = ()

    def __truediv__(self, other):
        return _SPath(os.path.join(str(self), os.fspath(other)))

    def __getattr__(self, name):
        return getattr(pathlib.Path(str(self)), name)


ETC_DIR = _SPath(os.environ.get("SPECTRANOX_CONTROL_ETC", "/etc/spectranox"))
LIB_DIR = _SPath(os.environ.get("SPECTRANOX_CONTROL_LIB", "/usr/local/lib/spectranox"))
STATE_ROOT = _SPath(os.environ.get("SPECTRANOX_CONTROL_VAR", "/var/lib/spectranox"))
RUN_DIR = _SPath(os.environ.get("SPECTRANOX_CONTROL_RUN", "/run/spectranox/control"))

CONTROL_DIR = STATE_ROOT / "control"
SETTINGS_DIR = STATE_ROOT / "settings"
MODELS_STATE_DIR = STATE_ROOT / "models"
BAKED_CONFIG_PATH = LIB_DIR / "control.json"

PUBLIC_CACHE = CONTROL_DIR / "public.json"
LICENSE_CACHE = CONTROL_DIR / "license.json"
STATE_PATH = CONTROL_DIR / "state.json"
WEBSITE_CACHE = CONTROL_DIR / "website.json"      # the last notices and banners of the website
REVS_PATH = CONTROL_DIR / "revs.json"
READ_PATH = CONTROL_DIR / "notices-read.json"
ACTIONS_DONE_PATH = CONTROL_DIR / "actions-done.json"
ERRORS_RATE_PATH = CONTROL_DIR / "errors-rate.json"

STATUS_PATH = RUN_DIR / "status.json"
SOCKET_PATH = RUN_DIR / "control.sock"

AI_SETTINGS_PATH = SETTINGS_DIR / "ai.json"
SECRETS_PATH = SETTINGS_DIR / "secrets.json"

MAX_PAYLOAD_BYTES = 2 * 1024 * 1024          # signed document payload cap
MAX_DB_BYTES = 32 * 1024 * 1024              # one database answer or one stream event
STREAM_READ_TIMEOUT = 1.0                    # socket timeout while streaming (stop is checked each time)
STREAM_CONNECT_TIMEOUT = 15.0
MAX_REDIRECTS = 5
USER_AGENT = f"spectranox-control/{VERSION}"


# --------------------------------------------------------------------------- #
# Baked defaults (section 3 of the contract; equal to live-build/security/control.json)
# --------------------------------------------------------------------------- #

_EDITION_FEATURES = {"ai.offline": True, "ai.local_server": True, "ai.byo": True, "ai.cloud": True,
                     "ai.cap_custom_local": True, "ctf": True, "updates": True, "models.download": True}

DEFAULTS: dict[str, Any] = {
    "schema": 1,
    "public_path": "spectranox/public",
    "presence_path": "spectranox/presence",
    "realtime": "stream",
    "poll_interval_sec": 900,
    "stream_idle_timeout_sec": 90,
    "backoff_min_sec": 5,
    "backoff_max_sec": 600,
    "heartbeat_interval_sec": 21600,
    "diagnostics": "errors",
    "default_edition": "student",
    "unlicensed_edition": "student",
    "socket_min_uid": 1000,
    "models_dir": "",
    "min_rev": {},
    "trusted_link_hosts": [],
    "endpoints": {"cloud": [], "cloud_keys": []},
    # Tool gating (owner change 14): the admin turns a tool off globally or for one account.
    # Empty here means nothing is turned off; spectranox_policy.tool_status reads it.
    "tools": {"global": {}, "users": {}},
    "tiers": [
        {"id": "1.5b", "label": "1.5B", "params_b": 1.5, "file_mb": 1100, "vram_mb": 2900, "ram_mb": 2800},
        {"id": "2b", "label": "2B", "params_b": 2, "file_mb": 1650, "vram_mb": 4000, "ram_mb": 3600},
        {"id": "4b", "label": "4B", "params_b": 4, "file_mb": 2500, "vram_mb": 5100, "ram_mb": 4500},
        {"id": "8b", "label": "8B", "params_b": 8, "file_mb": 5000, "vram_mb": 7500, "ram_mb": 6800},
        {"id": "16b", "label": "16B", "params_b": 16, "file_mb": 9900, "vram_mb": 13000, "ram_mb": 12200},
        {"id": "24b", "label": "24B", "params_b": 24, "file_mb": 14400, "vram_mb": 16500, "ram_mb": 15900},
        {"id": "48b", "label": "48B", "params_b": 48, "file_mb": 29000, "vram_mb": 32500, "ram_mb": 30800},
        {"id": "72b", "label": "72B", "params_b": 72, "file_mb": 47400, "vram_mb": 49400, "ram_mb": 48000},
        {"id": "92b", "label": "92B", "params_b": 92, "file_mb": 56000, "vram_mb": 58000, "ram_mb": 56300},
    ],
    "editions": {
        "student": {"label": "Free Edition", "rank": 1, "max_tier": "4b", "max_devices": 1,
                    "features": dict(_EDITION_FEATURES)},
        "security": {"label": "Security Edition", "rank": 2, "max_tier": "24b", "max_devices": 2,
                     "features": dict(_EDITION_FEATURES)},
        "enterprise": {"label": "Ultimate Security Edition", "rank": 3, "max_tier": "92b", "max_devices": 5,
                       "features": dict(_EDITION_FEATURES)},
    },
    "providers": {
        "spectranox": {"label": "Spectranox Cloud", "api": "openai"},
        "openai": {"label": "OpenAI", "api": "openai", "base_url": "https://api.openai.com/v1",
                   "default_model": ""},
        "anthropic": {"label": "Claude (Anthropic)", "api": "anthropic", "base_url": "https://api.anthropic.com",
                      "default_model": "claude-opus-5-5", "api_version": "2026-10-21"},
        "custom": {"label": "Custom server", "api": "openai", "base_url": "", "default_model": ""},
    },
}

_LICENSE_STATUSES = ("active", "suspended", "revoked", "expired", "stale", "unlicensed")
_DIAG_LEVELS = ("off", "errors", "full")
_SEVERITIES = ("info", "warning", "critical")
_ACTION_TYPES = ("sync", "update_check", "diagnostics")
_FEEDBACK_CATEGORIES = ("general", "bug", "idea", "model", "license")
_LICENSE_CONFIG_KEYS = ("update_channel", "diagnostics", "realtime")

_CHANNEL_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,30}")
_MODEL_ID_RE = re.compile(r"[a-z0-9][a-z0-9_-]{1,62}")
_NOTICE_ID_RE = re.compile(r"[A-Za-z0-9_-]{1,64}")
_ARTIFACT_RE = re.compile(r"[A-Za-z0-9_-]{1,200}")
_KEY_HASH_RE = re.compile(r"[0-9a-f]{32}")
_TIER_ID_RE = re.compile(r"\d+(?:\.\d+)?b")

_WRITE_LOCK = threading.Lock()
_STATE_LOCK = threading.Lock()


# --------------------------------------------------------------------------- #
# Small shared helpers
# --------------------------------------------------------------------------- #

def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_time(text) -> float | None:
    """Epoch seconds for an ISO time or a plain date (UTC); None when unreadable."""
    if not isinstance(text, str):
        return None
    s = text.strip()
    if not s:
        return None
    try:
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", s):
            dt = datetime.strptime(s, "%Y-%m-%d").replace(tzinfo=timezone.utc)
        else:
            if s[-1] in "Zz":
                s = s[:-1] + "+00:00"
            dt = datetime.fromisoformat(s)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except (ValueError, OverflowError, OSError):
        return None


def read_json(path, default=None) -> Any:
    """Parsed JSON of *path*; *default* when it is missing, unreadable or corrupt."""
    try:
        with open(os.fspath(path), "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError, TypeError, RecursionError):
        return default


def write_json(path, obj, mode=0o644) -> None:
    """Atomic write: <name>.tmp-<pid> in the same folder, then os.replace."""
    path = os.fspath(path)
    parent = os.path.dirname(path) or "."
    with _WRITE_LOCK:
        os.makedirs(parent, mode=0o755, exist_ok=True)
        tmp = f"{path}.tmp-{os.getpid()}"
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
                json.dump(obj, fh, indent=2, ensure_ascii=False)
                fh.write("\n")
                fh.flush()
                try:
                    os.fsync(fh.fileno())
                except OSError:
                    pass
            try:
                os.chmod(tmp, mode)
            except OSError:
                pass
            os.replace(tmp, path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise


def deep_merge(base: dict, over: dict) -> dict:
    """A new dict: dicts merge recursively, every other value replaces."""
    out = copy.deepcopy(base) if isinstance(base, dict) else {}
    if not isinstance(over, dict):
        return out
    for key, value in over.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = deep_merge(out[key], value)
        else:
            out[key] = copy.deepcopy(value)
    return out


def as_list(value) -> list:
    """A database list: a JSON array, or an object keyed "0", "1", ..."""
    if isinstance(value, list):
        return [v for v in value if v is not None]
    if isinstance(value, dict) and value and all(isinstance(k, str) and k.isdigit() for k in value):
        return [value[k] for k in sorted(value, key=int) if value[k] is not None]
    return []


def version_tuple(v) -> tuple:
    """(1, 2, 0) for "1.2.0" (a leading "v" is allowed); () when not dotted numbers."""
    if not isinstance(v, str):
        return ()
    s = v.strip()
    if s[:1] in ("v", "V"):
        s = s[1:]
    if not re.fullmatch(r"\d+(?:\.\d+)*", s):
        return ()
    return tuple(int(p) for p in s.split("."))


def version_newer(a, b) -> bool:
    """True when version *a* is newer than *b*; an unreadable version is never newer."""
    ta, tb = version_tuple(a), version_tuple(b)
    if not ta or not tb:
        return False
    n = max(len(ta), len(tb))
    return ta + (0,) * (n - len(ta)) > tb + (0,) * (n - len(tb))


def _norm_tier(text, ids) -> str | None:
    if text is None or isinstance(text, bool):
        return None
    s = re.sub(r"\s+", "", str(text)).lower()
    if s.endswith("b"):
        s = s[:-1]
    if not re.fullmatch(r"\d+(?:\.\d+)?", s):
        return None
    try:
        f = float(s)
    except ValueError:
        return None
    if f <= 0:
        return None
    tid = ("%g" % f) + "b"
    return tid if tid in ids else None


def _valid_tiers(rows) -> list:
    out, seen = [], set()
    for row in as_list(rows):
        if not isinstance(row, dict) or not isinstance(row.get("id"), str):
            continue
        tid = row["id"].strip().lower()
        if not _TIER_ID_RE.fullmatch(tid) or tid in seen:
            continue
        seen.add(tid)
        r = copy.deepcopy(row)
        r["id"] = tid
        if not isinstance(r.get("label"), str) or not r["label"]:
            r["label"] = tid.upper()
        p = r.get("params_b")
        if isinstance(p, bool) or not isinstance(p, (int, float)):
            try:
                r["params_b"] = float(tid[:-1])
            except ValueError:
                r["params_b"] = 0.0
        out.append(r)
    return out


def tier_table(cfg=None) -> list:
    """Active tier rows in rank order (the vendor config may replace the table)."""
    if cfg is None:
        cfg = vendor_config()
    rows = _valid_tiers(cfg.get("tiers") if isinstance(cfg, dict) else None)
    return rows or _valid_tiers(DEFAULTS["tiers"])


def normalize_tier(text) -> str | None:
    """"4B", "4b", " 4 b", "4" -> "4b"; unknown -> None."""
    try:
        ids = set(TIER_IDS) | {r["id"] for r in tier_table()}
    except Exception:
        ids = set(TIER_IDS)
    return _norm_tier(text, ids)


def tier_rank(tier) -> int:
    """Index of *tier* in the active tier table, -1 when unknown."""
    ids = [r["id"] for r in tier_table()]
    t = _norm_tier(tier, ids)
    return ids.index(t) if t else -1


def tier_label(tier) -> str:
    rows = tier_table()
    t = _norm_tier(tier, {r["id"] for r in rows})
    for r in rows:
        if r["id"] == t:
            return str(r["label"])
    return str(tier or "").strip().upper()


def host_of(url) -> str:
    """Lowercase host name of a URL, or ""."""
    try:
        host = urllib.parse.urlsplit(str(url or "").strip()).hostname
    except ValueError:
        return ""
    return (host or "").lower().rstrip(".")


def _is_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


def _text(value, limit: int) -> str:
    return value.strip()[:limit] if isinstance(value, str) else ""


def _clean_db_path(path, default: str) -> str:
    p = str(path or "").strip("/")
    return p if re.fullmatch(r"[A-Za-z0-9_/\-]+", p or "") else default


# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #

def load_config() -> dict:
    """DEFAULTS <- BAKED_CONFIG_PATH <- the file named by SPECTRANOX_CONTROL_CONFIG. No remote data."""
    cfg = copy.deepcopy(DEFAULTS)
    for path in (BAKED_CONFIG_PATH, os.environ.get("SPECTRANOX_CONTROL_CONFIG", "")):
        if path:
            data = read_json(path, None)
            if isinstance(data, dict):
                cfg = deep_merge(cfg, data)
    return cfg


def _vendor_cfg(base: dict, body) -> dict:
    if not isinstance(body, dict) or not body:
        return base
    over = {k: v for k, v in body.items() if k not in ("kind", "rev", "issued", "expires")}
    return deep_merge(base, over)


def vendor_config(state=None) -> dict:
    """load_config() merged with the VERIFIED remote config body."""
    st = state if isinstance(state, dict) else load_state()
    return _vendor_cfg(load_config(), st.get("config"))


def _guard_cfg() -> dict:
    try:
        cfg = guard.load_config()
        return cfg if isinstance(cfg, dict) else {}
    except Exception:
        return {}


def db_url() -> str:
    url = _guard_cfg().get("firebase_db_url") or ""
    return str(url).rstrip("/")


def _net_timeout() -> float:
    try:
        return float(_guard_cfg().get("network_timeout_sec", 6))
    except (TypeError, ValueError):
        return 6.0


# --------------------------------------------------------------------------- #
# Trust
# --------------------------------------------------------------------------- #

def signed_message(kind: str, payload: str) -> bytes:
    return b"spectranox-control-v1\n" + kind.encode("ascii") + b"\n" + payload.encode("utf-8")


def trusted_key_paths() -> list:
    """The vendor key baked for the guard, plus the optional second control key."""
    out: list = []
    for p in (guard.PUBLIC_KEY_PATH, os.path.join(str(ETC_DIR), "control-public.pem")):
        sp = str(p)
        if sp not in out and os.path.isfile(sp):
            out.append(sp)
    return out


def _valid_kind(kind) -> bool:
    if kind in ("config", "catalog"):
        return True
    return (isinstance(kind, str) and kind.startswith("release:")
            and bool(_CHANNEL_RE.fullmatch(kind[len("release:"):])))


def _b64(text):
    if not isinstance(text, str):
        return None
    try:
        return base64.b64decode(text.encode("ascii"), validate=True)
    except (ValueError, UnicodeEncodeError):
        return None


def _verify_any(message: bytes, sig: bytes) -> tuple:
    keys = trusted_key_paths()
    if not keys:
        return False, "no trusted public key on this machine"
    last = ""
    for key in keys:
        try:
            ok, why = guard.verify_signature(message, sig, key)
        except Exception as exc:          # a broken key file must not crash the caller
            ok, why = False, _exc_text(exc)
        if ok:
            return True, "ok"
        last = f"{key}: {why}"
    # The tool's own words and the key's path are for root only; the caller gets fixed words.
    _detail("not_confirmed", f"signature check failed with every trusted key; the last one: {last}")
    return False, "signature is not valid"


def _accepted_revs() -> dict:
    data = read_json(REVS_PATH, {})
    return data if isinstance(data, dict) else {}


def _remember_rev(kind: str, rev: int) -> None:
    revs = _accepted_revs()
    cur = revs.get(kind)
    if isinstance(cur, int) and not isinstance(cur, bool) and cur >= rev:
        return
    revs[kind] = rev
    try:
        write_json(REVS_PATH, revs)
    except OSError:
        pass                                # non-root caller: the daemon remembers it


def _rev_floor(kind: str) -> int:
    floors = load_config().get("min_rev")
    v = floors.get(kind) if isinstance(floors, dict) else None
    return v if isinstance(v, int) and not isinstance(v, bool) else 0


# Why a signed document was not taken, as a short code. The state file every user can read
# keeps only this code; the full reason goes to the vendor's report and the detail log.
DOC_CODES = ("verified", "absent", "unknown_kind", "wrong_shape", "too_large", "not_confirmed",
             "wrong_kind", "old", "expired")


def _check_envelope(kind: str, envelope, enforce_rev=True, remember=True) -> tuple:
    """(body or None, code from DOC_CODES, the reason in words)."""
    if not _valid_kind(kind):
        return None, "unknown_kind", f"unknown document kind: {str(kind)[:60]}"
    if not isinstance(envelope, dict):
        return None, "wrong_shape", "not an envelope object"
    payload, sig = envelope.get("payload"), envelope.get("sig")
    if not isinstance(payload, str) or not isinstance(sig, str):
        return None, "wrong_shape", "envelope needs a text payload and a text sig"
    try:
        size = len(payload.encode("utf-8"))
    except UnicodeEncodeError:
        return None, "wrong_shape", "payload is not valid UTF-8 text"
    if size > MAX_PAYLOAD_BYTES:
        return None, "too_large", "payload is larger than 2 MiB"
    sig_bytes = _b64(sig)
    if sig_bytes is None or len(sig_bytes) != 64:
        return None, "not_confirmed", "sig is not base64 of a 64-byte signature"
    ok, why = _verify_any(signed_message(kind, payload), sig_bytes)
    if not ok:
        return None, "not_confirmed", why
    try:
        body = json.loads(payload)
    except (ValueError, RecursionError):
        return None, "wrong_shape", "payload is not JSON"
    if not isinstance(body, dict):
        return None, "wrong_shape", "payload is not a JSON object"
    if body.get("kind") != kind:
        return None, "wrong_kind", f"document kind is {str(body.get('kind'))[:60]!r}, expected {kind!r}"
    rev = body.get("rev")
    if not isinstance(rev, int) or isinstance(rev, bool) or rev < 1:
        return None, "wrong_shape", "rev must be a whole number of at least 1"
    if enforce_rev:
        floor = _rev_floor(kind)
        if rev < floor:
            return None, "old", f"rev {rev} is below the minimum rev {floor} baked in this OS"
        accepted = _accepted_revs().get(kind)
        if isinstance(accepted, int) and not isinstance(accepted, bool) and rev < accepted:
            return None, "old", f"rev {rev} is older than the rev {accepted} already accepted"
    if parse_time(body.get("issued")) is None:
        return None, "wrong_shape", "issued time is missing or unreadable"
    expires = body.get("expires")
    if expires is not None:
        t = parse_time(expires)
        if t is None:
            return None, "wrong_shape", "expires time is unreadable"
        if t <= time.time():
            return None, "expired", f"document expired at {expires}"
    if remember:
        _remember_rev(kind, rev)
    return body, "verified", "verified"


def verify_envelope(kind: str, envelope, *, enforce_rev=True, remember=True) -> tuple:
    """(body, "verified") for a valid signed document, else (None, reason).

    The reason is for a log or the vendor's report, not for a person: it names fields."""
    body, _code, why = _check_envelope(kind, envelope, enforce_rev, remember)
    return body, why


def verify_model_file(model_id, version, size, sha256_hex, sig_b64) -> tuple:
    """Check the per-file model statement signature (binds id, version, size and hash)."""
    if not isinstance(model_id, str) or not _MODEL_ID_RE.fullmatch(model_id):
        return False, "model id is not valid"
    if not isinstance(version, str) or not version or "\n" in version or len(version) > 64:
        return False, "model version is not valid"
    if not isinstance(size, int) or isinstance(size, bool) or size < 0:
        return False, "file size is not valid"
    if not isinstance(sha256_hex, str) or not re.fullmatch(r"[0-9a-f]{64}", sha256_hex):
        return False, "sha256 must be 64 lowercase hex characters"
    sig = _b64(sig_b64)
    if sig is None or len(sig) != 64:
        return False, "file signature is not base64 of a 64-byte signature"
    try:
        statement = f"spectranox-model-v1\n{model_id}\n{version}\n{size}\n{sha256_hex}\n".encode("ascii")
    except UnicodeEncodeError:
        return False, "model version is not ASCII"
    ok, why = _verify_any(statement, sig)
    return (True, "verified") if ok else (False, why)


def _host_port(url) -> str:
    try:
        parts = urllib.parse.urlsplit(str(url or "").strip())
    except ValueError:
        return ""
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return ""
    return parts.netloc.rsplit("@", 1)[-1].lower()


def verify_gateway_hello(base_url, reply: dict, nonce: str, keys_pem: list, now=None) -> tuple:
    """Check a gateway's signed hello answer (contract section 1.5)."""
    if not isinstance(reply, dict):
        return False, "reply is not an object"
    if not isinstance(nonce, str) or not nonce or reply.get("nonce") != nonce:
        return False, "nonce does not match"
    expected = _host_port(base_url)
    host = reply.get("host")
    if not expected or not isinstance(host, str) or host.lower() != expected:
        return False, "host does not match the address that was called"
    ts = reply.get("ts")
    if not isinstance(ts, int) or isinstance(ts, bool):
        return False, "timestamp is missing"
    current = time.time() if now is None else float(now)
    if abs(current - ts) > 300:
        return False, "timestamp is more than 5 minutes away from this computer's clock"
    sig = _b64(reply.get("sig"))
    if sig is None or len(sig) != 64:
        return False, "sig is not base64 of a 64-byte signature"
    pems = [k for k in (keys_pem if isinstance(keys_pem, list) else as_list(keys_pem))
            if isinstance(k, str) and "BEGIN PUBLIC KEY" in k]
    if not pems:
        return False, "no gateway keys are configured"
    message = (b"spectranox-gateway-v1\n" + expected.encode("utf-8") + b"\n" + nonce.encode("utf-8")
               + b"\n" + str(ts).encode("ascii"))
    with tempfile.TemporaryDirectory(prefix="spx-gw-") as td:
        for i, pem in enumerate(pems):
            path = os.path.join(td, f"key{i}.pem")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(pem)
            try:
                ok, _why = guard.verify_signature(message, sig, path)
            except Exception:
                ok = False
            if ok:
                return True, "verified"
    return False, "signature is not valid under any gateway key"


# --------------------------------------------------------------------------- #
# Database client (REST over urllib; Server-Sent Events over a plain socket)
# --------------------------------------------------------------------------- #

class DbError(Exception):
    """The vendor's database could not be asked. The text is one fixed plain sentence, safe to
    show; *code* is for programs (offline, server_problem, not_set_up). What really happened is
    in the root-only detail log."""

    def __init__(self, message: str = "", status=None, denied: bool = False, code: str = ""):
        self.code = code if code in DB_REASONS else "server_problem"
        super().__init__(message or DB_REASONS[self.code])
        self.status = status
        self.denied = bool(denied)


def _db_path_url(path) -> str:
    base = db_url()
    if not base:
        raise DbError(code="not_set_up")
    rel = str(path or "").strip("/")
    return f"{base}/{urllib.parse.quote(rel, safe='/')}.json" if rel else f"{base}/.json"


def db_get(path: str, *, timeout=None, etag=None) -> tuple:
    """(value, etag, changed). HTTP 304 -> (None, etag, False). Raises DbError."""
    url = _db_path_url(path)
    headers = {"X-Firebase-ETag": "true", "Accept": "application/json", "User-Agent": USER_AGENT}
    if etag:
        headers["If-None-Match"] = str(etag)
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout or _net_timeout()) as resp:  # noqa: S310
            raw = resp.read(MAX_DB_BYTES + 1)
            new_etag = resp.headers.get("ETag")
            status = resp.status
    except urllib.error.HTTPError as exc:
        code = exc.code
        try:
            exc.close()
        except Exception:
            pass
        if code == 304:
            return None, etag, False
        _detail("server_problem", f"GET {url}: HTTP {code}")
        raise DbError(code="server_problem", status=code, denied=code in (401, 403)) from None
    except (urllib.error.URLError, OSError, ValueError, http.client.HTTPException) as exc:
        _detail("offline", f"GET {url}: {_exc_text(exc)}")
        raise DbError(code="offline") from None
    if len(raw) > MAX_DB_BYTES:
        _detail("server_problem", f"GET {url}: HTTP {status}, more than {MAX_DB_BYTES} bytes")
        raise DbError(code="server_problem", status=status)
    try:
        value = json.loads(raw.decode("utf-8") or "null")
    except (ValueError, UnicodeDecodeError, RecursionError) as exc:
        _detail("server_problem", f"GET {url}: HTTP {status}, {len(raw)} bytes, begins {raw[:80]!r}; "
                                  f"{_exc_text(exc)}")
        raise DbError(code="server_problem", status=status) from None
    changed = not (etag and new_etag and new_etag == etag)
    return value, new_etag, changed


class _Dechunker:
    """Incremental decoder for HTTP chunked transfer encoding."""

    def __init__(self):
        self.buf = b""
        self.left = 0
        self.state = "size"
        self.done = False

    def feed(self, data: bytes) -> bytes:
        self.buf += data
        out = []
        while not self.done:
            if self.state == "size":
                i = self.buf.find(b"\r\n")
                if i < 0:
                    if len(self.buf) > 1024:
                        raise ValueError("bad chunk header")
                    break
                line = self.buf[:i].split(b";", 1)[0].strip()
                self.buf = self.buf[i + 2:]
                size = int(line, 16)
                if size == 0:
                    self.done = True
                    break
                self.left, self.state = size, "data"
            elif self.state == "data":
                if not self.buf:
                    break
                take = self.buf[:self.left]
                out.append(take)
                self.buf = self.buf[len(take):]
                self.left -= len(take)
                if self.left == 0:
                    self.state = "crlf"
            else:
                if len(self.buf) < 2:
                    break
                self.buf = self.buf[2:]
                self.state = "size"
        return b"".join(out)


class _SseParser:
    """Server-Sent Events: event:/data: fields, a blank line ends an event,
    several data: lines join with a newline, lines starting with ':' are comments."""

    def __init__(self):
        self.buf = b""
        self.event = ""
        self.data: list = []

    def feed(self, data: bytes) -> tuple:
        self.buf += data
        events, lines = [], 0
        while True:
            i = self.buf.find(b"\n")
            if i < 0:
                break
            raw, self.buf = self.buf[:i], self.buf[i + 1:]
            lines += 1
            if raw.endswith(b"\r"):
                raw = raw[:-1]
            line = raw.decode("utf-8", "replace")
            if line == "":
                if self.event or self.data:
                    events.append((self.event or "message", "\n".join(self.data)))
                self.event, self.data = "", []
                continue
            if line.startswith(":"):
                continue
            field, sep, value = line.partition(":")
            if sep and value.startswith(" "):
                value = value[1:]
            if field == "event":
                self.event = value
            elif field == "data":
                self.data.append(value)
        if len(self.buf) > MAX_DB_BYTES:
            raise ValueError("stream line too long")
        return events, lines


def _connect_interruptible(host: str, port: int, use_tls: bool, stop):
    """Open a (TLS) connection in a helper thread so that *stop* is honoured quickly.
    Returns the socket, or a reason string ("stopped" / "error:...")."""
    box: dict = {}
    lock = threading.Lock()

    def work():
        sock = None
        try:
            sock = socket.create_connection((host, port), timeout=STREAM_CONNECT_TIMEOUT)
            if use_tls:
                ctx = ssl.create_default_context()
                sock = ctx.wrap_socket(sock, server_hostname=host)
        except (OSError, ValueError) as exc:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
            sock = None
            box["error"] = exc
        with lock:
            if box.get("abandoned"):
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass
            elif sock is not None:
                box["sock"] = sock

    t = threading.Thread(target=work, name="spx-stream-connect", daemon=True)
    t.start()
    while t.is_alive():
        if stop.is_set():
            with lock:
                box["abandoned"] = True
                sock = box.pop("sock", None)
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
            return "stopped"
        t.join(0.2)
    if "sock" in box:
        return box["sock"]
    return f"error:{box.get('error') or 'connection failed'}"


def _stream_once(url: str, on_event, stop, idle_timeout: float):
    """One stream connection. The result is for db_stream() only: an "error:..." result holds
    the system's own text, which db_stream() sends to the root-only detail log."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return "error:the database address is not http or https"
    tls = parts.scheme == "https"
    sock = _connect_interruptible(parts.hostname, parts.port or (443 if tls else 80), tls, stop)
    if isinstance(sock, str):
        return sock
    try:
        sock.settimeout(STREAM_READ_TIMEOUT)
        target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        host_header = parts.netloc.rsplit("@", 1)[-1]
        request = (f"GET {target} HTTP/1.1\r\nHost: {host_header}\r\nAccept: text/event-stream\r\n"
                   f"Cache-Control: no-cache\r\nUser-Agent: {USER_AGENT}\r\nConnection: close\r\n\r\n")
        sock.sendall(request.encode("utf-8"))
        last = [time.monotonic()]

        def receive():
            while True:
                if stop.is_set():
                    return "stopped"
                if time.monotonic() - last[0] > idle_timeout:
                    return "idle"
                try:
                    return sock.recv(65536)
                except (socket.timeout, TimeoutError, ssl.SSLWantReadError):
                    continue
                except OSError as exc:
                    return "error:" + _exc_text(exc)

        buf = b""
        while b"\r\n\r\n" not in buf:
            if len(buf) > 65536:
                return "error:response head too large"
            data = receive()
            if isinstance(data, str):
                return data
            if not data:
                return "error:connection closed before the answer"
            buf += data
        head, _, rest = buf.partition(b"\r\n\r\n")
        lines = head.decode("latin-1").split("\r\n")
        m = re.match(r"HTTP/\d(?:\.\d)?\s+(\d{3})", lines[0])
        if not m:
            return "error:not an HTTP answer"
        code = int(m.group(1))
        headers = {}
        for line in lines[1:]:
            k, _, v = line.partition(":")
            headers[k.strip().lower()] = v.strip()
        if code in (301, 302, 303, 307, 308) and headers.get("location"):
            return ("redirect", urllib.parse.urljoin(url, headers["location"]))
        if code in (401, 403):
            return "denied"
        if code != 200:
            return f"http:{code}"
        dechunk = _Dechunker() if "chunked" in headers.get("transfer-encoding", "").lower() else None
        try:
            remaining = int(headers["content-length"]) if dechunk is None and "content-length" in headers else None
        except ValueError:
            remaining = None
        parser = _SseParser()
        last[0] = time.monotonic()
        data = rest
        while True:
            if data:
                if dechunk is not None:
                    body = dechunk.feed(data)
                else:
                    body = data
                    if remaining is not None:
                        body = body[:remaining]
                        remaining -= len(body)
                events, nlines = parser.feed(body)
                if nlines:
                    last[0] = time.monotonic()
                for name, text in events:
                    if name in ("cancel", "auth_revoked"):
                        return "cancel"
                    if name not in ("put", "patch"):
                        continue                    # keep-alive and unknown events
                    try:
                        payload = json.loads(text)
                    except (ValueError, RecursionError):
                        continue
                    if not isinstance(payload, dict) or not isinstance(payload.get("path"), str):
                        continue
                    try:
                        on_event(name, {"path": payload["path"], "data": payload.get("data")})
                    except Exception as exc:
                        return ("error:event handler failed: " + _exc_text(exc))[:300]
                if (dechunk is not None and dechunk.done) or (remaining is not None and remaining <= 0):
                    return "error:the database ended the stream"
            data = receive()
            if isinstance(data, str):
                return data
            if not data:
                return "error:the database closed the stream"
    except ValueError as exc:
        return ("error:bad stream data: " + _exc_text(exc))[:300]
    except OSError as exc:
        return ("error:" + _exc_text(exc))[:300]
    finally:
        try:
            sock.close()
        except OSError:
            pass


STREAM_RESULTS = ("stopped", "idle", "cancel", "denied", "refused", "server_error", "error", "not_set_up")


def _stream_result(result, url: str) -> str:
    """One word from STREAM_RESULTS for what _stream_once() said. The word is kept in the status
    file and the journal, which the desktop user can read; the rest is for root only."""
    result = str(result or "")
    if result in STREAM_RESULTS:
        return result
    if result.startswith("http:"):
        _detail("stream_" + ("refused" if result.startswith("http:4") else "server_error"),
                f"the stream of {url} was answered with HTTP {result[5:]}")
        return "refused" if result.startswith("http:4") else "server_error"
    _detail("stream_error", f"the stream of {url} ended: {result[6:] if result.startswith('error:') else result}")
    return "error"


def db_stream(path: str, on_event, stop, *, idle_timeout=90) -> str:
    """Listen to <db>/<path> as Server-Sent Events until stopped, idle, cancelled or failed.

    Returns one word from STREAM_RESULTS, never a text of the system or the server."""
    try:
        url = _db_path_url(path)
    except DbError:
        return "not_set_up"
    try:
        idle = float(idle_timeout)
    except (TypeError, ValueError):
        idle = 90.0
    for _ in range(MAX_REDIRECTS + 1):
        if stop.is_set():
            return "stopped"
        try:
            result = _stream_once(url, on_event, stop, idle)
        except Exception as exc:                  # never let the daemon's listener die
            _detail("stream_error", f"the stream of {url} failed: {_exc_text(exc)}")
            return "error"
        if isinstance(result, tuple):
            url = result[1]
            continue
        return _stream_result(result, url)
    _detail("stream_error", f"the stream of {url} was sent on more than {MAX_REDIRECTS} times")
    return "error"


def _segments(path) -> list:
    return [s for s in str(path or "").split("/") if s]


def _set_at(node, segs: list, value):
    if not segs:
        return None if value == {} else value
    if isinstance(node, list):
        node = {str(i): v for i, v in enumerate(node) if v is not None}
    if not isinstance(node, dict):
        if value is None:
            return node
        node = {}
    key = segs[0]
    child = _set_at(node.get(key), segs[1:], value)
    if child is None:
        node.pop(key, None)
    else:
        node[key] = child
    return node if node else None


def apply_stream_event(tree, name: str, data: dict):
    """The new tree after a put/patch at data["path"] (pure: *tree* is not changed)."""
    new = copy.deepcopy(tree)
    if not isinstance(data, dict):
        return new
    segs = _segments(data.get("path", "/"))
    if name == "put":
        return _set_at(new, segs, copy.deepcopy(data.get("data")))
    if name == "patch":
        children = data.get("data")
        if isinstance(children, dict):
            for key, value in children.items():
                new = _set_at(new, segs + _segments(key), copy.deepcopy(value))
    return new


# --------------------------------------------------------------------------- #
# State
# --------------------------------------------------------------------------- #

def _open_policy() -> dict:
    return {"mode": "open", "allow": [], "block": [], "allow_private": True,
            "enforcement": "ai", "report_violations": False, "note": "", "invalid": []}


def _default_license() -> dict:
    return {"present": False, "key_hash": "", "status": "unlicensed", "reason": "no license activated",
            "edition": DEFAULTS["unlicensed_edition"], "expires": None, "credits": None, "plan": None,
            "max_devices": None, "device_blocked": False, "features": {}, "max_tier": None, "config": {},
            "group": None, "feature_sources": {}, "config_sources": {},
            "cloud_linked": False, "checked": None, "reachable": False}


def _no_guardrails() -> dict:
    return {"tools": {}, "limits": {}, "locks": {}, "note": "", "active": False}


def _no_redteam() -> dict:
    # The resolved red-team grant with nothing granted (see spectranox_policy.empty_redteam).
    return {"unrestricted": False, "users": {}, "set_by": "", "set_at": "", "ref": ""}


def _default_state() -> dict:
    return {
        "schema": 1, "built": None,
        "sync": {"last_attempt": None, "last_ok": None, "online": False, "source": "cache"},
        "docs": {"config": {}, "catalog": {}, "release:stable": {}},
        "config": {},
        "catalog": {"models": {}},
        "releases": {},
        "links": {},
        "policy": {"global": {}, "edition": {}, "group": {}, "license": {}, "device": {},
                   "effective": _open_policy()},
        "guardrails": {"global": {}, "edition": {}, "group": {}, "license": {}, "device": {},
                       "effective": _no_guardrails()},
        # Red team is read only from the identity-scoped layers (group, licence, device): there is
        # deliberately no global/edition red-team channel, so it can never be an all-devices switch.
        "redteam": {"group": {}, "license": {}, "device": {}, "effective": _no_redteam()},
        "prices": {"tools": {}, "features": {}},
        "tools": {"global": {}, "users": {}},
        "license": _default_license(),
        "notices": [],
        "banners": [],
        "actions": [],
        "entitlements": {},
    }


def _fill(default, data):
    """*data* with every key of *default* present and of the right kind."""
    if not isinstance(data, dict):
        return copy.deepcopy(default)
    out = dict(data)
    for key, dv in default.items():
        if key not in out:
            out[key] = copy.deepcopy(dv)
            continue
        v = out[key]
        if dv is None:
            continue
        if isinstance(dv, dict):
            out[key] = _fill(dv, v) if isinstance(v, dict) else copy.deepcopy(dv)
        elif isinstance(dv, bool):
            if not isinstance(v, bool):
                out[key] = dv
        elif isinstance(dv, (int, float)):
            if isinstance(v, bool) or not isinstance(v, (int, float)):
                out[key] = dv
        elif isinstance(dv, str):
            if not isinstance(v, str):
                out[key] = dv
        elif isinstance(dv, list):
            if not isinstance(v, list):
                out[key] = copy.deepcopy(dv)
    return out


def _static_entitlements() -> dict:
    ed = DEFAULTS["editions"][DEFAULTS["unlicensed_edition"]]
    return {"licensed": False, "status": "unlicensed", "status_reason": "no license activated",
            "edition": DEFAULTS["unlicensed_edition"], "edition_label": ed["label"], "edition_rank": ed["rank"],
            "max_tier": ed["max_tier"], "max_params_b": 4.0, "features": dict(ed["features"]),
            "credits": {"balance": 0, "updated": None}, "expires": None, "plan": None,
            "max_devices": ed["max_devices"], "device_blocked": False,
            "kill": {"cloud": False, "downloads": False, "byo": False}, "min_version_ok": True,
            "update_channel": "stable", "diagnostics": "errors", "diagnostics_locked": False}


def load_state() -> dict:
    """STATE_PATH, completed to the full state shape; a default state when missing or corrupt."""
    try:
        data = read_json(STATE_PATH, None)
        st = _fill(_default_state(), data if isinstance(data, dict) else {})
    except Exception:
        st = _default_state()
    ent = st.get("entitlements")
    if not (isinstance(ent, dict) and isinstance(ent.get("features"), dict) and "licensed" in ent):
        try:
            st["entitlements"] = _compute_entitlements(st)
        except Exception:
            st["entitlements"] = _static_entitlements()
    else:
        st["entitlements"] = _fill(_static_entitlements(), ent)
    return st


def write_status(**fields) -> None:
    """Merge *fields* into STATUS_PATH (liveness and connection state)."""
    cur = read_json(STATUS_PATH, {})
    if not isinstance(cur, dict):
        cur = {}
    cur.update(fields)
    cur["updated"] = utc_now()
    try:
        write_json(STATUS_PATH, cur)
    except OSError:
        pass


def apply_public(tree) -> None:
    """Store the raw public tree in PUBLIC_CACHE."""
    write_json(PUBLIC_CACHE, tree, mode=0o644)


def _active_key_hash() -> str:
    try:
        gstate = guard.load_license_state() or {}
    except Exception:
        gstate = {}
    kh = gstate.get("key_hash") if isinstance(gstate, dict) else None
    if isinstance(kh, str) and _KEY_HASH_RE.fullmatch(kh):
        return kh
    if _license_readable():
        return ""                          # the guard state was readable: no license is activated
    cache = read_json(LICENSE_CACHE, {})
    kh = cache.get("key_hash") if isinstance(cache, dict) else None
    if isinstance(kh, str) and _KEY_HASH_RE.fullmatch(kh):
        return kh
    kh = load_state()["license"].get("key_hash")
    return kh if isinstance(kh, str) and _KEY_HASH_RE.fullmatch(kh) else ""


def apply_license(record, *, reachable=True) -> None:
    """Store {"record", "key_hash", "checked", "reachable"} in LICENSE_CACHE.

    The gateway sign-in hash (record "cloud") is not copied into this world-readable file."""
    key_hash = _active_key_hash()
    prev = read_json(LICENSE_CACHE, {})
    prev = prev if isinstance(prev, dict) and prev.get("key_hash") == key_hash else {}
    if isinstance(record, dict):
        record = {k: v for k, v in record.items() if k != "cloud"}
    if reachable:
        entry = {"record": record, "key_hash": key_hash, "checked": utc_now(), "reachable": True}
    else:
        entry = {"record": record if record is not None else prev.get("record"), "key_hash": key_hash,
                 "checked": prev.get("checked"), "reachable": False}
    write_json(LICENSE_CACHE, entry, mode=0o644)


def _cached_record(key_hash: str) -> dict:
    if not key_hash:
        return {}
    cache = read_json(LICENSE_CACHE, {})
    if not isinstance(cache, dict) or cache.get("key_hash") != key_hash:
        return {}
    rec = cache.get("record")
    return rec if isinstance(rec, dict) else {}


def _license_readable() -> bool:
    if _is_root():
        return True
    try:
        return os.access(str(guard.LICENSE_STATE_PATH), os.R_OK)
    except Exception:
        return False


def _int_or_none(v):
    return v if isinstance(v, int) and not isinstance(v, bool) else None


def _credits(raw):
    if not isinstance(raw, dict):
        return None
    out = {}
    for k in ("balance", "granted", "used"):
        v = raw.get(k)
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            out[k] = int(v)
    out.setdefault("balance", 0)
    out["updated"] = raw.get("updated") if isinstance(raw.get("updated"), str) else None
    return out


def _cloud_linked(key_hash: str) -> bool:
    secrets = read_json(SECRETS_PATH, {})
    spx = secrets.get("spectranox") if isinstance(secrets, dict) else None
    if not isinstance(spx, dict) or not key_hash:
        return False
    token = spx.get("cloud_token")
    if not isinstance(token, str) or not re.fullmatch(r"[0-9a-f]{64}", token):
        return False
    kh = spx.get("key_hash")
    return kh is None or kh == key_hash


RESTRICTION_FEATURES = ("ai.cap_custom_local",)      # flags that limit rather than give

# Settings reach a machine in layers. Two are for many machines at once: the one for every device
# (the public tree) and the edition's (see edition_layer below).
# A license record carries up to three layers of settings for a machine, from the widest to the
# most specific: the license's group ("group": one policy for a class or a customer, written
# into each member license by the vendor), the license itself, and this one machine
# ("devices/<machine id>"). For feature switches and configuration the most specific layer that
# names a setting wins. For restrictions (the scan policy and the AI guardrails) every layer
# applies and the strictest wins: spectranox_policy.merge_policies / merge_guardrails.
LAYER_NAMES = ("group", "license", "device")

# An edition is a layer too: what the vendor set for every license of that edition, in the signed
# config (editions.<id>.policy / .guardrails / .config) or baked into control.json. It sits
# between the layer for every device and the group's. Like every layer it can only add
# restrictions to the wider ones, and its configuration is the widest of the configuration layers.
EDITION_LAYER_PARTS = ("policy", "guardrails", "config")
_EDITION_CONFIG_KEYS = ("update_channel", "diagnostics")


def edition_layer(vcfg, edition) -> dict:
    """{"policy": {...}, "guardrails": {...}, "config": {...}} of an edition; a part that is
    absent or not an object is an empty dict. *vcfg* is the vendor config (vendor_config())."""
    editions = vcfg.get("editions") if isinstance(vcfg, dict) and isinstance(vcfg.get("editions"), dict) else {}
    ed = editions.get(edition) if isinstance(edition, str) and isinstance(editions.get(edition), dict) else {}
    return {part: (copy.deepcopy(ed[part]) if isinstance(ed.get(part), dict) else {}) for part in EDITION_LAYER_PARTS}


# Credit prices: what one use of an AI tool or of a feature costs, in credits of the license. The
# vendor sets them in the signed config: "prices" for every edition and editions.<id>.prices for
# one edition, whose own entry wins (0 there means "included in this edition"). The price a
# license is charged is always worked out by the vendor's server from its own copy; this list is
# what the machine shows and checks before it asks.
PRICE_KINDS = ("tools", "features")
PRICE_MAX = 100000
_PRICE_NAME_RE = re.compile(r"^[a-z][a-z0-9_.]{1,63}$")


def clean_prices(raw) -> dict:
    """{"tools": {name: credits}, "features": {name: credits}} with whole numbers from 0 to
    PRICE_MAX; anything else is left out. Names may be nested ({"models": {"download": 5}})."""
    out: dict = {kind: {} for kind in PRICE_KINDS}
    if not isinstance(raw, dict):
        return out
    for kind in PRICE_KINDS:
        for name, value in flatten_features(raw.get(kind)).items():
            if isinstance(value, float) and value.is_integer():
                value = int(value)
            if (isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= PRICE_MAX
                    and _PRICE_NAME_RE.fullmatch(name)):
                out[kind][name] = value
    return out


def price_table(vcfg, edition) -> dict:
    """What one use costs on a machine of *edition*: {"tools": {...}, "features": {...}} holding
    only what costs more than nothing."""
    vcfg = vcfg if isinstance(vcfg, dict) else {}
    editions = vcfg.get("editions") if isinstance(vcfg.get("editions"), dict) else {}
    ed = editions.get(edition) if isinstance(edition, str) and isinstance(editions.get(edition), dict) else {}
    everyone, own = clean_prices(vcfg.get("prices")), clean_prices(ed.get("prices"))
    out = {}
    for kind in PRICE_KINDS:
        merged = dict(everyone[kind])
        merged.update(own[kind])
        out[kind] = {name: value for name, value in sorted(merged.items()) if value > 0}
    return out


def _tools_layer(vcfg) -> dict:
    """The tool on/off map the signed config carries, normalized to {"global": {...},
    "users": {...}} (owner change 14). An absent or unreadable map gives both empty, which
    leaves every tool allowed."""
    raw = vcfg.get("tools") if isinstance(vcfg, dict) else None
    try:
        pol = _load_sibling("spectranox_policy")
        norm = getattr(pol, "normalize_tools_map", None)
        if callable(norm):
            out = norm(raw)
            if isinstance(out, dict):
                return out
    except Exception:
        pass
    return {"global": {}, "users": {}}


def _this_machine() -> str:
    try:
        return str(guard.machine_id() or "")
    except Exception:
        return ""


def record_layers(rec, machine=None) -> dict:
    """{"group": {...}, "license": {...}, "device": {...}}: the layers of a license record that
    apply to *machine* (this machine when not given). A layer that is absent is an empty dict."""
    rec = rec if isinstance(rec, dict) else {}
    machine = _this_machine() if machine is None else str(machine or "")
    group = rec.get("group") if isinstance(rec.get("group"), dict) else {}
    devices = rec.get("devices") if isinstance(rec.get("devices"), dict) else {}
    device = devices.get(machine) if machine and isinstance(devices.get(machine), dict) else {}
    return {"group": group, "license": rec, "device": device}


def _layer_part(layers: dict, name: str, part: str) -> dict:
    value = layers.get(name, {}).get(part)
    return value if isinstance(value, dict) else {}


def flatten_features(raw, _prefix: str = "", _depth: int = 0) -> dict:
    """Feature flags as one flat {"ai.cloud": value} map.

    The database cannot store a dot in a key, so a license record holds its feature overrides
    nested ({"ai": {"cloud": false}}); a signed config may use either spelling. Both come out
    with dotted names here."""
    out: dict = {}
    if not isinstance(raw, dict) or _depth > 4:
        return out
    for key, value in raw.items():
        if not isinstance(key, str) or not key:
            continue
        name = _prefix + key
        if isinstance(value, dict):
            out.update(flatten_features(value, name + ".", _depth + 1))
        elif isinstance(value, (bool, int, float, str)) or value is None:
            out[name] = value
    return out


def _compute_license(base: dict, vcfg: dict) -> dict:
    gcfg = _guard_cfg()
    try:
        gl = guard.license_status(gcfg) or {}
    except Exception:
        gl = {}
    try:
        gstate = guard.load_license_state() or {}
    except Exception:
        gstate = {}
    status = gl.get("status") if gl.get("status") in _LICENSE_STATUSES else "unlicensed"
    reason = str(gl.get("reason") or "")
    kh = gstate.get("key_hash") if isinstance(gstate, dict) else None
    key_hash = kh if isinstance(kh, str) and _KEY_HASH_RE.fullmatch(kh) else ""
    if not key_hash:
        status = "unlicensed"
    place = gl.get("code") if status == "revoked" and gl.get("code") in getattr(guard, "PLACE_CODES", ()) else ""
    present = status != "unlicensed"
    cache = read_json(LICENSE_CACHE, {})
    matched = isinstance(cache, dict) and bool(key_hash) and cache.get("key_hash") == key_hash
    rec = _cached_record(key_hash)

    if status == "active":
        if rec.get("revoked") is True:
            status, reason = "revoked", str(rec.get("revoked_reason") or "revoked by the vendor")
        elif rec.get("status") == "suspended":
            status, reason = "suspended", str(rec.get("status_reason") or "suspended by the vendor")
    layers = record_layers(rec)
    blocked = layers["device"].get("blocked") is True

    editions = vcfg.get("editions") if isinstance(vcfg.get("editions"), dict) else {}
    if present:
        ed = rec.get("edition")
        edition = ed if isinstance(ed, str) and ed in editions else str(base.get("default_edition") or "student")
    else:
        edition = str(base.get("unlicensed_edition") or "student")
    ids = {r["id"] for r in tier_table(vcfg)}
    # Feature switches and configuration: group, then license, then this machine. The most
    # specific layer that names a setting wins; "feature_sources" says which one it was.
    features, feature_sources, config, config_sources = {}, {}, {}, {}
    econf = edition_layer(vcfg, edition)["config"]
    for key in _EDITION_CONFIG_KEYS:
        if key in econf:
            config[key] = copy.deepcopy(econf[key])
            config_sources[key] = "edition"
    for name in LAYER_NAMES:
        for key, value in flatten_features(_layer_part(layers, name, "features")).items():
            features[key] = value
            feature_sources[key] = name
        lconf = _layer_part(layers, name, "config")
        for key in _LICENSE_CONFIG_KEYS:
            if key in lconf:
                config[key] = copy.deepcopy(lconf[key])
                config_sources[key] = name
    group = layers["group"]
    group_info = None
    if group:
        group_info = {"id": _text(group.get("id"), 64), "name": _text(group.get("name"), 120)}
    expires = rec.get("expires") or (gstate.get("expires") if isinstance(gstate, dict) else None)
    return {
        "present": present, "key_hash": key_hash, "status": status, "reason": reason,
        # The license is fine, but this computer has no place in it (docs/COMPUTER-LIMIT.md).
        **({"code": place} if place else {}),
        "edition": edition, "expires": expires if isinstance(expires, str) else None,
        "credits": _credits(rec.get("credits")),
        "plan": copy.deepcopy(rec["plan"]) if isinstance(rec.get("plan"), dict) else None,
        "max_devices": _int_or_none(rec.get("max_devices")),
        "device_blocked": blocked,
        "features": features,
        "max_tier": _norm_tier(rec.get("max_tier"), ids),
        "config": config,
        "group": group_info, "feature_sources": feature_sources, "config_sources": config_sources,
        "cloud_linked": _cloud_linked(key_hash) if present else False,
        "checked": cache.get("checked") if matched else None,
        "reachable": bool(cache.get("reachable")) if matched else False,
    }


def _ai_settings() -> dict:
    data = read_json(AI_SETTINGS_PATH, {})
    return data if isinstance(data, dict) else {}


def _ai_mode_tier(ai: dict) -> tuple:
    mode = ai.get("mode") if isinstance(ai.get("mode"), str) else ""
    tier = ai.get("tier")
    if not isinstance(tier, str):
        for sect in ("offline", "local"):
            sub = ai.get(sect)
            if isinstance(sub, dict) and isinstance(sub.get("tier"), str):
                tier = sub["tier"]
                break
    return mode[:32], (tier if isinstance(tier, str) else "")[:16]


def _selected_online_provider(ai: dict) -> str:
    for key in ("online_provider", "provider"):
        if isinstance(ai.get(key), str):
            return ai[key]
    for sect in ("online", "remote", "cloud"):
        sub = ai.get(sect)
        if isinstance(sub, dict) and isinstance(sub.get("provider"), str):
            return sub["provider"]
    return ""


def _diag(vcfg: dict, lic: dict, features: dict, ai: dict) -> tuple:
    """(level, locked): license policy first, then the user's choice, then the vendor default."""
    lconf = lic.get("config") if isinstance(lic.get("config"), dict) else {}
    forced = None
    if lconf.get("diagnostics") in _DIAG_LEVELS:
        forced = lconf["diagnostics"]
    else:
        req = features.get("diagnostics.required")
        if isinstance(req, str) and req in _DIAG_LEVELS:
            forced = req
        elif req is True:
            forced = "errors"
    if forced:
        return forced, True
    user = ai.get("diagnostics")
    if isinstance(user, str) and user in _DIAG_LEVELS:
        return user, False
    v = vcfg.get("diagnostics")
    return (v if v in _DIAG_LEVELS else "errors"), False


def _compute_entitlements(state: dict, base=None, vcfg=None) -> dict:
    base = base if isinstance(base, dict) else load_config()
    vcfg = vcfg if isinstance(vcfg, dict) else _vendor_cfg(base, state.get("config"))
    lic = state.get("license") if isinstance(state.get("license"), dict) else _default_license()
    remote = state.get("config") if isinstance(state.get("config"), dict) else {}
    editions = vcfg.get("editions") if isinstance(vcfg.get("editions"), dict) else {}
    status = lic.get("status") if lic.get("status") in _LICENSE_STATUSES else "unlicensed"
    present = status != "unlicensed"
    edition = lic.get("edition")
    if not (isinstance(edition, str) and edition in editions):
        edition = str((base.get("default_edition") if present else base.get("unlicensed_edition")) or "student")
    ed = editions.get(edition) if isinstance(editions.get(edition), dict) else {}

    features: dict = {}
    baked = (base.get("editions") or {}).get(edition) if isinstance(base.get("editions"), dict) else None
    if isinstance(baked, dict) and isinstance(baked.get("features"), dict):
        features.update(flatten_features(baked["features"]))
    if isinstance(remote.get("features"), dict):
        features.update(flatten_features(remote["features"]))
    red = remote.get("editions", {}).get(edition) if isinstance(remote.get("editions"), dict) else None
    if isinstance(red, dict) and isinstance(red.get("features"), dict):
        features.update(flatten_features(red["features"]))
    if isinstance(lic.get("features"), dict):
        features.update(flatten_features(lic["features"]))
    blocked = lic.get("device_blocked") is True
    if status not in ("active", "unlicensed") or blocked:
        # Everything the license GIVES goes off. "ai.cap_custom_local" is not a gift but a limit
        # (the edition's size limit also holds for models the user brings): it stays as it is.
        def gives(name):
            return (name.startswith("ai.") or name == "models.download") and name not in RESTRICTION_FEATURES
        for k in list(features):
            if gives(k):
                features[k] = False
        for k in _EDITION_FEATURES:
            if gives(k) and k not in features:
                features[k] = False

    rows = tier_table(vcfg)
    ids = {r["id"] for r in rows}
    max_tier = _norm_tier(lic.get("max_tier"), ids) or _norm_tier(ed.get("max_tier"), ids)
    params = None
    for r in rows:
        if r["id"] == max_tier:
            params = float(r.get("params_b") or 0)
    cred = lic.get("credits") if isinstance(lic.get("credits"), dict) else None
    kill_raw = vcfg.get("kill") if isinstance(vcfg.get("kill"), dict) else {}
    kill = {k: kill_raw.get(k) is True for k in ("cloud", "downloads", "byo")}
    gcfg = _guard_cfg()
    try:
        osv = guard.os_version(gcfg)
    except Exception:
        osv = str(gcfg.get("version") or "1.0.0")
    min_version = vcfg.get("min_version")
    lconf = lic.get("config") if isinstance(lic.get("config"), dict) else {}
    channel = lconf.get("update_channel")
    if not (isinstance(channel, str) and _CHANNEL_RE.fullmatch(channel)):
        channel = gcfg.get("update_channel") if isinstance(gcfg.get("update_channel"), str) else "stable"
    level, locked = _diag(vcfg, lic, features, _ai_settings())
    max_devices = _int_or_none(lic.get("max_devices"))
    if max_devices is None:
        max_devices = _int_or_none(ed.get("max_devices"))
    return {
        "licensed": status == "active" and not blocked,
        "status": status, "status_reason": str(lic.get("reason") or ""),
        **({"license_code": lic["code"]} if status == "revoked" and lic.get("code") else {}),
        "edition": edition, "edition_label": str(ed.get("label") or edition.title()),
        "edition_rank": _int_or_none(ed.get("rank")) or 0,
        "max_tier": max_tier, "max_params_b": params,
        "features": features,
        "credits": {"balance": int(cred.get("balance") or 0), "updated": cred.get("updated")} if cred
        else {"balance": 0, "updated": None},
        "expires": lic.get("expires"), "plan": copy.deepcopy(lic.get("plan")),
        "max_devices": max_devices, "device_blocked": blocked,
        "kill": kill,
        "min_version_ok": not (isinstance(min_version, str) and version_newer(min_version, osv)),
        "update_channel": channel, "diagnostics": level, "diagnostics_locked": locked,
    }


def _not_expired(body) -> bool:
    if not isinstance(body, dict) or body.get("expires") is None:
        return True
    t = parse_time(body.get("expires"))
    return t is not None and t > time.time()


def _envelope_digest(env) -> str:
    try:
        return hashlib.sha256(json.dumps(env, sort_keys=True).encode("utf-8")).hexdigest()
    except (TypeError, ValueError):
        return ""


def _accept_doc(kind: str, env, prev_doc: dict, old_body, rejected: list) -> tuple:
    """(body in force or None, docs entry)."""
    old_body = old_body if isinstance(old_body, dict) and old_body.get("rev") and _not_expired(old_body) else None

    def kept(reason: str, digest=None) -> dict:
        return {"ok": False, "rev": old_body.get("rev") if old_body else None,
                "issued": old_body.get("issued") if old_body else None,
                "expires": old_body.get("expires") if old_body else None,
                "reason": reason, "digest": digest}

    if env is None:
        return old_body, kept("absent")
    digest = _envelope_digest(env)
    if (digest and prev_doc.get("digest") == digest and prev_doc.get("ok") is True and old_body
            and old_body.get("rev", 0) >= _rev_floor(kind)):
        return old_body, dict(prev_doc)
    body, code, reason = _check_envelope(kind, env)
    if body is None:
        if digest != prev_doc.get("digest"):
            rev = None
            try:
                rev = json.loads(env.get("payload")).get("rev") if isinstance(env, dict) else None
            except Exception:
                rev = None
            # The words go to the vendor (a root-only queue) and to the detail log; the state
            # file, which every user can read, keeps the code alone.
            rejected.append({"kind": kind, "reason": reason[:200], "rev": rev if isinstance(rev, int) else None})
            _detail("doc_" + code, f"the signed {kind} document was not taken: {reason}")
        return old_body, kept(code, digest)
    return body, {"ok": True, "rev": body.get("rev"), "issued": body.get("issued"),
                  "expires": body.get("expires"), "reason": "verified", "digest": digest}


def _clean_catalog(body: dict) -> dict:
    out = copy.deepcopy(body)
    models = out.get("models") if isinstance(out.get("models"), dict) else {}
    out["models"] = {k: v for k, v in models.items() if isinstance(k, str) and _MODEL_ID_RE.fullmatch(k)
                     and isinstance(v, dict)}
    return out


def _clean_links(raw) -> dict:
    out = {}
    if not isinstance(raw, dict):
        return out
    for aid, value in raw.items():
        if not isinstance(aid, str) or not _ARTIFACT_RE.fullmatch(aid):
            continue
        urls = [u for u in as_list(value) if isinstance(u, str) and u.startswith("https://") and host_of(u)]
        if urls:
            out[aid] = urls
    return out


def _audience_ok(aud, edition: str, osv: str) -> bool:
    if not isinstance(aud, dict):
        return True
    eds = [e for e in as_list(aud.get("editions")) if isinstance(e, str)]
    if eds and edition not in eds:
        return False
    mn, mx = aud.get("min_version"), aud.get("max_version")
    if isinstance(mn, str) and version_newer(mn, osv):
        return False
    if isinstance(mx, str) and version_newer(osv, mx):
        return False
    return True


def _normalize_notice(nid: str, n: dict, source: str) -> dict:
    sev = n.get("severity") if n.get("severity") in _SEVERITIES else "info"
    return {"id": nid, "title": _text(n.get("title"), 120), "body": _text(n.get("body"), 2000),
            "severity": sev,
            "created": n.get("created") if isinstance(n.get("created"), str) else None,
            "expires": n.get("expires") if isinstance(n.get("expires"), str) else None,
            "url": n.get("url").strip()[:2048] if isinstance(n.get("url"), str) else "",
            "url_ok": False, "url_label": _text(n.get("url_label"), 60) or "Read more",
            "popup": n.get("popup") is True, "source": source}


def _collect_notices(public: dict, rec: dict, edition: str, osv: str) -> list:
    out = []
    now = time.time()
    for source, raw in (("vendor", public.get("notices")), ("license", rec.get("notices"))):
        if not isinstance(raw, dict):
            continue
        for nid, n in raw.items():
            if not isinstance(nid, str) or not _NOTICE_ID_RE.fullmatch(nid) or not isinstance(n, dict):
                continue
            if source == "vendor" and not _audience_ok(n.get("audience"), edition, osv):
                continue
            item = _normalize_notice(nid, n, source)
            exp = parse_time(item["expires"])
            if exp is not None and exp <= now:
                continue
            out.append(item)
    return out


def keep_website(answer, licence: str = "") -> bool:
    """Keep the notices and banners of an answer of the website (spectranox_plans.fetch) as the last
    ones known; True when they differ from the ones kept before. *licence* is the fingerprint that
    was sent with the question. An answer that never came changes nothing: the last ones stay."""
    if not isinstance(answer, dict) or not isinstance(answer.get("notices"), list) \
            or not isinstance(answer.get("banners"), list):
        return False
    new = {"licence": licence, "notices": answer["notices"], "banners": answer["banners"]}
    if read_json(WEBSITE_CACHE, None) == new:
        return False
    write_json(WEBSITE_CACHE, new, mode=0o600)
    return True


def _website_messages(key_hash: str) -> tuple:
    """(notices, banners) of the last answer of the website, checked again as they are read. What
    was meant for a user or a group belongs to the license it was sent for: with another license
    it is left out until the website has answered for that one."""
    data = read_json(WEBSITE_CACHE, None)
    if not isinstance(data, dict):
        return [], []
    try:
        lib = _load_sibling("spectranox_plans")
        told, shown = lib.read_notices(data.get("notices")), lib.read_banners(data.get("banners"))
    except Exception as exc:
        _detail("website", "the messages of the website could not be read: " + _exc_text(exc))
        return [], []
    if data.get("licence") != key_hash:
        told, shown = [], [b for b in shown if b["scope"] == "all"]
    return [_normalize_notice(n["id"], n, "website") for n in told], shown


def _collect_actions(rec: dict) -> list:
    raw = rec.get("actions")
    out = []
    if not isinstance(raw, dict):
        return out
    now = time.time()
    for aid, a in raw.items():
        if not isinstance(aid, str) or not _NOTICE_ID_RE.fullmatch(aid) or not isinstance(a, dict):
            continue
        if a.get("type") not in _ACTION_TYPES:
            continue
        # An action may name one machine of the license; every other machine leaves it alone.
        target = a.get("machine")
        if target is not None and target != "" and target != _this_machine():
            continue
        exp = parse_time(a.get("expires"))
        if exp is not None and exp <= now:
            continue
        out.append({"id": aid, "type": a["type"],
                    "created": a.get("created") if isinstance(a.get("created"), str) else None,
                    "expires": a.get("expires") if isinstance(a.get("expires"), str) else None})
    out.sort(key=lambda x: (parse_time(x["created"]) or 0, x["id"]))
    return out


def _effective_policy(layers, edition_mode) -> dict:
    """The scan policy in force from its layers, widest first (global, edition, group, license,
    device).

    As before this change, a policy module that cannot be loaded at all leaves the open policy:
    without it no rule can be read or checked."""
    layers = [p if isinstance(p, dict) else {} for p in (layers or ())]
    try:
        pol = _load_sibling("spectranox_policy")
        merge = getattr(pol, "merge_policies", None)
        if callable(merge):
            eff = merge(layers, edition_mode=edition_mode)
        else:                                   # an older policy module: it knows two layers
            eff = pol.merge_policy(layers[0] if layers else {}, layers[-2] if len(layers) > 2 else {},
                                   edition_mode=edition_mode)
        if isinstance(eff, dict):
            return eff
    except Exception:
        pass
    return _open_policy()


def _effective_guardrails(layers) -> dict:
    """The vendor's AI guardrails in force from their layers (global, edition, group, license,
    device)."""
    try:
        pol = _load_sibling("spectranox_policy")
        merge = getattr(pol, "merge_guardrails", None)
        if callable(merge):
            eff = merge([g if isinstance(g, dict) else {} for g in (layers or ())])
            if isinstance(eff, dict):
                return _fill(_no_guardrails(), eff)
    except Exception:
        pass
    return _no_guardrails()


def _effective_redteam(layers) -> dict:
    """The red-team grant in force from its identity-scoped layers (group, licence, device).
    A grant, not a restriction (see spectranox_policy.merge_redteam)."""
    try:
        pol = _load_sibling("spectranox_policy")
        merge = getattr(pol, "merge_redteam", None)
        if callable(merge):
            eff = merge([g if isinstance(g, dict) else {} for g in (layers or ())])
            if isinstance(eff, dict):
                return _fill(_no_redteam(), eff)
    except Exception:
        pass
    return _no_redteam()


def _rebuild(sync=None) -> tuple:
    with _STATE_LOCK:
        old = load_state()
        base = load_config()
        public = read_json(PUBLIC_CACHE, None)
        public = public if isinstance(public, dict) else {}
        new = _default_state()
        new["sync"] = {**old["sync"], **(sync or {})}
        rejected: list = []
        docs: dict = {}

        body, docs["config"] = _accept_doc("config", public.get("config"), old["docs"].get("config") or {},
                                           old["config"], rejected)
        new["config"] = copy.deepcopy(body) if body else {}
        body, docs["catalog"] = _accept_doc("catalog", public.get("catalog"), old["docs"].get("catalog") or {},
                                            old["catalog"], rejected)
        new["catalog"] = _clean_catalog(body) if body else {"models": {}}

        rel_envs = public.get("releases") if isinstance(public.get("releases"), dict) else {}
        channels = {c for c in list(rel_envs) + list(old["releases"]) if isinstance(c, str)
                    and _CHANNEL_RE.fullmatch(c)}
        channels |= {k[len("release:"):] for k in old["docs"] if isinstance(k, str) and k.startswith("release:")
                     and _CHANNEL_RE.fullmatch(k[len("release:"):])}
        channels.add("stable")
        releases = {}
        for ch in sorted(channels):
            kind = f"release:{ch}"
            body, docs[kind] = _accept_doc(kind, rel_envs.get(ch), old["docs"].get(kind) or {},
                                           old["releases"].get(ch), rejected)
            if body:
                releases[ch] = copy.deepcopy(body)
        new["releases"] = releases
        new["docs"] = docs
        new["links"] = _clean_links(public.get("links"))

        vcfg = _vendor_cfg(base, new["config"])
        if _license_readable():
            try:
                new["license"] = _compute_license(base, vcfg)
            except Exception:
                new["license"] = copy.deepcopy(old["license"])
        else:
            new["license"] = copy.deepcopy(old["license"])
        rec = _cached_record(new["license"].get("key_hash") or "")

        new["entitlements"] = _compute_entitlements(new, base, vcfg)
        layers = record_layers(rec) if rec else {"group": {}, "license": {}, "device": {}}
        ed_layer = edition_layer(vcfg, new["entitlements"]["edition"])
        glob = public.get("policy") if isinstance(public.get("policy"), dict) else {}
        pols = [glob, ed_layer["policy"]] + [_layer_part(layers, name, "policy") for name in LAYER_NAMES]
        new["policy"] = {"global": copy.deepcopy(pols[0]), "edition": copy.deepcopy(pols[1]),
                         "group": copy.deepcopy(pols[2]), "license": copy.deepcopy(pols[3]),
                         "device": copy.deepcopy(pols[4]),
                         "effective": _effective_policy(pols, new["entitlements"]["features"].get("scope.mode"))}
        gglob = public.get("guardrails") if isinstance(public.get("guardrails"), dict) else {}
        grs = [gglob, ed_layer["guardrails"]] + [_layer_part(layers, name, "guardrails") for name in LAYER_NAMES]
        new["guardrails"] = {"global": copy.deepcopy(grs[0]), "edition": copy.deepcopy(grs[1]),
                             "group": copy.deepcopy(grs[2]), "license": copy.deepcopy(grs[3]),
                             "device": copy.deepcopy(grs[4]),
                             "effective": _effective_guardrails(grs)}
        # Red team: a per-identity GRANT, taken only from the group, licence and device layers
        # (never the global/edition ones), so it is always scoped to a named identity.
        rts = [_layer_part(layers, name, "redteam") for name in LAYER_NAMES]
        new["redteam"] = {"group": copy.deepcopy(rts[0]), "license": copy.deepcopy(rts[1]),
                          "device": copy.deepcopy(rts[2]), "effective": _effective_redteam(rts)}
        new["prices"] = price_table(vcfg, new["entitlements"]["edition"])
        new["tools"] = _tools_layer(vcfg)
        try:
            osv = guard.os_version(_guard_cfg())
        except Exception:
            osv = "1.0.0"
        told, new["banners"] = _website_messages(_active_key_hash())
        new["notices"] = _collect_notices(public, rec, new["entitlements"]["edition"], osv) + told
        # The state file carries the list as it is shown: the vendor's notices plus the ones this
        # system raises itself, each with its read mark. The pop-up agent and the bell on the top
        # bar only read this file, and must see what the Settings window sees.
        try:
            first_seen = {n.get("id"): n.get("created") for n in (old.get("notices") or [])
                          if isinstance(n, dict) and str(n.get("id", "")).startswith("sys-")}
            new["built"] = old.get("built") or utc_now()
            shown = notices(new)
            for n in shown:
                if n.get("source") == "system" and first_seen.get(n["id"]):
                    n["created"] = first_seen[n["id"]]          # when it first appeared, not "just now"
            new["notices"] = shown
        except Exception:
            pass
        new["actions"] = _collect_actions(rec)

        def lic_cmp(block):
            return {k: v for k, v in block.items() if k != "checked"}

        pairs = {"config": "config", "catalog": "catalog", "release": "releases", "links": "links",
                 "notices": "notices", "banners": "banners", "policy": "policy", "guardrails": "guardrails",
                 "redteam": "redteam",
                 "license": "license", "entitlements": "entitlements", "actions": "actions", "prices": "prices",
                 "tools": "tools"}
        changed = []
        for kind, key in pairs.items():
            a, b = old.get(key), new.get(key)
            if key == "license":
                a, b = lic_cmp(a), lic_cmp(b)
            if a != b:
                changed.append(kind)
        dirty = bool(changed) or old["docs"] != new["docs"] or old["sync"] != new["sync"] \
            or not os.path.isfile(str(STATE_PATH)) or old.get("license") != new.get("license")
        new["built"] = utc_now() if dirty or not old.get("built") else old.get("built")
        if dirty:
            try:
                write_json(STATE_PATH, new, mode=0o644)
            except OSError:
                pass                       # non-root caller: only the daemon writes state
        if rejected and _is_root():
            for item in rejected:
                try:
                    guard.report_event("control_doc_rejected", item, defer=True)
                except Exception:
                    pass
        return new, changed


def rebuild_state() -> tuple:
    """Recompute STATE_PATH from the caches and the guard license state. (state, changed kinds)."""
    return _rebuild(None)


def sync_once(what=("public", "license")) -> dict:
    """GET the public and license trees, store them, rebuild state. Never raises.

    "errors" holds fixed plain sentences (each one once) and "codes" their codes, in the same
    order: offline, server_problem, not_set_up, not_saved, disk_full, failed."""
    result = {"ok": False, "online": False, "changed": [], "errors": [], "codes": []}
    errors = result["errors"]
    started = utc_now()
    reached = False

    def problem(code: str) -> None:
        if code not in result["codes"]:
            result["codes"].append(code)
            errors.append(DB_REASONS[code])

    try:
        base = load_config()
        if not db_url():
            problem("not_set_up")
        else:
            if "public" in what:
                try:
                    tree, _etag, _changed = db_get(_clean_db_path(base.get("public_path"), "spectranox/public"))
                    reached = True
                    if not isinstance(tree, dict):
                        # Something answered, but not with the news from Spectranox (an empty
                        # answer, a list, a text): that is not "done".
                        _detail("server_problem", "sync: the public answer is not an object but "
                                                  + type(tree).__name__)
                        problem("server_problem")
                    apply_public(tree)
                except DbError as exc:
                    reached = reached or exc.status is not None
                    problem(exc.code)
                except OSError as exc:
                    _detail(_save_code(exc), f"sync: the public answer could not be stored: {_exc_text(exc)}")
                    problem(_save_code(exc))
            if "license" in what:
                key_hash = _active_key_hash()
                if key_hash:
                    lpath = _clean_db_path(_guard_cfg().get("licenses_path"), "spectranox/licenses")
                    try:
                        record, _etag, _changed = db_get(f"{lpath}/{key_hash}")
                        reached = True
                        apply_license(record, reachable=True)
                    except DbError as exc:
                        reached = reached or exc.status is not None
                        problem(exc.code)
                        try:
                            apply_license(None, reachable=False)
                        except OSError:
                            pass
                    except OSError as exc:
                        _detail(_save_code(exc), f"sync: the license answer could not be stored: {_exc_text(exc)}")
                        problem(_save_code(exc))

        sync = {"last_attempt": started, "online": reached, "source": "sync"}
        if reached and not errors:
            sync["last_ok"] = utc_now()
        _state, changed = _rebuild(sync)
        result["changed"] = changed
    except Exception as exc:
        _detail("failed", f"sync failed: {_exc_text(exc)}")
        problem("failed")
    result["online"] = reached
    result["ok"] = not errors
    return result


# --------------------------------------------------------------------------- #
# Derived views
# --------------------------------------------------------------------------- #

def _st(state) -> dict:
    return state if isinstance(state, dict) and "license" in state else load_state()


def entitlements(state=None) -> dict:
    st = _st(state)
    ent = st.get("entitlements")
    if isinstance(ent, dict) and isinstance(ent.get("features"), dict) and "licensed" in ent:
        return copy.deepcopy(ent)
    try:
        return _compute_entitlements(_fill(_default_state(), st))
    except Exception:
        return _static_entitlements()


def feature(name: str, default=None, state=None):
    return entitlements(state)["features"].get(name, default)


def scope_policy(state=None) -> dict:
    pol = _st(state).get("policy")
    eff = pol.get("effective") if isinstance(pol, dict) else None
    return copy.deepcopy(eff) if isinstance(eff, dict) else _open_policy()


def vendor_guardrails(state=None) -> dict:
    """The AI guardrails the vendor imposes on this machine: {"tools", "limits", "locks", "note",
    "active"}. They come from four layers (every device, the license's group, the license, this
    machine) and can only restrict; see spectranox_policy.merge_guardrails."""
    block = _st(state).get("guardrails")
    eff = block.get("effective") if isinstance(block, dict) else None
    return _fill(_no_guardrails(), eff) if isinstance(eff, dict) else _no_guardrails()


def redteam(uid=None, state=None) -> dict:
    """The red-team / unrestricted grant the vendor set for this identity, resolved for *uid* (the
    account the AI runs as, or None for the device as a whole):
    {"active", "scope", "set_by", "set_at", "ref"}.

    When active, the AI engine lifts the interactive confirmation / "ask" gates for this identity
    (a persistent, policy-granted --yes/auto). It is read only from the group, licence and device
    layers — never a global one — so it is always scoped to a named device or account. It never
    lifts a hard "deny" and never silences the audit log. See spectranox_policy.redteam_grant."""
    block = _st(state).get("redteam")
    eff = block.get("effective") if isinstance(block, dict) else None
    eff = eff if isinstance(eff, dict) else _no_redteam()
    try:
        pol = _load_sibling("spectranox_policy")
        grant = getattr(pol, "redteam_grant", None)
        if callable(grant):
            out = grant(eff, uid)
            if isinstance(out, dict):
                return out
    except Exception:
        pass
    return {"active": False, "scope": "", "set_by": "", "set_at": "", "ref": ""}


def prices(state=None) -> dict:
    """What costs credits on this machine: {"tools": {name: credits}, "features": {...}}."""
    table = clean_prices(_st(state).get("prices"))
    return {kind: {name: value for name, value in table[kind].items() if value > 0} for kind in PRICE_KINDS}


def price_of(kind: str, name: str, state=None) -> int:
    """Credits for one use of a tool ("tools") or a feature ("features"); 0 when it is free."""
    return int(prices(state).get(kind, {}).get(str(name or "").strip().lower(), 0))


def tools_gating(state=None) -> dict:
    """The tool on/off map the vendor publishes for this device (owner change 14):
    {"global": {id: bool}, "users": {uid: {id: bool}}}.

    The admin can turn each tool off globally or for one account; spectranox_policy.tool_status
    reads this to decide. Taken from the cached state, or worked out from the signed config when
    the state has none. An empty map leaves every tool allowed."""
    st = _st(state)
    cached = st.get("tools")
    if isinstance(cached, dict) and ("global" in cached or "users" in cached):
        return copy.deepcopy(cached)
    return _tools_layer(vendor_config(st))


# --------------------------------------------------------------------------- #
# Files the cloud owns (owner changes 10 and 15)
# --------------------------------------------------------------------------- #
# The guardrail files and the knowledge/training-data files are not editable by users: they ship
# owned by root and writable only by root (the file permissions are set where the files are
# shipped, in the build/package step, not here), and nothing in the OS offers a user a way to
# change them. They are part of what the signed update bundle from the cloud replaces, so they
# refresh on a normal OS update as the admin configures. This list is what the updater reads to
# know which vendor-managed paths to refresh. It governs only who may edit the files and how they
# refresh; the guardrail CONTENT and what it blocks are unchanged.
KNOWLEDGE_DIR = "/mnt/spectranox-knowledge"
_KNOWLEDGE_TOPIC_FILES = (
    "01_identity_and_persona.json", "02_reasoning_and_logic.json", "03_ethics_and_legalities.json",
    "04_defensive_boundaries.json", "05_guardrails_and_permissions.json",
    "06_agentic_tools_and_routing.json", "07_recon_and_hardening.json", "08_ecosystem_and_os.json",
    "09_workflows_and_procedures.json", "10_training_config_and_tests.json",
    "11_local_captures_and_memory.json",
)
CLOUD_MANAGED_GUARDRAIL_FILES = (
    "/etc/spectranox/guardrails.json",
    "/etc/spectranox/ethics-legal-policy.json",
)
CLOUD_MANAGED_KNOWLEDGE_FILES = tuple(
    f"{KNOWLEDGE_DIR}/customization/{name}" for name in _KNOWLEDGE_TOPIC_FILES
)


def cloud_managed_files(kind=None) -> list:
    """The device files the signed update bundle replaces on a normal OS update (owner changes
    10 and 15). *kind* "guardrails" or "knowledge" narrows it; by default both are returned.

    These files are root-owned and not user-editable (permissions are set where they are
    shipped); the OS offers no way to edit them, and their content and what the guardrails block
    are unchanged by this."""
    groups = {"guardrails": list(CLOUD_MANAGED_GUARDRAIL_FILES),
              "knowledge": list(CLOUD_MANAGED_KNOWLEDGE_FILES)}
    if kind in groups:
        return list(groups[kind])
    out: list = []
    for g in ("guardrails", "knowledge"):
        out.extend(groups[g])
    return out


def note_credits(balance) -> bool:
    """After the vendor's server charged this license: keep the balance it reported in the cached
    record, so every window shows it at once. The next sync brings the record itself."""
    if isinstance(balance, bool) or not isinstance(balance, int) or balance < 0:
        return False
    key_hash = _active_key_hash()
    cache = read_json(LICENSE_CACHE, {})
    if not key_hash or not isinstance(cache, dict) or cache.get("key_hash") != key_hash \
            or not isinstance(cache.get("record"), dict):
        return False
    credits = cache["record"].get("credits") if isinstance(cache["record"].get("credits"), dict) else {}
    credits = dict(credits, balance=balance, updated=utc_now())
    cache["record"] = dict(cache["record"], credits=credits)
    try:
        write_json(LICENSE_CACHE, cache, mode=0o644)
    except OSError:
        return False
    return True


def catalog(state=None) -> dict:
    body = _st(state).get("catalog")
    if isinstance(body, dict) and isinstance(body.get("models"), dict) and body.get("rev"):
        return copy.deepcopy(body)
    return {"models": {}}


def release(channel=None, state=None):
    st = _st(state)
    ch = channel or entitlements(st).get("update_channel") or "stable"
    body = (st.get("releases") or {}).get(ch) if isinstance(st.get("releases"), dict) else None
    return copy.deepcopy(body) if isinstance(body, dict) and body else None


def links(artifact_id: str, state=None) -> list:
    raw = _st(state).get("links")
    urls = raw.get(artifact_id) if isinstance(raw, dict) else None
    return [u for u in as_list(urls) if isinstance(u, str) and u.startswith("https://") and host_of(u)]


def artifact_id(*parts) -> str:
    return "--".join(re.sub(r"[^A-Za-z0-9_-]", "_", str(p)) for p in parts)


# The plans view (docs/PLANS-LIMITS-AND-OLD-VERSIONS.md, "Plans view"): where the plans are read
# from, the page that shows them on the website, and the page that sells one (the plan's id is
# put at its end). The baked config and the signed "endpoints" may name other addresses, but only
# https on PLANS_HOST or on a host the SIGNED config names in "trusted_link_hosts"; anything else
# is left out and the address before it stays. PLANS_TEST_HOSTS are for tests and the test machine.
# buy_page must also name a page: an address that is only a host ("https://spectranox.in") is
# left out, because a plan's id put at its end would go on writing the host name.
PLANS_HOST = "spectranox.in"
PLANS_ENDPOINTS = {"plans_url": "https://spectranox.in/securityos/license",
                   "plans_api": "https://spectranox.in/api/security-os.php?editions=1",
                   "buy_page": "https://spectranox.in/portal/security-os/buy/"}
PLANS_TEST_HOSTS = ("127.0.0.1", "localhost", "10.0.2.2")
PLANS_API_ENV = "SPECTRANOX_PLANS_API"
_PLANS_REFUSED: set = set()


def _plans_split(url):
    """(scheme, host) of an address that may be used for the plans at all, else None."""
    if not isinstance(url, str) or not url or len(url) > 300 or url != url.strip():
        return None
    if any(ord(ch) <= 32 or ord(ch) >= 127 or ch in "\\<>\"'`{}|^" for ch in url):
        return None
    try:
        parts = urllib.parse.urlsplit(url)
        host = (parts.hostname or "").lower().rstrip(".")
        parts.port                                     # a port that is not a number raises here
    except ValueError:
        return None
    if not host or parts.username is not None or parts.password is not None:
        return None
    return parts.scheme.lower(), host


def plans_test_address(url) -> bool:
    """True for http or https to this computer or to the host of a test machine."""
    split = _plans_split(url)
    return bool(split) and split[0] in ("http", "https") and split[1] in PLANS_TEST_HOSTS


def plans_address_ok(url, named_hosts=()) -> bool:
    """May `url` be used as plans_url, plans_api or buy_page?"""
    split = _plans_split(url)
    if not split:
        return False
    if plans_test_address(url):
        return True
    scheme, host = split
    return scheme == "https" and any(host == t or host.endswith("." + t) for t in (PLANS_HOST, *named_hosts))


def plans_buy_page_ok(url, named_hosts=()) -> bool:
    """May `url` be used as buy_page? As plans_address_ok, and it names a page of the host (a
    path with something in it) with no question mark and no "#" part, so that the id of a plan
    at its end is one more piece of the path and nothing else."""
    if not plans_address_ok(url, named_hosts) or "?" in url or "#" in url:
        return False
    try:
        path = urllib.parse.urlsplit(url).path
    except ValueError:
        return False
    return bool(path.strip("/"))


def _signed_link_hosts(st: dict) -> list:
    """The hosts the verified signed config names (never the baked file, never the guard's own)."""
    cfg = st.get("config") if isinstance(st, dict) else None
    hosts = []
    for h in as_list(cfg.get("trusted_link_hosts")) if isinstance(cfg, dict) else []:
        if isinstance(h, str) and h.strip():
            h = host_of(h) if "://" in h else h.strip().lower().strip(".")
            if h and re.fullmatch(r"[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?", h) and "." in h and h not in hosts:
                hosts.append(h)
    return hosts


def _plans_refused(key, value) -> None:
    mark = (key, repr(value)[:300])
    if mark not in _PLANS_REFUSED and len(_PLANS_REFUSED) < 64:
        _PLANS_REFUSED.add(mark)
        _detail("plans_address_refused", f"{key}: {mark[1]} is not allowed as an address for the plans")


def endpoints(state=None) -> dict:
    st = _st(state)
    g = _guard_cfg()
    lic_url = str(g.get("license_url") or "")
    ep: dict = {"buy_url": lic_url, "upgrade_url": lic_url, "credits_url": lic_url,
                "account_url": str(g.get("site_url") or ""),
                "support_url": str(g.get("support_url") or ""), "docs_url": str(g.get("docs_url") or ""),
                "privacy_url": str(g.get("privacy_url") or ""), "cloud": [], "cloud_keys": []}
    plans = dict(PLANS_ENDPOINTS)
    if plans_address_ok(lic_url):
        plans["plans_url"] = lic_url
    named = _signed_link_hosts(st)
    for layer in (load_config().get("endpoints"),
                  (st.get("config") or {}).get("endpoints") if isinstance(st.get("config"), dict) else None):
        if isinstance(layer, dict):
            ep.update({k: copy.deepcopy(v) for k, v in layer.items() if v is not None and k not in plans})
            for key in plans:
                value = layer.get(key)
                if value is None:
                    continue
                if (plans_buy_page_ok if key == "buy_page" else plans_address_ok)(value, named):
                    plans[key] = value
                else:
                    _plans_refused(key, value)
    own = os.environ.get(PLANS_API_ENV, "")
    if own:
        if plans_test_address(own):
            plans["plans_api"] = own
        else:
            _plans_refused(PLANS_API_ENV, own)
    ep.update(plans)
    ep["cloud"] = [u for u in as_list(ep.get("cloud")) if isinstance(u, str)
                   and u.startswith(("https://", "http://"))]
    ep["cloud_keys"] = [k for k in as_list(ep.get("cloud_keys")) if isinstance(k, str)]
    return ep


def _trusted_hosts(vcfg: dict) -> list:
    hosts = []
    for h in as_list(vcfg.get("trusted_link_hosts")):
        if isinstance(h, str) and h.strip():
            h = host_of(h) if "://" in h else h.strip().lower().strip(".")
            if h and h not in hosts:
                hosts.append(h)
    if not hosts:
        g = _guard_cfg()
        for key in ("site_url", "docs_url", "license_url", "support_url", "privacy_url", "verify_url",
                    "update_url"):
            h = host_of(g.get(key))
            if h and h not in hosts:
                hosts.append(h)
    return hosts


def _url_ok(url, hosts: list) -> bool:
    if not isinstance(url, str) or not url.lower().startswith("https://"):
        return False
    try:
        if urllib.parse.urlsplit(url).scheme.lower() != "https":
            return False
    except ValueError:
        return False
    h = host_of(url)
    return bool(h) and any(h == t or h.endswith("." + t) for t in hosts)


def url_trusted(url, state=None) -> bool:
    """True when *url* may be shown as a clickable link (https on a trusted vendor host)."""
    return _url_ok(url, _trusted_hosts(vendor_config(_st(state))))


def _license_days_left(expires) -> float | None:
    if not isinstance(expires, str):
        return None
    t = parse_time(expires)
    if t is None:
        return None
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", expires.strip()):
        t += 86400                      # a plain date is valid through that day
    return (t - time.time()) / 86400.0


def computers_page(eps: dict) -> str:
    """The person's own page of the website with the list of their computers, or the account page."""
    buy = str(eps.get("buy_page") or "").rstrip("/")
    return buy[:-len("/buy")] + "#computers" if buy.endswith("/buy") else str(eps.get("account_url") or "")


def _system_notices(st: dict, vcfg: dict) -> list:
    ent = entitlements(st)
    lic = st.get("license") or {}
    created = st.get("built") or utc_now()
    eps = endpoints(st)
    g = _guard_cfg()
    try:
        osv = guard.os_version(g)
    except Exception:
        osv = "1.0.0"
    out = []

    def add(nid, title, body, severity, url="", url_label="", popup=True):
        # These are the events a user must not miss (license revoked, update ready, credits used
        # up), so each one pops up once per session until it is read.
        out.append({"id": nid, "title": title[:120], "body": body[:2000], "severity": severity,
                    "created": created, "expires": None, "url": url, "url_ok": False,
                    "url_label": url_label or "Read more", "popup": popup, "source": "system"})

    rel = release(ent.get("update_channel"), st)
    if rel and isinstance(rel.get("version"), str) and version_newer(rel["version"], osv):
        v = re.sub(r"[^A-Za-z0-9._-]", "_", rel["version"])[:40]
        notes = _text(rel.get("notes"), 2000)
        add(f"sys-update-{v}", f"Update available: Spectranox OS {v}",
            notes or f"Version {v} is ready to install. You are running {osv}.",
            "warning" if rel.get("mandatory") is True else "info")
    if not ent.get("min_version_ok", True):
        add("sys-update-required", "Update required",
            f"This version ({osv}) is no longer supported by the vendor. Install the latest update "
            "to keep online features working.", "critical", popup=True)
    status = ent.get("status")
    if status == "active":
        days = _license_days_left(ent.get("expires"))
        if days is not None and 0 < days <= 14:
            add("sys-license-expiring", "License expires soon",
                f"Your license ends on {str(ent.get('expires'))[:10]} ({int(days) or 1} day(s) left). "
                "Renew it to keep the AI features.", "warning", eps.get("buy_url", ""), "Renew")
    texts = {
        "revoked": ("License revoked", "This license was revoked. The AI assistant and model downloads are "
                    "switched off. Contact support or buy a new license."),
        "expired": ("License expired", "This license has expired. The AI assistant and model downloads are "
                    "switched off until it is renewed."),
        "suspended": ("License suspended", "This license is suspended by the vendor. The AI assistant and "
                      "model downloads are switched off."),
        "stale": ("License check overdue", "This computer has been offline too long for a license check. "
                  "Connect to the internet; the AI features return after the next successful check."),
    }
    code = ent.get("license_code") if status == "revoked" else ""
    if code == "device_limit":
        add("sys-license-limit", "Too many computers",
            f"{ent.get('status_reason')} Get a bigger plan, or remove an old computer in Settings > License. "
            "Until then the AI assistant and model downloads are off on this computer.",
            "critical", eps.get("upgrade_url", ""), "Upgrade")
    elif code == "device_removed":
        add("sys-license-removed", "This computer was removed",
            f"{ent.get('status_reason')} Until then the AI assistant and model downloads are off on it.",
            "critical", computers_page(eps), "Manage my computers")
    elif status in texts:
        title, body = texts[status]
        reason = str(ent.get("status_reason") or "")
        if reason and status == "suspended":
            body += f" Reason: {reason[:300]}"
        add(f"sys-license-{status}", title, body, "warning" if status == "stale" else "critical",
            eps.get("buy_url", ""), "Get a license")
    if ent.get("device_blocked"):
        add("sys-device-blocked", "This device is blocked",
            "The license owner or the vendor blocked this device. The AI assistant and model downloads are "
            "switched off on it.", "critical", eps.get("support_url", ""), "Contact support")
    if lic.get("credits") is not None and _selected_online_provider(_ai_settings()) == "spectranox":
        bal = (ent.get("credits") or {}).get("balance", 0)
        if bal <= 0:
            add("sys-credits-out", "Spectranox Cloud credits used up",
                "There are no credits left for Spectranox Cloud. Add credits, or switch to an offline model "
                "in AI Settings.", "critical", eps.get("credits_url", ""), "Add credits")
        elif bal <= 10:
            add("sys-credits-low", "Spectranox Cloud credits are low",
                f"{bal} credit(s) left for Spectranox Cloud.", "warning", eps.get("credits_url", ""),
                "Add credits")
    banner = vcfg.get("banner")
    if isinstance(banner, dict) and isinstance(banner.get("text"), str) and banner["text"].strip():
        sev = banner.get("severity") if banner.get("severity") in _SEVERITIES else "info"
        add("sys-banner", "Message from Spectranox", banner["text"].strip(), sev)
    return out


def notices(state=None, include_read=True) -> list:
    """Vendor, license and system notices; unread critical first, then newest first."""
    st = _st(state)
    vcfg = vendor_config(st)
    hosts = _trusted_hosts(vcfg)
    now = time.time()
    stored = [dict(n) for n in (st.get("notices") or []) if isinstance(n, dict) and isinstance(n.get("id"), str)]
    items = [n for n in stored if n.get("source") != "system"]
    try:
        fresh = _system_notices(st, vcfg)           # worked out now; a stored copy may be out of date
        seen_at = {n["id"]: n.get("created") for n in stored if n.get("source") == "system"}
        for n in fresh:
            if seen_at.get(n["id"]):
                n["created"] = seen_at[n["id"]]
        items += fresh
    except Exception:
        pass
    data = read_json(READ_PATH, {})
    reads = data.get("read") if isinstance(data, dict) and isinstance(data.get("read"), dict) else {}
    out, seen = [], set()
    for n in items:
        if n["id"] in seen:
            continue
        seen.add(n["id"])
        exp = parse_time(n.get("expires"))
        if exp is not None and exp <= now:
            continue
        n["title"] = _text(n.get("title"), 120)
        n["body"] = _text(n.get("body"), 2000)
        if n.get("severity") not in _SEVERITIES:
            n["severity"] = "info"
        n["url_ok"] = _url_ok(n.get("url"), hosts)
        n["read"] = n["id"] in reads
        if not include_read and n["read"]:
            continue
        out.append(n)
    out.sort(key=lambda n: (0 if (not n["read"] and n["severity"] == "critical") else 1,
                            -(parse_time(n.get("created")) or 0.0)))
    return out


def banners(state=None, place: str = "") -> list:
    """The banners of the website that one screen shows now ("plans", "licence" or "desktop"),
    the first one first. [] when there are none or they cannot be read."""
    try:
        return _load_sibling("spectranox_plans").banners_at(_st(state).get("banners"), place)
    except Exception as exc:
        _detail("website", "the banners could not be read: " + _exc_text(exc))
        return []


def unread_count(state=None) -> int:
    return len(notices(state, include_read=False))


def ack_notice(notice_id: str) -> None:
    """Mark one notice (or "all") as read."""
    try:
        nid = str(notice_id or "")[:100]
        if not nid:
            return
        ids = [n["id"] for n in notices(include_read=True)] if nid == "all" else [nid]
        data = read_json(READ_PATH, {})
        reads = data.get("read") if isinstance(data, dict) and isinstance(data.get("read"), dict) else {}
        now = utc_now()
        for i in ids:
            reads.setdefault(i, now)
        if len(reads) > 1000:
            reads = dict(sorted(reads.items(), key=lambda kv: str(kv[1]))[-1000:])
        try:
            write_json(READ_PATH, {"read": reads})
        except OSError:
            if not _is_root():
                try:
                    call("notices.ack", {"id": nid}, timeout=5.0)
                except Exception:
                    pass
            return
        if _is_root():
            try:
                _rebuild(None)              # the state file shows the read mark at once
            except Exception:
                pass
    except Exception:
        pass


def pending_actions(state=None) -> list:
    st = _st(state)
    data = read_json(ACTIONS_DONE_PATH, {})
    done = data.get("done") if isinstance(data, dict) and isinstance(data.get("done"), dict) else {}
    now = time.time()
    out = []
    for a in st.get("actions") or []:
        if not isinstance(a, dict) or a.get("id") in done:
            continue
        exp = parse_time(a.get("expires"))
        if exp is not None and exp <= now:
            continue
        out.append(dict(a))
    return out


def mark_action_done(action_id) -> None:
    try:
        aid = str(action_id or "")[:64]
        if not aid:
            return
        data = read_json(ACTIONS_DONE_PATH, {})
        done = data.get("done") if isinstance(data, dict) and isinstance(data.get("done"), dict) else {}
        done[aid] = utc_now()
        if len(done) > 500:
            done = dict(sorted(done.items(), key=lambda kv: str(kv[1]))[-500:])
        write_json(ACTIONS_DONE_PATH, {"done": done})
    except Exception:
        pass


# --------------------------------------------------------------------------- #
# Telemetry
# --------------------------------------------------------------------------- #

_FILE_EXTS = {"py", "json", "txt", "log", "pem", "sh", "gguf", "conf", "cfg", "yaml", "yml", "html", "js",
              "so", "md", "tmp", "lock", "sock", "sig", "zst", "tar", "gz", "xz", "iso", "deb", "service",
              "desktop", "ini", "csv", "db", "pid", "bin", "img", "png", "jpg", "svg", "css", "toml", "pyc",
              "safetensors", "modelfile", "jsonl", "socket", "target", "timer"}

_RE_URL = re.compile(r"\b[A-Za-z][A-Za-z0-9+.-]{1,15}://[^\s'\"<>]+")
_RE_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_RE_LICENSE = re.compile(r"\b[A-Za-z0-9]{5}(?:-[A-Za-z0-9]{5}){4}\b")
_RE_SECRET = re.compile(r"\b(?:sk|pk|rk|spx1)[-_.][A-Za-z0-9_.\-]{6,}")
_RE_HOME = re.compile(r"/home/[^/\s'\"]+")
_RE_ROOT = re.compile(r"(?<![\w/.-])/root(?:/[^\s'\"]*)?")
_RE_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?(?![\d.])")
_RE_IPV6 = re.compile(r"(?<![0-9A-Za-z:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Za-z:])")
_RE_HOST = re.compile(r"(?<![\w.-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}(?![\w-])")
_RE_HEX = re.compile(r"\b[0-9A-Fa-f]{24,}\b")
_RE_B64 = re.compile(r"[A-Za-z0-9+/_-]{32,}={0,2}")


def _ipv6_sub(m) -> str:
    s = m.group(0)
    if not re.search(r"[0-9A-Fa-f]", s):
        return s
    if "::" in s or s.count(":") >= 4:
        return "<ip>"
    return s


def _host_sub(m) -> str:
    s = m.group(0)
    return s if s.rsplit(".", 1)[-1].lower() in _FILE_EXTS else "<host>"


def _b64_sub(m) -> str:
    s = m.group(0)
    if re.search(r"\d", s) and re.search(r"[A-Z]", s) and re.search(r"[a-z]", s):
        return "<token>"
    return s


def sanitize_text(text: str, limit: int = 500) -> str:
    """Remove addresses, host names, e-mail addresses, home paths and key-like tokens; then truncate."""
    s = text if isinstance(text, str) else str(text if text is not None else "")
    s = s.replace("\x00", "")
    s = _RE_URL.sub("<url>", s)
    s = _RE_EMAIL.sub("<email>", s)
    s = _RE_LICENSE.sub("<key>", s)
    s = _RE_SECRET.sub("<secret>", s)
    s = _RE_HOME.sub("/home/<user>", s)
    s = _RE_ROOT.sub("/root/<path>", s)
    s = _RE_IPV4.sub("<ip>", s)
    s = _RE_IPV6.sub(_ipv6_sub, s)
    s = _RE_HOST.sub(_host_sub, s)
    s = _RE_HEX.sub("<hex>", s)
    s = _RE_B64.sub(_b64_sub, s)
    try:
        limit = max(0, int(limit))
    except (TypeError, ValueError):
        limit = 500
    return s[:limit]


def diagnostics_level(state=None) -> str:
    """"off" | "errors" | "full" after the license policy, the user's choice and the vendor config."""
    try:
        st = _st(state)
        return _diag(vendor_config(st), st.get("license") or {}, entitlements(st).get("features") or {},
                     _ai_settings())[0]
    except Exception:
        return "errors"


def _rate_check(fp: str, commit: bool) -> tuple:
    now = time.time()
    data = read_json(ERRORS_RATE_PATH, {})
    events = []
    for item in (data.get("events") if isinstance(data, dict) and isinstance(data.get("events"), list) else []):
        if (isinstance(item, list) and len(item) == 2 and isinstance(item[0], (int, float))
                and isinstance(item[1], str) and now - item[0] < 86400):
            events.append(item)
    if sum(1 for _t, f in events if f == fp) >= 3:
        return False, "repeated"
    if len(events) >= 30:
        return False, "limit"
    if commit:
        events.append([now, fp])
        try:
            write_json(ERRORS_RATE_PATH, {"events": events})
        except OSError:
            pass
    return True, ""


def _safe_context(context) -> dict:
    out = {}
    if not isinstance(context, dict):
        return out
    for k, v in list(context.items())[:10]:
        key = re.sub(r"[^A-Za-z0-9_.-]", "_", str(k))[:40]
        if isinstance(v, bool) or v is None or isinstance(v, (int, float)):
            out[key] = v
        elif isinstance(v, str):
            out[key] = sanitize_text(v, 100)
    return out


def _who() -> dict:
    st = load_state()
    ent = entitlements(st)
    mode, tier = _ai_mode_tier(_ai_settings())
    return {"edition": ent.get("edition"), "mode": mode, "tier": tier,
            "key_hash": st["license"].get("key_hash") or ""}


def _error_record(component, exc=None, message: str = "", context=None) -> dict:
    comp = re.sub(r"[^A-Za-z0-9_.-]", "_", str(component or "unknown"))[:64]
    etype = type(exc).__name__ if exc is not None else "Message"
    frames = []
    tb = getattr(exc, "__traceback__", None) if exc is not None else None
    if tb is not None:
        for fs in traceback.extract_tb(tb)[-8:]:
            frames.append([os.path.basename(fs.filename or ""), str(fs.name or ""), int(fs.lineno or 0)])
    text = message or (str(exc) if exc is not None else "")
    fp = hashlib.sha256(json.dumps([comp, etype, frames]).encode("utf-8")).hexdigest()[:16]
    who = _who()
    record = {"component": comp, "type": etype, "message": sanitize_text(text, 300), "where": frames,
              "fingerprint": fp, "edition": who["edition"], "mode": who["mode"], "tier": who["tier"],
              "python": platform.python_version(), "key_hash": who["key_hash"]}
    ctx = _safe_context(context)
    if ctx:
        record["context"] = ctx
    return record


def queue_error_record(record: dict) -> dict:
    """Queue an error record (built by report_error, possibly in another process) as root.

    Every field is re-checked here because the record may come from an unprivileged caller."""
    if not isinstance(record, dict):
        return _not_queued("bad_record", MSG_REPORT_UNREADABLE)
    if diagnostics_level() == "off":
        return _not_queued("diagnostics_off", MSG_REPORT_OFF)
    frames = []
    for f in (record.get("where") if isinstance(record.get("where"), list) else [])[:8]:
        if isinstance(f, list) and len(f) == 3:
            frames.append([os.path.basename(str(f[0]))[:80], str(f[1])[:80],
                           f[2] if isinstance(f[2], int) and not isinstance(f[2], bool) else 0])
    comp = re.sub(r"[^A-Za-z0-9_.-]", "_", str(record.get("component") or "unknown"))[:64]
    etype = re.sub(r"[^A-Za-z0-9_.]", "_", str(record.get("type") or "Message"))[:64]
    fp = hashlib.sha256(json.dumps([comp, etype, frames]).encode("utf-8")).hexdigest()[:16]
    who = _who()
    clean = {"component": comp, "type": etype, "message": sanitize_text(record.get("message") or "", 300),
             "where": frames, "fingerprint": fp, "edition": who["edition"], "mode": who["mode"],
             "tier": who["tier"], "python": str(record.get("python") or platform.python_version())[:16],
             "key_hash": who["key_hash"]}
    ctx = _safe_context(record.get("context"))
    if ctx:
        clean["context"] = ctx
    allowed, why = _rate_check(fp, commit=True)
    if not allowed:
        return _not_queued(why, _RATE_REASONS[why], fingerprint=fp)
    if not _stored(guard.report_event("client_error", clean, defer=True), "report"):
        return _not_queued("not_saved", MSG_REPORT_FAILED, fingerprint=fp)
    return {"queued": True, "fingerprint": fp}


_RATE_REASONS = {"repeated": MSG_REPORT_REPEATED, "limit": MSG_REPORT_LIMIT}


def _not_queued(code: str, reason: str, **more) -> dict:
    """The answer for something that was not queued: a code and one fixed plain sentence."""
    out = {"queued": False, "code": code, "reason": reason}
    out.update(more)
    return out


def _stored(answer, what: str) -> bool:
    """False when the guard says it could not keep the event (a full disk, no rights). The
    guard's own words for it hold a path: they go to the detail log."""
    if isinstance(answer, dict) and "spooled" in answer and answer.get("spooled") is None:
        _detail("not_saved", f"the {what} could not be stored: {answer.get('error') or 'no reason given'}")
        return False
    return True


def _hand_off(op: str, args: dict, failed: str = MSG_REPORT_FAILED) -> dict:
    """Give a record to the root service. *failed*: the sentence for "it did not work"."""
    try:
        res = call(op, args, timeout=5.0)
    except ControlUnavailable:
        return _not_queued("service_down", MSG_SERVICE_DOWN)
    except ControlError as exc:
        # The service's own sentence is fixed and plain; it says why it refused.
        return _not_queued(exc.code, exc.message)
    except Exception as exc:
        _detail("failed", f"handing {op} to the service failed: {_exc_text(exc)}")
        return _not_queued("failed", failed)
    return res if isinstance(res, dict) else {"queued": True}


def report_error(component: str, exc=None, message: str = "", context=None) -> dict:
    """Queue a sanitized client_error event; never raises."""
    try:
        if diagnostics_level() == "off":
            return _not_queued("diagnostics_off", MSG_REPORT_OFF)
        record = _error_record(component, exc, message, context)
        allowed, why = _rate_check(record["fingerprint"], commit=False)
        if not allowed:
            return _not_queued(why, _RATE_REASONS[why], fingerprint=record["fingerprint"])
        if not _is_root():
            return _hand_off("telemetry.error", {"record": record, "component": record["component"],
                                                 "message": record["message"], "type": record["type"]})
        return queue_error_record(record)
    except Exception as e:
        _detail("failed", f"an error report could not be made: {_exc_text(e)}")
        return _not_queued("failed", MSG_REPORT_FAILED)


def send_feedback(text: str, category: str = "general", rating=None, include_diagnostics: bool = False,
                  contact: str = "") -> dict:
    """Queue user feedback (allowed at every diagnostics level); never raises.

    {"queued": True}, or {"queued": False, "code", "reason"}: the reason is one fixed plain
    sentence. It is "queued" only when the feedback really was stored."""
    try:
        body = text.strip() if isinstance(text, str) else ""
        if not body:
            return _not_queued("empty", MSG_FEEDBACK_EMPTY)
        body = body[:4000]
        cat = category if category in _FEEDBACK_CATEGORIES else "general"
        rate = rating if isinstance(rating, int) and not isinstance(rating, bool) and 1 <= rating <= 5 else None
        who_contact = contact.strip()[:120] if isinstance(contact, str) else ""
        if not _is_root():
            return _hand_off("feedback.send", {"text": body, "category": cat, "rating": rate,
                                               "include_diagnostics": bool(include_diagnostics),
                                               "contact": who_contact}, MSG_FEEDBACK_NOT_SAVED)
        who = _who()
        try:
            version = guard.os_version(_guard_cfg())
        except Exception:
            version = ""
        record = {"text": body, "category": cat, "rating": rate, "contact": who_contact,
                  "edition": who["edition"], "mode": who["mode"], "tier": who["tier"], "version": version,
                  "key_hash": who["key_hash"]}
        if include_diagnostics:
            record["diagnostics"] = diagnostics_snapshot()
        if not _stored(guard.report_event("feedback", record, defer=True), "feedback"):
            return _not_queued("not_saved", MSG_FEEDBACK_NOT_SAVED)
        return {"queued": True}
    except Exception as e:
        _detail("failed", f"the feedback could not be queued: {_exc_text(e)}")
        return _not_queued("failed", MSG_FEEDBACK_NOT_SAVED)


def _small_tree(value, depth: int = 0):
    if depth > 3:
        return None
    if isinstance(value, bool) or value is None or isinstance(value, (int, float)):
        return value
    if isinstance(value, str):
        return sanitize_text(value, 120)
    if isinstance(value, dict):
        return {re.sub(r"[^A-Za-z0-9_.-]", "_", str(k))[:40]: _small_tree(v, depth + 1)
                for k, v in list(value.items())[:30]}
    if isinstance(value, (list, tuple)):
        return [_small_tree(v, depth + 1) for v in list(value)[:10]]
    return None


def _hardware_summary():
    try:
        hw = _load_sibling("spectranox_hardware")
    except Exception:
        return None
    for name in ("summary", "hardware_summary", "detect", "probe"):
        fn = getattr(hw, name, None)
        if callable(fn):
            try:
                return _small_tree(fn())
            except Exception:
                return None
    return None


def diagnostics_snapshot() -> dict:
    """Versions, edition, AI mode and tier, hardware summary, integrity and document revs.
    No secrets, no user data."""
    st = load_state()
    ent = entitlements(st)
    mode, tier = _ai_mode_tier(_ai_settings())
    g = _guard_cfg()
    try:
        osv = guard.os_version(g)
    except Exception:
        osv = ""
    status = read_json(STATUS_PATH, {})
    status = status if isinstance(status, dict) else {}
    integrity = status.get("integrity_ok")
    return {
        "control_version": VERSION, "guard_version": str(getattr(guard, "VERSION", "")),
        "os_version": osv, "python": platform.python_version(), "arch": platform.machine(),
        "edition": ent.get("edition"), "status": ent.get("status"), "licensed": ent.get("licensed"),
        "max_tier": ent.get("max_tier"), "mode": mode, "tier": tier,
        "diagnostics": diagnostics_level(st),
        "hardware": _hardware_summary(),
        "integrity_ok": integrity if isinstance(integrity, bool) else None,
        "docs": {k: (v.get("rev") if isinstance(v, dict) else None) for k, v in (st.get("docs") or {}).items()},
        "sync": {"online": st["sync"].get("online"), "last_ok": st["sync"].get("last_ok")},
    }


def scope_wrappers_state(state=None) -> str:
    """What the presence record says about the tool wrappers that enforce the scan policy.

    "" when the policy needs none (anything may be scanned, or only the AI is checked); "ok";
    "off" when they were switched off on this machine; "missing" when a wrapper that the image
    shipped is no longer in place; "none" when the image was built without wrappers. The list of
    shipped wrappers is in the signed file list."""
    try:
        policy = scope_policy(state)
        restricted = policy.get("mode") in ("allowlist", "blocklist") or bool(policy.get("block"))
        if not restricted or policy.get("enforcement") not in ("tools", "network"):
            return ""
        if os.path.exists(os.path.join(str(ETC_DIR), "scope-shims.off")):
            return "off"
        bin_dir = os.environ.get("SPECTRANOX_SCOPE_BIN", "/usr/local/bin")
        with open(os.path.join(str(LIB_DIR), "scope-shims.list"), "r", encoding="utf-8") as fh:
            names = [line.strip() for line in fh if re.fullmatch(r"[A-Za-z0-9._+-]{1,64}", line.strip())]
        if not names:
            return "none"           # this image was built without wrappers
        for name in names:
            link = os.path.join(bin_dir, name)
            if not (os.path.islink(link) and os.path.basename(os.readlink(link)) == "spectranox-scope"):
                return "missing"
        return "ok"
    except OSError:
        return "missing"            # no list at all: the wrappers cannot be vouched for
    except Exception:
        return ""


# What the database rules accept in a presence record: field -> longest string.
PRESENCE_STRING_MAX = {"ts": 40, "version": 40, "edition": 32, "mode": 32, "tier": 16}
PRESENCE_SCOPES = ("ok", "off", "missing", "none")


def _presence_record(ts, version, edition, mode, tier, live, scope) -> dict:
    """The presence record bounded to what the rules accept (firebase-rules.json):
    strings cut to their limit, live a boolean, scope one of ok/off/missing/none.
    A field whose value is None, or not a string where a string is required, is
    left out."""
    record = {}
    for name, value in (("ts", ts), ("version", version), ("edition", edition), ("mode", mode), ("tier", tier)):
        if isinstance(value, str):
            record[name] = guard._cut16(value, PRESENCE_STRING_MAX[name])
    if isinstance(live, bool):
        record["live"] = live
    if isinstance(scope, str) and scope in PRESENCE_SCOPES:
        record["scope"] = scope
    return record


def heartbeat() -> dict:
    """Queue the presence record (licensed machines only; root only)."""
    try:
        st = load_state()
        ent = entitlements(st)
        if diagnostics_level(st) == "off":
            return _not_queued("diagnostics_off", MSG_REPORT_OFF)
        if not ent.get("licensed"):
            return _not_queued("no_license", "No license is active on this computer.")
        if not _is_root():
            return _not_queued("not_service", "Only the Spectranox settings service sends this.")
        key_hash = st["license"].get("key_hash") or ""
        if not _KEY_HASH_RE.fullmatch(key_hash):
            return _not_queued("no_license", "No license is active on this computer.")
        machine = re.sub(r"[^0-9A-Za-z]", "", str(guard.machine_id()))
        mode, tier = _ai_mode_tier(_ai_settings())
        try:
            live = bool(guard.is_live_boot())
        except Exception:
            live = False
        payload = _presence_record(utc_now(), guard.os_version(_guard_cfg()), ent.get("edition"),
                                   mode, tier, live, scope_wrappers_state(st))
        base = _clean_db_path(load_config().get("presence_path"), "spectranox/presence")
        guard._queue_put(f"{base}/{key_hash}/{machine}", payload)
        return {"queued": True}
    except Exception as e:
        _detail("failed", f"the presence record could not be queued: {_exc_text(e)}")
        return _not_queued("failed", MSG_REPORT_FAILED)


# --------------------------------------------------------------------------- #
# Daemon client
# --------------------------------------------------------------------------- #

class ControlUnavailable(Exception):
    """The root service is not there. The text is one fixed plain sentence, safe to show."""

    code = "service_down"

    def __init__(self, message: str = ""):
        super().__init__(message or MSG_SERVICE_DOWN)
        self.message = str(message or MSG_SERVICE_DOWN)


class ControlError(Exception):
    """The root service answered "no". *code* is for programs; *message* is the service's own
    fixed plain sentence, safe to show as it is."""

    def __init__(self, code: str = "error", message: str = ""):
        super().__init__(message or MSG_FAILED)
        self.code = str(code)
        self.message = str(message or MSG_FAILED)


def call(op: str, args=None, timeout: float = 15.0):
    """One JSON-line request to the control daemon; returns its result.

    Raises ControlUnavailable (the service is not running) or ControlError (it said no, did
    not answer in time, or its answer could not be read). Their texts are fixed sentences: the
    socket's path and the system's own error text go to the root-only detail log."""
    if not hasattr(socket, "AF_UNIX"):
        raise ControlUnavailable()
    path = str(SOCKET_PATH)
    if not os.path.exists(path):
        raise ControlUnavailable()
    try:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    except OSError as exc:
        _detail("service_down", f"{op}: no local socket could be made: {_exc_text(exc)}")
        raise ControlUnavailable() from None
    buf = b""
    with sock:
        sock.settimeout(timeout)
        try:
            sock.connect(path)
        except OSError as exc:
            _detail("service_down", f"{op}: {path} refused the connection: {_exc_text(exc)}")
            raise ControlUnavailable() from None
        try:
            sock.sendall((json.dumps({"op": str(op), "args": args if args is not None else {}}) + "\n")
                         .encode("utf-8"))
            while b"\n" not in buf:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                buf += chunk
                if len(buf) > MAX_DB_BYTES:
                    raise ControlError("too_large", MSG_SERVICE_ANSWER)
        except (socket.timeout, TimeoutError):
            raise ControlError("timeout", MSG_SERVICE_SLOW) from None
        except OSError as exc:
            _detail("service_down", f"{op}: the connection to {path} failed: {_exc_text(exc)}")
            raise ControlUnavailable() from None
    try:
        reply = json.loads(buf.split(b"\n", 1)[0].decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise ControlError("bad_reply", MSG_SERVICE_ANSWER) from None
    if not isinstance(reply, dict):
        raise ControlError("bad_reply", MSG_SERVICE_ANSWER)
    if reply.get("ok") is True:
        return reply.get("result")
    raise ControlError(str(reply.get("code") or "error"), str(reply.get("error") or MSG_FAILED))
