#!/usr/bin/env python3
"""
Spectranox AI settings
======================

The settings store of the AI assistant and the decision of which model backend it uses:

- on this device (the built-in Ollama engine and the vendor's catalog models),
- another AI server on the local network (Ollama or an OpenAI-compatible server),
- Spectranox Cloud (the vendor gateway, signed in with a token derived from the license key),
- OpenAI, Claude (Anthropic) or a custom server with the user's own API key.

Files (paths come from spectranox_control so one patch in a test moves everything):
  AI_SETTINGS_PATH  ai.json       0644  the choices below, never a secret
  SECRETS_PATH      secrets.json  0600  provider API keys and the cloud sign-in token

Nothing changes for a user who never opened the settings: while no settings file exists,
resolve_backend() answers with the legacy backend and the assistant keeps its own detection.
The license gate is the one rule that applies even then.

Python standard library only. Nothing here raises to the caller for bad data; a failure is a
dict with a code, a plain error sentence and a plain fix sentence.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import importlib.util
import ipaddress
import json
import os
import re
import secrets as _secrets_mod
import socket
import sys
import threading
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request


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


hub = _load_sibling("spectranox_control")
guard = _load_sibling("spectranox_guard")


def _optional(name: str):
    """A sibling module that may be missing or broken: None then."""
    try:
        return _load_sibling(name)
    except Exception:
        return None


def _detail(code, detail="") -> None:
    """Keep the detail of a fault for root (the root-only detail log, docs/ERROR-MESSAGES.md).
    Never raises. A message for a person never holds it."""
    try:
        guard.detail_log("ai-settings", code, detail)
    except Exception:
        pass


def _exc_text(exc) -> str:
    """Kind and text of an exception, for the detail log only."""
    return f"{type(exc).__name__}: {exc}"


# --------------------------------------------------------------------------- #
# Constants
# --------------------------------------------------------------------------- #

SCHEMA = 1
DEFAULT_SETTINGS = {
    "schema": 1, "configured": False,
    "mode": "offline",
    "offline": {"source": "auto",
                "tier": "auto",
                "model": "",
                "server": {"kind": "ollama", "base_url": "", "model": ""},
                "num_ctx": 0, "keep_alive": ""},
    "online": {"provider": "spectranox",
               "fallback_offline": True},
    "providers": {"spectranox": {"model": "auto"},
                  "openai": {"base_url": "", "model": ""},
                  "anthropic": {"base_url": "", "model": "", "effort": ""},
                  "custom": {"kind": "openai", "base_url": "", "model": "", "label": "",
                             "allow_insecure": False}},
    "diagnostics": "default",
    "models_dir": "",
    # Owner change 2 (training opt-in): off until the person ticks the box on the Privacy page.
    # Ticking it only records consent on this computer; nothing is sent from the OS.
    "training_opt_in": False,
    "updated": None,
}

BUILTIN_URL = "http://127.0.0.1:11434"
MAX_TOKENS = 16000
TEXT_LIMIT = 200
KEY_LIMIT = 4096
LOCAL_SERVER_NAMES = ("localhost", "ollama", "10.0.2.2")
BAD_LICENSE_STATUSES = ("revoked", "expired", "stale", "suspended")
SECRET_PROVIDERS = ("openai", "anthropic", "custom")
ONLINE_PROVIDERS = ("spectranox", "openai", "anthropic", "custom")
HELLO_CACHE_SEC = 6 * 3600
HELLO_TIMEOUT = 5.0
RESOLVE_TIMEOUT = 3.0
CLOUD_TOKEN_MSG = b"spectranox-cloud-v1"
DEFAULT_ANTHROPIC_VERSION = "2026-10-21"

_READ_ONLY_KEYS = ("schema", "configured", "updated")
_SECRETS_LOCK = threading.Lock()
_HELLO_CACHE: dict = {}          # gateway base URL -> time it passed the hello check

_SOURCE_LABELS = {"builtin": "On this device", "local_server": "Local AI server"}


# --------------------------------------------------------------------------- #
# Validation
# --------------------------------------------------------------------------- #

def _clean_text(value, limit: int = TEXT_LIMIT):
    """(ok, text, why) for a short user string without control characters."""
    if not isinstance(value, str):
        return False, None, "must be text"
    text = value.strip()
    if len(text) > limit:
        return False, None, f"is longer than {limit} characters"
    for ch in text:
        if unicodedata.category(ch) in ("Cc", "Cf", "Zl", "Zp"):
            return False, None, "contains control characters"
    return True, text, ""


def _v_text(value):
    return _clean_text(value)


def _v_choice(*choices):
    def check(value):
        if isinstance(value, str) and value in choices:
            return True, value, ""
        return False, None, "must be one of " + ", ".join(choices)
    return check


def _v_bool(value):
    if isinstance(value, bool):
        return True, value, ""
    return False, None, "must be true or false"


def _v_num_ctx(value):
    if isinstance(value, bool) or not isinstance(value, int):
        return False, None, "must be a whole number"
    if value == 0 or 512 <= value <= 1048576:
        return True, value, ""
    return False, None, "must be 0 (automatic) or between 512 and 1048576"


_KEEP_ALIVE_RE = re.compile(r"-1|0|\d{1,6}(?:ms|s|m|h)?")


def _v_keep_alive(value):
    ok, text, why = _clean_text(value, 16)
    if not ok:
        return ok, text, why
    if text == "" or _KEEP_ALIVE_RE.fullmatch(text):
        return True, text, ""
    return False, None, 'must look like "5m", "1h", "300" or "-1"'


def check_url(value):
    """(ok, url, why): "" or an http/https URL with a host and no user name or password in it."""
    ok, text, why = _clean_text(value)
    if not ok:
        return ok, text, why
    if text == "":
        return True, "", ""
    if any(ch.isspace() for ch in text):
        return False, None, "must not contain spaces"
    try:
        parts = urllib.parse.urlsplit(text)
        port = parts.port            # raises ValueError for a bad port
    except ValueError:
        return False, None, "is not a valid web address"
    del port
    if parts.scheme.lower() not in ("http", "https"):
        return False, None, 'must start with "http://" or "https://"'
    if not parts.hostname:
        return False, None, "has no server name"
    if "@" in parts.netloc:
        return False, None, "must not contain a user name or password (save the key separately)"
    return True, text.rstrip("/"), ""


def _v_tier(allow_auto: bool = True):
    def check(value):
        if allow_auto and value == "auto":
            return True, "auto", ""
        if isinstance(value, str) and len(value) <= 16:
            try:
                tid = hub.normalize_tier(value)
            except Exception:
                tid = None
            if tid:
                return True, tid, ""
        return False, None, 'must be "auto" or a model size such as 4b'
    return check


def _v_models_dir(value):
    ok, text, why = _clean_text(value)
    if not ok:
        return ok, text, why
    if text == "":
        return True, "", ""
    if not text.startswith("/") or ".." in text.split("/"):
        return False, None, 'must be the full path of a folder, starting with "/" and without ".."'
    return True, text.rstrip("/") or "/", ""


def _v_updated(value):
    if value is None:
        return True, None, ""
    if isinstance(value, str) and len(value) <= 40 and hub.parse_time(value) is not None:
        return True, value, ""
    return False, None, "must be a time stamp"


_VALIDATORS = {
    "configured": _v_bool,
    "mode": _v_choice("offline", "online"),
    "offline.source": _v_choice("auto", "builtin", "local_server"),
    "offline.tier": _v_tier(True),
    "offline.model": _v_text,
    "offline.server.kind": _v_choice("ollama", "openai"),
    "offline.server.base_url": check_url,
    "offline.server.model": _v_text,
    "offline.num_ctx": _v_num_ctx,
    "offline.keep_alive": _v_keep_alive,
    "online.provider": _v_choice(*ONLINE_PROVIDERS),
    "online.fallback_offline": _v_bool,
    "providers.spectranox.model": _v_tier(True),
    "providers.openai.base_url": check_url,
    "providers.openai.model": _v_text,
    "providers.anthropic.base_url": check_url,
    "providers.anthropic.model": _v_text,
    "providers.anthropic.effort": _v_choice("", "low", "medium", "high", "xhigh", "max"),
    "providers.custom.kind": _v_choice("openai", "ollama", "anthropic"),
    "providers.custom.base_url": check_url,
    "providers.custom.model": _v_text,
    "providers.custom.label": _v_text,
    "providers.custom.allow_insecure": _v_bool,
    "diagnostics": _v_choice("default", "off", "errors", "full"),
    "models_dir": _v_models_dir,
    "training_opt_in": _v_bool,
    "updated": _v_updated,
}


def _key_text(key) -> str:
    text = str(key)[:60]
    return "".join(ch if ch.isprintable() else "?" for ch in text)


# What each setting is called on the Settings page. A refusal shown in a window names the field
# by these words, never by its key.
_FIELD_LABELS = {
    "mode": "The choice of where the AI runs",
    "offline.source": "The engine",
    "offline.tier": "The model size",
    "offline.model": "The model name",
    "offline.server.kind": "The kind of server",
    "offline.server.base_url": "The server address",
    "offline.server.model": "The model name",
    "offline.num_ctx": "The context size",
    "offline.keep_alive": "The time a model stays loaded",
    "online.provider": "The online provider",
    "online.fallback_offline": "The choice to fall back to this device",
    "providers.spectranox.model": "The model size",
    "providers.openai.base_url": "The server address",
    "providers.openai.model": "The model name",
    "providers.anthropic.base_url": "The server address",
    "providers.anthropic.model": "The model name",
    "providers.anthropic.effort": "The effort",
    "providers.custom.kind": "The kind of server",
    "providers.custom.base_url": "The server address",
    "providers.custom.model": "The model name",
    "providers.custom.label": "The name of the server",
    "providers.custom.allow_insecure": "The choice to allow a connection that is not secure",
    "diagnostics": "The diagnostics choice",
    "models_dir": "The downloads folder",
}
MSG_VALUE = "That value was not accepted. Check it and try again."


class SettingProblem(str):
    """One problem found in a set of settings.

    As a text it is the line for a log or a terminal: it names the setting by its key and says
    what was done about it while LOADING saved settings ("...; the default is used").
    .key is the setting's key; .plain is one whole sentence for a person that names the field
    as the Settings page does and claims nothing about what was saved: the caller knows whether
    it loaded a file (the default is used) or refused a change (nothing was saved)."""

    def __new__(cls, text: str = "", key: str = "", plain: str = ""):
        obj = super().__new__(cls, text)
        obj.key = key
        obj.plain = plain or MSG_VALUE
        return obj


def _problem(path: str, why: str, done: str) -> SettingProblem:
    label = _FIELD_LABELS.get(path)
    plain = f"{label} {why}." if label and why else MSG_VALUE
    return SettingProblem(f"{path}: {why}; {done}", path, plain)


def _walk(default: dict, cand, prefix: str, problems: list) -> dict:
    out = {}
    cand = cand if isinstance(cand, dict) else {}
    for key, dv in default.items():
        path = prefix + key
        present = key in cand
        if isinstance(dv, dict):
            sub = cand.get(key)
            if present and not isinstance(sub, dict):
                problems.append(SettingProblem(f"{path}: must be a group of settings; the defaults are used", path))
            out[key] = _walk(dv, sub if isinstance(sub, dict) else {}, path + ".", problems)
            continue
        if key == "schema":
            if present and cand[key] != SCHEMA:
                problems.append(SettingProblem(
                    f"schema: version {_key_text(cand[key])} is not supported; set to {SCHEMA}", path,
                    "These settings were made by another version of Spectranox and cannot be used as they are."))
            out[key] = SCHEMA
            continue
        if not present:
            out[key] = copy.deepcopy(dv)
            continue
        try:
            ok, clean, why = _VALIDATORS[path](cand[key])
        except Exception:
            ok, clean, why = False, None, "could not be read"
        if ok:
            out[key] = clean
        else:
            out[key] = copy.deepcopy(dv)
            problems.append(_problem(path, why, "the default is used"))
    for key in cand:
        if key not in default:
            problems.append(SettingProblem(f"{prefix}{_key_text(key)}: unknown setting, ignored",
                                           f"{prefix}{_key_text(key)}",
                                           "One of the settings is not known to this version of Spectranox."))
    return out


def validate_settings(candidate) -> tuple:
    """(clean settings, problems): unknown keys dropped, bad values replaced by defaults. Never raises.

    Each problem is a SettingProblem: read its note before showing one to a person."""
    problems: list = []
    try:
        if not isinstance(candidate, dict):
            problems.append(SettingProblem("the settings must be a JSON object; the defaults are used", "",
                                           "The settings could not be read."))
            candidate = {}
        clean = _walk(DEFAULT_SETTINGS, candidate, "", problems)
    except Exception as exc:
        _detail("unreadable", "the settings could not be checked: " + _exc_text(exc))
        clean = copy.deepcopy(DEFAULT_SETTINGS)
        problems.append(SettingProblem("the settings could not be read; the defaults are used", "",
                                       "The settings could not be read."))
    return clean, problems


# --------------------------------------------------------------------------- #
# Settings store
# --------------------------------------------------------------------------- #

def load_settings() -> dict:
    """DEFAULT_SETTINGS deep-merged with AI_SETTINGS_PATH and validated; never raises."""
    try:
        data = hub.read_json(hub.AI_SETTINGS_PATH, None)
        merged = hub.deep_merge(DEFAULT_SETTINGS, data if isinstance(data, dict) else {})
        return validate_settings(merged)[0]
    except Exception:
        return copy.deepcopy(DEFAULT_SETTINGS)


def save_settings(settings) -> dict:
    """Validate, set configured=True and updated, write 0644. Returns what was written."""
    clean, _problems = validate_settings(settings)
    clean["configured"] = True
    clean["updated"] = hub.utc_now()
    hub.write_json(hub.AI_SETTINGS_PATH, clean, mode=0o644)
    return clean


def settable_keys() -> list:
    """Dot paths a user may set (every leaf except schema, configured and updated)."""
    out = []

    def walk(node, prefix):
        for key, value in node.items():
            if isinstance(value, dict):
                walk(value, prefix + key + ".")
            elif prefix + key not in _READ_ONLY_KEYS:
                out.append(prefix + key)
    walk(DEFAULT_SETTINGS, "")
    return out


def get_value(settings: dict, dot_path: str):
    """The value at *dot_path*; KeyError when there is no such setting."""
    node = settings
    for part in str(dot_path).split("."):
        if not isinstance(node, dict) or part not in node:
            raise KeyError(dot_path)
        node = node[part]
    return node


def _default_at(dot_path: str):
    return get_value(DEFAULT_SETTINGS, dot_path)


def coerce_value(dot_path: str, value):
    """Turn command-line text into the type the setting holds; other values pass through."""
    if not isinstance(value, str):
        return value
    default = _default_at(dot_path)
    text = value.strip()
    if isinstance(default, bool):
        low = text.lower()
        if low in ("true", "yes", "on", "1"):
            return True
        if low in ("false", "no", "off", "0"):
            return False
        return value
    if isinstance(default, int):
        try:
            return int(text, 10)
        except ValueError:
            return value
    return value


def partial_for(dot_path: str, value) -> dict:
    """{"a": {"b": value}} for "a.b"."""
    parts = dot_path.split(".")
    out: dict = {}
    node = out
    for part in parts[:-1]:
        node[part] = {}
        node = node[part]
    node[parts[-1]] = value
    return out


def check_value(dot_path: str, value) -> tuple:
    """(ok, clean value, problem) for setting one key; the value is coerced from text first."""
    if dot_path not in settable_keys():
        return False, None, f"{_key_text(dot_path)} is not a setting"
    value = coerce_value(dot_path, value)
    try:
        ok, clean, why = _VALIDATORS[dot_path](value)
    except Exception:
        ok, clean, why = False, None, "could not be read"
    if not ok:
        return False, None, f"{dot_path} {why}"
    return True, clean, ""


def set_value(dot_path: str, value) -> dict:
    """Load, set one key, save. Raises KeyError for an unknown key, ValueError for a refused value."""
    if dot_path not in settable_keys():
        raise KeyError(dot_path)
    ok, clean, why = check_value(dot_path, value)
    if not ok:
        raise ValueError(why)
    merged = hub.deep_merge(load_settings(), partial_for(dot_path, clean))
    return save_settings(merged)


def reset_settings() -> None:
    """Delete AI_SETTINGS_PATH (back to the default route); secrets stay."""
    try:
        os.unlink(str(hub.AI_SETTINGS_PATH))
    except FileNotFoundError:
        pass


# --------------------------------------------------------------------------- #
# Secrets
# --------------------------------------------------------------------------- #

def _read_secrets() -> tuple:
    """(secrets dict, readable): readable is False only when the file exists but cannot be read."""
    path = str(hub.SECRETS_PATH)
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except FileNotFoundError:
        return {}, True
    except PermissionError:
        return {}, False
    except (OSError, ValueError, RecursionError):
        return {}, True
    return (data if isinstance(data, dict) else {}), True


def load_secrets() -> dict:
    """The secrets file; {} when missing or unreadable."""
    return _read_secrets()[0]


def _write_secrets(data: dict) -> None:
    """Atomic write, created 0600 from the first byte (never world-readable, not even briefly)."""
    path = str(hub.SECRETS_PATH)
    parent = os.path.dirname(path) or "."
    os.makedirs(parent, mode=0o755, exist_ok=True)
    tmp = f"{path}.tmp-{os.getpid()}"
    try:
        os.unlink(tmp)            # a leftover temp file could carry a wider mode through O_TRUNC
    except FileNotFoundError:
        pass
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp, flags, 0o600)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fd = None
            json.dump(data, fh, indent=2, ensure_ascii=False)
            fh.write("\n")
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        os.replace(tmp, path)
    except BaseException:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


class Refused(ValueError):
    """A value that is not accepted. Its text reads on after "Not saved: " (a terminal);
    .plain is one whole plain sentence, safe to show as it is (a window, the service's answer)."""

    def __init__(self, text: str, plain: str = ""):
        super().__init__(text)
        self.plain = plain or MSG_VALUE


def _clean_key(api_key) -> str:
    if not isinstance(api_key, str):
        raise Refused("the API key must be text", "The API key must be text.")
    key = api_key.strip()
    if len(key) > KEY_LIMIT:
        raise Refused(f"the API key is longer than {KEY_LIMIT} characters",
                      "That API key is too long. Copy only the key and try again.")
    if any(ch.isspace() or unicodedata.category(ch) in ("Cc", "Cf") for ch in key):
        raise Refused("the API key contains spaces or signs that cannot be seen",
                      "That API key has spaces or signs in it that do not belong to a key. Copy only the key "
                      "and try again.")
    return key


def set_secret(provider: str, api_key: str) -> None:
    """Store the API key of openai, anthropic or custom; "" deletes it. The file is 0600."""
    if provider not in SECRET_PROVIDERS:
        raise Refused("the provider must be one of " + ", ".join(SECRET_PROVIDERS),
                      "The provider must be one of: " + ", ".join(SECRET_PROVIDERS) + ".")
    key = _clean_key(api_key)
    with _SECRETS_LOCK:
        data = load_secrets()
        if key:
            data[provider] = {"api_key": key}
        else:
            data.pop(provider, None)
        _write_secrets(data)


def _hint(key) -> str:
    if not isinstance(key, str) or len(key) < 12:
        return ""
    return "\u2026" + key[-4:]


def _api_key(secrets: dict, provider: str) -> str:
    entry = secrets.get(provider) if isinstance(secrets, dict) else None
    key = entry.get("api_key") if isinstance(entry, dict) else None
    return key if isinstance(key, str) and key else ""


_TOKEN_RE = re.compile(r"[0-9a-f]{64}")
_KEY_HASH_RE = re.compile(r"[0-9a-f]{32}")


def _license_key_hash(state=None) -> str:
    """The activated key hash: the hub state first, then the guard's own record."""
    kh = ""
    try:
        st = state if isinstance(state, dict) and "license" in state else hub.load_state()
        lic = st.get("license") if isinstance(st.get("license"), dict) else {}
        kh = lic.get("key_hash") if isinstance(lic.get("key_hash"), str) else ""
    except Exception:
        kh = ""
    if not _KEY_HASH_RE.fullmatch(kh or ""):
        kh = ""
    if not kh and not (isinstance(state, dict) and "license" in state):
        try:
            g = guard.load_license_state() or {}
            gk = g.get("key_hash") if isinstance(g, dict) else None
            kh = gk if isinstance(gk, str) and _KEY_HASH_RE.fullmatch(gk) else ""
        except Exception:
            kh = ""
    return kh


def _cloud_entry(secrets: dict, key_hash: str) -> tuple:
    """(linked, token, key_hash) from the secrets."""
    spx = secrets.get("spectranox") if isinstance(secrets, dict) else None
    if not isinstance(spx, dict):
        return False, "", ""
    token = spx.get("cloud_token")
    kh = spx.get("key_hash")
    if not (isinstance(token, str) and _TOKEN_RE.fullmatch(token)):
        return False, "", ""
    if not (isinstance(kh, str) and _KEY_HASH_RE.fullmatch(kh)):
        return False, "", ""
    if key_hash and kh != key_hash:
        return False, "", ""
    return True, token, kh


def secret_status() -> dict:
    """Which keys are saved, with a hint of the last 4 characters; never a key."""
    data = load_secrets()
    out = {}
    for provider in SECRET_PROVIDERS:
        key = _api_key(data, provider)
        out[provider] = {"set": bool(key), "hint": _hint(key)}
    linked, _token, _kh = _cloud_entry(data, _license_key_hash())
    out["spectranox"] = {"linked": linked}
    return out


def cloud_token_for(license_key: str) -> str:
    """HMAC-SHA256 of b"spectranox-cloud-v1" keyed with the normalized license key (64 hex)."""
    norm = guard.normalize_license_key(license_key or "")
    return hmac.new(norm.encode("ascii", "replace"), CLOUD_TOKEN_MSG, hashlib.sha256).hexdigest()


# Connecting this device to Spectranox Cloud: the code of the answer and its fixed sentence.
LINK_REASONS = {
    "linked": "This device is connected to Spectranox Cloud.",
    "format": "That is not a complete license key. A key has 25 letters and numbers.",
    "no_license": "No license is activated on this device. Activate it first under Settings > License.",
    "wrong_key": "That is not the license key activated on this device.",
    "not_saved": "This device could not be connected to Spectranox Cloud. Try again. If it keeps happening, "
                 "restart the computer.",
}


def _link_answer(code: str) -> dict:
    return {"ok": code == "linked", "code": code, "reason": LINK_REASONS[code]}


def _link(license_key, key_hash: str) -> dict:
    if not isinstance(license_key, str) or not guard.valid_license_format(license_key):
        return _link_answer("format")
    if not key_hash:
        return _link_answer("no_license")
    if not hmac.compare_digest(guard.license_key_hash(license_key), key_hash):
        return _link_answer("wrong_key")
    token = cloud_token_for(license_key)
    with _SECRETS_LOCK:
        data = load_secrets()
        data["spectranox"] = {"cloud_token": token, "key_hash": key_hash}
        _write_secrets(data)
    return _link_answer("linked")


def link_cloud(license_key: str) -> dict:
    """Store the cloud sign-in token for the activated license; the key itself is never stored.
    {"ok", "code", "reason"}: the reason is one fixed sentence from LINK_REASONS."""
    try:
        return _link(license_key, _license_key_hash())
    except Exception as exc:
        # Never the key or the sign-in token: only what the system said.
        _detail("not_saved", "the cloud sign-in could not be saved: " + _exc_text(exc))
        return _link_answer("not_saved")


def unlink_cloud() -> None:
    with _SECRETS_LOCK:
        data = load_secrets()
        if "spectranox" in data:
            data.pop("spectranox", None)
            _write_secrets(data)


def on_license_activated(license_key: str, state=None) -> None:
    """Called by the guard after a successful activation; same as link_cloud; never raises.

    *state* may be the guard's activation record ({"key_hash": ...}) or a hub state."""
    try:
        kh = ""
        if isinstance(state, dict):
            if isinstance(state.get("key_hash"), str):
                kh = state["key_hash"]
            elif isinstance(state.get("license"), dict):
                kh = str(state["license"].get("key_hash") or "")
        if not _KEY_HASH_RE.fullmatch(kh or ""):
            kh = _license_key_hash()
        _link(license_key, kh)
    except Exception:
        pass


# --------------------------------------------------------------------------- #
# Small helpers for the route decision
# --------------------------------------------------------------------------- #

def is_default_route(settings=None) -> bool:
    """True when env SPECTRANOX_AI_LEGACY=1, or the settings were never saved."""
    if os.environ.get("SPECTRANOX_AI_LEGACY") == "1":
        return True
    if settings is None:
        if not os.path.isfile(str(hub.AI_SETTINGS_PATH)):
            return True
        settings = load_settings()
    return not (isinstance(settings, dict) and settings.get("configured") is True)


def _fail(code: str, error: str, fix: str, command: str = "") -> dict:
    """What stops the AI: "error" says it and "fix" says what to do, both in plain words and by
    the names the Settings page uses. "command" is the same step as a command to type; only a
    terminal program shows it."""
    return {"ok": False, "code": code, "error": error, "fix": fix, "command": command}


MSG_SETTINGS_UNUSABLE = "Spectranox AI cannot use the current settings."
FIX_SETTINGS_UNUSABLE = "Choose again under Settings > AI where the AI should run."
CMD_RESET = "spectranox-ai-settings reset"


def _backend(**fields) -> dict:
    out = {"ok": True, "route": "ollama", "provider": "builtin", "base_url": "", "model": "",
           "headers": {}, "label": "On this device", "local": True, "tier": None,
           "options": {"num_ctx": None, "keep_alive": None, "max_tokens": MAX_TOKENS, "effort": None},
           "api_version": None, "allow_insecure": False, "legacy": False, "auto": False}
    out.update(fields)
    return out


def _legacy() -> dict:
    return _backend(legacy=True, auto=True)


def _state(state) -> dict:
    return state if isinstance(state, dict) and "license" in state else hub.load_state()


def _endpoints(st) -> dict:
    try:
        ep = hub.endpoints(st)
        return ep if isinstance(ep, dict) else {}
    except Exception:
        return {}


def _url_suffix(url) -> str:
    return f" at {url}" if isinstance(url, str) and url.startswith("https://") else ""


def _license_problem(ent: dict, st: dict):
    status = ent.get("status")
    blocked = ent.get("device_blocked") is True
    if status not in BAD_LICENSE_STATUSES and not blocked:
        return None
    ep = _endpoints(st)
    if blocked:
        return _fail("license", "This device has been blocked by the license owner, so the AI assistant is off.",
                     "Ask the license owner or Spectranox support to unblock this device"
                     + _url_suffix(ep.get("support_url")) + ".")
    code = ent.get("license_code") if status == "revoked" else ""
    if code == "device_limit":
        return _fail("license", "Your license is used on as many computers as your plan allows, so the AI "
                                "assistant is off on this one.",
                     "Remove an old computer" + _url_suffix(hub.computers_page(ep)) + ", or get a bigger plan"
                     + _url_suffix(ep.get("upgrade_url")) + ". Then type your license key in Settings > License.")
    if code == "device_removed":
        return _fail("license", "This computer was removed from your license, so the AI assistant is off.",
                     "Type your license key in Settings > License to use it again. Your computers are"
                     + (_url_suffix(hub.computers_page(ep)) or " on your website account") + ".")
    if status == "revoked":
        return _fail("license", "The license on this device has been revoked, so the AI assistant is off.",
                     "Contact the person who issued your license, or buy a new one"
                     + _url_suffix(ep.get("buy_url")) + ".")
    if status == "expired":
        return _fail("license", "The license on this device has expired, so the AI assistant is off.",
                     "Renew your license" + _url_suffix(ep.get("upgrade_url")) + ", then connect to the internet.")
    if status == "suspended":
        return _fail("license", "The license on this device has been suspended, so the AI assistant is off.",
                     "Contact Spectranox support" + _url_suffix(ep.get("support_url")) + " to restore it.")
    return _fail("license", "This device has not been able to check its license for too long, so the AI "
                            "assistant is paused.",
                 "Connect to the internet; the license is checked again automatically within a few minutes.")


def _feature_on(ent: dict, name: str) -> bool:
    feats = ent.get("features") if isinstance(ent.get("features"), dict) else {}
    return feats.get(name, True) is True


def _kill(ent: dict, name: str) -> bool:
    kill = ent.get("kill") if isinstance(ent.get("kill"), dict) else {}
    return kill.get(name) is True


def _tier_rows(st) -> list:
    try:
        return hub.tier_table(hub.vendor_config(st))
    except Exception:
        return hub.tier_table(hub.DEFAULTS)


def _cap(ent: dict, rows: list) -> str:
    ids = [r["id"] for r in rows]
    mt = ent.get("max_tier")
    if isinstance(mt, str) and mt in ids:
        return mt
    try:
        t = hub.normalize_tier(mt)
    except Exception:
        t = None
    return t if t in ids else (ids[0] if ids else "")


def _rank(tier, rows: list) -> int:
    ids = [r["id"] for r in rows]
    return ids.index(tier) if tier in ids else -1


def _tier_label(tier, rows: list) -> str:
    for r in rows:
        if r["id"] == tier:
            return str(r.get("label") or tier.upper())
    return str(tier or "").upper()


def _tier_error(ent: dict, cap: str, rows: list, st) -> dict:
    ed = str(ent.get("edition_label") or "edition")
    up = _endpoints(st).get("upgrade_url")
    return _fail("tier", f"Your {ed} includes models up to {_tier_label(cap, rows)}.",
                 "Choose a smaller model under Settings > AI, or upgrade your edition" + _url_suffix(up) + ".")


def _installed_from_file() -> dict:
    """MODELS_STATE_DIR/installed.json, well-formed entries only (no network call)."""
    data = hub.read_json(os.path.join(str(hub.MODELS_STATE_DIR), "installed.json"), {})
    return _clean_installed(data)


def _clean_installed(data) -> dict:
    out = {}
    if not isinstance(data, dict):
        return out
    for mid, entry in data.items():
        if not (isinstance(mid, str) and isinstance(entry, dict)):
            continue
        name = entry.get("ollama_name")
        tier = entry.get("tier")
        if isinstance(name, str) and name and isinstance(tier, str):
            out[mid] = entry
    return out


def _installed_live() -> dict:
    """spectranox_models.installed(), loaded lazily; a missing or failing module means nothing installed."""
    models = _optional("spectranox_models")
    if models is None or not hasattr(models, "installed"):
        return {}
    try:
        return _clean_installed(models.installed())
    except Exception:
        return {}


def _newest_by_tier(entries: dict, rows: list, accept=None) -> dict:
    """tier -> (model_id, entry) with the newest version per tier."""
    ids = {r["id"] for r in rows}
    out: dict = {}
    for mid, entry in entries.items():
        if not isinstance(entry, dict):
            continue
        tier = entry.get("tier")
        tier = tier.strip().lower() if isinstance(tier, str) else None
        if tier not in ids or (accept is not None and not accept(entry)):
            continue
        cur = out.get(tier)
        if cur is None or hub.version_newer(entry.get("version"), cur[1].get("version")):
            out[tier] = (mid, entry)
    return out


def _detect_hw(settings=None) -> dict:
    hardware = _optional("spectranox_hardware")
    if hardware is None:
        return {}
    s = settings if isinstance(settings, dict) else load_settings()
    def keep(code, text):
        _detail("hardware_" + str(code), text)

    try:
        try:
            hw = hardware.detect(on_detail=keep)    # measures the disk that holds the AI engine's model store
        except TypeError:
            hw = hardware.detect()                  # a hardware check that takes no detail function
    except Exception as exc:
        _detail("not_checked", "the hardware check failed: " + _exc_text(exc))
        return {}
    # "models_dir" is the downloads folder. When the user moved it to another disk, the engine's
    # disk and the downloads disk each need room for one copy of a model, not one disk for two.
    try:
        models = _optional("spectranox_models")
        md = s.get("models_dir")
        if models is not None and isinstance(md, str) and md.strip() and isinstance(hw.get("storage"), dict):
            stage = models.staging_dir(s)
            if not models._same_filesystem(stage, models.store_dir()):
                hw["storage"].update(downloads_separate=True, downloads_dir=str(stage),
                                     downloads_free_mb=models._free_mb(stage))
    except Exception:
        pass
    return hw


def detect_hardware(settings=None) -> dict:
    """What this machine has, as spectranox_hardware.detect() reports it, plus the downloads-folder
    facts when the user moved that folder to another disk. {} when the hardware module is missing."""
    return _detect_hw(settings)


def _resolve_host(host: str, timeout: float = RESOLVE_TIMEOUT) -> list:
    """Addresses of *host* (empty when it does not resolve in time)."""
    found: list = []

    def work():
        try:
            for info in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM):
                found.append(str(info[4][0]))
        except (OSError, UnicodeError):
            pass
    t = threading.Thread(target=work, daemon=True)
    t.start()
    t.join(timeout)
    return list(dict.fromkeys(list(found)))


def _ip_is_local(text: str) -> bool:
    text = str(text).split("%", 1)[0]
    policy = _optional("spectranox_policy")
    if policy is not None:
        try:
            return bool(policy.is_private(text))
        except Exception:
            pass
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return False
    return ip.is_private or ip.is_loopback or ip.is_link_local


def host_is_local(host) -> bool:
    """True when *host* is this machine or on the local network (names are resolved)."""
    h = str(host or "").strip().lower().rstrip(".")
    if not h:
        return False
    if h in LOCAL_SERVER_NAMES:
        return True
    try:
        ipaddress.ip_address(h.split("%", 1)[0])
        return _ip_is_local(h)
    except ValueError:
        pass
    policy = _optional("spectranox_policy")
    if policy is not None:
        try:
            if policy.is_private(h):
                return True
        except Exception:
            pass
    addrs = _resolve_host(h)
    return bool(addrs) and all(_ip_is_local(a) for a in addrs)


def _options(settings: dict, num_ctx=None, effort=None, local=True) -> dict:
    off = settings["offline"]
    n = off.get("num_ctx") or num_ctx
    return {"num_ctx": n if local and isinstance(n, int) and n > 0 else None,
            "keep_alive": (off.get("keep_alive") or None) if local else None,
            "max_tokens": MAX_TOKENS, "effort": effort or None}


# --------------------------------------------------------------------------- #
# Spectranox Cloud gateway
# --------------------------------------------------------------------------- #

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _gateway_hello(base_url: str, nonce: str, timeout: float = HELLO_TIMEOUT):
    """GET <base>/v1/hello?nonce=...; the parsed JSON answer or None."""
    url = base_url.rstrip("/") + "/v1/hello?nonce=" + nonce
    req = urllib.request.Request(url, headers={"Accept": "application/json",
                                               "User-Agent": getattr(hub, "USER_AGENT", "spectranox")})
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(req, timeout=timeout) as resp:
            body = resp.read(65537)
    except urllib.error.HTTPError as exc:
        exc.close()
        return None
    except (urllib.error.URLError, OSError, ValueError):
        return None
    if len(body) > 65536:
        return None
    try:
        data = json.loads(body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    return data if isinstance(data, dict) else None


def _hello_ok(base_url: str, keys: list) -> bool:
    now = time.time()
    seen = _HELLO_CACHE.get(base_url)
    if seen is not None and now - seen < HELLO_CACHE_SEC:
        return True
    nonce = _secrets_mod.token_hex(16)
    reply = _gateway_hello(base_url, nonce)
    if reply is None:
        return False
    try:
        ok, _why = hub.verify_gateway_hello(base_url, reply, nonce, keys)
    except Exception:
        ok = False
    if ok:
        _HELLO_CACHE[base_url] = now
    return bool(ok)


def gateway_url(state=None) -> str:
    """The first signed endpoints.cloud URL, else the first links("gateway") URL that proves identity."""
    st = _state(state)
    ep = _endpoints(st)
    cloud = [u for u in (ep.get("cloud") or []) if isinstance(u, str) and u]
    if cloud:
        return cloud[0].rstrip("/")
    keys = [k for k in (ep.get("cloud_keys") or []) if isinstance(k, str)]
    if not keys:
        return ""
    try:
        candidates = hub.links("gateway", st)
    except Exception:
        candidates = []
    for url in candidates:
        if _hello_ok(url.rstrip("/"), keys):
            return url.rstrip("/")
    return ""


def _api_base(gateway: str) -> str:
    if not gateway:
        return ""
    return gateway if gateway.endswith("/v1") else gateway + "/v1"


def _cloud_model(st, tier: str) -> str:
    try:
        models = hub.catalog(st).get("models") or {}
    except Exception:
        models = {}
    best = None
    for _mid, m in models.items():
        if not isinstance(m, dict) or m.get("tier") != tier:
            continue
        cloud = m.get("cloud")
        if not (isinstance(cloud, dict) and cloud.get("available") is True
                and isinstance(cloud.get("id"), str) and cloud["id"]):
            continue
        if best is None or hub.version_newer(m.get("version"), best.get("version")):
            best = m
    return best["cloud"]["id"] if best else f"spectranox-{tier}"


def _credits_exhausted(ent: dict, st: dict) -> bool:
    cred = ent.get("credits") if isinstance(ent.get("credits"), dict) else {}
    lic = st.get("license") if isinstance(st.get("license"), dict) else {}
    known = cred.get("updated") is not None or isinstance(lic.get("credits"), dict)
    bal = cred.get("balance")
    if not known or isinstance(bal, bool) or not isinstance(bal, (int, float)):
        return False
    return bal <= 0


# --------------------------------------------------------------------------- #
# The route decision
# --------------------------------------------------------------------------- #

def _resolve_offline(s: dict, ent: dict, st: dict, hw, installed_map) -> dict:
    if not _feature_on(ent, "ai.offline"):
        return _fail("feature", "Your license does not include the AI model on this device.",
                     "Choose Online under Settings > AI, or upgrade your edition"
                     + _url_suffix(_endpoints(st).get("upgrade_url")) + ".")
    off = s["offline"]
    rows = _tier_rows(st)
    cap = _cap(ent, rows)
    cap_rank = _rank(cap, rows)

    if off["source"] == "local_server":
        if not _feature_on(ent, "ai.local_server"):
            return _fail("feature", "Your license does not include connecting to another AI server.",
                         "Choose the built-in engine under Settings > AI > Engine.")
        srv = off["server"]
        url = srv.get("base_url") or ""
        if not url:
            return _fail("address", "No address is set for the other AI server.",
                         "Enter the server address under Settings > AI > Engine, "
                         "for example http://192.168.1.20:11434.",
                         "spectranox-ai-settings set offline.server.base_url ADDRESS")
        host = urllib.parse.urlsplit(url).hostname or ""
        if not host_is_local(host):
            return _fail("address", "That address is not on this computer or your local network.",
                         "For a server on the internet choose Online, then Custom server, under Settings > AI.")
        return _backend(route=srv["kind"], provider="local_server", base_url=url, model=srv.get("model") or "",
                        label=f"Local AI server: {host}", local=True, tier=None, options=_options(s))

    base = "" if off["source"] == "auto" else BUILTIN_URL
    auto = off["source"] == "auto"
    inst = installed_map if isinstance(installed_map, dict) else _installed_from_file()
    by_tier = _newest_by_tier(inst, rows)
    model, tier, context = "", None, None

    def context_of(mid):
        try:
            m = (hub.catalog(st).get("models") or {}).get(mid)
        except Exception:
            m = None
        c = m.get("context") if isinstance(m, dict) else None
        return c if isinstance(c, int) and not isinstance(c, bool) and c > 0 else None

    if off["model"]:
        model = off["model"]
        for mid, entry in inst.items():
            if entry.get("ollama_name") == model:
                t = str(entry.get("tier") or "").lower()
                if _rank(t, rows) >= 0:
                    tier = t
                    context = context_of(mid)
                break
        if tier is not None and _rank(tier, rows) > cap_rank:
            return _tier_error(ent, cap, rows, st)
    elif off["tier"] == "auto":
        allowed = {t for t in by_tier if _rank(t, rows) <= cap_rank}
        chosen = None
        if allowed:
            hardware = _optional("spectranox_hardware")
            if hardware is not None:
                try:
                    hwd = hw if isinstance(hw, dict) else _detect_hw(s)
                    chosen = hardware.recommend(hwd, rows, max_tier=cap, installed=allowed,
                                                available=set()).get("tier")
                except Exception:
                    chosen = None
            if chosen not in allowed and hardware is None:
                chosen = max(allowed, key=lambda t: _rank(t, rows))
        if chosen in allowed:
            mid, entry = by_tier[chosen]
            model, tier, context = entry["ollama_name"], chosen, context_of(mid)
    else:
        want = off["tier"]
        if _rank(want, rows) > cap_rank:
            return _tier_error(ent, cap, rows, st)
        if want not in by_tier:
            return _fail("not_installed", f"The {_tier_label(want, rows)} model is not installed on this device.",
                         "Download it under Settings > AI > Model size, or choose Automatic.")
        mid, entry = by_tier[want]
        model, tier, context = entry["ollama_name"], want, context_of(mid)

    if tier:
        label = f"On this device: Spectranox {_tier_label(tier, rows)}"
    elif model:
        label = f"On this device: {model}"
    else:
        label = "On this device"
    return _backend(route="ollama", provider="builtin", base_url=base, model=model, label=label, local=True,
                    tier=tier, options=_options(s, num_ctx=context), auto=auto)


def _resolve_online(s: dict, ent: dict, st: dict, with_secrets: bool, net: bool) -> dict:
    provider = s["online"]["provider"]
    ep = _endpoints(st)
    if provider == "spectranox":
        if _kill(ent, "cloud"):
            return _fail("feature", "Spectranox Cloud is switched off by Spectranox right now.",
                         "Choose On this device or another online provider under Settings > AI.")
        if not _feature_on(ent, "ai.cloud"):
            return _fail("feature", "Your license does not include Spectranox Cloud.",
                         "Choose On this device under Settings > AI, or upgrade your edition"
                         + _url_suffix(ep.get("upgrade_url")) + ".")
        lic = st.get("license") if isinstance(st.get("license"), dict) else {}
        key_hash = lic.get("key_hash") if isinstance(lic.get("key_hash"), str) else ""
        data, readable = _read_secrets()
        if readable:
            linked, token, kh = _cloud_entry(data, key_hash)
        else:
            linked, token, kh = lic.get("cloud_linked") is True, "", key_hash
            if with_secrets:
                linked = False
        if not linked:
            if not readable and with_secrets:
                return _fail("cloud_link", "The Spectranox Cloud sign-in cannot be read by this program.",
                             "Restart the computer and try again, or run the command with sudo in front.")
            return _fail("cloud_link", "This device is not connected to Spectranox Cloud yet.",
                         "Enter your license key under Settings > License to connect this device.")
        rows = _tier_rows(st)
        cap = _cap(ent, rows)
        want = s["providers"]["spectranox"]["model"]
        tier = cap if want == "auto" or _rank(want, rows) < 0 or _rank(want, rows) > _rank(cap, rows) else want
        if _credits_exhausted(ent, st):
            return _fail("credits", "Your Spectranox Cloud credits are used up.",
                         "Add credits" + _url_suffix(ep.get("credits_url"))
                         + ", or choose On this device under Settings > AI.")
        model = _cloud_model(st, tier)
        gateway = gateway_url(st) if net else ""
        if net and not gateway:
            return _fail("gateway", "Spectranox Cloud cannot be reached right now.",
                         "Connect to the internet and try again in a few minutes.")
        headers = {}
        if with_secrets:
            headers["Authorization"] = f"Bearer spx1.{kh}.{token}"
        try:
            headers["X-Spectranox-Machine"] = str(guard.machine_id())
        except Exception:
            headers["X-Spectranox-Machine"] = ""
        try:
            headers["X-Spectranox-Version"] = str(guard.os_version(guard.load_config()))
        except Exception:
            headers["X-Spectranox-Version"] = ""
        return _backend(route="spectranox", provider="spectranox", base_url=_api_base(gateway), model=model,
                        headers=headers, label=f"Spectranox Cloud: {_tier_label(tier, rows)}", local=False,
                        tier=tier, options=_options(s, local=False))

    # Bring your own key: OpenAI, Claude, custom server
    if _kill(ent, "byo"):
        return _fail("feature", "Online AI providers are switched off by Spectranox right now.",
                     "Choose On this device under Settings > AI.")
    if not _feature_on(ent, "ai.byo"):
        return _fail("feature", "Your license does not include connecting your own online AI provider.",
                     "Choose On this device or Spectranox Cloud under Settings > AI.")
    try:
        presets = hub.vendor_config(st).get("providers") or {}
    except Exception:
        presets = {}
    preset = presets.get(provider) if isinstance(presets.get(provider), dict) else {}
    preset = hub.deep_merge(hub.DEFAULTS["providers"].get(provider, {}), preset)
    plabel = str(preset.get("label") or provider)
    conf = s["providers"][provider]
    data, readable = _read_secrets()
    key = _api_key(data, provider) if readable else ""

    if provider in ("openai", "anthropic"):
        if not key and (readable or with_secrets):
            if not readable:
                return _fail("key", f"The saved {plabel} API key cannot be read by this program.",
                             "Restart the computer and try again, or run the command with sudo in front.")
            return _fail("key", f"No {plabel} API key is saved.",
                         "Save one under Settings > AI > Online provider.",
                         f"spectranox-ai-settings key {provider}")
        model = conf.get("model") or str(preset.get("default_model") or "")
        if not model:
            return _fail("model", f"No {plabel} model is chosen.",
                         "Choose one under Settings > AI > Online provider.",
                         f"spectranox-ai-settings set providers.{provider}.model MODEL")
        base = conf.get("base_url") or str(preset.get("base_url") or "")
        headers = {}
        if with_secrets and key:
            headers = {"x-api-key": key} if provider == "anthropic" else {"Authorization": "Bearer " + key}
        effort = conf.get("effort") if provider == "anthropic" else None
        api_version = str(preset.get("api_version") or DEFAULT_ANTHROPIC_VERSION) if provider == "anthropic" \
            else None
        return _backend(route=provider, provider=provider, base_url=base, model=model, headers=headers,
                        label=f"{plabel}: {model}", local=False, tier=None,
                        options=_options(s, effort=effort, local=False), api_version=api_version)

    # custom
    base = conf.get("base_url") or ""
    if not base:
        return _fail("address", "No address is set for the custom server.",
                     "Enter it under Settings > AI > Online provider > Custom server.",
                     "spectranox-ai-settings set providers.custom.base_url ADDRESS")
    model = conf.get("model") or ""
    if not model:
        return _fail("model", "No model is chosen for the custom server.",
                     "Choose one under Settings > AI > Online provider > Custom server.",
                     "spectranox-ai-settings set providers.custom.model MODEL")
    kind = conf.get("kind") or "openai"
    headers = {}
    if with_secrets and key:
        headers = {"x-api-key": key} if kind == "anthropic" else {"Authorization": "Bearer " + key}
    name = conf.get("label") or plabel
    # A custom server is self-hosted by default (a rented pod, a LAN box, localhost):
    # those bill a flat rate, not per token, so they must not be charged against the
    # paid-cloud spending cap. Only meter it when it points at a real paid cloud API
    # host (api.openai.com / api.anthropic.com). The spending cap still fully covers
    # the built-in Spectranox, OpenAI and Anthropic routes.
    host = (urllib.parse.urlsplit(base).hostname or "").lower()
    _PAID_CLOUD_HOSTS = ("openai.com", "anthropic.com", "openai.azure.com")
    metered = any(host == h or host.endswith("." + h) for h in _PAID_CLOUD_HOSTS)
    return _backend(route=kind, provider="custom", base_url=base, model=model, headers=headers,
                    label=f"{name}: {model}", local=False, tier=None, metered=metered,
                    options=_options(s, local=kind == "ollama"),
                    api_version=DEFAULT_ANTHROPIC_VERSION if kind == "anthropic" else None,
                    allow_insecure=bool(conf.get("allow_insecure")))


def _resolve(settings, ent, state, with_secrets, *, hw=None, installed_map=None, net=True) -> dict:
    st = _state(state)
    e = ent if isinstance(ent, dict) else hub.entitlements(st)
    problem = _license_problem(e, st)
    if problem:
        return problem                  # a revoked or expired license stops the AI on every route
    if os.environ.get("SPECTRANOX_AI_LEGACY") == "1":
        return _legacy()
    s = load_settings() if settings is None else validate_settings(settings)[0]
    if s.get("configured") is not True:
        return _legacy()
    if s["mode"] == "online":
        return _resolve_online(s, e, st, with_secrets, net)
    return _resolve_offline(s, e, st, hw, installed_map)


def resolve_backend(settings=None, *, ent=None, state=None, with_secrets=True) -> dict:
    """The backend dict the AI providers module takes, or {"ok": False, "code", "error", "fix"}."""
    try:
        return _resolve(settings, ent, state, with_secrets)
    except Exception as exc:
        _detail("internal", "the AI settings could not be applied: " + _exc_text(exc))
        return _fail("internal", MSG_SETTINGS_UNUSABLE, FIX_SETTINGS_UNUSABLE, CMD_RESET)


def offline_fallback(settings=None) -> dict:
    """resolve_backend for a copy of the settings with mode "offline"."""
    s = copy.deepcopy(load_settings() if settings is None else validate_settings(settings)[0])
    s["mode"] = "offline"
    return resolve_backend(s)


def local_model_allowed(model_name: str, params_b, ent=None) -> tuple:
    """(allowed, reason) for a model that is not in the vendor catalog."""
    try:
        e = ent if isinstance(ent, dict) else hub.entitlements()
    except Exception:
        return True, ""
    if not _feature_on(e, "ai.cap_custom_local"):
        return True, ""
    if params_b is None or isinstance(params_b, bool) or not isinstance(params_b, (int, float)) or params_b <= 0:
        return True, ""
    cap = e.get("max_params_b")
    if isinstance(cap, bool) or not isinstance(cap, (int, float)) or cap <= 0:
        return True, ""
    if params_b <= cap * 1.15:
        return True, ""
    ed = str(e.get("edition_label") or "edition")
    name = str(model_name or "this model")[:80]
    return False, (f"Your {ed} includes models up to {cap:g}B; {name} has about {params_b:g}B parameters. "
                   f"Choose a smaller model or upgrade your edition.")


def _provider_label(provider: str, st=None) -> str:
    if provider in _SOURCE_LABELS:
        return _SOURCE_LABELS[provider]
    try:
        presets = hub.vendor_config(st).get("providers") or {}
        p = presets.get(provider)
        if isinstance(p, dict) and p.get("label"):
            return str(p["label"])
    except Exception:
        pass
    p = hub.DEFAULTS["providers"].get(provider) or {}
    return str(p.get("label") or provider)


def describe(settings=None) -> dict:
    """What the assistant will use, in plain words."""
    s = load_settings() if settings is None else validate_settings(settings)[0]
    default_route = is_default_route(s)
    st = None
    try:
        st = hub.load_state()
        b = resolve_backend(s, state=st, with_secrets=False)
    except Exception as exc:
        _detail("internal", "the AI settings could not be described: " + _exc_text(exc))
        b = _fail("internal", MSG_SETTINGS_UNUSABLE, FIX_SETTINGS_UNUSABLE, CMD_RESET)
    if s["mode"] == "online":
        provider = s["online"]["provider"]
    else:
        provider = "local_server" if s["offline"]["source"] == "local_server" else "builtin"
    if b.get("ok") and b.get("provider"):
        provider = b["provider"]
    if default_route:
        provider = "builtin"
    plabel = _provider_label(provider, st)
    return {"mode": "offline" if default_route else s["mode"], "provider": provider, "provider_label": plabel,
            "model": b.get("model", "") if b.get("ok") else "", "tier": b.get("tier") if b.get("ok") else None,
            "label": b.get("label") if b.get("ok") else plabel,
            "ok": bool(b.get("ok")), "code": "" if b.get("ok") else str(b.get("code") or ""),
            "error": b.get("error", ""), "fix": b.get("fix", ""), "command": b.get("command", ""),
            "default_route": default_route}


# --------------------------------------------------------------------------- #
# Model tiers for the Settings screen
# --------------------------------------------------------------------------- #

def _size_mb(model: dict, tier_row: dict):
    files = model.get("files") if isinstance(model, dict) else None
    for f in files if isinstance(files, list) else []:
        if isinstance(f, dict) and f.get("role") == "weights":
            size = f.get("size")
            if isinstance(size, int) and not isinstance(size, bool) and size > 0:
                return int(round(size / (1024 * 1024)))
    v = tier_row.get("file_mb")
    return int(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None


# No full stop at the end: the callers end the sentence themselves, as for every other "why".
MSG_NOT_CHECKED = "This computer could not be checked, so no model size is suggested. You can still choose one yourself"


def recommendation(hw=None, state=None, installed_map=None) -> dict:
    """spectranox_hardware.recommend() for this device, this edition and the catalog."""
    st = _state(state)
    ent = hub.entitlements(st)
    rows = _tier_rows(st)
    cap = _cap(ent, rows)
    try:
        cat = hub.catalog(st).get("models") or {}
    except Exception:
        cat = {}
    inst = _clean_installed(installed_map) if isinstance(installed_map, dict) else _installed_live()
    hwd = hw if isinstance(hw, dict) else _detect_hw(load_settings())
    hardware = _optional("spectranox_hardware")
    if hardware is None:
        _detail("part_missing", "the hardware check (spectranox_hardware) is missing or cannot be loaded")
        return {"tier": None, "where": "none", "code": "not_checked", "why": MSG_NOT_CHECKED, "per_tier": {}}
    try:
        return hardware.recommend(hwd, rows, max_tier=cap, installed=set(_newest_by_tier(inst, rows)),
                                  available=set(_newest_by_tier(cat, rows)))
    except Exception as exc:
        _detail("not_checked", "the hardware check failed: " + _exc_text(exc))
        return {"tier": None, "where": "none", "code": "not_checked", "why": MSG_NOT_CHECKED, "per_tier": {}}


def _end_sentence(text: str) -> str:
    t = str(text or "").strip()
    if not t:
        return ""
    return t if t[-1] in ".!?" else t + "."


def _budget_problem(backend: dict):
    """Check spectranox_budget hard cap on metered paid-cloud backends; None when allowed."""
    budget = _optional("spectranox_budget")
    if budget is None or not isinstance(backend, dict) or not backend.get("ok"):
        return None
    try:
        budget.check(backend)
        return None
    except budget.BudgetExceeded:
        return _fail(
            "budget",
            "The paid online AI spending limit has been reached.",
            "Raise or reset your spending limit in the terminal with 'spectranox budget set 100' "
            "or 'spectranox budget reset', or switch to Spectranox Cloud or a model on this device.",
            "spectranox budget show",
        )
    except Exception:
        return None


def auto_route(settings=None, *, hw=None, state=None, installed_map=None, net=True, with_secrets=False) -> dict:
    """Automatic tier-aware AI route decision + plain everyday reason (consumes spectranox_hardware.recommend()).

    Never raises. Returns a dict with:
      ok, where ('local' | 'cloud'), label, reason, tier, model, provider,
      auto_routed, code, error, fix, hw_summary, backend.
    """
    try:
        st = _state(state)
        e = hub.entitlements(st)
        s = load_settings() if settings is None else validate_settings(settings)[0]
        rows = _tier_rows(st)
        inst = _clean_installed(installed_map) if isinstance(installed_map, dict) else _installed_live()
        hwd = hw if isinstance(hw, dict) else _detect_hw(s)
        hardware = _optional("spectranox_hardware")
        hw_sum = ""
        if hardware is not None and isinstance(hwd, dict) and hwd:
            try:
                hw_sum = hardware.summary(hwd)
            except Exception:
                hw_sum = ""

        problem = _license_problem(e, st)
        if problem:
            return {"ok": False, "where": "none", "label": "Not available", "reason": problem["error"],
                    "tier": None, "model": "", "provider": "", "auto_routed": False,
                    "code": problem["code"], "error": problem["error"], "fix": problem["fix"],
                    "hw_summary": hw_sum, "backend": problem}

        cap = _cap(e, rows)
        try:
            cat = hub.catalog(st).get("models") or {}
        except Exception:
            cat = {}
        inst_tiers = set(_newest_by_tier(inst, rows))
        avail_tiers = set(_newest_by_tier(cat, rows))
        if not inst_tiers and not avail_tiers:
            avail_tiers = {r["id"] for r in rows if isinstance(r, dict) and r.get("id")}
        if hardware is not None:
            try:
                rec = hardware.recommend(hwd, rows, max_tier=cap, installed=inst_tiers, available=avail_tiers)
            except Exception as exc:
                _detail("not_checked", "the hardware check failed: " + _exc_text(exc))
                rec = {"tier": None, "where": "none", "code": "not_checked", "why": MSG_NOT_CHECKED, "per_tier": {}}
        else:
            rec = {"tier": None, "where": "none", "code": "not_checked", "why": MSG_NOT_CHECKED, "per_tier": {}}
        rec_tier = rec.get("tier")
        rec_why = _end_sentence(rec.get("why") or "")
        ram_mb = int((hwd.get("ram_mb") if isinstance(hwd, dict) else 0) or 0)
        light_mode = (os.environ.get("SPECTRANOX_LIGHT_MODE") == "1"
                      or os.path.exists("/run/spectranox/light-mode"))

        # 1. Explicit user configuration saved under Settings > AI
        if s.get("configured") is True and os.environ.get("SPECTRANOX_AI_LEGACY") != "1":
            b = _resolve(s, e, st, with_secrets, hw=hwd, installed_map=inst, net=net)
            bprob = _budget_problem(b)
            if bprob:
                b = bprob
            where = "local" if (s["mode"] == "offline") else "cloud"
            why = (rec_why if (where == "local" and s["offline"].get("tier") == "auto" and rec_why)
                   else ("Chosen in your AI settings (runs on this computer)." if where == "local"
                         else "Chosen in your AI settings (runs online in the cloud)."))
            return {"ok": bool(b.get("ok")), "where": where,
                    "label": b.get("label") or ("On this device" if where == "local" else "Online AI"),
                    "reason": why, "tier": b.get("tier"), "model": b.get("model") or "",
                    "provider": b.get("provider") or "", "auto_routed": False,
                    "code": "" if b.get("ok") else str(b.get("code") or ""),
                    "error": b.get("error", ""), "fix": b.get("fix", ""),
                    "hw_summary": hw_sum, "backend": b}

        # 2. Default automatic hardware-tier routing via spectranox_hardware.recommend()
        if not light_mode and rec_tier:
            s_local = copy.deepcopy(s)
            s_local["configured"] = True
            s_local["mode"] = "offline"
            b = _resolve_offline(s_local, e, st, hwd, inst)
            lbl = b.get("label")
            if lbl == "On this device":
                lbl = f"On this device: Spectranox {_tier_label(rec_tier, rows)}"
            why = rec_why or f"This computer has enough memory to run the {_tier_label(rec_tier, rows)} model locally."
            return {"ok": bool(b.get("ok")), "where": "local", "label": lbl, "reason": why,
                    "tier": rec_tier, "model": b.get("model") or "", "provider": b.get("provider") or "builtin",
                    "auto_routed": True, "code": "" if b.get("ok") else str(b.get("code") or ""),
                    "error": b.get("error", ""), "fix": b.get("fix", ""),
                    "hw_summary": hw_sum, "backend": b}

        # 3. Low-RAM / no-GPU / Light mode -> automatic Cloud route (or graceful plain offline message)
        if light_mode:
            why_cloud = "Light boot mode keeps memory free for your desktop and security tools, so AI uses a cloud model."
        elif ram_mb > 0:
            why_cloud = (f"No local AI model fits in {ram_mb / 1024:.1f} GB of memory alongside the desktop "
                         f"without slowing this computer down, so Spectranox routes AI to the cloud.")
        else:
            why_cloud = rec_why or "No local AI model fits this computer's memory, so Spectranox routes AI to the cloud."

        budget_hit = None
        if net:
            _sdata, sec_readable = _read_secrets()
            sec_status = None
            if not sec_readable:
                try:
                    view = hub.call("settings.get")
                    if isinstance(view, dict) and isinstance(view.get("secrets"), dict):
                        sec_status = view["secrets"]
                except Exception:
                    sec_status = None
            for cand_prov in ("spectranox", "openai", "anthropic", "custom"):
                if not sec_readable:
                    if not isinstance(sec_status, dict):
                        continue
                    if cand_prov == "spectranox" and not (sec_status.get("spectranox") or {}).get("linked"):
                        continue
                    if cand_prov in ("openai", "anthropic") and not (sec_status.get(cand_prov) or {}).get("set"):
                        continue
                s_try = copy.deepcopy(s)
                s_try["configured"] = True
                s_try["mode"] = "online"
                s_try["online"]["provider"] = cand_prov
                if cand_prov == "openai" and not (s_try["providers"]["openai"].get("model") or "").strip():
                    s_try["providers"]["openai"]["model"] = "gpt-4o"
                if with_secrets and not sec_readable:
                    try:
                        b = hub.call("ai.backend", {"settings": s_try})
                    except Exception:
                        b = _resolve_online(s_try, e, st, with_secrets, net=True)
                else:
                    b = _resolve_online(s_try, e, st, with_secrets, net=True)
                if isinstance(b, dict) and b.get("ok"):
                    bprob = _budget_problem(b)
                    if bprob:
                        budget_hit = (cand_prov, b, bprob)
                        continue
                    return {"ok": True, "where": "cloud", "label": b.get("label") or "Cloud AI",
                            "reason": why_cloud, "tier": b.get("tier"), "model": b.get("model") or "",
                            "provider": cand_prov, "auto_routed": True,
                            "code": "", "error": "", "fix": "",
                            "hw_summary": hw_sum, "backend": b}

        if budget_hit is not None:
            _prov, b_orig, bprob = budget_hit
            err = "The paid online AI spending limit has been reached, and no local model fits this computer's memory."
            return {"ok": False, "where": "cloud", "label": b_orig.get("label") or "Cloud AI",
                    "reason": why_cloud, "tier": None, "model": "", "provider": _prov,
                    "auto_routed": True, "code": "budget", "error": err, "fix": bprob["fix"],
                    "hw_summary": hw_sum, "backend": _fail("budget", err, bprob["fix"], bprob.get("command", ""))}

        err = "AI needs an internet connection on this computer because no local model fits its memory."
        fix = ("Connect to the internet and sign in under Settings > License (or save an online AI key under "
               "Settings > AI). All security tools still work offline.")
        return {"ok": False, "where": "cloud", "label": "Cloud AI (internet needed)",
                "reason": why_cloud, "tier": None, "model": "", "provider": "spectranox",
                "auto_routed": True, "code": "low_memory_offline", "error": err, "fix": fix,
                "hw_summary": hw_sum, "backend": _fail("low_memory_offline", err, fix)}
    except Exception as exc:
        _detail("auto_route", "could not choose the automatic AI route: " + _exc_text(exc))
        return {"ok": False, "where": "none", "label": "Not available",
                "reason": MSG_SETTINGS_UNUSABLE, "tier": None, "model": "", "provider": "",
                "auto_routed": False, "code": "internal", "error": MSG_SETTINGS_UNUSABLE,
                "fix": FIX_SETTINGS_UNUSABLE, "hw_summary": "",
                "backend": _fail("internal", MSG_SETTINGS_UNUSABLE, FIX_SETTINGS_UNUSABLE, CMD_RESET)}


def tiers_view(hw=None, state=None, installed_map=None) -> list:
    """One row per tier, with the state the Settings screen shows for it."""
    st = _state(state)
    ent = hub.entitlements(st)
    rows = _tier_rows(st)
    cap = _cap(ent, rows)
    cap_rank = _rank(cap, rows)
    try:
        cat = hub.catalog(st).get("models") or {}
    except Exception:
        cat = {}
    inst = _clean_installed(installed_map) if isinstance(installed_map, dict) else _installed_live()
    settings = load_settings()
    hwd = hw if isinstance(hw, dict) else _detect_hw(settings)
    cat_by_tier = _newest_by_tier(cat, rows)
    inst_by_tier = _newest_by_tier(inst, rows)

    hardware = _optional("spectranox_hardware")
    rec_tier, per_tier = None, {}
    if hardware is not None:
        try:
            rec = hardware.recommend(hwd, rows, max_tier=cap, installed=set(inst_by_tier),
                                     available=set(cat_by_tier))
            rec_tier = rec.get("tier")
            per_tier = rec.get("per_tier") or {}
        except Exception:
            rec_tier, per_tier = None, {}

    try:
        b = _resolve(settings, ent, st, False, hw=hwd, installed_map=inst, net=False)
    except Exception:
        b = {}
    active_tier = b.get("tier") if b.get("ok") and not b.get("legacy") else None
    if active_tier is None and b.get("ok") and b.get("legacy"):
        # Nothing was chosen yet: the assistant uses the default model. An installed model that
        # was made the default is therefore the one in use.
        for tier_id, (_mid, entry) in inst_by_tier.items():
            if entry.get("default") is True and _rank(tier_id, rows) <= cap_rank:
                active_tier = tier_id
                break

    ed = str(ent.get("edition_label") or "edition")
    out = []
    for rank, row in enumerate(rows):
        tid = row["id"]
        pt = per_tier.get(tid) or {}
        if not pt and hardware is not None:
            try:
                f = hardware.fit(row, hwd)
                pt = {"fit": f["fit"], "speed": f["speed"], "reason": f["reason"]}
            except Exception:
                pt = {}
        allowed = rank <= cap_rank
        cat_entry = cat_by_tier.get(tid)
        inst_entry = inst_by_tier.get(tid)
        model = cat_entry[1] if cat_entry else {}
        installed = inst_entry is not None
        inst_version = str(inst_entry[1].get("version") or "") if installed else None
        version = str(model.get("version") or "") if cat_entry else None
        update = bool(installed and cat_entry and hub.version_newer(version, inst_version))
        cloud = model.get("cloud") if isinstance(model.get("cloud"), dict) else {}
        fit_value = pt.get("fit") or "unknown"
        active = tid == active_tier
        if active:
            state_name = "active"
        elif not allowed:
            state_name = "locked"
        elif installed:
            state_name = "update" if update else "installed"
        elif not cat_entry:
            state_name = "unreleased"
        elif fit_value == "no":
            state_name = "too_large"
        else:
            state_name = "available"
        out.append({
            "id": tid, "label": str(row.get("label") or tid.upper()), "params_b": row.get("params_b"),
            "state": state_name, "allowed": allowed,
            "lock_reason": "" if allowed else f"Your {ed} includes models up to {_tier_label(cap, rows)}.",
            "fit": fit_value, "speed": pt.get("speed") or "unknown", "fit_reason": pt.get("reason") or "",
            "disk_ok": bool(pt.get("disk_ok", True)) if pt else True,
            "installed": installed, "installed_version": inst_version,
            "model_id": cat_entry[0] if cat_entry else (inst_entry[0] if inst_entry else None),
            "available": bool(cat_entry), "version": version, "update_available": update,
            "size_mb": _size_mb(model, row), "active": active,
            "recommended": bool(allowed and rec_tier == tid), "cloud": cloud.get("available") is True,
        })
    return out
