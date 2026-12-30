#!/usr/bin/env python3
"""Spectranox model manager.

Reads the vendor's signed model catalog (through spectranox_control), checks that a
model may be downloaded on this machine, downloads its file from the mirrors with
resume support, verifies size and sha256 against the signed file statement, and
installs it into the local Ollama engine over its HTTP API.

Only the Python standard library is used. Nothing here raises to the caller for an
ordinary failure: every public function returns a result with a short "code" and a
"reason" that is one fixed plain sentence from REASONS, safe to show as it is
(docs/ERROR-MESSAGES.md). What really happened (the address, the server's answer, the
exception, the path) goes to the root-only detail log and nowhere else: not into a
result, and not into a job file, which every user can read.
"""

from __future__ import annotations

import copy
import errno
import hashlib
import http.client
import importlib.util
import ipaddress
import json
import math
import os
import pathlib
import re
import shutil
import socket
import ssl
import stat
import sys
import threading
import time
import urllib.parse
import uuid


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

VERSION = "1.0.0"
USER_AGENT = f"spectranox-models/{VERSION}"

OLLAMA_HOME = "/var/lib/ollama"
DEFAULT_OLLAMA_URL = "http://127.0.0.1:11434"
LATEST_TAG = "spectranox-security-ai:latest"
PREVIOUS_TAG = "spectranox-security-ai:previous"
LICENSE_LINK_MSG = "This model is downloaded with your license. Connect it under Settings > License."

# --------------------------------------------------------------------------- #
# What a person is told: a code and its one fixed sentence
# --------------------------------------------------------------------------- #
# Settings keeps sentences of its own for the codes offline, server_problem, disk_full,
# damaged, not_confirmed and install (a failed download); the other codes are shown with the
# sentence from here.
REASONS = {
    # why a model cannot be downloaded (plan)
    "no_list": "The list of models has not arrived yet. Connect to the internet and try again.",
    "unknown_model": "This model is not offered for this computer.",
    "list_fault": "This model cannot be downloaded right now. Try again later.",
    "not_confirmed": "This model file could not be confirmed as a real Spectranox file, so it was not "
                     "downloaded.",
    "not_in_license": "Downloading models is not included in your license.",
    "paused": "Model downloads are paused by Spectranox at the moment. Try again later.",
    "no_models_in_edition": "Your edition does not include models to download.",
    "needs_link": LICENSE_LINK_MSG,
    "cloud_offline": "Spectranox Cloud could not be reached. Check the internet connection and try again.",
    "cloud_refused": "Your license does not include this download. Open Settings > License.",
    "cloud_busy": "Spectranox Cloud is busy. Try again later.",
    "no_address": "This model cannot be downloaded right now. Try again later.",
    "folder": "The folder for downloads cannot be used. If you chose one in the AI settings, choose "
              "another one. Otherwise restart the computer and try again.",
    "check_failed": "This model could not be checked. Try again.",
    # a download that failed
    "offline": "The download did not finish. Check the internet connection and try again.",
    "server_problem": "The download is not available right now. Try again later.",
    "damaged": "The downloaded file was damaged, so it was not installed. Try again.",
    "disk_full": "There is not enough free disk space for this model.",
    "not_saved": "The download could not be saved on this computer. Restart the computer and try again.",
    "install": "The model was downloaded but could not be installed. Restart the computer and try again.",
    "cancelled": "The download was cancelled.",
    "interrupted": "The download stopped because the computer or the service was restarted. Start it again.",
    "failed": "The download failed. Try again.",
    # removing a model
    "not_installed": "This model is not installed.",
    "in_use": "Your AI settings use this model. Choose another model under Settings > AI, then remove it.",
    "is_default": "This is the model the AI uses by default. Install or choose another model under "
                  "Settings > AI, then remove it.",
    "not_removed": "The model could not be removed. Restart the computer and try again.",
}


class Problem(str):
    """One reason why a model cannot be downloaded: the text is a plain sentence for the person,
    .code is for programs. It is a text, so a list of them goes through JSON as sentences."""

    def __new__(cls, text: str = "", code: str = "failed"):
        obj = super().__new__(cls, text or REASONS.get(code) or REASONS["failed"])
        obj.code = code
        return obj


class _Fault(str):
    """What went wrong inside this module: the text is the detail, for the root-only log; .code
    picks the sentence the person gets. Never put the text into a result."""

    def __new__(cls, text: str = "", code: str = "failed"):
        obj = super().__new__(cls, text)
        obj.code = code
        return obj


def _detail(code, detail="") -> None:
    """Keep the detail of a fault for root (the root-only detail log). Never raises."""
    try:
        guard.detail_log("models", code, detail)
    except Exception:
        pass


def _exc_text(exc) -> str:
    """Kind and text of an exception, for the detail log only."""
    return f"{type(exc).__name__}: {exc}"


def _problem(code: str, detail="", text: str = "") -> Problem:
    """A Problem with the fixed sentence of *code* (or *text*, a sentence built from plain data
    such as sizes and edition names); *detail* goes to the detail log."""
    if detail:
        _detail(code, detail)
    return Problem(text, code)


def _gb(mb) -> str:
    """A size for a sentence: "900 MB", "2.6 GB"."""
    mb = float(mb)
    return f"{mb / 1024:.1f} GB" if mb >= 1024 else f"{int(mb)} MB"

MIB = 1024 * 1024
SPACE_FACTOR = 2.1              # the staged file plus the engine's own copy
STAGE_FACTOR = 1.05             # one copy alone, when downloads and the engine use different disks
RECV_SIZE = 256 * 1024
PROGRESS_INTERVAL = 0.25        # at most 4 progress calls a second
CONNECT_TIMEOUT = 15.0
READ_POLL = 0.5                 # socket timeout per read, so a cancel is seen within about a second
IDLE_TIMEOUT = 60.0             # a mirror that sends nothing for this long is given up
MAX_REDIRECTS = 5
GATEWAY_TIMEOUT = 20.0
OLLAMA_TIMEOUT = 30.0
CREATE_TIMEOUT = 1800.0
UPLOAD_TIMEOUT = 600.0
JOBS_KEPT = 30                  # finished job files kept on disk

_MODEL_ID_RE = re.compile(r"[a-z0-9][a-z0-9_-]{1,62}")
_VERSION_RE = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+-]{0,63}")
_SHA_RE = re.compile(r"[0-9a-f]{64}")
_FILE_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,199}")
_OLLAMA_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,199}")
_JOB_ID_RE = re.compile(r"[0-9a-f]{16}")
_HEX32_RE = re.compile(r"[0-9a-f]{32}")
_HEX64_RE = re.compile(r"[0-9a-f]{64}")

ACTIVE_STAGES = ("queued", "downloading", "verifying", "installing")
FINAL_STAGES = ("done", "failed", "cancelled")


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #

def _is_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


def _unlink(path) -> None:
    try:
        os.unlink(path)
    except OSError:
        pass


def _ai_settings() -> dict:
    data = hub.read_json(hub.AI_SETTINGS_PATH, {})
    return data if isinstance(data, dict) else {}


def _installed_path() -> str:
    return os.path.join(str(hub.MODELS_STATE_DIR), "installed.json")


def _read_installed() -> dict:
    data = hub.read_json(_installed_path(), {})
    if not isinstance(data, dict):
        return {}
    return {k: v for k, v in data.items() if isinstance(k, str) and isinstance(v, dict)}


def _safe_url(url) -> str:
    """scheme://host/path of a URL, without user info or query (signed links carry tokens there)."""
    try:
        p = urllib.parse.urlsplit(str(url))
        host = p.hostname or ""
        if p.port:
            host = f"{host}:{p.port}"
        return f"{p.scheme}://{host}{p.path}"[:200]
    except ValueError:
        return "<unreadable address>"


def _private_host(host: str) -> bool:
    host = (host or "").strip().lower().strip("[]")
    if not host:
        return False
    try:
        policy = _load_sibling("spectranox_policy")
        return bool(policy.is_private(host))
    except Exception:
        pass
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_loopback or ip.is_private or ip.is_link_local


def _url_allowed(url) -> tuple:
    """https anywhere; plain http only to a private host."""
    try:
        p = urllib.parse.urlsplit(str(url or "").strip())
        host = p.hostname
        p.port                                   # raises ValueError on a bad port
    except ValueError:
        return False, "the address is not valid"
    scheme = p.scheme.lower()
    if not host:
        return False, "the address has no host"
    if scheme == "https":
        return True, ""
    if scheme == "http" and _private_host(host):
        return True, ""
    return False, "only https addresses are used (plain http only to a machine on the local network)"


def _norm_tag(name) -> str:
    n = str(name or "").strip().lower()
    if n and ":" not in n.rsplit("/", 1)[-1]:
        n += ":latest"
    return n


def _free_mb(path) -> int:
    probe = os.path.abspath(str(path))
    while probe and not os.path.exists(probe):
        parent = os.path.dirname(probe)
        if parent == probe:
            break
        probe = parent
    try:
        return int(shutil.disk_usage(probe or "/").free // MIB)
    except OSError:
        return 0


def _hash_file(path, cancel=None) -> str | None:
    h = hashlib.sha256()
    try:
        with open(path, "rb") as fh:
            while True:
                if cancel is not None and cancel.is_set():
                    raise _Cancelled()
                chunk = fh.read(MIB)
                if not chunk:
                    break
                h.update(chunk)
    except OSError:
        return None
    return h.hexdigest()


def _event(kind: str, detail: dict) -> None:
    """Queue a guard event; only root may write the guard outbox. Never raises."""
    if not _is_root():
        return
    try:
        guard.report_event(kind, detail, defer=True)
    except Exception:
        pass


def _sanitize(text, limit=300) -> str:
    try:
        return hub.sanitize_text(str(text), limit)
    except Exception:
        return str(text)[:limit]


class _Cancelled(Exception):
    pass


class _NetError(Exception):
    """A mirror could not be used. The text is the detail (for the detail log); *code* says what
    the person is told: "offline" (nothing answered) or "server_problem" (it answered wrongly)."""

    def __init__(self, detail: str = "", code: str = "offline"):
        super().__init__(detail)
        self.detail = str(detail)
        self.code = code


class OllamaError(Exception):
    """A step with the AI engine or the files failed. The text is the detail (for the detail
    log); *code* picks the fixed sentence from REASONS."""

    def __init__(self, detail: str = "", code: str = "install"):
        super().__init__(detail)
        self.detail = str(detail)
        self.code = code


class _Meter:
    """Calls progress(done, total, speed_bps) at most once per PROGRESS_INTERVAL."""

    def __init__(self, callback, total: int):
        self.cb = callback if callable(callback) else None
        self.total = int(total)
        self.last_emit = None
        self.base_t = time.monotonic()
        self.base_done = 0
        self.speed = 0

    def reset(self, done: int) -> None:
        self.base_t = time.monotonic()
        self.base_done = done
        self.speed = 0

    def update(self, done: int, force: bool = False) -> None:
        if self.cb is None:
            return
        now = time.monotonic()
        if self.last_emit is not None and now - self.last_emit < PROGRESS_INTERVAL:
            if not force:
                return
            time.sleep(PROGRESS_INTERVAL - (now - self.last_emit))   # keep the rate even for the last call
            now = time.monotonic()
        elapsed = now - self.base_t
        if elapsed >= 0.2:
            self.speed = int(max(0, done - self.base_done) / elapsed)
            self.base_t, self.base_done = now, done
        self.last_emit = now
        try:
            self.cb(int(done), self.total, int(self.speed))
        except Exception:
            pass


# --------------------------------------------------------------------------- #
# Locations
# --------------------------------------------------------------------------- #

def staging_dir(settings=None) -> pathlib.Path:
    """Folder for downloads: settings.models_dir, else <ollama home>/.ollama/spectranox-staging.
    SPECTRANOX_MODELS_STAGING overrides both (tests)."""
    env = os.environ.get("SPECTRANOX_MODELS_STAGING", "").strip()
    if env:
        return pathlib.Path(env)
    s = settings if isinstance(settings, dict) else _ai_settings()
    md = s.get("models_dir")
    if not (isinstance(md, str) and md.strip()):
        off = s.get("offline")
        md = off.get("models_dir") if isinstance(off, dict) else None
    if isinstance(md, str) and md.strip() and os.path.isabs(md.strip()):
        return pathlib.Path(md.strip())
    return pathlib.Path(OLLAMA_HOME) / ".ollama" / "spectranox-staging"


def ollama_url() -> str:
    return (os.environ.get("SPECTRANOX_OLLAMA_URL", "").strip() or DEFAULT_OLLAMA_URL).rstrip("/")


def store_dir() -> str:
    """Where the AI engine keeps its own copy of every model."""
    return os.path.join(OLLAMA_HOME, ".ollama", "models")


def _device_of(path):
    probe = os.path.abspath(str(path))
    while probe and not os.path.exists(probe):
        parent = os.path.dirname(probe)
        if parent == probe:
            break
        probe = parent
    try:
        return os.stat(probe or "/").st_dev
    except OSError:
        return None


def _same_filesystem(a, b) -> bool:
    da, db = _device_of(a), _device_of(b)
    return da is None or db is None or da == db


def _staging_problem(folder) -> str:
    """Why the root service must not download into this folder ("" when it may). The text names
    folders: it is a detail for the root-only log, and the person gets REASONS["folder"].

    The folder comes from a setting that the desktop user can change, and the service writes there
    as root. So the folder, and every folder above it, has to be one that an ordinary user cannot
    rearrange: no links in the path, owned by root or a system account, not writable by others."""
    if not _is_root():
        return ""                       # an unprivileged run can only write what the user could anyway
    try:
        folder = os.path.abspath(str(folder))
        probe = folder
        while True:
            if os.path.lexists(probe):
                st = os.lstat(probe)
                if stat.S_ISLNK(st.st_mode):
                    return (f"the downloads folder cannot be used: {probe} is a link. "
                            "Choose a real folder under Settings > AI.")
                if not stat.S_ISDIR(st.st_mode):
                    return f"the downloads folder cannot be used: {probe} is not a folder"
                sticky = bool(st.st_mode & stat.S_ISVTX)
                if st.st_uid >= 1000 or (st.st_mode & 0o022 and not sticky):
                    return (f"the downloads folder cannot be used: {probe} can be changed by other users. "
                            f"Create a folder that belongs to root, for example: sudo install -d -m 755 {folder}")
            parent = os.path.dirname(probe)
            if parent == probe:
                return ""
            probe = parent
    except OSError as exc:
        return "the downloads folder cannot be checked: " + _exc_text(exc)


def _make_staging(folder) -> None:
    folder = str(folder)
    bad = _staging_problem(folder)
    if bad:
        raise OllamaError(bad, "folder")
    if not os.path.isdir(folder):
        os.makedirs(folder, mode=0o755, exist_ok=True)
        try:
            os.chmod(folder, 0o755)
        except OSError:
            pass
        bad = _staging_problem(folder)          # the folders just created are checked too
        if bad:
            raise OllamaError(bad, "folder")


# --------------------------------------------------------------------------- #
# Ollama API
# --------------------------------------------------------------------------- #

def _ollama_conn(timeout: float):
    p = urllib.parse.urlsplit(ollama_url())
    host = p.hostname or "127.0.0.1"
    if p.scheme == "https":
        return http.client.HTTPSConnection(host, p.port or 443, timeout=timeout,
                                           context=ssl.create_default_context())
    return http.client.HTTPConnection(host, p.port or 80, timeout=timeout)


def _parse_json(raw: bytes):
    if not raw:
        return None
    try:
        return json.loads(raw)
    except ValueError:
        pass
    for line in reversed(raw.splitlines()):           # a streamed answer: the last line decides
        line = line.strip()
        if line:
            try:
                return json.loads(line)
            except ValueError:
                return None
    return None


def _ollama(method: str, path: str, body=None, timeout: float = OLLAMA_TIMEOUT) -> tuple:
    """(status, parsed JSON or None, raw bytes); OllamaError when the engine does not answer."""
    conn = _ollama_conn(timeout)
    try:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        conn.request(method, path, body=data, headers=headers)
        resp = conn.getresponse()
        raw = b"" if method == "HEAD" else resp.read(4 * MIB)
        status = resp.status
    except (OSError, http.client.HTTPException, ValueError) as exc:
        raise OllamaError(f"the AI engine (Ollama) at {ollama_url()} did not answer {method} {path}: "
                          + _exc_text(exc), "install") from None
    finally:
        conn.close()
    return status, _parse_json(raw), raw


def _err_text(status: int, data, raw: bytes) -> str:
    if isinstance(data, dict) and data.get("error"):
        return f"HTTP {status}: {str(data['error'])[:300]}"
    text = raw.decode("utf-8", "replace").strip()[:300] if raw else ""
    return f"HTTP {status}" + (f": {text}" if text else "")


def _tags():
    """Set of normalized model names in the engine, or None when it does not answer."""
    try:
        status, data, _raw = _ollama("GET", "/api/tags", timeout=10)
    except OllamaError:
        return None
    if status != 200 or not isinstance(data, dict):
        return None
    names = set()
    rows = data.get("models")
    for row in rows if isinstance(rows, list) else []:
        if isinstance(row, dict):
            for key in ("name", "model"):
                if isinstance(row.get(key), str) and row[key]:
                    names.add(_norm_tag(row[key]))
    return names


def _tag_digests():
    """{normalized model name: digest} for the engine's models, or None when it does not answer."""
    try:
        status, data, _raw = _ollama("GET", "/api/tags", timeout=10)
    except OllamaError:
        return None
    if status != 200 or not isinstance(data, dict):
        return None
    out = {}
    rows = data.get("models")
    for row in rows if isinstance(rows, list) else []:
        if isinstance(row, dict) and isinstance(row.get("digest"), str) and row["digest"]:
            for key in ("name", "model"):
                if isinstance(row.get(key), str) and row[key]:
                    out[_norm_tag(row[key])] = row["digest"]
    return out


def _have_blob(sha: str):
    """True / False, or None when the engine does not answer."""
    try:
        status, _d, _r = _ollama("HEAD", f"/api/blobs/sha256:{sha}", timeout=10)
    except OllamaError:
        return None
    if status == 200:
        return True
    if status == 404:
        return False
    return None


def _copy(source: str, destination: str) -> None:
    status, data, raw = _ollama("POST", "/api/copy", {"source": source, "destination": destination})
    if status != 200:
        raise OllamaError(f"copying {source} to {destination} failed: {_err_text(status, data, raw)}")


# --------------------------------------------------------------------------- #
# Catalog entries
# --------------------------------------------------------------------------- #

def _check_entry(model_id, m, tiers: list, editions: dict) -> tuple:
    """(problems, weights file entry or None) for one catalog entry."""
    probs: list = []
    if not isinstance(model_id, str) or not _MODEL_ID_RE.fullmatch(model_id):
        probs.append("the model id is not valid")
    if not isinstance(m, dict):
        return probs + ["the catalog entry is not an object"], None
    version = m.get("version")
    if not isinstance(version, str) or not _VERSION_RE.fullmatch(version):
        probs.append("the entry has no valid version")
    tier = m.get("tier")
    if not isinstance(tier, str) or tier.strip().lower() not in tiers:
        probs.append(f"the tier {tier!r} is not one of the known tiers")
    name = m.get("ollama_name")
    if not isinstance(name, str) or not _OLLAMA_NAME_RE.fullmatch(name) or ".." in name:
        probs.append("the Ollama name is missing or has characters outside A-Z a-z 0-9 . _ : / -")
    emin = m.get("edition_min")
    if not isinstance(emin, str) or emin not in editions:
        probs.append(f"the minimum edition {emin!r} is not a known edition")
    for key in ("gated", "alias_latest"):
        if key in m and m[key] is not None and not isinstance(m[key], bool):
            probs.append(f"{key} must be true or false")
    ctx = m.get("context")
    if ctx is not None and (isinstance(ctx, bool) or not isinstance(ctx, int) or ctx <= 0):
        probs.append("context must be a positive whole number")
    if m.get("parameters") is not None and not isinstance(m.get("parameters"), dict):
        probs.append("parameters must be an object")
    for key in ("system", "template"):
        if m.get(key) is not None and not isinstance(m.get(key), str):
            probs.append(f"{key} must be text")
    files = m.get("files")
    if not isinstance(files, list):
        return probs + ["the entry has no file list"], None
    weights = [f for f in files if isinstance(f, dict) and f.get("role") == "weights"]
    if len(weights) != 1:
        return probs + [f"the entry must have exactly one weights file (it has {len(weights)})"], None
    f = weights[0]
    fname = f.get("name")
    if (not isinstance(fname, str) or not _FILE_NAME_RE.fullmatch(fname) or ".." in fname
            or "/" in fname or "\\" in fname):
        probs.append("the file name is missing or not a plain file name (no folders, no '..')")
    size = f.get("size")
    if isinstance(size, bool) or not isinstance(size, int) or size <= 0:
        probs.append("the file size is not a positive whole number")
    sha = f.get("sha256")
    if not isinstance(sha, str) or not _SHA_RE.fullmatch(sha):
        probs.append("the file sha256 is not 64 lowercase hex characters")
    sig = f.get("sig")
    if not isinstance(sig, str) or not sig:
        probs.append("the file has no signature")
    urls = f.get("urls")
    if urls is not None and (not isinstance(urls, list) or not all(isinstance(u, str) for u in urls)):
        probs.append("the file urls must be a list of addresses")
    return probs, f


def _catalog_entry(model_id, st) -> tuple:
    """(entry, weights file, problems, vendor config) for *model_id*; signature checked."""
    cat = hub.catalog(st)
    models = cat.get("models") if isinstance(cat.get("models"), dict) else {}
    if not models:
        return None, None, [_problem("no_list")], {}
    raw = models.get(model_id) if isinstance(model_id, str) else None
    if raw is None:
        return None, None, [_problem("unknown_model", f"{str(model_id)[:80]!r} is not in the model catalog")], {}
    vcfg = hub.vendor_config(st)
    tiers = [r["id"] for r in hub.tier_table(vcfg)]
    editions = vcfg.get("editions") if isinstance(vcfg.get("editions"), dict) else {}
    bad, f = _check_entry(model_id, raw, tiers, editions)
    model = copy.deepcopy(raw) if isinstance(raw, dict) else {}
    model["id"] = model_id
    if bad:
        # A mistake in the vendor's list: nothing the person can fix, and its words name fields.
        return model, f, [_problem("list_fault", f"the catalog entry of {model_id} cannot be used: "
                                                 + "; ".join(bad))], vcfg
    ok, why = hub.verify_model_file(model_id, raw["version"], f["size"], f["sha256"], f["sig"])
    if not ok:
        return model, f, [_problem("not_confirmed", f"the file signature of {model_id} does not match the "
                                                    f"catalog ({why})")], vcfg
    return model, f, [], vcfg


# --------------------------------------------------------------------------- #
# Plain HTTP(S) client for mirrors (cancel-aware, resumable)
# --------------------------------------------------------------------------- #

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
                        raise _NetError("bad chunk header", "server_problem")
                    break
                line = self.buf[:i].split(b";", 1)[0].strip()
                self.buf = self.buf[i + 2:]
                try:
                    size = int(line, 16)
                except ValueError:
                    raise _NetError("bad chunk header", "server_problem") from None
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


def _connect(host: str, port: int, tls: bool, cancel):
    """Open a (TLS) connection in a helper thread so that *cancel* is honoured quickly."""
    box: dict = {}
    lock = threading.Lock()

    def work():
        sock = None
        try:
            sock = socket.create_connection((host, port), timeout=CONNECT_TIMEOUT)
            if tls:
                sock = ssl.create_default_context().wrap_socket(sock, server_hostname=host)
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

    t = threading.Thread(target=work, name="spx-models-connect", daemon=True)
    t.start()
    while t.is_alive():
        if cancel.is_set():
            with lock:
                box["abandoned"] = True
                sock = box.pop("sock", None)
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
            raise _Cancelled()
        t.join(0.1)
    if "sock" in box:
        return box["sock"]
    failed = box.get("error")
    raise _NetError("could not connect to " + f"{host}:{port}: "
                    + (_exc_text(failed) if isinstance(failed, BaseException) else "connection failed"))


class _Resp:
    def __init__(self, sock, code: int, headers: dict, rest: bytes, cancel):
        self.sock = sock
        self.code = code
        self.headers = headers
        self.rest = rest
        self.cancel = cancel

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass

    @property
    def content_length(self):
        if "chunked" in self.headers.get("transfer-encoding", "").lower():
            return None
        try:
            n = int(self.headers["content-length"])
            return n if n >= 0 else None
        except (KeyError, ValueError):
            return None

    def _recv(self) -> bytes:
        last = time.monotonic()
        while True:
            if self.cancel.is_set():
                raise _Cancelled()
            if time.monotonic() - last > IDLE_TIMEOUT:
                raise _NetError(f"the server sent nothing for {int(IDLE_TIMEOUT)} seconds")
            try:
                return self.sock.recv(RECV_SIZE)
            except (socket.timeout, TimeoutError, ssl.SSLWantReadError):
                continue
            except OSError as exc:
                raise _NetError("the connection failed: " + _exc_text(exc)) from None

    def body(self):
        """Yield body bytes until the body ends or the connection closes."""
        data, self.rest = self.rest, b""
        if "chunked" in self.headers.get("transfer-encoding", "").lower():
            dec = _Dechunker()
            while True:
                out = dec.feed(data) if data else b""
                if out:
                    yield out
                if dec.done:
                    return
                data = self._recv()
                if not data:
                    return
        cl = self.content_length
        if cl is not None:
            remaining = cl
            while remaining > 0:
                take = data[:remaining]
                if take:
                    remaining -= len(take)
                    yield take
                if remaining <= 0:
                    return
                data = self._recv()
                if not data:
                    return
            return
        while True:
            if data:
                yield data
            data = self._recv()
            if not data:
                return


def _request(url: str, start: int, cancel) -> _Resp:
    try:
        p = urllib.parse.urlsplit(url)
        port = p.port
    except ValueError:
        raise _NetError("the address is not valid", "server_problem") from None
    tls = p.scheme.lower() == "https"
    host = p.hostname or ""
    target = (p.path or "/") + (f"?{p.query}" if p.query else "")
    if any(c in target for c in "\r\n \t"):
        raise _NetError("the address has spaces or line breaks", "server_problem")
    sock = _connect(host, port or (443 if tls else 80), tls, cancel)
    try:
        sock.settimeout(READ_POLL)
        lines = [f"GET {target} HTTP/1.1", f"Host: {p.netloc.rsplit('@', 1)[-1]}", f"User-Agent: {USER_AGENT}",
                 "Accept: */*", "Accept-Encoding: identity", "Connection: close"]
        if start > 0:
            lines.append(f"Range: bytes={start}-")
        sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1"))
        resp = _Resp(sock, 0, {}, b"", cancel)
        buf = b""
        while b"\r\n\r\n" not in buf:
            if len(buf) > 65536:
                raise _NetError("the answer head is too large", "server_problem")
            data = resp._recv()
            if not data:
                raise _NetError("the connection closed before an answer")
            buf += data
        head, _, rest = buf.partition(b"\r\n\r\n")
        hl = head.decode("latin-1").split("\r\n")
        m = re.match(r"HTTP/\d(?:\.\d)?\s+(\d{3})", hl[0])
        if not m:
            raise _NetError("not an HTTP answer", "server_problem")
        headers = {}
        for line in hl[1:]:
            k, _, v = line.partition(":")
            headers[k.strip().lower()] = v.strip()
        resp.code, resp.headers, resp.rest = int(m.group(1)), headers, rest
        return resp
    except BaseException:
        try:
            sock.close()
        except OSError:
            pass
        raise


def _get(url: str, start: int, cancel) -> _Resp:
    """GET with Range from *start*; follows https -> https redirects only."""
    current = url
    for _hop in range(MAX_REDIRECTS + 1):
        resp = _request(current, start, cancel)
        if resp.code in (301, 302, 303, 307, 308):
            loc = resp.headers.get("location", "")
            resp.close()
            if not loc:
                raise _NetError(f"redirect {resp.code} without a location", "server_problem")
            nxt = urllib.parse.urljoin(current, loc)
            try:
                ok = (urllib.parse.urlsplit(current).scheme.lower() == "https"
                      and urllib.parse.urlsplit(nxt).scheme.lower() == "https"
                      and bool(urllib.parse.urlsplit(nxt).hostname))
            except ValueError:
                ok = False
            if not ok:
                raise _NetError(f"refused a redirect to {_safe_url(nxt)} (only https to https is followed)",
                                "server_problem")
            current = nxt
            continue
        return resp
    raise _NetError("too many redirects", "server_problem")


_CONTENT_RANGE_RE = re.compile(r"bytes\s+(\d+)-(\d+)/(\d+|\*)")


def _fetch(url: str, part: str, size: int, meter: _Meter, cancel) -> tuple:
    """One attempt against one mirror. Returns (status, sha256 hex or None, start offset);
    status is "complete", "restart" (delete the part and ask again from 0) or a _Fault: the
    detail of the failure, with the code of what the person is told."""
    wrong = "server_problem"
    start = os.path.getsize(part) if os.path.isfile(part) else 0
    resp = _get(url, start, cancel)
    try:
        code = resp.code
        if code == 416:
            if start > 0:
                return "restart", None, start
            return _Fault("the server answered HTTP 416", wrong), None, start
        if code == 200:
            offset = 0
        elif code == 206:
            m = _CONTENT_RANGE_RE.fullmatch(resp.headers.get("content-range", "").strip())
            if not m or int(m.group(1)) != start:
                return ("restart" if start > 0
                        else _Fault("the server sent a partial answer that was not asked for", wrong)), None, start
            if m.group(3) != "*" and int(m.group(3)) != size:
                return _Fault(f"the server's file is {m.group(3)} bytes; the signed size is {size}", wrong), None, start
            offset = start
        else:
            return _Fault(f"the server answered HTTP {code}", wrong), None, start
        cl = resp.content_length
        if cl is not None and cl != size - offset:
            return _Fault(f"the server announced {cl} bytes where {size - offset} were expected", wrong), None, start
        hasher = hashlib.sha256()
        if offset:
            with open(part, "rb") as fh:
                left = offset
                while left > 0:
                    if cancel.is_set():
                        raise _Cancelled()
                    chunk = fh.read(min(MIB, left))
                    if not chunk:
                        return "restart", None, start
                    hasher.update(chunk)
                    left -= len(chunk)
        done = offset
        meter.reset(done)
        meter.update(done)
        with open(part, "ab" if offset else "wb") as fh:
            for chunk in resp.body():
                if done + len(chunk) > size:
                    fh.close()
                    _unlink(part)
                    return _Fault(f"the server sent more than the signed size of {size} bytes", wrong), None, start
                fh.write(chunk)
                hasher.update(chunk)
                done += len(chunk)
                meter.update(done)
        if done < size:
            return _Fault(f"the connection ended after {done} of {size} bytes", "offline"), None, start
        meter.update(done, force=True)
        return "complete", hasher.hexdigest(), offset
    finally:
        resp.close()


def _from_mirror(url: str, part: str, size: int, sha: str, meter: _Meter, cancel) -> str:
    """"ok", "cancelled", or a _Fault for this mirror (the detail, and the code for the person)."""
    ok, why = _url_allowed(url)
    if not ok:
        return _Fault(why, "server_problem")
    reason = _Fault("no answer", "offline")
    for attempt in range(2):
        try:
            status, digest, offset = _fetch(url, part, size, meter, cancel)
        except _Cancelled:
            return "cancelled"
        except _NetError as exc:
            return _Fault(exc.detail, exc.code)
        except OSError as exc:
            return _Fault("the download could not be written: " + _exc_text(exc),
                          "disk_full" if exc.errno == errno.ENOSPC else "not_saved")
        if status == "restart":
            _unlink(part)
            reason = _Fault("the server could not continue the partial download", "server_problem")
            continue
        if status != "complete":
            return status if isinstance(status, _Fault) else _Fault(str(status), "server_problem")
        if os.path.getsize(part) != size:
            _unlink(part)
            return _Fault("the downloaded file has the wrong size", "damaged")
        if digest == sha:
            return "ok"
        _unlink(part)                       # never resume from bytes the hash rejected
        reason = _Fault("the downloaded file does not match the signed sha256", "damaged")
        if offset == 0:
            return reason
        # the earlier bytes came from another mirror: try this one once more from the start
    return reason


# --------------------------------------------------------------------------- #
# Gateway (gated models)
# --------------------------------------------------------------------------- #

def _cloud_bearer():
    secrets = hub.read_json(hub.SECRETS_PATH, {})
    spx = secrets.get("spectranox") if isinstance(secrets, dict) else None
    if not isinstance(spx, dict):
        return None
    token, kh = spx.get("cloud_token"), spx.get("key_hash")
    if not (isinstance(token, str) and _HEX64_RE.fullmatch(token) and isinstance(kh, str) and _HEX32_RE.fullmatch(kh)):
        return None
    return f"spx1.{kh}.{token}"


def _post_json(url: str, body: dict, headers: dict, timeout: float) -> tuple:
    p = urllib.parse.urlsplit(url)
    if p.scheme == "https":
        conn = http.client.HTTPSConnection(p.hostname, p.port or 443, timeout=timeout,
                                           context=ssl.create_default_context())
    else:
        conn = http.client.HTTPConnection(p.hostname, p.port or 80, timeout=timeout)
    try:
        path = (p.path or "/") + (f"?{p.query}" if p.query else "")
        conn.request("POST", path, body=json.dumps(body).encode("utf-8"), headers=headers)
        resp = conn.getresponse()
        raw = resp.read(MIB)
        return resp.status, _parse_json(raw)
    finally:
        conn.close()


def _gateway_urls(aid: str, st) -> tuple:
    """(download addresses, None) or ([], a _Fault: the detail and the code for the person)."""
    bearer = _cloud_bearer()
    if not bearer:
        return [], _Fault("no cloud sign-in is saved on this device", "needs_link")
    bases = [b for b in hub.endpoints(st).get("cloud") or [] if _url_allowed(b)[0]]
    if not bases:
        return [], _Fault("no Spectranox cloud address is configured on this machine yet", "cloud_offline")
    headers = {"Authorization": f"Bearer {bearer}", "Content-Type": "application/json",
               "Accept": "application/json", "User-Agent": USER_AGENT}
    try:
        headers["X-Spectranox-Machine"] = str(guard.machine_id())
    except Exception:
        pass
    try:
        headers["X-Spectranox-Version"] = str(guard.os_version())
    except Exception:
        pass
    last = _Fault("the Spectranox cloud did not answer", "cloud_offline")
    for base in bases:
        url = base.rstrip("/") + "/v1/downloads"
        try:
            status, data = _post_json(url, {"artifact": aid}, headers, GATEWAY_TIMEOUT)
        except (OSError, http.client.HTTPException, ValueError) as exc:
            last = _Fault(f"could not reach the Spectranox cloud at {_safe_url(base)}: " + _exc_text(exc),
                          "cloud_offline")
            continue
        if status == 200 and isinstance(data, dict):
            urls = [u for u in hub.as_list(data.get("urls")) if isinstance(u, str) and _url_allowed(u)[0]]
            if urls:
                return urls, None
            last = _Fault(f"the Spectranox cloud at {_safe_url(base)} returned no usable download address",
                          "cloud_busy")
            continue
        err = data.get("error") if isinstance(data, dict) else None
        code = err.get("code") if isinstance(err, dict) else err
        msg = err.get("message") if isinstance(err, dict) else ""
        detail = ", ".join(str(x)[:160] for x in (code, msg) if x)
        if status in (401, 403, 402):
            return [], _Fault(f"the Spectranox cloud at {_safe_url(base)} refused the download: HTTP {status}"
                              + (f" ({detail})" if detail else ""), "cloud_refused")
        last = _Fault(f"the Spectranox cloud at {_safe_url(base)} answered HTTP {status}"
                      + (f" ({detail})" if detail else ""), "cloud_busy")
    return [], last


# --------------------------------------------------------------------------- #
# Public API
# --------------------------------------------------------------------------- #

def installed() -> dict:
    """installed.json, reconciled with GET /api/tags when Ollama answers."""
    data = _read_installed()
    tags = _tags()
    if tags is None:
        return data
    return {k: v for k, v in data.items() if _norm_tag(v.get("ollama_name")) in tags}


def plan(model_id: str, *, state=None, hw=None) -> dict:
    """Whether *model_id* can be downloaded now. "problems" holds plain sentences (each a Problem
    with a .code), "codes" their codes in the same order, "code" and "reason" the first of them."""
    out = {"ok": False, "problems": [], "codes": [], "code": "", "reason": "", "model": {}, "file": {},
           "urls": [], "need_mb": 0, "free_mb": 0, "have_blob": False}
    probs = out["problems"]
    try:
        st = state if isinstance(state, dict) and "license" in state else hub.load_state()
        model, f, bad, vcfg = _catalog_entry(model_id, st)
        out["model"] = model or {}
        out["file"] = copy.deepcopy(f) if isinstance(f, dict) else {}
        probs.extend(bad)
        if model is None:
            return _finish(out)
        ent = hub.entitlements(st)
        feats = ent.get("features") if isinstance(ent.get("features"), dict) else {}
        if feats.get("models.download") is not True:
            probs.append(_problem("not_in_license"))
        if isinstance(ent.get("kill"), dict) and ent["kill"].get("downloads") is True:
            probs.append(_problem("paused"))
        rows = hub.tier_table(vcfg) if vcfg else hub.tier_table()
        tiers = [r["id"] for r in rows]
        labels = {r["id"]: str(r.get("label") or r["id"].upper()) for r in rows}
        tier = str(model.get("tier") or "").strip().lower()
        max_tier = ent.get("max_tier")
        if tier in tiers:
            if max_tier not in tiers:
                probs.append(_problem("no_models_in_edition"))
            elif tiers.index(tier) > tiers.index(max_tier):
                probs.append(_problem("edition", text=(
                    f"The {labels[tier]} model needs a higher edition. "
                    f"{ent.get('edition_label') or 'Your edition'} allows models up to {labels[max_tier]}.")))
        editions = vcfg.get("editions") if isinstance(vcfg, dict) and isinstance(vcfg.get("editions"), dict) else {}
        emin = editions.get(model.get("edition_min")) if isinstance(model.get("edition_min"), str) else None
        if isinstance(emin, dict):
            need_rank = emin.get("rank") if isinstance(emin.get("rank"), int) else 0
            have_rank = ent.get("edition_rank") if isinstance(ent.get("edition_rank"), int) else 0
            if have_rank < need_rank:
                probs.append(_problem("edition", text=(
                    f"This model needs the {emin.get('label') or 'next edition'} or higher.")))
        if probs:
            return _finish(out)
        size, sha = f["size"], f["sha256"]
        have = _have_blob(sha) is True
        out["have_blob"] = have
        stage = staging_dir()
        split = hw is None and not _same_filesystem(stage, store_dir())
        if hw is not None:
            storage = hw.get("storage") if isinstance(hw, dict) else None
            free = storage.get("free_mb") if isinstance(storage, dict) else None
            out["free_mb"] = int(free) if isinstance(free, (int, float)) and not isinstance(free, bool) else 0
        else:
            out["free_mb"] = _free_mb(stage)
        if have:
            return _finish(out)
        bad_folder = _staging_problem(stage)
        if bad_folder:
            probs.append(_problem("folder", bad_folder))
        # The download and the engine's own copy share a disk unless the downloads folder was moved.
        out["need_mb"] = int(math.ceil(size * (STAGE_FACTOR if split else SPACE_FACTOR) / MIB))
        if split:
            out["store_need_mb"] = out["need_mb"]
            out["store_free_mb"] = _free_mb(store_dir())
        aid = hub.artifact_id("model", model_id, model["version"], f["name"])
        if model.get("gated") is True:
            urls, why = _gateway_urls(aid, st)
        else:
            cand = list(hub.links(aid, st)) + [u for u in (f.get("urls") or []) if isinstance(u, str)]
            urls, why = [], None
            for u in cand:
                u = u.strip()
                if u and u not in urls and _url_allowed(u)[0]:
                    urls.append(u)
            if not urls:
                why = _Fault(f"no usable download address is published for {model_id} yet", "no_address")
        out["urls"] = urls
        if why is not None:
            probs.append(_problem(why.code, f"{model_id}: {why}"))
        if split:
            if out["free_mb"] < out["need_mb"]:
                probs.append(_problem("disk_full", f"the downloads folder {stage} is too small", text=(
                    f"There is not enough free space in the downloads folder: {_gb(out['need_mb'])} is needed "
                    f"and {_gb(out['free_mb'])} is free.")))
            if out["store_free_mb"] < out["store_need_mb"]:
                probs.append(_problem("disk_full", text=(
                    f"There is not enough free space on the system disk for this model: "
                    f"{_gb(out['store_need_mb'])} is needed and {_gb(out['store_free_mb'])} is free.")))
        elif out["free_mb"] < out["need_mb"]:
            probs.append(_problem("disk_full", text=(
                f"There is not enough free disk space for this model: {_gb(out['need_mb'])} is needed and "
                f"{_gb(out['free_mb'])} is free.")))
    except Exception as exc:                 # never crash the caller
        probs.append(_problem("check_failed", f"{str(model_id)[:80]} could not be checked: " + _exc_text(exc)))
    return _finish(out)


# Of a plan, what a person reads. The rest (where the file is downloaded from, its checksum
# and signature, the model's inner texts) is for the code that downloads, in this process.
PLAN_SHOWN = ("ok", "problems", "codes", "code", "reason", "need_mb", "free_mb", "store_need_mb",
              "store_free_mb", "have_blob")
PLAN_MODEL_SHOWN = ("id", "title", "tier", "version", "notes")


def plan_view(p) -> dict:
    """A plan (see plan) as it may be handed to any user: also when the answer is "no", it
    holds no address, no checksum, no signature and none of the model's inner texts."""
    p = p if isinstance(p, dict) else {}
    out = {k: p[k] for k in PLAN_SHOWN if k in p}
    out["problems"] = [str(x) for x in out.get("problems") or []]
    model = p.get("model") if isinstance(p.get("model"), dict) else {}
    out["model"] = {k: model[k] for k in PLAN_MODEL_SHOWN if k in model}
    f = p.get("file") if isinstance(p.get("file"), dict) else {}
    size = f.get("size")
    if isinstance(size, int) and not isinstance(size, bool) and size > 0:
        out["model"]["size"] = size
    return out


def not_offered(model_id, state=None):
    """Why *model_id* cannot become a download at all, as a Problem (no list of models has
    arrived, or the model is not in it), or None when the list names it. Writes no detail
    line: any user can ask this as often as they like."""
    try:
        st = state if isinstance(state, dict) and "license" in state else hub.load_state()
        models = hub.catalog(st).get("models")
        models = models if isinstance(models, dict) else {}
        if not models:
            return Problem(code="no_list")
        if not isinstance(model_id, str) or model_id not in models:
            return Problem(code="unknown_model")
    except Exception as exc:
        return _problem("check_failed", "the list of models could not be read: " + _exc_text(exc))
    return None


def _finish(out: dict) -> dict:
    probs = out["problems"]
    out["ok"] = not probs
    out["codes"] = [str(getattr(p, "code", "") or "failed") for p in probs]
    out["code"] = out["codes"][0] if probs else ""
    out["reason"] = str(probs[0]) if probs else ""
    return out


def _failed(res: dict, code: str, detail="", reason: str = "") -> dict:
    """Mark *res* as failed with *code* and its fixed sentence (or *reason*, a sentence that is
    plain already); *detail* goes to the root-only detail log."""
    if detail:
        _detail(code, detail)
    res.update(ok=False, code=code, reason=reason or REASONS.get(code) or REASONS["failed"])
    return res


def _worst(faults) -> str:
    """One code for a download that failed at every address. "No connection" only when nothing
    answered anywhere; a full disk or a damaged file says more than "try again later"."""
    codes = [getattr(f, "code", "server_problem") for f in faults]
    if codes and all(c == "offline" for c in codes):
        return "offline"
    for code in ("disk_full", "not_saved", "damaged"):
        if code in codes:
            return code
    return "server_problem"


def download(model_id: str, *, progress=None, cancel=None) -> dict:
    """Download the file of *model_id* into the downloads folder.
    {"ok": True, "path"}, or {"ok": False, "code", "reason"} with one fixed plain sentence."""
    res = {"ok": False, "path": "", "code": "", "reason": "", "mirror": ""}
    cancel = cancel if cancel is not None else threading.Event()
    try:
        p = plan(model_id)
        if not p["ok"]:
            res.update(code=p["code"], reason=p["reason"], problems=[str(x) for x in p["problems"]])
            return res
        f = p["file"]
        size, sha = f["size"], f["sha256"]
        folder = str(staging_dir())
        _make_staging(folder)
        final = os.path.join(folder, f["name"])
        part = final + ".part"
        meter = _Meter(progress, size)
        try:
            if os.path.isfile(final):
                if os.path.getsize(final) == size and _hash_file(final, cancel) == sha:
                    meter.update(size, force=True)
                    res.update(ok=True, path=final, mirror="staged")
                    return res
                _unlink(final)
            if os.path.isfile(part):
                n = os.path.getsize(part)
                if n > size:
                    _unlink(part)
                elif n == size:
                    if _hash_file(part, cancel) == sha:
                        os.replace(part, final)
                        meter.update(size, force=True)
                        res.update(ok=True, path=final, mirror="staged")
                        return res
                    _unlink(part)
        except _Cancelled:
            return _failed(res, "cancelled")
        if not p["urls"]:
            if p["have_blob"]:
                # The AI engine holds this file already: there is nothing to download, and
                # install() works without a file. (It used to fail here with an instruction
                # no user could follow.)
                res.update(ok=True, path="", mirror="engine")
                return res
            return _failed(res, "no_address", f"{model_id}: the plan holds no download address")
        reasons, faults = [], []
        for url in p["urls"]:
            if cancel.is_set():
                res["mirror"] = url
                return _failed(res, "cancelled")
            r = _from_mirror(url, part, size, sha, meter, cancel)
            if r == "ok":
                os.replace(part, final)
                try:
                    os.chmod(final, 0o644)
                except OSError:
                    pass
                res.update(ok=True, path=final, mirror=url, reason="")
                return res
            if r == "cancelled":
                res["mirror"] = url
                return _failed(res, "cancelled")
            faults.append(r)
            reasons.append(f"{_safe_url(url)}: {r}")
        return _failed(res, _worst(faults),
                       f"{model_id}: every download address failed: " + "; ".join(reasons))
    except OllamaError as exc:
        return _failed(res, exc.code, f"{str(model_id)[:80]}: the download could not start: " + exc.detail)
    except OSError as exc:
        return _failed(res, "disk_full" if exc.errno == errno.ENOSPC else "not_saved",
                       f"{str(model_id)[:80]}: the download failed: " + _exc_text(exc))
    except Exception as exc:
        return _failed(res, "failed", f"{str(model_id)[:80]}: the download failed: " + _exc_text(exc))


def _create_body(model: dict, f: dict) -> dict:
    body = {"model": model["ollama_name"], "files": {f["name"]: f"sha256:{f['sha256']}"}}
    if isinstance(model.get("system"), str) and model["system"]:
        body["system"] = model["system"]
    params = dict(model.get("parameters") or {})
    ctx = model.get("context")
    if isinstance(ctx, int) and not isinstance(ctx, bool) and ctx > 0:
        params["num_ctx"] = ctx
    body["parameters"] = params
    if isinstance(model.get("template"), str) and model["template"]:
        body["template"] = model["template"]
    body["stream"] = False
    return body


def _upload_blob(path: str, sha: str, size: int, progress) -> tuple:
    """Stream the file to POST /api/blobs/sha256:<hex>. (hash_ok True/False/None, "" or a _Fault:
    the detail, with the code for the person)."""
    conn = _ollama_conn(UPLOAD_TIMEOUT)
    hasher = hashlib.sha256()
    meter = _Meter(progress, size)
    done = 0
    try:
        conn.putrequest("POST", f"/api/blobs/sha256:{sha}", skip_accept_encoding=True)
        conn.putheader("Content-Type", "application/octet-stream")
        conn.putheader("Content-Length", str(size))
        conn.putheader("User-Agent", USER_AGENT)
        conn.endheaders()
        with open(path, "rb") as fh:
            while True:
                chunk = fh.read(MIB)
                if not chunk:
                    break
                if done + len(chunk) > size:
                    return False, _Fault("the staged file is larger than the signed size", "damaged")
                conn.send(chunk)
                hasher.update(chunk)
                done += len(chunk)
                meter.update(done)
        if done != size:
            return False, _Fault(f"the staged file has {done} bytes; the signed size is {size}", "damaged")
        meter.update(done, force=True)
        resp = conn.getresponse()
        raw = resp.read(65536)
        status = resp.status
    except (OSError, http.client.HTTPException) as exc:
        return None, _Fault(f"uploading {path} to the AI engine at {ollama_url()} failed: " + _exc_text(exc),
                            "install")
    finally:
        conn.close()
    hash_ok = hasher.hexdigest() == sha
    if status in (200, 201) and hash_ok:
        return True, ""
    if status in (200, 201):
        return False, _Fault("the staged file does not match the signed sha256", "damaged")
    return hash_ok, _Fault(f"the AI engine refused the model file: {_err_text(status, _parse_json(raw), raw)}",
                           "install")


def install(model_id: str, path: str, *, progress=None) -> dict:
    """Give the downloaded file to the AI engine and record the model.
    {"ok": True}, or {"ok": False, "stage", "code", "reason"} with one fixed plain sentence."""
    res = {"ok": False, "stage": "", "code": "", "reason": "", "model_id": model_id, "ollama_name": "",
           "version": ""}
    stage = "catalog"
    model = f = None
    hash_ok = None
    try:
        st = hub.load_state()
        model, f, bad, _vcfg = _catalog_entry(model_id, st)
        if bad:
            code = str(getattr(bad[0], "code", "") or "list_fault")
            stage = "signature" if model is not None and code == "not_confirmed" else "catalog"
            f = f if stage == "signature" else None
            raise OllamaError("the catalog entry cannot be used (its detail was logged above)", code)
        name, sha, size = model["ollama_name"], f["sha256"], f["size"]
        res.update(ollama_name=name, version=model["version"])

        stage = "blob"
        have = _have_blob(sha)
        if have is None:
            raise OllamaError(f"the AI engine (Ollama) is not answering at {ollama_url()}")
        if not have:
            if not path or not os.path.isfile(path):
                raise OllamaError(f"the downloaded model file {path!r} is missing", "damaged")
            if os.path.getsize(path) != size:
                hash_ok = False
                raise OllamaError(f"the downloaded file has {os.path.getsize(path)} bytes; the signed size is {size}",
                                  "damaged")
            hash_ok, why = _upload_blob(path, sha, size, progress)
            if why:
                raise OllamaError(str(why), getattr(why, "code", "install"))

        stage = "create"
        status, data, raw = _ollama("POST", "/api/create", _create_body(model, f), timeout=CREATE_TIMEOUT)
        if status != 200 or (isinstance(data, dict) and data.get("error")):
            raise OllamaError(f"the AI engine could not create {name}: {_err_text(status, data, raw)}")

        stage = "confirm"
        tags = _tags()
        if tags is None:
            raise OllamaError("the AI engine stopped answering before the model could be confirmed")
        if _norm_tag(name) not in tags:
            raise OllamaError(f"{name} is not listed by the AI engine after it was created")

        made_default = False
        if model.get("alias_latest") is True:
            stage = "alias"
            if _norm_tag(name) != _norm_tag(LATEST_TAG):
                if _norm_tag(LATEST_TAG) in tags and _norm_tag(PREVIOUS_TAG) not in tags:
                    _copy(LATEST_TAG, PREVIOUS_TAG)
                _copy(name, LATEST_TAG)
            made_default = True

        stage = "record"
        data = _read_installed()
        was_default = isinstance(data.get(model_id), dict) and data[model_id].get("default") is True
        if made_default:
            for other in data.values():
                other["default"] = False      # "default": this model is what the default tag points to
        data[model_id] = {"version": model["version"], "ollama_name": name,
                          "tier": str(model.get("tier") or "").strip().lower(),
                          "installed": hub.utc_now(), "sha256": sha, "size": size,
                          "default": bool(made_default or was_default)}
        hub.write_json(_installed_path(), data)
        if path:
            _unlink(path)
            _unlink(str(path) + ".part")
        _event("model_installed", {"model_id": model_id, "version": model["version"], "ollama_name": name,
                                   "tier": data[model_id]["tier"]})
        res.update(ok=True, stage="done", reason="")
        return res
    except Exception as exc:
        # The person gets the fixed sentence of the code. The step, the engine's address and its
        # answer, the exception and the path are for root (the detail log) and for the vendor's
        # report (a root-only queue, with addresses and paths taken out).
        reason = exc.detail if isinstance(exc, OllamaError) else _exc_text(exc)
        code = exc.code if isinstance(exc, OllamaError) else "install"
        res["stage"] = stage
        _failed(res, code, f"{str(model_id)[:80]} was not installed, step {stage}: {reason}")
        if path and os.path.isfile(path) and isinstance(f, dict):
            if hash_ok is None:
                try:
                    hash_ok = os.path.getsize(path) == f.get("size") and _hash_file(path) == f.get("sha256")
                except Exception:
                    hash_ok = False
            if not hash_ok:
                _unlink(path)                # kept for a retry only when its hash matched
        _event("model_failed", {"model_id": str(model_id)[:80],
                                "version": str((model or {}).get("version") or "")[:64],
                                "stage": stage, "reason": _sanitize(reason)})
        return res


def _in_use(model_id: str, name: str, tier: str) -> bool:
    off = _ai_settings().get("offline")
    if not isinstance(off, dict) or off.get("source") == "local_server":
        return False
    chosen = off.get("model")
    if isinstance(chosen, str) and chosen.strip():
        return chosen.strip() == model_id or _norm_tag(chosen) == _norm_tag(name)
    t = off.get("tier")
    return isinstance(t, str) and bool(tier) and t.strip().lower() == tier.strip().lower()


def remove(model_id: str) -> dict:
    """Remove an installed model. {"ok": True} only when it really is gone; otherwise
    {"ok": False, "code", "reason"}: the model is still there and the sentence says why."""
    res = {"ok": False, "code": "", "reason": "", "model_id": model_id}
    try:
        data = _read_installed()
        rec = data.get(model_id) if isinstance(model_id, str) else None
        name = rec.get("ollama_name") if isinstance(rec, dict) else None
        tier = rec.get("tier") if isinstance(rec, dict) else None
        if not isinstance(name, str) or not name:
            entry = hub.catalog().get("models", {}).get(model_id) if isinstance(model_id, str) else None
            if isinstance(entry, dict):
                name, tier = entry.get("ollama_name"), entry.get("tier")
        if not isinstance(name, str) or not _OLLAMA_NAME_RE.fullmatch(name):
            return _failed(res, "not_installed")
        if _in_use(model_id, name, str(tier or "")):
            return _failed(res, "in_use")
        # The default tag (and the fallback tag) can be aliases of this model. While one of them
        # points at it the engine keeps the file, and the AI would go on using a "removed" model.
        digests = _tag_digests() or {}
        mine = digests.get(_norm_tag(name))
        latest, previous = _norm_tag(LATEST_TAG), _norm_tag(PREVIOUS_TAG)
        if mine and _norm_tag(name) != latest and digests.get(latest) == mine:
            replacement = None
            if digests.get(previous) and digests[previous] != mine:
                replacement = PREVIOUS_TAG           # go back to the model that was the default before
            else:
                for other_id, other in data.items():
                    other_name = other.get("ollama_name") if isinstance(other, dict) else None
                    if other_id != model_id and isinstance(other_name, str) \
                            and digests.get(_norm_tag(other_name)) not in (None, mine):
                        replacement = other_name
                        break
            if replacement is None:
                return _failed(res, "is_default")
            _copy(replacement, LATEST_TAG)
            res["default_now"] = replacement
            for other in data.values():
                if isinstance(other, dict):
                    other["default"] = other.get("ollama_name") == replacement
            if replacement == PREVIOUS_TAG:
                _ollama("DELETE", "/api/delete", {"model": PREVIOUS_TAG})
        elif mine and digests.get(previous) == mine:
            _ollama("DELETE", "/api/delete", {"model": PREVIOUS_TAG})   # the fallback was this model
        status, body, raw = _ollama("DELETE", "/api/delete", {"model": name})
        if status not in (200, 404):
            return _failed(res, "not_removed",
                           f"the AI engine could not remove {name}: {_err_text(status, body, raw)}")
        if model_id in data:
            data.pop(model_id)
            hub.write_json(_installed_path(), data)
        res.update(ok=True, code="", reason="", ollama_name=name)
    except OllamaError as exc:
        return _failed(res, "not_removed", f"{str(model_id)[:80]} was not removed: " + exc.detail)
    except Exception as exc:
        return _failed(res, "not_removed", f"{str(model_id)[:80]} was not removed: " + _exc_text(exc))
    return res


def updates(state=None) -> list:
    """Installed models whose catalog version is newer."""
    out = []
    try:
        models = hub.catalog(state).get("models") or {}
        for mid, rec in sorted(installed().items()):
            m = models.get(mid)
            if isinstance(m, dict) and hub.version_newer(m.get("version"), rec.get("version")):
                out.append({"model_id": mid, "installed_version": rec.get("version"), "version": m.get("version"),
                            "tier": m.get("tier"), "title": m.get("title") or mid, "notes": m.get("notes") or ""})
    except Exception:
        pass
    return out


# --------------------------------------------------------------------------- #
# Jobs
# --------------------------------------------------------------------------- #

def _boot_id() -> str:
    try:
        with open("/proc/sys/kernel/random/boot_id", "r", encoding="ascii") as fh:
            return fh.read().strip()
    except OSError:
        return ""


def _pid_alive(pid) -> bool:
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


class Jobs:
    """Download-and-install jobs, run one at a time in a worker thread.
    Each job is mirrored to MODELS_STATE_DIR/jobs/<id>.json so other processes can poll it.

    That file can be read by every user. Of a failure it holds "code" and "error": the fixed
    plain sentence of the code (REASONS), never an address, a path or an exception. Which
    process runs the jobs (its number, and the number of this start of the computer) is kept
    in a file beside the folder that only root can read.

    At most JOBS_KEPT finished jobs are kept, on the disk and in memory."""

    OWNER_KEYS = ("pid", "boot")

    def __init__(self):
        self._lock = threading.RLock()
        self._jobs: dict = {}
        self._events: dict = {}
        self._queue: list = []
        self._worker = None
        self._owner_kept = False
        self._recover()

    # files -------------------------------------------------------------- #
    def _dir(self) -> str:
        return os.path.join(str(hub.MODELS_STATE_DIR), "jobs")

    def _path(self, job_id: str) -> str:
        return os.path.join(self._dir(), job_id + ".json")

    def _owner_path(self) -> str:
        return os.path.join(str(hub.MODELS_STATE_DIR), "jobs-owner.json")

    def _owner(self):
        """Who ran the jobs on the disk: {"pid", "boot"}, {} when nothing is recorded, None
        when this process may not read the record (then the jobs are not its own to judge)."""
        try:
            with open(self._owner_path(), "r", encoding="utf-8") as fh:
                data = json.load(fh)
        except PermissionError:
            return None
        except (OSError, ValueError, RecursionError):
            return {}
        return data if isinstance(data, dict) else {}

    def _keep_owner(self) -> None:
        """Record this process as the one that runs the jobs (root-only file)."""
        if self._owner_kept:
            return
        try:
            hub.write_json(self._owner_path(), {"pid": os.getpid(), "boot": _boot_id()}, mode=0o600)
            self._owner_kept = True
        except OSError as exc:
            _detail("not_saved", "the record of who runs the downloads could not be written: " + _exc_text(exc))

    def _read(self, job_id, raw: bool = False) -> dict:
        if not isinstance(job_id, str) or not _JOB_ID_RE.fullmatch(job_id):
            return {}
        data = hub.read_json(self._path(job_id), None)
        if not isinstance(data, dict):
            return {}
        if not raw:                      # a record of an older version still names the process
            for key in self.OWNER_KEYS:
                data.pop(key, None)
        return data

    def _write(self, job: dict) -> None:
        job["updated"] = hub.utc_now()
        try:
            hub.write_json(self._path(job["id"]), job)
        except OSError:
            pass

    def _set(self, job_id: str, **fields) -> None:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return
            job.update(fields)
            self._write(job)

    def _recover(self) -> None:
        """A job left in a running stage by a process that is gone is marked failed."""
        try:
            names = os.listdir(self._dir())
        except OSError:
            return
        owner = self._owner()
        if owner is None:
            return
        boot = _boot_id()
        for fn in names:
            if not fn.endswith(".json"):
                continue
            job = self._read(fn[:-5], raw=True)
            if not job or job.get("stage") not in ACTIVE_STAGES:
                continue
            # A record of an older version names its process itself; today that is in the
            # root-only file beside the folder.
            jb = job.pop("boot", None) or owner.get("boot")
            pid = job.pop("pid", None)
            pid = owner.get("pid") if pid is None else pid
            stale = (bool(jb) and bool(boot) and jb != boot) or not _pid_alive(pid)
            if stale:
                job["stage"] = "failed"
                job["code"] = "interrupted"
                job["error"] = REASONS["interrupted"]
                job["speed_bps"] = 0
                self._write(job)

    def _prune(self) -> None:
        """Keep the JOBS_KEPT newest finished jobs and forget the others, on the disk and in
        memory (a job of this process is finished like any other once it has ended)."""
        with self._lock:
            finished = {jid: str(job.get("updated") or "") for jid, job in self._jobs.items()
                        if job.get("stage") in FINAL_STAGES}
            try:
                names = [n for n in os.listdir(self._dir()) if n.endswith(".json")]
            except OSError:
                names = []
            for fn in names:
                jid = fn[:-5]
                if jid in self._jobs:
                    continue                 # this process knows it better than the file
                job = self._read(jid)
                if job.get("stage") in FINAL_STAGES:
                    finished[jid] = str(job.get("updated") or "")
            # Newest first; jobs that ended in the same second keep the order they were started in.
            order = {jid: n for n, jid in enumerate(self._jobs)}
            newest = sorted(finished, key=lambda jid: (finished[jid], order.get(jid, -1)), reverse=True)
            for jid in newest[JOBS_KEPT:]:

                self._jobs.pop(jid, None)
                self._events.pop(jid, None)
                _unlink(self._path(jid))

    # public ------------------------------------------------------------- #
    def start(self, model_id) -> str:
        if not isinstance(model_id, str) or not _MODEL_ID_RE.fullmatch(model_id):
            raise ValueError("not a valid model id")
        with self._lock:
            for jid, job in self._jobs.items():
                if job.get("model_id") == model_id and job.get("stage") in ACTIVE_STAGES:
                    return jid
            jid = uuid.uuid4().hex[:16]
            now = hub.utc_now()
            job = {"id": jid, "model_id": model_id, "stage": "queued", "done_bytes": 0, "total_bytes": 0,
                   "speed_bps": 0, "started": now, "updated": now, "code": "", "error": ""}
            self._keep_owner()
            self._jobs[jid] = job
            self._events[jid] = threading.Event()
            self._queue.append(jid)
            self._write(job)
            self._prune()
            if self._worker is None or not self._worker.is_alive():
                self._worker = threading.Thread(target=self._run, name="spx-models-jobs", daemon=True)
                self._worker.start()
        return jid

    def cancel(self, job_id) -> bool:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return False
            stage = job.get("stage")
            if stage == "queued":
                if job_id in self._queue:
                    self._queue.remove(job_id)
                self._events[job_id].set()
                job.update(stage="cancelled", code="cancelled", error=REASONS["cancelled"], speed_bps=0)
                self._write(job)
                return True
            if stage in ("downloading", "verifying"):
                self._events[job_id].set()
                return True
            return False

    def get(self, job_id) -> dict:
        with self._lock:
            if job_id in self._jobs:
                return copy.deepcopy(self._jobs[job_id])
        return self._read(job_id)

    def list(self) -> list:
        seen: dict = {}
        try:
            for fn in os.listdir(self._dir()):
                if fn.endswith(".json"):
                    job = self._read(fn[:-5])
                    if job.get("id"):
                        seen[job["id"]] = job
        except OSError:
            pass
        with self._lock:
            for jid, job in self._jobs.items():
                seen[jid] = copy.deepcopy(job)
        return sorted(seen.values(), key=lambda j: (str(j.get("started") or ""), str(j.get("id"))), reverse=True)

    # worker ------------------------------------------------------------- #
    def _run(self) -> None:
        while True:
            with self._lock:
                if not self._queue:
                    self._worker = None
                    return
                jid = self._queue.pop(0)
            try:
                self._process(jid)
            except Exception as exc:
                _detail("failed", f"the download job {jid} stopped: " + _exc_text(exc))
                self._fail(jid, "failed")
            self._prune()


    def _fail(self, jid: str, code: str, reason: str = "", stage: str = "failed") -> None:
        """End a job with a code and one fixed plain sentence (see the class note)."""
        self._set(jid, stage=stage, code=code, error=reason or REASONS.get(code) or REASONS["failed"],
                  speed_bps=0)

    def _process(self, jid: str) -> None:
        with self._lock:
            job = self._jobs.get(jid)
            if job is None or job.get("stage") != "queued":
                return
            model_id = job["model_id"]
            ev = self._events[jid]
        p = plan(model_id)
        if not p["ok"]:
            self._fail(jid, p.get("code") or "failed", p.get("reason") or "")
            return
        f = p["file"]
        self._set(jid, total_bytes=int(f["size"]))
        path = os.path.join(str(staging_dir()), f["name"])
        if not p["have_blob"]:
            self._set(jid, stage="downloading")

            def on_progress(done, total, speed):
                self._set(jid, done_bytes=done, total_bytes=total, speed_bps=speed,
                          stage="verifying" if total and done >= total else "downloading")

            d = download(model_id, progress=on_progress, cancel=ev)
            if ev.is_set():
                self._fail(jid, "cancelled", stage="cancelled")
                return
            if not d["ok"]:
                self._fail(jid, d.get("code") or "failed", d.get("reason") or "")
                return
            path = d["path"]
        if ev.is_set():
            self._fail(jid, "cancelled", stage="cancelled")
            return
        self._set(jid, stage="installing", done_bytes=0, speed_bps=0)
        r = install(model_id, path,
                    progress=lambda done, total, speed: self._set(jid, done_bytes=done, total_bytes=total,
                                                                   speed_bps=speed))
        if r["ok"]:
            self._set(jid, stage="done", code="", error="", speed_bps=0, done_bytes=int(f["size"]))
        else:
            self._fail(jid, r.get("code") or "install", r.get("reason") or "")
