#!/usr/bin/env python3
"""
Spectranox Guard — licensing, image integrity & tamper telemetry core
=====================================================================

Shared runtime library behind the ``spectranox-guard`` CLI, the first-boot
activation screen and the boot-time integrity gate. It implements three
deterrents:

1. **License / activation** — a key issued by the vendor is activated online on
   a machine. Keys live as nodes in a Firebase Realtime Database, so the vendor
   decides which keys exist and can *revoke* one at any time. Activation never
   works offline. This is a legal + access deterrent, not a lock on the bits.

2. **Signed image + manifest verification** — the OS ships an Ed25519 signature
   (made with the vendor private key, which never leaves the vendor's machine)
   over an integrity manifest. A student or the boot service can verify that the
   running files really are the vendor's and have not been altered.

3. **Anti-tamper telemetry ("phone home")** — on activation, on the first boot
   of a machine ("unseal"), and whenever an integrity mismatch is found, an
   event is sent to a write-only Firebase path. With no network the event is
   kept in a persistent outbox and delivered as soon as the machine is online.

Constraints (so this runs inside the shipped OS):
- **Python standard library only.**
- **Signature verification uses the ``openssl`` CLI**, which the OS always ships.
- Failures degrade safely: a missing network, openssl or config is reported and
  never crashes the boot.

What is sent: a one-way hash of the license key, an anonymous device id (a hash
of hardware identifiers), the product version, a timestamp and the event kind.
No user name, host name, file contents or raw license key are ever sent.

Nothing secret is baked into the image: only the *public* key and a *write-only*
database URL. Anyone who unpacks the image sees those, which is expected.
"""

from __future__ import annotations

import hashlib
import http.client
import importlib.util
import json
import os
import re
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

VERSION = "1.1.0"

# --------------------------------------------------------------------------- #
# Paths & configuration
# --------------------------------------------------------------------------- #

ETC_DIR = Path(os.environ.get("SPECTRANOX_GUARD_ETC", "/etc/spectranox"))
VAR_DIR = Path(os.environ.get("SPECTRANOX_GUARD_VAR", "/var/lib/spectranox/guard"))
RUN_DIR = Path(os.environ.get("SPECTRANOX_GUARD_RUN", "/run/spectranox"))

CONFIG_PATH = ETC_DIR / "guard.json"
PUBLIC_KEY_PATH = ETC_DIR / "guard-public.pem"
MANIFEST_PATH = ETC_DIR / "integrity-manifest.json"
MANIFEST_SIG_PATH = ETC_DIR / "integrity-manifest.json.sig"
OS_VERSION_PATH = ETC_DIR / "version"

LICENSE_STATE_PATH = VAR_DIR / "license.json"          # activated record (per machine)
OUTBOX_DIR = VAR_DIR / "outbox"                        # spooled, undelivered events
REJECTED_DIR = VAR_DIR / "rejected"                    # entries the server refused for good
STATE_PATH = VAR_DIR / "state.json"                    # unseal/first-boot markers
MACHINE_ID_CACHE = RUN_DIR / "machine-id"              # world-readable derived id

MAX_OUTBOX_EVENTS = 500
MAX_REJECTED_EVENTS = 50
MAX_ENTRY_AGE_DAYS = 30          # an entry that cannot be delivered (offline) is given up after this
MAX_REFUSED_AGE_HOURS = 48       # an entry the database keeps refusing (401/403/404) is set aside after this
REFUSED_BACKOFF_MIN_SEC = 900    # a refused entry is tried again after 15 minutes, then 30, 60 ...
REFUSED_BACKOFF_MAX_SEC = 6 * 3600   # ... and never more often than every 6 hours after that

# Bounds of an event record as the database rules (firebase-rules.json) accept it.
EVENT_DETAIL_MAX = 12000         # "detail" is one JSON text, counted in UTF-16 code units
EVENT_PRODUCT_MAX = 64
EVENT_SHORT_MAX = 40             # version and ts

# A license key may be handed to the activation screen without typing it:
# `spectranox.key=XXXXX-XXXXX-…` on the kernel command line, or one of these files.
PROVISIONED_KEY_FILES = (
    "/etc/spectranox/license.key",
    "/run/live/medium/spectranox-license.key",
    "/lib/live/mount/medium/spectranox-license.key",
)

DEFAULT_CONFIG: dict[str, Any] = {
    # Realtime Database base URL. Events go to <base>/<events_path>/…json.
    "firebase_db_url": "",
    "events_path": "spectranox/events",
    "licenses_path": "spectranox/licenses",       # read: is this key issued / revoked?
    "activations_path": "spectranox/activations", # write: activation records
    "machines_path": "spectranox/machines",       # device id -> key hash (remembers a machine)
    # The desktop does not start until a license is activated on this machine.
    # Recovery: boot once with `spectranox-noactivate` on the kernel command line.
    "require_activation": True,
    # A key can never be activated offline (owner rule, 2026-12-22).
    "require_online_activation": True,
    # Only keys the vendor has issued (a node under licenses_path) activate.
    "require_issued_license": True,
    # What a revocation found while the desktop is running does:
    #   "warn"    – the session keeps running; the activation screen comes back
    #               at the next start.
    #   "enforce" – the session is ended at once and the activation screen shown.
    "license_mode": "warn",
    # In "enforce" mode, days an activated machine may stay offline before it
    # must be online again for a license check.
    "offline_grace_days": 14,
    # What a failed integrity check does: "warn" reports it and carries on,
    # "enforce" also refuses to start the desktop.
    "tamper_mode": "warn",
    "network_timeout_sec": 6,
    # The product's pages on the vendor's website. The license screen shows the
    # license, support and privacy addresses; the image check points at verify.
    "site_url": "https://spectranox.in/securityos",
    "docs_url": "https://spectranox.in/securityos/documentation",
    "license_url": "https://spectranox.in/securityos/license",
    "support_url": "https://spectranox.in/securityos/support",
    "privacy_url": "https://spectranox.in/securityos/privacy",
    "verify_url": "https://spectranox.in/securityos/verify",
    # Signed remote updates are fetched from <update_url>/<channel>/latest.json
    "update_url": "https://spectranox.in/securityos/updates",
    "update_channel": "stable",
    "auto_update": True,
    "product": "Spectranox Security OS",
    "version": "1.0.0",
}


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _exc_text(exc: BaseException) -> str:
    """An exception as text: its kind and what it says. For the root-only detail log and for
    nothing a user can see (docs/ERROR-MESSAGES.md)."""
    return f"{type(exc).__name__}: {exc}"


def load_config() -> dict[str, Any]:
    """Merge DEFAULT_CONFIG with /etc/spectranox/guard.json (if present)."""
    cfg = dict(DEFAULT_CONFIG)
    for path in (CONFIG_PATH, Path(os.environ.get("SPECTRANOX_GUARD_CONFIG", "/nonexistent"))):
        try:
            if path.is_file():
                data = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    cfg.update({k: v for k, v in data.items() if v is not None})
        except (OSError, ValueError):
            continue
    if os.environ.get("SPECTRANOX_FIREBASE_URL"):
        cfg["firebase_db_url"] = os.environ["SPECTRANOX_FIREBASE_URL"]
    cfg["firebase_db_url"] = (cfg.get("firebase_db_url") or "").rstrip("/")
    return cfg


_VERSION_FAULT_NOTED: set[type] = set()           # one detail line for each kind of fault, not one for each call


def os_version(cfg: dict[str, Any] | None = None) -> str:
    """The installed OS version (kept current by the updater).

    A version file that is not there, cannot be read or is not UTF-8 text never stops the
    caller: the version of the settings is used then. A file that is there but cannot be read
    is noted once in the root-only detail log (a file that is not there is the usual state of
    a computer that was never updated, and is not noted)."""
    try:
        text = OS_VERSION_PATH.read_text(encoding="utf-8").strip()
        if text:
            return text
    except FileNotFoundError:
        pass
    except (OSError, ValueError) as exc:             # UnicodeDecodeError is a ValueError
        if type(exc) not in _VERSION_FAULT_NOTED:
            _VERSION_FAULT_NOTED.add(type(exc))
            detail_log("guard", "version_unreadable", f"the version file {OS_VERSION_PATH}: "
                       f"{type(exc).__name__}: {exc}; the version of the settings is used")
    return str((cfg or DEFAULT_CONFIG).get("version", "1.0.0"))


# --------------------------------------------------------------------------- #
# Machine identity (stable across boots, anonymous)
# --------------------------------------------------------------------------- #

_BOGUS_DMI = {
    "", "none", "not settable", "not present", "not specified", "default string",
    "to be filled by o.e.m.", "system serial number", "0", "123456789",
    "00000000-0000-0000-0000-000000000000", "ffffffff-ffff-ffff-ffff-ffffffffffff",
    "03000200-0400-0500-0006-000700080009",
}


def _dmi(name: str) -> str:
    try:
        return (Path("/sys/class/dmi/id") / name).read_text(encoding="utf-8").strip().lower()
    except OSError:
        return ""


SYS_DIR = Path("/sys")
HARDWARE_WAIT = 3.0                              # seconds for a disk or a network card to appear at start


def _sys_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip("\0 \t\r\n").lower()
    except OSError:
        return ""


def _built_in(folder: str) -> list[tuple[str, Path]]:
    """[(place in the computer, entry)] of the disks ("block") or network cards ("class/net") that
    are part of this computer: nothing made by software and nothing on USB, which moves between
    computers (the stick a live system starts from is one)."""
    out = []
    try:
        for entry in (SYS_DIR / folder).iterdir():
            where = os.path.realpath(entry)
            if (entry / "device").exists() and "/virtual/" not in where and "/usb" not in where:
                out.append((where, entry))
    except OSError:
        pass
    return sorted(out)


def _disk_number() -> str:
    """The number the maker gave the first built-in disk, or ""."""
    for _where, disk in _built_in("block"):
        if _sys_text(disk / "removable") == "1" or _sys_text(disk / "device" / "type") == "sd" \
                or disk.name.startswith("sr"):
            continue
        for name in ("device/serial", "serial", "device/cid", "device/wwid", "wwid"):
            number = _sys_text(disk / name)
            # QEMU gives every one of its disks the same few numbers; others leave only zeros.
            if number not in _BOGUS_DMI and len(set(number) - set("0x -.")) > 2 and "qemu" not in number \
                    and not re.fullmatch(r"qm0000\d", number):
                return number
    return ""


def _card_number(name: str, entry: Path) -> str:
    """The address the maker gave a network card, also while the card uses another one, or ""."""
    address = ""
    try:
        import array
        import fcntl
        buf = array.array("B", struct.pack("II", 0x20, 32) + bytes(32))          # ETHTOOL_GPERMADDR
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            fcntl.ioctl(sock, 0x8946, struct.pack("16sP", name.encode()[:15], buf.buffer_info()[0]))
        raw = buf.tobytes()
        if struct.unpack("I", raw[4:8])[0] == 6:
            address = ":".join(f"{b:02x}" for b in raw[8:14])
    except (OSError, ImportError, ValueError, struct.error):
        pass
    if not address and _sys_text(entry / "addr_assign_type") == "0":
        address = _sys_text(entry / "address")
    if not re.fullmatch(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}", address) or int(address[:2], 16) & 3 \
            or address == "00:00:00:00:00:00":
        return ""                                 # none, or one made up by software
    return address


def _hardware_number() -> str:
    """For a computer whose maker left its own numbers empty: that of its disk, else that of its
    network card (one with a cable first: Wi-Fi cards can be late at a start). "" when none has one."""
    disk = _disk_number()
    if disk:
        return "disk:" + disk
    cards = _built_in("class/net")
    for _wifi, name, entry in sorted((int((e / "phy80211").exists()), w, e) for w, e in cards):
        number = _card_number(entry.name, entry)
        if number:
            return "net:" + number
    return ""


def _derived_id(source: str) -> str:
    return hashlib.sha256(("spectranox-guard:" + source).encode("utf-8")).hexdigest()[:24]


def _raw_machine_source() -> str:
    """The most boot-stable identifier this machine offers.

    Hardware identifiers come first: on a live system /etc/machine-id is made
    anew at every boot, which would make one computer look like many. For the
    same reason a live system without them goes by its disk or network card. An
    installed system keeps the id it has, and so does a live system that keeps
    its data and was activated under the id of its /etc/machine-id.
    """
    parts = [v for v in (_dmi("product_uuid"), _dmi("board_serial"), _dmi("product_serial"))
             if v not in _BOGUS_DMI]
    if parts:
        return "dmi:" + "|".join(parts)
    if is_live_boot():
        until = time.monotonic() + HARDWARE_WAIT
        number = _hardware_number()
        while not number and time.monotonic() < until:
            time.sleep(0.25)
            number = _hardware_number()
        if number and (load_license_state() or {}).get("machine") != _derived_id(_system_source()):
            return number
    return _system_source()


def _system_source() -> str:
    """The identifier of the installed system, for a computer that has no number of its own."""
    for src in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
        try:
            raw = Path(src).read_text(encoding="utf-8").strip()
            if raw and raw != "uninitialized":
                return "mid:" + raw
        except OSError:
            continue
    persisted = VAR_DIR / "machine-id"
    try:
        raw = persisted.read_text(encoding="utf-8").strip()
        if raw:
            return "rnd:" + raw
    except OSError:
        pass
    raw = uuid.uuid4().hex
    try:
        VAR_DIR.mkdir(parents=True, exist_ok=True)
        persisted.write_text(raw, encoding="utf-8")
    except OSError:
        pass
    return "rnd:" + raw


def machine_id() -> str:
    """An anonymous, non-reversible id for this machine (24 hex characters).

    Hardware identifiers are readable by root only, so the first root caller
    (the boot gate) stores the derived id in /run for everyone else.
    """
    try:
        cached = MACHINE_ID_CACHE.read_text(encoding="utf-8").strip()
        if re.fullmatch(r"[0-9a-f]{24}", cached):
            return cached
    except OSError:
        pass
    derived = _derived_id(_raw_machine_source())
    if os.geteuid() == 0 if hasattr(os, "geteuid") else False:
        try:
            RUN_DIR.mkdir(parents=True, exist_ok=True)
            os.chmod(RUN_DIR, 0o755)
            tmp = MACHINE_ID_CACHE.with_suffix(".tmp")
            tmp.write_text(derived + "\n", encoding="utf-8")
            os.chmod(tmp, 0o644)
            os.replace(tmp, MACHINE_ID_CACHE)
        except OSError:
            pass
    return derived


def machine_id_changes() -> bool:
    """True when this computer gets another id at every start: a live system that keeps nothing, on
    a computer without any number of its own. The website then gives it the place it had before."""
    if not is_live_boot():
        return False
    account = _part("spectranox_account")
    if account is not None and account.password_lasts():
        return False                              # it keeps its data, /etc/machine-id with it
    return machine_id() == _derived_id(_system_source())


def is_live_boot() -> bool:
    try:
        return "boot=live" in Path("/proc/cmdline").read_text(encoding="utf-8")
    except OSError:
        return False


# --------------------------------------------------------------------------- #
# Network + Firebase REST
# --------------------------------------------------------------------------- #

def _endpoint(url: str) -> tuple[str, int] | None:
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return None
    if not parts.hostname:
        return None
    return parts.hostname, parts.port or (80 if parts.scheme == "http" else 443)


def _can_connect(host: str, port: int, timeout: float = 3.0) -> bool:
    """TCP connect with a hard deadline that also covers a stuck DNS lookup."""
    result: list[bool] = []

    def work() -> None:
        try:
            with socket.create_connection((host, port), timeout=timeout):
                result.append(True)
        except OSError:
            result.append(False)

    t = threading.Thread(target=work, daemon=True)
    t.start()
    t.join(timeout + 1.0)
    return bool(result and result[0])


def have_network(cfg: dict[str, Any] | None = None) -> bool:
    """Can this machine reach the activation server (or the update host)?

    Only hosts named in the configuration are contacted.
    """
    cfg = cfg or load_config()
    for url in (cfg.get("firebase_db_url") or "", cfg.get("update_url") or ""):
        ep = _endpoint(url) if url else None
        if ep and _can_connect(ep[0], ep[1]):
            return True
    return False


def _internet_without_the_server(cfg: dict[str, Any]) -> bool:
    """The activation server did not answer: is the internet there all the same?

    True when the vendor's own site answers, which means this network (a campus
    or office firewall, usually) blocks the activation server. Only hosts named
    in the configuration are contacted."""
    server = _endpoint(cfg.get("firebase_db_url") or "")
    for url in (cfg.get("update_url") or "", cfg.get("site_url") or ""):
        ep = _endpoint(url) if url else None
        if ep and ep != server and _can_connect(ep[0], ep[1]):
            return True
    return False


def _firebase_put(url: str, payload: dict[str, Any], timeout: int) -> bool:
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=body, method="PUT",
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (configured URL)
        return 200 <= resp.status < 300


def _firebase_get(url: str, timeout: int) -> Any:
    req = urllib.request.Request(url, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
        # The database says "null" for a node that is not there. A reply with nothing in it is
        # not an answer: it must not be read as "this key does not exist" (it fails as JSON).
        return json.loads(resp.read().decode("utf-8"))


# http.client.HTTPException: a reply that was cut off (IncompleteRead) or whose first line cannot
# be read. urllib hands those on as they are; they are neither URLError nor OSError.
_NET_ERRORS = (urllib.error.URLError, OSError, ValueError, TimeoutError, http.client.HTTPException)


# --------------------------------------------------------------------------- #
# Store-and-forward event reporter ("phone home")
# --------------------------------------------------------------------------- #

def _safe_kind(kind: Any) -> str:
    """An event kind is also a database key: letters, digits and underscores only."""
    return re.sub(r"[^0-9A-Za-z_]", "_", str(kind))[:64] or "event"


def _event_envelope(kind: str, detail: dict[str, Any] | None, cfg: dict[str, Any]) -> dict[str, Any]:
    return {
        "kind": _safe_kind(kind),
        "machine": machine_id(),
        "product": cfg.get("product"),
        "version": os_version(cfg),
        "ts": _utc_now(),
        "detail": detail or {},
    }


def _utf16_len(text: str) -> int:
    """Length as the database rules count it (JavaScript string length)."""
    return len(text.encode("utf-16-le", "surrogatepass")) // 2


def _cut16(text: str, limit: int) -> str:
    """*text* shortened to at most *limit* UTF-16 code units (never splits a character)."""
    if len(text) <= limit // 2 or _utf16_len(text) <= limit:
        return text
    out, used = [], 0
    for ch in text:
        n = 2 if ord(ch) > 0xFFFF else 1
        if used + n > limit:
            break
        out.append(ch)
        used += n
    return "".join(out)


def _json_text(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"), sort_keys=True, ensure_ascii=False, default=str)


def _detail_text(detail: Any) -> str:
    """The event detail as ONE string, as the rules require: its JSON text, at most
    EVENT_DETAIL_MAX UTF-16 code units. A longer text is replaced by
    {"truncated": true, "size": <its length>, "head": <its beginning>}."""
    if detail is None:
        detail = {}
    try:
        text = _json_text(detail)
    except (TypeError, ValueError):            # keys that cannot be sorted, or a loop
        try:
            text = json.dumps(detail, separators=(",", ":"), ensure_ascii=False, default=str)
        except (TypeError, ValueError):
            text = _json_text({"raw": str(detail)})
    size = _utf16_len(text)
    if size <= EVENT_DETAIL_MAX:
        return text

    def wrapped(n: int) -> str:
        return _json_text({"truncated": True, "size": size, "head": text[:n]})

    lo, hi = 0, min(len(text), EVENT_DETAIL_MAX)     # the largest head that still fits
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if _utf16_len(wrapped(mid)) <= EVENT_DETAIL_MAX:
            lo = mid
        else:
            hi = mid - 1
    return wrapped(lo)


_SPOOL_LOCK = threading.Lock()
_SPOOL_SEQ = 0
_SPOOL_LAST_MS = 0


def _spool_name() -> str:
    """A new outbox file name: <16-digit milliseconds>-<counter>-<random>.json.

    Names sort in the order this process queued them, also within one
    millisecond: the counter is process-wide. A small step back of the clock
    (under a minute) does not reorder them either: the time then stays at the
    last one used. The age check (_too_old) reads the leading milliseconds."""
    global _SPOOL_SEQ, _SPOOL_LAST_MS
    with _SPOOL_LOCK:
        ms = int(time.time() * 1000)
        if 0 < _SPOOL_LAST_MS - ms < 60_000:
            ms = _SPOOL_LAST_MS
        _SPOOL_LAST_MS = ms
        _SPOOL_SEQ += 1
        seq = _SPOOL_SEQ
    return f"{ms:016d}-{seq:012d}-{uuid.uuid4().hex[:8]}.json"


def _spool_entry(entry: dict[str, Any]) -> Path:
    """Write one outbox entry durably and keep the outbox bounded."""
    OUTBOX_DIR.mkdir(parents=True, exist_ok=True)
    # Time-ordered, collision-resistant name so delivery keeps the order.
    path = OUTBOX_DIR / _spool_name()
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(entry, default=str), encoding="utf-8")   # a date or a path is kept as text
    os.replace(tmp, path)
    # Never let an unreachable server fill the disk: keep the newest entries.
    try:
        items = sorted(OUTBOX_DIR.glob("*.json"))
        for old in items[:-MAX_OUTBOX_EVENTS]:
            old.unlink()
    except OSError:
        pass
    return path


def _spool_event(event: dict[str, Any]) -> Path:
    return _spool_entry(event)


def _queue_put(rel_path: str, payload: dict[str, Any]) -> Path:
    """Queue a record for a fixed database path (delivered like an event)."""
    return _spool_entry({"_put": rel_path.strip("/"), "payload": payload})


# Outcome of one write, besides True (stored), False (not delivered: offline or
# the server failed; try again later, in order) and None (refused for good):
# the database refused it (401/403/404: its rules said no, or it is not set up
# yet). Such an entry is retried at later flushes, but it never holds back the
# entries behind it, and it is set aside after MAX_REFUSED_AGE_HOURS.
REFUSED = "refused"


def _put(url: str, payload: dict[str, Any], cfg: dict[str, Any]) -> bool | str | None:
    """PUT one record. True = stored, False = try again later, REFUSED = the
    database said no (skip it for now), None = refused for good."""
    try:
        return bool(_firebase_put(url, payload, int(cfg.get("network_timeout_sec", 6))))
    except urllib.error.HTTPError as exc:
        exc.close()
        # 400/413/414: the request itself is unacceptable and will never succeed.
        if exc.code in (400, 413, 414):
            return None
        # 401/403/404: the rules refused this record (or are not set up yet).
        if exc.code in (401, 403, 404):
            return REFUSED
        return False                 # 5xx, 429 ...: the server is struggling, try later
    except _NET_ERRORS:
        return False


_MACHINE_RE = re.compile(r"[0-9a-f]{24}")


def _event_wire(event: dict[str, Any]) -> dict[str, Any] | None:
    """The record sent for an outbox event: exactly what the rules accept.

    Only kind, machine, product, version, ts and detail; detail is one string
    (its JSON text, bounded); product is cut to 64 characters, version and ts to
    40; a value that is None is left out. None when the event can never be
    accepted (no valid machine id)."""
    machine = str(event.get("machine") or "")
    if not _MACHINE_RE.fullmatch(machine):
        return None
    ts = event.get("ts")
    record: dict[str, Any] = {
        "kind": _safe_kind(event.get("kind", "event")),
        "machine": machine,
        "ts": _cut16(str(ts) if ts is not None else _utc_now(), EVENT_SHORT_MAX),
        "detail": _detail_text(event.get("detail")),
    }
    if event.get("product") is not None:
        record["product"] = _cut16(str(event["product"]), EVENT_PRODUCT_MAX)
    if event.get("version") is not None:
        record["version"] = _cut16(str(event["version"]), EVENT_SHORT_MAX)
    return record


def _event_id(record: dict[str, Any]) -> str:
    """<machine>-<ts letters and digits, 1..40>-<6 hex>: the rules' $id pattern."""
    stamp = re.sub(r"[^0-9A-Za-z]", "", record.get("ts", ""))[:40]
    if not stamp:
        stamp = re.sub(r"[^0-9A-Za-z]", "", _utc_now())
    return f"{record['machine']}-{stamp}-{uuid.uuid4().hex[:6]}"


def _send_one(event: dict[str, Any], cfg: dict[str, Any]) -> bool | str | None:
    base = cfg.get("firebase_db_url") or ""
    if not base:
        return False
    record = _event_wire(event)
    if record is None:
        return None                  # the rules would refuse it for ever
    path = str(cfg.get("events_path", "spectranox/events")).strip("/")
    url = f"{base}/{path}/{record['kind']}/{_event_id(record)}.json"
    return _put(url, record, cfg)


def _fit_record(rel: str, payload: dict[str, Any], cfg: dict[str, Any]) -> dict[str, Any]:
    """A queued activation row or machine binding as the rules accept it today.

    The outbox can hold a record that was queued by an earlier version of this
    file (before the rules asked for "seen" and bounded the fields). It is made
    to fit when it is sent, as events are, so that it is not refused for ever."""
    apath = str(cfg.get("activations_path", "spectranox/activations")).strip("/")
    mpath = str(cfg.get("machines_path", "spectranox/machines")).strip("/")
    activated = _cut16(str(payload.get("activated") or _utc_now()), EVENT_SHORT_MAX)
    if rel.startswith(apath + "/"):
        record: dict[str, Any] = {"machine": str(payload.get("machine") or rel.rsplit("/", 1)[-1]),
                                  "activated": activated, "seen": {".sv": "timestamp"}}
        if payload.get("product") is not None:
            record["product"] = _cut16(str(payload["product"]), EVENT_PRODUCT_MAX)
        if payload.get("version") is not None:
            record["version"] = _cut16(str(payload["version"]), EVENT_SHORT_MAX)
        return record
    if rel.startswith(mpath + "/"):
        return {"key_hash": str(payload.get("key_hash") or ""), "activated": activated}
    return payload


def _deliver(entry: dict[str, Any], cfg: dict[str, Any]) -> bool | str | None:
    """Deliver one outbox entry (an event, or a record for a fixed path)."""
    if "_put" in entry:
        base = cfg.get("firebase_db_url") or ""
        rel = str(entry.get("_put", "")).strip("/")
        payload = entry.get("payload")
        if not base:
            return False
        if not rel or not isinstance(payload, dict) or not re.fullmatch(r"[0-9A-Za-z_/\-]+", rel):
            return None
        return _put(f"{base}/{rel}.json", _fit_record(rel, payload, cfg), cfg)
    return _send_one(entry, cfg)


# --- refused entries wait before they are tried again ---------------------- #
# Without a wait, every refused entry would cost one request at every flush for
# two days (a flush runs at each heartbeat and whenever the network comes up).
# The wait doubles from 15 minutes up to 6 hours. It is kept in one small file
# inside the outbox: {entry name: [times refused, earliest next try]}.

def _refused_path() -> Path:
    return OUTBOX_DIR / ".refused"


def _refused_load() -> dict[str, Any]:
    try:
        data = json.loads(_refused_path().read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _refused_save(state: dict[str, Any]) -> None:
    path = _refused_path()
    try:
        if not state:
            path.unlink(missing_ok=True)
            return
        tmp = path.with_name(".refused.tmp")
        tmp.write_text(json.dumps(state), encoding="utf-8")
        os.replace(tmp, path)
    except OSError:
        pass


def _refused_waiting(state: dict[str, Any], name: str, now: float) -> bool:
    """True while a refused entry is not yet due for another try."""
    rec = state.get(name)
    return (isinstance(rec, list) and len(rec) == 2 and isinstance(rec[1], (int, float))
            and not isinstance(rec[1], bool) and now < rec[1])


def _refused_note(state: dict[str, Any], name: str, now: float) -> None:
    rec = state.get(name)
    times = rec[0] if isinstance(rec, list) and rec and isinstance(rec[0], int) else 0
    times = min(times + 1, 32)
    wait = min(REFUSED_BACKOFF_MAX_SEC, REFUSED_BACKOFF_MIN_SEC * (2 ** (times - 1)))
    state[name] = [times, now + wait]


def _too_old(item: Path, max_age_sec: float | None = None) -> bool:
    """Outbox names start with their creation time in milliseconds.

    True when the entry is older than *max_age_sec* (default MAX_ENTRY_AGE_DAYS)."""
    try:
        created = int(item.name.split("-", 1)[0]) / 1000.0
    except ValueError:
        return True
    limit = MAX_ENTRY_AGE_DAYS * 86400 if max_age_sec is None else max_age_sec
    return time.time() - created > limit


def _reject(item: Path) -> None:
    """Set aside an entry the server will never accept, so it cannot block the rest."""
    try:
        REJECTED_DIR.mkdir(parents=True, exist_ok=True)
        os.replace(item, REJECTED_DIR / item.name)
        for old in sorted(REJECTED_DIR.glob("*.json"))[:-MAX_REJECTED_EVENTS]:
            old.unlink()
    except OSError:
        try:
            item.unlink()
        except OSError:
            pass


def report_event(kind: str, detail: dict[str, Any] | None = None,
                 cfg: dict[str, Any] | None = None, defer: bool = False) -> dict[str, Any]:
    """Record an event and (unless *defer*) try to deliver it now.

    The event is always written to the outbox first. If it cannot be delivered
    it stays there and ``flush_outbox`` sends it when the machine is online.
    ``defer=True`` skips the immediate attempt; the boot gate uses it so that
    booting never waits on the network.
    """
    cfg = cfg or load_config()
    event = _event_envelope(kind, detail, cfg)
    try:
        spooled = _spool_event(event)
    except OSError as exc:
        # Not stored at all. A program without root rights can never store one (the outbox is
        # root's), so only root's failure is a fault worth a line in the detail log.
        if _is_root():
            detail_log("guard", "not_stored", f"the event {_safe_kind(kind)} could not be written to "
                                              f"{OUTBOX_DIR}: {type(exc).__name__}: {exc}")
        return {"kind": kind, "spooled": None, "delivered": False, "code": "not_stored"}
    delivered = False
    if not defer and cfg.get("firebase_db_url"):
        outcome = _send_one(event, cfg)
        delivered = outcome is True
        if delivered:
            try:
                spooled.unlink()
            except OSError:
                pass
        elif outcome is None:
            _reject(spooled)
        elif outcome == REFUSED:
            waits = _refused_load()
            _refused_note(waits, spooled.name, time.time())
            _refused_save(waits)
    return {"kind": kind, "spooled": str(spooled), "delivered": delivered}


def _outbox_count() -> int:
    try:
        return len(list(OUTBOX_DIR.glob("*.json")))
    except OSError:
        return 0


def _flush_lock():
    """Exclusive lock so two flushers never send the same entry twice.

    Returns an open file to keep (locked), None when another flusher holds the
    lock, or False when locking is unavailable (then flushing goes ahead).
    """
    try:
        import fcntl
    except ImportError:
        return False
    try:
        VAR_DIR.mkdir(parents=True, exist_ok=True)
        fh = open(VAR_DIR / "flush.lock", "w")
    except OSError:
        return False
    try:
        fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return fh
    except OSError:
        fh.close()
        return None


def flush_outbox(cfg: dict[str, Any] | None = None) -> dict[str, Any]:
    """Deliver every spooled entry, oldest first. Called when the net is up."""
    cfg = cfg or load_config()
    if not cfg.get("firebase_db_url") or not OUTBOX_DIR.is_dir():
        return {"sent": 0, "remaining": _outbox_count()}
    lock = _flush_lock()
    if lock is None:
        return {"sent": 0, "remaining": _outbox_count(), "busy": True}
    sent = rejected = skipped = 0
    waits = _refused_load()
    waits_before = json.dumps(waits, sort_keys=True)
    now = time.time()
    try:
        for item in sorted(OUTBOX_DIR.glob("*.json")):
            if _refused_waiting(waits, item.name, now):
                # Refused not long ago: no request is spent on it this time.
                if _too_old(item, MAX_REFUSED_AGE_HOURS * 3600):
                    _reject(item)
                    waits.pop(item.name, None)
                    rejected += 1
                else:
                    skipped += 1
                continue
            try:
                entry = json.loads(item.read_text(encoding="utf-8"))
                if not isinstance(entry, dict):
                    raise ValueError("not an entry")
            except ValueError:
                _reject(item)          # corrupt: can never be delivered
                rejected += 1
                continue
            except OSError:
                continue               # unreadable right now: keep it for the next run
            outcome = _deliver(entry, cfg)
            if outcome is True:
                sent += 1
                waits.pop(item.name, None)
                try:
                    item.unlink()
                except OSError:
                    pass
            elif outcome is None:
                _reject(item)          # refused for good
                waits.pop(item.name, None)
                rejected += 1
            elif outcome == REFUSED:
                # The database said no to this one: it must not hold back the rest.
                if _too_old(item, MAX_REFUSED_AGE_HOURS * 3600):
                    _reject(item)      # still refused after two days: set it aside
                    waits.pop(item.name, None)
                    rejected += 1
                else:
                    _refused_note(waits, item.name, now)
                    skipped += 1       # kept; tried again after a wait that doubles each time
                continue
            elif _too_old(item):
                _reject(item)          # undeliverable for a month
                waits.pop(item.name, None)
                rejected += 1
            else:
                break                  # offline again: keep the rest, in order
    finally:
        try:
            left = {p.name for p in OUTBOX_DIR.glob("*.json")}
            waits = {name: rec for name, rec in waits.items() if name in left}
        except OSError:
            pass
        if json.dumps(waits, sort_keys=True) != waits_before:
            _refused_save(waits)
        if lock:
            lock.close()
    return {"sent": sent, "rejected": rejected, "skipped": skipped, "remaining": _outbox_count()}


# --------------------------------------------------------------------------- #
# Signature verification (openssl CLI, Ed25519)
# --------------------------------------------------------------------------- #

def _openssl() -> str | None:
    from shutil import which
    return which("openssl")


def canonical_manifest_bytes(manifest: dict[str, Any]) -> bytes:
    """The exact bytes that are signed: the same at signing and at checking."""
    payload = {k: manifest[k] for k in manifest if k != "signature"}
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


# What verify_signature() answers besides (True, "ok"): one fixed word, for programs. It is never
# what the tool printed and never a path (docs/ERROR-MESSAGES.md): that goes to the detail log.
#   no_tool      the openssl program is not on this computer
#   no_key       the public key file is not there
#   tool_failed  the check could not be run, or the tool could not use the key
#   not_valid    the check ran and the signature is not the vendor's
SIGNATURE_WORDS = ("ok", "no_tool", "no_key", "tool_failed", "not_valid")
_SIGNATURE_LOGGED: set[tuple[str, str]] = set()   # (word, key file) already in the detail log from this process


def _check_signature(data: bytes, signature: bytes, public_key_path: Path) -> tuple[bool, str, str]:
    """(valid, word, detail). The detail is for the root-only detail log and for nothing else."""
    openssl = _openssl()
    if not openssl:
        return False, "no_tool", "the openssl program was not found"
    if not Path(public_key_path).is_file():
        return False, "no_key", f"the public key is missing: {public_key_path}"
    try:
        with tempfile.TemporaryDirectory() as td:
            dpath = Path(td) / "data.bin"
            spath = Path(td) / "sig.bin"
            dpath.write_bytes(data)
            spath.write_bytes(signature)
            proc = subprocess.run(
                [openssl, "pkeyutl", "-verify", "-pubin", "-inkey", str(public_key_path),
                 "-rawin", "-in", str(dpath), "-sigfile", str(spath)],
                capture_output=True, text=True, timeout=30,
            )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, "tool_failed", f"openssl could not be run with {public_key_path}: " + _exc_text(exc)
    said = proc.stdout + proc.stderr
    # Both conditions: the exit status alone, or the text alone, is not trusted.
    if proc.returncode == 0 and "Signature Verified Successfully" in said:
        return True, "ok", ""
    detail = f"openssl ended with {proc.returncode} for the key {public_key_path}: {said.strip()[:600]}"
    # The tool says "Signature Verification Failure" for a signature that is not the vendor's.
    # Anything else (a key file it cannot read, a tool too old for this kind of key) is a fault
    # of this computer. The word is only for the log and for programs; it lets nothing pass.
    return False, ("not_valid" if "Signature Verification Failure" in said else "tool_failed"), detail


def verify_signature(data: bytes, signature: bytes, public_key_path: Path) -> tuple[bool, str]:
    """Verify an Ed25519 signature over *data* with ``openssl pkeyutl``.

    Returns (valid, word); the word is one of SIGNATURE_WORDS. A check that could not be done
    (no_tool, no_key, tool_failed) leaves one line in the detail log, once per key file in a
    process. A signature that is simply not valid leaves none here: callers try several keys
    in turn, and the caller knows what was being checked."""
    ok, word, detail = _check_signature(data, signature, public_key_path)
    if not ok and word != "not_valid":
        seen = (word, str(public_key_path))
        if seen not in _SIGNATURE_LOGGED:
            _SIGNATURE_LOGGED.add(seen)
            detail_log("signature", word, detail)
    return ok, word


# --------------------------------------------------------------------------- #
# Integrity manifest
# --------------------------------------------------------------------------- #

def sha256_file(path: Path) -> str | None:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def build_manifest(root: Path, rel_paths: list[str], meta: dict[str, Any] | None = None) -> dict[str, Any]:
    """Compute a manifest of {path -> sha256} for files under *root*."""
    files: dict[str, str] = {}
    missing: list[str] = []
    for rel in sorted(set(rel_paths)):
        digest = sha256_file(Path(root) / rel.lstrip("/"))
        if digest is None:
            missing.append(rel)
        else:
            files[rel] = digest
    manifest = {
        "schema": 1,
        "product": (meta or {}).get("product", "Spectranox Security OS"),
        "version": (meta or {}).get("version", "1.0.0"),
        "created": _utc_now(),
        "files": files,
    }
    if missing:
        manifest["missing_at_build"] = missing
    return manifest


# What verify_integrity() answers: "code" for programs and "reason", the fixed sentence for that
# code, safe to show as it is. What was found (the exception, the tool's output, the names of
# the files) goes to the detail log; the names are also in "mismatches" and "missing" for the
# program that asked, which shows a user their number only.
MSG_NOT_CHECKED = "The system files could not be checked on this computer."
INTEGRITY_REASONS: dict[str, str] = {
    "ok": "The system files are original and unchanged.",
    "list_missing": "The vendor's list of system files is missing on this computer.",
    "list_unreadable": "The vendor's list of system files cannot be read on this computer.",
    "signature_missing": MSG_NOT_CHECKED,       # no signature file or no public key: nothing to check against
    "signature_unreadable": MSG_NOT_CHECKED,
    "check_failed": MSG_NOT_CHECKED,            # the checking program is missing or could not run
    "signature_bad": "The vendor signature on the list of system files does not match.",
    "files_changed": "Some system files do not match the original copy.",
    "files_changed_unsigned": ("Some system files do not match the original copy, and the list of "
                               "system files could not be confirmed."),
}
# The codes that say "this copy was changed". The others say "the check could not be done".
INTEGRITY_CHANGED_CODES = ("signature_bad", "files_changed", "files_changed_unsigned")


def _integrity_answer(result: dict[str, Any], code: str, detail: str = "") -> dict[str, Any]:
    result["code"] = code
    result["reason"] = INTEGRITY_REASONS[code]
    if code != "ok":
        names = ""
        if result["mismatches"] or result["missing"]:
            names = (f"; changed ({len(result['mismatches'])}): {', '.join(map(str, result['mismatches'][:25]))}"
                     f"; missing ({len(result['missing'])}): {', '.join(map(str, result['missing'][:25]))}")
        detail_log("integrity", code, (detail or "the check of the system files failed") + names)
    return result


def verify_integrity(root: Path | None = None,
                     manifest_path: Path | None = None,
                     sig_path: Path | None = None,
                     public_key_path: Path | None = None) -> dict[str, Any]:
    """Verify the signed manifest, then every file hash under *root*.

    *root* defaults to ``/`` (the running OS); SPECTRANOX_GUARD_ROOT overrides it
    so that a mounted image can be checked. The result is only ``ok`` when the
    signature is valid AND every listed file matches.

    Returns {ok, code, reason, signature_ok, signature_present, mismatches, missing, checked}.
    ``code`` is a key of INTEGRITY_REASONS and ``reason`` its fixed sentence.
    """
    if root is None:
        root = Path(os.environ.get("SPECTRANOX_GUARD_ROOT", "/"))
    manifest_path = Path(manifest_path or MANIFEST_PATH)
    sig_path = Path(sig_path or MANIFEST_SIG_PATH)
    public_key_path = Path(public_key_path or PUBLIC_KEY_PATH)

    result: dict[str, Any] = {
        "ok": False, "signature_ok": False, "signature_present": False,
        "mismatches": [], "missing": [], "checked": 0, "code": "", "reason": "",
    }
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if not isinstance(manifest, dict) or not isinstance(manifest.get("files"), dict):
            raise ValueError("manifest has no file list")
    except (OSError, ValueError) as exc:
        return _integrity_answer(result, "list_missing" if isinstance(exc, FileNotFoundError) else "list_unreadable",
                                 f"the manifest {manifest_path}: " + _exc_text(exc))

    unsigned = ""
    if sig_path.is_file() and public_key_path.is_file():
        result["signature_present"] = True
        try:
            signature = sig_path.read_bytes()
        except OSError as exc:
            return _integrity_answer(result, "signature_unreadable",
                                     f"the signature {sig_path}: " + _exc_text(exc))
        sig_ok, word, said = _check_signature(canonical_manifest_bytes(manifest), signature, public_key_path)
        result["signature_ok"] = sig_ok
        if not sig_ok:
            return _integrity_answer(result, "signature_bad" if word == "not_valid" else "check_failed",
                                     f"the signature {sig_path} of the manifest {manifest_path}: {word}: {said}")
    else:
        unsigned = (f"no signature to check against: {sig_path} is "
                    f"{'there' if sig_path.is_file() else 'missing'}, {public_key_path} is "
                    f"{'there' if public_key_path.is_file() else 'missing'}")

    for rel, expected in manifest["files"].items():
        actual = sha256_file(Path(root) / str(rel).lstrip("/"))
        result["checked"] += 1
        if actual is None:
            result["missing"].append(rel)
        elif actual != expected:
            result["mismatches"].append(rel)

    result["ok"] = bool(result["signature_ok"] and not result["mismatches"] and not result["missing"])
    if result["ok"]:
        return _integrity_answer(result, "ok")
    if result["mismatches"] or result["missing"]:
        return _integrity_answer(result, "files_changed" if result["signature_ok"] else "files_changed_unsigned",
                                 unsigned)
    return _integrity_answer(result, "signature_missing", unsigned)


# --------------------------------------------------------------------------- #
# Licensing
# --------------------------------------------------------------------------- #

# A key is 25 letters and digits in five groups: XXXXX-XXXXX-XXXXX-XXXXX-XXXXX.
_LICENSE_RE = re.compile(r"^[A-Z0-9]{5}(?:-[A-Z0-9]{5}){4}$")
KEY_PATTERN = "XXXXX-XXXXX-XXXXX-XXXXX-XXXXX"


def normalize_license_key(key: str) -> str:
    """The one spelling of a key: upper case, five groups joined by dashes.

    Spaces and dashes typed differently do not matter, so a key always gets
    the same hash however it was entered."""
    chars = re.sub(r"[^A-Za-z0-9]", "", key or "").upper()
    if len(chars) != 25:
        return re.sub(r"\s+", "", (key or "").strip().upper())      # not a key: left recognisably wrong
    return "-".join(chars[i:i + 5] for i in range(0, 25, 5))


def valid_license_format(key: str) -> bool:
    return bool(_LICENSE_RE.match(normalize_license_key(key)))


def license_key_hash(key: str) -> str:
    """The database node id of a key. The key itself is never stored or sent."""
    return hashlib.sha256(("spectranox-license:" + normalize_license_key(key)).encode()).hexdigest()[:32]


def find_provisioned_key() -> str | None:
    """A key supplied with the machine (kernel command line or a key file)."""
    try:
        m = re.search(r"(?:^|\s)spectranox\.key=(\S+)", Path("/proc/cmdline").read_text(encoding="utf-8"))
        if m and valid_license_format(m.group(1)):
            return normalize_license_key(m.group(1))
    except OSError:
        pass
    for name in PROVISIONED_KEY_FILES:
        try:
            text = Path(name).read_text(encoding="utf-8").strip().splitlines()[0]
        except (OSError, IndexError):
            continue
        if valid_license_format(text):
            return normalize_license_key(text)
    return None


def load_license_state() -> dict[str, Any] | None:
    try:
        data = json.loads(LICENSE_STATE_PATH.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) and data.get("key_hash") else None
    except (OSError, ValueError):
        return None


def license_store_hidden() -> bool:
    """True when this user may not read the license store (it is root's). load_license_state()
    then answers None although the computer may well be activated: "not activated" is not
    known, and a program must not say it."""
    try:
        with open(LICENSE_STATE_PATH, "rb"):
            return False
    except PermissionError:
        return True
    except OSError:
        return False


def _save_license_state(state: dict[str, Any]) -> None:
    VAR_DIR.mkdir(parents=True, exist_ok=True)
    tmp = LICENSE_STATE_PATH.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, indent=2), encoding="utf-8")
    os.replace(tmp, LICENSE_STATE_PATH)


def _parse_day(text: Any) -> date | None:
    try:
        return datetime.strptime(str(text)[:10], "%Y-%m-%d").date()
    except (TypeError, ValueError):
        return None


def check_license(key_hash: str, cfg: dict[str, Any] | None = None) -> dict[str, Any]:
    """Ask the license server about one key.

    Returns {reachable, denied, answered, problem, exists, revoked, expired, expires, role, record}.
    ``reachable`` is only true when the server answered the question; a refused
    request (HTTP 401/403, i.e. database rules not deployed) sets ``denied``.
    ``answered`` is true when the server answered at all, also with a fault or with something
    that cannot be read: the connection is fine then, and "no connection" would be untrue.
    ``problem`` is one fixed word for programs ("" when the question was answered): not_set_up,
    no_key, no_answer, refused, server_fault, bad_reply. What the server or the system said
    (the status, the exception) goes to the detail log and is not in the answer.
    ``role`` is what the record gives this computer (license_role): "" for an ordinary user.
    """
    cfg = cfg or load_config()
    out: dict[str, Any] = {"reachable": False, "denied": False, "answered": False, "problem": "",
                           "exists": False, "revoked": False, "expired": False, "expires": None, "role": "",
                           "record": None}
    base = cfg.get("firebase_db_url") or ""
    if not base or not key_hash:
        out["problem"] = "not_set_up" if not base else "no_key"
        return out
    path = str(cfg.get("licenses_path", "spectranox/licenses")).strip("/")
    url = f"{base}/{path}/{key_hash}.json"
    try:
        rec = _firebase_get(url, int(cfg.get("network_timeout_sec", 6)))
    except urllib.error.HTTPError as exc:
        out["denied"] = exc.code in (401, 403)
        out["answered"] = True
        out["problem"] = "refused" if out["denied"] else "server_fault"
        detail_log("license", out["problem"], f"GET {url}: HTTP {exc.code}: {type(exc).__name__}: {exc}")
        exc.close()
        return out
    except _NET_ERRORS as exc:
        out["answered"] = _reply_unreadable(exc)
        out["problem"] = "bad_reply" if out["answered"] else "no_answer"
        detail_log("license", out["problem"], f"GET {url}: {type(exc).__name__}: {exc}")
        return out
    out["reachable"] = True
    out["answered"] = True
    out["record"] = rec
    if isinstance(rec, dict):
        out["exists"] = True
        out["revoked"] = bool(rec.get("revoked"))
        day = _parse_day(rec.get("expires")) if rec.get("expires") else None
        if day:
            out["expires"] = day.isoformat()
            out["expired"] = day < datetime.now(timezone.utc).date()
        out["role"] = license_role(rec)
    elif rec is True:
        out["exists"] = True
    return out


# --- the administrator of the OS (docs/ADMIN-ROLE-AND-AUDIENCE.md, section 1) ----------------
# The license record may carry "role". Only the server side writes it (the database refuses
# every write of a laptop to a license); the laptop keeps it with the activated license.
# What this is, honestly: it hides and refuses customizing the OS and training its AI for
# ordinary users. It is not a lock against the owner of the machine: whoever has full sudo
# rights on a laptop can change the programs on it, these checks included.
OS_ADMIN_ROLES = ("admin", "super_admin")
MSG_ADMIN_ONLY = "Only an administrator can change this."


def license_role(record: Any, machine: str | None = None) -> str:
    """The role a license record gives this computer: one of OS_ADMIN_ROLES, else "".

    Only the exact words count. A record that is revoked, suspended, run out, or in which this
    computer is blocked gives no role, whatever it says."""
    if not isinstance(record, dict):
        return ""
    role = record.get("role")
    if not isinstance(role, str) or role not in OS_ADMIN_ROLES:
        return ""
    if record.get("revoked") or record.get("status") in ("revoked", "suspended", "expired"):
        return ""
    if record.get("expires"):
        day = _parse_day(record.get("expires"))
        if day is None or day < datetime.now(timezone.utc).date():
            return ""
    devices = record.get("devices")
    if isinstance(devices, dict):
        device = devices.get(machine_id() if machine is None else machine)
        if isinstance(device, dict) and device.get("blocked"):
            return ""
    return role


def is_os_admin(cfg: dict[str, Any] | None = None) -> bool:
    """Is the user of this computer an administrator of the OS? The one place that decides.

    For the root side: the answer comes from the stored license, which only root can read or
    write. It is True only while the license is active and the server's last answer gave it an
    administrator role; everything else (no license, a state from before the role existed, a
    damaged file, an odd value) is an ordinary user. Never raises."""
    try:
        state = load_license_state()
        if not state or not isinstance(state.get("role"), str) or state["role"] not in OS_ADMIN_ROLES:
            return False
        return license_status(cfg)["activated"] is True
    except Exception:
        return False


def os_admin_here(timeout: float = 3.0) -> bool:
    """is_os_admin() for any program of the OS. With root rights it is asked directly; every
    other program asks the control service (its "entitlements" carry "admin"). No answer, an
    odd answer, or an answer from a service that is not root's is "no". Never raises.

    The OS is Linux. On the Windows computer where the AI is made there is no license to ask
    about, and its own tools keep working there."""
    if os.name == "nt":
        return True
    try:
        if _is_root():
            return is_os_admin()
        return _ask_service_for_admin(timeout)
    except Exception:
        return False


def _ask_service_for_admin(timeout: float) -> bool:
    ends = time.monotonic() + timeout
    reply = b""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(timeout)
        conn.connect(str(CONTROL_SOCKET_PATH))
        # Who is at the other end, as the kernel says: a user's own program that plays the
        # service (the folder of the socket can be named in the environment) is not believed.
        peer = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        if struct.unpack("3i", peer)[1] != _SERVICE_UID:
            return False
        conn.sendall(b'{"op": "entitlements", "args": {}}\n')
        while b"\n" not in reply:
            left = ends - time.monotonic()
            if left <= 0 or len(reply) > 1024 * 1024:
                return False
            conn.settimeout(left)
            chunk = conn.recv(65536)
            if not chunk:
                return False
            reply += chunk
    answer = json.loads(reply.split(b"\n", 1)[0].decode("utf-8"))
    result = answer.get("result") if isinstance(answer, dict) and answer.get("ok") is True else None
    return isinstance(result, dict) and result.get("admin") is True


def check_revocation(key: str, cfg: dict[str, Any] | None = None) -> dict[str, Any]:
    """Compatibility wrapper: look a raw key up on the license server."""
    return check_license(license_key_hash(key), cfg)


def _reply_unreadable(exc: BaseException) -> bool:
    """A reply did arrive, but it is not what the license server sends (a web page, an empty or
    cut-off answer): the text could not be read as JSON, or the reply ended before its end.
    A connection that was dropped before any reply (it is an OSError too) is not one."""
    if isinstance(exc, http.client.HTTPException) and not isinstance(exc, OSError):
        return True
    return isinstance(exc, (json.JSONDecodeError, UnicodeDecodeError))


def _why_not_asked(status: dict[str, Any], cfg: dict[str, Any]) -> str:
    """The code for a license question that got no usable answer. Each code says what really
    happened: the server refused (denied), it answered with a fault or with something that
    cannot be read (server_problem), no server is set up (not_set_up), this network lets the
    vendor's site through but not the server (blocked), or nothing answered (offline)."""
    if status.get("denied"):
        return "denied"
    if status.get("problem") == "not_set_up":
        return "not_set_up"
    if status.get("answered"):
        return "server_problem"
    return "blocked" if _internet_without_the_server(cfg) else "offline"


# Every answer about a license carries a short "code" for programs and a "reason": one of these
# fixed sentences, safe to show as it is. Never an exception text, a path, an address or what
# the server answered (docs/ERROR-MESSAGES.md); that goes to the detail log.
MSG_OFFLINE = "No connection to the activation server. Connect to the internet and try again."
MSG_SERVER = "The activation server is not working right now. Try again in a few minutes."
MSG_NOT_SET_UP = "Activation is not set up on this computer. Contact support."
MSG_STORAGE = ("Your key was accepted, but this computer could not save the activation. "
               "Restart the computer and try again.")
MSG_RESTORE_STORAGE = "This computer could not save its activation. Restart the computer and try again."
MSG_NEEDS_ROOT = "Run this command with sudo."
MSG_ALREADY = "This device is already activated."
MSG_NEVER_ACTIVATED = "This device has not been activated before."
MSG_BLOCKED = ("This network does not let the OS reach the activation server. "
               "Try another network, for example a phone hotspot.")
MSG_DENIED = ("The activation server is not accepting activations yet. "
              "Contact the person who issued your key.")
MSG_FORMAT = "That is not a complete key. A key has 25 letters and numbers."
MSG_UNKNOWN = "This license key is not recognised. Check it and try again."
MSG_REVOKED = "This license key has been revoked. Contact the person who issued it."
MSG_EXPIRED_KEY = "This license key has expired."
MSG_DEVICE_REMOVED = "This computer was removed from your license. Type your license key to use it again."
# Also said for a paused license or account: the website does not tell which of them it is.
MSG_DEVICE_BLOCKED = "This license cannot be used on this computer right now. Contact support."
MSG_THROTTLED = "Too many tries. Wait 5 minutes and try again."
_NOT_ASKED_REASONS = {"denied": MSG_DENIED, "blocked": MSG_BLOCKED, "offline": MSG_OFFLINE,
                      "server_problem": MSG_SERVER, "not_set_up": MSG_NOT_SET_UP}


def _not_saved(exc: OSError, what: str, sentence: str) -> dict[str, Any]:
    """The answer when the activation could not be written. A user who typed the command
    without sudo is told to use sudo; anything else is a fault of this computer."""
    code = "needs_root" if isinstance(exc, PermissionError) and not _is_root() else "storage"
    detail_log("license", code, f"{what}: writing {LICENSE_STATE_PATH}: {type(exc).__name__}: {exc}")
    return {"ok": False, "code": code, "reason": MSG_NEEDS_ROOT if code == "needs_root" else sentence}


# --- the number of computers of a license (docs/COMPUTER-LIMIT.md) --------------------------
# The website decides, never this laptop: it is asked for a place ("take", when a key is typed)
# or whether this computer still has one ("check", at start and at the regular re-check). Only a
# clear yes or no counts. No page there yet, no connection, a fault, something unreadable, a
# proof it does not know: no answer, and everything goes on as it did before. Only "too many
# questions" is an answer of its own: a key is not activated then, or asking often enough would
# get a refused computer in; a start and the regular re-check go on as without an answer.
# Honest limit: whoever has full sudo rights on a laptop can change this program, or keep it from
# the website. That is why the website itself orders the computers and has the last word.
PLACE_WAIT = 10.0                                # seconds for the whole question, whatever the network does
PLACE_ANSWER_BYTES = 16 * 1024
# What the website says -> the code here.
PLACE_REFUSALS = {"limit": "device_limit", "removed": "device_removed", "blocked": "device_blocked",
                  "revoked": "revoked", "expired": "expired"}
# The codes about the place of this computer; the license itself is fine.
PLACE_CODES = ("device_limit", "device_removed")


def _limit_number(value: Any) -> int | None:
    return value if type(value) is int and 1 <= value <= 100000 else None


def limit_sentence(limit: Any = None) -> str:
    number = _limit_number(limit)
    used = ("as many computers as" if number is None else
            "1 computer, the most" if number == 1 else f"{number} computers, the most")
    return f"This key is already used on {used} your plan allows."


def _place_sentence(code: str, limit: Any = None) -> str:
    if code == "device_limit":
        return limit_sentence(limit)
    return {"device_removed": MSG_DEVICE_REMOVED, "device_blocked": MSG_DEVICE_BLOCKED,
            "expired": MSG_EXPIRED_KEY}.get(code, MSG_REVOKED)


def _part(name: str) -> Any:
    """Another part of the OS from the folder of this file, or None. The parts load the guard
    themselves, so it cannot name them at its top."""
    if name in sys.modules:
        return sys.modules[name]
    path = _GUARD_DIR / (name + ".py")
    if not path.is_file():
        return None
    spec = importlib.util.spec_from_file_location(name, str(path))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return sys.modules.setdefault(name, module)


def _place_site(cfg: dict[str, Any]) -> str:
    """The website's address, or "" when it is not to be asked. It comes from the configuration
    that is there already (spectranox_website.site_base: https, or this computer itself).

    A test never reaches the real website: a copy that runs from a source tree, or whose license
    database is on this computer, asks only a stand-in on this computer."""
    if _SOURCE_TREE and not os.environ.get("SPECTRANOX_PLANS_API"):
        return ""
    website = _part("spectranox_website")
    base = website.site_base() if website is not None else ""
    if not base:
        return ""
    database = _endpoint(cfg.get("firebase_db_url") or "")
    only_here = _SOURCE_TREE or (database is not None and website._loopback(database[0]))
    if only_here and not website._loopback(urllib.parse.urlsplit(base).hostname or ""):
        return ""
    return base


def _license_proof(key_hash: str, key: str = "") -> str:
    """The proof of the license as the website account uses it (spectranox_account: made from
    the key, never the key itself), or "". At a start of a live system neither the key nor the
    kept proof is there, unless a key came with the computer: then there is no proof."""
    account = _part("spectranox_account")
    if account is None:
        return ""
    if not key:
        supplied = find_provisioned_key()
        if supplied and license_key_hash(supplied) == key_hash:
            key = supplied
    return account.token_for_key(key) if key else account.stored_token()


def _keep_proof(key: str) -> None:
    """Keep the proof (never the key), so that the regular re-check can ask."""
    try:
        account = _part("spectranox_account")
        if account is None or not account.remember_key(key):
            detail_log("license", "proof_not_kept", "the proof of the license could not be kept")
    except Exception as exc:
        detail_log("license", "proof_not_kept", type(exc).__name__)


def _post_place(base: str, body: dict[str, Any]) -> Any:
    """One POST to the website; its JSON answer, None for anything else. The detail log gets no
    word of the answer: it could repeat what was sent."""
    url = base + "/api/os-device.php"
    req = urllib.request.Request(url, data=json.dumps(body).encode("ascii"), method="POST",
                                 headers={"Content-Type": "application/json", "Accept": "application/json",
                                          "User-Agent": "spectranox-guard/" + VERSION})
    website = _part("spectranox_website")
    handlers: list[Any] = [website._NoRedirect()]        # the proof goes to the configured address only
    if website._loopback(urllib.parse.urlsplit(base).hostname or ""):
        handlers.append(urllib.request.ProxyHandler({}))
    try:
        with urllib.request.build_opener(*handlers).open(req, timeout=PLACE_WAIT) as resp:
            raw = resp.read(PLACE_ANSWER_BYTES + 1)
        return json.loads(raw.decode("utf-8")) if len(raw) <= PLACE_ANSWER_BYTES else None
    except urllib.error.HTTPError as exc:
        if exc.code == 429 and _says_throttled(exc):
            detail_log("license", "place_throttled", f"POST {url}: HTTP 429")
            return {"throttled": True}
        exc.close()
        detail_log("license", "place_no_answer", f"POST {url}: HTTP {exc.code}")
    except (*_NET_ERRORS, RecursionError) as exc:
        detail_log("license", "place_no_answer", f"POST {url}: {type(exc).__name__}")
    return None


def _says_throttled(exc: urllib.error.HTTPError) -> bool:
    """Is a 429 the website's own "too many questions", and not that of something on the way?"""
    try:
        with exc:
            said = json.loads(exc.read(PLACE_ANSWER_BYTES).decode("utf-8"))
        return said["error"]["code"] == "throttled"
    except (*_NET_ERRORS, KeyError, TypeError, RecursionError):
        return False


def ask_for_place(action: str, key_hash: str, cfg: dict[str, Any], key: str = "",
                  typed_ago: int | None = None) -> dict[str, Any]:
    """Ask the website about this computer's place in the license; "take" or "check".
    *typed_ago*: the key was typed so many seconds ago, and the website gave no answer then. A
    removal after that moment still counts.

    {"answer": "yes", "place": False when there is room but this computer has yet to take it},
    {"answer": "no", "code", "limit", "reason"}, {"answer": "busy"} (too many questions) or
    {"answer": "none"}.
    Takes PLACE_WAIT seconds at most. Never raises."""
    none = {"answer": "none"}
    held: list[Any] = []
    try:
        base = _place_site(cfg)
        proof = _license_proof(key_hash, key) if base else ""
        if not proof:
            return none
        body: dict[str, Any] = {"action": action, "key_hash": key_hash, "machine": machine_id(), "token": proof}
        if action == "take":
            body["version"] = os_version(cfg)            # for the row the website writes
            if typed_ago is not None:
                body["typed_ago"] = typed_ago
        if machine_id_changes():
            body["changing"] = True

        def work() -> None:
            try:
                held.append(_post_place(base, body))
            except Exception as exc:
                detail_log("license", "place_no_answer", f"asking the website: {type(exc).__name__}")

        # In a thread of its own: looking up a name can hang far longer than any time limit.
        thread = threading.Thread(target=work, name="spx-place", daemon=True)
        thread.start()
        thread.join(PLACE_WAIT)
        said = held[0] if held else None
    except Exception as exc:
        detail_log("license", "place_no_answer", f"preparing the question: {type(exc).__name__}")
        return none
    if not isinstance(said, dict):
        return none
    if said.get("throttled") is True:
        return {"answer": "busy"}
    if said.get("ok") is True:
        return {"answer": "yes", "place": said.get("place") is not False}
    reason = said.get("reason")
    if said.get("ok") is not False or not isinstance(reason, str) or reason not in PLACE_REFUSALS:
        return none
    code = PLACE_REFUSALS[reason]
    limit = _limit_number(said.get("limit")) if code == "device_limit" else None
    return {"answer": "no", "code": code, "limit": limit, "reason": _place_sentence(code, limit)}


def _check_place(key_hash: str, cfg: dict[str, Any], key: str = "") -> dict[str, Any]:
    """Does this computer still have its place? When the website knows of none but has room (the
    activation never reached it), the place is taken now, so that every computer in use counts.
    A computer that was removed gets its "no" from the first question and never comes this far."""
    place = ask_for_place("check", key_hash, cfg, key)
    if place["answer"] == "yes" and not place["place"]:
        return ask_for_place("take", key_hash, cfg, key)
    return place


def _typed_ago(state: dict[str, Any]) -> int | None:
    """How long ago the key of this record was typed, when the website has yet to answer that.
    None: it has, or the clock was set back since."""
    if state.get("place_open") is not True:
        return None
    try:
        typed = datetime.strptime(str(state.get("activated")), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    ago = int((datetime.now(timezone.utc) - typed).total_seconds())
    return ago if 0 <= ago <= 10 * 366 * 86400 else None


def _refused_place(place: dict[str, Any], key_hash: str, cfg: dict[str, Any]) -> dict[str, Any]:
    """The answer when the website said no; nothing about it stays queued for the database."""
    _forget_queued_activation(key_hash, cfg)
    out = {"ok": False, "code": place["code"], "reason": place["reason"]}
    if place.get("limit"):
        out["limit"] = place["limit"]
    return out


def _forget_queued_activation(key_hash: str, cfg: dict[str, Any]) -> None:
    """Take a waiting activation row and machine binding of this computer and license out of the
    outbox (queued when the website gave no answer): after a "no" they must not be sent."""
    machine = machine_id()
    apath = str(cfg.get("activations_path", "spectranox/activations")).strip("/")
    mpath = str(cfg.get("machines_path", "spectranox/machines")).strip("/")
    for item in OUTBOX_DIR.glob("*.json"):
        try:
            entry = json.loads(item.read_text(encoding="utf-8"))
            rel = str(entry.get("_put", "")).strip("/")
            if rel == f"{apath}/{key_hash}/{machine}" or (
                    rel == f"{mpath}/{machine}" and entry["payload"]["key_hash"] == key_hash):
                item.unlink()
        except (OSError, ValueError, AttributeError, KeyError, TypeError):
            continue


def activate_license(key: str, cfg: dict[str, Any] | None = None, typed: bool = True) -> dict[str, Any]:
    """Activate a license on this machine. Never succeeds offline.

    *typed* is False for a key that came with the computer and that nobody typed: a computer that
    was removed from the license is then not put back (code device_removed).

    The website is asked for a place before anything is saved or queued: when the key is used on
    as many computers as its plan allows, this computer is not activated (code device_limit)."""
    cfg = cfg or load_config()
    key = normalize_license_key(key)
    if not valid_license_format(key):
        return {"ok": False, "code": "format", "reason": MSG_FORMAT}
    key_hash = license_key_hash(key)

    status = check_license(key_hash, cfg)
    if not status["reachable"]:
        if cfg.get("require_online_activation", True):
            code = _why_not_asked(status, cfg)
            report_event("activation_blocked", {"key_hash": key_hash, "why": code}, cfg, defer=True)
            return {"ok": False, "code": code, "reason": _NOT_ASKED_REASONS[code], "license": status}
    else:
        if status["revoked"]:
            report_event("license_revoked_activation_attempt", {"key_hash": key_hash}, cfg)
            return {"ok": False, "code": "revoked", "reason": MSG_REVOKED, "license": status}
        if status["expired"]:
            report_event("license_expired_activation_attempt", {"key_hash": key_hash}, cfg)
            return {"ok": False, "code": "expired",
                    "reason": f"This license key expired on {status['expires']}.", "license": status}
        if cfg.get("require_issued_license", True) and not status["exists"]:
            report_event("license_unknown_activation_attempt", {"key_hash": key_hash}, cfg)
            return {"ok": False, "code": "unknown", "reason": MSG_UNKNOWN, "license": status}

    place = ask_for_place("take", key_hash, cfg, key) if typed else _check_place(key_hash, cfg, key)
    if place["answer"] == "no":
        return {**_refused_place(place, key_hash, cfg), "license": status}
    if place["answer"] == "busy":
        return {"ok": False, "code": "throttled", "reason": MSG_THROTTLED, "license": status}

    now = _utc_now()
    state = {
        "key_hash": key_hash,
        "machine": machine_id(),
        "activated": now,
        "last_checked": now if status["reachable"] else None,
        "expires": status.get("expires"),
        "revoked": False,
        "role": status.get("role") or "",
        "product": cfg.get("product"),
        "version": os_version(cfg),
    }
    if typed and place["answer"] == "none":
        state["place_open"] = True                # the next re-check asks for the place once more
    try:
        _save_license_state(state)
    except OSError as exc:
        return _not_saved(exc, "activation", MSG_STORAGE)

    if not _SOURCE_TREE or os.environ.get("SPECTRANOX_PLANS_API"):   # a test keeps nothing on its computer
        _keep_proof(key)
    _remember_activation(state, cfg, row=place["answer"] != "yes")
    report_event("license_activated", {"key_hash": key_hash, "live": is_live_boot()}, cfg, defer=True)
    flush_outbox(cfg)
    return {"ok": True, "code": "ok", "reason": "Activated.", "state": state, "license": status}


def _remember_activation(state: dict[str, Any], cfg: dict[str, Any], row: bool = True) -> None:
    """Queue the activation record and the device -> key mapping for the server.

    The mapping lets this machine be recognised at its next start (a live system
    keeps nothing between boots), so the key is typed only once per machine.

    The rules accept the mapping only when the activation row exists, so the
    activation row is queued first (outbox names keep that order on delivery).
    Activation rows are create-only: activating the same machine with the same
    key again is refused by the database, which only skips that entry (see
    flush_outbox); the mapping behind it still goes through.
    "seen" is the database's own clock ({".sv": "timestamp"}, required by the
    rules): the vendor console orders a license's machines by it.
    *row* is False when the website gave this computer its place: it wrote the
    row itself, and only the mapping is left to queue.
    """
    key_hash, machine = str(state["key_hash"]), str(state["machine"])
    apath = str(cfg.get("activations_path", "spectranox/activations")).strip("/")
    mpath = str(cfg.get("machines_path", "spectranox/machines")).strip("/")
    activated = _cut16(str(state.get("activated") or _utc_now()), EVENT_SHORT_MAX)
    record: dict[str, Any] = {"machine": machine, "activated": activated, "seen": {".sv": "timestamp"}}
    if state.get("product") is not None:
        record["product"] = _cut16(str(state["product"]), EVENT_PRODUCT_MAX)
    if state.get("version") is not None:
        record["version"] = _cut16(str(state["version"]), EVENT_SHORT_MAX)
    try:
        if row:
            _queue_put(f"{apath}/{key_hash}/{machine}", record)
        _queue_put(f"{mpath}/{machine}", {"key_hash": key_hash, "activated": activated})
    except OSError:
        pass


def restore_activation(cfg: dict[str, Any] | None = None) -> dict[str, Any]:
    """Re-activate a machine the license server already knows (online only).

    Returns {ok, code, reason}. Used at start-up so that a machine activated
    before does not ask for its key again.
    """
    cfg = cfg or load_config()
    if is_activated(cfg):
        return {"ok": True, "code": "active", "reason": MSG_ALREADY}
    state = load_license_state()
    if state and state.get("revoked"):
        code = _revoked_code(state)
        if code in PLACE_CODES:                   # its place is taken again by typing the key
            return {"ok": False, "code": code, "reason": _place_sentence(code, state.get("device_limit"))}
        return {"ok": False, "code": "revoked", "reason": MSG_REVOKED}
    base = cfg.get("firebase_db_url") or ""
    if not base:
        return {"ok": False, "code": "not_set_up", "reason": MSG_NOT_SET_UP}
    mpath = str(cfg.get("machines_path", "spectranox/machines")).strip("/")
    machine = machine_id()
    try:
        rec = _firebase_get(f"{base}/{mpath}/{machine}.json", int(cfg.get("network_timeout_sec", 6)))
    except urllib.error.HTTPError as exc:
        # The server answered: refused (the database is not set up for it yet), or a fault of
        # its own. Neither is "no connection".
        code = "denied" if exc.code in (401, 403) else "server_problem"
        detail_log("license", code, f"GET {base}/{mpath}/(this device): HTTP {exc.code}: "
                                    f"{type(exc).__name__}: {exc}")
        exc.close()
        return {"ok": False, "code": code, "reason": _NOT_ASKED_REASONS[code]}
    except _NET_ERRORS as exc:
        code = "server_problem" if _reply_unreadable(exc) else "offline"
        detail_log("license", code, f"GET {base}/{mpath}/(this device): {type(exc).__name__}: {exc}")
        return {"ok": False, "code": code, "reason": _NOT_ASKED_REASONS[code]}
    key_hash = rec.get("key_hash") if isinstance(rec, dict) else None
    if not isinstance(key_hash, str) or not re.fullmatch(r"[0-9a-f]{32}", key_hash):
        return {"ok": False, "code": "unknown_machine", "reason": MSG_NEVER_ACTIVATED}
    status = check_license(key_hash, cfg)
    if not status["reachable"]:
        code = ("denied" if status["denied"]
                else "server_problem" if status.get("answered") else "offline")
        return {"ok": False, "code": code, "reason": _NOT_ASKED_REASONS[code]}
    if status["revoked"]:
        return {"ok": False, "code": "revoked", "reason": MSG_REVOKED}
    if status["expired"]:
        return {"ok": False, "code": "expired", "reason": f"This license key expired on {status['expires']}."}
    if cfg.get("require_issued_license", True) and not status["exists"]:
        return {"ok": False, "code": "unknown", "reason": MSG_UNKNOWN}
    # Without a proof (a live system that kept nothing) the website cannot be asked, and the
    # computer is restored as before: a paying customer is never held back for that.
    place = _check_place(key_hash, cfg)
    if place["answer"] == "no":
        return _refused_place(place, key_hash, cfg)
    now = _utc_now()
    restored = {
        "key_hash": key_hash, "machine": machine,
        "activated": str(rec.get("activated") or now), "last_checked": now,
        "expires": status.get("expires"), "revoked": False, "restored": True,
        "role": status.get("role") or "",
        "product": cfg.get("product"), "version": os_version(cfg),
    }
    try:
        _save_license_state(restored)
    except OSError as exc:
        return _not_saved(exc, "restoring the activation", MSG_RESTORE_STORAGE)
    return {"ok": True, "code": "restored", "reason": MSG_ALREADY, "state": restored}


# What license_status() says besides the status: "code" for programs and "reason", the fixed
# sentence for that code, safe to show as it is (docs/ERROR-MESSAGES.md). The sentence is never
# a text taken from the license record ("revoked_reason"), and it names no setting such as the
# number of days a computer may stay offline.
LICENSE_REASONS: dict[str, str] = {
    "active": "The license of this computer is active.",
    "not_activated": "This computer is not activated.",
    "needs_root": "The license of this computer can only be read with administrator rights.",
    "revoked_by_vendor": ("The license of this computer has been revoked. "
                          "Contact the person who issued your key."),
    "no_longer_exists": ("The license of this computer is no longer known to the activation server. "
                         "Contact the person who issued your key."),
    "revoked": ("The license of this computer is no longer valid. "
                "Contact the person who issued your key."),
    "expired": "The license of this computer has run out.",
    "device_limit": limit_sentence(),
    "device_removed": MSG_DEVICE_REMOVED,
    "offline_too_long": ("This computer has been offline for too long. "
                         "Connect to the internet to continue."),
}
# Why a license was marked as no longer valid, as recheck_license() notes it in the record.
REVOKED_CODES = ("revoked_by_vendor", "expired", "no_longer_exists") + PLACE_CODES


def _expired_sentence(day: date | None) -> str:
    """The sentence for a license that has run out; with the day when it is a real date."""
    if day is None:
        return LICENSE_REASONS["expired"]
    return f"The license of this computer ran out on {day.isoformat()}."


def _revoked_code(state: dict[str, Any]) -> str:
    """The code of a record marked as no longer valid. Only a known code is taken from the
    record; a record written before the codes existed holds one of the guard's own three
    phrases, which are recognised. Anything else in the record is not passed on."""
    code = state.get("revoked_code")
    if isinstance(code, str) and code in REVOKED_CODES:
        return code
    old = state.get("revoked_reason")
    if old == "revoked by the vendor":
        return "revoked_by_vendor"
    if old == "license no longer exists":
        return "no_longer_exists"
    if isinstance(old, str) and re.fullmatch(r"expired on \d{4}-\d{2}-\d{2}", old):
        return "expired"
    return "revoked"


def _license_answer(status: str, activated: bool, code: str, reason: str = "", **more: Any) -> dict[str, Any]:
    return {"status": status, "activated": activated, "code": code,
            "reason": reason or LICENSE_REASONS[code], **more}


def license_status(cfg: dict[str, Any] | None = None) -> dict[str, Any]:
    """Local license verdict, with no network access.

    Returns {status, activated, code, reason}; status is one of
    unlicensed | active | revoked | expired | stale. ``code`` is a key of LICENSE_REASONS and
    ``reason`` its fixed sentence (for a license that ran out, with the day).
    """
    cfg = cfg or load_config()
    state = load_license_state()
    if not state:
        if license_store_hidden():
            # This user may not read the license store: the verdict stays "not activated" for
            # every check that decides something, but "hidden" tells a program not to say so.
            return _license_answer("unlicensed", False, "needs_root", hidden=True)
        return _license_answer("unlicensed", False, "not_activated")
    if state.get("revoked"):
        code = _revoked_code(state)
        if code == "expired":
            return _license_answer("revoked", False, code,
                                   _expired_sentence(_parse_day(state.get("expires"))))
        if code == "device_limit":
            return _license_answer("revoked", False, code, limit_sentence(state.get("device_limit")))
        return _license_answer("revoked", False, code)
    day = _parse_day(state.get("expires")) if state.get("expires") else None
    if day and day < datetime.now(timezone.utc).date():
        return _license_answer("expired", False, "expired", _expired_sentence(day))
    if cfg.get("license_mode") == "enforce":
        last = state.get("last_checked") or state.get("activated")
        try:
            seen = datetime.strptime(str(last), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
            age = (datetime.now(timezone.utc) - seen).days
            grace = int(cfg.get("offline_grace_days", 14))
            if age > grace:
                return _license_answer("stale", False, "offline_too_long")
        except (TypeError, ValueError):
            pass
    return _license_answer("active", True, "active")


def is_activated(cfg: dict[str, Any] | None = None) -> bool:
    return bool(license_status(cfg)["activated"])


def activation_required(cfg: dict[str, Any] | None = None) -> bool:
    """Should the activation screen hold the desktop back right now?"""
    cfg = cfg or load_config()
    if not cfg.get("require_activation", True):
        return False
    try:
        if re.search(r"(?:^|\s)spectranox-noactivate(?:\s|$)",
                     Path("/proc/cmdline").read_text(encoding="utf-8")):
            return False
    except OSError:
        pass
    return not is_activated(cfg)


def recheck_license(cfg: dict[str, Any] | None = None) -> dict[str, Any]:
    """Online re-check of the activated license (run when the network is up).

    A key that was revoked, deleted or has expired on the server is marked
    revoked locally, so the activation screen returns at the next start even
    without a network. The same happens when the website says that this computer
    was removed from the license or is over its number of computers; no answer
    from the website changes nothing. Returns {checked, status, changed}.
    """
    cfg = cfg or load_config()
    state = load_license_state()
    if not state:
        return {"checked": False, "status": "unlicensed", "changed": False}
    if state.get("revoked"):
        return {"checked": False, "status": "revoked", "changed": False}
    status = check_license(str(state.get("key_hash", "")), cfg)
    if not status["reachable"]:
        return {"checked": False, "status": license_status(cfg)["status"], "changed": False}

    state["last_checked"] = _utc_now()
    why = code = ""
    if status["revoked"]:
        why, code = "revoked by the vendor", "revoked_by_vendor"
    elif status["expired"]:
        why, code = f"expired on {status['expires']}", "expired"
    elif cfg.get("require_issued_license", True) and not status["exists"]:
        why, code = "license no longer exists", "no_longer_exists"
    if not why:
        # Only these two are the website's to say here. A blocked computer, a revoked or an ended
        # license are read from the license record, above and by the control service.
        ago = _typed_ago(state)
        place = (_check_place(str(state["key_hash"]), cfg) if ago is None else
                 ask_for_place("take", str(state["key_hash"]), cfg, typed_ago=ago))
        if place["answer"] in ("yes", "no"):
            state.pop("place_open", None)
        if place["answer"] == "no" and place["code"] in PLACE_CODES:
            code = place["code"]
            why = "computer removed from the license" if code == "device_removed" else "over the number of computers"
            state["device_limit"] = place["limit"]
            _forget_queued_activation(str(state["key_hash"]), cfg)
    if status.get("expires"):
        state["expires"] = status["expires"]
    state["role"] = "" if why else (status.get("role") or "")     # given, changed or taken away
    if why:
        state["revoked"] = True
        state["revoked_reason"] = why          # the guard's own words, for the vendor's report
        state["revoked_code"] = code           # what license_status() goes by
        state["revoked_at"] = _utc_now()
    try:
        _save_license_state(state)
    except OSError:
        pass
    if code in PLACE_CODES:                       # the website knows; the license itself was not revoked
        return {"checked": True, "status": "revoked", "changed": True, "code": code,
                "reason": _place_sentence(code, state.get("device_limit"))}
    if why:
        report_event("license_revoked", {"key_hash": state.get("key_hash"), "why": why}, cfg)
        reason = (_expired_sentence(_parse_day(status.get("expires"))) if code == "expired"
                  else LICENSE_REASONS[code])
        return {"checked": True, "status": "revoked", "changed": True, "code": code, "reason": reason}
    return {"checked": True, "status": license_status(cfg)["status"], "changed": False}


# --------------------------------------------------------------------------- #
# First-boot "unseal" marker
# --------------------------------------------------------------------------- #

def _load_state() -> dict[str, Any]:
    try:
        data = json.loads(STATE_PATH.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_state(state: dict[str, Any]) -> None:
    VAR_DIR.mkdir(parents=True, exist_ok=True)
    tmp = STATE_PATH.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, indent=2), encoding="utf-8")
    os.replace(tmp, STATE_PATH)


def mark_unseal_if_first_boot(cfg: dict[str, Any] | None = None, defer: bool = False) -> bool:
    """Emit an 'unseal' event the first time this system boots on a machine.

    It is the signal that a copy of the OS was unpacked and started somewhere.
    A live system keeps nothing between boots, so there it is sent once per
    boot; an installed system sends it once.
    """
    cfg = cfg or load_config()
    state = _load_state()
    if state.get("unsealed"):
        return False
    sent = report_event("unseal", {"live": is_live_boot(), "activated": is_activated(cfg)}, cfg, defer=defer)
    if not sent.get("spooled"):
        return False                   # not even queued: try again at the next start
    state["unsealed"] = True
    state["unsealed_at"] = _utc_now()
    try:
        _save_state(state)
    except OSError:
        pass
    return True


# --------------------------------------------------------------------------- #
# Error details: the root-only detail log and the debug switch
# --------------------------------------------------------------------------- #
# The owner's rule (2026-12-24; docs/ERROR-MESSAGES.md): no message a user can see
# holds an exception text, a file path, an address or a server reply. That detail
# goes through detail_log() into one file only root can read, and nowhere else.
# Everything for it is in this one block; nothing above depends on it.

import stat as _stat
import sys as _sys
import unicodedata as _unicodedata

_STANDARD_DETAIL_DIR = Path("/var/log/spectranox")
DETAIL_LOG_DIR = _STANDARD_DETAIL_DIR            # kept 0700; the files in it 0600; owner root
DETAIL_LOG_NAME = "detail.log"                   # the older file beside it: detail.log.1
DETAIL_LOG_MAX_BYTES = 1024 * 1024               # a full file becomes the one older file
DETAIL_MAX_CHARS = 2000                          # of one detail
DETAIL_MAX_BYTES = 2000                          # of one detail as it is stored (the file counts bytes)
# Lines a user's program handed in through the root service. They are kept apart from root's
# own lines by count: one such detail is cut to DETAIL_USER_MAX_BYTES, and all of them together
# take at most DETAIL_USER_SHARE_BYTES of detail.log. When that share is full the oldest
# handed-in lines go, never a line root made. A handed-in line never makes the file the older
# one either: only root's own lines do. So a user cannot push root's lines out of the log.
DETAIL_USER_MAX_BYTES = 600
DETAIL_USER_SHARE_BYTES = 256 * 1024
DETAIL_HAND_OFF_PAUSE_SEC = 60.0                 # after the service did not answer in time
DETAIL_HAND_OFF_OP = "detail.log"                # the root service's operation for a program without root rights
CONTROL_SOCKET_PATH = Path(os.environ.get("SPECTRANOX_CONTROL_RUN", "/run/spectranox/control")) / "control.sock"
_SERVICE_UID = 0                                 # the root service's socket belongs to root
# A copy that runs from a source tree: not from the installed folder, and beside the test helper
# plain_text_checks.py, which is never installed. Anything else is the installed program.
_GUARD_DIR = Path(__file__).resolve().parent
_SOURCE_TREE = (_GUARD_DIR != Path("/usr/local/lib/spectranox")
                and (_GUARD_DIR / "plain_text_checks.py").is_file())
_DETAIL_MEMORY: list[str] = []                   # filled only while the debug switch is on

# A field keeps a secret when one of these words is anywhere in its name: "password", but also
# "cloud_token", "SPECTRANOX_SECRET", "X-Api-Key", "passphrase", "set-cookie", "verifier".
_SECRET_NAMES = (r"token|secret|password|passwd|passphrase|api[_-]?key|private[_-]?key|credential|cookie|"
                 r"authorization|auth|verifier|grant|proof|session|psk|csrf|xsrf|app[_-]?check")
_SECRET_WORD = re.compile(r"(?i)" + _SECRET_NAMES)
# "signature" is also an everyday word of the log ("signature: the bundle of release 1.1.0 ...").
# After such a name only a value with the shape of a real signature goes: 16 or more hex digits,
# or 16 or more base64 letters in one piece that hold capitals, small letters and a digit, or
# that end in "=". A word for the kind may stand before it ("sha256=...", "ed25519:..."). Names
# made of ordinary words and numbers ("bundle-release-2026-12-24", "expected-ed25519-got-rsa",
# "updates/stable/spectranox-1", "Spectranox-Update-V2"), sentences, paths and file names stay.
_SOFT_SECRET_WORD = re.compile(r"(?i)signature")
_SIGNATURE_KIND = re.compile(r"[A-Za-z][A-Za-z0-9-]{1,11}[=:]")
_SIGNATURE_HEX = re.compile(r"[0-9A-Fa-f]{16,}")
_SIGNATURE_BASE64 = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_SIGNATURE_PADDED = re.compile(r"[A-Za-z0-9+/_-]{14,}={1,2}")
# One piece of an ordinary name: a word, a number, or a word with a number at its end.
_NAME_PIECE = re.compile(r"[A-Z]?[a-z]+[0-9]*|[A-Z]+[0-9]*|[0-9]+")


def _ordinary_name(value: str) -> bool:
    """True for a name put together from ordinary words and numbers with - _ / or . between
    them, such as "release_1_1_0_stable_amd64". What a program made at random does not look
    like that."""
    pieces = re.split(r"[-_/.]", value)
    return len(pieces) >= 2 and all(_NAME_PIECE.fullmatch(piece) for piece in pieces)


def _looks_like_a_signature(value: str) -> bool:
    kind = _SIGNATURE_KIND.match(value)
    if kind:
        value = value[kind.end():]
    if _SIGNATURE_HEX.fullmatch(value) or _SIGNATURE_PADDED.fullmatch(value):
        return True
    return bool(_SIGNATURE_BASE64.fullmatch(value) and re.search(r"[0-9]", value)
                and re.search(r"[a-z]", value) and re.search(r"[A-Z]", value)
                and not _ordinary_name(value))


# ---- "Authorization: <the kind> <what proves who asks>" -------------------------------------
# The word for the kind can be any word (Bearer, Token, Bot, GenieKey, a vendor's own), so no
# list of kinds is kept. What follows the name is read like this:
#   * the kind and a list of fields with commas between them (Digest, Signature): all of it goes
#     when a field is quoted or holds something that looks like a credential;
#   * the kind and one more word that looks like a credential: both go;
#   * one word that looks like a credential: that word goes;
#   * the kind and one more word and then the end, or one word and then the end: they go,
#     whatever they look like (a header on its own holds nothing else).
# Anything else is an ordinary sentence ("authorization: key not found in /etc/x") and stays,
# and so does the rest of the line after what was taken out ("status=401 path=... took=3s").
_AUTH_HEADER = re.compile(r"(?i)(?<![A-Za-z0-9_])(?:proxy-)?authorization[\"']?\s*[:=]\s*[\"']?")
_AUTH_NAME = re.compile(r"(?i)(?:^|[^A-Za-z0-9_])authorization$")
_AUTH_WORD = re.compile(r"[^\s,;\"'}]+")
_AUTH_KIND = re.compile(r"[A-Za-z][A-Za-z0-9_.-]*")
# One field of a list: name=value or name="value". A value without quotes may go on with
# ";word" (SignedHeaders=host;range).
_AUTH_BARE = r"[^\s,;\"'}]*(?:;[^\s,;\"'}=]+(?=[\s,;]|$))*"
_AUTH_FIELD = r"[\w-]+=(?:\"[^\"]*\"|" + _AUTH_BARE + r")"
_AUTH_FIELDS = re.compile(_AUTH_FIELD + r"(?:\s*[,;]\s*" + _AUTH_FIELD + r")+")
_AUTH_ONE_FIELD = re.compile(r"[\w-]+=(?:(?P<quoted>\"[^\"]*\")|(?P<value>" + _AUTH_BARE + r"))")
_AUTH_ENDS = re.compile(r"\s*(?:[\"'}]|$)")
_AUTH_GAP = re.compile(r" +")
# A word made like a name in a program ("PermissionError", "HTTPError", "GenieKey").
_CAMEL_WORD = re.compile(r"(?:[A-Z]+[a-z]+)+[A-Z]*")


def _looks_like_a_credential(word: str) -> bool:
    """A word that may be a key, a token or a password, as far as its shape tells: it has a
    digit, capitals and small letters mixed without being a program's name, "=" at its end, or
    20 or more characters that are not ordinary words. For "name=value" the value is looked at.
    A path and an address are not one (a password inside an address is taken out before)."""
    word = word.strip("([{<").rstrip(":.)]}>")
    field = re.match(r"[\w-]+=(.*)", word)
    if field:
        word = field.group(1).strip("\"'")
    if len(word) < 6 or "://" in word:
        return False
    digit, small, capital = (bool(re.search(kind, word)) for kind in ("[0-9]", "[a-z]", "[A-Z]"))
    if word.endswith("="):
        return True
    if word.startswith(("/", "./", "../", "~/")):
        return digit and small and capital
    if digit:
        return True
    if small and capital:
        return not ((_CAMEL_WORD.fullmatch(word) or _ordinary_name(word)) and len(word) < 28)
    return len(word) >= 20 and not _ordinary_name(word)


def _hide_sign_in_headers(text: str) -> str:
    """Take out what follows "Authorization:" and "Proxy-Authorization:", whatever the word for
    the kind is. "Bearer [hidden]" and "Basic [hidden]" from the rule before keep their shape."""
    pieces, done, pos = [], 0, 0
    while True:
        found = _AUTH_HEADER.search(text, pos)
        if not found:
            break
        pos = start = found.end()
        if _TAKEN_OUT.match(text, start):
            continue
        first = _AUTH_WORD.match(text, start)
        fields = _AUTH_FIELDS.match(text, start)
        end = 0
        if not first:
            continue
        gap = _AUTH_GAP.match(text, first.end())
        if not fields and gap:
            fields = _AUTH_FIELDS.match(text, gap.end())
        second = None
        if gap and not _TAKEN_OUT.match(text, gap.end()):
            second = _AUTH_WORD.match(text, gap.end())
        if fields and any(one.group("quoted") or _looks_like_a_credential(one.group("value"))
                          for one in _AUTH_ONE_FIELD.finditer(fields.group(0))):
            end = fields.end()                                    # the kind and its list of fields
        elif second and _looks_like_a_credential(second.group(0)):
            end = second.end()                                    # the kind and the credential
        elif _looks_like_a_credential(first.group(0)):
            end = first.end()                                     # one value with no kind before it
        elif second and _AUTH_KIND.fullmatch(first.group(0)) and _AUTH_ENDS.match(text, second.end()):
            end = second.end()                                    # a header on its own: kind and value
        elif _AUTH_ENDS.match(text, first.end()):
            end = first.end()                                     # a header on its own: one value
        if end:
            pieces += [text[done:start], "[hidden]"]
            done = pos = end
    pieces.append(text[done:])
    return "".join(pieces)


def _key_by_its_beginning(found: "re.Match[str]") -> str:
    """"glpat-" and what follows: a key, unless it is three or more small-letter words or
    numbers with dashes between them."""
    text = found.group(0)
    pieces = text[len("glpat-"):].split("-")
    if len(pieces) >= 3 and all(re.fullmatch(r"[a-z]+|[0-9]+", piece) for piece in pieces):
        return text
    return "[key]"
# A quoted text (to the end of the line when the closing quote is missing), or one word.
_SECRET_VALUE = re.compile(r"\"[^\"]*\"|'[^']*'|[\"'][^\"']*$|[^\s&;,'\"}\]]+")
# Where a named value starts:  "name": ...  'name' = ...   |   name=... name: ...   |   --name ...
# The name is read whole and then looked at, so that a long text costs no more than its length.
# An earlier rule was here already ("Authorization: Bearer [hidden]" stays as it is).
_TAKEN_OUT = re.compile(r"(?i)[\"']?(?:(?:bearer|basic) )?\[(?:hidden|key|license key|private key)\]")
_NAMED_VALUES = (
    re.compile(r"(?P<q>[\"'])(?P<name>[\w.-]+)(?P=q)\s*(?P<sep>[:=])\s*"),
    re.compile(r"(?<![\w.-])(?P<name>[\w.-]+)\s*(?P<sep>[:=])\s*"),
    re.compile(r"(?<![\w-])--?(?P<name>[A-Za-z][\w.-]*)(?P<sep>\s+)"),
)
_KEY_GAP = r"[-_ \u2010-\u2015\u2212]{1,2}"                     # between the five groups of a typed key


def _key_typed_loosely(found: "re.Match[str]") -> str:
    """Five groups of five that may be a license key typed with spaces, long dashes or
    underscores, or 25 characters with nothing between them. With dashes or underscores it is
    always taken out. With spaces or nothing between, only when it has a digit or is all upper
    case: five short words of a sentence stay."""
    text = found.group(0)
    core = re.sub(r"[^A-Za-z0-9]", "", text)
    if " " not in text and len(core) != len(text):
        return "[license key]"
    if any(c.isdigit() for c in core) or core.isupper():
        return "[license key]"
    return text


_DETAIL_SCRUBS = (
    # A private key between its BEGIN and END lines (to the end when it is cut off): PEM, the
    # "PGP PRIVATE KEY BLOCK", and the form with four dashes and spaces.
    (re.compile(r"-{4,5} ?BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)? ?-{4,5}.*?"
                r"(?:-{4,5} ?END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)? ?-{4,5}|$)"), "[private key]"),
    # A license key: with dashes it is found anywhere, also glued to a word.
    (re.compile(r"[A-Za-z0-9]{5}(?:-[A-Za-z0-9]{5}){4}"), "[license key]"),
    (re.compile(r"(?<![A-Za-z0-9])[A-Za-z0-9]{5}(?:" + _KEY_GAP + r"[A-Za-z0-9]{5}){4}(?![A-Za-z0-9])"),
     _key_typed_loosely),
    (re.compile(r"(?<![A-Za-z0-9_-])[A-Za-z0-9]{25}(?![A-Za-z0-9_-])"), _key_typed_loosely),
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{6,}"), r"\1 [hidden]"),
    # Keys known by their shape.
    (re.compile(r"\b(?:sk|pk|rk|spx1)[-_.][A-Za-z0-9_.\-]{6,}"), "[key]"),
    (re.compile(r"\b(?:AIza[0-9A-Za-z_-]{30,}|A[KS]IA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|"
                r"github_pat_[A-Za-z0-9_]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|"
                r"hf_[A-Za-z0-9]{30,}|gsk_[A-Za-z0-9]{20,}|npm_[A-Za-z0-9]{30,}|"
                r"pypi-AgE[A-Za-z0-9_-]{16,}|ya29\.[A-Za-z0-9_.-]{20,}|"
                r"eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}(?:\.[A-Za-z0-9_-]*)?)"), "[key]"),
    # These two need more than their beginning: a PyPI key always goes on with "AgE" (above), and
    # a GitLab key is 20 or more characters that are not ordinary words with dashes between them
    # ("glpat-is-not-a-token-but-a-word" and "pypi-server-configuration-2026-main" stay).
    (re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}(?:\.[A-Za-z0-9_-]+)*"), _key_by_its_beginning),
    # user:password@ in an address, also with no user name (://:password@).
    (re.compile(r"(://)[^/\s@:]*:[^/\s@]*@"), r"\1[hidden]@"),
    # ("Authorization: <any kind> ..." is done by _hide_sign_in_headers, after these rules.)
    # The one-time code of a first set-up: "Setup token for the /setup page: 9f2c4b1e77aa". The
    # code is 6 or more letters and digits with a digit among them, after a ":" or "=" at most 80
    # characters on. A ":" inside an address or a time before the code is passed over: what
    # follows it is not a code (too short, or it goes on with "/", ":" or "@").
    (re.compile(r"(?i)(\bsetup[ _-](?:token|code)\b.{0,80}?[:=]\s*[\"']?)"
                r"(?=[A-Za-z0-9._~+-]*\d)(?=[A-Za-z0-9._~+-]{6})[A-Za-z0-9_~+-]+(?:\.[A-Za-z0-9_~+-]+)*"
                r"(?=$|[\s\"',;)\]}]|\.(?:\s|$))"), r"\1[hidden]"),
    (re.compile(r"(?i)(\bsetup[ _-](?:token|code)(?: is)?\s+[\"']?)(?=[A-Za-z0-9_-]*\d)[A-Za-z0-9_-]{6,}"),
     r"\1[hidden]"),
    (re.compile(r"(\b[A-Za-z][A-Za-z0-9+.-]*://[^\s?#'\"<>]*)[?#][^\s'\"<>]*?(?=[:;,.)\]]*(?:[\s'\"<>]|$))"),
     r"\1?[hidden]"),                                                         # what follows the ? of an address
    # "Cookie: a=b; c=d" and "Set-Cookie: ...": every pair of it.
    (re.compile(r"(?i)((?<![\w-])(?:set-)?cookie[\"']?\s*[:=]\s*[\"']?)(?:[^\s;,\"']+(?:;\s*)?)+"), r"\1[hidden]"),
    # password 'a value'   (the forms with a name and : or = are done by _hide_named_values)
    (re.compile(r"(?i)(\b(?:" + _SECRET_NAMES + r")\s+)(?:\"[^\"]*\"|'[^']*')"), r"\1[hidden]"),
    # A one-time code: 6 to 8 digits after the word, or capitals and digits in a "code" field
    # (the codes of answers are lower-case words and stay).
    (re.compile(r"(?i)(\b(?:code|otp|pin)[\"']?\s*[:=]?\s*[\"']?)\d{6,8}(?!\d)"), r"\1[hidden]"),
    (re.compile(r"([\"']code[\"']\s*:\s*[\"'])(?=[A-Z0-9]*[0-9])[A-Z0-9]{6,12}(?=[\"'])"), r"\1[hidden]"),
    (re.compile(r"\b([0-9A-Fa-f]{12})[0-9A-Fa-f]{20,}\b"), r"\1...[hidden]"),      # a hash keeps its beginning
    (re.compile(r"(?<![A-Za-z0-9_-])(?=[A-Za-z0-9_-]*[0-9])(?=[A-Za-z0-9_-]*[a-z])(?=[A-Za-z0-9_-]*[A-Z])"
                r"[A-Za-z0-9_-]{40,}={0,2}"), "[hidden]"),
)


def _hide_named_values(text: str) -> str:
    """Take out the value of every field whose name holds a secret word:  "cloud_token": "..."
    password: ...   SPECTRANOX_SECRET=...   X-Api-Key: ...   --password ...   and key=, sig=."""
    for opener in _NAMED_VALUES:
        pieces, done, pos = [], 0, 0
        while True:
            found = opener.search(text, pos)
            if not found:
                break
            pos = found.end()
            name = found.group("name")
            if found.group("sep") in (":", "=") and _AUTH_NAME.search(name):
                continue               # done by _hide_sign_in_headers, which reads the kind as well
            soft = False
            if not (_SECRET_WORD.search(name) or (found.group("sep") == "=" and name.lower() in ("key", "sig"))):
                if not _SOFT_SECRET_WORD.search(name):
                    continue
                soft = True
            value = _SECRET_VALUE.match(text, pos)
            if not value or _TAKEN_OUT.match(text, pos):
                continue
            raw, end = value.group(0), value.end()
            if raw.endswith(("[hidden", "[key")) and text[end:end + 1] == "]":
                end += 1               # a rule above shortened this value already: its "]" belongs to it
            elif soft and not _looks_like_a_signature(raw.strip("\"'")):
                continue               # an ordinary word after "signature:" stays
            quote = raw[0] if len(raw) > 1 and raw[0] in "\"'" and raw[-1] == raw[0] else ""
            pieces += [text[done:pos], quote + "[hidden]" + quote]
            done = pos = end
        pieces.append(text[done:])
        text = "".join(pieces)
    return text


# A command line of the network tool: the word after "password" is the password, also unquoted.
_NMCLI_PASSWORD = re.compile(r"(?i)(\b(?:password|psk|wep-key\d?)\s+)(?!\[hidden\])\S+")


def _is_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


def debug_details(stream: Any = None) -> bool:
    """The debug switch, and the only test for "may a detail be printed here?".

    True only when this process runs as root, SPECTRANOX_DEBUG=1 is set and *stream*
    (default: stderr) is a terminal. A service has no terminal, so it can never put a
    detail into the system journal, which the desktop user may read."""
    try:
        stream = _sys.stderr if stream is None else stream
        return bool(_is_root() and os.environ.get("SPECTRANOX_DEBUG") == "1" and stream.isatty())
    except Exception:
        return False


_UNSEEN_KINDS = ("Cf", "Cs", "Co", "Cn")           # format, half of a pair, private use, not assigned
# Not format characters by their kind, but drawn as nothing all the same: the combining grapheme
# joiner, the Hangul and Khmer fillers, the Mongolian selectors, the blank Braille pattern and the
# variation selectors.
_UNSEEN = frozenset(map(chr, (0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x180B, 0x180C, 0x180D, 0x180E, 0x180F,
                              0x2800, 0x3164, 0xFFA0, *range(0xFE00, 0xFE10), *range(0xE0100, 0xE01F0))))


def scrub_detail(text: Any, limit: int = DETAIL_MAX_CHARS) -> str:
    """*text* as one line, with license keys, API keys, tokens and passwords taken out.

    Paths, addresses and exception texts stay: they are what the detail log is for."""
    try:
        limit = max(0, int(limit))
        out = text.decode("utf-8", "replace") if isinstance(text, (bytes, bytearray)) else str(text)
        out = re.sub(r"[\x00-\x1f\x7f-\x9f]", " ", out[:limit * 4])
        # Characters that are not seen but change how a line is read (text direction, zero
        # width, the byte-order mark) are taken out; they could also hide a key from the rules.
        # So are the ones no screen shows the same way: private-use and unassigned characters,
        # halves of a character pair, and letters and marks that are drawn as nothing.
        out = " ".join("".join(c for c in out if _unicodedata.category(c) not in _UNSEEN_KINDS
                               and c not in _UNSEEN).split())
        for rx, repl in _DETAIL_SCRUBS:
            out = rx.sub(repl, out)
        out = _hide_named_values(_hide_sign_in_headers(out))
        if "nmcli" in out.lower():
            out = _NMCLI_PASSWORD.sub(r"\1[hidden]", out)
        return out[:limit]
    except Exception:
        return "[unreadable]"


def _detail_folder() -> Path | None:
    """Where the log is kept. The installed program always uses DETAIL_LOG_DIR, whatever the
    environment says. A copy run from a source tree (the tests, and the programs they start)
    writes only where it is sent, by SPECTRANOX_DETAIL_LOG_DIR or by a DETAIL_LOG_DIR a test
    set: it never touches the real log of the machine it runs on (None: the line is dropped)."""
    if _SOURCE_TREE:
        other = os.environ.get("SPECTRANOX_DETAIL_LOG_DIR")
        if other:
            return Path(other)
        if Path(DETAIL_LOG_DIR) == _STANDARD_DETAIL_DIR:
            return None
    return Path(DETAIL_LOG_DIR)


def _detail_lock(fd: int) -> bool:
    """An exclusive lock on the open log; waited for a fifth of a second at most."""
    try:
        import fcntl
    except ImportError:
        return False
    for _ in range(20):
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except OSError:
            time.sleep(0.01)
    return False


def _cut_bytes(text: str, limit: int) -> str:
    """*text* shortened to at most *limit* bytes of UTF-8 (never splits a character)."""
    data = text.encode("utf-8", "replace")
    return text if len(data) <= limit else data[:max(0, limit)].decode("utf-8", "ignore")


# A line a user's program handed in: its fourth word is "[from ...]". A line root made never
# starts its text like that (detail_log sees to it), so the two cannot be mistaken.
_HANDED_IN_LINE = re.compile(rb"\S+ \S+ \S+ \[from ")


def _detail_is_the_log(dfd: int, st: os.stat_result) -> bool:
    """Is the open file still the one the log's name stands for? (Another program may have
    made it the older file, or put a tidied copy in its place, while this one waited.)"""
    try:
        now = os.stat(DETAIL_LOG_NAME, dir_fd=dfd, follow_symlinks=False)
    except OSError:
        return False
    return (now.st_ino, now.st_dev) == (st.st_ino, st.st_dev)


def _detail_add_handed_in(dfd: int, fd: int, st: os.stat_result, data: bytes, locked: bool) -> bool:
    """Append one handed-in line, inside the share such lines have. When the share is full, the
    oldest handed-in lines are dropped to make room (the log is written anew without them);
    root's own lines all stay, and the file never becomes the older one for a handed-in line."""
    share = int(DETAIL_USER_SHARE_BYTES)
    if len(data) > share:
        return False
    if st.st_size + len(data) <= share:            # the whole file is smaller than the share
        os.write(fd, data)
        return True
    if not locked:
        return False                               # nobody may tidy a log another program writes
    rfd = os.open(DETAIL_LOG_NAME, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=dfd)
    try:
        if (os.fstat(rfd).st_ino, os.fstat(rfd).st_dev) != (st.st_ino, st.st_dev):
            return False
        chunks, left = [], st.st_size
        while left > 0:
            chunk = os.read(rfd, min(left, 1024 * 1024))
            if not chunk:
                break
            chunks.append(chunk)
            left -= len(chunk)
    finally:
        os.close(rfd)
    lines = b"".join(chunks).splitlines(keepends=True)
    handed = [i for i, one in enumerate(lines) if _HANDED_IN_LINE.match(one)]
    used = sum(len(lines[i]) for i in handed)
    if used + len(data) <= share:
        os.write(fd, data)
        return True
    drop: set[int] = set()
    for i in handed:                               # the oldest first, down to half the share
        if used + len(data) <= share // 2:
            break
        drop.add(i)
        used -= len(lines[i])
    tidy = b"".join(one for i, one in enumerate(lines) if i not in drop) + data
    tmp = DETAIL_LOG_NAME + ".tmp"
    try:
        os.unlink(tmp, dir_fd=dfd)                 # left by a run that was cut short
    except OSError:
        pass
    tfd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dfd)
    try:
        view = memoryview(tidy)
        while view:
            view = view[os.write(tfd, view):]
        os.fsync(tfd)
    except OSError:
        os.close(tfd)
        os.unlink(tmp, dir_fd=dfd)
        raise
    os.close(tfd)
    os.replace(tmp, DETAIL_LOG_NAME, src_dir_fd=dfd, dst_dir_fd=dfd)
    return True


def _detail_write(line: str, handed_in: bool = False) -> bool:
    """Append one line to the log. The folder and the file are opened without following a
    link and must belong to this user; their rights are kept at 0700 and 0600. Only the log's
    own folder is ever narrowed: a folder that was there already and is not DETAIL_LOG_DIR's
    standard place is left as it is, and nothing is written into it unless it is 0700.
    *handed_in*: the line comes from a user's program (see DETAIL_USER_SHARE_BYTES)."""
    data = line.encode("utf-8", "replace") + b"\n"
    folder = _detail_folder()
    if folder is None:
        return False
    was_there = os.path.lexists(folder)
    os.makedirs(folder, mode=0o700, exist_ok=True)
    dfd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        st = os.fstat(dfd)
        if st.st_uid != os.geteuid():
            return False
        if _stat.S_IMODE(st.st_mode) != 0o700:
            if was_there and folder != _STANDARD_DETAIL_DIR:
                return False
            os.fchmod(dfd, 0o700)
        for _ in range(4):
            # O_NONBLOCK: something that is not a file under the log's name (a pipe nobody
            # reads) must not make the program wait for ever. It is refused just below.
            fd = os.open(DETAIL_LOG_NAME, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC
                         | os.O_NONBLOCK, 0o600, dir_fd=dfd)
            try:
                st = os.fstat(fd)
                if not _stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid():
                    return False
                if _stat.S_IMODE(st.st_mode) != 0o600:
                    os.fchmod(fd, 0o600)
                locked = _detail_lock(fd)
                if not _detail_is_the_log(dfd, st):
                    continue                       # replaced while this program waited: open the new one
                st = os.fstat(fd)
                if handed_in:
                    return _detail_add_handed_in(dfd, fd, st, data, locked)
                if locked and st.st_size and st.st_size + len(data) > DETAIL_LOG_MAX_BYTES:
                    # Full: it becomes the one older file, and the line goes into a new one.
                    try:
                        os.replace(DETAIL_LOG_NAME, DETAIL_LOG_NAME + ".1", src_dir_fd=dfd, dst_dir_fd=dfd)
                        continue
                    except OSError:
                        # The older file cannot be replaced (something else has its name). The
                        # log must not stop for good: it starts again from empty.
                        os.ftruncate(fd, 0)
                os.write(fd, data)
                return True
            finally:
                os.close(fd)
        return False
    finally:
        os.close(dfd)


_HAND_OFF_PAUSED_UNTIL = 0.0


def _detail_hand_off(part: str, code: str, text: str) -> bool:
    """Give one line to the root service. False (the line is dropped) when the service is not
    running, its socket is not root's, or it does not take the line."""
    global _HAND_OFF_PAUSED_UNTIL
    if time.monotonic() < _HAND_OFF_PAUSED_UNTIL:
        return False                   # the service did not answer a moment ago: no second wait
    path = str(CONTROL_SOCKET_PATH)
    st = os.stat(path)
    if not _stat.S_ISSOCK(st.st_mode) or st.st_uid != _SERVICE_UID:
        return False
    request = json.dumps({"op": DETAIL_HAND_OFF_OP, "args": {"part": part, "code": code, "detail": text}})
    reply = b""
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(1.0)
            conn.connect(path)
            conn.sendall(request.encode("utf-8") + b"\n")
            while b"\n" not in reply and len(reply) < 4096:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                reply += chunk
    except TimeoutError:
        # A service that is stuck: a window that logs several details must not freeze for a
        # second at each of them. The lines of the next minute are dropped without asking.
        _HAND_OFF_PAUSED_UNTIL = time.monotonic() + DETAIL_HAND_OFF_PAUSE_SEC
        return False
    answer = json.loads(reply.split(b"\n", 1)[0].decode("utf-8"))
    return isinstance(answer, dict) and answer.get("ok") is True


def detail_log(part: Any, code: Any, detail: Any = "", origin: Any = "") -> bool:
    """Keep the detail of a fault for root, and for nobody else. Never raises, never prints.

    One line is kept: the time (UTC), *part* (which program: "update", "settings" ...), *code*
    (the short code of the answer the user got) and *detail* (exception type and text, path,
    address, HTTP status, the beginning of a reply), with keys and tokens taken out.

    As root the line is appended to DETAIL_LOG_DIR/detail.log (folder 0700, file 0600; a file
    of DETAIL_LOG_MAX_BYTES becomes the one older file). Without root rights nothing is
    written: the line is handed to the root service (its operation DETAIL_HAND_OFF_OP) and
    dropped when the service is not there or does not take it. *origin* is for that service
    alone: who handed the line over (it is written into the line, and such a line is never
    handed on). Handed-in lines are short and share a bounded part of the file among
    themselves (DETAIL_USER_SHARE_BYTES): they can never push a line root made out of the log.
    Returns True when the line was stored, or taken by the service."""
    try:
        def word(value: Any, default: str) -> str:
            return re.sub(r"[^A-Za-z0-9_.:-]", "_", str(value))[:40] or default

        part, code, text = word(part, "unknown"), word(code, "fault"), scrub_detail(detail)
        if not _is_root():
            if origin:
                return False
            return _detail_hand_off(part, code, _cut_bytes(text, DETAIL_USER_MAX_BYTES))
        # The file counts bytes: a detail is cut by bytes, a handed-in one much shorter.
        text = _cut_bytes(text, DETAIL_USER_MAX_BYTES if origin else DETAIL_MAX_BYTES)
        if not origin and text.startswith("[from "):
            text = "- " + text         # only a handed-in line has "[from ...]" as its fourth word
        sender = f"[from {word(origin, 'unknown')}] " if origin else ""
        line = f"{_utc_now()} {part} {code} {sender}{text}".rstrip()
        if debug_details():
            _DETAIL_MEMORY.append(line)
            del _DETAIL_MEMORY[:-50]
        return _detail_write(line, handed_in=bool(origin))
    except Exception:
        return False


def show_details(stream: Any = None) -> int:
    """For a command typed in a terminal: print the details this process logged, and forget
    them. Prints only while debug_details(stream) is true. Returns the number of lines."""
    lines = list(_DETAIL_MEMORY)
    del _DETAIL_MEMORY[:]
    try:
        stream = _sys.stderr if stream is None else stream
        if not lines or not debug_details(stream):
            return 0
        for line in lines:
            print("detail: " + line, file=stream)
        stream.flush()
        return len(lines)
    except Exception:
        return 0


if __name__ == "__main__":
    # For shell scripts:  printf '%s' "$detail" | python3 spectranox_guard.py detail-log PART CODE
    # The detail comes on standard input, never as an argument (other users can see arguments).
    if len(_sys.argv) == 4 and _sys.argv[1] == "detail-log":
        try:
            detail_log(_sys.argv[2], _sys.argv[3], _sys.stdin.buffer.read(DETAIL_MAX_CHARS * 4))
        except Exception:
            pass
