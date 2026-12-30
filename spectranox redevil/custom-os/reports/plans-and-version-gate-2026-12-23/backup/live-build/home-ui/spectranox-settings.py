#!/usr/bin/env python3
"""Spectranox Settings: the window where the user decides how Spectranox AI works.

Seven pages: AI (on this device or online, model size, engine, online provider),
License, Updates, Notices, Permitted targets, Privacy and feedback, About.

The program has three layers:
1. Backends. LiveBackend talks to the control daemon (spectranox_control.call);
   when the daemon cannot be reached it reads the world-readable state and
   settings files directly and reports itself read-only. DemoBackend is a
   deterministic stand-in (scenarios for pictures and tests: no socket, no
   files, no network).
2. Pure view functions that turn backend data into what a page shows (texts,
   states, actions). They need no display and are unit tested.
3. The GTK 3 layer, which only renders view models. gi is imported inside
   main(), so the module loads without a display.

Every daemon call and every slow call runs in a worker thread and returns to
the GTK thread through GLib.idle_add.
"""
import argparse
import copy
import importlib.util
import json
import math
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone

APP_ID = "in.spectranox.Settings"
APP_VERSION = "1.0.0"
PRGNAME = "spectranox-settings"
HERE = os.path.dirname(os.path.abspath(__file__))
MODULE_DIRS = (HERE, "/usr/local/lib/spectranox", os.path.join(HERE, "..", "..", "llm"))
ASSET_DIRS = ("/usr/local/share/spectranox-activation", os.path.join(HERE, "activation"))

# The `protocol` command's state is read from these flag files (existence only; the
# records themselves are root-only). Module-level + env-overridable so the armed /
# locked / carried states can be rendered for a screenshot and tested without really
# being in them. /var/lib/spectranox/doomsday is 0700, so the "carried" flag is only
# visible to root; it degrades to not-showing for the desktop user, which is fine.
PROTO_ARMED = os.environ.get("SPECTRANOX_PROTO_ARMED", "/etc/spectranox/doomsday.armed")
PROTO_LOCKED = os.environ.get("SPECTRANOX_PROTO_LOCKED", "/run/spectranox/doomsday.locked")
PROTO_CARRIED = os.environ.get("SPECTRANOX_PROTO_CARRIED", "/var/lib/spectranox/doomsday/lockdown.json")


def _protocol_state():
    """One of "armed", "locked", "carried", "normal". SPECTRANOX_PROTO_STATE forces a
    value (for demo screenshots and tests); otherwise the flag files decide."""
    forced = os.environ.get("SPECTRANOX_PROTO_STATE", "").strip().lower()
    if forced in ("armed", "locked", "carried", "normal"):
        return forced
    if os.path.exists(PROTO_ARMED):
        return "armed"
    if os.path.exists(PROTO_LOCKED):
        return "locked"
    if os.path.exists(PROTO_CARRIED):
        return "carried"
    return "normal"

PAGES = (("ai", "AI", "ai"), ("license", "License", "key"), ("updates", "Updates", "updates"),
         ("notices", "Notices", "bell"), ("targets", "Permitted targets", "target"),
         ("privacy", "Privacy and feedback", "shield"),
         ("protocols", "Emergency protocols", "warning"), ("about", "About", "info"))
PAGE_IDS = tuple(p[0] for p in PAGES)
PAGE_GROUP = {"ai": 0, "license": 1, "updates": 1, "notices": 1, "targets": 2, "privacy": 2,
              "protocols": 3, "about": 4}
SCENARIOS = ("student", "security", "enterprise", "unlicensed", "suspended", "downloading", "nodaemon")
DAEMON_DOWN_TEXT = ("The Spectranox settings service is not running: showing the last known state, "
                    "changes are disabled")

# Colours of the license screen (the house style of this window).
PAGE_BG = "#00020e"
SIDEBAR_BG = "#020716"          # a shade lighter than the page, so the sidebar reads as a pane of its own
SIDEBAR_LINE = "#11264f"
CARD_BG = "#010818"
LINE = "#1b3a7a"
PRIMARY = "#013cfd"
PRIMARY_HOVER = "#144fff"
PRIMARY_PRESSED = "#002edb"
CYAN = "#19f1f2"
TEXT = "#ffffff"
SOFT = "#9eb3c7"
ERROR = "#ff7385"
GOOD = "#4deb9e"
WARN = "#ffc857"
ROW_HOVER = "rgba(60,110,255,0.16)"
ROW_SELECTED = "rgba(29,94,255,0.42)"
HAIR = "rgba(27,58,122,0.6)"
CHIP_BLUE = "rgba(1,60,253,0.25)"

BAD_STATUSES = ("revoked", "expired", "stale", "suspended")
ACTIVE_STAGES = ("queued", "downloading", "verifying", "installing")
STAGE_TEXT = {"queued": "Waiting to start", "downloading": "Downloading", "verifying": "Verifying",
              "installing": "Installing"}
PROVIDER_ORDER = ("spectranox", "openai", "anthropic", "custom")
KEY_PROVIDERS = ("openai", "anthropic", "custom")
LICENSE_KEY_RE = re.compile(r"[A-Z0-9]{5}(?:-[A-Z0-9]{5}){4}")

# Baked defaults (equal to spectranox_control.DEFAULTS); used by the demo and as a fallback.
TIERS = (
    {"id": "1.5b", "label": "1.5B", "params_b": 1.5, "file_mb": 1100, "vram_mb": 2900, "ram_mb": 2800},
    {"id": "2b", "label": "2B", "params_b": 2, "file_mb": 1650, "vram_mb": 4000, "ram_mb": 3600},
    {"id": "4b", "label": "4B", "params_b": 4, "file_mb": 2500, "vram_mb": 5100, "ram_mb": 4500},
    {"id": "8b", "label": "8B", "params_b": 8, "file_mb": 5000, "vram_mb": 7500, "ram_mb": 6800},
    {"id": "16b", "label": "16B", "params_b": 16, "file_mb": 9900, "vram_mb": 13000, "ram_mb": 12200},
    {"id": "24b", "label": "24B", "params_b": 24, "file_mb": 14400, "vram_mb": 16500, "ram_mb": 15900},
    {"id": "48b", "label": "48B", "params_b": 48, "file_mb": 29000, "vram_mb": 32500, "ram_mb": 30800},
    {"id": "72b", "label": "72B", "params_b": 72, "file_mb": 47400, "vram_mb": 49400, "ram_mb": 48000},
    {"id": "92b", "label": "92B", "params_b": 92, "file_mb": 56000, "vram_mb": 58000, "ram_mb": 56300},
)
EDITION_FEATURES = {"ai.offline": True, "ai.local_server": True, "ai.byo": True, "ai.cloud": True,
                    "ai.cap_custom_local": True, "ctf": True, "updates": True, "models.download": True}
EDITIONS = {
    "student": {"label": "Free Edition", "rank": 1, "max_tier": "4b", "max_devices": 1},
    "security": {"label": "Security Edition", "rank": 2, "max_tier": "24b", "max_devices": 2},
    "enterprise": {"label": "Ultimate Security Edition", "rank": 3, "max_tier": "92b", "max_devices": 5},
}
PROVIDER_PRESETS = {
    "spectranox": {"label": "Spectranox Cloud", "api": "openai"},
    "openai": {"label": "OpenAI", "api": "openai", "base_url": "https://api.openai.com/v1", "default_model": ""},
    "anthropic": {"label": "Claude (Anthropic)", "api": "anthropic", "base_url": "https://api.anthropic.com",
                  "default_model": "claude-opus-5-5", "api_version": "2026-10-21"},
    "custom": {"label": "Custom server", "api": "openai", "base_url": "", "default_model": ""},
}
DEFAULT_SETTINGS = {
    "schema": 1, "configured": False, "mode": "offline",
    "offline": {"source": "auto", "tier": "auto", "model": "",
                "server": {"kind": "ollama", "base_url": "", "model": ""}, "num_ctx": 0, "keep_alive": ""},
    "online": {"provider": "spectranox", "fallback_offline": True},
    "providers": {"spectranox": {"model": "auto"}, "openai": {"base_url": "", "model": ""},
                  "anthropic": {"base_url": "", "model": "", "effort": ""},
                  "custom": {"kind": "openai", "base_url": "", "model": "", "label": "", "allow_insecure": False}},
    "diagnostics": "default", "models_dir": "", "updated": None,
}
DIAG_LEVELS = (
    ("off", "Off", "Nothing is sent on its own. Feedback that you send yourself is still delivered."),
    ("errors", "Error reports",
     "When a Spectranox program fails: the program name, the kind of error, a short cleaned-up message, "
     "where in the code it happened, the edition, the AI mode and model size, and the Python version."),
    ("full", "Error reports and usage summary",
     "Error reports, plus a summary of this device now and then: the versions, the edition, a hardware "
     "summary and the AI settings in use (mode, model size and provider name)."),
)
NEVER_SENT = ("Never sent: your prompts, the targets you scan, file contents, user and host names, "
              "or your license key.")
FEEDBACK_CATEGORIES = (("general", "General"), ("bug", "Something is broken"), ("idea", "An idea"),
                       ("model", "AI model answers"), ("license", "License or credits"))


# =============================================================================
# Module loading (the runtime modules live beside this file once installed)
# =============================================================================

_MODULE_LOCK = threading.Lock()


def load_module(name):
    """A Spectranox runtime module loaded by file path once per process, or None."""
    with _MODULE_LOCK:
        if name in sys.modules:
            return sys.modules[name]
        for base in MODULE_DIRS:
            path = os.path.join(base, name + ".py")
            if not os.path.isfile(path):
                continue
            try:
                spec = importlib.util.spec_from_file_location(name, path)
                mod = importlib.util.module_from_spec(spec)
                sys.modules[name] = mod
                spec.loader.exec_module(mod)
                return mod
            except Exception:
                sys.modules.pop(name, None)
                return None
        return None


def asset(name):
    for folder in ASSET_DIRS:
        path = os.path.join(folder, name)
        if os.path.isfile(path):
            return path
    return None


# =============================================================================
# Formatting (pure)
# =============================================================================

def parse_time(value):
    """Seconds since the epoch for an ISO time, a plain date or a number; None otherwise."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
        text += "T00:00:00+00:00"
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def iso_time(ts):
    return datetime.fromtimestamp(float(ts), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def plural(n, word):
    n = int(n)
    return f"{n} {word}" + ("" if n == 1 else "s")


def fmt_date(value):
    ts = parse_time(value)
    if ts is None:
        return ""
    dt = datetime.fromtimestamp(ts, timezone.utc)
    return f"{dt.day} {dt.strftime('%b')} {dt.year}"


def _span(seconds):
    seconds = abs(seconds)
    if seconds < 3600:
        return plural(max(1, int(seconds // 60)), "minute")
    if seconds < 86400:
        return plural(int(seconds // 3600), "hour")
    return plural(int(seconds // 86400), "day")


def relative_time(value, now=None):
    """'just now', '5 minutes ago', 'yesterday', 'in 3 days', 'on 2 Mar 2026'; 'never' when unknown."""
    ts = parse_time(value)
    if ts is None:
        return "never"
    now = time.time() if now is None else float(now)
    delta = now - ts
    if delta < -60:
        if -delta >= 30 * 86400:
            return "on " + fmt_date(ts)
        return "in " + _span(delta)
    if delta < 45:
        return "just now"
    if delta < 86400:
        return _span(delta) + " ago"
    if delta < 2 * 86400:
        return "yesterday"
    if delta < 30 * 86400:
        return _span(delta) + " ago"
    return "on " + fmt_date(ts)


def _one_decimal(value):
    text = f"{value:.1f}"
    return text[:-2] if text.endswith(".0") else text


def fmt_mb(mb):
    """A size given in MiB as '850 MB', '2.4 GB' or '212 GB'."""
    if mb is None or isinstance(mb, bool):
        return ""
    try:
        mb = float(mb)
    except (TypeError, ValueError):
        return ""
    if mb < 1024:
        return f"{int(round(mb))} MB"
    gb = mb / 1024.0
    if gb < 10:
        return f"{_one_decimal(gb)} GB"
    if gb < 1000:
        return f"{int(round(gb))} GB"
    return f"{_one_decimal(gb / 1024.0)} TB"


def fmt_bytes(n):
    """Bytes as '512 bytes', '12 KB', '340 MB' or '1.2 GB'."""
    try:
        n = max(0, int(n or 0))
    except (TypeError, ValueError):
        n = 0
    if n < 1024:
        return plural(n, "byte")
    if n < 1024 ** 2:
        return f"{int(round(n / 1024))} KB"
    if n < 1024 ** 3:
        return f"{int(round(n / 1024 ** 2))} MB"
    return f"{n / 1024 ** 3:.1f} GB"


def fmt_speed(bps):
    try:
        bps = float(bps or 0)
    except (TypeError, ValueError):
        return ""
    if bps <= 0:
        return ""
    if bps < 1024 ** 2:
        return f"{max(1, int(round(bps / 1024)))} KB/s"
    mb = bps / 1024 ** 2
    return f"{mb:.1f} MB/s" if mb < 10 else f"{int(round(mb))} MB/s"


def fmt_count(n):
    try:
        return f"{int(n):,}"
    except (TypeError, ValueError):
        return "0"


def group_id(text, size=4):
    """A device ID grouped in fours, as the license screen shows it."""
    text = str(text or "")
    return "-".join(text[i:i + size] for i in range(0, len(text), size))


def version_tuple(v):
    parts = []
    for piece in re.split(r"[.\-+]", str(v or "")):
        parts.append(int(piece) if piece.isdigit() else 0)
    return tuple(parts) or (0,)


def version_newer(a, b):
    """True when version a is newer than version b."""
    if not a:
        return False
    return version_tuple(a) > version_tuple(b)


def short_cpu(name):
    text = re.sub(r"\((?:R|TM|tm|r)\)", "", str(name or ""))
    text = re.sub(r"\s+CPU\s*@.*$", "", text)
    text = re.sub(r"\s+@\s*[\d.]+\s*GHz.*$", "", text)
    text = re.sub(r"\s+\d+-Core Processor$", "", text)
    return re.sub(r"\s+", " ", text).strip()


def sentence(text):
    text = str(text or "").strip()
    if text and text[-1] not in ".!?":
        text += "."
    return text


# =============================================================================
# View models (pure)
# =============================================================================

def _ent(snap):
    ent = snap.get("ent") if isinstance(snap, dict) else None
    return ent if isinstance(ent, dict) else {}


def features(ent):
    f = ent.get("features") if isinstance(ent, dict) else None
    return f if isinstance(f, dict) else {}


def kill(ent):
    k = ent.get("kill") if isinstance(ent, dict) else None
    return k if isinstance(k, dict) else {}


def cloud_allowed(ent):
    return bool(features(ent).get("ai.cloud")) and not kill(ent).get("cloud")


def byo_allowed(ent):
    return bool(features(ent).get("ai.byo")) and not kill(ent).get("byo")


def downloads_allowed(ent):
    return bool(features(ent).get("models.download")) and not kill(ent).get("downloads")


def license_off(ent):
    """Why the license switches the AI features off ('' when it does not)."""
    if not isinstance(ent, dict):
        return ""
    if ent.get("device_blocked"):
        return "this device is blocked"
    status = ent.get("status")
    if status == "stale":
        return "the license check is overdue"
    if status in BAD_STATUSES:
        return f"this license is {status}"
    return ""


def fmt_progress(done, total):
    """'0.9 GB of 2.4 GB' (one unit for both numbers when the total is a gigabyte or more)."""
    try:
        done, total = max(0, int(done or 0)), max(0, int(total or 0))
    except (TypeError, ValueError):
        return ""
    if total >= 1024 ** 3:
        return f"{done / 1024 ** 3:.1f} GB of {total / 1024 ** 3:.1f} GB"
    return f"{fmt_bytes(done)} of {fmt_bytes(total)}"


def tier_ids(tiers):
    return [str(r.get("id")) for r in tiers or [] if isinstance(r, dict) and r.get("id")]


def tier_label(tid, tiers=TIERS):
    for r in tiers or []:
        if isinstance(r, dict) and r.get("id") == tid:
            return str(r.get("label") or tid.upper())
    return str(tid or "").upper()


def edition_needed(tid, editions, tiers):
    """The label of the smallest edition that includes tier *tid*, or ''."""
    ids = tier_ids(tiers) or [t["id"] for t in TIERS]
    if tid not in ids:
        return ""
    rank = ids.index(tid)
    eds = editions if isinstance(editions, dict) and editions else EDITIONS
    for key, ed in sorted(eds.items(), key=lambda kv: (kv[1] or {}).get("rank", 99)):
        cap = (ed or {}).get("max_tier")
        if cap in ids and ids.index(cap) >= rank:
            return str(ed.get("label") or key)
    return ""


def job_for(model_id, jobs):
    """The newest job for *model_id* (jobs are listed newest first)."""
    if not model_id:
        return None
    for job in jobs or []:
        if isinstance(job, dict) and job.get("model_id") == model_id:
            return job
    return None


def active_job(model_id, jobs):
    job = job_for(model_id, jobs)
    return job if job and job.get("stage") in ACTIVE_STAGES else None


def job_fraction(job):
    total = job.get("total_bytes") or 0
    done = job.get("done_bytes") or 0
    try:
        return max(0.0, min(1.0, float(done) / float(total))) if total else 0.0
    except (TypeError, ValueError):
        return 0.0


def job_status(job):
    stage = job.get("stage")
    if stage == "downloading" and job.get("total_bytes"):
        return f"Downloading, {int(job_fraction(job) * 100)}%"
    return STAGE_TEXT.get(stage, str(stage or ""))


def default_tier(tiers, jobs=(), wanted=None):
    """The tile selected when the page opens."""
    ids = tier_ids(tiers)
    if wanted in ids:
        return wanted
    for r in tiers or []:
        if r.get("model_id") and active_job(r.get("model_id"), jobs):
            return r["id"]
    for key in ("active", "recommended"):
        for r in tiers or []:
            if r.get(key):
                return r["id"]
    return ids[0] if ids else None


def tile_view(row, ent, editions, tiers, jobs=(), selected=None):
    """What one model-size tile shows."""
    state = row.get("state")
    size = fmt_mb(row.get("size_mb"))
    version = row.get("installed_version") or ""
    status, note, badge, where = "", "", None, None
    if state in ("active", "installed", "update"):
        status = f"Installed, version {version}" if version else "Installed"
        if state == "active":
            badge = {"text": "In use", "kind": "blue"}
        elif state == "update":
            badge = {"text": "Update available", "kind": "warn"}
        where = {"text": "On this device", "icon": "download"}
    elif state == "available":
        status = f"Download, {size}" if size else "Ready to download"
        if not row.get("disk_ok", True):
            badge = {"text": "Not enough disk space", "kind": "warn"}
        if row.get("fit") in ("gpu", "cpu"):
            where = {"text": "On this device", "icon": "download"}
    elif state == "too_large":
        status = "Needs more memory than this device has"
        if row.get("cloud") and cloud_allowed(ent):
            note = "Runs in Spectranox Cloud"
            where = {"text": "Cloud", "icon": "cloud"}
    elif state == "locked":
        needed = edition_needed(row.get("id"), editions, tiers)
        status = f"{needed} needed" if needed else "Not included in your edition"
    elif state == "unreleased":
        status = "Not released yet"
    else:
        status = str(state or "")
    job = active_job(row.get("model_id"), jobs)
    if job:
        status = job_status(job)
    return {"id": row.get("id"), "label": row.get("label") or tier_label(row.get("id")), "state": state,
            "status": status, "note": note, "badge": badge, "where": where,
            "recommended": bool(row.get("recommended")), "selected": row.get("id") == selected,
            "dim": state in ("locked", "unreleased"), "lock": state == "locked",
            "tooltip": row.get("lock_reason") or ""}


def detail_view(row, ent, endpoints=None, jobs=(), writable=True):
    """The strip under the tile grid: sentences, progress and actions for the selected tier."""
    endpoints = endpoints if isinstance(endpoints, dict) else {}
    state = row.get("state")
    label = row.get("label") or tier_label(row.get("id"))
    size = fmt_mb(row.get("size_mb"))
    lines, actions, progress = [], [], None
    ai_ok = bool(features(ent).get("ai.offline"))
    dl_ok = downloads_allowed(ent)
    mid = row.get("model_id")
    reason = sentence(row.get("fit_reason"))

    def act(aid, text, style="primary", write=True, enabled=True):
        actions.append({"id": aid, "label": text, "style": style, "write": write,
                        "enabled": bool(enabled and (writable or not write))})

    if state == "active":
        if reason:
            lines.append((reason, "info"))
        lines.append(("Spectranox AI uses this model now.", "good"))
    elif state in ("installed", "update"):
        if reason:
            lines.append((reason, "info"))
        if state == "update":
            lines.append((f"Version {row.get('version')} is available; version "
                          f"{row.get('installed_version')} is installed.", "warn"))
            act("download", f"Update ({size})" if size else "Update", enabled=dl_ok)
        act("use", "Use this model", "primary" if state == "installed" else "secondary", enabled=ai_ok)
        act("remove", "Remove", "secondary")
    elif state == "available":
        if reason:
            lines.append((reason, "info"))
        if not row.get("disk_ok", True):
            lines.append(("There is not enough free disk space for this download.", "warn"))
        if not dl_ok:
            off = license_off(ent)
            lines.append((f"Model downloads are switched off: {off}." if off else
                          "Model downloads are switched off for this license.", "warn"))
        act("download", f"Download ({size})" if size else "Download", enabled=dl_ok and row.get("disk_ok", True))
    elif state == "too_large":
        if reason:
            lines.append((reason, "warn"))
        if row.get("cloud") and cloud_allowed(ent):
            lines.append(("It can run in Spectranox Cloud instead: choose Online above.", "info"))
        else:
            lines.append(("This device cannot run it.", "info"))
    elif state == "locked":
        lines.append((sentence(row.get("lock_reason")) or f"Your edition does not include the {label} model.",
                      "info"))
        url = endpoints.get("upgrade_url") or ""
        act("upgrade", "Upgrade edition", "primary", write=False, enabled=bool(url))
        if not url:
            lines.append(("Contact Spectranox to upgrade your edition.", "info"))
    elif state == "unreleased":
        lines.append((f"Spectranox has not released a {label} model yet.", "info"))

    job = active_job(mid, jobs)
    if job:
        actions = []
        stage = job.get("stage")
        if stage == "downloading":
            total = job.get("total_bytes") or 0
            if total:
                text = fmt_progress(job.get("done_bytes"), total)
                speed = fmt_speed(job.get("speed_bps"))
                if speed:
                    text += f", {speed}"
            else:
                text = "Starting the download"
        elif stage == "verifying":
            text = "Verifying the download"
        elif stage == "installing":
            text = "Installing"
        else:
            text = "Waiting to start"
        progress = {"fraction": job_fraction(job) if stage == "downloading" else (1.0 if stage == "installing" else
                                                                                  0.0 if stage == "queued" else 1.0),
                    "pulse": stage in ("verifying", "installing"), "text": text, "stage": STAGE_TEXT.get(stage, ""),
                    "job": job.get("id")}
        act("cancel", "Cancel", "secondary", enabled=stage in ("queued", "downloading", "verifying"))
    else:
        last = job_for(mid, jobs)
        if last and last.get("stage") == "failed" and state in ("available", "update"):
            lines.append((sentence(f"The last download failed: {last.get('error') or 'unknown reason'}"),
                          "error"))
    title = f"{label} model"
    if row.get("params_b"):
        title += f" ({_one_decimal(float(row['params_b']))} billion parameters)"
    return {"id": row.get("id"), "title": title, "lines": lines, "actions": actions, "progress": progress,
            "model_id": mid}


def hardware_view(hw, rec=None, tiers=TIERS):
    """The three cells, the storage line, the recommendation and the graphics note."""
    hw = hw if isinstance(hw, dict) else {}
    rec = rec if isinstance(rec, dict) else {}
    gpus = [g for g in hw.get("gpus") or [] if isinstance(g, dict)]
    if gpus:
        g = next((x for x in gpus if x.get("accelerated")), gpus[0])
        value = g.get("name") or "Graphics adapter"
        if g.get("vram_mb"):
            value += f", {fmt_mb(g['vram_mb'])}"
        note = "Runs AI" if g.get("accelerated") else "Not used for AI"
        if len(gpus) > 1:
            note += f" ({len(gpus)} graphics adapters)"
    else:
        value, note = "No graphics card", "AI runs on the processor"
    cells = [{"title": "Graphics", "value": value, "note": note,
              "kind": "good" if gpus and any(x.get("accelerated") for x in gpus) else "info"}]
    ram = hw.get("ram_mb") or 0
    cells.append({"title": "Memory", "value": fmt_mb(ram) if ram else "Unknown",
                  "note": f"{fmt_mb(hw.get('ram_available_mb'))} free" if hw.get("ram_available_mb") else "",
                  "kind": "info"})
    cpu = hw.get("cpu") if isinstance(hw.get("cpu"), dict) else {}
    threads = int(cpu.get("threads") or 0)
    cnote = plural(threads, "thread") if threads else ""
    if cpu.get("avx2"):
        cnote += ", AVX2" if cnote else "AVX2"
    vm = hw.get("vm") if isinstance(hw.get("vm"), dict) else {}
    if vm.get("virtual"):
        cnote += ", virtual machine" if cnote else "Virtual machine"
    cells.append({"title": "Processor", "value": short_cpu(cpu.get("model")) or "Unknown processor",
                  "note": cnote, "kind": "info"})
    st = hw.get("storage") if isinstance(hw.get("storage"), dict) else {}
    if st.get("kind") == "ram" or (st.get("live") and not st.get("persistent")):
        storage = "This is a live session: models are kept in memory and are lost at shutdown"
    elif st.get("free_mb"):
        storage = f"Models are kept on disk, {fmt_mb(st['free_mb'])} free"
    else:
        storage = "Models are kept on disk"
    why = str(rec.get("why") or "").strip()
    if rec.get("tier"):
        recommendation = f"Recommended: {sentence(why)}" if why else \
            f"Recommended for this device: {tier_label(rec['tier'], tiers)}."
    elif why:
        recommendation = sentence(why)
    else:
        recommendation = ""
    gpu_note = ""
    for g in gpus:
        if not g.get("accelerated") and g.get("vendor") in ("nvidia", "amd", "vm") and g.get("why"):
            gpu_note = sentence(g["why"])
            break
    return {"cells": cells, "storage": storage, "recommendation": recommendation, "gpu_note": gpu_note}


STATUS_PILLS = {"active": ("Active", "good"), "suspended": ("Suspended", "warn"), "revoked": ("Revoked", "error"),
                "expired": ("Expired", "error"), "stale": ("Check overdue", "warn"),
                "unlicensed": ("Not activated", "neutral")}


def license_view(snap, now=None):
    ent = _ent(snap)
    state = snap.get("state") if isinstance(snap.get("state"), dict) else {}
    lic = state.get("license") if isinstance(state.get("license"), dict) else {}
    status = str(ent.get("status") or lic.get("status") or "unlicensed")
    if ent.get("device_blocked") or lic.get("device_blocked"):
        pill = ("Device blocked", "error")
    else:
        pill = STATUS_PILLS.get(status, (status.capitalize(), "neutral"))
    present = bool(lic.get("present")) or status != "unlicensed"
    key_hash = str(lic.get("key_hash") or "")
    device = str(snap.get("device_id") or "")
    expires = ent.get("expires") or lic.get("expires")
    rows = [("License", key_hash[:8] + "\u2026" if key_hash else "No license activated"),
            ("Device ID", group_id(device) if device else "Not available"),
            ("Expires", fmt_date(expires) if expires else ("No end date" if present else "Not activated")),
            ("Devices allowed", str(ent.get("max_devices")) if ent.get("max_devices") else "Not set"),
            ("Plan", str(ent.get("plan")) if ent.get("plan") else "Not set")]
    reason = str(ent.get("status_reason") or lic.get("reason") or "")
    if status in BAD_STATUSES and reason:
        rows.append(("Reason", sentence(reason[:1].upper() + reason[1:])))
    known = lic.get("credits") is not None
    cr = ent.get("credits") if isinstance(ent.get("credits"), dict) else {}
    if known:
        balance = cr.get("balance") or 0
        credits = {"known": True, "text": fmt_count(balance), "unit": "credit" if balance == 1 else "credits",
                   "sub": ("Updated " + relative_time(cr.get("updated"), now)) if cr.get("updated")
                   else "Not updated yet",
                   "low": balance <= 10}
    else:
        credits = {"known": False, "text": "No credits", "unit": "",
                   "sub": "This license has no Spectranox Cloud credits.", "low": False}
    linked = bool(lic.get("cloud_linked"))
    secrets = snap.get("secrets") if isinstance(snap.get("secrets"), dict) else {}
    if isinstance(secrets.get("spectranox"), dict) and "linked" in secrets["spectranox"]:
        linked = bool(secrets["spectranox"]["linked"])
    allowed = cloud_allowed(ent)
    if linked:
        cloud = {"linked": True, "text": "Connected", "sub": "This device is connected to Spectranox Cloud.",
                 "allowed": allowed}
    elif not allowed:
        cloud = {"linked": False, "text": "Not available",
                 "sub": "Spectranox Cloud is not included in this license.", "allowed": False}
    else:
        cloud = {"linked": False, "text": "Not connected",
                 "sub": "Connect with your license key to use Spectranox Cloud models.", "allowed": True}
    cloud["present"] = present
    return {"edition": str(ent.get("edition_label") or "Spectranox"), "pill": {"text": pill[0], "kind": pill[1]},
            "rows": rows, "credits": credits, "cloud": cloud, "status": status}


def notices_view(notices, now=None):
    out = []
    for n in notices or []:
        if not isinstance(n, dict):
            continue
        link = None
        if n.get("url_ok") and n.get("url"):
            link = {"label": str(n.get("url_label") or "Read more"), "url": str(n["url"])}
        sev = n.get("severity") if n.get("severity") in ("info", "warning", "critical") else "info"
        out.append({"id": str(n.get("id") or ""), "title": str(n.get("title") or ""),
                    "body": str(n.get("body") or ""), "severity": sev,
                    "date": relative_time(n.get("created"), now) if n.get("created") else "",
                    "unread": not n.get("read"), "link": link})
    return out


def unread_of(notices):
    return sum(1 for n in notices or [] if isinstance(n, dict) and not n.get("read"))


def policy_view(policy):
    p = policy if isinstance(policy, dict) else {}
    mode = p.get("mode") if p.get("mode") in ("open", "blocklist", "allowlist") else "open"
    private = p.get("allow_private", True) is not False
    if mode == "open":
        text = "Spectranox tools may reach any target."
    elif mode == "blocklist":
        text = "Spectranox tools may reach any target except the blocked ones below."
    else:
        text = ("Spectranox tools may reach only the targets listed below (plus your own lab network)."
                if private else "Spectranox tools may reach only the targets listed below.")
    enforcement = p.get("enforcement") or ("ai" if mode == "open" else "tools")
    how = {"ai": "The AI assistant checks every target before it runs a tool.",
           "tools": "Every scanning tool started on this device checks its targets before it runs.",
           "network": "Every scanning tool checks its targets before it runs, and the firewall of this "
                      "device blocks traffic to anything else."}.get(enforcement, "")
    allow = [str(r) for r in p.get("allow") or []]
    block = [str(r) for r in p.get("block") or []]
    invalid = [str(r) for r in p.get("invalid") or []]
    return {"mode": mode, "sentence": text, "allow": allow, "block": block,
            "private_line": ("Your own lab network (private addresses such as 192.168.x.x) is allowed as well."
                             if mode == "allowlist" and private else ""),
            "note": str(p.get("note") or ""), "how": how if mode != "open" else
            "No limits are set for this license, so nothing is checked.",
            "report": bool(p.get("report_violations")),
            "invalid": (f"{plural(len(invalid), 'rule')} from Spectranox could not be read and "
                        f"{'is' if len(invalid) == 1 else 'are'} ignored.") if invalid else ""}


def check_result_view(results):
    """The result line of "Check a target"."""
    if isinstance(results, dict) and results.get("ok") is False:
        return (sentence(results.get("error") or "The check failed"), "error")
    items = results if isinstance(results, list) else [results] if isinstance(results, dict) else []
    items = [r for r in items if isinstance(r, dict)]
    if not items:
        return ("Nothing to check.", "info")
    denied = next((r for r in items if not r.get("allowed")), None)
    r = denied or items[0]
    target = str(r.get("target") or "This target")
    why = str(r.get("reason") or "").strip()
    word = "blocked" if denied else "allowed"
    if why and target in why:                      # the reason already names the target
        text = sentence(f"{word.capitalize()}: {why}")
    else:
        text = sentence(f"{target} is {word}" + (f": {why}" if why else ""))
    return (text, "error" if denied else "good")


def update_view(snap, check=None, now=None):
    ent = _ent(snap)
    st = snap.get("state") if isinstance(snap.get("state"), dict) else {}
    channel = str(ent.get("update_channel") or "stable")
    current = str(snap.get("os_version") or "")
    sync = st.get("sync") if isinstance(st.get("sync"), dict) else {}
    checked_at = (check or {}).get("checked_at") or sync.get("last_ok")
    latest, notes, mandatory, available = None, "", False, False
    error = ""
    if isinstance(check, dict):
        meta = check.get("meta") if isinstance(check.get("meta"), dict) else {}
        latest = check.get("latest")
        available = bool(check.get("available"))
        notes = str(meta.get("notes") or "")
        mandatory = meta.get("mandatory") is True
        if not latest and check.get("reason") and check.get("reason") not in ("up to date",):
            error = str(check["reason"])
    else:
        rels = st.get("releases") if isinstance(st.get("releases"), dict) else {}
        rel = rels.get(channel) if isinstance(rels.get(channel), dict) else {}
        if rel.get("version") and version_newer(rel.get("version"), current):
            latest, available = str(rel["version"]), True
            notes = str(rel.get("notes") or "")
            mandatory = rel.get("mandatory") is True
    required = ent.get("min_version_ok", True) is False
    if available:
        text = f"Spectranox OS {latest} is ready to install."
        kind = "warn" if (mandatory or required) else "info"
    elif error:
        text, kind = sentence(f"Could not check for updates: {error}"), "error"
    elif required:
        text, kind = ("This version is no longer supported, and no update is offered yet. "
                      "Check again later."), "warn"
    elif isinstance(check, dict):
        text, kind = "Spectranox OS is up to date.", "good"
    else:
        text, kind = "No newer version is known. Press Check now to ask the update server.", "info"
    models = []
    for r in snap.get("tiers") or []:
        if isinstance(r, dict) and r.get("update_available"):
            models.append({"tier": r.get("id"), "model_id": r.get("model_id"),
                           "text": f"{r.get('label')} model: version {r.get('version')} is available",
                           "sub": f"Installed: version {r.get('installed_version')}"})
    return {"current": current or "Unknown", "channel": channel.capitalize(),
            "checked": relative_time(checked_at, now) if checked_at else "Not checked yet",
            "line": text, "kind": kind, "notes": notes, "available": available,
            "install_label": "Required update" if (mandatory or required) else "Install now",
            "required": bool(mandatory or required), "models": models}


def footer_view(describe):
    d = describe if isinstance(describe, dict) else {}
    if d.get("ok"):
        label = str(d.get("label") or "").strip() or "On this device"
        if d.get("default_route"):
            label = "On this device (chosen automatically)"
        return (f"Spectranox AI now uses: {label}", "info")
    error = sentence(d.get("error") or "Spectranox AI cannot run with these settings")
    fix = sentence(d.get("fix"))
    return ((error + " " + fix).strip(), "error")


def provider_rows(snap):
    """One radio row per online provider: label, subtitle and whether it can be chosen."""
    ent = _ent(snap)
    settings = snap.get("settings") if isinstance(snap.get("settings"), dict) else DEFAULT_SETTINGS
    presets = snap.get("presets") if isinstance(snap.get("presets"), dict) else PROVIDER_PRESETS
    secrets = snap.get("secrets") if isinstance(snap.get("secrets"), dict) else {}
    lic = ((snap.get("state") or {}).get("license") or {}) if isinstance(snap.get("state"), dict) else {}
    chosen = ((settings.get("online") or {}).get("provider")) or "spectranox"
    provs = settings.get("providers") if isinstance(settings.get("providers"), dict) else {}
    unknown = bool(secrets.get("unknown"))
    out = []
    for pid in PROVIDER_ORDER:
        label = str((presets.get(pid) or PROVIDER_PRESETS[pid]).get("label") or pid)
        row = {"id": pid, "label": label, "selected": pid == chosen, "enabled": True, "sub": "", "kind": "info",
               "key": None, "linked": False}
        off = license_off(ent)
        if pid != "spectranox":
            info = secrets.get(pid) if isinstance(secrets.get(pid), dict) else {}
            row["key"] = {"set": bool(info.get("set")), "hint": str(info.get("hint") or ""), "unknown": unknown}
        if off:
            row.update(enabled=False, sub=sentence(f"Switched off: {off}")[:-1], kind="warn")
            if pid == "spectranox":
                row["linked"] = bool((secrets.get("spectranox") or {}).get("linked")) if "spectranox" in secrets \
                    else bool(lic.get("cloud_linked"))
        elif pid == "spectranox":
            linked = bool((secrets.get("spectranox") or {}).get("linked")) if "spectranox" in secrets \
                else bool(lic.get("cloud_linked"))
            row["linked"] = linked
            if kill(ent).get("cloud"):
                row.update(enabled=False, sub="Switched off by Spectranox for now", kind="warn")
            elif not features(ent).get("ai.cloud"):
                row.update(enabled=False, sub="Not included in this license", kind="warn")
            elif not linked:
                row.update(sub="Not connected to this device", kind="warn")
            elif lic.get("credits") is not None:
                bal = ((ent.get("credits") or {}).get("balance")) or 0
                row.update(sub=f"{fmt_count(bal)} {'credit' if bal == 1 else 'credits'} left",
                           kind="warn" if bal <= 10 else "info")
            else:
                row.update(sub="Connected")
        else:
            if kill(ent).get("byo"):
                row.update(enabled=False, sub="Switched off by Spectranox for now", kind="warn")
            elif not features(ent).get("ai.byo"):
                row.update(enabled=False, sub="Not included in this license", kind="warn")
            elif pid == "custom":
                url = str((provs.get("custom") or {}).get("base_url") or "")
                row["sub"] = url or "No address set"
            elif unknown:
                row["sub"] = "Your own API key"
            elif info.get("set"):
                row["sub"] = "API key saved" + (f", ends in {info['hint'].lstrip(chr(0x2026))}"
                                                if info.get("hint") else "")
            else:
                row["sub"] = "No API key saved"
        out.append(row)
    return out


def key_hint_text(info):
    """'Saved, ends in abcd' for a stored key; never shows the key itself."""
    if not isinstance(info, dict) or not info.get("set"):
        return ""
    hint = str(info.get("hint") or "").lstrip("\u2026").strip()
    return f"Saved, ends in {hint[-4:]}" if hint else "Saved"


def test_result_view(result):
    """The result line of "Test connection" / "Test"."""
    if not isinstance(result, dict):
        return ("The test gave no answer.", "error")
    if result.get("ok") is True and "latency_ms" in result:
        text = f"Connected in {int(result.get('latency_ms') or 0)} ms"
        models = result.get("models")
        if isinstance(models, int) and not isinstance(models, bool):
            text += f"; {plural(models, 'model')} available"
        detail = str(result.get("detail") or "")
        m = re.search(r"The selected model .* is not on that server\.", detail)
        if m:
            return (text + ". " + m.group(0), "warn")
        return (text + ".", "good")
    if result.get("ok") is False and result.get("code") and "error" in result:
        return ((sentence(result.get("error")) + " " + sentence(result.get("fix"))).strip(), "error")
    return (sentence(result.get("detail") or result.get("error") or "The connection test failed"), "error")


def models_list(result):
    """[(id, label)] from an ai.models answer."""
    items = result if isinstance(result, list) else (result or {}).get("models") if isinstance(result, dict) else []
    out = []
    for m in items or []:
        if isinstance(m, str) and m:
            out.append((m, m))
        elif isinstance(m, dict) and (m.get("id") or m.get("name")):
            mid = str(m.get("id") or m.get("name"))
            out.append((mid, str(m.get("label") or mid)))
    return out


def diagnostics_view(snap):
    ent = _ent(snap)
    settings = snap.get("settings") if isinstance(snap.get("settings"), dict) else DEFAULT_SETTINGS
    locked = bool(ent.get("diagnostics_locked"))
    vendor = ent.get("diagnostics") if ent.get("diagnostics") in ("off", "errors", "full") else "errors"
    chosen = settings.get("diagnostics")
    level = vendor if (locked or chosen not in ("off", "errors", "full")) else chosen
    policy = snap.get("policy") if isinstance(snap.get("policy"), dict) else {}
    if policy.get("report_violations"):
        violations = ("One exception, set by your license: an attempt to scan a target outside the permitted "
                      "targets is reported to Spectranox with the tool name, that target and the rule.")
    else:
        violations = "An attempt to scan a target outside the permitted targets is refused, and is not reported."
    return {"level": level, "locked": locked, "lock_text": "Your license issuer requires this setting." if locked
            else "", "levels": [{"id": i, "label": l, "sub": d} for i, l, d in DIAG_LEVELS],
            "never": NEVER_SENT, "violations": violations}


def engine_view(snap):
    ent = _ent(snap)
    s = snap.get("settings") if isinstance(snap.get("settings"), dict) else DEFAULT_SETTINGS
    off = s.get("offline") if isinstance(s.get("offline"), dict) else {}
    server = off.get("server") if isinstance(off.get("server"), dict) else {}
    return {"source": off.get("source") if off.get("source") in ("auto", "builtin", "local_server") else "auto",
            "server_allowed": bool(features(ent).get("ai.local_server")),
            "base_url": str(server.get("base_url") or ""), "kind": server.get("kind") or "ollama",
            "model": str(server.get("model") or "")}


def mode_view(snap):
    ent = _ent(snap)
    s = snap.get("settings") if isinstance(snap.get("settings"), dict) else DEFAULT_SETTINGS
    f = features(ent)
    return {"mode": "online" if s.get("mode") == "online" else "offline",
            "offline_ok": bool(f.get("ai.offline")),
            "online_ok": cloud_allowed(ent) or byo_allowed(ent)}


def integrity_view(result):
    """(kind, sentence) for guard.verify_integrity()."""
    if not isinstance(result, dict):
        return ("error", "The check could not run.")
    if result.get("ok"):
        return ("good", f"Verified: {fmt_count(result.get('checked') or 0)} files match the vendor signature")
    bad = len(result.get("mismatches") or []) + len(result.get("missing") or [])
    if bad == 1:
        return ("error", "1 file does not match the vendor signature")
    if bad:
        return ("error", f"{bad} files do not match the vendor signature")
    reason = str(result.get("reason") or "")
    if reason.startswith("manifest unreadable") or reason.startswith("manifest has no"):
        return ("warn", "Not verified: the vendor's list of system files is missing on this computer.")
    if "signature" in reason:
        return ("error", "Not verified: the vendor signature on the list of system files does not match.")
    return ("warn", "Not verified: " + (sentence(reason) or "the reason is unknown."))


def error_message(exc):
    """One plain sentence for a failed backend call."""
    code = getattr(exc, "code", "")
    if code == "unavailable":
        return "The Spectranox settings service is not running, so nothing was changed."
    if code == "timeout":
        return "The Spectranox settings service did not answer in time; try again."
    if code == "denied":
        return "The Spectranox settings service refused this request."
    if code == "bad_args":
        return sentence(getattr(exc, "message", "") or "That value was not accepted")
    text = str(getattr(exc, "message", "") or exc or "The request failed")
    return sentence(text[:1].upper() + text[1:])


# =============================================================================
# Backends
# =============================================================================

class BackendError(Exception):
    def __init__(self, code="error", message=""):
        super().__init__(message or code)
        self.code = str(code)
        self.message = str(message or code)


WRITE_OPS = frozenset(("settings.set", "settings.reset", "secrets.set", "cloud.link", "cloud.unlink",
                       "models.download", "models.cancel", "models.remove", "models.use", "notices.ack",
                       "license.activate", "update.apply", "feedback.send"))


def empty_snapshot():
    return {"daemon": False, "writable": False, "scenario": None, "reason": "",
            "state": {"license": {}, "sync": {}, "policy": {"effective": {}}, "releases": {}},
            "ent": {}, "settings": copy.deepcopy(DEFAULT_SETTINGS), "secrets": {}, "describe": {},
            "hardware": {}, "recommend": {}, "tiers": [], "jobs": [], "notices": [], "unread": 0,
            "policy": {}, "endpoints": {}, "os_version": "", "device_id": "",
            "editions": copy.deepcopy(EDITIONS), "presets": copy.deepcopy(PROVIDER_PRESETS), "problems": []}


def read_job_files(folder):
    """Job files of the model manager, newest first."""
    jobs = []
    try:
        names = os.listdir(folder)
    except OSError:
        return jobs
    for name in names:
        if not name.endswith(".json"):
            continue
        try:
            with open(os.path.join(folder, name), "r", encoding="utf-8") as fh:
                job = json.load(fh)
        except (OSError, ValueError):
            continue
        if isinstance(job, dict) and job.get("id"):
            jobs.append(job)
    jobs.sort(key=lambda j: (str(j.get("started") or ""), str(j.get("id"))), reverse=True)
    return jobs


class Backend:
    daemon = True
    writable = True
    scenario = None
    demo = False

    def snapshot(self):
        raise NotImplementedError

    def jobs(self):
        return []

    def call(self, op, args=None, timeout=30.0):
        raise NotImplementedError

    def integrity(self):
        return {"ok": False, "checked": 0, "reason": "not available"}

    def tick(self):
        return False

    def watch_paths(self):
        return {}


class LiveBackend(Backend):
    """The control daemon, with a read-only fallback to the files it writes."""

    HW_TTL = 120.0

    def __init__(self, mods=None):
        self.mods = dict(mods or {})
        self._hw = (0.0, None)
        self._ident = None
        self.reason = ""

    def mod(self, name):
        if name not in self.mods:
            self.mods[name] = load_module(name)
        return self.mods[name]

    def _call(self, op, args=None, timeout=20.0):
        hub = self.mod("spectranox_control")
        if hub is None:
            self.daemon = self.writable = False
            raise BackendError("unavailable", "the Spectranox control module is not installed")
        try:
            return hub.call(op, args if args is not None else {}, timeout)
        except hub.ControlUnavailable as exc:
            self.daemon = self.writable = False
            raise BackendError("unavailable", str(exc)) from None
        except hub.ControlError as exc:
            raise BackendError(getattr(exc, "code", "error"), getattr(exc, "message", str(exc))) from None

    def call(self, op, args=None, timeout=30.0):
        if op == "policy.check" and not self.daemon:
            return self._local_check(args or {})
        try:
            return self._call(op, args, timeout)
        except BackendError as exc:
            if op == "policy.check" and exc.code == "unavailable":
                return self._local_check(args or {})
            raise

    def _local_check(self, args):
        hub, policy = self.mod("spectranox_control"), self.mod("spectranox_policy")
        if hub is None or policy is None:
            raise BackendError("unavailable", "the target check is not installed")
        eff = hub.scope_policy(hub.load_state())
        out = []
        for t in args.get("targets") or []:
            d = policy.check_target(t, eff)
            out.append({"target": t, "allowed": d.allowed, "reason": d.reason, "rule": d.rule})
        return out

    def _identity(self):
        if self._ident is None:
            guard = self.mod("spectranox_guard")
            osv, dev = "", ""
            if guard is not None:
                try:
                    osv = str(guard.os_version())
                except Exception:
                    osv = ""
                try:
                    dev = str(guard.machine_id())
                except Exception:
                    dev = ""
            self._ident = (osv, dev)
        return self._ident

    def _finish(self, hub, snap):
        st = snap.get("state") if isinstance(snap.get("state"), dict) else {}
        ent = st.get("entitlements") if isinstance(st.get("entitlements"), dict) else {}
        snap["ent"] = ent
        snap["policy"] = ((st.get("policy") or {}).get("effective")) or {}
        try:
            snap["endpoints"] = hub.endpoints(st)
        except Exception:
            snap["endpoints"] = {}
        try:
            vcfg = hub.vendor_config(st)
            if isinstance(vcfg.get("editions"), dict) and vcfg["editions"]:
                snap["editions"] = vcfg["editions"]
            if isinstance(vcfg.get("providers"), dict) and vcfg["providers"]:
                snap["presets"] = vcfg["providers"]
        except Exception:
            pass
        snap["os_version"], snap["device_id"] = self._identity()
        snap["unread"] = unread_of(snap.get("notices"))
        return snap

    def _hardware_cached(self, fetch, signature=None):
        """The hardware answer, asked again after HW_TTL or when `signature` changes.

        The answer carries the recommendation, and that depends on which models are installed
        and which the catalog offers. So the tiers' states are the signature: a finished download
        or a new catalog must not leave an old sentence on the screen."""
        stamp, value = self._hw
        if (value is None or time.monotonic() - stamp > self.HW_TTL
                or signature != getattr(self, "_hw_signature", None)):
            value = fetch()
            self._hw = (time.monotonic(), value)
            self._hw_signature = signature
        return value

    @staticmethod
    def _tiers_signature(tiers):
        try:
            return tuple(sorted((str(t.get("id")), str(t.get("state")), bool(t.get("recommended")))
                                for t in tiers if isinstance(t, dict)))
        except Exception:
            return None

    def snapshot(self):
        snap = empty_snapshot()
        hub = self.mod("spectranox_control")
        if hub is None:
            self.daemon = self.writable = False
            snap["problems"].append("The Spectranox control module is not installed.")
            snap["reason"] = "the control module is not installed"
            return snap
        try:
            sg = self._call("settings.get")
        except BackendError as exc:
            self.daemon = self.writable = False
            self.reason = exc.message
            return self._read_only(hub, snap, exc.message)
        self.daemon = self.writable = True
        snap.update(daemon=True, writable=True)
        if isinstance(sg, dict):
            snap["settings"] = sg.get("settings") or snap["settings"]
            snap["secrets"] = sg.get("secrets") or {}
            snap["describe"] = sg.get("describe") or {}
        for key, op, args in (("state", "state", None), ("tiers", "tiers", None), ("jobs", "models.jobs", None),
                              ("notices", "notices.list", {"unread": False})):
            try:
                value = self._call(op, args)
                if value is not None:
                    snap[key] = value
            except BackendError as exc:
                snap["problems"].append(f"{op}: {exc.message}")
        try:
            hwr = self._hardware_cached(lambda: self._call("hardware", None, 60.0),
                                        self._tiers_signature(snap.get("tiers") or []))
            if isinstance(hwr, dict):
                snap["hardware"] = hwr.get("hardware") or {}
                snap["recommend"] = hwr.get("recommend") or {}
        except BackendError as exc:
            snap["problems"].append(f"hardware: {exc.message}")
        return self._finish(hub, snap)

    def _read_only(self, hub, snap, reason):
        snap.update(daemon=False, writable=False, reason=reason)
        try:
            snap["state"] = hub.load_state()
        except Exception as exc:
            snap["problems"].append(f"state: {type(exc).__name__}")
        st = snap["state"]
        settings = self.mod("spectranox_ai_settings")
        hardware = self.mod("spectranox_hardware")
        if settings is not None:
            try:
                snap["settings"] = settings.load_settings()
                snap["describe"] = settings.describe(snap["settings"])
            except Exception as exc:
                snap["problems"].append(f"settings: {type(exc).__name__}")
        snap["secrets"] = {"unknown": True}
        hw = None
        if hardware is not None:
            try:
                hw = self._hardware_cached(lambda: {"hardware": hardware.detect(), "recommend": None})["hardware"]
                snap["hardware"] = hw
            except Exception as exc:
                snap["problems"].append(f"hardware: {type(exc).__name__}")
        if settings is not None:
            try:
                snap["recommend"] = settings.recommendation(hw=hw, state=st)
                snap["tiers"] = settings.tiers_view(hw=hw, state=st)
            except Exception as exc:
                snap["problems"].append(f"tiers: {type(exc).__name__}")
        snap["jobs"] = self.jobs()
        try:
            snap["notices"] = hub.notices(st)
        except Exception as exc:
            snap["problems"].append(f"notices: {type(exc).__name__}")
        return self._finish(hub, snap)

    def jobs(self):
        hub = self.mod("spectranox_control")
        if hub is None:
            return []
        folder = os.path.join(str(hub.MODELS_STATE_DIR), "jobs")
        if self.daemon and not os.path.isdir(folder):
            try:
                value = self._call("models.jobs")
                return value if isinstance(value, list) else []
            except BackendError:
                return []
        return read_job_files(folder)

    def integrity(self):
        guard = self.mod("spectranox_guard")
        if guard is None:
            return {"ok": False, "checked": 0, "mismatches": [], "missing": [],
                    "reason": "the integrity check is not installed"}
        return guard.verify_integrity()

    def watch_paths(self):
        hub = self.mod("spectranox_control")
        if hub is None:
            return {}
        return {"state": str(hub.STATE_PATH), "settings": str(hub.AI_SETTINGS_PATH),
                "status": str(hub.STATUS_PATH), "socket": str(hub.SOCKET_PATH),
                "jobs": os.path.join(str(hub.MODELS_STATE_DIR), "jobs")}


# ----------------------------------------------------------------------------- demo

def _demo_hardware(kind):
    hwmod = load_module("spectranox_hardware")
    why_nv = getattr(hwmod, "WHY_NVIDIA_NO_DRIVER", "NVIDIA card found, but the NVIDIA driver is not installed, "
                                                     "so AI runs on the processor")
    why_vm = getattr(hwmod, "WHY_VM", "No graphics card is passed through to this virtual machine, so AI runs "
                                      "on the processor")
    disk = {"models_dir": "/var/lib/ollama/.ollama/models", "free_mb": 217088, "kind": "disk", "live": False,
            "persistent": True}

    def gpu(vendor, name, pci, driver, vram, accel, why):
        return {"vendor": vendor, "name": name, "pci": pci, "driver": driver, "vram_mb": vram,
                "vram_free_mb": vram, "accelerated": accel, "why": why}

    if kind == "student":
        return {"cpu": {"model": "Intel(R) Core(TM) i5-8250U CPU @ 1.60GHz", "cores": 4, "threads": 8,
                        "avx2": True, "arch": "x86_64"},
                "ram_mb": 8192, "ram_available_mb": 5340, "swap_mb": 2048,
                "gpus": [gpu("nvidia", "NVIDIA GeForce MX150", "10de:1d10", "nouveau", None, False, why_nv)],
                "accelerated_vram_mb": 0, "vm": {"virtual": False, "kind": ""}, "storage": disk,
                "ollama_memory_cap_mb": None, "notes": []}
    if kind == "security":
        return {"cpu": {"model": "AMD Ryzen 9 7950X 16-Core Processor", "cores": 16, "threads": 32,
                        "avx2": True, "arch": "x86_64"},
                "ram_mb": 65536, "ram_available_mb": 51200, "swap_mb": 8192,
                "gpus": [gpu("nvidia", "NVIDIA GeForce RTX 4090", "10de:2684", "nvidia", 24564, True,
                             "NVIDIA card with 24 GB of graphics memory and the NVIDIA driver, so AI can run on it")],
                "accelerated_vram_mb": 24564, "vm": {"virtual": False, "kind": ""},
                "storage": dict(disk, free_mb=1468006), "ollama_memory_cap_mb": None, "notes": []}
    if kind == "enterprise":
        return {"cpu": {"model": "Intel(R) Xeon(R) w7-2495X", "cores": 24, "threads": 48, "avx2": True,
                        "arch": "x86_64"},
                "ram_mb": 262144, "ram_available_mb": 230000, "swap_mb": 0,
                "gpus": [gpu("nvidia", "NVIDIA RTX 6000 Ada Generation", "10de:26b1", "nvidia", 49140, True,
                             "NVIDIA card with 48 GB of graphics memory and the NVIDIA driver, so AI can run on it")],
                "accelerated_vram_mb": 49140, "vm": {"virtual": False, "kind": ""},
                "storage": dict(disk, free_mb=3145728), "ollama_memory_cap_mb": None, "notes": []}
    return {"cpu": {"model": "Intel(R) Core(TM) i7-1165G7 @ 2.80GHz", "cores": 4, "threads": 4, "avx2": True,
                    "arch": "x86_64"},
            "ram_mb": 6144, "ram_available_mb": 3900, "swap_mb": 0,
            "gpus": [gpu("vm", "VirtualBox Graphics Adapter", "80ee:beef", "vboxvideo", None, False, why_vm)],
            "accelerated_vram_mb": 0, "vm": {"virtual": True, "kind": "virtualbox"},
            "storage": {"models_dir": "/var/lib/ollama/.ollama/models", "free_mb": 2900, "kind": "ram",
                        "live": True, "persistent": False},
            "ollama_memory_cap_mb": None, "notes": []}


def demo_model_id(tid):
    return "spectranox-" + tid.replace(".", "-")


class DemoBackend(Backend):
    """A deterministic stand-in for the daemon: no socket, no files, no network."""

    demo = True

    def __init__(self, scenario, now=None):
        if scenario not in SCENARIOS:
            raise ValueError(f"unknown demo scenario: {scenario}")
        self.scenario = scenario
        self.now = time.time() if now is None else float(now)
        self.daemon = self.writable = scenario != "nodaemon"
        self._seq = 0
        self.checked = None
        self._setup()

    # data ------------------------------------------------------------------
    def _setup(self):
        sc = self.scenario
        base = "student" if sc in ("student", "downloading", "nodaemon") else sc
        self.base = base
        self.edition = {"student": "student", "security": "security", "enterprise": "enterprise",
                        "unlicensed": "student", "suspended": "security"}[base]
        self.status = {"unlicensed": "unlicensed", "suspended": "suspended"}.get(base, "active")
        self.status_reason = {"suspended": "payment for this license is overdue",
                              "unlicensed": "no license activated"}.get(base, "")
        self.hw = _demo_hardware({"suspended": "security", "unlicensed": "vm"}.get(base, base))
        self.catalog = {t["id"]: {"model_id": demo_model_id(t["id"]), "version": "1.2.0", "size_mb": t["file_mb"],
                                  "cloud": True} for t in TIERS if t["id"] != "92b"}
        self.installed = {"student": {"1.5b": "1.2.0"}, "security": {"8b": "1.1.0"},
                          "enterprise": {"8b": "1.2.0", "24b": "1.2.0"}, "unlicensed": {},
                          "suspended": {"8b": "1.2.0"}}[base]
        s = copy.deepcopy(DEFAULT_SETTINGS)
        s["configured"] = True
        s["updated"] = iso_time(self.now - 3 * 86400)
        if base in ("student", "enterprise"):
            s["offline"].update(source="builtin", tier="1.5b" if base == "student" else "24b")
        elif base in ("security", "suspended"):
            s["mode"] = "online"
            s["offline"]["tier"] = "8b"
        self.settings = s
        hint = "\u2026k9Qe"
        self.keys = {"openai": hint if base == "security" else "", "anthropic": "", "custom": ""}
        self.linked = base in ("security", "enterprise", "suspended")
        self.credits = {"security": 1250, "enterprise": 18400, "suspended": 40}.get(base)
        self.credits_updated = iso_time(self.now - 300)
        self.key_hash = "" if base == "unlicensed" else "7c41d2a9e0b35f86c1d4a7e29b30f5c8"
        self.expires = {"student": "2027-06-30", "security": "2027-03-31", "enterprise": "2028-01-31",
                        "suspended": "2027-03-31"}.get(base)
        self.plan = {"student": "Free", "security": "Security, yearly",
                     "enterprise": "Ultimate Security, 25 seats", "suspended": "Security, yearly"}.get(base)
        self.device_id = "3f9a6c21d07e4b58a1c2e9f4"
        self.os_version = "1.3.2"
        self.release = {"version": "1.4.0", "mandatory": False,
                        "notes": "Faster model downloads that resume after a lost connection, a clearer AI "
                                 "settings screen and updated scanning tools."} \
            if base == "student" else {"version": "1.3.2", "notes": "", "mandatory": False}
        self.read = set()
        self.notices = self._make_notices(base)
        self.policy = self._make_policy(base)
        self.jobs_list = []
        if sc == "downloading":
            total = self.catalog["4b"]["size_mb"] * 1024 * 1024
            self.jobs_list.append({"id": "demo0000job4b", "model_id": demo_model_id("4b"), "stage": "downloading",
                                   "done_bytes": int(total * 0.37), "total_bytes": total,
                                   "speed_bps": int(8.4 * 1024 * 1024), "started": iso_time(self.now - 41),
                                   "updated": iso_time(self.now), "error": "", "pid": 0, "boot": "",
                                   "frozen": True})

    def _make_notices(self, base):
        n = self.now

        def notice(nid, title, body, sev, age, url="", url_label="", read=False):
            if read:
                self.read.add(nid)
            return {"id": nid, "title": title, "body": body, "severity": sev, "created": iso_time(n - age),
                    "expires": None, "url": url, "url_ok": bool(url), "url_label": url_label or "Read more",
                    "popup": False, "source": "vendor"}
        if base == "student":
            return [notice("lab-week", "Lab week: new practice targets",
                           "Three new practice machines open in the Spectranox lab on Monday. Scan only the "
                           "targets your instructor lists for you.", "info", 2 * 3600,
                           "https://spectranox.in/securityos/lab", "Open the lab page"),
                    notice("sys-update-1.4.0", "Update available: Spectranox OS 1.4.0",
                           "Version 1.4.0 is ready to install. You are running 1.3.2.", "info", 26 * 3600),
                    notice("maint-1218", "Planned maintenance on 18 December",
                           "Spectranox Cloud and model downloads were unavailable for 30 minutes during planned "
                           "maintenance.", "warning", 5 * 86400, read=True)]
        if base == "security":
            return [notice("cloud-24b", "Spectranox Cloud: the 24B model was updated",
                           "Answers from the 24B cloud model are now faster. Nothing changes on this device.",
                           "info", 3 * 3600, "https://spectranox.in/securityos/news", "Read the details")]
        if base == "enterprise":
            return [notice("fleet-1", "New fleet controls",
                           "Your administrator can now set permitted targets for every device of this license.",
                           "info", 9 * 86400, read=True)]
        if base == "suspended":
            return [notice("sys-license-suspended", "License suspended",
                           "This license is suspended by the vendor. The AI assistant and model downloads are "
                           "switched off. Reason: payment for this license is overdue.", "critical", 1800,
                           "https://spectranox.in/securityos/license", "Get a license")]
        return []

    def _make_policy(self, base):
        open_p = {"mode": "open", "allow": [], "block": [], "allow_private": True, "enforcement": "ai",
                  "report_violations": False, "note": "", "invalid": []}
        if base == "student":
            return dict(open_p, mode="allowlist", enforcement="tools", report_violations=True,
                        allow=["client-site.example.com", "*.lab.spectranox.in", "203.0.113.0/24"],
                        note="Scan only the client website your instructor has written permission for. "
                             "Attempts outside this list are reported to your instructor.")
        if base in ("security", "suspended"):
            return dict(open_p, mode="blocklist", enforcement="tools", block=["*.gov.in", "198.51.100.0/24"])
        return open_p

    # derived ---------------------------------------------------------------
    def _ent(self):
        ed = EDITIONS[self.edition]
        feats = dict(EDITION_FEATURES)
        if self.status in BAD_STATUSES:
            for k in feats:
                if k.startswith("ai.") or k == "models.download":
                    feats[k] = False
        return {"licensed": self.status == "active", "status": self.status, "status_reason": self.status_reason,
                "edition": self.edition, "edition_label": ed["label"], "edition_rank": ed["rank"],
                "max_tier": ed["max_tier"], "max_params_b": float(next(t["params_b"] for t in TIERS
                                                                       if t["id"] == ed["max_tier"])),
                "features": feats,
                "credits": {"balance": self.credits or 0,
                            "updated": self.credits_updated if self.credits is not None else None},
                "expires": self.expires, "plan": self.plan, "max_devices": ed["max_devices"] if self.key_hash else
                None, "device_blocked": False, "kill": {"cloud": False, "downloads": False, "byo": False},
                "min_version_ok": True, "update_channel": "stable", "diagnostics": "errors",
                "diagnostics_locked": self.base == "student"}

    def _recommend(self, ent, installed_only=False):
        hwmod = load_module("spectranox_hardware")
        if hwmod is None:
            return {"tier": None, "where": "none", "why": "", "per_tier": {}}
        return hwmod.recommend(self.hw, [dict(t) for t in TIERS], max_tier=ent["max_tier"],
                               installed=set(self.installed),
                               available=set() if installed_only else set(self.catalog))

    def _active_tier(self, ent):
        s = self.settings
        if self.status in BAD_STATUSES or s.get("mode") != "offline":
            return None
        off = s["offline"]
        if off.get("source") == "local_server":
            return None
        ids = [t["id"] for t in TIERS]
        cap = ids.index(ent["max_tier"])
        tier = off.get("tier") or "auto"
        if off.get("model"):
            for tid in self.installed:
                if off["model"] == demo_model_id(tid):
                    tier = tid
        if tier == "auto":
            tier = self._recommend(ent, installed_only=True).get("tier")
        if tier in self.installed and ids.index(tier) <= cap:
            return tier
        return None

    def _tiers(self, ent):
        rec = self._recommend(ent)
        per = rec.get("per_tier") or {}
        active = self._active_tier(ent)
        ids = [t["id"] for t in TIERS]
        cap = ids.index(ent["max_tier"])
        out = []
        for rank, t in enumerate(TIERS):
            tid = t["id"]
            pt = per.get(tid) or {}
            cat = self.catalog.get(tid)
            inst = self.installed.get(tid)
            allowed = rank <= cap
            update = bool(inst and cat and version_newer(cat["version"], inst))
            fit = pt.get("fit") or "unknown"
            if tid == active:
                state = "active"
            elif not allowed:
                state = "locked"
            elif inst:
                state = "update" if update else "installed"
            elif not cat:
                state = "unreleased"
            elif fit == "no":
                state = "too_large"
            else:
                state = "available"
            out.append({"id": tid, "label": t["label"], "params_b": t["params_b"], "state": state,
                        "allowed": allowed,
                        "lock_reason": "" if allowed else
                        f"Your {ent['edition_label']} includes models up to {tier_label(ent['max_tier'])}.",
                        "fit": fit, "speed": pt.get("speed") or "unknown", "fit_reason": pt.get("reason") or "",
                        "disk_ok": bool(pt.get("disk_ok", True)), "installed": bool(inst),
                        "installed_version": inst, "model_id": cat["model_id"] if cat else
                        (demo_model_id(tid) if inst else None),
                        "available": bool(cat), "version": cat["version"] if cat else None,
                        "update_available": update, "size_mb": cat["size_mb"] if cat else t["file_mb"],
                        "active": tid == active, "recommended": bool(allowed and rec.get("tier") == tid),
                        "cloud": bool(cat and cat.get("cloud"))})
        return out, rec

    def _secret_status(self):
        out = {p: {"set": bool(self.keys[p]), "hint": self.keys[p]} for p in KEY_PROVIDERS}
        out["spectranox"] = {"linked": self.linked}
        return out

    def _describe(self, ent, tiers):
        s = self.settings
        mode = s.get("mode")

        def fail(code, error, fix, provider):
            return {"mode": mode, "provider": provider,
                    "provider_label": PROVIDER_PRESETS.get(provider, {}).get("label", provider),
                    "model": "", "tier": None, "label": PROVIDER_PRESETS.get(provider, {}).get("label", provider),
                    "ok": False, "error": error, "fix": fix, "default_route": False, "code": code}

        def ok(provider, plabel, label, model="", tier=None):
            return {"mode": mode, "provider": provider, "provider_label": plabel, "model": model, "tier": tier,
                    "label": label, "ok": True, "error": "", "fix": "", "default_route": False}
        if self.status in BAD_STATUSES:
            return fail("license", f"The AI assistant is switched off because this license is {self.status}.",
                        "Contact Spectranox support to restore it, or enter a different key under License.",
                        "builtin")
        if mode == "offline":
            off = s["offline"]
            if off.get("source") == "local_server":
                srv = off.get("server") or {}
                if not srv.get("base_url"):
                    return fail("address", "No address is set for the other AI server.",
                                "Enter its address under Engine.", "local_server")
                return ok("local_server", "Local AI server",
                          f"{srv.get('model') or 'the first model'} on {srv['base_url']}", srv.get("model") or "")
            active = [r for r in tiers if r["active"]]
            if active:
                r = active[0]
                return ok("builtin", "On this device", f"Spectranox {r['label']} on this device",
                          demo_model_id(r["id"]), r["id"])
            if off.get("tier") not in ("auto", None, "") and off["tier"] not in self.installed:
                lab = tier_label(off["tier"])
                return fail("not_installed", f"The {lab} model is not installed.",
                            "Download it under Model size, or choose another size.", "builtin")
            return ok("builtin", "On this device", "On this device (the assistant picks a model itself)")
        p = (s.get("online") or {}).get("provider") or "spectranox"
        plabel = PROVIDER_PRESETS[p]["label"]
        if p == "spectranox":
            if not cloud_allowed(ent):
                return fail("feature", "Spectranox Cloud is not included in this license.",
                            "Choose another provider, or use the model on this device.", p)
            if not self.linked:
                return fail("cloud_link", "This device is not connected to Spectranox Cloud.",
                            "Enter your license key under Settings > License to connect this device.", p)
            if self.credits is not None and self.credits <= 0:
                return fail("credits", "There are no Spectranox Cloud credits left.",
                            "Add credits on the Spectranox website.", p)
            want = (s["providers"].get("spectranox") or {}).get("model") or "auto"
            tier = ent["max_tier"] if want == "auto" else want
            return ok(p, plabel, f"Spectranox Cloud, {tier_label(tier)} model", f"spectranox-{tier}", tier)
        if not byo_allowed(ent):
            return fail("feature", f"{plabel} is not included in this license.",
                        "Choose Spectranox Cloud, or use the model on this device.", p)
        prov = s["providers"].get(p) or {}
        if p == "custom":
            if not prov.get("base_url"):
                return fail("address", "No address is set for the custom server.",
                            "Enter its address under Online provider.", p)
        elif not self.keys.get(p):
            return fail("key", f"No API key is saved for {plabel}.", "Enter your API key under Online provider.", p)
        model = prov.get("model") or PROVIDER_PRESETS[p].get("default_model") or ""
        if not model:
            return fail("model", f"No model is chosen for {plabel}.", "Enter a model name, or use Load models.", p)
        return ok(p, plabel, f"{plabel}, {model}", model)

    def _notice_list(self):
        out = []
        for n in self.notices:
            item = dict(n)
            item["read"] = n["id"] in self.read
            out.append(item)
        out.sort(key=lambda x: (0 if (not x["read"] and x["severity"] == "critical") else 1,
                                -(parse_time(x["created"]) or 0)))
        return out

    def snapshot(self):
        ent = self._ent()
        tiers, rec = self._tiers(ent)
        notices = self._notice_list()
        lic = {"present": bool(self.key_hash), "key_hash": self.key_hash, "status": self.status,
               "reason": self.status_reason, "edition": self.edition, "expires": self.expires,
               "credits": self.credits, "plan": self.plan, "max_devices": ent["max_devices"],
               "device_blocked": False, "features": {}, "max_tier": None, "config": {},
               "cloud_linked": self.linked, "checked": iso_time(self.now - 600), "reachable": True}
        state = {"schema": 1, "built": iso_time(self.now - 600),
                 "sync": {"last_attempt": iso_time(self.now - 600), "last_ok": iso_time(self.now - 600),
                          "online": self.daemon, "source": "stream"},
                 "license": lic, "policy": {"global": {}, "license": {}, "effective": copy.deepcopy(self.policy)},
                 "releases": {"stable": copy.deepcopy(self.release)}, "notices": [], "actions": [],
                 "entitlements": ent}
        snap = empty_snapshot()
        snap.update({"daemon": self.daemon, "writable": self.writable, "scenario": self.scenario,
                     "reason": "" if self.daemon else "demo: the settings service is stopped",
                     "state": state, "ent": ent, "settings": copy.deepcopy(self.settings),
                     "secrets": self._secret_status() if self.daemon else {"unknown": True},
                     "describe": self._describe(ent, tiers), "hardware": copy.deepcopy(self.hw),
                     "recommend": {k: v for k, v in rec.items() if k != "per_tier"}, "tiers": tiers,
                     "jobs": self.jobs(), "notices": notices, "unread": unread_of(notices),
                     "policy": copy.deepcopy(self.policy),
                     "endpoints": {"buy_url": "https://spectranox.in/securityos/license",
                                   "upgrade_url": "https://spectranox.in/securityos/license",
                                   "credits_url": "https://spectranox.in/securityos/license",
                                   "docs_url": "https://spectranox.in/securityos/documentation",
                                   "support_url": "https://spectranox.in/securityos/support",
                                   "privacy_url": "https://spectranox.in/securityos/privacy"},
                     "os_version": self.os_version, "device_id": self.device_id})
        return snap

    def jobs(self):
        return [{k: v for k, v in j.items() if k != "frozen"} for j in
                sorted(self.jobs_list, key=lambda j: (j["started"], j["id"]), reverse=True)]

    def integrity(self):
        return {"ok": True, "signature_ok": True, "signature_present": True, "mismatches": [], "missing": [],
                "checked": 1874, "reason": ""}

    def tick(self):
        """Move demo downloads one step forward (the preset 37% download stays where it is)."""
        changed = False
        for job in self.jobs_list:
            if job.get("frozen") or job["stage"] not in ACTIVE_STAGES:
                continue
            changed = True
            job["updated"] = iso_time(self.now)
            if job["stage"] == "queued":
                job.update(stage="downloading", done_bytes=0, speed_bps=int(9.1 * 1024 * 1024))
            elif job["stage"] == "downloading":
                job["done_bytes"] = min(job["total_bytes"], job["done_bytes"] + job["total_bytes"] // 4)
                if job["done_bytes"] >= job["total_bytes"]:
                    job.update(stage="verifying", speed_bps=0)
            elif job["stage"] == "verifying":
                job["stage"] = "installing"
            else:
                tid = self._tier_of(job["model_id"])
                job["stage"] = "done"
                if tid:
                    self.installed[tid] = self.catalog[tid]["version"]
        return changed

    def _tier_of(self, model_id):
        for tid, cat in self.catalog.items():
            if cat["model_id"] == model_id:
                return tid
        for tid in self.installed:
            if demo_model_id(tid) == model_id:
                return tid
        return None

    # operations ------------------------------------------------------------
    def _settings_reply(self):
        ent = self._ent()
        tiers, _rec = self._tiers(ent)
        return {"settings": copy.deepcopy(self.settings), "secrets": self._secret_status(),
                "describe": self._describe(ent, tiers)}

    @staticmethod
    def _merge(base, over):
        for k, v in over.items():
            if k not in base:
                raise BackendError("bad_args", f"unknown setting {k}")
            if isinstance(base[k], dict):
                if not isinstance(v, dict):
                    raise BackendError("bad_args", f"{k} must be a group of settings")
                DemoBackend._merge(base[k], v)
            else:
                base[k] = v

    def call(self, op, args=None, timeout=30.0):
        args = args if isinstance(args, dict) else {}
        if not self.daemon and op != "policy.check":
            raise BackendError("unavailable", "the settings service is not running (demo)")
        handler = getattr(self, "_op_" + op.replace(".", "_"), None)
        if handler is None:
            raise BackendError("unknown_op", f"unknown operation {op}")
        return handler(args)

    def _op_settings_get(self, args):
        return self._settings_reply()

    def _op_settings_set(self, args):
        partial = args.get("settings")
        if not isinstance(partial, dict):
            raise BackendError("bad_args", "settings must be an object")
        new = copy.deepcopy(self.settings)
        self._merge(new, partial)
        if new["mode"] not in ("offline", "online") or new["online"]["provider"] not in PROVIDER_ORDER:
            raise BackendError("bad_args", "that value is not allowed")
        new["configured"] = True
        new["updated"] = iso_time(self.now)
        self.settings = new
        return self._settings_reply()

    def _op_settings_reset(self, args):
        self.settings = copy.deepcopy(DEFAULT_SETTINGS)
        return self._settings_reply()

    def _op_secrets_set(self, args):
        p, key = args.get("provider"), args.get("api_key")
        if p not in KEY_PROVIDERS or not isinstance(key, str):
            raise BackendError("bad_args", "provider and api_key are needed")
        key = key.strip()
        self.keys[p] = ("\u2026" + key[-4:]) if len(key) >= 12 else ("\u2026" if key else "")
        return self._secret_status()

    def _op_cloud_link(self, args):
        key = str(args.get("license_key") or "").strip().upper()
        if not LICENSE_KEY_RE.fullmatch(key):
            return {"ok": False, "reason": "That is not a license key: it has five groups of five letters "
                                           "and digits."}
        if not self.key_hash:
            return {"ok": False, "reason": "No license is activated on this device."}
        self.linked = True
        return {"ok": True, "reason": "Connected to Spectranox Cloud."}

    def _op_cloud_unlink(self, args):
        self.linked = False
        return self._secret_status()

    def _op_license_activate(self, args):
        return {"ok": False, "code": "offline",
                "reason": "Demo mode: no license server is contacted, so the key was not checked."}

    def _op_models_download(self, args):
        tid = self._tier_of(args.get("id"))
        if not tid or tid not in self.catalog:
            raise BackendError("bad_args", "not a model in the catalog")
        if not downloads_allowed(self._ent()):
            raise BackendError("denied", "model downloads are switched off for this license")
        for job in self.jobs_list:
            if job["model_id"] == args["id"] and job["stage"] in ACTIVE_STAGES:
                return {"job": job["id"]}
        self._seq += 1
        total = self.catalog[tid]["size_mb"] * 1024 * 1024
        jid = f"demo{self._seq:04d}job{tid.replace('.', '')}"
        self.jobs_list.append({"id": jid, "model_id": args["id"], "stage": "queued", "done_bytes": 0,
                               "total_bytes": total, "speed_bps": 0, "started": iso_time(self.now + self._seq),
                               "updated": iso_time(self.now), "error": "", "pid": 0, "boot": ""})
        return {"job": jid}

    def _op_models_cancel(self, args):
        for job in self.jobs_list:
            if job["id"] == args.get("job"):
                if job["stage"] in ("queued", "downloading", "verifying"):
                    job.update(stage="cancelled", error="cancelled", speed_bps=0, frozen=False)
                    return {"cancelled": True}
                return {"cancelled": False}
        raise BackendError("bad_args", "no such job")

    def _op_models_remove(self, args):
        tid = self._tier_of(args.get("id"))
        if not tid or tid not in self.installed:
            raise BackendError("bad_args", "that model is not installed")
        del self.installed[tid]
        if self.settings["offline"].get("tier") == tid:
            self.settings["offline"]["tier"] = "auto"
        return {"removed": True}

    def _op_models_use(self, args):
        tid = self._tier_of(args.get("id"))
        if not tid or tid not in self.installed:
            raise BackendError("bad_args", "that model is not installed")
        self.settings["mode"] = "offline"
        self.settings["offline"].update(source="builtin", tier=tid, model=demo_model_id(tid))
        return self._settings_reply()

    def _op_models_jobs(self, args):
        return self.jobs()

    def _op_notices_ack(self, args):
        nid = args.get("id")
        if not isinstance(nid, str) or not nid:
            raise BackendError("bad_args", "id is needed")
        self.read.add(nid)
        return {"unread": unread_of(self._notice_list())}

    def _op_update_check(self, args):
        self.checked = iso_time(self.now)
        avail = version_newer(self.release["version"], self.os_version)
        return {"available": avail, "current": self.os_version, "latest": self.release["version"],
                "meta": {"notes": self.release.get("notes", ""), "mandatory": False, "urls": [], "sig_b64": ""},
                "reason": "update available" if avail else "up to date", "source": "control",
                "checked_at": self.checked}

    def _op_update_apply(self, args):
        return {"started": True}

    def _op_ai_test(self, args):
        s = copy.deepcopy(self.settings)
        if isinstance(args.get("settings"), dict):
            try:
                self._merge(s, args["settings"])
            except BackendError:
                pass
        if s["mode"] == "offline":
            srv = s["offline"]["server"] if s["offline"]["source"] == "local_server" else None
            if srv is None:
                return {"ok": True, "latency_ms": 38, "detail": "Connected to the built-in engine in 38 ms; "
                                                                "1 models available.", "models": 1, "code": None}
            url = srv.get("base_url") or ""
            if not url:
                return {"ok": False, "code": "address", "error": "No address is set for the other AI server.",
                        "fix": "Enter its address first."}
            if "127.0.0.1" in url or "localhost" in url:
                return {"ok": True, "latency_ms": 41, "detail": f"Connected to {url} in 41 ms; 3 models available.",
                        "models": 3, "code": None}
            return {"ok": False, "latency_ms": 2003, "models": None, "code": "network",
                    "detail": f"Could not reach {url}: the connection was refused. Check that the server is "
                              "running and listens on the network."}
        p = s["online"]["provider"]
        if p == "spectranox":
            if not self.linked:
                return {"ok": False, "code": "cloud_link", "error": "This device is not connected to Spectranox "
                        "Cloud.", "fix": "Connect it with your license key first."}
            return {"ok": True, "latency_ms": 412, "detail": "Connected to Spectranox Cloud in 412 ms; "
                                                             "4 models available.", "models": 4, "code": None}
        if p in ("openai", "anthropic") and not self.keys.get(p):
            return {"ok": False, "code": "key", "error": f"No API key is saved for {PROVIDER_PRESETS[p]['label']}.",
                    "fix": "Save your API key first."}
        if p == "custom" and not s["providers"]["custom"].get("base_url"):
            return {"ok": False, "code": "address", "error": "No address is set for the custom server.",
                    "fix": "Enter its address first."}
        return {"ok": True, "latency_ms": 412, "detail": f"Connected to {PROVIDER_PRESETS[p]['label']} in 412 ms; "
                                                         "12 models available.", "models": 12, "code": None}

    def _op_ai_models(self, args):
        p = self.settings["online"]["provider"] if self.settings["mode"] == "online" else "builtin"
        names = {"spectranox": ["spectranox-4b", "spectranox-8b", "spectranox-16b", "spectranox-24b"],
                 "openai": ["gpt-5", "gpt-5-mini", "gpt-4.1"],
                 "anthropic": ["claude-opus-5-5", "claude-sonnet-5", "claude-haiku-5"],
                 "custom": ["llama3.1:8b", "qwen2.5:14b"], "builtin": ["spectranox-1-5b"]}.get(p, [])
        return [{"id": n, "label": n, "params_b": None, "size_mb": None} for n in names]

    def _op_feedback_send(self, args):
        text = args.get("text")
        if not isinstance(text, str) or not text.strip():
            raise BackendError("bad_args", "Write a few words of feedback first")
        if args.get("category") not in [c for c, _l in FEEDBACK_CATEGORIES]:
            raise BackendError("bad_args", "Choose a category")
        return {"queued": True}

    def _op_policy_check(self, args):
        policy = load_module("spectranox_policy")
        out = []
        for t in args.get("targets") or []:
            if policy is not None:
                d = policy.check_target(t, self.policy)
                out.append({"target": t, "allowed": d.allowed, "reason": d.reason, "rule": d.rule})
            else:
                out.append({"target": t, "allowed": True, "reason": "the target check is not installed",
                            "rule": None})
        return out


def make_backend(demo=None):
    if demo:
        return DemoBackend(demo)
    return LiveBackend()


# =============================================================================
# Arguments
# =============================================================================

def parse_size(text):
    m = re.fullmatch(r"\s*(\d{3,5})\s*[xX]\s*(\d{3,5})\s*", str(text or ""))
    if not m:
        raise argparse.ArgumentTypeError("use WIDTHxHEIGHT, for example 1180x740")
    return int(m.group(1)), int(m.group(2))


def parse_args(argv):
    ap = argparse.ArgumentParser(prog=PRGNAME, description="Spectranox Settings")
    ap.add_argument("--page", choices=PAGE_IDS, help="the page to show")
    ap.add_argument("--demo", choices=SCENARIOS, help="use a built-in stand-in for the settings service")
    ap.add_argument("--size", type=parse_size, help="window size WIDTHxHEIGHT")
    ap.add_argument("--quit-after", type=float, dest="quit_after", help="close after this many seconds")
    ap.add_argument("--select-tier", dest="select_tier", help="the model size tile to select, for example 4b")
    return ap.parse_args(argv)


# =============================================================================
# GTK layer (gi is imported only by main())
# =============================================================================

Gtk = Gdk = GLib = Gio = GdkPixbuf = Pango = cairo = None


def _import_gtk():
    global Gtk, Gdk, GLib, Gio, GdkPixbuf, Pango, cairo
    import gi
    gi.require_version("Gtk", "3.0")
    gi.require_version("Gdk", "3.0")
    gi.require_version("GdkPixbuf", "2.0")
    gi.require_version("Pango", "1.0")
    import cairo as _cairo
    from gi.repository import Gdk as _Gdk, GdkPixbuf as _GdkPixbuf, Gio as _Gio, GLib as _GLib, \
        Gtk as _Gtk, Pango as _Pango
    Gtk, Gdk, GLib, Gio, GdkPixbuf, Pango, cairo = _Gtk, _Gdk, _GLib, _Gio, _GdkPixbuf, _Pango, _cairo
    _define_widgets()


Clamp = None


def _define_widgets():
    """Widget subclasses, defined once GTK is loaded."""
    global Clamp

    class _Clamp(Gtk.Box):
        """The content column: exactly maxw wide (or less when the pane is narrower), like a GNOME clamp."""

        def __init__(self, maxw):
            super().__init__(orientation=Gtk.Orientation.VERTICAL)
            self.maxw = int(maxw)

        def do_get_preferred_width(self):
            minimum, _natural = Gtk.Box.do_get_preferred_width(self)
            return min(minimum, self.maxw), self.maxw
    Clamp = _Clamp


def settings_css(s):
    """The window's style, every rule scoped under .spx-settings; sizes are design px times s."""
    def px(v):
        return f"{max(1, round(v * s))}px"
    return f"""
.spx-settings {{ background-color: {PAGE_BG}; color: {TEXT}; font-family: Inter, "Noto Sans", sans-serif;
    font-size: {px(15)}; }}
.spx-settings * {{ text-shadow: none; -gtk-icon-shadow: none; box-shadow: none; }}
.spx-settings decoration {{ box-shadow: 0 0 7px rgba(0,0,0,0.65), 0 0 0 1px {SIDEBAR_LINE};
    border-radius: {px(12)}; border: none; }}
.spx-settings.solid-csd {{ box-shadow: none; padding: 0; margin: 0; border: none; border-radius: 0; }}
.spx-settings.solid-csd decoration {{ box-shadow: none; padding: 0; margin: 0; border: 1px solid {SIDEBAR_LINE};
    border-radius: 0; background-color: {PAGE_BG}; }}
.spx-settings.csd {{ border-radius: {px(12)}; }}
.spx-settings.solid-csd, .spx-settings.solid-csd headerbar, .spx-settings.solid-csd .sidebar,
.spx-settings.solid-csd .titlebar:not(headerbar) {{ border-radius: 0; }}
.spx-settings *:focus {{ outline-color: {CYAN}; outline-style: solid; outline-width: 2px; outline-offset: 2px;
    -gtk-outline-radius: {px(9)}; }}
.spx-settings headerbar {{ background-color: {PAGE_BG}; background-image: none; border: none;
    border-bottom: 1px solid {SIDEBAR_LINE}; border-radius: 0; min-height: {px(46)}; padding: 0 {px(10)}; }}
.spx-settings .titlebar:not(headerbar) {{ background-color: {PAGE_BG}; background-image: none; padding: 0;
    margin: 0; border: none; border-radius: {px(12)} {px(12)} 0 0; }}
.spx-settings .titlebar headerbar {{ margin: 0; }}
.spx-settings headerbar.side {{ background-color: {SIDEBAR_BG}; border-right: 1px solid {SIDEBAR_LINE};
    border-radius: {px(12)} 0 0 0; }}
.spx-settings headerbar.main {{ border-radius: 0 {px(12)} 0 0; }}
.spx-settings headerbar .title {{ color: {TEXT}; font-weight: 700; font-size: {px(15)}; }}
.spx-settings headerbar button.titlebutton {{ background-color: rgba(255,255,255,0.08); background-image: none;
    border: none; border-radius: 999px; color: {TEXT}; min-width: {px(26)}; min-height: {px(26)}; padding: 0; }}
.spx-settings headerbar button.titlebutton:hover {{ background-color: rgba(255,255,255,0.18); }}
.spx-settings .banner {{ background-color: rgba(255,200,87,0.12); color: {WARN}; font-size: {px(13.5)};
    border-bottom: 1px solid rgba(255,200,87,0.35); padding: {px(7)} {px(18)}; }}
.spx-settings .alert {{ background-color: rgba(255,115,133,0.10); border: 1px solid rgba(255,115,133,0.55);
    border-radius: {px(11)}; color: {ERROR}; padding: {px(12)} {px(16)}; font-size: {px(15)}; }}
.spx-settings .sidebar {{ background-color: {SIDEBAR_BG}; border-right: 1px solid {SIDEBAR_LINE};
    border-radius: 0 0 0 {px(12)}; }}
.spx-settings .sidebar list {{ background: none; border: none; }}
.spx-settings .sidebar list row {{ background: none; background-image: none; color: {TEXT}; outline-width: 0;
    border-radius: {px(8)}; min-height: {px(44)}; padding: 0 {px(12)}; margin: {px(1)} {px(8)}; }}
.spx-settings .sidebar list row:hover {{ background-color: {ROW_HOVER}; }}
.spx-settings .sidebar list row:selected, .spx-settings .sidebar list row:selected:hover {{
    background-color: {ROW_SELECTED}; color: {TEXT}; }}
.spx-settings .sidebar list row:focus {{ outline-width: 2px; outline-offset: -2px; }}
.spx-settings .sidebar .item {{ font-size: {px(15.5)}; font-weight: 500; color: {TEXT}; }}
.spx-settings .sidebar .brandsub {{ color: {SOFT}; font-size: {px(11.5)}; letter-spacing: {px(3)}; }}
.spx-settings .sidebar .brandtext {{ font-size: {px(17)}; font-weight: 700; letter-spacing: {px(2)}; }}
.spx-settings separator.group {{ background-color: {HAIR}; min-height: 1px; margin: {px(7)} {px(18)}; }}
.spx-settings .count {{ background-color: {PRIMARY}; color: {TEXT}; border-radius: 999px; font-size: {px(12.5)};
    font-weight: 700; padding: 0 {px(7)}; min-height: {px(20)}; min-width: {px(8)}; }}
.spx-settings scrolledwindow, .spx-settings viewport {{ background: none; border: none; }}
.spx-settings scrollbar {{ background: none; border: none; }}
.spx-settings scrollbar slider {{ background-color: rgba(159,179,200,0.45); border-radius: {px(4)};
    min-width: {px(5)}; min-height: {px(30)}; border: none; }}
.spx-settings .page-title {{ font-size: {px(26)}; font-weight: 700; color: {TEXT}; }}
.spx-settings .page-desc {{ color: {SOFT}; font-size: {px(15)}; }}
.spx-settings .section {{ font-size: {px(17)}; font-weight: 700; color: {TEXT}; }}
.spx-settings .card {{ background-color: {CARD_BG}; border: 1px solid {LINE}; border-radius: {px(11)}; }}
.spx-settings .row {{ min-height: {px(34)}; padding: {px(9)} {px(16)}; }}
.spx-settings .pad {{ padding: {px(14)} {px(16)}; }}
.spx-settings separator.hair {{ background-color: {HAIR}; min-height: 1px; min-width: 1px; margin: 0; }}
.spx-settings .title {{ font-size: {px(15)}; color: {TEXT}; }}
.spx-settings .bold {{ font-weight: 700; }}
.spx-settings .soft {{ color: {SOFT}; font-size: {px(13.5)}; }}
.spx-settings .value {{ color: {SOFT}; font-size: {px(15)}; }}
.spx-settings .mono {{ font-family: "JetBrains Mono", "DejaVu Sans Mono", monospace; font-size: {px(14)}; }}
.spx-settings .big {{ font-size: {px(24)}; font-weight: 700; }}
.spx-settings .good {{ color: {GOOD}; }}
.spx-settings .error {{ color: {ERROR}; }}
.spx-settings .warn {{ color: {WARN}; }}
.spx-settings .cyan {{ color: {CYAN}; }}
.spx-settings .cell {{ padding: {px(12)} {px(16)}; }}
.spx-settings .cell.next {{ border-left: 1px solid {HAIR}; }}
.spx-settings .cell-title {{ color: {SOFT}; font-size: {px(13.5)}; }}
.spx-settings .cell-value {{ font-size: {px(15)}; font-weight: 600; }}
.spx-settings .footer {{ font-size: {px(15)}; padding: {px(4)} {px(2)}; }}
.spx-settings button {{ background-image: none; text-shadow: none; }}
.spx-settings button.primary {{ background-color: {PRIMARY}; color: {TEXT}; border: none; border-radius: {px(12)};
    font-weight: 700; padding: {px(8)} {px(18)}; min-height: {px(22)}; }}
.spx-settings button.primary:hover {{ background-color: {PRIMARY_HOVER}; }}
.spx-settings button.primary:active {{ background-color: {PRIMARY_PRESSED}; }}
.spx-settings button.primary:disabled {{ opacity: 0.55; background-color: {PRIMARY}; }}
.spx-settings button.primary:disabled label {{ color: {TEXT}; }}
.spx-settings button.secondary {{ background-color: transparent; color: {TEXT}; border: 1px solid {LINE};
    border-radius: {px(12)}; font-weight: 600; padding: {px(8)} {px(16)}; min-height: {px(22)}; }}
.spx-settings button.secondary:hover {{ background-color: {ROW_HOVER}; }}
.spx-settings button.secondary:active {{ background-color: {ROW_SELECTED}; }}
.spx-settings button.secondary:disabled {{ opacity: 0.55; }}
.spx-settings button.secondary:disabled label {{ color: {TEXT}; }}
.spx-settings button.link {{ background: none; border: none; color: {CYAN}; padding: {px(2)} {px(4)};
    min-height: 0; font-weight: 500; border-radius: {px(6)}; }}
.spx-settings button.link label {{ color: {CYAN}; }}
.spx-settings button.link:hover label {{ text-decoration-line: underline; }}
.spx-settings button.link:disabled {{ opacity: 0.55; }}
.spx-settings .segmented button {{ background-color: {CARD_BG}; color: {TEXT}; border: 1px solid {LINE};
    border-radius: 0; padding: {px(8)} {px(22)}; min-height: {px(22)}; font-weight: 600; }}
.spx-settings .segmented button:first-child {{ border-radius: {px(12)} 0 0 {px(12)}; border-right: none; }}
.spx-settings .segmented button:last-child {{ border-radius: 0 {px(12)} {px(12)} 0; }}
.spx-settings .segmented button:hover {{ background-color: {ROW_HOVER}; }}
.spx-settings .segmented button:checked {{ background-color: {PRIMARY}; border-color: {PRIMARY}; color: {TEXT}; }}
.spx-settings .segmented button:disabled {{ opacity: 0.55; }}
.spx-settings .segmented button:disabled label {{ color: {TEXT}; }}
.spx-settings button.tile {{ background-color: transparent; border: 1px solid {LINE}; border-radius: {px(10)};
    padding: {px(11)} {px(13)}; color: {TEXT}; }}
.spx-settings button.tile:hover {{ background-color: {ROW_HOVER}; }}
.spx-settings button.tile.selected {{ border: 2px solid {CYAN}; padding: {px(11) if s < 1 else px(10)}
    {px(12)}; }}
.spx-settings button.tile:focus {{ outline-offset: 3px; -gtk-outline-radius: {px(12)}; }}
.spx-settings .tile-label {{ font-size: {px(22)}; font-weight: 700; }}
.spx-settings .tile-status {{ font-size: {px(13.5)}; color: {SOFT}; }}
.spx-settings .dim {{ opacity: 0.45; }}
.spx-settings .chip {{ border: 1px solid {LINE}; border-radius: {px(6)}; padding: {px(1)} {px(7)};
    font-size: {px(12.5)}; color: {SOFT}; }}
.spx-settings .chip label {{ font-size: {px(12.5)}; }}
.spx-settings .chip.blue {{ background-color: {CHIP_BLUE}; border-color: {PRIMARY}; color: {TEXT}; }}
.spx-settings .chip.cyan {{ border-color: {CYAN}; color: {CYAN}; }}
.spx-settings .chip.warn {{ border-color: rgba(255,200,87,0.55); color: {WARN}; }}
.spx-settings .chip.cloud {{ background-color: {CHIP_BLUE}; color: {TEXT}; }}
.spx-settings .pill {{ border: 1px solid {LINE}; border-radius: 999px; padding: {px(3)} {px(12)};
    font-size: {px(13.5)}; font-weight: 600; color: {SOFT}; }}
.spx-settings .pill.good {{ border-color: {GOOD}; color: {GOOD}; }}
.spx-settings .pill.warn {{ border-color: {WARN}; color: {WARN}; }}
.spx-settings .pill.error {{ border-color: {ERROR}; color: {ERROR}; }}
.spx-settings flowbox, .spx-settings flowboxchild {{ padding: 0; background: none; border: none; }}
.spx-settings entry {{ background-color: {CARD_BG}; background-image: none; border: 1px solid {LINE};
    border-radius: {px(10)}; color: {TEXT}; caret-color: {TEXT}; min-height: {px(38)}; padding: 0 {px(12)};
    font-size: {px(15)}; }}
.spx-settings entry:focus {{ border-color: {CYAN}; outline-width: 0; }}
.spx-settings entry:disabled {{ opacity: 0.55; color: {TEXT}; }}
.spx-settings entry selection {{ background-color: #1d5eff; color: {TEXT}; }}
.spx-settings entry image {{ color: {SOFT}; }}
.spx-settings .textbox {{ background-color: {CARD_BG}; border: 1px solid {LINE}; border-radius: {px(10)};
    padding: {px(8)} {px(10)}; }}
.spx-settings .textbox textview, .spx-settings .textbox textview text {{ background-color: {CARD_BG};
    color: {TEXT}; font-size: {px(15)}; }}
.spx-settings button.dropdown {{ background-color: {CARD_BG}; border: 1px solid {LINE}; border-radius: {px(10)};
    color: {TEXT}; min-height: {px(22)}; padding: {px(7)} {px(12)}; font-weight: 400; }}
.spx-settings button.dropdown:hover {{ background-color: {ROW_HOVER}; }}
.spx-settings button.dropdown:disabled {{ opacity: 0.55; }}
.spx-settings button.dropdown:disabled label {{ color: {TEXT}; }}
.spx-settings popover, .spx-settings popover.background {{ background-color: #06102a; border: 1px solid {LINE};
    border-radius: {px(10)}; padding: {px(6)}; }}
.spx-settings popover button {{ background-color: transparent; border: none; color: {TEXT}; font-weight: 400;
    padding: {px(8)} {px(14)}; border-radius: {px(7)}; }}
.spx-settings popover button:hover, .spx-settings popover button:focus {{ background-color: rgba(60,110,255,0.28); }}
.spx-settings popover button label {{ color: {TEXT}; }}
.spx-settings switch {{ background-color: {LINE}; background-image: none; border: none; border-radius: 999px;
    min-width: {px(46)}; min-height: {px(26)}; color: transparent; font-size: 1px; }}
.spx-settings switch:checked {{ background-color: {PRIMARY}; }}
.spx-settings switch:disabled {{ opacity: 0.55; }}
.spx-settings switch image {{ color: transparent; -gtk-icon-source: none; }}
.spx-settings switch slider {{ background-color: {TEXT}; background-image: none; border: none; border-radius: 999px;
    min-width: {px(20)}; min-height: {px(20)}; margin: {px(3)}; }}
.spx-settings radiobutton.rowbtn {{ padding: {px(12)} {px(16)}; border-radius: 0; }}
.spx-settings radiobutton.rowbtn:hover {{ background-color: {ROW_HOVER}; }}
.spx-settings radiobutton.rowbtn:focus {{ outline-offset: -3px; }}
.spx-settings radiobutton.rowbtn:disabled, .spx-settings checkbutton:disabled,
.spx-settings textview:disabled, .spx-settings .rating button:disabled {{ opacity: 0.55; }}
.spx-settings radio, .spx-settings check {{ background-color: transparent; background-image: none;
    border: 2px solid {SOFT}; color: transparent; min-width: {px(16)}; min-height: {px(16)}; margin-right: {px(12)}; }}
.spx-settings radio {{ border-radius: 999px; }}
.spx-settings check {{ border-radius: {px(5)}; }}
.spx-settings radio:checked, .spx-settings check:checked {{ background-color: {PRIMARY}; border-color: {PRIMARY};
    color: {TEXT}; }}
.spx-settings checkbutton label {{ color: {TEXT}; }}
.spx-settings progressbar trough {{ background-color: {LINE}; border: none; border-radius: 999px;
    min-height: {px(8)}; }}
.spx-settings progressbar progress {{ background-color: {PRIMARY}; background-image: none; border: none;
    border-radius: 999px; min-height: {px(8)}; }}
.spx-settings spinner {{ color: {SOFT}; }}
.spx-settings .sev {{ min-width: {px(3)}; border-radius: {px(2)}; }}
.spx-settings .sev.info {{ background-color: {PRIMARY}; }}
.spx-settings .sev.warning {{ background-color: {WARN}; }}
.spx-settings .sev.critical {{ background-color: {ERROR}; }}
.spx-settings .notice-title {{ font-weight: 700; font-size: {px(15)}; }}
.spx-settings .rating button {{ background-color: {CARD_BG}; border: 1px solid {LINE}; border-radius: 0;
    color: {TEXT}; min-width: {px(22)}; padding: {px(6)} {px(12)}; font-weight: 600; }}
.spx-settings .rating button:first-child {{ border-radius: {px(10)} 0 0 {px(10)}; }}
.spx-settings .rating button:last-child {{ border-radius: 0 {px(10)} {px(10)} 0; }}
.spx-settings .rating button:checked {{ background-color: {PRIMARY}; border-color: {PRIMARY}; }}
.spx-settings .rating button:disabled {{ opacity: 0.55; }}
.spx-settings tooltip {{ background-color: #06102a; border: 1px solid {LINE}; color: {TEXT}; }}
"""


def draw_icon(cr, name, size, rgba):
    """Line icons drawn on a 20 x 20 grid (the license screen's stroke style)."""
    k = size / 20.0
    cr.save()
    cr.scale(k, k)
    cr.set_source_rgba(*rgba)
    cr.set_line_width(1.6)
    cr.set_line_cap(cairo.LINE_CAP_ROUND)
    cr.set_line_join(cairo.LINE_JOIN_ROUND)

    def rrect(x, y, w, h, r):
        cr.new_sub_path()
        cr.arc(x + w - r, y + r, r, -math.pi / 2, 0)
        cr.arc(x + w - r, y + h - r, r, 0, math.pi / 2)
        cr.arc(x + r, y + h - r, r, math.pi / 2, math.pi)
        cr.arc(x + r, y + r, r, math.pi, 1.5 * math.pi)
        cr.close_path()

    def lines(*segs):
        for (x1, y1, x2, y2) in segs:
            cr.move_to(x1, y1)
            cr.line_to(x2, y2)
        cr.stroke()

    if name == "ai":
        rrect(5, 5, 10, 10, 2)
        cr.stroke()
        lines(*[(p, 2.5, p, 5) for p in (8, 12)], *[(p, 15, p, 17.5) for p in (8, 12)],
              *[(2.5, p, 5, p) for p in (8, 12)], *[(15, p, 17.5, p) for p in (8, 12)])
        rrect(8, 8, 4, 4, 1)
        cr.fill()
    elif name == "key":
        cr.arc(6.5, 13.5, 3.6, 0, 2 * math.pi)
        cr.stroke()
        lines((9.1, 10.9, 16.8, 3.2), (14.2, 5.8, 16.4, 8.0), (11.9, 8.1, 13.6, 9.8))
    elif name == "updates":
        cr.arc(10, 10, 6.6, math.radians(-50), math.radians(245))
        cr.stroke()
        ax, ay = 10 + 6.6 * math.cos(math.radians(-50)), 10 + 6.6 * math.sin(math.radians(-50))
        lines((ax, ay, ax - 3.6, ay - 0.4), (ax, ay, ax + 0.6, ay + 3.5))
    elif name == "bell":
        cr.move_to(6, 14.3)
        cr.line_to(6, 9.4)
        cr.curve_to(6, 6.6, 7.8, 4.6, 10, 4.6)
        cr.curve_to(12.2, 4.6, 14, 6.6, 14, 9.4)
        cr.line_to(14, 14.3)
        cr.stroke()
        lines((4.3, 14.3, 15.7, 14.3), (10, 2.8, 10, 4.6))
        cr.arc(10, 16.2, 1.7, 0, math.pi)
        cr.stroke()
    elif name == "target":
        cr.arc(10, 10, 6.3, 0, 2 * math.pi)
        cr.stroke()
        cr.arc(10, 10, 1.6, 0, 2 * math.pi)
        cr.fill()
        lines((10, 1.6, 10, 5.4), (10, 14.6, 10, 18.4), (1.6, 10, 5.4, 10), (14.6, 10, 18.4, 10))
    elif name == "shield":
        cr.move_to(10, 2.4)
        cr.line_to(16.2, 4.7)
        cr.line_to(16.2, 9.6)
        cr.curve_to(16.2, 13.6, 13.6, 16.4, 10, 17.9)
        cr.curve_to(6.4, 16.4, 3.8, 13.6, 3.8, 9.6)
        cr.line_to(3.8, 4.7)
        cr.close_path()
        cr.stroke()
        lines((7.3, 10.1, 9.2, 12.0), (9.2, 12.0, 12.9, 8.2))
    elif name == "info":
        cr.arc(10, 10, 7.6, 0, 2 * math.pi)
        cr.stroke()
        lines((10, 9.2, 10, 14.2))
        cr.arc(10, 6.2, 1.05, 0, 2 * math.pi)
        cr.fill()
    elif name == "download":
        lines((10, 3, 10, 12.2), (6.4, 8.8, 10, 12.4), (13.6, 8.8, 10, 12.4))
        cr.move_to(3.8, 13.4)
        cr.line_to(3.8, 16.6)
        cr.line_to(16.2, 16.6)
        cr.line_to(16.2, 13.4)
        cr.stroke()
    elif name == "cloud":
        cr.move_to(6.4, 15.6)
        cr.line_to(14.6, 15.6)
        cr.curve_to(17.0, 15.6, 18.3, 13.8, 18.1, 12.0)
        cr.curve_to(17.9, 10.3, 16.5, 9.1, 14.9, 9.2)
        cr.curve_to(14.3, 6.5, 12.2, 4.8, 9.7, 4.9)
        cr.curve_to(7.1, 5.0, 5.2, 7.0, 5.1, 9.6)
        cr.curve_to(3.2, 10.0, 2.0, 11.6, 2.2, 13.3)
        cr.curve_to(2.4, 14.7, 3.6, 15.6, 5.1, 15.6)
        cr.close_path()
        cr.stroke()
    elif name == "lock":
        rrect(4.4, 8.8, 11.2, 8.6, 2)
        cr.stroke()
        cr.move_to(7, 8.8)
        cr.line_to(7, 6.4)
        cr.arc(10, 6.4, 3, math.pi, 2 * math.pi)
        cr.line_to(13, 8.8)
        cr.stroke()
    elif name == "chevron":
        cr.move_to(5.5, 8)
        cr.line_to(10, 12.5)
        cr.line_to(14.5, 8)
        cr.stroke()
    elif name == "dot":
        cr.arc(10, 10, 4.2, 0, 2 * math.pi)
        cr.fill()
    elif name == "check":
        cr.move_to(4.4, 10.4)
        cr.line_to(8.3, 14.3)
        cr.line_to(15.6, 6.4)
        cr.stroke()
    elif name == "warning":
        cr.move_to(10, 2.8)
        cr.line_to(18, 16.6)
        cr.line_to(2, 16.6)
        cr.close_path()
        cr.stroke()
        lines((10, 7.6, 10, 11.8))
        cr.arc(10, 14.2, 0.95, 0, 2 * math.pi)
        cr.fill()
    cr.restore()


def _cls(widget, *names):
    ctx = widget.get_style_context()
    for n in names:
        if n:
            ctx.add_class(n)
    return widget


def _set_cls(widget, name, on):
    ctx = widget.get_style_context()
    if on:
        ctx.add_class(name)
    else:
        ctx.remove_class(name)


def mk_label(text="", *classes, wrap=False, xalign=0.0, selectable=False, chars=None):
    lab = Gtk.Label(label=text)
    lab.set_xalign(xalign)
    lab.set_yalign(0.5)
    if wrap:
        lab.set_line_wrap(True)
        lab.set_line_wrap_mode(Pango.WrapMode.WORD_CHAR)
        lab.set_max_width_chars(chars or 34)
    if selectable:
        lab.set_selectable(True)
        lab.set_can_focus(False)
    _cls(lab, *classes)
    return lab


def make_icon(name, size, color_from_css=True, rgba=(1, 1, 1, 0.92)):
    da = Gtk.DrawingArea()
    da.set_size_request(size, size)
    da.set_valign(Gtk.Align.CENTER)
    da.set_halign(Gtk.Align.CENTER)

    def on_draw(widget, cr):
        if color_from_css:
            c = widget.get_style_context().get_color(widget.get_state_flags())
            color = (c.red, c.green, c.blue, c.alpha)
        else:
            color = rgba
        draw_icon(cr, name, size, color)
        return False
    da.connect("draw", on_draw)
    return da


class StatusLine:
    """A spinner and one plain sentence (busy, good, error, warn, info)."""

    def __init__(self, s):
        self.box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=max(4, round(8 * s)))
        self.spin = Gtk.Spinner()
        self.label = mk_label("", "soft", wrap=True, chars=60)
        self.label.set_hexpand(True)
        self.box.pack_start(self.spin, False, False, 0)
        self.box.pack_start(self.label, True, True, 0)
        self.box.set_no_show_all(True)
        self.label.show()

    def set(self, kind, text):
        for k in ("good", "error", "warn", "cyan"):
            _set_cls(self.label, k, False)
        if kind in ("good", "error", "warn"):
            _set_cls(self.label, kind, True)
        busy = kind == "busy"
        self.spin.set_visible(busy)
        if busy:
            self.spin.start()
        else:
            self.spin.stop()
        self.label.set_text(text or "")
        self.box.set_visible(bool(text))


class Slot:
    """A container rebuilt only when its view model changes (no flicker, scroll kept)."""

    def __init__(self, box):
        self.box = box
        self.sig = None

    def update(self, sig, build):
        if sig == self.sig:
            return False
        self.sig = sig
        for child in self.box.get_children():
            self.box.remove(child)
            child.destroy()
        build(self.box)
        self.box.show_all()
        return True


class Dropdown:
    """A button that opens a popover list (styled inside the window, unlike a combo box menu)."""

    def __init__(self, s, items, on_change, placeholder="Choose"):
        self.s = s
        self.on_change = on_change
        self.value = None
        self.items = []
        self.placeholder = placeholder
        self.button = _cls(Gtk.MenuButton(), "dropdown")
        box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=round(8 * s))
        self.lab = mk_label(placeholder)
        self.lab.set_ellipsize(Pango.EllipsizeMode.END)
        box.pack_start(self.lab, True, True, 0)
        box.pack_start(make_icon("chevron", max(10, round(14 * s))), False, False, 0)
        self.button.add(box)
        self.pop = Gtk.Popover()
        self.list = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        self.pop.add(self.list)
        self.button.set_popover(self.pop)
        self.set_items(items)

    def set_items(self, items):
        self.items = list(items)
        for c in self.list.get_children():
            self.list.remove(c)
            c.destroy()
        for iid, text in self.items:
            b = Gtk.Button(label=text)
            b.get_child().set_xalign(0)
            b.connect("clicked", self._pick, iid)
            self.list.pack_start(b, False, False, 0)
        self.list.show_all()
        self.set_value(self.value)

    def _pick(self, _b, iid):
        self.pop.popdown()
        if iid != self.value:
            self.set_value(iid)
            self.on_change(iid)

    def set_value(self, iid):
        self.value = iid
        text = next((t for i, t in self.items if i == iid), None)
        self.lab.set_text(text if text is not None else self.placeholder)


class SettingsWindow:
    """The window: sidebar, one centred content column per page, header and banner."""

    def __init__(self, app, opts, demo=None):
        self.app = app
        self.opts = opts
        self.demo = demo
        self.backend = make_backend(demo)
        self.snap = None
        self.dialog_open = False
        self.writes = []
        self.selected_tier = opts.select_tier.lower() if opts.select_tier else None
        self._tier_pinned = bool(self.selected_tier)
        self._syncing = False
        self._refreshing = False
        self._pending = None
        self._mtimes = None
        self._monitors = []
        self.update_check = None
        self.integrity_started = False
        self.tile_widgets = {}
        self.tile_sig = None

        display = Gdk.Display.get_default()
        mon = display.get_primary_monitor() or display.get_monitor(0)
        geo = mon.get_geometry()
        work = mon.get_workarea()
        self.s = max(0.6, min(geo.height / 941.0, geo.width / 1672.0))
        s = self.s

        provider = Gtk.CssProvider()
        provider.load_from_data(settings_css(s).encode("utf-8"))
        Gtk.StyleContext.add_provider_for_screen(Gdk.Screen.get_default(), provider,
                                                 Gtk.STYLE_PROVIDER_PRIORITY_USER)

        self.win = Gtk.ApplicationWindow(application=app)
        self.win.set_title("Spectranox Settings")
        self.win.set_icon_name("spectranox-settings")
        _cls(self.win, "spx-settings")
        if opts.size:
            w, h = opts.size
        else:
            # The window sits between the top bar and the dock and never reaches the dock: the dock
            # hides itself as soon as a window's frame touches it, and a window that draws its own
            # header bar has an invisible border (shadow and resize edge) around what is seen. That
            # border is measured once the window is on screen (_place_once); 16 px is the first
            # guess. The dock's top edge is 100 design px above the screen's bottom edge; the
            # header bar is 48 px tall at every scale.
            self._dock_top = geo.y + geo.height - round(100 * s)
            self._free_bottom = self._dock_top - 16
            room = self._free_bottom - work.y - 48 - round(8 * s)
            w = min(round(1180 * s), work.width)
            h = min(round(740 * s), max(300, room))
        self.win.set_size_request(min(900, work.width), min(520, work.height))
        self.win.set_default_size(max(w, min(900, work.width)), max(h, min(520, work.height)))
        if not opts.size:
            self._work = work
            self.win.connect("map-event", self._place_once)
        self.win.connect("key-press-event", self._on_key)
        self._build_header()

        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        self.banner = _cls(mk_label(DAEMON_DOWN_TEXT, wrap=True, chars=120), "banner")
        self.banner.set_no_show_all(True)
        root.pack_start(self.banner, False, False, 0)
        body = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL)
        root.pack_start(body, True, True, 0)
        body.pack_start(self._build_sidebar(), False, False, 0)
        self.stack = Gtk.Stack()
        self.stack.set_transition_type(Gtk.StackTransitionType.NONE)
        self.stack.set_hexpand(True)
        body.pack_start(self.stack, True, True, 0)
        loading = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=round(10 * s))
        loading.set_halign(Gtk.Align.CENTER)
        loading.set_valign(Gtk.Align.CENTER)
        sp = Gtk.Spinner()
        sp.start()
        loading.pack_start(sp, False, False, 0)
        loading.pack_start(mk_label("Loading the settings", "soft"), False, False, 0)
        self.stack.add_named(loading, "loading")
        self.columns = {}
        for pid, title, _icon in PAGES:
            self.stack.add_named(self._page_scroller(pid), pid)
        self._build_ai(self.columns["ai"])
        self._build_license(self.columns["license"])
        self._build_updates(self.columns["updates"])
        self._build_notices(self.columns["notices"])
        self._build_targets(self.columns["targets"])
        self._build_privacy(self.columns["privacy"])
        self._build_protocols(self.columns["protocols"])
        self._build_about(self.columns["about"])
        self.win.add(root)
        self.win.show_all()
        self.stack.set_visible_child_name("loading")
        self.page = opts.page or "ai"
        self.select_sidebar(self.page)
        self.refresh()
        if isinstance(self.backend, LiveBackend):
            GLib.timeout_add(2000, self._poll_files)
            self._start_monitors()
        else:
            GLib.timeout_add(1000, self._demo_tick)

    # ------------------------------------------------------------------ helpers
    def px(self, v):
        return max(1, round(v * self.s))

    def write(self, widget, check=None):
        """Register a control that changes something: disabled (visible) without the daemon."""
        self.writes.append((widget, check))
        return widget

    def _apply_writes(self):
        snap = self.snap or {}
        ok = bool(snap.get("writable"))
        alive = []
        for w, check in self.writes:
            try:
                w.set_sensitive(ok and (check is None or bool(check(snap))))
                alive.append((w, check))
            except Exception:
                continue
        self.writes = alive

    def button(self, text, style, callback, write=True, check=None):
        b = _cls(Gtk.Button(label=text), style)
        b.set_valign(Gtk.Align.CENTER)
        if callback:
            b.connect("clicked", lambda _b: callback())
        if write:
            self.write(b, check)
        return b

    def run_bg(self, fn, done=None):
        def work():
            try:
                res = (True, fn())
            except Exception as exc:  # noqa: BLE001 - shown to the user as a sentence
                res = (False, exc)
            GLib.idle_add(self._finish_bg, done, res)
        threading.Thread(target=work, daemon=True).start()

    def _finish_bg(self, done, res):
        if done is not None:
            try:
                done(*res)
            except Exception as exc:  # noqa: BLE001
                sys.stderr.write(f"spectranox-settings: {type(exc).__name__}: {exc}\n")
        return False

    def op(self, op, args=None, status=None, busy="", done=None, refresh=True, timeout=30.0):
        """Run a backend operation in a worker; show progress and the result on *status*."""
        if status is not None and busy:
            status.set("busy", busy)

        def finished(ok, value):
            if not ok:
                if status is not None:
                    status.set("error", error_message(value))
                if getattr(value, "code", "") == "unavailable":
                    self.refresh()
                return
            if done is not None:
                done(value)
            elif status is not None:
                status.set("", "")
            if refresh:
                self.refresh()
        self.run_bg(lambda: self.backend.call(op, args or {}, timeout), finished)

    def open_url(self, url):
        if not url:
            return False
        if self.demo:
            print(f"OPEN {url}", flush=True)
            return True
        for cmd in ("xdg-open", "exo-open"):
            if shutil.which(cmd):
                try:
                    subprocess.Popen([cmd, url], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                     start_new_session=True)
                    return True
                except OSError:
                    continue
        return False

    def card(self, parent):
        c = _cls(Gtk.Box(orientation=Gtk.Orientation.VERTICAL), "card")
        parent.pack_start(c, False, False, 0)
        return c

    def section(self, parent, title):
        lab = mk_label(title, "section")
        lab.set_margin_top(self.px(28))
        lab.set_margin_bottom(self.px(10))
        parent.pack_start(lab, False, False, 0)
        return lab

    def hair(self, parent, vertical=False):
        sep = _cls(Gtk.Separator(orientation=Gtk.Orientation.VERTICAL if vertical
                                 else Gtk.Orientation.HORIZONTAL), "hair")
        parent.pack_start(sep, False, False, 0)
        return sep

    def row(self, parent, title, sub=None, control=None, sub_kind=None, first=False, mono=False):
        if not first:
            self.hair(parent)
        r = _cls(Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(16)), "row")
        left = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=self.px(2))
        left.set_valign(Gtk.Align.CENTER)
        left.set_hexpand(True)
        if mono:
            # A command the user must type exactly: monospace and selectable to copy.
            t = mk_label(title, "title", "mono", selectable=True, chars=40)
        else:
            t = mk_label(title, "title", wrap=True, chars=30)
        left.pack_start(t, False, False, 0)
        if sub:
            left.pack_start(mk_label(sub, "soft", sub_kind, wrap=True, chars=40), False, False, 0)
        r.pack_start(left, True, True, 0)
        if control is not None:
            control.set_valign(Gtk.Align.CENTER)
            r.pack_end(control, False, False, 0)
        parent.pack_start(r, False, False, 0)
        return r

    def kv(self, parent, title, value, first=False, mono=False):
        lab = mk_label(value, "value", "mono" if mono else None, xalign=1.0, wrap=True, chars=36,
                       selectable=True)
        lab.set_halign(Gtk.Align.END)
        return self.row(parent, title, control=lab, first=first)

    def chip(self, text, kind="", icon=None):
        box = _cls(Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(5)), "chip", kind)
        if icon:
            box.pack_start(make_icon(icon, self.px(13)), False, False, 0)
        box.pack_start(mk_label(text), False, False, 0)
        box.set_valign(Gtk.Align.CENTER)
        box.set_halign(Gtk.Align.START)
        return box

    def _page_scroller(self, pid):
        sw = Gtk.ScrolledWindow()
        sw.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        outer = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL)
        col = Clamp(self.px(700))
        col.set_halign(Gtk.Align.CENTER)
        col.set_hexpand(True)
        col.set_margin_top(self.px(26))
        col.set_margin_bottom(self.px(40))
        outer.pack_start(col, True, True, 0)
        sw.add(outer)
        self.columns[pid] = col
        if not hasattr(self, "scrollers"):
            self.scrollers = {}
        self.scrollers[pid] = (sw, outer)

        def on_alloc(_w, alloc):
            width = max(self.px(300), min(self.px(700), alloc.width - 2 * self.px(28)))
            if col.maxw != width:
                col.maxw = width
                GLib.idle_add(lambda: (col.queue_resize(), False)[1])
        sw.connect("size-allocate", on_alloc)
        return sw

    def reveal(self, widget, pid):
        """Scroll the page so that `widget` is on screen (after the layout has settled)."""
        def go():
            try:
                sw, outer = self.scrollers[pid]
                adj = sw.get_vadjustment()
                pos = widget.translate_coordinates(outer, 0, 0)
                if pos is None:
                    return False
                top = pos[1]
                bottom = top + widget.get_allocated_height() + self.px(18)
                view, page = adj.get_value(), adj.get_page_size()
                if bottom > view + page:
                    adj.set_value(max(0, min(bottom - page, adj.get_upper() - page)))
                elif top < view:
                    adj.set_value(max(0, top - self.px(18)))
            except Exception:
                pass
            return False
        GLib.timeout_add(60, go)

    def page_head(self, col, title, desc):
        col.pack_start(mk_label(title, "page-title"), False, False, 0)
        d = mk_label(desc, "page-desc", wrap=True, chars=60)
        d.set_margin_top(self.px(4))
        col.pack_start(d, False, False, 0)

    # ------------------------------------------------------------------ window chrome
    def _build_header(self):
        bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL)
        side = _cls(Gtk.HeaderBar(), "side")
        side.set_show_close_button(False)
        side.set_title("Spectranox Settings")
        side.set_size_request(self.px(270), -1)
        main = _cls(Gtk.HeaderBar(), "main")
        main.set_show_close_button(True)
        main.set_decoration_layout(":close")
        main.set_hexpand(True)
        bar.pack_start(side, False, False, 0)
        bar.pack_start(main, True, True, 0)
        self.win.set_titlebar(bar)

    def _build_sidebar(self):
        s = self.s
        side = _cls(Gtk.Box(orientation=Gtk.Orientation.VERTICAL), "sidebar")
        side.set_size_request(self.px(270), -1)
        brand = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(10))
        brand.set_margin_top(self.px(18))
        brand.set_margin_bottom(self.px(14))
        brand.set_margin_start(self.px(20))
        brand.set_margin_end(self.px(14))
        shield, word = asset("shield.png"), asset("wordmark.png")
        try:
            if shield:
                brand.pack_start(Gtk.Image.new_from_pixbuf(GdkPixbuf.Pixbuf.new_from_file_at_scale(
                    shield, -1, self.px(34), True)), False, False, 0)
            texts = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=self.px(5))
            texts.set_valign(Gtk.Align.CENTER)
            if word:
                img = Gtk.Image.new_from_pixbuf(GdkPixbuf.Pixbuf.new_from_file_at_scale(
                    word, self.px(168), -1, True))
                img.set_halign(Gtk.Align.START)
                texts.pack_start(img, False, False, 0)
            else:
                texts.pack_start(mk_label("SPECTRANOX", "brandtext"), False, False, 0)
            texts.pack_start(mk_label("SETTINGS", "brandsub"), False, False, 0)
            brand.pack_start(texts, False, False, 0)
        except Exception:
            brand.pack_start(mk_label("SPECTRANOX", "brandtext"), False, False, 0)
        side.pack_start(brand, False, False, 0)
        lb = Gtk.ListBox()
        lb.set_selection_mode(Gtk.SelectionMode.SINGLE)
        lb.set_activate_on_single_click(True)
        self.side_rows = {}
        for pid, title, icon in PAGES:
            row = Gtk.ListBoxRow()
            row.pid = pid
            box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(13))
            box.pack_start(make_icon(icon, self.px(20)), False, False, 0)
            box.pack_start(mk_label(title, "item"), True, True, 0)
            if pid == "notices":
                self.count_pill = _cls(mk_label("", xalign=0.5), "count")
                self.count_pill.set_valign(Gtk.Align.CENTER)
                self.count_pill.set_no_show_all(True)
                box.pack_end(self.count_pill, False, False, 0)
            row.add(box)
            lb.add(row)
            self.side_rows[pid] = row

        def header(row, before):
            if before is not None and PAGE_GROUP[row.pid] != PAGE_GROUP[before.pid]:
                if row.get_header() is None:
                    row.set_header(_cls(Gtk.Separator(orientation=Gtk.Orientation.HORIZONTAL), "group"))
            else:
                row.set_header(None)
        lb.set_header_func(header)
        lb.connect("row-selected", self._on_side_row)
        lb.connect("key-press-event", self._on_side_key)
        self.sidebar_list = lb
        side.pack_start(lb, False, False, 0)
        del s
        return side

    def _on_side_key(self, _lb, event):
        """Tab leaves the page list for the page (arrow keys move between pages, as in GNOME Settings)."""
        if event.keyval in (Gdk.KEY_Tab, Gdk.KEY_KP_Tab) and not event.state & Gdk.ModifierType.SHIFT_MASK:
            page = self.stack.get_visible_child()
            if page is not None and page.child_focus(Gtk.DirectionType.TAB_FORWARD):
                return True
        return False

    def _on_side_row(self, _lb, row):
        if row is not None:
            self.show_page(row.pid, from_sidebar=True)

    def select_sidebar(self, pid):
        row = self.side_rows.get(pid)
        if row is not None and self.sidebar_list.get_selected_row() is not row:
            self.sidebar_list.select_row(row)

    def show_page(self, pid, from_sidebar=False):
        if pid not in PAGE_IDS:
            return
        self.page = pid
        if not from_sidebar:
            self.select_sidebar(pid)
        if self.snap is not None:
            self.stack.set_visible_child_name(pid)
        if pid == "about":
            self._start_integrity()

    def _place_once(self, *_args):
        """Centre the window in the free space, once, after the window manager has mapped it.

        The window manager alone puts a new window in a corner. get_size() and move() both speak of
        the window as it is seen on screen, without the invisible shadow border around a window
        that draws its own header bar; get_size() also leaves that header bar out."""
        if getattr(self, "_placed", False):
            return False
        self._placed = True

        def place():
            try:
                width, content = self.win.get_size()
                bar = self.win.get_titlebar()
                head = bar.get_allocated_height() if bar is not None else 0   # get_size() leaves it out
                height = content + head
                work = self._work
                # The invisible border, measured: the window as the window manager sees it, minus
                # the window as it is seen.
                gdk_window = self.win.get_window()
                edge = 0
                if gdk_window is not None:
                    edge = max(0, -(-(gdk_window.get_height() - height) // 2))
                limit = self._dock_top - 2 - edge           # the lowest the visible window may reach
                gap = self.px(8)                            # kept clear under the top bar
                room = limit - work.y - gap
                if height > room:
                    content = max(360, room - head)
                    self.win.resize(width, content)
                    height = content + head
                x = work.x + max(0, (work.width - width) // 2)
                y = work.y + gap + max(0, (room - height) // 2)
                self.win.move(x, y)
            except Exception:
                pass
            return False

        GLib.idle_add(place)
        return False

    def present(self):
        self.win.present()

    def _on_key(self, _w, event):
        ctrl = bool(event.state & Gdk.ModifierType.CONTROL_MASK)
        if (event.keyval in (Gdk.KEY_q, Gdk.KEY_Q) and ctrl) or \
                (event.keyval == Gdk.KEY_Escape and not self.dialog_open):
            self.win.close()
            return True
        return False

    # ------------------------------------------------------------------ refresh
    def refresh(self, light=False):
        if self._refreshing:
            self._pending = "light" if (light and self._pending in (None, "light")) else "full"
            return
        self._refreshing = True
        backend = self.backend
        if light and self.snap is not None:
            self.run_bg(backend.jobs, self._on_jobs)
        else:
            self.run_bg(backend.snapshot, self._on_snapshot)

    def _after_refresh(self):
        self._refreshing = False
        if self._pending:
            kind, self._pending = self._pending, None
            self.refresh(light=kind == "light")

    def _on_snapshot(self, ok, value):
        if ok and isinstance(value, dict):
            self.snap = value
            self.render()
            if self.stack.get_visible_child_name() == "loading":
                self.stack.set_visible_child_name(self.page)
                if self.page == "about":
                    self._start_integrity()
        elif not ok:
            sys.stderr.write(f"spectranox-settings: could not read the settings: {value}\n")
        self._after_refresh()

    def _on_jobs(self, ok, value):
        if ok and isinstance(value, list) and self.snap is not None:
            before = {j.get("id"): j.get("stage") for j in self.snap.get("jobs") or []}
            self.snap["jobs"] = value
            finished = any(before.get(j.get("id")) in ACTIVE_STAGES and j.get("stage") not in ACTIVE_STAGES
                           for j in value)
            self._render_tiles()
            self._render_detail()
            if finished:
                self._pending = "full"
        self._after_refresh()

    def _demo_tick(self):
        if self.backend.tick():
            self.refresh(light=True)
        return True

    def _file_signature(self):
        paths = self.backend.watch_paths()
        sig = {}
        for key in ("state", "settings", "status", "socket"):
            p = paths.get(key)
            try:
                sig[key] = os.stat(p).st_mtime_ns if p else None
            except OSError:
                sig[key] = None
        # The protocol state flags, so the Emergency protocols page refreshes when a
        # lockdown is started or lifted while the window is open.
        for key, p in (("proto_armed", PROTO_ARMED), ("proto_locked", PROTO_LOCKED),
                       ("proto_carried", PROTO_CARRIED)):
            try:
                sig[key] = os.stat(p).st_mtime_ns
            except OSError:
                sig[key] = None
        jobs = {}
        folder = paths.get("jobs")
        try:
            for name in os.listdir(folder):
                if name.endswith(".json"):
                    try:
                        jobs[name] = os.stat(os.path.join(folder, name)).st_mtime_ns
                    except OSError:
                        pass
        except (OSError, TypeError):
            pass
        sig["jobs"] = jobs
        return sig

    def _poll_files(self):
        self._check_files()
        return True

    def _check_files(self):
        sig = self._file_signature()
        old, self._mtimes = self._mtimes, sig
        if old is None:
            return False
        if any(old.get(k) != sig.get(k) for k in ("state", "settings", "status", "socket",
                                                   "proto_armed", "proto_locked", "proto_carried")):
            self.refresh()
        elif old.get("jobs") != sig.get("jobs"):
            self.refresh(light=True)
        return False

    def _start_monitors(self):
        paths = self.backend.watch_paths()
        folders = {os.path.dirname(paths.get(k) or "") for k in ("state", "settings")} | {paths.get("jobs") or ""}
        for folder in folders:
            if not folder or not os.path.isdir(folder):
                continue
            try:
                mon = Gio.File.new_for_path(folder).monitor_directory(Gio.FileMonitorFlags.NONE, None)
                mon.connect("changed", lambda *_a: GLib.timeout_add(250, self._check_files))
                self._monitors.append(mon)
            except Exception:
                continue

    def render(self):
        if hasattr(self, "proto_slot"):
            self._render_protocols()   # live, and does not depend on the daemon snapshot
        snap = self.snap
        if snap is None:
            return
        self.banner.set_visible(not snap.get("daemon"))
        n = int(snap.get("unread") or 0)
        self.count_pill.set_text(str(n))
        self.count_pill.set_visible(n > 0)
        self._syncing = True
        try:
            self._render_ai()
            self._render_license()
            self._render_updates()
            self._render_notices()
            self._render_targets()
            self._render_privacy()
            self._render_about()
        finally:
            self._syncing = False
        self._apply_writes()

    @staticmethod
    def sig(*parts):
        return json.dumps(parts, sort_keys=True, default=str)

    def set_entry(self, entry, text):
        if entry.has_focus() or getattr(entry, "dirty", False):
            return
        if entry.get_text() != text:
            entry.syncing = True
            entry.set_text(text)
            entry.syncing = False

    def track(self, entry, on_commit):
        """An entry saved on Enter or when it loses the focus; refreshes never overwrite typing."""
        entry.dirty = False
        entry.syncing = False

        def changed(_e):
            if not entry.syncing:
                entry.dirty = True

        def commit(*_a):
            if entry.dirty:
                entry.dirty = False
                on_commit(entry.get_text().strip())
            return False
        entry.connect("changed", changed)
        entry.connect("activate", commit)
        entry.connect("focus-out-event", commit)
        return entry

    # ------------------------------------------------------------------ AI page
    def _build_ai(self, col):
        s = self.s
        self.page_head(col, "AI", "Choose where Spectranox AI runs, which model size it uses and which online "
                                  "provider it may call.")
        self.ai_col = col
        # What stops the AI (a suspended license, a missing key) is said at the top of the page,
        # where it is seen without scrolling; the line at the bottom of the page repeats it.
        self.ai_alert = _cls(mk_label("", wrap=True, chars=84), "alert")
        self.ai_alert.set_margin_top(self.px(18))
        self.ai_alert.set_no_show_all(True)
        col.pack_start(self.ai_alert, False, False, 0)
        seg = _cls(Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL), "segmented")
        seg.set_halign(Gtk.Align.START)
        seg.set_margin_top(self.px(22))
        self.mode_off = Gtk.RadioButton.new_with_label_from_widget(None, "On this device")
        self.mode_on = Gtk.RadioButton.new_with_label_from_widget(self.mode_off, "Online")
        for b, mode in ((self.mode_off, "offline"), (self.mode_on, "online")):
            b.set_mode(False)
            b.connect("toggled", self._on_mode, mode)
            seg.pack_start(b, False, False, 0)
        self.write(self.mode_off, lambda sn: mode_view(sn)["offline_ok"])
        self.write(self.mode_on, lambda sn: mode_view(sn)["online_ok"])
        col.pack_start(seg, False, False, 0)
        self.mode_status = StatusLine(s)
        self.mode_status.box.set_margin_top(self.px(8))
        col.pack_start(self.mode_status.box, False, False, 0)

        self.section(col, "This device")
        card = self.card(col)
        grid = Gtk.Grid()
        grid.set_column_homogeneous(True)
        self.hw_cells = []
        for i, title in enumerate(("Graphics", "Memory", "Processor")):
            cell = _cls(Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=self.px(3)), "cell",
                        "next" if i else None)
            t = mk_label(title, "cell-title")
            v = mk_label("", "cell-value", wrap=True, chars=18)
            n = mk_label("", "soft", wrap=True, chars=18)
            for w in (t, v, n):
                cell.pack_start(w, False, False, 0)
            grid.attach(cell, i, 0, 1, 1)
            self.hw_cells.append((v, n))
        card.pack_start(grid, False, False, 0)
        self.hair(card)
        lines = _cls(Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=self.px(8)), "pad")
        self.hw_storage = mk_label("", "title", wrap=True, chars=60)
        self.hw_rec = mk_label("", "soft", wrap=True, chars=60)
        self.hw_gpu = mk_label("", "soft", "warn", wrap=True, chars=60)
        for w in (self.hw_storage, self.hw_rec, self.hw_gpu):
            lines.pack_start(w, False, False, 0)
        card.pack_start(lines, False, False, 0)

        self.section(col, "Model size")
        card = self.card(col)
        self.tiles_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        self.tiles_box.set_margin_start(self.px(14))
        self.tiles_box.set_margin_end(self.px(14))
        self.tiles_box.set_margin_top(self.px(14))
        self.tiles_box.set_margin_bottom(self.px(14))
        card.pack_start(self.tiles_box, False, False, 0)
        self.hair(card)
        strip = _cls(Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=self.px(10)), "pad")
        self.detail_strip = strip
        top = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(16))
        left = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=self.px(4))
        left.set_hexpand(True)
        self.detail_title = mk_label("", "title", "bold", wrap=True, chars=40)
        self.detail_lines = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=self.px(3))
        left.pack_start(self.detail_title, False, False, 0)
        left.pack_start(self.detail_lines, False, False, 0)
        self.detail_actions = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(8))
        self.detail_actions.set_valign(Gtk.Align.CENTER)
        top.pack_start(left, True, True, 0)
        top.pack_end(self.detail_actions, False, False, 0)
        strip.pack_start(top, False, False, 0)
        self.prog_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=self.px(6))
        self.prog_box.set_no_show_all(True)
        self.prog_bar = Gtk.ProgressBar()
        self.prog_text = mk_label("", "soft")
        self.prog_bar.show()
        self.prog_text.show()
        self.prog_box.pack_start(self.prog_bar, False, False, 0)
        self.prog_box.pack_start(self.prog_text, False, False, 0)
        strip.pack_start(self.prog_box, False, False, 0)
        self.detail_status = StatusLine(s)
        strip.pack_start(self.detail_status.box, False, False, 0)
        card.pack_start(strip, False, False, 0)
        self.detail_lines_slot = Slot(self.detail_lines)
        self.detail_actions_slot = Slot(self.detail_actions)

        # Engine (mode: on this device)
        self.engine_section = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        col.pack_start(self.engine_section, False, False, 0)
        self.section(self.engine_section, "Engine")
        card = self.card(self.engine_section)
        self.engine_radios = {}
        prev = None
        for i, (sid, title, sub) in enumerate((
                ("auto", "Automatic", "The built-in engine, or the host's engine when this is a virtual machine."),
                ("builtin", "Built-in engine only", "Ollama on this computer, at 127.0.0.1:11434."),
                ("local_server", "Another server on this machine or network",
                 "An Ollama or OpenAI-compatible server on this computer or your local network."))):
            if i:
                self.hair(card)
            rb = self._radio_row(card, prev, title, sub)
            rb.connect("toggled", self._on_engine, sid)
            self.write(rb, (lambda sn: engine_view(sn)["server_allowed"]) if sid == "local_server" else None)
            self.engine_radios[sid] = rb
            prev = rb
        self.server_form = _cls(Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=self.px(10)), "pad")
        self.server_form.set_margin_start(self.px(30))
        self.server_form.set_no_show_all(True)
        g = Gtk.Grid()
        g.set_column_spacing(self.px(12))
        g.set_row_spacing(self.px(10))
        self.srv_url = self.track(Gtk.Entry(), lambda v: self._save({"offline": {"server": {"base_url": v}}},
                                                                    self.srv_status))
        self.srv_url.set_placeholder_text("http://192.168.1.20:11434")
        self.srv_url.set_hexpand(True)
        self.srv_kind = Dropdown(s, (("ollama", "Ollama"), ("openai", "OpenAI-compatible")),
                                 lambda v: self._save({"offline": {"server": {"kind": v}}}, self.srv_status))
        self.srv_model = self.track(Gtk.Entry(), lambda v: self._save({"offline": {"server": {"model": v}}},
                                                                      self.srv_status))
        self.srv_model.set_placeholder_text("Empty: the server's first chat model")
        for r, (label, widget) in enumerate((("Address", self.srv_url), ("Kind", self.srv_kind.button),
                                             ("Model", self.srv_model))):
            g.attach(mk_label(label, "title"), 0, r, 1, 1)
            g.attach(widget, 1, r, 1, 1)
            self.write(widget)
        self.server_form.pack_start(g, False, False, 0)
        trow = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(12))
        self.srv_status = StatusLine(s)
        trow.pack_start(self.button("Test", "secondary", self._test_server, write=True), False, False, 0)
        trow.pack_start(self.srv_status.box, True, True, 0)
        self.server_form.pack_start(trow, False, False, 0)
        for w in g.get_children() + [trow, g]:
            w.show_all()
        card.pack_start(self.server_form, False, False, 0)

        # Online provider (mode: online)
        self.online_section = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        col.pack_start(self.online_section, False, False, 0)
        self.section(self.online_section, "Online provider")
        card = self.card(self.online_section)
        self.prov_radios, self.prov_subs, self.prov_forms = {}, {}, {}
        prev = None
        for i, pid in enumerate(PROVIDER_ORDER):
            if i:
                self.hair(card)
            rb = self._radio_row(card, prev, PROVIDER_PRESETS[pid]["label"], " ")
            self.prov_subs[pid] = rb.sub_label
            rb.connect("toggled", self._on_provider, pid)
            self.write(rb, lambda sn, p=pid: next((r["enabled"] for r in provider_rows(sn) if r["id"] == p), False))
            self.prov_radios[pid] = rb
            prev = rb
            form = self._provider_form(pid)
            card.pack_start(form, False, False, 0)
            self.prov_forms[pid] = form
        self.hair(card)
        self.fallback = Gtk.Switch()
        self.fallback.connect("state-set", self._on_fallback)
        self.write(self.fallback)
        self.row(card, "If the online model cannot be reached, use the model on this device",
                 control=self.fallback, first=True)

        self.footer = mk_label("", "footer", wrap=True, chars=70)
        self.footer.set_margin_top(self.px(26))
        col.pack_start(self.footer, False, False, 0)

    def _radio_row(self, card, prev, title, sub):
        rb = _cls(Gtk.RadioButton.new_from_widget(prev), "rowbtn")
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=self.px(2))
        box.pack_start(mk_label(title, "title", wrap=True, chars=40), False, False, 0)
        sub_label = mk_label(sub, "soft", wrap=True, chars=50)
        box.pack_start(sub_label, False, False, 0)
        rb.add(box)
        rb.sub_label = sub_label
        card.pack_start(rb, False, False, 0)
        return rb

    def _provider_form(self, pid):
        s = self.s
        form = _cls(Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=self.px(10)), "pad")
        form.set_margin_start(self.px(30))
        form.set_no_show_all(True)
        f = {"box": form}
        if pid == "spectranox":
            f["connect"] = self.button("Connect with your license key", "primary", self._connect_cloud,
                                       check=lambda sn: cloud_allowed(_ent(sn)))
            f["connect"].set_halign(Gtk.Align.START)
            form.pack_start(f["connect"], False, False, 0)
            row = Gtk.Grid()
            row.set_column_spacing(self.px(12))
            row.attach(mk_label("Model size", "title"), 0, 0, 1, 1)
            f["tier"] = Dropdown(s, (), lambda v: self._save({"providers": {"spectranox": {"model": v}}},
                                                              f["status"]))
            f["tier"].button.set_size_request(self.px(300), -1)
            f["tier"].button.set_halign(Gtk.Align.START)
            self.write(f["tier"].button)
            row.attach(f["tier"].button, 1, 0, 1, 1)
            f["tier_row"] = row
            form.pack_start(row, False, False, 0)
        else:
            g = Gtk.Grid()
            g.set_column_spacing(self.px(12))
            g.set_row_spacing(self.px(10))
            r = 0
            if pid == "custom":
                f["url"] = self.track(Gtk.Entry(), lambda v: self._save(
                    {"providers": {"custom": {"base_url": v}}}, f["status"]))
                f["url"].set_placeholder_text("https://ai.example.com/v1")
                f["url"].set_hexpand(True)
                self.write(f["url"])
                g.attach(mk_label("Address", "title"), 0, r, 1, 1)
                g.attach(f["url"], 1, r, 2, 1)
                r += 1
            key_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(8))
            f["saved"] = mk_label("", "value")
            f["replace"] = self.button("Replace", "link", lambda p=pid: self._replace_key(p))
            f["key"] = Gtk.Entry()
            f["key"].set_visibility(False)
            f["key"].set_input_purpose(Gtk.InputPurpose.PASSWORD)
            f["key"].set_placeholder_text("Paste your API key" if pid != "custom" else "API key, if the server needs one")
            f["key"].set_hexpand(True)
            f["key"].connect("activate", lambda _e, p=pid: self._save_key(p))
            self.write(f["key"])
            f["save_key"] = self.button("Save key", "secondary", lambda p=pid: self._save_key(p))
            for w in (f["saved"], f["replace"], f["key"], f["save_key"]):
                key_box.pack_start(w, w is f["key"], w is f["key"], 0)
            g.attach(mk_label("API key", "title"), 0, r, 1, 1)
            g.attach(key_box, 1, r, 2, 1)
            r += 1
            f["model"] = self.track(Gtk.Entry(), lambda v, p=pid: self._save({"providers": {p: {"model": v}}},
                                                                             f["status"]))
            f["model"].set_hexpand(True)
            preset = PROVIDER_PRESETS[pid].get("default_model") or ""
            f["model"].set_placeholder_text(f"Default: {preset}" if preset else "Model name")
            self.write(f["model"])
            f["load"] = self.button("Load models", "secondary", lambda p=pid: self._load_models(p))
            g.attach(mk_label("Model", "title"), 0, r, 1, 1)
            g.attach(f["model"], 1, r, 1, 1)
            g.attach(f["load"], 2, r, 1, 1)
            r += 1
            f["list"] = Dropdown(s, (), lambda v, p=pid: self._pick_model(p, v), placeholder="Choose a model")
            f["list"].button.set_no_show_all(True)
            f["list"].button.get_child().show_all()
            g.attach(f["list"].button, 1, r, 2, 1)
            f["mstatus"] = StatusLine(s)
            g.attach(f["mstatus"].box, 1, r + 1, 2, 1)
            form.pack_start(g, False, False, 0)
            g.show_all()
            f["key_box"] = key_box
        trow = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(12))
        f["status"] = StatusLine(s)
        trow.pack_start(self.button("Test connection", "secondary", lambda p=pid: self._test_provider(p)),
                        False, False, 0)
        trow.pack_start(f["status"].box, True, True, 0)
        form.pack_start(trow, False, False, 0)
        for child in form.get_children():
            child.show_all()
        f["status"].box.hide()
        if "list" in f:
            f["list"].button.hide()
        setattr(self, f"form_{pid}", f)
        return form

    # AI page actions --------------------------------------------------------
    def _save(self, partial, status=None):
        self.op("settings.set", {"settings": partial}, status=status or self.mode_status, busy="Saving",
                done=lambda _v: (status or self.mode_status).set("", ""))

    def _on_mode(self, button, mode):
        if self._syncing or not button.get_active():
            return
        self._save({"mode": mode}, self.mode_status)

    def _on_engine(self, button, source):
        if self._syncing or not button.get_active():
            return
        self.server_form.set_visible(source == "local_server")
        self._save({"offline": {"source": source}}, self.srv_status)

    def _on_provider(self, button, pid):
        if self._syncing or not button.get_active():
            return
        for p, form in self.prov_forms.items():
            form.set_visible(p == pid)
        f = getattr(self, f"form_{pid}")
        self._save({"online": {"provider": pid}}, f["status"])

    def _on_fallback(self, _sw, state):
        if not self._syncing:
            self._save({"online": {"fallback_offline": bool(state)}}, self.mode_status)
        return False

    def _replace_key(self, pid):
        f = getattr(self, f"form_{pid}")
        f["replacing"] = True
        self._render_provider_key(pid)
        f["key"].grab_focus()

    def _save_key(self, pid):
        f = getattr(self, f"form_{pid}")
        key = f["key"].get_text().strip()
        f["key"].set_text("")              # the key is not kept in the window
        if not key:
            f["status"].set("error", "Paste an API key first.")
            return

        def done(_v):
            f["replacing"] = False
            f["status"].set("good", "The API key was saved.")
        self.op("secrets.set", {"provider": pid, "api_key": key}, status=f["status"], busy="Saving the key",
                done=done)

    def _load_models(self, pid):
        f = getattr(self, f"form_{pid}")

        def done(value):
            items = models_list(value)
            if not items:
                f["mstatus"].set("warn", "The provider did not list any models.")
                return
            f["list"].set_items(items)
            f["list"].set_value(None)
            f["list"].button.show()
            f["mstatus"].set("good", f"{plural(len(items), 'model')} found: choose one from the list.")
        self.op("ai.models", {}, status=f["mstatus"], busy="Loading the models", done=done, refresh=False,
                timeout=40.0)

    def _pick_model(self, pid, value):
        f = getattr(self, f"form_{pid}")
        f["model"].syncing = True
        f["model"].set_text(value)
        f["model"].syncing = False
        f["model"].dirty = False
        self._save({"providers": {pid: {"model": value}}}, f["status"])

    def _test_provider(self, pid):
        f = getattr(self, f"form_{pid}")
        partial = {"mode": "online", "online": {"provider": pid}}
        if pid in KEY_PROVIDERS:
            prov = {"model": f["model"].get_text().strip()}
            if pid == "custom":
                prov["base_url"] = f["url"].get_text().strip()
            partial["providers"] = {pid: prov}
        self.op("ai.test", {"settings": partial}, status=f["status"], busy="Testing the connection",
                done=lambda v: f["status"].set(*reversed(test_result_view(v))), refresh=False, timeout=45.0)

    def _test_server(self):
        partial = {"mode": "offline", "offline": {"source": "local_server", "server": {
            "base_url": self.srv_url.get_text().strip(), "kind": self.srv_kind.value or "ollama",
            "model": self.srv_model.get_text().strip()}}}
        self.op("ai.test", {"settings": partial}, status=self.srv_status, busy="Testing the server",
                done=lambda v: self.srv_status.set(*reversed(test_result_view(v))), refresh=False, timeout=45.0)

    def _connect_cloud(self, status=None):
        status = status or getattr(self, "form_spectranox")["status"]

        def on_key(key):
            def done(value):
                if isinstance(value, dict) and value.get("ok"):
                    status.set("good", sentence(value.get("reason") or "Connected to Spectranox Cloud"))
                else:
                    status.set("error", sentence((value or {}).get("reason") or "The key was not accepted"))
            self.op("cloud.link", {"license_key": key}, status=status, busy="Connecting", done=done)
        self.ask_key("Connect to Spectranox Cloud",
                     "Enter the license key of this device. It is checked against the activated license and is "
                     "not stored in this window.", "Connect", on_key)

    def _tile_action(self, action, model_id):
        st = self.detail_status
        if action == "use":
            self.op("models.use", {"id": model_id}, status=st, busy="Switching the model",
                    done=lambda _v: st.set("good", "Spectranox AI now uses this model."))
        elif action == "download":
            self.op("models.download", {"id": model_id}, status=st, busy="Starting the download",
                    done=lambda _v: st.set("", ""))
        elif action == "remove":
            self.op("models.remove", {"id": model_id}, status=st, busy="Removing the model",
                    done=lambda _v: st.set("good", "The model was removed from this device."))
        elif action == "upgrade":
            if not self.open_url((self.snap or {}).get("endpoints", {}).get("upgrade_url")):
                st.set("error", "No web browser could be opened.")
        elif action == "cancel":
            job = active_job(model_id, (self.snap or {}).get("jobs"))
            if job:
                self.op("models.cancel", {"job": job.get("id")}, status=st, busy="Cancelling",
                        done=lambda _v: st.set("", ""))

    def _on_tile(self, _btn, tid):
        self.selected_tier = tid
        self._tier_pinned = True
        for t, w in self.tile_widgets.items():
            _set_cls(w["button"], "selected", t == tid)
        self.detail_status.set("", "")
        self._render_detail()
        # The chosen size's details and its button are under the grid: bring them on screen.
        strip = getattr(self, "detail_strip", None)
        if strip is not None:
            self.reveal(strip, "ai")

    # AI page rendering ------------------------------------------------------
    def _render_ai(self):
        snap = self.snap
        mv = mode_view(snap)
        (self.mode_on if mv["mode"] == "online" else self.mode_off).set_active(True)
        hv = hardware_view(snap.get("hardware"), snap.get("recommend"), snap.get("tiers") or TIERS)
        for (v, n), cell in zip(self.hw_cells, hv["cells"]):
            v.set_text(cell["value"])
            n.set_text(cell["note"])
            n.set_visible(bool(cell["note"]))
            _set_cls(n, "good", cell["note"] == "Runs AI")
        self.hw_storage.set_text(hv["storage"])
        self.hw_rec.set_text(hv["recommendation"])
        self.hw_rec.set_visible(bool(hv["recommendation"]))
        self.hw_gpu.set_text(hv["gpu_note"])
        self.hw_gpu.set_visible(bool(hv["gpu_note"]))
        tiers = snap.get("tiers") or []
        ids = tier_ids(tiers)
        if not self._tier_pinned or self.selected_tier not in ids:
            self.selected_tier = default_tier(tiers, snap.get("jobs"), self.selected_tier if self._tier_pinned
                                              else None)
        self._render_tiles()
        self._render_detail()
        ev = engine_view(snap)
        self.engine_section.set_visible(mv["mode"] == "offline")
        self.engine_radios[ev["source"]].set_active(True)
        self.server_form.set_visible(ev["source"] == "local_server")
        self.server_form.set_sensitive(ev["server_allowed"])
        self.set_entry(self.srv_url, ev["base_url"])
        self.set_entry(self.srv_model, ev["model"])
        self.srv_kind.set_value(ev["kind"])
        self.online_section.set_visible(mv["mode"] == "online")
        rows = provider_rows(snap)
        for r in rows:
            self.prov_subs[r["id"]].set_text(r["sub"])
            for k in ("warn",):
                _set_cls(self.prov_subs[r["id"]], k, r["kind"] == k)
            if r["selected"]:
                self.prov_radios[r["id"]].set_active(True)
        for r in rows:
            self.prov_forms[r["id"]].set_visible(r["selected"] and mv["mode"] == "online")
            self.prov_forms[r["id"]].set_sensitive(r["enabled"])
            self._render_provider(r)
        s = snap.get("settings") or {}
        self.fallback.set_active(bool((s.get("online") or {}).get("fallback_offline", True)))
        text, kind = footer_view(snap.get("describe"))
        self.footer.set_text(text)
        _set_cls(self.footer, "error", kind == "error")
        self.ai_alert.set_text(text if kind == "error" else "")
        self.ai_alert.set_visible(kind == "error")
        # With "Online" chosen, the provider is what the user came for: it goes right under the
        # switch. With "On this device" it stays after the engine card.
        try:
            kids = self.ai_col.get_children()
            anchor = self.mode_status.box if mv["mode"] == "online" else self.engine_section
            at, have = kids.index(anchor), kids.index(self.online_section)
            if have != at + 1:
                # reorder_child counts positions after the child has been taken out
                self.ai_col.reorder_child(self.online_section, at if have < at else at + 1)
        except (ValueError, AttributeError):
            pass

    def _render_provider(self, r):
        pid = r["id"]
        f = getattr(self, f"form_{pid}")
        snap = self.snap
        if pid == "spectranox":
            f["connect"].set_visible(not r["linked"])
            ent = _ent(snap)
            ids = tier_ids(snap.get("tiers") or TIERS)
            cap = ent.get("max_tier") if ent.get("max_tier") in ids else (ids[-1] if ids else None)
            items = [("auto", f"Automatic (largest in your edition, {tier_label(cap)})")]
            if cap in ids:
                items += [(t, tier_label(t, snap.get("tiers") or TIERS)) for t in ids[:ids.index(cap) + 1]]
            if items != f["tier"].items:
                f["tier"].set_items(items)
            f["tier"].set_value(((snap.get("settings") or {}).get("providers", {}).get("spectranox") or {})
                                .get("model") or "auto")
            f["tier_row"].set_visible(r["linked"])
            return
        prov = ((snap.get("settings") or {}).get("providers") or {}).get(pid) or {}
        self.set_entry(f["model"], str(prov.get("model") or ""))
        if pid == "custom":
            self.set_entry(f["url"], str(prov.get("base_url") or ""))
        self._render_provider_key(pid, r.get("key"))

    def _render_provider_key(self, pid, info=None):
        f = getattr(self, f"form_{pid}")
        if info is None:
            info = next((r.get("key") for r in provider_rows(self.snap) if r["id"] == pid), None) or {}
        hint = key_hint_text(info)
        if info.get("unknown"):
            hint = "Saved keys cannot be read while the settings service is stopped"
        show_saved = bool(hint) and not f.get("replacing")
        f["saved"].set_text(hint)
        f["saved"].set_visible(show_saved)
        f["replace"].set_visible(show_saved and not info.get("unknown"))
        f["key"].set_visible(not show_saved)
        f["save_key"].set_visible(not show_saved)

    def _render_tiles(self):
        snap = self.snap
        ent = _ent(snap)
        tiers = snap.get("tiers") or []
        views = [tile_view(r, ent, snap.get("editions"), tiers, snap.get("jobs"), self.selected_tier)
                 for r in tiers]
        struct = self.sig([{k: v for k, v in tv.items() if k not in ("status", "selected")} for tv in views],
                          snap.get("writable"))
        if struct == self.tile_sig and set(self.tile_widgets) == {v["id"] for v in views}:
            for v in views:
                w = self.tile_widgets[v["id"]]
                if w["status"].get_text() != v["status"]:
                    w["status"].set_text(v["status"])
                _set_cls(w["button"], "selected", v["selected"])
            return
        focused = next((t for t, w in self.tile_widgets.items() if w["button"].has_focus()), None)
        self.tile_sig = struct
        for child in self.tiles_box.get_children():
            self.tiles_box.remove(child)
            child.destroy()
        self.tile_widgets = {}
        if not views:
            self.tiles_box.pack_start(mk_label("The model sizes could not be read.", "soft"), False, False, 0)
            self.tiles_box.show_all()
            return
        grid = Gtk.Grid()
        grid.set_column_homogeneous(True)
        grid.set_row_homogeneous(True)
        grid.set_column_spacing(self.px(12))
        grid.set_row_spacing(self.px(12))
        for i, v in enumerate(views):
            grid.attach(self._tile(v), i % 3, i // 3, 1, 1)
        self.tiles_box.pack_start(grid, False, False, 0)
        self.tiles_box.show_all()
        if focused in self.tile_widgets:
            self.tile_widgets[focused]["button"].grab_focus()

    def _tile(self, v):
        btn = _cls(Gtk.Button(), "tile", "selected" if v["selected"] else None)
        btn.set_relief(Gtk.ReliefStyle.NONE)
        if v.get("tooltip"):
            btn.set_tooltip_text(v["tooltip"])
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=self.px(6))
        if v["dim"]:
            _cls(box, "dim")
        top = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(8))
        top.pack_start(mk_label(v["label"], "tile-label"), False, False, 0)
        if v["lock"]:
            top.pack_start(make_icon("lock", self.px(16)), False, False, 0)
        if v["where"]:
            top.pack_end(self.chip(v["where"]["text"], "cloud" if v["where"]["icon"] == "cloud" else "",
                                   v["where"]["icon"]), False, False, 0)
        box.pack_start(top, False, False, 0)
        status = mk_label(v["status"], "tile-status", wrap=True, chars=22)
        box.pack_start(status, False, False, 0)
        if v["note"]:
            box.pack_start(mk_label(v["note"], "tile-status", wrap=True, chars=22), False, False, 0)
        chips = []
        if v["badge"]:
            chips.append(self.chip(v["badge"]["text"], v["badge"]["kind"]))
        if v["recommended"]:
            chips.append(self.chip("Recommended", "cyan"))
        if chips:
            fb = Gtk.FlowBox()
            fb.set_selection_mode(Gtk.SelectionMode.NONE)
            fb.set_column_spacing(self.px(6))
            fb.set_row_spacing(self.px(6))
            fb.set_max_children_per_line(3)
            fb.set_homogeneous(False)
            fb.set_can_focus(False)
            for c in chips:
                fb.add(c)
            for child in fb.get_children():
                child.set_can_focus(False)
            fb.set_valign(Gtk.Align.END)
            box.pack_end(fb, False, False, 0)
        btn.add(box)
        btn.connect("clicked", self._on_tile, v["id"])
        self.tile_widgets[v["id"]] = {"button": btn, "status": status}
        return btn

    def _render_detail(self):
        snap = self.snap
        row = next((r for r in snap.get("tiers") or [] if r.get("id") == self.selected_tier), None)
        if row is None:
            self.detail_title.set_text("")
            self.prog_box.hide()
            self.detail_lines_slot.update(self.sig(None), lambda b: None)
            self.detail_actions_slot.update(self.sig(None), lambda b: None)
            return
        dv = detail_view(row, _ent(snap), snap.get("endpoints"), snap.get("jobs"), bool(snap.get("writable")))
        self.detail_title.set_text(dv["title"])

        def build_lines(box):
            for text, kind in dv["lines"]:
                box.pack_start(mk_label(text, "soft" if kind == "info" else "soft", kind if kind != "info" else None,
                                        wrap=True, chars=56), False, False, 0)
        self.detail_lines_slot.update(self.sig(dv["lines"]), build_lines)

        def build_actions(box):
            for a in dv["actions"]:
                b = self.button(a["label"], a["style"], (lambda act=a["id"], mid=dv["model_id"]:
                                                         self._tile_action(act, mid)), write=False)
                b.set_sensitive(a["enabled"])
                box.pack_start(b, False, False, 0)
        self.detail_actions_slot.update(self.sig(dv["actions"], dv["model_id"]), build_actions)
        prog = dv["progress"]
        if prog:
            self.prog_bar.set_fraction(prog["fraction"])
            self.prog_text.set_text(prog["text"])
            self.prog_box.show()
        else:
            self.prog_box.hide()

    # ------------------------------------------------------------------ dialogs
    def ask_key(self, title, text, button, on_key):
        dlg = Gtk.Dialog(transient_for=self.win, modal=True)
        dlg.set_title(title)
        _cls(dlg, "spx-settings")
        dlg.set_default_size(self.px(560), -1)
        area = dlg.get_content_area()
        area.set_spacing(self.px(12))
        for side in ("start", "end", "top", "bottom"):
            getattr(area, f"set_margin_{side}")(self.px(22))
        area.pack_start(mk_label(title, "section"), False, False, 0)
        area.pack_start(mk_label(text, "soft", wrap=True, chars=50), False, False, 0)
        entry = Gtk.Entry()
        entry.set_placeholder_text("XXXXX-XXXXX-XXXXX-XXXXX-XXXXX")
        entry.set_activates_default(True)
        area.pack_start(entry, False, False, 0)
        cancel = dlg.add_button("Cancel", Gtk.ResponseType.CANCEL)
        ok = dlg.add_button(button, Gtk.ResponseType.OK)
        _cls(cancel, "secondary")
        _cls(ok, "primary")
        dlg.set_default_response(Gtk.ResponseType.OK)
        self.dialog_open = True

        def response(d, resp):
            key = entry.get_text().strip()
            entry.set_text("")
            self.dialog_open = False
            d.destroy()
            if resp == Gtk.ResponseType.OK and key:
                on_key(key)
        dlg.connect("response", response)
        dlg.show_all()
        entry.grab_focus()

    # ------------------------------------------------------------------ License page
    def _build_license(self, col):
        self.page_head(col, "License", "Your edition, your credits and the connection to Spectranox Cloud.")
        self.lic_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        col.pack_start(self.lic_box, False, False, 0)
        self.lic_slot = Slot(self.lic_box)
        self.lic_status = StatusLine(self.s)
        self.lic_status.box.set_margin_top(self.px(12))
        col.pack_start(self.lic_status.box, False, False, 0)

    def _render_license(self):
        snap = self.snap
        lv = license_view(snap)
        eps = snap.get("endpoints") or {}
        writable = bool(snap.get("writable"))

        def build(box):
            box.set_margin_top(self.px(22))
            card = self.card(box)
            head = _cls(Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(12)), "pad")
            head.pack_start(mk_label(lv["edition"], "big", wrap=True, chars=24), True, True, 0)
            pill = _cls(mk_label(lv["pill"]["text"], xalign=0.5), "pill", lv["pill"]["kind"])
            pill.set_valign(Gtk.Align.CENTER)
            head.pack_end(pill, False, False, 0)
            card.pack_start(head, False, False, 0)
            for title, value in lv["rows"]:
                self.kv(card, title, value, mono=title in ("License", "Device ID"))
            self.section(box, "Credits")
            card = self.card(box)
            row = _cls(Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(16)), "pad")
            left = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=self.px(2))
            line = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(8))
            line.pack_start(mk_label(lv["credits"]["text"], "big", "warn" if lv["credits"]["low"] else None),
                            False, False, 0)
            if lv["credits"]["unit"]:
                u = mk_label(lv["credits"]["unit"], "soft")
                u.set_valign(Gtk.Align.END)
                u.set_margin_bottom(self.px(4))
                line.pack_start(u, False, False, 0)
            left.pack_start(line, False, False, 0)
            left.pack_start(mk_label(lv["credits"]["sub"], "soft", wrap=True, chars=44), False, False, 0)
            row.pack_start(left, True, True, 0)
            buy = self.button("Buy credits", "secondary", lambda: self.open_url(eps.get("credits_url")), write=False)
            buy.set_sensitive(bool(eps.get("credits_url")))
            row.pack_end(buy, False, False, 0)
            card.pack_start(row, False, False, 0)
            self.section(box, "Spectranox Cloud")
            card = self.card(box)
            c = lv["cloud"]
            if c["linked"]:
                ctl = self.button("Disconnect", "secondary", self._disconnect_cloud, write=False)
                ctl.set_sensitive(writable)
            else:
                ctl = self.button("Connect", "primary", lambda: self._connect_cloud(self.lic_status), write=False)
                ctl.set_sensitive(writable and c["allowed"] and c["present"])
            self.row(card, c["text"], c["sub"], control=ctl, first=True,
                     sub_kind=None)
            actions = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(10))
            actions.set_margin_top(self.px(24))
            other = self.button("Enter a license key", "secondary", self._activate_key, write=False)
            other.set_sensitive(writable)
            buyl = self.button("Buy or upgrade", "primary", lambda: self.open_url(eps.get("buy_url")), write=False)
            buyl.set_sensitive(bool(eps.get("buy_url")))
            actions.pack_start(other, False, False, 0)
            actions.pack_start(buyl, False, False, 0)
            box.pack_start(actions, False, False, 0)
        self.lic_slot.update(self.sig(lv, eps, writable), build)

    def _disconnect_cloud(self):
        self.op("cloud.unlink", {}, status=self.lic_status, busy="Disconnecting",
                done=lambda _v: self.lic_status.set("good", "This device is no longer connected to Spectranox Cloud."))

    def _activate_key(self):
        st = self.lic_status

        def on_key(key):
            def done(value):
                v = value if isinstance(value, dict) else {}
                if v.get("ok"):
                    st.set("good", "The license key was activated on this device.")
                else:
                    st.set("error", sentence(v.get("reason") or "The key was not accepted"))
            self.op("license.activate", {"license_key": key}, status=st, busy="Checking the key with Spectranox",
                    done=done, timeout=60.0)
        self.ask_key("Enter a license key", "The new key replaces the license of this device once Spectranox "
                     "confirms it. This needs the internet.", "Activate", on_key)

    # ------------------------------------------------------------------ Updates page
    def _build_updates(self, col):
        self.page_head(col, "Updates", "Signed updates for Spectranox OS and for the AI models on this device.")
        self.upd_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        col.pack_start(self.upd_box, False, False, 0)
        self.upd_slot = Slot(self.upd_box)
        self.upd_status = StatusLine(self.s)
        self.upd_status.box.set_margin_top(self.px(12))
        col.pack_start(self.upd_status.box, False, False, 0)

    def _render_updates(self):
        snap = self.snap
        uv = update_view(snap, self.update_check)
        writable = bool(snap.get("writable"))

        def build(box):
            box.set_margin_top(self.px(22))
            card = self.card(box)
            self.kv(card, "Spectranox OS", f"Version {uv['current']}", first=True)
            self.kv(card, "Update channel", uv["channel"])
            self.kv(card, "Last checked", uv["checked"].capitalize() if uv["checked"][:1].islower()
                    else uv["checked"])
            self.hair(card)
            pad = _cls(Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=self.px(10)), "pad")
            line = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(10))
            icon = make_icon("warning" if uv["kind"] in ("warn", "error") else
                             "check" if uv["kind"] == "good" else "updates", self.px(20))
            _cls(icon, uv["kind"] if uv["kind"] != "info" else None)
            line.pack_start(icon, False, False, 0)
            line.pack_start(mk_label(uv["line"], "title", uv["kind"] if uv["kind"] != "info" else None,
                                     wrap=True, chars=50), True, True, 0)
            pad.pack_start(line, False, False, 0)
            if uv["notes"]:
                pad.pack_start(mk_label(uv["notes"], "soft", wrap=True, chars=60), False, False, 0)
            btns = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(10))
            chk = self.button("Check now", "secondary", self._check_updates, write=False)
            chk.set_sensitive(writable)
            btns.pack_start(chk, False, False, 0)
            if uv["available"]:
                inst = self.button(uv["install_label"], "primary", self._install_update, write=False)
                inst.set_sensitive(writable)
                btns.pack_start(inst, False, False, 0)
            pad.pack_start(btns, False, False, 0)
            card.pack_start(pad, False, False, 0)
            self.section(box, "Model updates")
            card = self.card(box)
            if not uv["models"]:
                self.row(card, "All installed models are up to date.", first=True)
            for i, m in enumerate(uv["models"]):
                b = self.button("Update", "secondary", (lambda mid=m["model_id"]: self.op(
                    "models.download", {"id": mid}, status=self.upd_status, busy="Starting the download",
                    done=lambda _v: self.upd_status.set("good", "The download started: follow it on the AI page."))),
                    write=False)
                b.set_sensitive(writable and downloads_allowed(_ent(snap)))
                self.row(card, m["text"], m["sub"], control=b, first=i == 0)
        self.upd_slot.update(self.sig(uv, writable), build)

    def _check_updates(self):
        def done(value):
            if isinstance(value, dict):
                value = dict(value)
                value.setdefault("checked_at", iso_time(time.time()))
                self.update_check = value
            self.upd_status.set("", "")
            self._render_updates()
        self.op("update.check", {}, status=self.upd_status, busy="Asking the update server", done=done,
                refresh=False, timeout=60.0)

    def _install_update(self):
        self.op("update.apply", {}, status=self.upd_status, busy="Starting the update",
                done=lambda _v: self.upd_status.set("good", "The update is being downloaded and checked. "
                                                            "You will be told when it is ready."))

    # ------------------------------------------------------------------ Notices page
    def _build_notices(self, col):
        self.page_head(col, "Notices", "Messages from Spectranox about this device, your license and updates.")
        head = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(10))
        head.set_margin_top(self.px(20))
        self.notice_summary = mk_label("", "soft")
        head.pack_start(self.notice_summary, True, True, 0)
        self.mark_all = self.button("Mark all as read", "secondary", self._mark_all,
                                    check=lambda sn: unread_of(sn.get("notices")) > 0)
        head.pack_end(self.mark_all, False, False, 0)
        col.pack_start(head, False, False, 0)
        self.not_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=self.px(12))
        self.not_box.set_margin_top(self.px(14))
        col.pack_start(self.not_box, False, False, 0)
        self.not_slot = Slot(self.not_box)
        self.not_status = StatusLine(self.s)
        col.pack_start(self.not_status.box, False, False, 0)

    def _render_notices(self):
        snap = self.snap
        nv = notices_view(snap.get("notices"))
        unread = sum(1 for n in nv if n["unread"])
        self.notice_summary.set_text(f"{plural(unread, 'unread notice')}" if unread else
                                     ("All notices are read." if nv else ""))

        def build(box):
            if not nv:
                card = self.card(box)
                self.row(card, "No notices.", first=True)
                return
            for n in nv:
                card = _cls(Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL), "card")
                bar = _cls(Gtk.Box(), "sev", n["severity"])
                bar.set_size_request(self.px(3), -1)
                bar.set_margin_top(self.px(10))
                bar.set_margin_bottom(self.px(10))
                bar.set_margin_start(self.px(8))
                card.pack_start(bar, False, False, 0)
                body = _cls(Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=self.px(6)), "pad")
                top = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(8))
                if n["unread"]:
                    dot = _cls(make_icon("dot", self.px(14)), "cyan")
                    dot.set_tooltip_text("Unread")
                    top.pack_start(dot, False, False, 0)
                top.pack_start(mk_label(n["title"], "notice-title", wrap=True, chars=40), True, True, 0)
                top.pack_end(mk_label(n["date"], "soft"), False, False, 0)
                body.pack_start(top, False, False, 0)
                if n["body"]:
                    body.pack_start(mk_label(n["body"], "soft", wrap=True, chars=60), False, False, 0)
                if n["link"]:
                    b = self.button(n["link"]["label"], "secondary",
                                    (lambda url=n["link"]["url"], nid=n["id"]: self._open_notice(nid, url)),
                                    write=False)
                    b.set_halign(Gtk.Align.START)
                    b.set_margin_top(self.px(4))
                    body.pack_start(b, False, False, 0)
                card.pack_start(body, True, True, 0)
                box.pack_start(card, False, False, 0)
        self.not_slot.update(self.sig(nv), build)

    def _open_notice(self, nid, url):
        self.open_url(url)
        if (self.snap or {}).get("writable"):
            self.op("notices.ack", {"id": nid})

    def _mark_all(self):
        ids = [n["id"] for n in notices_view((self.snap or {}).get("notices")) if n["unread"]]

        def work():
            for nid in ids:
                self.backend.call("notices.ack", {"id": nid})
            return True

        def done(ok, value):
            if not ok:
                self.not_status.set("error", error_message(value))
            else:
                self.not_status.set("", "")
            self.refresh()
        self.not_status.set("busy", "Marking the notices as read")
        self.run_bg(work, done)

    # ------------------------------------------------------------------ Targets page
    def _build_targets(self, col):
        self.page_head(col, "Permitted targets", "Which hosts and networks the Spectranox tools may scan from "
                                                 "this device. Spectranox sets these for your license.")
        self.tg_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        col.pack_start(self.tg_box, False, False, 0)
        self.tg_slot = Slot(self.tg_box)
        self.section(col, "Check a target")
        card = self.card(col)
        pad = _cls(Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=self.px(10)), "pad")
        line = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(10))
        self.tg_entry = Gtk.Entry()
        self.tg_entry.set_placeholder_text("Host name, address or web address")
        self.tg_entry.set_hexpand(True)
        self.tg_entry.connect("activate", lambda _e: self._check_target())
        line.pack_start(self.tg_entry, True, True, 0)
        line.pack_start(self.button("Check", "primary", self._check_target, write=False), False, False, 0)
        pad.pack_start(line, False, False, 0)
        self.tg_status = StatusLine(self.s)
        pad.pack_start(self.tg_status.box, False, False, 0)
        card.pack_start(pad, False, False, 0)

    def _render_targets(self):
        pv = policy_view(self.snap.get("policy"))

        def build(box):
            box.set_margin_top(self.px(22))
            card = self.card(box)
            r = _cls(Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(12)), "pad")
            r.pack_start(make_icon("target", self.px(20)), False, False, 0)
            r.pack_start(mk_label(pv["sentence"], "title", wrap=True, chars=56), True, True, 0)
            card.pack_start(r, False, False, 0)
            if pv["mode"] != "open" or pv["allow"]:
                self.section(box, "Allowed")
                card = self.card(box)
                if not pv["allow"]:
                    self.row(card, "No targets are listed.", first=True)
                for i, rule in enumerate(pv["allow"]):
                    self.row(card, rule, first=i == 0).get_children()[0].get_children()[0].get_style_context() \
                        .add_class("mono")
                if pv["private_line"]:
                    self.row(card, pv["private_line"], first=not pv["allow"]).get_children()[0] \
                        .get_children()[0].get_style_context().add_class("soft")
            if pv["mode"] != "open" or pv["block"]:
                self.section(box, "Blocked")
                card = self.card(box)
                if not pv["block"]:
                    self.row(card, "No targets are blocked.", first=True)
                for i, rule in enumerate(pv["block"]):
                    self.row(card, rule, first=i == 0).get_children()[0].get_children()[0].get_style_context() \
                        .add_class("mono")
            if pv["note"]:
                self.section(box, "Note from Spectranox")
                card = self.card(box)
                pad = _cls(Gtk.Box(orientation=Gtk.Orientation.VERTICAL), "pad")
                pad.pack_start(mk_label(pv["note"], "title", wrap=True, chars=60), False, False, 0)
                card.pack_start(pad, False, False, 0)
            how = mk_label(pv["how"], "soft", wrap=True, chars=70)
            how.set_margin_top(self.px(14))
            box.pack_start(how, False, False, 0)
            if pv["invalid"]:
                box.pack_start(mk_label(pv["invalid"], "soft", "warn", wrap=True, chars=70), False, False, 0)
        self.tg_slot.update(self.sig(pv), build)

    def _check_target(self):
        target = self.tg_entry.get_text().strip()
        if not target:
            self.tg_status.set("error", "Type a host name, address or web address first.")
            return
        self.op("policy.check", {"targets": [target]}, status=self.tg_status, busy="Checking",
                done=lambda v: self.tg_status.set(*reversed(check_result_view(v))), refresh=False)

    # ------------------------------------------------------------------ Privacy page
    def _build_privacy(self, col):
        s = self.s
        self.page_head(col, "Privacy and feedback", "What this device sends to Spectranox, and a way to tell us "
                                                    "what to improve.")
        self.section(col, "Diagnostics")
        card = self.card(col)
        self.diag_radios = {}
        prev = None
        for i, (lid, label, sub) in enumerate(DIAG_LEVELS):
            if i:
                self.hair(card)
            rb = self._radio_row(card, prev, label, sub)
            rb.connect("toggled", self._on_diag, lid)
            self.write(rb, lambda sn: not diagnostics_view(sn)["locked"])
            self.diag_radios[lid] = rb
            prev = rb
        self.hair(card)
        pad = _cls(Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=self.px(6)), "pad")
        pad.pack_start(mk_label(NEVER_SENT, "title", wrap=True, chars=60), False, False, 0)
        self.diag_lock = mk_label("", "soft", "warn", wrap=True, chars=60)
        self.diag_viol = mk_label("", "soft", wrap=True, chars=60)
        pad.pack_start(self.diag_lock, False, False, 0)
        pad.pack_start(self.diag_viol, False, False, 0)
        card.pack_start(pad, False, False, 0)
        self.diag_status = StatusLine(s)
        self.diag_status.box.set_margin_top(self.px(8))
        col.pack_start(self.diag_status.box, False, False, 0)

        self.section(col, "Send feedback")
        card = self.card(col)
        pad = _cls(Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=self.px(12)), "pad")
        g = Gtk.Grid()
        g.set_column_spacing(self.px(14))
        g.set_row_spacing(self.px(12))
        self.fb_cat = Dropdown(s, FEEDBACK_CATEGORIES, lambda v: None)
        self.fb_cat.set_value("general")
        self.fb_cat.button.set_size_request(self.px(260), -1)
        self.fb_cat.button.set_halign(Gtk.Align.START)
        self.write(self.fb_cat.button)
        g.attach(mk_label("Topic", "title"), 0, 0, 1, 1)
        g.attach(self.fb_cat.button, 1, 0, 1, 1)
        rating = _cls(Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL), "rating")
        rating.set_halign(Gtk.Align.START)
        self.fb_stars = []
        for n in range(1, 6):
            b = Gtk.ToggleButton(label=str(n))
            b.set_tooltip_text(f"{n} of 5")
            b.connect("toggled", self._on_rating, n)
            self.write(b)
            rating.pack_start(b, False, False, 0)
            self.fb_stars.append(b)
        g.attach(mk_label("Rating", "title"), 0, 1, 1, 1)
        rbox = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(10))
        rbox.pack_start(rating, False, False, 0)
        rbox.pack_start(mk_label("Optional: 1 is poor, 5 is very good", "soft"), False, False, 0)
        g.attach(rbox, 1, 1, 1, 1)
        pad.pack_start(g, False, False, 0)
        tb = _cls(Gtk.ScrolledWindow(), "textbox")
        tb.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        tb.set_size_request(-1, self.px(120))
        self.fb_text = Gtk.TextView()
        self.fb_text.set_wrap_mode(Gtk.WrapMode.WORD_CHAR)
        self.fb_text.set_accepts_tab(False)
        tb.add(self.fb_text)
        self.write(self.fb_text)
        pad.pack_start(mk_label("What happened, or what would make Spectranox better?", "title", wrap=True, chars=60),
                       False, False, 0)
        pad.pack_start(tb, False, False, 0)
        self.fb_attach = Gtk.CheckButton(label="Attach system details (versions and a hardware summary)")
        self.write(self.fb_attach)
        pad.pack_start(self.fb_attach, False, False, 0)
        self.fb_contact = Gtk.Entry()
        self.fb_contact.set_placeholder_text("Email address for a reply (optional)")
        self.write(self.fb_contact)
        pad.pack_start(self.fb_contact, False, False, 0)
        line = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(12))
        line.pack_start(self.button("Send feedback", "primary", self._send_feedback), False, False, 0)
        self.fb_status = StatusLine(s)
        line.pack_start(self.fb_status.box, True, True, 0)
        pad.pack_start(line, False, False, 0)
        card.pack_start(pad, False, False, 0)
        self.fb_rating = None

    def _on_rating(self, button, n):
        if getattr(self, "_rating_sync", False):
            return
        self._rating_sync = True
        if button.get_active():
            self.fb_rating = n
            for i, b in enumerate(self.fb_stars, 1):
                b.set_active(i == n)
        elif self.fb_rating == n:
            self.fb_rating = None
        self._rating_sync = False

    def _on_diag(self, button, level):
        if self._syncing or not button.get_active():
            return
        self._save({"diagnostics": level}, self.diag_status)

    def _render_privacy(self):
        dv = diagnostics_view(self.snap)
        self.diag_radios[dv["level"]].set_active(True)
        self.diag_lock.set_text(dv["lock_text"])
        self.diag_lock.set_visible(bool(dv["lock_text"]))
        self.diag_viol.set_text(dv["violations"])

    def _send_feedback(self):
        buf = self.fb_text.get_buffer()
        text = buf.get_text(buf.get_start_iter(), buf.get_end_iter(), False).strip()
        if not text:
            self.fb_status.set("error", "Write a few words first.")
            return
        args = {"text": text[:4000], "category": self.fb_cat.value or "general", "rating": self.fb_rating,
                "include_diagnostics": bool(self.fb_attach.get_active()),
                "contact": self.fb_contact.get_text().strip()[:200]}

        def done(value):
            if isinstance(value, dict) and value.get("queued") is False:
                self.fb_status.set("error", sentence(value.get("reason") or "The feedback could not be queued"))
                return
            buf.set_text("")
            self.fb_contact.set_text("")
            self.fb_attach.set_active(False)
            for b in self.fb_stars:
                b.set_active(False)
            self.fb_rating = None
            self.fb_status.set("good", "Thank you. Your feedback is sent with the next connection.")
        self.op("feedback.send", args, status=self.fb_status, busy="Sending", done=done, refresh=False)

    # ------------------------------------------------------------------ Emergency protocols page
    def _build_protocols(self, col):
        self.page_head(col, "Emergency protocols",
                       "On-device kill switches that cut this computer off from every network — wired, "
                       "wireless and everything between. Run them from a root terminal.")

        # Current state — live: the card is rebuilt by _render_protocols() (called from
        # render()) whenever a lockdown is started or lifted while this window is open.
        self.section(col, "Current state")
        self.proto_state_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        col.pack_start(self.proto_state_box, False, False, 0)
        self.proto_slot = Slot(self.proto_state_box)

        self.section(col, "Lockdown — reversible")
        self._when(col, "Use it when you want this computer off every network right now, and back on later.")
        c = self.card(col)
        self.row(c, "sudo protocol lockdown",
                 "Turns on airplane mode, blocks every radio, brings every network link down and drops all "
                 "traffic except this computer talking to itself. Nothing goes in or out.",
                 mono=True, first=True)
        self.row(c, "sudo protocol lockdown stop",
                 "Puts back exactly what was on before — it never switches on something that was off. Nothing "
                 "is deleted, and a restart clears the lockdown by itself.", mono=True)

        self.section(col, "Doomsday — permanent")
        self._when(col, "Use it when this computer must not go online again until its owner recovers it.")
        c = self.card(col)
        self.row(c, "sudo protocol doomsday",
                 "Everything lockdown does, made permanent: the network drivers are unloaded, blocked and "
                 "their files deleted (on a system installed to disk the start-up image is rebuilt too, so "
                 "they cannot load early either), the network and local-AI services are held off, and this "
                 "computer's license is deactivated. It stays cut off after a restart — even if a new "
                 "network card is fitted later.", mono=True, sub_kind="warn", first=True)
        self.row(c, "On a live USB without persistence",
                 "There, nothing written to the system survives a restart, so doomsday holds only until the "
                 "next restart. On an installed system it is permanent. The command says which case applies "
                 "before you confirm.")
        self.row(c, "sudo protocol doomsday stop",
                 "Owner recovery. Needs the one-time recovery code shown when doomsday was armed (or the "
                 "vendor master code). Restores the drivers, services, local AI and license.", mono=True)
        self.row(c, "Getting back in to recover",
                 "Doomsday also deactivates the license, so after a restart the computer stops at the "
                 "activation screen with no network to pass it. At the boot menu press e, add "
                 "'spectranox-noactivate' to the line that starts with 'linux', start with Ctrl+X, open a "
                 "root terminal, then run: sudo protocol doomsday stop (it asks for the recovery code).")

        self.section(col, "How to run them")
        c = self.card(col)
        self.row(c, "Open a root terminal",
                 "Applications menu -> System -> Spectranox Root Terminal, then type the command.", first=True)
        self.row(c, "See the plan first",
                 "Add --dry-run to any command to print exactly what it would do, changing nothing.")
        self.row(c, "Who can run them",
                 "Only an administrator (root / sudo). Doomsday also asks you to type DOOMSDAY to confirm.")

        self.section(col, "What they do not protect against")
        c = self.card(col)
        self.row(c, "A driver built into the kernel",
                 "A network driver compiled into the kernel cannot be deleted or blocked. The interface is "
                 "still brought down and the firewall still drops its traffic, so it cannot connect — but the "
                 "driver itself stays.", first=True)
        self.row(c, "Someone with the computer in hand",
                 "A person who can start another operating system from a USB stick and open this disk can undo "
                 "a doomsday lock. Full-disk encryption and Secure Boot are what stop that; these protocols do "
                 "not replace them.")
        self.row(c, "Raw frames on a link forced back up",
                 "The firewall filters IP traffic. A tool that writes raw packets straight onto a link that "
                 "someone forced back up is not filtered — which is why the links themselves are taken down "
                 "and kept down.")
        self._render_protocols()

    def _when(self, col, text):
        """A one-line 'use it when…' under a protocol heading (the framing real
        lockdown pages use: Apple Lockdown Mode, GrapheneOS duress, Tails)."""
        lab = mk_label(text, "soft", wrap=True, chars=60)
        lab.set_margin_bottom(self.px(8))
        col.pack_start(lab, False, False, 0)

    def _render_protocols(self):
        state = _protocol_state()
        self.proto_slot.update(self.sig("protocols", state),
                               lambda box: self._build_state_card(box, state))

    def _build_state_card(self, box, state):
        c = self.card(box)
        if state == "armed":
            self.row(c, "Doomsday armed",
                     "This computer is under the doomsday lockdown. Recover from a root terminal with the "
                     "recovery code (see below).", sub_kind="warn", first=True)
        elif state == "locked":
            self.row(c, "Lockdown active",
                     "All networks and ports are down. Bring them back with: sudo protocol lockdown stop.",
                     sub_kind="warn", first=True)
        elif state == "carried":
            self.row(c, "Lockdown interrupted by a restart",
                     "A lockdown was in force when this computer was last shut down. The start-up clears it "
                     "by itself; if the network is still off, run: sudo protocol lockdown stop.",
                     sub_kind="warn", first=True)
        else:
            self.row(c, "Normal",
                     "No lockdown is in force; networking is under the usual control.", first=True)

    def _build_about(self, col):
        self.page_head(col, "About", "This copy of Spectranox Security OS and where to get help.")
        card = self.card(col)
        card.set_margin_top(self.px(22))
        top = _cls(Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=self.px(8)), "pad")
        top.set_margin_top(self.px(10))
        top.set_margin_bottom(self.px(8))
        word = asset("wordmark.png")
        if word:
            try:
                img = Gtk.Image.new_from_pixbuf(GdkPixbuf.Pixbuf.new_from_file_at_scale(word, self.px(330), -1, True))
                top.pack_start(img, False, False, 0)
            except Exception:
                top.pack_start(mk_label("SPECTRANOX", "big", xalign=0.5), False, False, 0)
        else:
            top.pack_start(mk_label("SPECTRANOX", "big", xalign=0.5), False, False, 0)
        top.pack_start(mk_label("Spectranox Security OS", "section", xalign=0.5), False, False, 0)
        self.about_version = mk_label("", "soft", xalign=0.5)
        top.pack_start(self.about_version, False, False, 0)
        card.pack_start(top, False, False, 0)
        self.hair(card)
        r = _cls(Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(16)), "row")
        r.pack_start(mk_label("Integrity", "title"), False, False, 0)
        self.integrity = StatusLine(self.s)
        self.integrity.label.set_xalign(1.0)
        self.integrity.box.set_halign(Gtk.Align.END)
        r.pack_end(self.integrity.box, True, True, 0)
        card.pack_start(r, False, False, 0)
        self.about_rows = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        card.pack_start(self.about_rows, False, False, 0)
        self.about_slot = Slot(self.about_rows)
        links = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(18))
        links.set_margin_top(self.px(18))
        links.set_halign(Gtk.Align.CENTER)
        for title, key in (("Documentation", "docs_url"), ("Support", "support_url"), ("Privacy", "privacy_url")):
            links.pack_start(self.button(title, "link", lambda k=key: self.open_url(
                ((self.snap or {}).get("endpoints") or {}).get(k)), write=False), False, False, 0)
        col.pack_start(links, False, False, 0)

    def _render_about(self):
        snap = self.snap
        osv = snap.get("os_version") or "unknown"
        self.about_version.set_text(f"Version {osv}")
        dev = snap.get("device_id") or ""

        def build(box):
            self.kv(box, "Device ID", group_id(dev) if dev else "Not available", mono=True)
            self.kv(box, "Settings app", f"Version {APP_VERSION}")
        self.about_slot.update(self.sig(dev), build)

    def _start_integrity(self):
        if self.integrity_started or self.snap is None:
            return
        self.integrity_started = True
        self.integrity.set("busy", "Checking the system files")

        def done(ok, value):
            self.integrity.set(*integrity_view(value if ok else None))
        self.run_bg(self.backend.integrity, done)


def main(argv=None):
    argv = list(sys.argv if argv is None else argv)
    try:
        opts = parse_args(argv[1:])
    except SystemExit as exc:
        return int(exc.code or 0)
    try:
        _import_gtk()
    except Exception as exc:  # noqa: BLE001
        sys.stderr.write(f"spectranox-settings: GTK 3 is not available ({exc})\n")
        return 3
    GLib.set_prgname(PRGNAME)
    GLib.set_application_name("Spectranox Settings")
    gsettings = Gtk.Settings.get_default()
    if gsettings is not None:
        # The built-in theme, whatever the system is set to, so the window always looks the same.
        gsettings.set_property("gtk-theme-name", "Adwaita")
        gsettings.set_property("gtk-application-prefer-dark-theme", True)
    env_demo = os.environ.get("SPECTRANOX_SETTINGS_DEMO") or None
    demo = opts.demo or (env_demo if env_demo in SCENARIOS else None)
    flags = Gio.ApplicationFlags.HANDLES_COMMAND_LINE
    if demo:
        flags |= Gio.ApplicationFlags.NON_UNIQUE
    app = Gtk.Application(application_id=APP_ID, flags=flags)
    state = {"win": None}

    def on_command_line(application, cmdline):
        try:
            o = parse_args(list(cmdline.get_arguments())[1:])
        except SystemExit:
            return 2
        if state["win"] is None:
            d = o.demo or demo
            state["win"] = SettingsWindow(application, o, demo=d)
            if o.quit_after:
                GLib.timeout_add(int(max(0.1, o.quit_after) * 1000), lambda: (application.quit(), False)[1])
        else:
            w = state["win"]
            if o.page:
                w.show_page(o.page)
            if o.select_tier:
                w.selected_tier = o.select_tier.lower()
                w._tier_pinned = True
                if w.snap is not None:
                    w._render_tiles()
                    w._render_detail()
            w.present()
        return 0
    app.connect("command-line", on_command_line)
    return app.run(argv)


if __name__ == "__main__":
    raise SystemExit(main())
