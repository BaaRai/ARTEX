"""Security operations: what devices report and what happens on this console, read as security
events; alerts raised from them by detection rules; and their delivery to a SIEM.

    events      one line per thing that happened: a device's integrity check failed, a scan
                outside the permitted targets was refused, a sign-in was refused here ...
    rules       when events become an alert: which kind, how many, within how long, about what
    alerts      what somebody has to look at: opened by a rule, then acknowledged, assigned, closed
    connectors  where alerts (and, if wanted, events) are sent: a webhook, Splunk HEC, syslog in
                CEF or JSON, or a Spectranox Shield SOC console

Rules about what leaves this server:
  * nothing is sent anywhere until an administrator adds a connector (a sensitive action that
    needs the password again, and is written to the audit log);
  * a connector's token and signing secret are kept in the data folder and never handed back to
    a page;
  * users' e-mail addresses and phone numbers are not put into what is forwarded: a device is
    named by its ID and by the name an administrator gave it.

Standard library only.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from . import VERSION, security
from .backend import HASH_RE, MACHINE_RE, Backend, BackendError
from .store import Store, now_iso

SEVERITIES = ("critical", "high", "medium", "low", "info")
RANK = {name: len(SEVERITIES) - i for i, name in enumerate(SEVERITIES)}        # critical 5 ... info 1
STATUSES = ("open", "acknowledged", "closed")
CATEGORIES = {"integrity": "Integrity", "scope": "Scan scope", "licence": "Licensing", "account": "User accounts",
              "access": "Console access", "privileged": "Privileged activity", "update": "Updates",
              "system": "System"}

# What a device reports, read as a security event: kind -> (severity, category, title).
DEVICE_EVENTS = {
    "integrity_mismatch": ("critical", "integrity", "System files changed on a device"),
    "control_doc_rejected": ("high", "integrity", "A device rejected a signed document"),
    "scope_violation": ("high", "scope", "A scan outside the permitted targets was refused"),
    "license_revoked_activation_attempt": ("high", "licence", "Activation tried with a revoked key"),
    "license_unknown_activation_attempt": ("medium", "licence", "Activation tried with an unknown key"),
    "license_expired_activation_attempt": ("low", "licence", "Activation tried with an expired key"),
    "license_revoked": ("medium", "licence", "A device found its licence revoked"),
    "update_failed": ("medium", "update", "An update failed on a device"),
    "activation_blocked": ("low", "licence", "Activation could not reach the licence server"),
    "client_error": ("low", "system", "Error report from a device"),
    "settings_changed": ("info", "system", "AI settings changed on a device"),
    "license_activated": ("info", "licence", "Licence activated on a device"),
    "update_applied": ("info", "update", "Update installed on a device"),
}
# The kinds the detection rules read (asked for at every scan); the rest only for the event list.
RULE_KINDS = ("integrity_mismatch", "control_doc_rejected", "scope_violation",
              "license_revoked_activation_attempt", "license_unknown_activation_attempt", "update_failed")

# What happens on this console, read as a security event: (action, outcome) -> (kind, severity, category, title).
# A title of None keeps the audit entry's own sentence.
_PRIVILEGED = ("admin.", "config.", "guardrails.global", "settings.", "links.", "soc.connector", "soc.rule",
               "license.reveal", "license.os_admin", "license.bulk", "license.enforce_devices")


def console_event_of(row: dict) -> tuple | None:
    action, outcome, summary = row.get("action") or "", row.get("outcome") or "ok", row.get("summary") or ""
    if action == "signin":
        return (("signin.refused", "medium", "access", "Administrator sign-in refused") if outcome != "ok"
                else ("signin", "info", "access", "Administrator signed in"))
    if action == "setup" and outcome != "ok":
        return "setup.refused", "high", "access", "First-time set-up refused: wrong code"
    if action == "elevate" and outcome != "ok":
        return "elevate.refused", "medium", "access", "Password confirmation refused"
    if outcome == "denied" and summary.startswith("Refused: the role may not"):
        return "role.refused", "low", "access", "An action outside the administrator's role was refused"
    if action == "account.register" and outcome == "denied":
        proof = "proof" in summary
        return (("account.proof_refused", "medium", "account", "Account registration refused: wrong licence proof")
                if proof else ("account.signin_refused", "low", "account", "A device was refused by an existing account"))
    if action == "account.recovery.verify" and outcome == "denied":
        return "recovery.wrong_code", "medium", "account", "Wrong recovery code entered on a device"
    if action == "account.recovery.issue":
        return "recovery.issued", "low", "account", "Recovery code issued by an administrator"
    if action == "account.recovery.site":
        return "recovery.issued_site", "info", "account", "Recovery code given to its owner on the website"
    if action == "site.auth" and outcome != "ok":
        return "site.auth_refused", "high", "access", "A call to the website connection was refused"
    if action == "site.token" and outcome != "ok":
        return "site.token_refused", "low", "account", "A sign-in passed on by the website was refused"
    if action == "site.free.issue":
        return "site.free_issued", "info", "licence", "Free Edition licence issued on the website"
    if action == "site.free.cap":
        return "site.free_cap", "medium", "licence", "The daily number of Free Edition licences was reached"
    if action == "site.account":
        return "site.account", "info", "account", None
    if action == "site.keys.read":
        return "site.keys_read", "info", "licence", "Licence keys shown to their owner on the website"
    if action == "account.recovery.complete":
        return "recovery.completed", "info", "account", "System password reset with a recovery code"
    if action == "credits.denied":
        return "credits.refused", "medium", "licence", "A request to use a licence's credits was refused"
    if action == "admin.create" and outcome == "ok":
        return "admin.created", "low", "privileged", None
    if outcome == "ok" and action.startswith(_PRIVILEGED):
        return "privileged." + action, "low", "privileged", None
    if action == "device.state" and outcome == "ok":
        return "device.state", "info", "privileged", None
    if action == "license.state" and outcome == "ok":
        return "license.state", "info", "privileged", None
    return None


# The detection rules. "by": what one alert is about (a device, an address, an administrator).
RULES = (
    {"id": "integrity", "title": "System files changed on a device", "severity": "critical", "category": "integrity",
     "source": "device", "kind": "integrity_mismatch", "threshold": 1, "window": 0, "by": "device",
     "about": "The start-up integrity check of a device failed: files of the operating system are not the ones "
              "that were signed. Treat the device as changed until it has been looked at.",
     "advice": "Block the device, then find out what changed. Re-install from a verified image if in doubt."},
    {"id": "signed_doc_rejected", "title": "A device rejected a signed document", "severity": "high",
     "category": "integrity", "source": "device", "kind": "control_doc_rejected", "threshold": 1, "window": 0,
     "by": "device",
     "about": "A device refused configuration, a model catalog or a release because the signature or the "
              "revision did not check out. Either the licence database was changed by someone without the "
              "signing key, or the device holds an old key.",
     "advice": "Run the database check in Settings. If the database is right, look at the device."},
    {"id": "scope_violations", "title": "Scans outside the permitted targets", "severity": "high",
     "category": "scope", "source": "device", "kind": "scope_violation", "threshold": 3, "window": 60, "by": "device",
     "about": "A device keeps being refused scans of targets that its licence does not permit.",
     "advice": "Talk to the user. Tighten the device's guardrails or block it if this was not a mistake."},
    {"id": "revoked_key", "title": "A revoked licence key was used", "severity": "high", "category": "licence",
     "source": "device", "kind": "license_revoked_activation_attempt", "threshold": 1, "window": 0, "by": "device",
     "about": "Somebody tried to activate a device with a key that was revoked.",
     "advice": "Check who had the key. The activation was refused; nothing else is needed unless it repeats."},
    {"id": "unknown_keys", "title": "Repeated activation attempts with unknown keys", "severity": "medium",
     "category": "licence", "source": "device", "kind": "license_unknown_activation_attempt", "threshold": 5,
     "window": 60, "by": "device",
     "about": "A device tries one key after another that was never issued: somebody may be guessing keys.",
     "advice": "Nothing was activated. Watch whether it continues."},
    {"id": "update_failures", "title": "Updates keep failing on a device", "severity": "medium",
     "category": "update", "source": "device", "kind": "update_failed", "threshold": 2, "window": 1440, "by": "device",
     "about": "A device could not install a signed update more than once in a day, so it stays on old software.",
     "advice": "Look at the device's reports for the reason; check its free disk space and connection."},
    {"id": "signin_failures", "title": "Repeated failed administrator sign-ins", "severity": "high",
     "category": "access", "source": "console", "kind": "signin.refused", "threshold": 5, "window": 10, "by": "ip",
     "about": "Many sign-ins to this console were refused from one address in a short time: somebody may be "
              "guessing a password.",
     "advice": "Check the address. The console slows such attempts down and locks the account by itself."},
    {"id": "setup_code", "title": "Wrong first-time set-up code", "severity": "high", "category": "access",
     "source": "console", "kind": "setup.refused", "threshold": 3, "window": 60, "by": "ip",
     "about": "Somebody tried to make the first administrator account without the code printed on the server.",
     "advice": "Finish the set-up yourself as soon as possible, or keep the console off the network until then."},
    {"id": "role_refusals", "title": "An administrator keeps trying actions outside their role", "severity": "medium",
     "category": "access", "source": "console", "kind": "role.refused", "threshold": 3, "window": 60, "by": "actor",
     "about": "The same administrator was refused several times for actions their role does not include.",
     "advice": "Ask them what they need. Give the right role, or look closer if the account may be misused."},
    {"id": "licence_proof", "title": "Wrong licence proof at account registration", "severity": "high",
     "category": "account", "source": "console", "kind": "account.proof_refused", "threshold": 3, "window": 60,
     "by": "ip",
     "about": "Registrations of a user account were refused because the device could not prove its licence: "
              "somebody may be trying to claim a licence that is not theirs.",
     "advice": "Nothing was registered. Check the licence and device named in the events."},
    {"id": "recovery_codes", "title": "Wrong recovery codes entered", "severity": "high", "category": "account",
     "source": "console", "kind": "recovery.wrong_code", "threshold": 3, "window": 60, "by": "device",
     "about": "Several wrong recovery codes were entered on one device: somebody may be trying to reset a "
              "password that is not theirs.",
     "advice": "Codes stop working after five wrong tries. Contact the device's owner."},
    {"id": "credits_refused", "title": "Refused attempts to use a licence's credits", "severity": "high",
     "category": "licence", "source": "console", "kind": "credits.refused", "threshold": 3, "window": 60, "by": "ip",
     "about": "Something asked several times to use the credits of a licence without the proof of that licence, "
              "or from a machine that never activated it. A device does not do that by itself: somebody is "
              "trying to spend credits that are not theirs.",
     "advice": "Nothing was charged. Look at the licence and the address in the events; if the key may have "
               "leaked, issue a new licence and revoke this one."},
    {"id": "site_calls", "title": "Refused calls to the website connection", "severity": "high",
     "category": "access", "source": "console", "kind": "site.auth_refused", "threshold": 5, "window": 10, "by": "ip",
     "about": "Requests that claim to come from the website were refused several times from one address: the "
              "signature was wrong, the key is unknown or switched off, or an old request was sent again. "
              "Somebody may be probing the door the website uses.",
     "advice": "If the website itself is at that address, its key or its clock is wrong. If not, the door was "
               "tried by a stranger: nothing was given out. Change the website's key if it may have leaked."},
    {"id": "site_keys_burst", "title": "Many licence keys shown on the website in a short time", "severity": "high",
     "category": "licence", "source": "console", "kind": "site.keys_read", "threshold": 50, "window": 10, "by": "actor",
     "about": "Through one key of the website, licence keys were shown to many people within minutes. People do "
              "look at their keys, but not usually this many at once: somebody holding the website's key may be "
              "collecting licence keys, especially when the website vouches for people itself.",
     "advice": "Look at the audit log for the accounts and addresses. If the website does not explain it, switch "
               "the key off (Website, Keys of the website's server), give the website a new one and limit it to "
               "the website server's address."},
    {"id": "site_free_burst", "title": "Many Free Edition licences in a short time", "severity": "medium",
     "category": "licence", "source": "console", "kind": "site.free_issued", "threshold": 50, "window": 60,
     "by": "console",
     "about": "The website gave out an unusual number of Free Edition licences within an hour: this can be a "
              "campaign, or somebody registering phone numbers in bulk.",
     "advice": "Look at the new accounts. Lower the number allowed in 24 hours on the Website page, or "
               "switch the Free Edition licence off for a while."},
    {"id": "site_free_cap", "title": "The daily number of Free Edition licences was reached", "severity": "medium",
     "category": "licence", "source": "console", "kind": "site.free_cap", "threshold": 1, "window": 0,
     "by": "console",
     "about": "People who registered in the last 24 hours could not get their Free Edition licence any more.",
     "advice": "Raise the number allowed in 24 hours on the Website page, if the registrations are real."},
    {"id": "new_super_admin", "title": "A super administrator was added", "severity": "medium",
     "category": "privileged", "source": "console", "kind": "admin.created", "threshold": 1, "window": 0,
     "by": "subject", "only_role": "super_admin",
     "about": "A new account with every permission was created on this console.",
     "advice": "Make sure you know who it is and why. Remove it at once if not."},
    {"id": "seats_exceeded", "title": "A licence is active on more devices than it allows", "severity": "medium",
     "category": "licence", "source": "posture", "kind": "", "threshold": 1, "window": 0, "by": "licence",
     "about": "More devices are activated on a licence than its device limit.",
     "advice": "Block the devices that should not use it, or raise the limit."},
    {"id": "audit_chain", "title": "The audit log failed its integrity check", "severity": "critical",
     "category": "integrity", "source": "posture", "kind": "", "threshold": 1, "window": 0, "by": "console",
     "about": "Entries of this console's audit log were changed or removed outside the console.",
     "advice": "Treat the server as compromised until proven otherwise. Compare with a backup of the data folder."},
)
RULE_BY_ID = {r["id"]: r for r in RULES}
_RULE_LIMITS = {"threshold": (1, 1000), "window": (0, 7 * 1440)}

CONNECTOR_TYPES = {
    "webhook": "Webhook (HTTPS, JSON)",
    "splunk_hec": "Splunk HTTP Event Collector",
    "syslog": "Syslog (CEF or JSON) for QRadar, ArcSight, Wazuh, Sentinel, rsyslog",
    "shield": "Spectranox Shield SOC console",
}
MAX_CONNECTORS = 12
MAX_TRIES = 12
SEND_TIMEOUT = 10.0
CONSOLE_SCAN_EVERY = 30.0
DEVICE_SCAN_EVERY = 300.0
POSTURE_SCAN_EVERY = 900.0
FORCE_EVERY = 5.0                  # "Check now" reads everything again at most this often
_HOST = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9\-]{0,62}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9\-]{0,62}[A-Za-z0-9])?)*$")
_ALERT_ID = re.compile(r"^al-[0-9a-f]{12}$")
_CONNECTOR_ID = re.compile(r"^c-[0-9a-f]{8}$")


class SocError(BackendError):
    def __init__(self, message: str, status: int = 400, code: str = "refused"):
        super().__init__(message, status)
        self.code = code


def _ts(text) -> float:
    """Seconds since 1970 of an ISO time, or 0."""
    try:
        return datetime.strptime(str(text)[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc).timestamp()
    except ValueError:
        return 0.0


def _iso(seconds: float) -> str:
    return datetime.fromtimestamp(seconds, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _short(value, limit=200) -> str:
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)
    text = re.sub(r"\s+", " ", text).strip()
    return text if len(text) <= limit else text[:limit - 1] + "\u2026"


def describe_detail(detail) -> str:
    """A device's report in one line: its first few plain values."""
    if isinstance(detail, str):
        return _short(detail)
    if not isinstance(detail, dict):
        return ""
    parts = []
    for key in sorted(detail):
        value = detail[key]
        if isinstance(value, (str, int, float)) and not isinstance(value, bool) and str(value) != "":
            parts.append(f"{key}: {_short(str(value), 80)}")
        elif isinstance(value, list) and value and all(isinstance(v, (str, int)) for v in value[:3]):
            more = f" (+{len(value) - 3} more)" if len(value) > 3 else ""
            parts.append(f"{key}: " + ", ".join(_short(str(v), 40) for v in value[:3]) + more)
        if len(parts) >= 4:
            break
    return _short("; ".join(parts), 300)


# --------------------------------------------------------------------------- #
# Wire formats
# --------------------------------------------------------------------------- #

_CEF_SEV = {"critical": 10, "high": 8, "medium": 5, "low": 3, "info": 1}
_OCSF_SEV = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
_SYSLOG_SEV = {"critical": 2, "high": 3, "medium": 4, "low": 5, "info": 6}
_SHIELD_SEV = {"critical": "CRITICAL", "high": "HIGH", "medium": "WARNING", "low": "LOW", "info": "INFO"}
PRODUCT = "Security OS Admin Center"


def _cef_header(value) -> str:
    return str(value or "").replace("\\", "\\\\").replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def _cef_value(value) -> str:
    return str(value or "").replace("\\", "\\\\").replace("=", "\\=").replace("\r", " ").replace("\n", " ")


def to_cef(record: dict) -> str:
    """ArcSight Common Event Format, one line."""
    sev = _CEF_SEV.get(record.get("severity"), 1)
    name = record.get("rule") or record.get("kind") or record.get("type") or "event"
    ext = {"rt": int(_ts(record.get("ts")) * 1000), "cat": record.get("category"), "msg": record.get("summary"),
           "externalId": record.get("id"), "deviceExternalId": (record.get("device") or {}).get("id"),
           "dvchost": (record.get("device") or {}).get("name"), "src": record.get("ip"),
           "suser": record.get("actor"), "cnt": record.get("count"),
           "cs1Label": "licence", "cs1": (record.get("licence") or {}).get("hash"),
           "cs2Label": "status", "cs2": record.get("status"), "cs3Label": "recordType", "cs3": record.get("type"),
           "cs4Label": "change", "cs4": record.get("change"),
           "cs5Label": "resolution", "cs5": record.get("resolution")}
    pairs = []
    for key, value in ext.items():
        if value in (None, "", 0) and key not in ("rt",):
            continue
        if key.endswith("Label") and not ext.get(key[:-5]):
            continue
        pairs.append(f"{key}={_cef_value(value)}")
    return "CEF:0|Spectranox|%s|%s|%s|%s|%d|%s" % (_cef_header(PRODUCT), _cef_header(VERSION), _cef_header(name),
                                                   _cef_header(record.get("title")), sev, " ".join(pairs))


def to_ocsf(record: dict) -> dict:
    """An OCSF 1.1 Detection Finding (class 2004)."""
    status_id = {"open": 1, "acknowledged": 2, "closed": 4}.get(record.get("status"), 1)
    change = record.get("change") or ""
    if record.get("status") == "closed":
        activity_id = 3                                   # Close
    elif change:
        activity_id = 1 if change == "opened" else 2      # Create, else Update
    else:
        activity_id = 2 if record.get("count", 1) > 1 else 1
    out = {
        "class_uid": 2004, "class_name": "Detection Finding", "category_uid": 2, "category_name": "Findings",
        "activity_id": activity_id, "activity_name": {1: "Create", 2: "Update", 3: "Close"}[activity_id],
        "type_uid": 200400 + activity_id, "time": int(_ts(record.get("ts")) * 1000),
        "severity_id": _OCSF_SEV.get(record.get("severity"), 1), "severity": str(record.get("severity", "info")).title(),
        "status_id": status_id, "status": {1: "New", 2: "In Progress", 4: "Resolved"}[status_id],
        "message": record.get("title") or "",
        "finding_info": {"uid": record.get("id") or "", "title": record.get("title") or "",
                         "desc": record.get("summary") or "", "types": [record.get("rule") or record.get("kind") or ""]},
        "metadata": {"version": "1.1.0", "product": {"name": PRODUCT, "vendor_name": "Spectranox", "version": VERSION}},
        "unmapped": {"record_type": record.get("type"), "category": record.get("category"),
                     "count": record.get("count"), "licence": (record.get("licence") or {}).get("hash") or ""},
    }
    device = record.get("device") or {}
    if device.get("id"):
        out["device"] = {"uid": device["id"], "name": device.get("name") or device["id"], "type": "Desktop",
                         "type_id": 2}
    if record.get("ip"):
        out["src_endpoint"] = {"ip": record["ip"]}
    if record.get("resolution"):
        out["comment"] = record["resolution"]
    if change:
        out["unmapped"]["change"] = change
    return out


def to_shield(record: dict) -> dict:
    """One event as the Spectranox Shield SOC console's ingest endpoint reads it."""
    device = record.get("device") or {}
    kind = re.sub(r"[^A-Za-z0-9]+", "_", str(record.get("rule") or record.get("kind") or "event")).strip("_").upper()
    text = record.get("title") or ""
    if record.get("summary"):
        text = f"{text}: {record['summary']}" if text else record["summary"]
    ident, severity, when = str(record.get("id") or ""), record.get("severity"), record.get("ts")
    change = record.get("change") or ""
    if record.get("type") == "alert" and change and change != "opened":
        # The Shield console lists every message as an event of its own. A later word about the same
        # alert gets its own id and says what it is; handling an alert is not a new critical event.
        stamp = record.get("changed_at") or record.get("ts")
        ident = f"{ident}-{change}-{int(_ts(stamp))}"
        when = stamp
        if change in ("acknowledged", "assigned", "closed"):
            severity = "info"
            kind = f"{kind}_{'CLOSED' if change == 'closed' else 'ACKNOWLEDGED'}"
        label = {"updated": "Update", "acknowledged": "Acknowledged", "assigned": "Acknowledged",
                 "closed": "Closed", "reopened": "Reopened"}.get(change, change.title())
        text = f"{label}: {text}"
        if record.get("resolution"):
            text = f"{text}. Resolution: {record['resolution']}"
    return {"id": ident[:96], "timestamp": int(_ts(when) * 1000),
            "severity": _SHIELD_SEV.get(severity, "INFO"), "eventType": "SPECTRANOX_OS_" + kind,
            "description": text[:2000], "deviceId": device.get("id") or "admin-center",
            "deviceName": device.get("name") or device.get("id") or "Spectranox Admin Center", "user": "System",
            "srcIp": record.get("ip") or "", "category": record.get("category") or "security", "platform": "linux",
            "sourceVendor": "Spectranox", "sourceProduct": PRODUCT, "sourceFormat": "api_ingest", "origin": "live"}


def to_syslog(record: dict, body: str, hostname: str) -> bytes:
    """RFC 5424: <PRI>1 TIME HOST APP PROCID MSGID - MSG. Facility 13 (log audit)."""
    pri = 13 * 8 + _SYSLOG_SEV.get(record.get("severity"), 6)
    msgid = re.sub(r"[^\x21-\x7e]", "", str(record.get("type") or "event"))[:32] or "-"
    host = re.sub(r"[^\x21-\x7e]", "", hostname)[:255] or "-"
    stamp = record.get("ts") if _ts(record.get("ts")) else now_iso()
    return f"<{pri}>1 {stamp} {host} spectranox-admin-center - {msgid} - {body}".encode("utf-8")


def render(connector: dict, record: dict) -> str:
    """The text a connector sends for one record (also what the page shows as a sample)."""
    kind, fmt = connector.get("type"), connector.get("format")
    if kind == "shield":
        return json.dumps({"events": [to_shield(record)]}, ensure_ascii=False)
    if kind == "splunk_hec":
        return json.dumps({"time": _ts(record.get("ts")) or time.time(),
                           "host": (record.get("device") or {}).get("id") or "admin-center",
                           "source": "spectranox-admin-center", "sourcetype": "spectranox:soc:" + str(record.get("type")),
                           "event": record}, ensure_ascii=False)
    if fmt == "cef":
        return to_cef(record)
    if fmt == "ocsf":
        return json.dumps(to_ocsf(record), ensure_ascii=False)
    return json.dumps(record, ensure_ascii=False)


# --------------------------------------------------------------------------- #
# Connectors: checking what an administrator entered, and sending
# --------------------------------------------------------------------------- #

def _loopback(host: str) -> bool:
    host = (host or "").strip("[]").lower()
    return host in ("localhost", "127.0.0.1", "::1")


def _https_url(value, what: str) -> str:
    url = str(value or "").strip()
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        parts = None
    if not parts or not parts.hostname or parts.username or parts.password or len(url) > 500:
        raise SocError(f"Enter the {what} as an address like https://siem.example.com/path.", 400, "bad_url")
    if parts.scheme != "https" and not (parts.scheme == "http" and _loopback(parts.hostname)):
        raise SocError(f"The {what} must start with https://.", 400, "bad_url")
    return url


def clean_connector(raw: dict, existing: dict | None = None) -> dict:
    """A connector as it is stored. A secret that is not sent again keeps its stored value."""
    raw = raw if isinstance(raw, dict) else {}
    old = existing or {}
    kind = raw.get("type", old.get("type"))
    if kind not in CONNECTOR_TYPES:
        raise SocError("Choose what kind of connector this is.", 400, "bad_type")
    if existing and kind != old.get("type"):
        raise SocError("The kind of a connector cannot be changed: add a new one.", 400, "bad_type")
    name = re.sub(r"[\x00-\x1f\x7f]+", " ", str(raw.get("name", old.get("name", "")))).strip()[:60]
    if not name:
        raise SocError("Give the connector a name.", 400, "bad_name")
    what = raw.get("what", old.get("what", "alerts"))
    floor = raw.get("min_severity", old.get("min_severity", "medium"))
    if what not in ("alerts", "all") or floor not in SEVERITIES:
        raise SocError("Choose what is sent and from which severity.", 400, "bad_choice")
    out = {"id": old.get("id") if _CONNECTOR_ID.fullmatch(str(old.get("id") or "")) else "c-" + secrets.token_hex(4),
           "type": kind, "name": name,
           "enabled": bool(raw.get("enabled", old.get("enabled", True))), "what": what, "min_severity": floor,
           "created": old.get("created") or now_iso(), "updated": now_iso()}

    def secret(field: str, limit: int = 400) -> str:
        if field not in raw or raw[field] is None:
            return old.get(field, "")
        value = str(raw[field]).strip()
        if len(value) > limit or re.search(r"[\x00-\x1f\x7f]", value):
            raise SocError("That token or secret cannot be used.", 400, "bad_secret")
        return value

    if kind == "syslog":
        host = str(raw.get("host", old.get("host", ""))).strip()
        try:
            port = int(raw.get("port", old.get("port", 6514)))
        except (TypeError, ValueError):
            port = 0
        transport = raw.get("transport", old.get("transport", "tls"))
        fmt = raw.get("format", old.get("format", "cef"))
        if not (_HOST.fullmatch(host) or _loopback(host)) or not 1 <= port <= 65535:
            raise SocError("Enter the syslog server's name and a port from 1 to 65535.", 400, "bad_host")
        if transport not in ("tls", "tcp", "udp") or fmt not in ("cef", "json"):
            raise SocError("Choose how the messages are sent and in which format.", 400, "bad_choice")
        ca_file = str(raw.get("ca_file", old.get("ca_file", "")) or "").strip()[:300]
        out.update(host=host, port=port, transport=transport, format=fmt, ca_file=ca_file)
    else:
        what_url = {"webhook": "webhook address", "splunk_hec": "collector address",
                    "shield": "SOC console address"}[kind]
        url = _https_url(raw.get("url", old.get("url", "")), what_url)
        if kind == "shield" and not urllib.parse.urlsplit(url).path.endswith(".php"):
            url = url.rstrip("/") + "/api/siem_ingest.php"
        out["url"] = url
        out["token"] = secret("token")
        if kind == "splunk_hec" and not out["token"]:
            raise SocError("Enter the collector's token.", 400, "bad_secret")
        if kind == "webhook":
            fmt = raw.get("format", old.get("format", "json"))
            if fmt not in ("json", "ocsf"):
                raise SocError("Choose the format of the messages.", 400, "bad_choice")
            out["format"] = fmt
            out["secret"] = secret("secret")
        else:
            out["format"] = "json"
    return out


def public_connector(c: dict) -> dict:
    """A connector as a page may see it: no token, no secret."""
    out = {k: v for k, v in c.items() if k not in ("token", "secret")}
    if c.get("type") != "syslog":
        out["token_set"] = bool(c.get("token"))
    if c.get("type") == "webhook":
        out["secret_set"] = bool(c.get("secret"))
    out["type_label"] = CONNECTOR_TYPES.get(c.get("type"), c.get("type"))
    return out


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):          # a SIEM address that redirects is a wrong address
        return None


def _post(url: str, body: bytes, headers: dict) -> None:
    host = urllib.parse.urlsplit(url).hostname or ""
    handlers = [_NoRedirect()]
    if _loopback(host):
        handlers.append(urllib.request.ProxyHandler({}))
    if url.startswith("https://"):
        handlers.append(urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    request = urllib.request.Request(url, data=body, method="POST",
                                     headers={"User-Agent": "spectranox-admin-center/" + VERSION, **headers})
    try:
        with urllib.request.build_opener(*handlers).open(request, timeout=SEND_TIMEOUT) as resp:
            resp.read(2048)
            if resp.status >= 300:
                raise SocError(f"the server answered {resp.status}", 502, "delivery_failed")
    except urllib.error.HTTPError as exc:
        exc.close()
        raise SocError(f"the server answered {exc.code}", 502, "delivery_failed") from None
    except (urllib.error.URLError, OSError, ValueError) as exc:
        reason = getattr(exc, "reason", exc)
        raise SocError(f"the server could not be reached ({type(reason).__name__})", 502, "delivery_failed") from None


def send(connector: dict, record: dict, hostname: str = "admin-center") -> None:
    """Deliver one record. Raises SocError with a sentence when it did not arrive."""
    kind = connector["type"]
    body = render(connector, record)
    if kind == "syslog":
        message = to_syslog(record, body, hostname)
        address = (connector["host"], int(connector["port"]))
        try:
            if connector["transport"] == "udp":
                with socket.socket(socket.AF_INET6 if ":" in connector["host"] else socket.AF_INET,
                                   socket.SOCK_DGRAM) as sock:
                    sock.settimeout(SEND_TIMEOUT)
                    sock.sendto(message[:60000], address)
                return
            framed = str(len(message)).encode("ascii") + b" " + message          # octet counting (RFC 6587, 5425)
            with socket.create_connection(address, timeout=SEND_TIMEOUT) as raw:
                if connector["transport"] == "tls":
                    context = ssl.create_default_context(cafile=connector.get("ca_file") or None)
                    with context.wrap_socket(raw, server_hostname=connector["host"]) as tls:
                        tls.sendall(framed)
                else:
                    raw.sendall(framed)
        except (OSError, ValueError) as exc:
            raise SocError(f"the syslog server could not be reached ({type(exc).__name__})", 502,
                           "delivery_failed") from None
        return
    data = body.encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if kind == "splunk_hec":
        headers["Authorization"] = "Splunk " + connector.get("token", "")
    elif connector.get("token"):
        headers["Authorization"] = "Bearer " + connector["token"]
    if kind == "webhook" and connector.get("secret"):
        stamp = str(int(time.time()))
        digest = hmac.new(connector["secret"].encode("utf-8"), stamp.encode("ascii") + b"." + data, hashlib.sha256)
        headers["X-Spectranox-Timestamp"] = stamp
        headers["X-Spectranox-Signature"] = "sha256=" + digest.hexdigest()
    _post(connector["url"], data, headers)


# --------------------------------------------------------------------------- #
# The engine
# --------------------------------------------------------------------------- #

class Soc:
    def __init__(self, store: Store, backend: Backend, audit, data_dir, public_url: str = ""):
        self.store, self.backend, self.audit = store, backend, audit
        self.path = Path(data_dir) / "soc-connectors.json"
        self.public_url = public_url.rstrip("/")
        self.hostname = socket.gethostname() or "admin-center"
        self.posture = None                    # set by the pages: () -> {"over_limit": [...], "names": {...}}
        self.test_mode = False                 # tests look as often as they like
        self._scan_lock = threading.Lock()
        self._last = {"console": 0.0, "device": 0.0, "posture": 0.0}
        self._forced_at = 0.0
        self._device_cache: tuple = (0.0, [], "")
        self._names: dict = {}
        self._stop = threading.Event()
        self._thread = None

    # ------------------------------------------------------------------ rules
    def rules(self) -> list:
        saved = self.store.json_meta("soc_rules", {})
        saved = saved if isinstance(saved, dict) else {}
        out = []
        for base in RULES:
            mine = saved.get(base["id"]) if isinstance(saved.get(base["id"]), dict) else {}
            rule = dict(base)
            rule["enabled"] = mine.get("enabled", True) is not False
            if mine.get("severity") in SEVERITIES:
                rule["severity"] = mine["severity"]
            for name, (low, high) in _RULE_LIMITS.items():
                value = mine.get(name)
                if isinstance(value, int) and not isinstance(value, bool) and low <= value <= high and base["source"] != "posture":
                    rule[name] = value
            rule["changed"] = any(rule[k] != base[k] for k in ("severity", "threshold", "window")) or not rule["enabled"]
            rule["default"] = {k: base[k] for k in ("severity", "threshold", "window")}
            out.append(rule)
        return out

    def set_rule(self, rule_id: str, changes: dict) -> dict:
        base = RULE_BY_ID.get(rule_id)
        if not base:
            raise SocError("There is no such rule.", 404, "not_found")
        saved = self.store.json_meta("soc_rules", {})
        saved = saved if isinstance(saved, dict) else {}
        mine = dict(saved.get(rule_id) or {})
        if changes.get("reset"):
            mine = {}
        if "enabled" in changes:
            mine["enabled"] = bool(changes["enabled"])
        if "severity" in changes:
            if changes["severity"] not in SEVERITIES:
                raise SocError("Choose a severity.", 400, "bad_choice")
            mine["severity"] = changes["severity"]
        for name, (low, high) in _RULE_LIMITS.items():
            if name in changes:
                value = changes[name]
                if base["source"] == "posture":
                    raise SocError("This rule has no count or time window to change.", 400, "bad_choice")
                if not isinstance(value, int) or isinstance(value, bool) or not low <= value <= high:
                    raise SocError(f"The {'count' if name == 'threshold' else 'window'} must be a whole number "
                                   f"from {low} to {high}.", 400, "bad_number")
                mine[name] = value
        if mine:
            saved[rule_id] = mine
        else:
            saved.pop(rule_id, None)
        self.store.set_json_meta("soc_rules", saved)
        return next(r for r in self.rules() if r["id"] == rule_id)

    # ------------------------------------------------------------------ events
    def _owner_map(self) -> dict:
        """machine -> licence hash, from the licence database's activations."""
        try:
            snap = self.backend.snapshot()
        except BackendError:
            return {}
        owner = {}
        for key_hash, acts in (snap.get("activations") or {}).items():
            for machine in acts if isinstance(acts, dict) else []:
                owner[machine] = key_hash
        return owner

    def device_events(self, kinds=None, limit: int = 100, fresh: bool = False) -> tuple:
        """(events, problem). Newest first. Nothing when the console has no device data."""
        if self.backend.mode() == "export":
            return [], ""
        wanted = tuple(kinds or DEVICE_EVENTS)
        cached_at, cached, problem = self._device_cache
        if not fresh and kinds is None and time.time() - cached_at < 60:
            return cached, problem
        out, problem = [], ""
        try:
            known = set(self.backend.event_kinds())
            owner = self._owner_map()
            for kind in wanted:
                if kind not in known:
                    continue
                severity, category, title = DEVICE_EVENTS[kind]
                for row in self.backend.events(kind, limit):
                    machine = row.get("machine") or ""
                    out.append({"ref": f"dev:{kind}:{row['id']}", "ts": row.get("ts") or "", "source": "device",
                                "kind": kind, "severity": severity, "category": category, "title": title,
                                "description": describe_detail(row.get("detail")),
                                "hash": owner.get(machine, ""), "machine": machine, "actor": "", "ip": "",
                                "version": row.get("version") or "", "detail": row.get("detail")})
        except BackendError as exc:
            problem = str(exc)
        out.sort(key=lambda e: e["ts"], reverse=True)
        if kinds is None:
            self._device_cache = (time.time(), out, problem)
        return out, problem

    @staticmethod
    def _console_event(row: dict) -> dict | None:
        mapped = console_event_of(row)
        if not mapped:
            return None
        kind, severity, category, title = mapped
        try:
            detail = json.loads(row.get("detail") or "{}")
        except ValueError:
            detail = {}
        key_hash, machine = "", ""
        target = row.get("target_id") or ""
        if row.get("target_type") == "device" and "/" in target:
            key_hash, machine = target.split("/", 1)
        elif isinstance(detail, dict):
            key_hash = detail.get("license") if isinstance(detail.get("license"), str) else ""
            machine = detail.get("machine") if isinstance(detail.get("machine"), str) else ""
        if not HASH_RE.fullmatch(key_hash or ""):
            key_hash = ""
        if not MACHINE_RE.fullmatch(machine or ""):
            machine = ""
        return {"ref": f"aud:{row['seq']}", "seq": row["seq"], "ts": row.get("ts") or "", "source": "console",
                "kind": kind, "severity": severity, "category": category,
                "title": title or row.get("summary") or "", "description": row.get("summary") or "",
                "hash": key_hash, "machine": machine, "actor": row.get("actor") or "", "role": row.get("role") or "",
                "ip": row.get("ip") or "",
                "target_type": row.get("target_type") or "", "target_id": target,
                "target_label": row.get("target_label") or "", "detail": detail if isinstance(detail, dict) else {}}

    def console_events(self, *, after_seq: int = 0, since: str = "", limit: int = 500) -> list:
        """Security events from the audit log, oldest first when after_seq is given, else newest first."""
        if after_seq:
            rows = self.store.all("SELECT * FROM audit WHERE seq>? ORDER BY seq ASC LIMIT ?", (after_seq, limit))
        elif since:
            rows = self.store.all("SELECT * FROM audit WHERE ts>=? ORDER BY seq DESC LIMIT ?", (since, limit))
        else:
            rows = self.store.all("SELECT * FROM audit ORDER BY seq DESC LIMIT ?", (limit,))
        return [e for e in (self._console_event(r) for r in rows) if e]

    def events(self, *, severity: str = "", category: str = "", source: str = "", text: str = "", machine: str = "",
               key_hash: str = "", limit: int = 200) -> dict:
        device, problem = self.device_events() if source in ("", "device") else ([], "")
        console = self.console_events(limit=2000) if source in ("", "console") else []
        rows = device + console
        floor = RANK.get(severity, 0)
        needle = text.lower()
        out = []
        for e in sorted(rows, key=lambda e: e["ts"], reverse=True):
            if floor and RANK[e["severity"]] < floor:
                continue
            if category and e["category"] != category:
                continue
            if machine and e["machine"] != machine:
                continue
            if key_hash and e["hash"] != key_hash:
                continue
            if needle and needle not in " ".join(str(e.get(k) or "") for k in
                                                 ("title", "description", "kind", "machine", "actor", "ip")).lower():
                continue
            out.append(e)
            if len(out) >= limit:
                break
        return {"events": out, "problem": problem, "device_data": self.backend.mode() != "export"}

    # ------------------------------------------------------------------ alerts
    def _raise(self, rule: dict, group: str, events: list, fresh: list, names: dict, queued: list) -> None:
        """Open an alert for this rule and thing, or add to the one that is being worked on."""
        newest = max(events, key=lambda e: e["ts"])
        first = min(events, key=lambda e: e["ts"])
        dedup = f"{rule['id']}:{group}"
        machine, key_hash = newest.get("machine") or "", newest.get("hash") or ""
        subject = group if rule["by"] in ("ip", "actor", "subject", "console") else ""
        refs = [{"ref": e["ref"], "ts": e["ts"], "title": e["title"], "description": e.get("description") or "",
                 "ip": e.get("ip") or "", "actor": e.get("actor") or ""} for e in sorted(events, key=lambda e: e["ts"])]
        existing = self.store.soc_alert_by_dedup(dedup)
        where = names.get(machine) or (machine[:8] if machine else "")
        about = {"device": f"device {where}" if where else "a device", "ip": f"address {group}",
                 "actor": group, "subject": group, "licence": f"licence {names.get(key_hash) or key_hash[:8]}",
                 "console": "this console"}[rule["by"]]
        if existing:
            known = {r["ref"] for r in existing["events"]}
            added = [r for r in refs if r["ref"] not in known]
            if not added and rule["source"] != "posture":
                return
            existing["events"] = (existing["events"] + added)[-25:]
            existing["count"] = existing["count"] + len([e for e in fresh if e["ref"] not in known])
            existing["last_seen"] = max(existing["last_seen"], newest["ts"])
            if RANK[rule["severity"]] > RANK.get(existing["severity"], 0):
                existing["severity"] = rule["severity"]
            if rule["source"] == "posture":            # the same finding again: only a changed figure is news
                summary = newest.get("description") or existing["summary"]
                if not added and summary == existing["summary"]:
                    return
                existing["summary"] = summary
            self.store.save_soc_alert(existing)
            queued.append(("alert", existing, "updated"))
            return
        count = len(events)
        summary = newest.get("description") or newest["title"]
        if rule["threshold"] > 1:
            window = rule["window"]
            span = (f"{window} minutes" if window < 120 else f"{window // 60} hours") if window else "a short time"
            summary = f"{count} times within {span} on {about}. Latest: {summary}"
        alert = {"id": "al-" + secrets.token_hex(6),
                 "rule": rule["id"], "dedup": dedup, "severity": rule["severity"], "status": "open",
                 "title": rule["title"], "summary": _short(summary, 400), "category": rule["category"],
                 "hash": key_hash, "machine": machine, "subject": subject, "count": count,
                 "first_seen": first["ts"], "last_seen": newest["ts"], "assignee": "", "closed_reason": "",
                 "closed_at": "", "notes": [], "events": refs[-25:]}
        self.store.save_soc_alert(alert)
        queued.append(("alert", alert, "opened"))

    def _evaluate(self, rule: dict, events: list, names: dict, queued: list) -> None:
        """events: every recent event of the rule's kind. An alert needs at least one that was not seen before."""
        groups: dict = {}
        for e in events:
            if rule.get("only_role") and (e.get("detail") or {}).get("role") != rule["only_role"]:
                continue
            key = {"device": e.get("machine") or "unknown", "ip": e.get("ip") or "unknown",
                   "actor": e.get("actor") or "unknown", "subject": e.get("target_label") or e.get("target_id") or "unknown",
                   }.get(rule["by"], "all")
            groups.setdefault(key, []).append(e)
        for key, rows in groups.items():
            fresh = [e for e in rows if not self.store.soc_seen(e["ref"])]
            if not fresh:
                continue
            if self.store.soc_alert_by_dedup(f"{rule['id']}:{key}"):
                self._raise(rule, key, fresh, fresh, names, queued)      # it is being worked on: this adds to it
                continue
            last = max(_ts(e["ts"]) for e in fresh)
            window = rule["window"] * 60
            inside = [e for e in rows if not window or last - window <= _ts(e["ts"]) <= last] if rule["threshold"] > 1 else fresh
            if len(inside) >= rule["threshold"]:
                self._raise(rule, key, inside, fresh, names, queued)

    def scan(self, force: bool = False) -> dict:
        """Read what is new, apply the rules, queue what the connectors should get. Safe to call often."""
        result = {"ran": [], "alerts": 0, "problem": ""}
        if not self._scan_lock.acquire(timeout=20):       # another look is running: wait for it, then see what is left
            return result
        try:
            now = time.time()
            if force and not self.test_mode and now - self._forced_at < FORCE_EVERY:
                force = False                          # "Check now" pressed again and again reads nothing twice
            if force:
                self._forced_at = now
            rules = [r for r in self.rules() if r["enabled"]]
            names = self._names
            queued: list = []
            seen_refs: list = []
            if force or now - self._last["posture"] >= POSTURE_SCAN_EVERY:
                self._last["posture"] = now
                posture = {}
                if callable(self.posture):
                    try:
                        posture = self.posture() or {}
                    except BackendError as exc:
                        result["problem"] = str(exc)
                names = self._names = dict(posture.get("names") or {})
                by_id = {r["id"]: r for r in rules}
                if "seats_exceeded" in by_id and "over_limit" in posture:
                    over = {item["hash"]: item for item in posture["over_limit"]}
                    for item in over.values():
                        event = {"ref": "pos:seats:" + item["hash"], "ts": now_iso(), "title": by_id["seats_exceeded"]["title"],
                                 "description": f"{item['active']} devices are active, the licence allows {item['max']}.",
                                 "hash": item["hash"], "machine": "", "ip": "", "actor": ""}
                        self._raise(by_id["seats_exceeded"], item["hash"], [event], [event], names, queued)
                    for alert in self.store.soc_alerts(status="active", limit=500):
                        if alert["rule"] == "seats_exceeded" and alert["hash"] not in over:
                            alert.update(status="closed", closed_at=now_iso(),
                                         closed_reason="No longer the case: the licence is within its device limit.")
                            alert["notes"] = (alert["notes"] + [{"ts": now_iso(), "by": "console", "action": "close",
                                                                 "text": alert["closed_reason"]}])[-100:]
                            self.store.save_soc_alert(alert)
                            queued.append(("alert", alert, "closed"))
                if "audit_chain" in by_id:
                    check = self.audit.verify()
                    if not check.get("ok"):
                        event = {"ref": "pos:audit:" + str(check.get("broken_at")), "ts": now_iso(),
                                 "title": by_id["audit_chain"]["title"],
                                 "description": f"Entry {check.get('broken_at')}: {check.get('reason')}.",
                                 "hash": "", "machine": "", "ip": "", "actor": ""}
                        self._raise(by_id["audit_chain"], "console", [event], [event], names, queued)
                result["ran"].append("posture")
            if force or now - self._last["console"] >= CONSOLE_SCAN_EVERY:
                self._last["console"] = now
                saved = self.store.meta("soc_audit_cursor")
                if saved is None:                      # first run: start with the last day, not with all of history
                    row = self.store.one("SELECT MAX(seq) AS n FROM audit WHERE ts<?", (_iso(now - 86400),))
                    cursor = (row or {}).get("n") or 0
                else:
                    cursor = int(saved or 0)
                raw = self.store.all("SELECT * FROM audit WHERE seq>? ORDER BY seq ASC LIMIT 2000", (cursor,))
                fresh = [e for e in (self._console_event(r) for r in raw) if e]
                top = raw[-1]["seq"] if raw else cursor
                if fresh:
                    kinds = {e["kind"] for e in fresh}
                    for rule in rules:
                        if rule["source"] != "console" or rule["kind"] not in kinds:
                            continue
                        lookback = _iso(time.time() - max(rule["window"], 1) * 60 - 60)
                        pool = [e for e in self.console_events(since=lookback, limit=5000) if e["kind"] == rule["kind"]]
                        self._evaluate(rule, pool, names, queued)
                    seen_refs += [e["ref"] for e in fresh]
                    for e in fresh:
                        queued.append(("event", e))
                self.store.set_meta("soc_audit_cursor", str(max(cursor, top)))
                result["ran"].append("console")
            if force or now - self._last["device"] >= DEVICE_SCAN_EVERY:
                self._last["device"] = now
                events, problem = self.device_events(RULE_KINDS, 100, fresh=True)
                result["problem"] = result["problem"] or problem
                for rule in rules:
                    if rule["source"] == "device":
                        self._evaluate(rule, [e for e in events if e["kind"] == rule["kind"]], names, queued)
                fresh = [e for e in events if not self.store.soc_seen(e["ref"])]
                seen_refs += [e["ref"] for e in fresh]
                for e in fresh:
                    queued.append(("event", e))
                result["ran"].append("device")
            if seen_refs:
                self.store.mark_soc_seen(seen_refs)
                self.store.purge_soc_seen(time.time() - 90 * 86400)
            result["alerts"] = sum(1 for item in queued if item[0] == "alert")
            self._queue(queued, names)
        finally:
            self._scan_lock.release()
        return result

    def alert_record(self, alert: dict, names: dict | None = None, change: str = "") -> dict:
        """What a SIEM gets about an alert. change: opened, updated, acknowledged, assigned, closed or reopened."""
        names = names if names is not None else self._names
        out = {"type": "alert", "id": alert["id"], "ts": alert["last_seen"], "severity": alert["severity"],
               "status": alert["status"], "rule": alert["rule"], "title": alert["title"],
               "summary": alert["summary"], "category": alert["category"], "count": alert["count"],
               "first_seen": alert["first_seen"], "last_seen": alert["last_seen"]}
        if change:
            out["change"] = change
            out["changed_at"] = now_iso()
        if alert["status"] == "closed":
            out["closed_at"] = alert.get("closed_at") or ""
            out["resolution"] = alert.get("closed_reason") or ""       # what was found or done, in the closer's words
        if alert.get("machine"):
            out["device"] = {"id": alert["machine"], "name": names.get(alert["machine"]) or ""}
        if alert.get("hash"):
            out["licence"] = {"hash": alert["hash"], "label": names.get(alert["hash"]) or ""}
        if alert.get("subject"):
            out["subject"] = alert["subject"]
        if self.public_url:
            out["link"] = f"{self.public_url}/#/security/alerts/{alert['id']}"
        return out

    def event_record(self, event: dict, names: dict | None = None) -> dict:
        names = names if names is not None else self._names
        out = {"type": "event", "id": event["ref"], "ts": event["ts"], "severity": event["severity"],
               "kind": event["kind"], "source": event["source"], "title": event["title"],
               "summary": event.get("description") or "", "category": event["category"]}
        if event.get("machine"):
            out["device"] = {"id": event["machine"], "name": names.get(event["machine"]) or ""}
        if event.get("hash"):
            out["licence"] = {"hash": event["hash"], "label": names.get(event["hash"]) or ""}
        if event.get("ip"):
            out["ip"] = event["ip"]
        if event.get("actor") and event["source"] == "console" and event.get("role") != "user":
            out["actor"] = event["actor"]                 # an administrator or the website, never a user's address
        return out

    # ------------------------------------------------------------------ triage
    def alerts(self, **filters) -> list:
        return self.store.soc_alerts(**filters)

    def alert(self, alert_id: str) -> dict:
        row = self.store.soc_alert(alert_id) if _ALERT_ID.fullmatch(alert_id or "") else None
        if not row:
            raise SocError("There is no such alert.", 404, "not_found")
        return row

    def triage(self, alert_id: str, action: str, admin: dict, *, reason: str = "", note: str = "",
               assignee: dict | None = None) -> dict:
        alert = self.alert(alert_id)
        who = admin.get("email") or admin.get("id") or ""
        entry = {"ts": now_iso(), "by": who, "action": action, "text": ""}
        if action == "acknowledge":
            if alert["status"] == "closed":
                raise SocError("This alert is closed. Reopen it first.", 409, "closed")
            alert["status"] = "acknowledged"
            alert["assignee"] = alert["assignee"] or who
        elif action == "assign":
            alert["assignee"] = (assignee or admin).get("email") or ""
            entry["text"] = "to " + alert["assignee"]
            if alert["status"] == "open":
                alert["status"] = "acknowledged"
        elif action == "close":
            reason = re.sub(r"\s+", " ", reason).strip()[:300]
            if not reason:
                raise SocError("Say why the alert is closed: it is kept with it.", 400, "reason_required")
            alert.update(status="closed", closed_reason=reason, closed_at=now_iso())
            entry["text"] = reason
        elif action == "reopen":
            alert.update(status="open", closed_reason="", closed_at="")
        elif action == "note":
            text = re.sub(r"[\x00-\x08\x0b-\x1f\x7f]+", " ", note).strip()[:1000]
            if not text:
                raise SocError("Write the note first.", 400, "note_required")
            entry["text"] = text
        else:
            raise SocError("That cannot be done with an alert.", 400, "bad_action")
        alert["notes"] = (alert["notes"] + [entry])[-100:]
        self.store.save_soc_alert(alert)
        if action != "note":
            change = {"acknowledge": "acknowledged", "assign": "assigned", "close": "closed", "reopen": "reopened"}[action]
            self._queue([("alert", alert, change)], self._names)
        return alert

    def overview(self) -> dict:
        counts = self.store.soc_counts()
        active = {sev: counts.get("open", {}).get(sev, 0) + counts.get("acknowledged", {}).get(sev, 0)
                  for sev in SEVERITIES}
        days = [_iso(time.time() - i * 86400)[:10] for i in range(13, -1, -1)]
        trend = {d: {s: 0 for s in SEVERITIES} for d in days}
        for row in self.store.all("SELECT substr(first_seen, 1, 10) AS day, severity, COUNT(*) AS n FROM soc_alerts "
                                  "WHERE first_seen>=? GROUP BY day, severity", (days[0],)):
            if row["day"] in trend and row["severity"] in SEVERITIES:
                trend[row["day"]][row["severity"]] = row["n"]
        devices = self.store.all("SELECT machine, hash, COUNT(*) AS alerts, MAX(last_seen) AS last_seen FROM soc_alerts "
                                 "WHERE status<>'closed' AND machine<>'' GROUP BY machine, hash ORDER BY alerts DESC, "
                                 "last_seen DESC LIMIT 6")
        return {"active": active, "open": sum(counts.get("open", {}).values()),
                "acknowledged": sum(counts.get("acknowledged", {}).values()),
                "closed": sum(counts.get("closed", {}).values()),
                "trend": [{"day": d, **trend[d]} for d in days], "devices": devices,
                "newest": self.store.soc_alerts(status="active", limit=6),
                "rules": {"total": len(RULES), "enabled": sum(1 for r in self.rules() if r["enabled"])},
                "connectors": self.connector_summary(), "device_data": self.backend.mode() != "export"}

    # ------------------------------------------------------------------ connectors
    def connectors(self) -> list:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return []
        return [c for c in data if isinstance(c, dict) and c.get("type") in CONNECTOR_TYPES] if isinstance(data, list) else []

    def _save_connectors(self, items: list) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(self.path.name + ".tmp")
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(items, fh, indent=2, sort_keys=True)
        os.replace(tmp, self.path)
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def connector(self, connector_id: str) -> dict:
        found = next((c for c in self.connectors() if c.get("id") == connector_id), None)
        if not found:
            raise SocError("There is no such connector.", 404, "not_found")
        return found

    def save_connector(self, raw: dict, connector_id: str | None = None) -> dict:
        items = self.connectors()
        existing = None
        if connector_id:
            existing = next((c for c in items if c.get("id") == connector_id), None)
            if not existing:
                raise SocError("There is no such connector.", 404, "not_found")
        elif len(items) >= MAX_CONNECTORS:
            raise SocError(f"The console keeps at most {MAX_CONNECTORS} connectors.", 409, "too_many")
        clean = clean_connector(raw, existing)
        items = [c for c in items if c.get("id") != clean["id"]] + [clean]
        self._save_connectors(items)
        return clean

    def delete_connector(self, connector_id: str) -> dict:
        found = self.connector(connector_id)
        self._save_connectors([c for c in self.connectors() if c.get("id") != connector_id])
        self.store.drop_soc_queue(connector_id)
        status = self._status()
        status.pop(connector_id, None)
        self.store.set_json_meta("soc_connector_status", status)
        return found

    def _status(self) -> dict:
        status = self.store.json_meta("soc_connector_status", {})
        return status if isinstance(status, dict) else {}

    def connector_summary(self) -> list:
        status, queued = self._status(), self.store.soc_queue_sizes()
        out = []
        for c in self.connectors():
            mine = status.get(c["id"]) if isinstance(status.get(c["id"]), dict) else {}
            row = public_connector(c)
            row.update(queued=queued.get(c["id"], 0), sent=mine.get("sent", 0), failed=mine.get("failed", 0),
                       last_ok=mine.get("last_ok", ""), last_error=mine.get("last_error", ""),
                       last_error_at=mine.get("last_error_at", ""))
            out.append(row)
        return sorted(out, key=lambda r: r["name"].lower())

    def sample_record(self) -> dict:
        return {"type": "alert", "id": "al-000000000000", "ts": now_iso(), "severity": "high", "status": "open",
                "rule": "scope_violations", "title": "Scans outside the permitted targets",
                "summary": "3 times within 60 minutes on device lab-pc-07. Latest: target: 203.0.113.9",
                "category": "scope", "count": 3, "first_seen": now_iso(), "last_seen": now_iso(),
                "change": "opened", "changed_at": now_iso(),
                "device": {"id": "a1b2c3d4e5f6a1b2c3d4e5f6", "name": "lab-pc-07"},
                "licence": {"hash": "0123456789abcdef0123456789abcdef", "label": "Lab licence"}}

    def test_connector(self, connector_id: str) -> dict:
        connector = self.connector(connector_id)
        record = self.sample_record()
        record.update(id="test-" + security.new_token()[:8].lower(), title="Test message from the Admin Center",
                      summary="This is a test. Nothing happened.", severity="info", rule="test", count=1)
        started = time.time()
        send(connector, record, self.hostname)
        return {"ok": True, "took_ms": int((time.time() - started) * 1000)}

    def _queue(self, items: list, names: dict) -> None:
        if not items:
            return
        connectors = [c for c in self.connectors() if c.get("enabled")]
        if not connectors:
            return
        for item in items:
            kind, row = item[0], item[1]
            change = item[2] if len(item) > 2 else ""
            record = self.alert_record(row, names, change) if kind == "alert" else self.event_record(row, names)
            for c in connectors:
                if kind == "event" and c.get("what") != "all":
                    continue
                if RANK[record["severity"]] < RANK[c.get("min_severity", "medium")]:
                    continue
                self.store.queue_soc(c["id"], json.dumps(record, ensure_ascii=False, separators=(",", ":")))

    def flush(self, now: float | None = None) -> dict:
        """Send what is due. Returns {"sent", "failed", "dropped"}."""
        now = time.time() if now is None else now
        result = {"sent": 0, "failed": 0, "dropped": 0}
        rows = self.store.due_soc(now)
        if not rows:
            return result
        connectors = {c["id"]: c for c in self.connectors()}
        status = self._status()
        for row in rows:
            connector = connectors.get(row["connector"])
            mine = status.setdefault(row["connector"], {})
            if not connector or not connector.get("enabled"):
                self.store.soc_delivered(row["seq"])
                result["dropped"] += 1
                continue
            try:
                send(connector, json.loads(row["payload"]), self.hostname)
            except (SocError, ValueError) as exc:
                tries = row["tries"] + 1
                result["failed"] += 1
                mine.update(failed=mine.get("failed", 0) + 1, last_error=str(exc), last_error_at=now_iso())
                if tries >= MAX_TRIES or now - row["created"] > 48 * 3600:
                    self.store.soc_delivered(row["seq"])
                    result["dropped"] += 1
                else:
                    self.store.soc_retry(row["seq"], tries, now + min(3600, 30 * 2 ** tries), str(exc))
                continue
            self.store.soc_delivered(row["seq"])
            result["sent"] += 1
            mine.update(sent=mine.get("sent", 0) + 1, last_ok=now_iso())
        self.store.set_json_meta("soc_connector_status", status)
        return result

    # ------------------------------------------------------------------ the worker
    def start(self) -> None:
        """Keep scanning and delivering while the server runs."""
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()

        def work():
            while not self._stop.wait(5.0):
                try:
                    self.scan()
                    self.flush()
                except Exception:                      # the worker must outlive a bad answer from anywhere
                    pass

        self._thread = threading.Thread(target=work, name="soc-worker", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=3)
