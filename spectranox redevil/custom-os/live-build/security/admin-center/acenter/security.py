"""Passwords, one-time codes, roles and sign-in throttling. Standard library only.

Nothing here stores anything: the store keeps what these functions produce.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import struct
import threading
import time
import urllib.parse

# --------------------------------------------------------------------------- #
# Roles and permissions
# --------------------------------------------------------------------------- #

PERMISSIONS = {
    "directory.read": "See users, organisations and groups",
    "directory.write": "Add, change and remove users, organisations and groups",
    "accounts.recover": "Issue a one-time recovery code so a user can reset a forgotten system password",
    "licenses.read": "See licences",
    "licenses.issue": "Issue new licence keys",
    "licenses.write": "Change a licence's edition, limits, expiry and assignment; suspend and resume it",
    "licenses.revoke": "Revoke a licence, and undo a revoke",
    "licenses.credits": "Add, remove and set credits",
    "licenses.reveal": "Show a licence key",
    "licenses.os_admin": "Make the users of a licence administrators of the OS, and take it away",
    "devices.read": "See devices and what they report",
    "devices.write": "Block, unblock, rename and remove devices; send a device a remote action",
    "guardrails.read": "See guardrails and the result for a device",
    "guardrails.write": "Change the guardrails of a group, a licence or a device",
    "guardrails.global": "Change the guardrails of every device",
    "guardrails.redteam": "Flag a device or account as red team / unrestricted (the AI runs tools "
                          "unattended for that identity; audit stays on). Super administrator only",
    "config.sign": "Publish signed global configuration: editions, emergency switches, addresses; "
                   "change plans, normal prices, offers, banners and the groups they are for",
    "notices.write": "Post and remove notices to users",
    "reports.read": "See device reports, error reports and feedback",
    "audit.read": "See the audit log",
    "soc.read": "See security alerts and security events",
    "soc.triage": "Acknowledge, assign and close security alerts",
    "soc.manage": "Change detection rules and the connectors that forward alerts to a SIEM",
    "admins.manage": "Add, change and remove administrators",
    "settings.manage": "Run database checks and change console settings",
}

_READ = ("directory.read", "licenses.read", "devices.read", "guardrails.read", "reports.read", "soc.read")

ROLES = {
    "super_admin": {
        "label": "Super administrator",
        "about": "Everything, including administrators, signed global configuration and console settings.",
        "permissions": tuple(PERMISSIONS),
    },
    "license_admin": {
        "label": "Licence administrator",
        "about": "Issues and manages licences, credits, users and organisations. Cannot change guardrails "
                 "or administrators.",
        "permissions": _READ + ("directory.write", "accounts.recover", "licenses.issue", "licenses.write",
                                "licenses.revoke", "licenses.credits", "licenses.reveal", "devices.write",
                                "notices.write"),
    },
    "policy_admin": {
        "label": "Policy administrator",
        "about": "Sets guardrails for every device, for groups, licences and single devices, and looks after "
                 "security alerts, detection rules and SIEM connectors. Cannot issue or revoke licences.",
        "permissions": _READ + ("guardrails.write", "guardrails.global", "devices.write", "notices.write",
                                "soc.triage", "soc.manage"),
    },
    "helpdesk": {
        "label": "Helpdesk",
        "about": "Looks up users, licences and devices, blocks or unblocks a device, suspends or resumes a "
                 "licence, issues password recovery codes, works on security alerts and posts notices. Cannot "
                 "see licence keys.",
        "permissions": _READ + ("accounts.recover", "licenses.write", "devices.write", "notices.write",
                                "soc.triage"),
    },
    "auditor": {
        "label": "Auditor",
        "about": "Read-only access to everything, including the audit log.",
        "permissions": _READ + ("audit.read",),
    },
}

# Actions that need a fresh confirmation of the password (and the one-time code when it is set up),
# however long the administrator has been signed in.
ELEVATED = ("licenses.reveal", "licenses.os_admin", "config.sign", "admins.manage", "guardrails.redteam")


def role_permissions(role: str) -> tuple:
    return tuple(ROLES.get(role, {}).get("permissions", ()))


def role_allows(role: str, permission: str) -> bool:
    return permission in role_permissions(role)


# --------------------------------------------------------------------------- #
# Passwords
# --------------------------------------------------------------------------- #

SCRYPT_N, SCRYPT_R, SCRYPT_P, SCRYPT_LEN = 2 ** 15, 8, 1, 32
PASSWORD_MIN, PASSWORD_MAX = 12, 256
_COMMON = frozenset("""
password password1 password123 123456789012 qwertyuiop qwerty123456 letmein12345 adminadmin administrator
spectranox spectranox123 changeme1234 welcome12345 iloveyou1234 passw0rd1234 1q2w3e4r5t6y zaq12wsx3edc
""".split())


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P,
                            dklen=SCRYPT_LEN, maxmem=128 * 1024 * 1024)
    return "scrypt$%d$%d$%d$%s$%s" % (SCRYPT_N, SCRYPT_R, SCRYPT_P,
                                      base64.b64encode(salt).decode("ascii"),
                                      base64.b64encode(digest).decode("ascii"))


def verify_password(password: str, stored: str) -> bool:
    """True when *password* is the one *stored* was made from. Never raises."""
    try:
        scheme, n, r, p, salt_b64, digest_b64 = str(stored).split("$")
        if scheme != "scrypt":
            return False
        n, r, p = int(n), int(r), int(p)
        if not (2 ** 14 <= n <= 2 ** 20 and 1 <= r <= 16 and 1 <= p <= 4):
            return False
        salt, want = base64.b64decode(salt_b64), base64.b64decode(digest_b64)
        got = hashlib.scrypt(str(password).encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=len(want),
                             maxmem=256 * 1024 * 1024)
        return hmac.compare_digest(got, want)
    except Exception:
        return False


# A hash made once at start-up, so a sign-in for an address that does not exist costs the same
# time as one for an address that does.
_DUMMY_HASH = None


def burn_password_time(password: str) -> None:
    global _DUMMY_HASH
    if _DUMMY_HASH is None:
        _DUMMY_HASH = hash_password(secrets.token_urlsafe(18))
    verify_password(password, _DUMMY_HASH)


def password_problem(password, email: str = "", name: str = "") -> str | None:
    """None when the password is acceptable, otherwise the sentence to show."""
    if not isinstance(password, str):
        return "Enter a password."
    if len(password) < PASSWORD_MIN:
        return f"Use at least {PASSWORD_MIN} characters."
    if len(password) > PASSWORD_MAX:
        return f"Use at most {PASSWORD_MAX} characters."
    low = password.lower()
    if low in _COMMON or len(set(low)) < 5:
        return "This password is too easy to guess."
    kinds = sum(bool(re.search(p, password)) for p in (r"[a-z]", r"[A-Z]", r"[0-9]", r"[^A-Za-z0-9]"))
    if kinds < 3 and len(password) < 20:
        return "Mix at least three of: small letters, capital letters, digits, other characters (or use 20 or more characters)."
    for part in re.split(r"[^a-z0-9]+", (email or "").lower().split("@")[0] + " " + (name or "").lower()):
        if len(part) >= 4 and part in low:
            return "Do not use your name or e-mail address in the password."
    return None


# --------------------------------------------------------------------------- #
# One-time codes (RFC 6238: SHA-1, 30 seconds, 6 digits) and recovery codes
# --------------------------------------------------------------------------- #

TOTP_STEP, TOTP_DIGITS = 30, 6


def new_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii")


def totp_counter(now: float | None = None) -> int:
    return int((time.time() if now is None else now) // TOTP_STEP)


def totp_code(secret: str, counter: int) -> str:
    key = base64.b32decode(secret.upper() + "=" * (-len(secret) % 8))
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    number = struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(number % (10 ** TOTP_DIGITS)).zfill(TOTP_DIGITS)


def verify_totp(secret: str, code: str, last_counter: int = 0, now: float | None = None) -> int | None:
    """The counter the code belongs to, or None. One step either side is accepted for clock
    drift; a counter that was already used (last_counter) is refused, so a code works once."""
    code = re.sub(r"\s", "", str(code or ""))
    if not re.fullmatch(r"\d{%d}" % TOTP_DIGITS, code):
        return None
    current = totp_counter(now)
    match = None
    for counter in (current - 1, current, current + 1):
        try:
            good = hmac.compare_digest(totp_code(secret, counter), code)
        except Exception:
            return None
        if good and counter > int(last_counter or 0):
            match = counter if match is None else match
    return match


def totp_uri(secret: str, email: str, issuer: str = "Spectranox Admin Center") -> str:
    label = urllib.parse.quote(f"{issuer}:{email}")
    return (f"otpauth://totp/{label}?secret={secret}&issuer={urllib.parse.quote(issuer)}"
            f"&algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_STEP}")


_RECOVERY_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


def new_recovery_codes(count: int = 10) -> list:
    return ["-".join("".join(secrets.choice(_RECOVERY_ALPHABET) for _ in range(4)) for _ in range(3))
            for _ in range(count)]


def recovery_hash(code: str) -> str:
    clean = re.sub(r"[^A-Z0-9]", "", str(code or "").upper())
    return hashlib.sha256(("spectranox-admin-recovery:" + clean).encode("ascii", "replace")).hexdigest()


def looks_like_recovery_code(code: str) -> bool:
    return len(re.sub(r"[^A-Z0-9]", "", str(code or "").upper())) == 12


# --------------------------------------------------------------------------- #
# Tokens and identifiers
# --------------------------------------------------------------------------- #

def new_token() -> str:
    return secrets.token_urlsafe(32)


def token_id(token: str) -> str:
    """What is stored for a session cookie: its hash, so a copy of the database signs nobody in."""
    return hashlib.sha256(("spectranox-admin-session:" + str(token)).encode("utf-8")).hexdigest()


def new_id(prefix: str) -> str:
    return f"{prefix}-{secrets.token_hex(6)}"


EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9.\-]{0,251}[A-Za-z0-9])?\.[A-Za-z]{2,24}$")


def clean_email(text) -> str | None:
    email = str(text or "").strip()
    return email.lower() if EMAIL_RE.fullmatch(email) and ".." not in email else None


# --------------------------------------------------------------------------- #
# Throttling
# --------------------------------------------------------------------------- #

class Throttle:
    """At most *limit* events per *window* seconds for one key (an address, an account).

    Kept in memory: a restart forgets it, which is harmless because an account's own lock
    (failed sign-ins) is kept in the database."""

    def __init__(self, limit: int, window: float):
        self.limit, self.window = int(limit), float(window)
        self._hits: dict = {}
        self._lock = threading.Lock()

    def _recent(self, key, now):
        hits = [t for t in self._hits.get(key, ()) if now - t < self.window]
        if hits:
            self._hits[key] = hits
        else:
            self._hits.pop(key, None)
        return hits

    def blocked(self, key, now: float | None = None) -> float:
        """Seconds until the key may try again; 0 when it may."""
        now = time.time() if now is None else now
        with self._lock:
            hits = self._recent(key, now)
            if len(hits) < self.limit:
                return 0.0
            return max(0.0, self.window - (now - hits[0]))

    def hit(self, key, now: float | None = None) -> None:
        now = time.time() if now is None else now
        with self._lock:
            self._recent(key, now)
            self._hits.setdefault(key, []).append(now)
            if len(self._hits) > 20000:                  # a flood of made-up keys cannot grow it without end
                for old in sorted(self._hits, key=lambda k: self._hits[k][-1])[:5000]:
                    self._hits.pop(old, None)

    def clear(self, key) -> None:
        with self._lock:
            self._hits.pop(key, None)


def lock_seconds(failed: int) -> int:
    """How long an account stays locked after its n-th wrong password in a row."""
    if failed < 5:
        return 0
    return min(15 * 60 * (2 ** min(failed - 5, 4)), 4 * 3600)
