"""The website's door: what the product's website may ask this server for a person who is signed
in there.

People register on the website, get their licence key there and type it into Spectranox
Security OS. The website's own server talks to this one; a browser never does.

Two things are checked on every call that concerns a person:

  1. THE WEBSITE: the request is signed with a key that an administrator created here
     (Settings, Website connection). HMAC-SHA256 over the time, a one-time number, the method,
     the path and the body. A stolen copy of a request cannot be sent again or changed.
  2. THE PERSON, in one of two ways the administrator chooses ("identity"):
       firebase  the request carries the person's Firebase ID token and this server checks
                 Google's signature on it itself (idtoken.py). "This phone number was verified"
                 is then never something this server merely believes, and a stolen website key
                 alone cannot read anybody's licence key.
       website   the website verifies the person itself (for example a code sent by WhatsApp)
                 and says so in the signed request: its own account id, the phone number it
                 verified and when, the e-mail address, the time of the last sign-in. This
                 server believes the website's key: whoever holds it can act for any person, so
                 the key should be limited to the website server's address. Many licence keys
                 shown in a short time raise an alert (soc.py, site_keys_burst).

What the website can do (site_api.py has the addresses):

    ping        is the connection working, and what is switched on
    catalog     the editions and what the Free Edition gives
    account     make or find the account of the signed-in person
    licences    that person's licences, with their devices; with the key text right after sign-in
    free        give that person their Free Edition licence (once per phone number)
    recovery    a one-time code for a forgotten system password on one of their devices

What it cannot do: see other people's data, issue a paid edition, change a licence, or read
anything without a person's own fresh sign-in. Every call is written to the audit log.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import threading
import time
from datetime import datetime
from pathlib import Path

from . import idtoken, security
from .backend import HASH_RE, MACHINE_RE, Backend, BackendError
from .store import Store, now_iso

PREFIX = "/site/v1/"
SETTINGS_KEY = "site"
KEY_FILE = "site-keys.json"
TIME_WINDOW = 300                  # seconds a signed request stays acceptable
MAX_KEYS = 8
KEY_ID_RE = re.compile(r"^sk-[0-9a-f]{12}$")
NONCE_RE = re.compile(r"^[A-Za-z0-9_\-]{16,64}$")
SIGNATURE_RE = re.compile(r"^sha256=[0-9a-f]{64}$")
DEVICE_SIGNUP = ("auto", "ask", "off")
IDENTITY = ("firebase", "website")          # who proves the person: Google's signed sign-in, or the website itself
PERSON_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:@-]{0,127}$")
PHONE_RE = re.compile(r"^\+[1-9][0-9]{7,14}$")
PHONE_CHANNELS = ("whatsapp", "sms", "call", "other")
CLOCK_SKEW = 60                    # seconds a time the website sends may lie in the future
WEBSITE_UID = "web:"               # how an account the website vouches for is named here (users.auth_uid)

DEFAULTS = {
    "enabled": False,
    "identity": "firebase",        # firebase: Google's signed sign-in proves the person; website: the website does
    "project_id": "",              # the Firebase project whose sign-ins are accepted
    "keys_url": "",                # empty: Google's own address
    "require_phone": True,         # a verified phone number is needed for an account
    "require_email": False,        # a verified e-mail address too
    "key_window_min": 60,          # a licence key is shown only this long after signing in
    "recovery": True,              # the account page may give a code for a forgotten system password
    "device_signup": "auto",       # the account page on the device: auto = only while this door is closed
    "free": {"enabled": False, "edition": "", "credits": 0, "daily_cap": 200},   # daily_cap: within any 24 hours
}


class SiteError(BackendError):
    def __init__(self, message: str, status: int = 400, code: str = "refused"):
        super().__init__(message, status)
        self.code = code


def sign(secret: str, timestamp, nonce: str, method: str, path: str, body: bytes) -> str:
    """The signature of one request, as the website's server computes it and this server checks it.

        signature = hex( HMAC-SHA256( secret, "<timestamp>.<nonce>.<METHOD>.<path>." + body ) )
    """
    head = f"{timestamp}.{nonce}.{method.upper()}.{path}.".encode("utf-8")
    return hmac.new(secret.encode("utf-8"), head + (body or b""), hashlib.sha256).hexdigest()


def _loopback(address: str) -> bool:
    try:
        return ipaddress.ip_address(address).is_loopback
    except ValueError:
        return False


def _text(value, limit: int) -> str:
    return re.sub(r"\s+", " ", str(value or "")).strip()[:limit]


def _moment(value) -> float | None:
    """Seconds since 1970 of a time the website sent (ISO 8601 with its zone, such as
    2026-12-23T10:15:00Z); None when it is not one."""
    if not isinstance(value, str) or not 16 <= len(value.strip()) <= 40:
        return None
    text = value.strip()
    if text[-1:] in ("Z", "z"):
        text = text[:-1] + "+00:00"
    try:
        moment = datetime.fromisoformat(text)
    except ValueError:
        return None
    if moment.tzinfo is None:
        return None
    seconds = moment.timestamp()
    return seconds if seconds > 946684800 else None          # not before 2000


class Site:
    def __init__(self, store: Store, backend: Backend, audit, accounts, data_dir):
        self.store, self.backend, self.audit, self.accounts = store, backend, audit, accounts
        self.keys_path = Path(data_dir) / KEY_FILE
        self._lock = threading.Lock()
        self._nonces: dict = {}
        self._used: dict = {}
        self._source = None
        self.by_key = security.Throttle(1200, 600)       # calls with one website key
        self.bad_auth = security.Throttle(20, 600)       # wrong signatures from one address
        self.bad_token = security.Throttle(30, 600)      # refused sign-in tokens through one key
        self.recovery_by_user = security.Throttle(5, 24 * 3600)

    @property
    def test_mode(self) -> bool:
        """Against a stand-in database on this PC (tests, the trial) the public keys may come from
        this PC too, so that sign-ins can be made up for a test. Never against the real database."""
        return self.backend.mode() == "test"

    # ------------------------------------------------------------------ settings
    def settings(self) -> dict:
        saved = self.store.json_meta(SETTINGS_KEY, {})
        saved = saved if isinstance(saved, dict) else {}
        out = json.loads(json.dumps(DEFAULTS))
        for name in DEFAULTS:
            if name == "free":
                if isinstance(saved.get("free"), dict):
                    out["free"].update({k: saved["free"][k] for k in DEFAULTS["free"] if k in saved["free"]})
            elif name in saved:
                out[name] = saved[name]
        return out

    def free_edition(self, settings: dict | None = None) -> str:
        """The edition a person gets for free: the one named in the settings, else the lowest."""
        settings = settings or self.settings()
        editions = self.backend.editions()
        wanted = settings["free"].get("edition")
        if wanted in editions:
            return wanted
        ranked = sorted(editions, key=lambda k: (editions[k].get("rank") or 0, k))
        return ranked[0] if ranked else ""

    def device_signup_asked(self) -> bool:
        """Does a device still show its own "create your account" page after the licence?"""
        settings = self.settings()
        choice = settings.get("device_signup")
        if choice == "ask":
            return True
        if choice == "off":
            return False
        return not settings["enabled"]                   # auto: accounts are made on the website once it is connected

    def public_settings(self) -> dict:
        settings = self.settings()
        source = self._key_source(settings)
        editions = self.backend.editions()
        return {
            "settings": dict(settings, free=dict(settings["free"], edition=self.free_edition(settings))),
            "editions": [{"id": k, "label": v.get("label") or k.title()} for k, v in
                         sorted(editions.items(), key=lambda kv: (kv[1].get("rank") or 0, kv[0]))],
            "google_keys": source.state(),
            "default_keys_url": idtoken.GOOGLE_KEYS_URL,
            "device_signup_now": self.device_signup_asked(),
            "can_issue": self.backend.can_write(),
            "prefix": PREFIX,
            "keys": self.keys(),
        }

    def save_settings(self, raw: dict) -> dict:
        if not isinstance(raw, dict):
            raise SiteError("The settings were not understood.", 400, "bad_request")
        new = self.settings()
        for name in ("enabled", "require_phone", "require_email", "recovery"):
            if name in raw:
                if not isinstance(raw[name], bool):
                    raise SiteError(f"{name} must be on or off.", 400, "bad_value")
                new[name] = raw[name]
        if "identity" in raw:
            if raw["identity"] not in IDENTITY:
                raise SiteError("Choose how the person is proven: firebase or website.", 400, "bad_value")
            new["identity"] = raw["identity"]
        if "project_id" in raw:
            project = str(raw["project_id"] or "").strip()
            if project and not idtoken.PROJECT_RE.fullmatch(project):
                raise SiteError("Enter the Firebase project ID as the Firebase console shows it, for example "
                                "spectranox-os (small letters, digits and hyphens).", 400, "bad_project")
            new["project_id"] = project
        if "keys_url" in raw:
            url = str(raw["keys_url"] or "").strip()
            if url:
                source = idtoken.KeySource(url, allow_loopback_http=self.test_mode)
                try:
                    source.check_url()
                except idtoken.TokenError:
                    raise SiteError("The address of Google's public keys must start with https://. Leave it "
                                    "empty to use Google's own address.", 400, "bad_url") from None
                if len(url) > 500:
                    raise SiteError("That address is too long.", 400, "bad_url")
            new["keys_url"] = url
        if "key_window_min" in raw:
            minutes = raw["key_window_min"]
            if isinstance(minutes, bool) or not isinstance(minutes, int) or not 5 <= minutes <= 1440:
                raise SiteError("The time a key may be shown after signing in is 5 to 1440 minutes.", 400, "bad_value")
            new["key_window_min"] = minutes
        if "device_signup" in raw:
            if raw["device_signup"] not in DEVICE_SIGNUP:
                raise SiteError("Choose how the account page on the device behaves.", 400, "bad_value")
            new["device_signup"] = raw["device_signup"]
        if isinstance(raw.get("free"), dict):
            free, given = dict(new["free"]), raw["free"]
            if "enabled" in given:
                if not isinstance(given["enabled"], bool):
                    raise SiteError("The Free Edition licence is on or off.", 400, "bad_value")
                free["enabled"] = given["enabled"]
            if "edition" in given:
                edition = str(given["edition"] or "")
                if edition and edition not in self.backend.editions():
                    raise SiteError("Choose one of the editions.", 400, "bad_edition")
                free["edition"] = edition
            for name, low, high, what in (("credits", 0, 1000000, "The starting credits"),
                                          ("daily_cap", 1, 100000, "The number of free licences in 24 hours")):
                if name in given:
                    value = given[name]
                    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
                        raise SiteError(f"{what} must be a whole number from {low} to {high}.", 400, "bad_value")
                    free[name] = value
            new["free"] = free
        if new["enabled"] and new["identity"] == "firebase" and not new["project_id"]:
            raise SiteError("Enter the Firebase project ID before switching the website connection on: without "
                            "it nobody's sign-in can be checked.", 400, "bad_project")
        self.store.set_json_meta(SETTINGS_KEY, new)
        self._source = None
        return new

    def _key_source(self, settings: dict) -> idtoken.KeySource:
        url = settings.get("keys_url") or idtoken.GOOGLE_KEYS_URL
        with self._lock:
            if self._source is None or self._source.url != url:
                self._source = idtoken.KeySource(url, allow_loopback_http=self.test_mode)
            return self._source

    # ------------------------------------------------------------------ the website's keys
    def _load_keys(self) -> list:
        try:
            doc = json.loads(self.keys_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return []
        rows = doc.get("keys") if isinstance(doc, dict) else None
        return [r for r in rows if isinstance(r, dict) and KEY_ID_RE.fullmatch(str(r.get("id") or ""))] if isinstance(rows, list) else []

    def _save_keys(self, rows: list) -> None:
        self.keys_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.keys_path.with_name(self.keys_path.name + ".tmp")
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            json.dump({"keys": rows}, fh, indent=1)
        os.replace(tmp, self.keys_path)
        try:
            os.chmod(self.keys_path, 0o600)
        except OSError:
            pass

    def keys(self) -> list:
        """The keys without their secrets, for the settings page."""
        used = self.store.json_meta("site_key_used", {})
        used = used if isinstance(used, dict) else {}
        with self._lock:
            used = dict(used, **self._used)
            return [{"id": r["id"], "name": r.get("name") or "", "enabled": r.get("enabled") is not False,
                     "created": r.get("created") or "", "created_by": r.get("created_by") or "",
                     "allow_ips": list(r.get("allow_ips") or []), "last_used": used.get(r["id"]) or ""}
                    for r in self._load_keys()]

    @staticmethod
    def _clean_ips(value) -> list:
        if value in (None, ""):
            return []
        if isinstance(value, str):
            value = [part for part in re.split(r"[\s,]+", value) if part]
        if not isinstance(value, list) or len(value) > 16:
            raise SiteError("Give at most 16 addresses or networks.", 400, "bad_address")
        out = []
        for item in value:
            try:
                out.append(str(ipaddress.ip_network(str(item).strip(), strict=False)))
            except ValueError:
                raise SiteError(f"{item} is not an address or a network such as 203.0.113.7 or 203.0.113.0/24.",
                                400, "bad_address") from None
        return out

    def create_key(self, name: str, allow_ips, admin: dict) -> dict:
        name = _text(name, 60)
        if not name:
            raise SiteError("Give the key a name, for example: Website (production).", 400, "bad_name")
        with self._lock:
            rows = self._load_keys()
            if len(rows) >= MAX_KEYS:
                raise SiteError(f"There are {MAX_KEYS} keys already. Remove one first.", 409, "too_many")
            row = {"id": "sk-" + secrets.token_hex(6), "name": name, "secret": secrets.token_urlsafe(32),
                   "enabled": True, "created": now_iso(), "created_by": admin.get("email") or admin.get("id") or "",
                   "allow_ips": self._clean_ips(allow_ips)}
            self._save_keys(rows + [row])
        return {"id": row["id"], "name": row["name"], "secret": row["secret"]}

    def change_key(self, key_id: str, changes: dict) -> dict:
        with self._lock:
            rows = self._load_keys()
            row = next((r for r in rows if r["id"] == key_id), None)
            if not row:
                raise SiteError("There is no such key.", 404, "not_found")
            if "name" in changes:
                name = _text(changes["name"], 60)
                if not name:
                    raise SiteError("Give the key a name.", 400, "bad_name")
                row["name"] = name
            if "enabled" in changes:
                if not isinstance(changes["enabled"], bool):
                    raise SiteError("A key is on or off.", 400, "bad_value")
                row["enabled"] = changes["enabled"]
            if "allow_ips" in changes:
                row["allow_ips"] = self._clean_ips(changes["allow_ips"])
            self._save_keys(rows)
        return {"id": row["id"], "name": row["name"], "enabled": row["enabled"], "allow_ips": row["allow_ips"]}

    def delete_key(self, key_id: str) -> dict:
        with self._lock:
            rows = self._load_keys()
            row = next((r for r in rows if r["id"] == key_id), None)
            if not row:
                raise SiteError("There is no such key.", 404, "not_found")
            self._save_keys([r for r in rows if r["id"] != key_id])
        return {"id": row["id"], "name": row.get("name") or ""}

    # ------------------------------------------------------------------ is it the website asking?
    def _actor(self, key: dict | None) -> dict:
        key = key or {}
        return {"id": "site:" + (key.get("id") or "unknown"), "email": "website (" + (key.get("name") or "unknown key") + ")",
                "role": "website"}

    def _refuse_caller(self, ip: str, why: str, key_id: str = "") -> None:
        self.bad_auth.hit(ip)
        self.audit.record(action="site.auth", outcome="denied", ip=ip, target_type="global", target_id="site",
                          target_label="Website connection", summary="A call to the website connection was refused: " + why,
                          detail={"key": key_id[:20], "reason": why})
        raise SiteError("This request is not from the website: " + why + ".", 401, "not_authenticated")

    def authenticate(self, method: str, path: str, headers: dict, raw: bytes, ip: str, secure: bool) -> dict:
        """The key a request was signed with. headers: lower-case names."""
        if not self.settings()["enabled"]:
            raise SiteError("The website connection is switched off on this server.", 503, "off")
        if headers.get("origin") or headers.get("sec-fetch-site"):
            raise SiteError("This address is for the website's server, not for a browser.", 403, "server_only")
        if not secure and not _loopback(ip):
            raise SiteError("Use https.", 400, "https_required")
        if self.bad_auth.blocked(ip) > 0:
            raise SiteError("Too many refused requests from this address. Try again in a few minutes.", 429, "throttled")
        key_id = str(headers.get("x-spectranox-key") or "")
        stamp = str(headers.get("x-spectranox-timestamp") or "")
        nonce = str(headers.get("x-spectranox-nonce") or "")
        signature = str(headers.get("x-spectranox-signature") or "").lower()
        if not KEY_ID_RE.fullmatch(key_id) or not SIGNATURE_RE.fullmatch(signature) or not NONCE_RE.fullmatch(nonce) \
                or not re.fullmatch(r"[0-9]{9,12}", stamp):
            self._refuse_caller(ip, "the signature headers are missing or malformed", key_id)
        key = next((r for r in self._load_keys() if r["id"] == key_id), None)
        if not key or key.get("enabled") is False:
            self._refuse_caller(ip, "the key is unknown or switched off", key_id)
        allowed = key.get("allow_ips") or []
        if allowed:
            try:
                address = ipaddress.ip_address(ip)
                inside = any(address in ipaddress.ip_network(net, strict=False) for net in allowed)
            except ValueError:
                inside = False
            if not inside:
                self._refuse_caller(ip, "the key may not be used from this address", key_id)
        now = time.time()
        if abs(now - int(stamp)) > TIME_WINDOW:
            self._refuse_caller(ip, "the request is too old or its clock is wrong", key_id)
        expected = "sha256=" + sign(str(key.get("secret") or ""), stamp, nonce, method, path, raw)
        if not hmac.compare_digest(expected, signature):
            self._refuse_caller(ip, "the signature does not match", key_id)
        with self._lock:
            for old in [k for k, until in self._nonces.items() if until < now]:
                del self._nonces[old]
            if (key_id, nonce) in self._nonces:
                replay = True
            else:
                replay = False
                self._nonces[(key_id, nonce)] = now + 2 * TIME_WINDOW
        if replay:
            self._refuse_caller(ip, "the request was sent before", key_id)
        if self.by_key.blocked(key_id) > 0:
            raise SiteError("Too many requests with this key. Slow down.", 429, "throttled")
        self.by_key.hit(key_id)
        self._touch(key_id, now)
        return {"id": key["id"], "name": key.get("name") or ""}

    def _touch(self, key_id: str, now: float) -> None:
        """Remember when a key was last used; written down at most once a minute."""
        stamp = now_iso()
        with self._lock:
            last = self._used.get(key_id) or ""
            self._used[key_id] = stamp
            due = last[:16] != stamp[:16]
        if due:
            saved = self.store.json_meta("site_key_used", {})
            saved = saved if isinstance(saved, dict) else {}
            saved[key_id] = stamp
            self.store.set_json_meta("site_key_used", saved)

    # ------------------------------------------------------------------ who is the person?
    def person(self, key: dict, body: dict, ip: str, *, fresh: bool = False) -> dict:
        """Who the request is about: from the Firebase ID token (checked against Google's keys) or,
        when the administrator chose so, from what the website itself vouches for."""
        settings = self.settings()
        body = body if isinstance(body, dict) else {}
        if self.bad_token.blocked(key["id"]) > 0:
            raise SiteError("Too many refused sign-ins through this key. Try again in a few minutes.", 429, "throttled")
        if settings["identity"] == "website":
            who = self._vouched(key, body, ip)
        else:
            who = self._signed_in(key, body, ip, settings)
        if settings["require_phone"] and not who["phone"]:
            raise SiteError("Verify your phone number first.", 403, "phone_required")
        if settings["require_email"] and not (who["email"] and who["email_verified"]):
            raise SiteError("Verify your e-mail address first.", 403, "email_required")
        if fresh and time.time() - who["auth_time"] > settings["key_window_min"] * 60:
            raise SiteError("Sign in again to continue.", 403, "sign_in_again")
        return who

    def _signed_in(self, key: dict, body: dict, ip: str, settings: dict) -> dict:
        """The identity in the request's Firebase ID token."""
        if isinstance(body.get("person"), dict) and not body.get("id_token"):
            raise SiteError("This connection checks sign-ins with Firebase: send \"id_token\", not \"person\" "
                            "(Admin Center, Website, Who proves the person).", 400, "wrong_identity")
        try:
            claims = idtoken.verify(body.get("id_token"), settings["project_id"], self._key_source(settings))
        except idtoken.TokenError as exc:
            if exc.status == 503:
                raise SiteError("Sign-ins cannot be checked at the moment (" + str(exc) + ").", 503, exc.code) from None
            self.bad_token.hit(key["id"])
            self.audit.record(action="site.token", outcome="denied", actor=self._actor(key), ip=ip,
                              target_type="global", target_id="site", target_label="Website connection",
                              summary="A sign-in passed on by the website was refused: " + str(exc),
                              detail={"reason": exc.code})
            raise SiteError("This sign-in is not valid. Sign in again.", 401, "token_" + exc.code) from None
        return idtoken.identity(claims)

    def _vouched(self, key: dict, body: dict, ip: str) -> dict:
        """The person as the website vouches for them, in the signed request:

            "person": {"id": "1042",                     the website's own account id
                       "phone": "+919876543210",         the number the website verified ...
                       "phone_verified_at": "2026-12-23T10:15:00Z",   ... and when (absent: not verified)
                       "phone_channel": "whatsapp",      how: whatsapp, sms, call or other (for the log)
                       "email": "asha@example.com", "email_verified": true,
                       "signed_in_at": "2026-12-23T10:40:00Z"}        the person's last sign-in

        Only a phone number with the time it was verified counts as verified."""
        raw = body.get("person")
        if not isinstance(raw, dict):
            if body.get("id_token"):
                raise SiteError("This connection takes the person from the website's own sign-in: send \"person\", "
                                "not \"id_token\" (Admin Center, Website, Who proves the person).", 400, "wrong_identity")
            raise SiteError("The request does not say who is signed in: send \"person\".", 400, "person_missing")
        now = time.time()

        def refuse(why: str):
            self.audit.record(action="site.token", outcome="denied", actor=self._actor(key), ip=ip,
                              target_type="global", target_id="site", target_label="Website connection",
                              summary="A person passed on by the website was refused: " + why,
                              detail={"reason": "bad_person"})
            raise SiteError("The website sent a person this server cannot use: " + why + ".", 400, "bad_person")

        pid = raw.get("id")
        if isinstance(pid, int) and not isinstance(pid, bool):
            pid = str(pid)
        if not isinstance(pid, str) or not PERSON_ID_RE.fullmatch(pid):
            refuse("person.id must be the website's own account id (1 to 128 letters, digits and . _ : @ -)")
        phone = raw.get("phone") or ""
        if phone and (not isinstance(phone, str) or not PHONE_RE.fullmatch(phone)):
            refuse("person.phone must be the number with its country code, such as +919876543210")
        verified = None
        if raw.get("phone_verified_at") not in (None, ""):
            verified = _moment(raw.get("phone_verified_at"))
            if verified is None or verified > now + CLOCK_SKEW:
                refuse("person.phone_verified_at must be a time that has passed, such as 2026-12-23T10:15:00Z")
        email = ""
        if raw.get("email") not in (None, ""):
            email = security.clean_email(raw.get("email")) or ""
            if not email:
                refuse("person.email is not an e-mail address")
        if raw.get("email_verified") not in (None, True, False):
            refuse("person.email_verified is true or false")
        signed_in = _moment(raw.get("signed_in_at"))
        if signed_in is None or signed_in > now + CLOCK_SKEW:
            refuse("person.signed_in_at must be the time of the person's last sign-in, such as 2026-12-23T10:40:00Z")
        channel = raw.get("phone_channel") or ""
        channel = channel if channel in PHONE_CHANNELS else ("other" if channel else "")
        return {"uid": WEBSITE_UID + pid, "phone": phone if (phone and verified is not None) else "",
                "email": email, "email_verified": raw.get("email_verified") is True and bool(email),
                "provider": "website" + (":" + channel if channel else ""), "auth_time": int(signed_in),
                "expires": 0}

    @staticmethod
    def _linkable(user: dict, who: dict) -> bool:
        """May this existing account be given to the person? One that was never signed in to from the
        website, or one made while the other way of proving people was chosen (the administrator
        switched it: the person keeps their account)."""
        uid = user.get("auth_uid") or ""
        return not uid or uid.startswith(WEBSITE_UID) != who["uid"].startswith(WEBSITE_UID)

    def _link_candidate(self, who: dict) -> dict | None:
        """An account that exists already and provably belongs to this person: the same verified
        phone number, or the same e-mail address when Google says it is verified."""
        if who["phone"]:
            same = [u for u in self.store.users_by_phone(who["phone"]) if self._linkable(u, who)]
            if len(same) == 1:
                return same[0]
        if who["email"] and who["email_verified"]:
            user = self.store.user_by_email(who["email"])
            if user and self._linkable(user, who):
                return user
        return None

    def account(self, key: dict, body: dict, ip: str, who: dict | None = None, *, create: bool = True) -> tuple:
        """(user, what happened): the account of the signed-in person, made or linked when needed."""
        who = who or self.person(key, body, ip)
        body = body if isinstance(body, dict) else {}
        name = _text(body.get("name"), 120)
        offered = security.clean_email(body.get("email")) if body.get("email") else None
        consent = body.get("consent") if isinstance(body.get("consent"), dict) else None
        happened = "found"
        with self.store.transaction():
            user = self.store.user_by_auth_uid(who["uid"])
            if not user:
                user = self._link_candidate(who)
                if user:
                    user["auth_uid"] = who["uid"]
                    happened = "linked"
                elif not create:
                    raise SiteError("This person has no account yet.", 404, "no_account")
                else:
                    user = {"id": security.new_id("u"), "org_id": None, "name": "", "email": "", "phone": "",
                            "external_id": "", "status": "active", "source": "website", "pw_hash": "",
                            "email_verified": 0, "phone_verified": 0, "notes": "", "created": now_iso(),
                            "last_seen": None, "auth_uid": who["uid"], "consent": ""}
                    happened = "created"
            if user["status"] != "active":
                raise SiteError("This account is disabled. Contact support.", 403, "account_disabled")
            if who["phone"]:
                user["phone"], user["phone_verified"] = who["phone"], 1
            email_note = ""
            if who["email"]:
                other = self.store.user_by_email(who["email"])
                if other and other["id"] != user["id"]:
                    email_note = "in_use"                 # another account has that address: it is not taken over
                else:
                    user["email"], user["email_verified"] = who["email"], 1 if who["email_verified"] else 0
            elif offered and not user["email"]:
                other = self.store.user_by_email(offered)
                if other and other["id"] != user["id"]:
                    email_note = "in_use"
                else:
                    user["email"], user["email_verified"] = offered, 0
            if name and (happened == "created" or not user["name"]):
                user["name"] = name
            if not user["name"]:
                user["name"] = (user["email"].split("@")[0] if user["email"] else "Spectranox user")
            if consent:
                user["consent"] = json.dumps({"terms": _text(consent.get("terms"), 40), "at": _text(consent.get("at"), 40) or now_iso()},
                                             separators=(",", ":"))
            user["last_seen"] = now_iso()
            self.store.save_user(user)
        if happened != "found":
            self.audit.record(action="site.account", actor=self._actor(key), ip=ip, target_type="user",
                              target_id=user["id"], target_label=user["email"] or user["name"],
                              summary=("Account created on the website" if happened == "created"
                                       else "An existing account was linked to a website sign-in"),
                              detail={"how": happened, "provider": who["provider"], "phone_verified": bool(who["phone"]),
                                      "email_verified": bool(who["email"] and who["email_verified"])})
        return user, {"happened": happened, "email_note": email_note}

    # ------------------------------------------------------------------ the Free Edition licence
    def _pepper(self) -> bytes:
        value = self.store.meta("site_pepper")
        if not value or not re.fullmatch(r"[0-9a-f]{64}", value):
            value = secrets.token_hex(32)
            self.store.set_meta("site_pepper", value)
        return bytes.fromhex(value)

    def phone_hash(self, phone: str) -> str:
        return hmac.new(self._pepper(), phone.encode("ascii", "replace"), hashlib.sha256).hexdigest()

    def owned(self, user_id: str) -> list:
        """The hashes of the licences that belong to this account."""
        return sorted(h for h, m in self.store.license_meta().items() if m.get("user_id") == user_id)

    def free_state(self, user: dict, who: dict | None = None) -> dict:
        """Can this person get the Free Edition licence now, and if not, why not."""
        settings = self.settings()
        edition = self.free_edition(settings)
        if not settings["free"]["enabled"] or not edition:
            return {"available": False, "reason": "off"}
        snap = self.backend.snapshot()
        for h in self.owned(user["id"]):
            rec = snap["licenses"].get(h) or snap["ledger"].get(h) or {}
            if isinstance(rec, dict) and (rec.get("edition") or "") == edition and rec.get("revoked") is not True:
                return {"available": False, "reason": "has_one", "hash": h}
        phone = (who or {}).get("phone") or user.get("phone") or ""
        if not phone:
            return {"available": False, "reason": "phone_required"}
        if self.store.free_claim(self.phone_hash(phone)):
            return {"available": False, "reason": "used"}
        if not self.backend.can_write():
            return {"available": False, "reason": "not_live"}
        return {"available": True, "reason": "", "edition": edition, "credits": settings["free"]["credits"]}

    def claim_free(self, key: dict, user: dict, who: dict, ip: str) -> tuple:
        """(licence hash, newly issued?) of the person's Free Edition licence."""
        settings = self.settings()
        state = self.free_state(user, who)
        if state["reason"] == "has_one":
            return state["hash"], False
        if state["reason"] == "off":
            raise SiteError("A Free Edition licence is not given out on the website at the moment.", 403, "free_off")
        if state["reason"] == "phone_required":
            raise SiteError("Verify your phone number first.", 403, "phone_required")
        if state["reason"] == "used":
            raise SiteError("This phone number already had its Free Edition licence.", 409, "free_used")
        if state["reason"] == "not_live":
            raise SiteError("Licences cannot be issued at the moment.", 503, "not_live")
        day = time.strftime("%Y-%m-%d", time.gmtime())
        last_day = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 86400))
        if self.store.free_claims_since(last_day) >= settings["free"]["daily_cap"]:
            self.audit.record(action="site.free.cap", outcome="denied", actor=self._actor(key), ip=ip,
                              target_type="global", target_id="site", target_label="Website connection",
                              summary="The number of Free Edition licences allowed in 24 hours was reached",
                              detail={"cap": settings["free"]["daily_cap"]})
            raise SiteError("No more Free Edition licences can be given out right now. Try again in a few hours.",
                            429, "free_cap")
        edition, credits = state["edition"], settings["free"]["credits"]
        argv = ["license", "new", "1", "--edition", edition, "--label=Website sign-up"]
        if credits:
            argv.append("--credits=%d" % credits)
        phone_hash = self.phone_hash(who["phone"])
        with self.backend.lock:
            before = set(self.backend.ctx.ledger())
            self.backend.console(*argv)
            made = [h for h in self.backend.ctx.ledger() if h not in before and HASH_RE.fullmatch(h)]
        if len(made) != 1:
            raise SiteError("The licence could not be issued.", 500, "nothing_made")
        with self.store.transaction():
            self.store.set_license_meta(made[0], user_id=user["id"], org_id=user.get("org_id"))
            self.store.add_free_claim(phone_hash, user["id"], made[0], day)
        self.backend.forget()
        self.audit.record(action="site.free.issue", actor=self._actor(key), ip=ip, target_type="license",
                          target_id=made[0], target_label="Website sign-up",
                          summary="Issued a Free Edition licence on the website",
                          detail={"hash": made[0], "edition": edition, "credits": credits, "user": user["id"]})
        return made[0], True

    # ------------------------------------------------------------------ a forgotten system password
    def recovery_code(self, key: dict, user: dict, key_hash: str, machine: str, ip: str) -> dict:
        if not self.settings()["recovery"]:
            raise SiteError("Recovery codes are not given out on the website.", 403, "recovery_off")
        key_hash, machine = str(key_hash or "").lower(), str(machine or "").lower()
        if not HASH_RE.fullmatch(key_hash) or not MACHINE_RE.fullmatch(machine):
            raise SiteError("Name the licence and the device.", 400, "bad_request")
        if key_hash not in self.owned(user["id"]):
            raise SiteError("That licence is not in this account.", 404, "not_yours")
        snap = self.backend.snapshot()
        if machine not in {row["machine"] for row in self.backend.activation_rows(snap, key_hash)}:
            raise SiteError("That device has not activated this licence.", 404, "no_device")
        if self.recovery_by_user.blocked(user["id"]) > 0:
            raise SiteError("Too many recovery codes in the last 24 hours. Try again later or contact support.",
                            429, "throttled")
        self.recovery_by_user.hit(user["id"])
        return self.accounts.issue_owner_code(user, key_hash, machine, self._actor(key), ip)
