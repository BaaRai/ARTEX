"""User accounts: what a person registers on their device after the licence is verified, and the
recovery of a forgotten system password.

What a device may ask (the "device API", no administrator signed in):

    status      is this device already registered to an account?
    register    e-mail, phone and a password verifier, right after the licence was verified
    recover     start:    e-mail + phone of the account  -> a one-time code is sent
                verify:   the code                        -> a short-lived grant
                complete: the grant + a new verifier      -> the account password is replaced

and what an administrator may do from the console: issue a one-time recovery code for a device
(for a user who can prove who they are to the helpdesk), disable an account, unlink a device.

Rules this module keeps:

  * Knowing someone's e-mail address and phone number proves nothing. A reset needs a code that
    was SENT to the account's e-mail or phone, or one an administrator issued.
  * The password itself never arrives here. The device derives a verifier from it
    (PBKDF2-HMAC-SHA256, 210,000 rounds, salted with the e-mail) and only that is sent; what is
    stored is scrypt over the verifier. The system password is set on the device, by the device.
  * A device proves its licence with a token derived from the licence key (the key itself is
    never sent): HMAC-SHA256(key, "spectranox-account-v1"). The server checks it against the key
    in the vendor's ledger.
  * Every answer about an account that a stranger could probe is the same whether the account
    exists or not, and every door is throttled per device, per account and per address.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import smtplib
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from email.message import EmailMessage
from pathlib import Path

from . import security
from .backend import HASH_RE, MACHINE_RE, Backend, BackendError
from .store import Store, now_iso

ACCOUNT_TOKEN_MESSAGE = b"spectranox-account-v1"
VERIFIER_RE = re.compile(r"^[0-9a-f]{64}$")
TOKEN_RE = re.compile(r"^[0-9a-f]{64}$")
VERIFIER_ROUNDS = 210000
PHONE_RE = re.compile(r"^\+[1-9][0-9]{7,14}$")

CODE_TTL = 10 * 60                 # a code that was sent
ADMIN_CODE_TTL = 15 * 60           # a code an administrator issued
GRANT_TTL = 10 * 60
MAX_ATTEMPTS = 5
MAX_CODES_PER_HOUR = 5
_ADMIN_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


class AccountError(BackendError):
    def __init__(self, message: str, status: int = 400, code: str = "refused"):
        super().__init__(message, status)
        self.code = code


# --------------------------------------------------------------------------- #
# Small pure helpers (the device computes the same things)
# --------------------------------------------------------------------------- #

def account_token(license_key: str, canonical) -> str:
    return hmac.new(canonical(license_key).encode("ascii"), ACCOUNT_TOKEN_MESSAGE, hashlib.sha256).hexdigest()


def password_verifier(password: str, email: str) -> str:
    """What a device sends instead of the password."""
    salt = ("spectranox-account-v1:" + email.strip().lower()).encode("utf-8")
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, VERIFIER_ROUNDS).hex()


def clean_phone(text) -> str | None:
    """A phone number in international form (+919876543210), or None."""
    raw = str(text or "").strip()
    digits = re.sub(r"[\s\-().]", "", raw)
    if digits.startswith("00"):
        digits = "+" + digits[2:]
    return digits if PHONE_RE.fullmatch(digits) else None


def mask_email(email: str) -> str:
    name, _, domain = email.partition("@")
    shown = name[:1] + "\u2022" * max(1, min(len(name) - 1, 6))
    return f"{shown}@{domain}"


def mask_phone(phone: str) -> str:
    return phone[:3] + "\u2022" * max(2, len(phone) - 5) + phone[-2:]


def _code_hash(code_id: str, code: str) -> str:
    clean = re.sub(r"[^A-Z0-9]", "", str(code or "").upper())
    return hashlib.sha256(f"spectranox-recovery:{code_id}:{clean}".encode("ascii", "replace")).hexdigest()


def _grant_hash(grant: str) -> str:
    return hashlib.sha256(("spectranox-recovery-grant:" + str(grant)).encode("utf-8")).hexdigest()


# --------------------------------------------------------------------------- #
# Delivery: e-mail and SMS
# --------------------------------------------------------------------------- #

class Delivery:
    """Sends a one-time code by e-mail (SMTP) and by SMS (an HTTP gateway of your provider).

    Settings live in <data>/delivery.json, written from the console's Settings page:

        {"email": {"enabled": true, "host": "smtp.example.com", "port": 587, "security": "starttls",
                   "username": "...", "password": "...", "from": "Spectranox <no-reply@example.com>"},
         "sms":   {"enabled": true, "method": "POST", "url": "https://sms.example.com/send",
                   "headers": {"Authorization": "Bearer ..."},
                   "body": "{\\"to\\": \\"{phone}\\", \\"text\\": \\"{message}\\"}",
                   "content_type": "application/json"}}

    {phone}, {code} and {message} are filled in (URL-encoded inside the address, JSON-escaped in
    a JSON body). With "outbox" set to a folder, nothing is sent and each message is written
    there as a file: that is how the tests and a trial run on one PC read the codes."""

    def __init__(self, path, outbox=None):
        self.path = Path(path)
        self.outbox = Path(outbox) if outbox else None

    def settings(self) -> dict:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            data = {}
        return data if isinstance(data, dict) else {}

    def save(self, settings: dict) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(self.path.name + ".tmp")
        tmp.write_text(json.dumps(settings, indent=2, sort_keys=True), encoding="utf-8")
        os.replace(tmp, self.path)
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def public_settings(self) -> dict:
        """The settings without their secrets, for the Settings page."""
        s = self.settings()
        email = dict(s.get("email") or {})
        sms = dict(s.get("sms") or {})
        email["password"] = bool(email.get("password"))
        sms["headers"] = sorted((sms.get("headers") or {}).keys())
        return {"email": email, "sms": sms, "outbox": str(self.outbox) if self.outbox else ""}

    def channels(self) -> list:
        if self.outbox:
            return ["email", "sms"]
        s = self.settings()
        out = []
        if (s.get("email") or {}).get("enabled") and (s.get("email") or {}).get("host"):
            out.append("email")
        if (s.get("sms") or {}).get("enabled") and (s.get("sms") or {}).get("url"):
            out.append("sms")
        return out

    def _to_outbox(self, channel: str, to: str, text: str) -> None:
        self.outbox.mkdir(parents=True, exist_ok=True)
        name = f"{int(time.time() * 1000)}-{channel}-{secrets.token_hex(3)}.json"
        (self.outbox / name).write_text(json.dumps({"channel": channel, "to": to, "text": text,
                                                    "ts": now_iso()}), encoding="utf-8")

    def send_email(self, to: str, subject: str, text: str) -> None:
        if self.outbox:
            return self._to_outbox("email", to, text)
        cfg = self.settings().get("email") or {}
        if not cfg.get("enabled") or not cfg.get("host"):
            raise AccountError("e-mail sending is not set up", 503, "delivery_unavailable")
        msg = EmailMessage()
        msg["From"] = cfg.get("from") or cfg.get("username") or "no-reply@localhost"
        msg["To"] = to
        msg["Subject"] = subject
        msg.set_content(text)
        port = int(cfg.get("port") or (465 if cfg.get("security") == "ssl" else 587))
        context = ssl.create_default_context()
        try:
            if cfg.get("security") == "ssl":
                smtp = smtplib.SMTP_SSL(cfg["host"], port, timeout=20, context=context)
            else:
                smtp = smtplib.SMTP(cfg["host"], port, timeout=20)
            with smtp:
                if cfg.get("security", "starttls") == "starttls":
                    smtp.starttls(context=context)
                if cfg.get("username"):
                    smtp.login(cfg["username"], cfg.get("password") or "")
                smtp.send_message(msg)
        except (OSError, smtplib.SMTPException) as exc:
            raise AccountError(f"the e-mail could not be sent: {type(exc).__name__}", 502,
                               "delivery_failed") from None

    def send_sms(self, phone: str, code: str, text: str) -> None:
        if self.outbox:
            return self._to_outbox("sms", phone, text)
        cfg = self.settings().get("sms") or {}
        if not cfg.get("enabled") or not cfg.get("url"):
            raise AccountError("SMS sending is not set up", 503, "delivery_unavailable")
        if not str(cfg["url"]).startswith("https://"):
            raise AccountError("the SMS gateway address must be https", 503, "delivery_unavailable")
        quote = urllib.parse.quote
        url = str(cfg["url"]).replace("{phone}", quote(phone, safe="")).replace("{code}", quote(code, safe="")) \
            .replace("{message}", quote(text, safe=""))
        body = cfg.get("body")
        data = None
        headers = {"User-Agent": "spectranox-admin-center/1.0"}
        headers.update({str(k): str(v) for k, v in (cfg.get("headers") or {}).items()})
        if body:
            ctype = cfg.get("content_type") or "application/json"
            if "json" in ctype:
                esc = lambda s: json.dumps(s)[1:-1]                       # noqa: E731
            else:
                esc = lambda s: quote(s, safe="")                         # noqa: E731
            data = str(body).replace("{phone}", esc(phone)).replace("{code}", esc(code)) \
                .replace("{message}", esc(text)).encode("utf-8")
            headers["Content-Type"] = ctype
        req = urllib.request.Request(url, data=data, method=(cfg.get("method") or ("POST" if data else "GET")).upper(),
                                     headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                if resp.status >= 300:
                    raise AccountError(f"the SMS gateway answered {resp.status}", 502, "delivery_failed")
        except urllib.error.HTTPError as exc:
            raise AccountError(f"the SMS gateway answered {exc.code}", 502, "delivery_failed") from None
        except (urllib.error.URLError, OSError) as exc:
            raise AccountError(f"the SMS gateway could not be reached: {type(exc).__name__}", 502,
                               "delivery_failed") from None


# --------------------------------------------------------------------------- #
# Accounts
# --------------------------------------------------------------------------- #

class Accounts:
    def __init__(self, store: Store, backend: Backend, audit, delivery: Delivery):
        self.store, self.backend, self.audit, self.delivery = store, backend, audit, delivery
        # Every device-API call, per address. A classroom or an office is one address: a hundred
        # machines that activate in the same ten minutes must all get their answer.
        self.by_ip = security.Throttle(300, 600)
        self.by_device = security.Throttle(12, 3600)       # registrations and recovery starts, per device
        self.by_account = security.Throttle(8, 3600)       # recovery starts and wrong codes, per account
        self.wrong_proof = security.Throttle(10, 3600)     # wrong licence tokens, per address
        # Does a device still show its own "create your account" page? The website connection
        # answers this (site.py): once people register on the website, the device does not ask.
        self.ask_on_device = lambda: True
        self.holds_place = lambda key_hash, machine: True  # places.py answers this once it is there

    # ---- shared checks
    def _ids(self, key_hash, machine) -> tuple:
        key_hash, machine = str(key_hash or "").lower(), str(machine or "").lower()
        if not HASH_RE.fullmatch(key_hash) or not MACHINE_RE.fullmatch(machine):
            raise AccountError("The request did not name a licence and a device.", 400, "bad_request")
        return key_hash, machine

    def _throttle(self, throttle, key, what="requests") -> None:
        wait = throttle.blocked(key)
        if wait > 0:
            minutes = max(1, int(wait // 60) + 1)
            raise AccountError(f"Too many {what}. Try again in {minutes} minute{'s' if minutes != 1 else ''}.",
                               429, "throttled")

    def _license(self, key_hash: str) -> dict:
        """The licence record when it is usable; a refusal otherwise."""
        snap = self.backend.snapshot()
        rec = snap["licenses"].get(key_hash)
        if not isinstance(rec, dict):
            raise AccountError("This licence is not known.", 403, "license_unknown")
        state, _ = self.backend.license_state(rec)
        if state in ("revoked", "expired"):
            raise AccountError(f"This licence is {state}.", 403, "license_inactive")
        return rec

    def _activated(self, key_hash: str, machine: str) -> bool:
        """True when the licence database holds this machine's activation of this licence, and it has a
        place there (places.py): one that was removed or waits for a place counts as not activated."""
        if self.backend.mode() == "export":
            return True                                  # no device data on this side at all
        try:
            row = self.backend.get(f"{self.backend.mod.ACTIVATIONS}/{key_hash}/{machine}")
        except BackendError:
            return False
        return isinstance(row, dict) and self.holds_place(key_hash, machine)

    def _proof_ok(self, key_hash: str, rec: dict, token: str) -> bool:
        if not TOKEN_RE.fullmatch(str(token or "")):
            return False
        key = self.backend.key_of(key_hash)
        if key:
            return hmac.compare_digest(account_token(key, self.backend.mod.canonical_key), token)
        stored = (rec.get("account") or {}).get("auth") if isinstance(rec.get("account"), dict) else None
        if isinstance(stored, str) and re.fullmatch(r"[0-9a-f]{64}", stored):
            return hmac.compare_digest(hashlib.sha256(token.encode("ascii")).hexdigest(), stored)
        return False

    def _actor(self, user: dict | None) -> dict:
        return {"id": (user or {}).get("id") or "", "email": (user or {}).get("email") or "device", "role": "user"}

    # ---- what a device asks
    def status(self, key_hash, machine, ip: str) -> dict:
        key_hash, machine = self._ids(key_hash, machine)
        self._throttle(self.by_ip, ip)
        self.by_ip.hit(ip)
        link = self.store.device_link(key_hash, machine)
        user = self.store.user(link["user_id"]) if link else None
        channels = self.delivery.channels()
        if not user:
            # No account was made on this device. The licence may still belong to a person who
            # registered on the website: then there is nothing to ask for here.
            owner = self._owner(key_hash)
            answer = {"registered": False, "ask": bool(self.ask_on_device()) and owner is None,
                      "owned": owner is not None, "recovery_channels": channels}
            if owner:
                answer["email_hint"] = mask_email(owner["email"]) if owner["email"] else ""
                answer["disabled"] = owner["status"] != "active"
            return answer
        return {"registered": True, "ask": False, "email_hint": mask_email(user["email"]) if user["email"] else "",
                "disabled": user["status"] != "active", "recovery_channels": channels}

    def _owner(self, key_hash: str) -> dict | None:
        """The account a licence belongs to when that account signs in on the website."""
        owner_id = self.store.license_meta_of(key_hash).get("user_id")
        user = self.store.user(owner_id) if owner_id else None
        return user if user and user.get("auth_uid") else None

    def _account_of(self, key_hash: str, machine: str) -> dict | None:
        """Whose device this is: the account made on it, else the website account that owns its licence."""
        link = self.store.device_link(key_hash, machine)
        user = self.store.user(link["user_id"]) if link else None
        return user or self._owner(key_hash)

    def uid_for(self, user: dict | None) -> str:
        """The account's Firebase id when it has one (website accounts), else a stable id derived
        from the account id so a device-only account still has its own private area."""
        if not user:
            return ""
        return str(user.get("auth_uid") or ("spx-" + str(user.get("id") or "")))

    def resolve_uid_for_device(self, body: dict, ip: str) -> tuple[str, str]:
        """Prove a device's licence and return (uid, machine) for its owner's remote area.
        Raises AccountError the same way register/credits do."""
        key_hash, machine = self._ids(body.get("key_hash"), body.get("machine"))
        self._throttle(self.by_ip, ip)
        self.by_ip.hit(ip)
        rec = self._license(key_hash)
        if not self._proof_ok(key_hash, rec, body.get("token")):
            self.wrong_proof.hit(ip)
            raise AccountError("This device could not prove its licence.", 403, "proof_failed")
        if not self._activated(key_hash, machine):
            raise AccountError("This device has not activated this licence.", 403, "not_activated")
        user = self._account_of(key_hash, machine)
        uid = self.uid_for(user)
        if not uid:
            raise AccountError("Sign in on the website first, then turn on remote control.", 403, "no_account")
        if user and user.get("status") not in (None, "active"):
            raise AccountError("This account is not active.", 403, "disabled")
        return uid, machine

    def register(self, body: dict, ip: str) -> dict:
        key_hash, machine = self._ids(body.get("key_hash"), body.get("machine"))
        self._throttle(self.by_ip, ip)
        self._throttle(self.wrong_proof, ip, "attempts")
        self._throttle(self.by_device, (key_hash, machine), "attempts for this device")
        self.by_ip.hit(ip)
        if not self.ask_on_device():
            raise AccountError("Accounts are made on the website. Sign in there to see your licences and to "
                               "reset a forgotten password.", 403, "signup_on_website")
        rec = self._license(key_hash)
        if not self._proof_ok(key_hash, rec, body.get("token")):
            self.wrong_proof.hit(ip)
            self.audit.record(action="account.register", outcome="denied", ip=ip, target_type="device",
                              target_id=f"{key_hash}/{machine}", summary="Registration refused: wrong licence proof")
            raise AccountError("This device could not prove its licence. Verify the licence again.", 403,
                               "proof_failed")
        if not self._activated(key_hash, machine):
            raise AccountError("This device has not activated this licence.", 403, "not_activated")
        email = security.clean_email(body.get("email"))
        phone = clean_phone(body.get("phone"))
        name = re.sub(r"\s+", " ", str(body.get("name") or "")).strip()[:120]
        verifier = str(body.get("verifier") or "").lower()
        if not email:
            raise AccountError("Enter a valid e-mail address.", 400, "bad_email")
        if not phone:
            raise AccountError("Enter the phone number with its country code, for example +919876543210.", 400,
                               "bad_phone")
        if not VERIFIER_RE.fullmatch(verifier):
            raise AccountError("The password could not be read. Update the system and try again.", 400,
                               "bad_verifier")
        self.by_device.hit((key_hash, machine))
        # The slow password work happens before the database is touched, so nothing is held
        # while it runs and a refusal is recorded (a refusal inside a transaction would be
        # rolled back together with its own audit entry).
        existing = self.store.user_by_email(email)
        if existing and existing["status"] != "active":
            raise AccountError("This account is disabled. Contact support.", 403, "account_disabled")
        if existing and existing["pw_hash"]:
            self._throttle(self.by_account, existing["id"], "attempts for this account")
            if not security.verify_password(verifier, existing["pw_hash"]):
                self.by_account.hit(existing["id"])
                self.audit.record(action="account.register", outcome="denied", ip=ip, target_type="user",
                                  target_id=existing["id"], target_label=email,
                                  summary="Sign-in from a new device refused: wrong password",
                                  detail={"license": key_hash, "machine": machine})
                # A new device cannot reset that password: recovery belongs to a device the
                # account already has. So the sentence names only what can be done here.
                raise AccountError("This e-mail address already has an account, and that is not its password. "
                                   "Enter the password of that account.", 403, "wrong_password")
        new_hash = "" if existing and existing["pw_hash"] else security.hash_password(verifier)
        with self.store.transaction():
            current = self.store.user_by_email(email)
            if (current is None) != (existing is None) or (current and current["pw_hash"] != existing["pw_hash"]):
                raise AccountError("The account changed while you were registering. Try again.", 409, "retry")
            if current:
                # The address already has an account: this is a sign-in from one more device. An
                # account an administrator added by hand has no password yet. A device claims it
                # only with the licence that administrator gave that person (or one that is given
                # to nobody): somebody else's licence does not take over a prepared account.
                if not current["pw_hash"]:
                    owner = self.store.license_meta_of(key_hash).get("user_id")
                    if owner and owner != current["id"]:
                        raise AccountError("This e-mail address is reserved for another licence. Contact "
                                           "support.", 403, "reserved")
                    current.update(pw_hash=new_hash, phone=phone, source="device",
                                   name=current["name"] or name or email.split("@")[0])
                current["last_seen"] = now_iso()
                self.store.save_user(current)
                user, created = current, False
            else:
                user = {"id": security.new_id("u"), "org_id": None, "name": name or email.split("@")[0],
                        "email": email, "phone": phone, "external_id": "", "status": "active", "source": "device",
                        "pw_hash": new_hash, "email_verified": 0, "phone_verified": 0,
                        "notes": "", "created": now_iso(), "last_seen": now_iso()}
                self.store.save_user(user)
                created = True
            self.store.link_device(key_hash, machine, user["id"])
            meta = self.store.license_meta_of(key_hash)
            if not meta.get("user_id"):
                self.store.set_license_meta(key_hash, user_id=user["id"])
            # The licence belongs to an organisation: so does the person who registers on it.
            if not user.get("org_id") and meta.get("org_id") and self.store.org(meta["org_id"]):
                user["org_id"] = meta["org_id"]
                self.store.save_user(user)
        self.audit.record(action="account.register", actor=self._actor(user), ip=ip, target_type="user",
                          target_id=user["id"], target_label=email,
                          summary=("Account created" if created else "Device added to the account")
                          + f" from device {machine[:8]}",
                          detail={"license": key_hash, "machine": machine, "new_account": created})
        return {"ok": True, "account": {"id": user["id"], "email": email, "name": user["name"]},
                "created": created}

    def recovery_start(self, body: dict, ip: str) -> dict:
        key_hash, machine = self._ids(body.get("key_hash"), body.get("machine"))
        self._throttle(self.by_ip, ip)
        self._throttle(self.by_device, (key_hash, machine), "attempts for this device")
        self.by_ip.hit(ip)
        self.by_device.hit((key_hash, machine))
        email = security.clean_email(body.get("email"))
        phone = clean_phone(body.get("phone"))
        channels = self.delivery.channels()
        # The same answer whether the details match or not: only the person who has the device
        # AND the mailbox or the phone learns anything from asking.
        answer = {"ok": True, "channels": channels,
                  "message": "If these details match the account of this device, a code is on its way."}
        if not channels:
            answer["message"] = ("Codes cannot be sent at the moment. Contact support with your device ID "
                                 "and ask for a recovery code.")
        user = self._account_of(key_hash, machine)
        if (not user or user["status"] != "active" or not email or not phone
                or not hmac.compare_digest(user["email"].lower(), email)
                or not hmac.compare_digest(user["phone"], phone)):
            return answer
        if self.by_account.blocked(user["id"]) > 0:
            return answer
        now = time.time()
        if self.store.recent_recovery_codes(key_hash, machine, now - 3600) >= MAX_CODES_PER_HOUR or not channels:
            return answer
        self.by_account.hit(user["id"])
        code = "".join(secrets.choice("0123456789") for _ in range(6))
        sent = []
        text = (f"Your Spectranox Security OS recovery code is {code}. It is valid for {CODE_TTL // 60} minutes. "
                "If you did not ask to reset the password of your Spectranox system, ignore this message.")
        for channel in channels:
            try:
                if channel == "email":
                    self.delivery.send_email(user["email"], "Your Spectranox recovery code", text)
                else:
                    self.delivery.send_sms(user["phone"], code, text)
                sent.append(channel)
            except AccountError:
                continue
        if sent:
            code_id = security.new_id("rc")
            self.store.add_recovery_code({"id": code_id, "user_id": user["id"], "hash": key_hash, "machine": machine,
                                          "channel": "+".join(sent), "code_hash": _code_hash(code_id, code),
                                          "created": now, "expires": now + CODE_TTL, "issued_by": ""})
        self.audit.record(action="account.recovery.start", actor=self._actor(user), ip=ip, target_type="user",
                          target_id=user["id"], target_label=user["email"],
                          outcome="ok" if sent else "failed",
                          summary=("Recovery code sent by " + " and ".join(sent)) if sent
                          else "A recovery code could not be sent",
                          detail={"license": key_hash, "machine": machine, "channels": sent})
        return answer

    def recovery_verify(self, body: dict, ip: str) -> dict:
        key_hash, machine = self._ids(body.get("key_hash"), body.get("machine"))
        self._throttle(self.by_ip, ip)
        self.by_ip.hit(ip)
        code = re.sub(r"[^A-Z0-9]", "", str(body.get("code") or "").upper())
        refusal = AccountError("That code is not right, or it has expired. Check it or ask for a new one.", 403,
                               "wrong_code")
        if not 6 <= len(code) <= 12:
            raise refusal
        now = time.time()
        rows = self.store.open_recovery_codes(key_hash, machine, now)
        if not rows:
            raise refusal
        match = None
        for row in rows:
            if row["attempts"] < MAX_ATTEMPTS and hmac.compare_digest(_code_hash(row["id"], code), row["code_hash"]):
                match = row
        if match is None:
            for row in rows:
                attempts = row["attempts"] + 1
                self.store.update_recovery_code(row["id"], attempts=attempts,
                                                expires=now - 1 if attempts >= MAX_ATTEMPTS else row["expires"])
            self.by_account.hit(rows[0]["user_id"])
            self.audit.record(action="account.recovery.verify", outcome="denied", ip=ip, target_type="user",
                              target_id=rows[0]["user_id"], summary="Wrong recovery code entered",
                              detail={"license": key_hash, "machine": machine})
            raise refusal
        user = self.store.user(match["user_id"])
        if not user or user["status"] != "active":
            raise AccountError("This account is disabled. Contact support.", 403, "account_disabled")
        grant = security.new_token()
        self.store.update_recovery_code(match["id"], used=now, grant_hash=_grant_hash(grant),
                                        grant_expires=now + GRANT_TTL)
        for row in rows:
            if row["id"] != match["id"]:
                self.store.update_recovery_code(row["id"], expires=now - 1)      # one code, one use
        if "email" in match["channel"]:
            user["email_verified"] = 1
        if "sms" in match["channel"]:
            user["phone_verified"] = 1
        self.store.save_user(user)
        self.audit.record(action="account.recovery.verify", actor=self._actor(user), ip=ip, target_type="user",
                          target_id=user["id"], target_label=user["email"],
                          summary="Recovery code accepted (" + match["channel"] + ")",
                          detail={"license": key_hash, "machine": machine, "channel": match["channel"]})
        return {"ok": True, "grant": grant, "valid_seconds": GRANT_TTL, "email": user["email"]}

    def recovery_complete(self, body: dict, ip: str) -> dict:
        key_hash, machine = self._ids(body.get("key_hash"), body.get("machine"))
        self._throttle(self.by_ip, ip)
        self.by_ip.hit(ip)
        verifier = str(body.get("verifier") or "").lower()
        row = self.store.recovery_code_by_grant(_grant_hash(body.get("grant") or ""))
        if (not row or row["hash"] != key_hash or row["machine"] != machine or row["grant_expires"] < time.time()):
            raise AccountError("The recovery has expired. Start again.", 403, "grant_expired")
        if not VERIFIER_RE.fullmatch(verifier):
            raise AccountError("The new password could not be read.", 400, "bad_verifier")
        user = self.store.user(row["user_id"])
        if not user or user["status"] != "active":
            raise AccountError("This account is disabled. Contact support.", 403, "account_disabled")
        user["pw_hash"] = security.hash_password(verifier)
        user["last_seen"] = now_iso()
        self.store.save_user(user)
        self.audit.record(action="account.recovery.complete", actor=self._actor(user), ip=ip, target_type="user",
                          target_id=user["id"], target_label=user["email"],
                          summary=f"Password reset from device {machine[:8]}",
                          detail={"license": key_hash, "machine": machine, "channel": row["channel"]})
        return {"ok": True}

    # ---- what the owner does on the website
    def issue_owner_code(self, user: dict, key_hash: str, machine: str, actor: dict, ip: str) -> dict:
        """A one-time code for one of the person's own devices, shown on the website's account page
        right after they signed in there. The caller has checked that the licence is theirs and
        that the device activated it."""
        key_hash, machine = self._ids(key_hash, machine)
        if user["status"] != "active":
            raise AccountError("This account is disabled. Contact support.", 403, "account_disabled")
        now = time.time()
        code = "".join(secrets.choice(_ADMIN_ALPHABET) for _ in range(8))
        code_id = security.new_id("rc")
        self.store.add_recovery_code({"id": code_id, "user_id": user["id"], "hash": key_hash, "machine": machine,
                                      "channel": "website", "code_hash": _code_hash(code_id, code), "created": now,
                                      "expires": now + ADMIN_CODE_TTL, "issued_by": actor.get("id") or "site"})
        self.audit.record(action="account.recovery.site", actor=actor, ip=ip, target_type="user",
                          target_id=user["id"], target_label=user["email"] or user["name"],
                          summary=f"Recovery code given to the owner on the website for device {machine[:8]}",
                          detail={"license": key_hash, "machine": machine, "valid_minutes": ADMIN_CODE_TTL // 60})
        return {"code": code[:4] + "-" + code[4:], "valid_minutes": ADMIN_CODE_TTL // 60}

    # ---- what an administrator does
    def issue_admin_code(self, admin: dict, key_hash: str, machine: str, ip: str) -> dict:
        key_hash, machine = self._ids(key_hash, machine)
        user = self._account_of(key_hash, machine)
        if not user:
            raise AccountError("This device has no registered account, so there is nothing to recover.", 409,
                               "not_registered")
        if user["status"] != "active":
            raise AccountError("This account is disabled. Enable it first.", 409, "account_disabled")
        now = time.time()
        code = "".join(secrets.choice(_ADMIN_ALPHABET) for _ in range(8))
        code_id = security.new_id("rc")
        self.store.add_recovery_code({"id": code_id, "user_id": user["id"], "hash": key_hash, "machine": machine,
                                      "channel": "admin", "code_hash": _code_hash(code_id, code), "created": now,
                                      "expires": now + ADMIN_CODE_TTL, "issued_by": admin["id"]})
        self.audit.record(action="account.recovery.issue", actor=admin, ip=ip, target_type="user",
                          target_id=user["id"], target_label=user["email"],
                          summary=f"Issued a recovery code for device {machine[:8]}",
                          detail={"license": key_hash, "machine": machine, "valid_minutes": ADMIN_CODE_TTL // 60})
        return {"code": code[:4] + "-" + code[4:], "valid_minutes": ADMIN_CODE_TTL // 60,
                "user": {"id": user["id"], "email": user["email"], "name": user["name"]}}
