"""Spectranox OS: the user's account on this machine.

After the license is verified, the person in front of the machine registers an e-mail address,
a phone number and a password. That account is what resets a forgotten system password later:
the person names the e-mail address and the phone number, a one-time code is sent to them (or
the helpdesk issues one), and with the code a new password is set.

This module is the machine's side of it: it talks to the vendor's account service and sets the
system password. It is used by the license screen (the "Create your account" and "Reset your
password" pages) and by the `spectranox-account` command.

What leaves the machine, and what does not:
  * the e-mail address, the phone number and the name the person typed;
  * NOT the password: a verifier is derived from it here (PBKDF2-HMAC-SHA256, 210,000 rounds,
    salted with the e-mail address) and only that is sent;
  * NOT the license key: registration proves the license with a token derived from the key
    (HMAC-SHA256(key, "spectranox-account-v1")); the token is kept in a root-only file so the
    key need not be typed again.
The account service's address comes from the signed configuration (endpoints.account), so a
changed database cannot point the machine's account details at another server. It must be https.

Standard library only.
"""
from __future__ import annotations

import hashlib
import hmac
import http.client
import importlib.util
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ACCOUNT_TOKEN_MESSAGE = b"spectranox-account-v1"
VERIFIER_ROUNDS = 210000
VERIFIER_SALT = "spectranox-account-v1:"
PASSWORD_MIN = 8
TIMEOUT = 15.0
USER_AGENT = "spectranox-account/1.0"

STATE_DIR = Path(os.environ.get("SPECTRANOX_ACCOUNT_VAR", "/var/lib/spectranox/account"))
STATE_PATH = STATE_DIR / "state.json"            # readable by everyone: registered or not, a hint of the address
TOKEN_PATH = STATE_DIR / "token"                 # root only: the license proof
# "Do this later" on the license screen: gone at the next start, when the question comes back.
DEFER_PATH = Path(os.environ.get("SPECTRANOX_ACCOUNT_RUN", "/run/spectranox")) / "account-later"
CONNECT_DEADLINE = 4.0                           # seconds to find out that the service cannot be reached

# The account's address as it may be shown: masked ("j\u2022\u2022\u2022\u2022@example.com"). The account service sends
# it, and it is shown on the license screen, printed by the command and kept in a file every user
# can read; so only a text of exactly this shape is taken (docs/ERROR-MESSAGES.md): one masked
# name, one @, a host name with a dot. Anything else the service put there is never shown.
HINT_RE = re.compile(r"^(?=[^@]*[\u2022*])[A-Za-z0-9._%+\-\u2022*]{1,40}@"
                     r"[A-Za-z0-9](?:[A-Za-z0-9.\-]{0,58}[A-Za-z0-9])?\.[A-Za-z]{2,24}$")
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9.\-]{0,251}[A-Za-z0-9])?\.[A-Za-z]{2,24}$")
PHONE_RE = re.compile(r"^\+[1-9][0-9]{7,14}$")

MSG_OFFLINE = "The account service could not be reached. Check the internet connection and try again."
MSG_NOT_SET_UP = "Accounts are not set up for this system yet."
# The service was reached and answered with a fault of its own: the connection is fine.
MSG_SERVICE_FAULT = "The account service is not working right now. Try again in a few minutes."
MSG_BAD_ANSWER = "The account service gave an answer this system could not read."
MSG_NOT_ACCEPTED = "The account service did not accept this. Try again later, or contact support."
MSG_BAD_KEY = "That is not a complete license key. A key has 25 letters and numbers."
MSG_CODE_SENT = "If these details match the account of this device, a code is on its way."
MSG_CODE_NOT_SENT = ("Codes cannot be sent at the moment. Contact support with your device ID "
                     "and ask for a recovery code.")

# What the account service may refuse with, by its code, and the sentence shown for it. The
# sentence is chosen here, on the device: what the service wrote is never shown, whatever it
# holds (docs/ERROR-MESSAGES.md). It goes to the root-only detail log with the HTTP status.
REFUSALS: dict[str, str] = {
    "bad_request": "The account service did not understand the request. Update the system and try again.",
    "throttled": "Too many tries. Wait a while and try again.",
    "license_unknown": "This license is not known to the account service. Contact support.",
    "license_inactive": "This license is no longer valid, so this cannot be done.",
    "proof_failed": "This device could not prove its license. Verify the license again.",
    "bad_proof": "This device could not prove its license. Verify the license again.",
    "not_activated": "This device has not activated this license.",
    "signup_on_website": ("Accounts are made on the website. Sign in there to see your licenses and to "
                          "reset a forgotten password."),
    "bad_email": "Enter a valid e-mail address.",
    "bad_phone": "Enter the phone number with its country code, for example +919876543210.",
    "bad_verifier": "The password could not be read. Update the system and try again.",
    "account_disabled": "This account is disabled. Contact support.",
    "disabled": "This account is disabled. Contact support.",
    "wrong_password": ("This e-mail address already has an account, and that is not its password. "
                       "Enter the password of that account."),
    "retry": "The account changed while you were registering. Try again.",
    "reserved": "This e-mail address is reserved for another license. Contact support.",
    "wrong_code": "That code is not right, or it has expired. Check it or ask for a new one.",
    "grant_expired": "The recovery has expired. Start again.",
    "no_credits": "This license does not have enough credits for this. Add credits under Settings, License.",
    "device_blocked": "This device is blocked, so credits cannot be used on it.",
    "unavailable": "Credits cannot be used at the moment.",
    "delivery_unavailable": MSG_CODE_NOT_SENT,
    "delivery_failed": MSG_CODE_NOT_SENT,
}
_CODE_RE = re.compile(r"[a-z][a-z0-9_]{0,39}")


class AccountError(Exception):
    """A refusal or a failure, with the sentence to show."""

    def __init__(self, message: str, code: str = "failed", status: int = 0):
        super().__init__(message)
        self.message, self.code, self.status = message, code, status


def _detail(code: str, detail: str) -> None:
    """The detail of a fault, for root only (the detail log). Never raises, never prints."""
    try:
        _guard().detail_log("account", code, detail)
    except Exception:
        pass


def _number(pattern: str, text: str) -> int | None:
    """One whole number from the service's sentence (a price, a balance, minutes to wait). Only
    the number is taken; the words around it are never shown."""
    found = re.search(pattern, text)
    return int(found.group(1)) if found else None


def refusal_sentence(code: str, server_text: str = "") -> str:
    """The sentence for one refusal of the account service, by its code."""
    text = str(server_text or "")[:400]
    if code == "no_credits":
        price, balance = _number(r"\bcosts (\d{1,9}) credit", text), _number(r"\bhas (\d{1,9})\.", text)
        if price is not None:
            costs = f"This costs {price} credit{'s' if price != 1 else ''} and this license "
            return costs + (f"has {balance}." if balance is not None else "does not have that many left.") \
                + " Add credits under Settings, License."
    if code == "throttled":
        minutes = _number(r"\bin (\d{1,5}) minute", text)
        if minutes is not None:
            return f"Too many tries. Try again in {minutes} minute{'s' if minutes != 1 else ''}."
    return REFUSALS.get(code, MSG_NOT_ACCEPTED)


def _load_sibling(name: str):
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


def _guard():
    return _load_sibling("spectranox_guard")


def _hub():
    return _load_sibling("spectranox_control")


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# --------------------------------------------------------------------------- #
# What the person types
# --------------------------------------------------------------------------- #

def clean_email(text) -> str | None:
    email = str(text or "").strip()
    return email.lower() if EMAIL_RE.fullmatch(email) and ".." not in email else None


def clean_hint(text) -> str:
    """A masked e-mail address as it may be shown, or "" when the text is anything else."""
    hint = text if isinstance(text, str) else ""
    return hint if HINT_RE.fullmatch(hint) and ".." not in hint else ""


def clean_phone(text) -> str | None:
    """A phone number in international form (+919876543210), or None."""
    digits = re.sub(r"[\s\-().]", "", str(text or "").strip())
    if digits.startswith("00"):
        digits = "+" + digits[2:]
    return digits if PHONE_RE.fullmatch(digits) else None


def password_problem(password, again=None, email: str = "") -> str | None:
    """None when the password can be the system password, otherwise the sentence to show."""
    if not isinstance(password, str) or not password:
        return "Choose a password."
    if len(password) < PASSWORD_MIN:
        return f"Use at least {PASSWORD_MIN} characters."
    if len(password) > 128:
        return "Use at most 128 characters."
    if "\n" in password or "\r" in password or "\x00" in password:
        return "The password cannot contain a line break."
    if password.strip() != password:
        return "The password cannot start or end with a space."
    if len(set(password)) < 4 or password.lower() in ("password", "12345678", "123456789", "qwertyuiop", "spectranox"):
        return "This password is too easy to guess."
    name = (email or "").split("@")[0].lower()
    if len(name) >= 4 and name in password.lower():
        return "Do not use your e-mail address in the password."
    if again is not None and password != again:
        return "The two passwords are not the same."
    return None


def verifier(password: str, email: str) -> str:
    """What is sent instead of the password."""
    salt = (VERIFIER_SALT + email.strip().lower()).encode("utf-8")
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, VERIFIER_ROUNDS).hex()


def token_for_key(license_key: str) -> str:
    """The proof of the license: derived from the key, never the key itself."""
    guard = _guard()
    if not guard.valid_license_format(str(license_key or "")):
        raise AccountError(MSG_BAD_KEY, "bad_key")    # also a key typed with a letter that is not A-Z
    canonical = guard.normalize_license_key(license_key)
    return hmac.new(canonical.encode("ascii"), ACCOUNT_TOKEN_MESSAGE, hashlib.sha256).hexdigest()


# --------------------------------------------------------------------------- #
# Where the account service is
# --------------------------------------------------------------------------- #

def _loopback(host: str) -> bool:
    host = (host or "").strip("[]").lower()
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def service_urls() -> list:
    """The account service's addresses from the SIGNED configuration, in order. https only
    (plain http is accepted for this machine itself, which is what tests use)."""
    try:
        eps = _hub().endpoints()
    except Exception:
        return []
    raw = eps.get("account") if isinstance(eps, dict) else None
    items = raw if isinstance(raw, list) else ([raw] if isinstance(raw, str) else [])
    out = []
    for url in items:
        if not isinstance(url, str):
            continue
        parts = urllib.parse.urlsplit(url.strip())
        if parts.scheme == "https" and parts.hostname:
            out.append(url.strip().rstrip("/"))
        elif parts.scheme == "http" and _loopback(parts.hostname or ""):
            out.append(url.strip().rstrip("/"))
    return out


def configured() -> bool:
    return bool(service_urls())


def refresh_settings() -> bool:
    """Fetch the vendor's signed settings now: they name the account service, and a machine
    that has just been activated may not have them yet. True when the license database
    answered. Never raises."""
    try:
        return bool(_hub().sync_once(("public",)).get("online"))
    except Exception:
        return False


def _can_connect(host: str, port: int, deadline: float = CONNECT_DEADLINE) -> bool:
    """A connection attempt that gives up after `deadline` seconds whatever happens: a name
    lookup with no network can otherwise hang far longer than any socket timeout."""
    result: list = []

    def work() -> None:
        try:
            with socket.create_connection((host, port), timeout=deadline):
                result.append(True)
        except OSError:
            result.append(False)

    thread = threading.Thread(target=work, daemon=True)
    thread.start()
    thread.join(deadline + 0.5)
    return bool(result and result[0])


def _ids() -> tuple:
    guard = _guard()
    state = guard.load_license_state() or {}
    key_hash = state.get("key_hash") if isinstance(state, dict) else None
    if not isinstance(key_hash, str) or not re.fullmatch(r"[0-9a-f]{32}", key_hash):
        raise AccountError("This system has no verified license yet.", "no_license")
    machine = re.sub(r"[^0-9a-f]", "", str(guard.machine_id()).lower())
    return key_hash, machine


def _post(name: str, body: dict) -> dict:
    """One call to the account service: the first address that answers decides."""
    urls = service_urls()
    if not urls:
        raise AccountError(MSG_NOT_SET_UP, "not_configured")
    data = json.dumps(body).encode("utf-8")
    last = None
    for base in urls:
        req = urllib.request.Request(base + "/device/v1/" + name, data=data, method="POST",
                                     headers={"Content-Type": "application/json", "Accept": "application/json",
                                              "User-Agent": USER_AGENT})
        parts = urllib.parse.urlsplit(base)
        host = parts.hostname or ""
        if not _can_connect(host, parts.port or (443 if parts.scheme == "https" else 80)):
            # Before any real failure only: a service that did answer with a fault says more.
            last = last or AccountError(MSG_OFFLINE, "offline")
            continue
        handlers = [urllib.request.ProxyHandler({})] if _loopback(host) else []
        if base.startswith("https://"):
            handlers.append(urllib.request.HTTPSHandler(context=ssl.create_default_context()))
        opener = urllib.request.build_opener(*handlers)
        try:
            with opener.open(req, timeout=TIMEOUT) as resp:
                raw = resp.read(1024 * 1024)
                return _parsed(raw)
        except urllib.error.HTTPError as err:
            raw = err.read(64 * 1024) or b""
            err.close()
            answer = _parsed(raw, strict=False)
            error = answer.get("error") if isinstance(answer.get("error"), dict) else {}
            if err.code >= 500 and not error:
                # The service was reached and failed: that is not "no connection". The next
                # address is still tried, as before.
                _detail("service_problem", f"POST {base}/device/v1/{name}: HTTP {err.code}, "
                                           f"the answer begins {raw[:200]!r}")
                last = AccountError(MSG_SERVICE_FAULT, "service_problem", err.code)
                continue
            code = str(error.get("code") or "")
            code = code if _CODE_RE.fullmatch(code) else "refused"
            said = str(error.get("message") or "")
            _detail(code, f"POST {base}/device/v1/{name}: HTTP {err.code}, the service says "
                          f"{code}: {said[:400]!r}" + ("" if error else f"; the answer begins {raw[:200]!r}"))
            raise AccountError(refusal_sentence(code, said), code, err.code) from None
        except http.client.HTTPException as exc:
            if isinstance(exc, OSError):              # the connection was dropped before any reply
                _detail("offline", f"POST {base}/device/v1/{name}: {type(exc).__name__}: {exc}")
                last = last if last is not None and last.code == "service_problem" \
                    else AccountError(MSG_OFFLINE, "offline")
                continue
            # A reply that was cut off: the service was reached, so it is not "no connection".
            _detail("service_problem", f"POST {base}/device/v1/{name}: {type(exc).__name__}: {exc}")
            last = AccountError(MSG_SERVICE_FAULT, "service_problem")
        except (urllib.error.URLError, OSError, ValueError) as exc:
            _detail("offline", f"POST {base}/device/v1/{name}: {type(exc).__name__}: {exc}")
            last = last if last is not None and last.code == "service_problem" else AccountError(MSG_OFFLINE, "offline")
    raise last or AccountError(MSG_OFFLINE, "offline")


def _parsed(raw: bytes, strict: bool = True) -> dict:
    try:
        value = json.loads(raw.decode("utf-8")) if raw else {}
    except (ValueError, UnicodeDecodeError):
        value = None
    if isinstance(value, dict):
        return value
    if strict:
        _detail("bad_answer", f"the account service answered with something that is not a JSON object; "
                              f"it begins {raw[:200]!r}")
        raise AccountError(MSG_BAD_ANSWER, "bad_answer")
    return {}


# --------------------------------------------------------------------------- #
# What this machine remembers
# --------------------------------------------------------------------------- #

def _write(path: Path, text: str, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)
    try:
        os.chmod(tmp, mode)
    except OSError:
        pass
    os.replace(tmp, path)


def local_state() -> dict:
    try:
        data = json.loads(STATE_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = {}
    return data if isinstance(data, dict) else {}


def _remember_state(**fields) -> dict:
    state = local_state()
    state.update(fields)
    state["checked"] = _now()
    try:
        _write(STATE_PATH, json.dumps(state, indent=2, sort_keys=True) + "\n", 0o644)
    except OSError:
        pass
    return state


def remember_key(license_key: str) -> bool:
    """Keep the license proof (not the key) so registration does not need the key typed again."""
    try:
        _write(TOKEN_PATH, token_for_key(license_key) + "\n", 0o600)
        return True
    except (OSError, ValueError, AccountError):
        return False


def stored_token() -> str:
    try:
        token = TOKEN_PATH.read_text(encoding="ascii").strip()
    except OSError:
        return ""
    return token if re.fullmatch(r"[0-9a-f]{64}", token) else ""


# --------------------------------------------------------------------------- #
# The calls
# --------------------------------------------------------------------------- #

def status(refresh: bool = False) -> dict:
    """{"configured", "registered", "ask", "email_hint", "recovery_channels", "reachable"} and,
    when the service could not be asked, "problem": the sentence to show. "ask" is false when
    accounts are made on the vendor's website: the machine then has nothing to ask its user for.
    With refresh, the vendor's settings are fetched first when they do not name the account
    service yet. Never raises."""
    out = {"configured": configured(), "registered": bool(local_state().get("registered")),
           "ask": local_state().get("ask") is not False,
           "email_hint": clean_hint(local_state().get("email_hint")), "recovery_channels": [], "reachable": False}
    if not out["configured"] and refresh:
        answered = refresh_settings()
        out["configured"] = configured()
        if not out["configured"]:
            out["problem"] = MSG_NOT_SET_UP if answered else MSG_OFFLINE
    if not out["configured"]:
        out.setdefault("problem", MSG_NOT_SET_UP)
        return out
    try:
        key_hash, machine = _ids()
        answer = _post("account/status", {"key_hash": key_hash, "machine": machine})
    except AccountError as exc:
        out["problem"] = exc.message
        return out
    out["reachable"] = True
    out["registered"] = answer.get("registered") is True
    out["ask"] = answer.get("ask") is not False           # an older service does not say: it asks
    out["owned"] = answer.get("owned") is True            # the license belongs to an account made on the website
    # The masked address: taken only in the shape of one. When the service sent something else,
    # the hint this machine made itself at registration stays (for a registered machine).
    out["email_hint"] = clean_hint(answer.get("email_hint")) or (out["email_hint"] if out["registered"] else "")
    out["disabled"] = answer.get("disabled") is True
    channels = answer.get("recovery_channels")
    out["recovery_channels"] = [c for c in channels if c in ("email", "sms")] if isinstance(channels, list) else []
    _remember_state(registered=out["registered"], email_hint=out["email_hint"], ask=out["ask"])
    return out


def register(email: str, phone: str, password: str, name: str = "", license_key: str | None = None) -> dict:
    """Create the account (or join an existing one with its password) and link this machine.
    Raises AccountError with the sentence to show."""
    clean = clean_email(email)
    if not clean:
        raise AccountError("Enter a valid e-mail address.", "bad_email")
    number = clean_phone(phone)
    if not number:
        raise AccountError("Enter the phone number with its country code, for example +919876543210.", "bad_phone")
    problem = password_problem(password, email=clean)
    if problem:
        raise AccountError(problem, "weak_password")
    token = token_for_key(license_key) if license_key else stored_token()
    if not token:
        raise AccountError("Enter your license key once more: this system no longer has the proof of it.", "need_key")
    key_hash, machine = _ids()
    answer = _post("account/register", {"key_hash": key_hash, "machine": machine, "token": token, "email": clean,
                                        "phone": number, "name": str(name or "").strip()[:120],
                                        "verifier": verifier(password, clean)})
    account = answer.get("account") if isinstance(answer.get("account"), dict) else {}
    hint = clean[:1] + "\u2022" * max(1, min(len(clean.split("@")[0]) - 1, 6)) + "@" + clean.split("@")[1]
    _remember_state(registered=True, email_hint=hint, account_id=str(account.get("id") or "")[:40])
    return {"ok": True, "created": answer.get("created") is True, "email": clean}


def recovery_start(email: str, phone: str) -> dict:
    clean, number = clean_email(email), clean_phone(phone)
    if not clean:
        raise AccountError("Enter the e-mail address of your account.", "bad_email")
    if not number:
        raise AccountError("Enter the phone number of your account with its country code.", "bad_phone")
    key_hash, machine = _ids()
    answer = _post("recovery/start", {"key_hash": key_hash, "machine": machine, "email": clean, "phone": number})
    channels = answer.get("channels")
    channels = [c for c in channels if c in ("email", "sms")] if isinstance(channels, list) else []
    # The sentence is chosen here by what the service can do, not copied from its answer.
    return {"ok": True, "message": MSG_CODE_SENT if channels else MSG_CODE_NOT_SENT, "channels": channels}


def recovery_verify(code: str) -> dict:
    text = re.sub(r"[^A-Za-z0-9]", "", str(code or ""))
    if not 6 <= len(text) <= 12:
        raise AccountError("Enter the code exactly as you received it.", "bad_code")
    key_hash, machine = _ids()
    answer = _post("recovery/verify", {"key_hash": key_hash, "machine": machine, "code": text})
    grant, email = answer.get("grant"), answer.get("email")
    if not isinstance(grant, str) or not grant or not isinstance(email, str) or not clean_email(email):
        _detail("bad_answer", "recovery/verify: the answer has no usable grant or e-mail address")
        raise AccountError(MSG_BAD_ANSWER, "bad_answer")
    return {"ok": True, "grant": grant, "email": clean_email(email)}


def recovery_complete(grant: str, email: str, password: str, user: str | None = None) -> dict:
    """Replace the account password and set the system password. The account comes first: when
    the service refuses, the system password is left as it was."""
    problem = password_problem(password, email=email)
    if problem:
        raise AccountError(problem, "weak_password")
    key_hash, machine = _ids()
    _post("recovery/complete", {"key_hash": key_hash, "machine": machine, "grant": grant,
                                "verifier": verifier(password, email)})
    done, message = set_system_password(password, user)
    return {"ok": True, "system_password": done, "system_message": message}


# --------------------------------------------------------------------------- #
# The system password
# --------------------------------------------------------------------------- #

MSG_NO_PROOF = ("This system has no proof of its license yet. Enter the license key again "
                "(Settings, License, Enter a license key).")
SPEND_KINDS = ("tools", "features")


def spend(kind: str, item: str, nonce: str | None = None) -> dict:
    """Ask the vendor's server to charge this license for one use of an AI tool or a feature.

    The server works out the price from its own settings; nothing this machine says about a
    price or a balance is believed. Returns {"charged": credits, "balance": credits left}.
    Raises AccountError: "no_credits" when the balance does not cover it (the message says how
    many are needed), "offline" when the server could not be reached. *nonce* names this one
    use, so a request that is sent twice is charged once."""
    if kind not in SPEND_KINDS or not re.fullmatch(r"[a-z][a-z0-9_.]{1,63}", str(item or "")):
        raise AccountError("That is not something credits are used for.", "bad_request")
    key_hash, machine = _ids()
    token = stored_token()
    if not token:
        raise AccountError(MSG_NO_PROOF, "no_token")
    nonce = nonce if isinstance(nonce, str) and re.fullmatch(r"[0-9a-f]{32}", nonce) else secrets.token_hex(16)
    answer = _post("credits/spend", {"key_hash": key_hash, "machine": machine, "token": token,
                                     "kind": kind, "item": item, "nonce": nonce})
    charged, balance = answer.get("charged"), answer.get("balance")
    for value in (charged, balance):
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            _detail("bad_answer", "credits/spend: the answer has no usable charge and balance")
            raise AccountError(MSG_BAD_ANSWER, "bad_answer")
    return {"charged": charged, "balance": balance}


def desktop_user(passwd_file: str = "/etc/passwd") -> str:
    """The person's own login: the first ordinary account (uid 1000 and up) that can sign in."""
    forced = os.environ.get("SPECTRANOX_DESKTOP_USER")
    if forced:
        return forced
    try:
        lines = Path(passwd_file).read_text(encoding="utf-8").splitlines()
    except OSError:
        return ""
    best = None
    for line in lines:
        parts = line.split(":")
        if len(parts) < 7 or not parts[2].isdigit():
            continue
        uid, shell = int(parts[2]), parts[6]
        if 1000 <= uid < 60000 and not shell.endswith(("nologin", "false")):
            if best is None or uid < best[0]:
                best = (uid, parts[0])
    return best[1] if best else ""


def set_system_password(password: str, user: str | None = None) -> tuple:
    """(done, sentence). Sets the login password of the desktop user with chpasswd. Needs root."""
    user = user or desktop_user()
    if not user or not re.fullmatch(r"[a-z_][a-z0-9_\-]{0,31}\$?", user):
        return False, "No user account was found on this system to set the password for."
    if password_problem(password):
        return False, password_problem(password)
    try:
        code = _chpasswd(f"{user}:{password}\n".encode("utf-8"))
    except (OSError, subprocess.SubprocessError) as exc:
        _detail("password_not_set", f"chpasswd could not be run: {type(exc).__name__}")   # never its input
        return False, "The system password could not be changed on this system."
    if code != 0:
        _detail("password_not_set", f"chpasswd ended with {code}")
        return False, "The system password could not be changed (this needs administrator rights)."
    return True, f"The password of {user} was changed."


def _chpasswd(line: bytes) -> int:
    """Hand one "user:password" line to the system's chpasswd; its exit status."""
    program = os.environ.get("SPECTRANOX_CHPASSWD") or shutil.which("chpasswd") or "/usr/sbin/chpasswd"
    return subprocess.run([program], input=line, capture_output=True, timeout=30).returncode


def password_lasts(mounts_file: str = "/proc/mounts", cmdline_file: str = "/proc/cmdline") -> bool:
    """False on a live system that keeps nothing: there a changed password is gone at the next
    start (the system comes up with its standard one again), and only the account keeps it."""
    try:
        if "boot=live" not in Path(cmdline_file).read_text(encoding="utf-8"):
            return True
        for line in Path(mounts_file).read_text(encoding="utf-8").splitlines():
            parts = line.split()
            if len(parts) >= 4 and parts[1] == "/":
                upper = [o[9:] for o in parts[3].split(",") if o.startswith("upperdir=")]
                if upper:                        # live-boot keeps a persistent system's changes
                    return "/persistence/" in upper[0]    # under /run/live/persistence/<disk>
                break
    except OSError:
        pass
    return True


def key_matches(license_key: str) -> bool:
    """Is this the key this machine was activated with? (Compared on this machine: nothing is sent.)"""
    guard = _guard()
    state = guard.load_license_state() or {}
    try:
        return bool(state.get("key_hash")) and hmac.compare_digest(guard.license_key_hash(license_key),
                                                                   str(state.get("key_hash")))
    except (TypeError, ValueError):
        return False


def defer() -> bool:
    """"Do this later" on the license screen: do not ask again before the next start."""
    try:
        DEFER_PATH.parent.mkdir(parents=True, exist_ok=True)
        DEFER_PATH.write_text(_now() + "\n", encoding="utf-8")
        return True
    except OSError:
        return False


def deferred() -> bool:
    return DEFER_PATH.exists()


def registration_needed(ask: bool = False) -> bool:
    """True when the license screen should ask for an account: the machine has a verified
    license, the signed configuration names the account service, this machine is not known to be
    registered (and nobody chose "Do this later" since the last start), and the vendor has not
    moved registration to the website (the account service says so, and the machine remembers).

    Without `ask` nothing leaves the machine: only what it remembers counts. With `ask` the
    account service decides, and an unreachable service means "not now": a machine is never
    held up at start-up for a server that is down."""
    if deferred():
        return False
    try:
        _ids()
    except AccountError:
        return False
    if not ask:
        state = local_state()
        return configured() and not state.get("registered") and state.get("ask") is not False
    answer = status(refresh=True)
    return bool(answer.get("reachable")) and not answer.get("registered") and answer.get("ask") is not False
