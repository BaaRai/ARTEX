"""Checking a Firebase Authentication ID token on this server, without Google's SDK.

A person signs in on the website (phone sign-in). Their browser then holds an ID token: a JSON Web
Token that Google signed. The website's server passes it on, and this module decides whether it
is genuine, so that "this phone number was verified" is something this server has checked itself
and not something it has to believe.

The rules are Google's (Firebase documentation, "Verify ID tokens using a third-party JWT
library", and the firebase-admin source):

    header   alg must be RS256; kid names one of Google's public keys
    keys     https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com
             a JSON map of kid -> X.509 certificate; refreshed when its Cache-Control max-age is over
    payload  aud  the Firebase project ID
             iss  https://securetoken.google.com/<project ID>
             sub  the user's uid: a non-empty string of at most 128 characters
             exp  in the future;  iat and auth_time in the past
    claims   phone_number, email, email_verified; firebase.sign_in_provider ("phone", "password", ...)

Everything here is the standard library: the RSA check is one modular exponentiation, and the
public key is read out of the certificate by a few lines of DER parsing.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import ipaddress
import json
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

GOOGLE_KEYS_URL = "https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com"
ISSUER_PREFIX = "https://securetoken.google.com/"
MAX_TOKEN = 8192                   # a Firebase ID token is about 1 kB
CLOCK_SKEW = 60                    # seconds the two clocks may differ (the most Google's SDK allows)
MIN_KEY_BITS = 2048
PROJECT_RE = re.compile(r"^[a-z][a-z0-9\-]{4,61}[a-z0-9]$")
# The DER bytes that say "SHA-256" in a PKCS#1 v1.5 signature (RFC 8017, section 9.2).
_SHA256_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")
_RSA_OID = bytes.fromhex("2a864886f70d010101")


class TokenError(Exception):
    """The token is refused. code says why in one word; the text is for the server's own log."""

    def __init__(self, code: str, text: str = "", status: int = 401):
        super().__init__(text or code)
        self.code, self.status = code, status


# --------------------------------------------------------------------------- #
# Reading a public key
# --------------------------------------------------------------------------- #

def _b64url(text: str) -> bytes:
    if not isinstance(text, str) or not re.fullmatch(r"[A-Za-z0-9_\-]*", text):
        raise TokenError("malformed", "a part of the token is not base64url")
    try:
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (binascii.Error, ValueError):
        raise TokenError("malformed", "a part of the token is not base64url") from None


def _tlv(data: bytes, pos: int) -> tuple:
    """One DER element at pos: (tag, start of its value, end of its value)."""
    if pos + 2 > len(data):
        raise ValueError("truncated")
    tag, first = data[pos], data[pos + 1]
    pos += 2
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        if count == 0 or count > 4 or pos + count > len(data):
            raise ValueError("bad length")
        length = int.from_bytes(data[pos:pos + count], "big")
        pos += count
    if pos + length > len(data):
        raise ValueError("truncated")
    return tag, pos, pos + length


def _children(data: bytes, start: int, end: int) -> list:
    out, pos = [], start
    while pos < end:
        tag, a, b = _tlv(data, pos)
        out.append((tag, a, b))
        pos = b
    return out


def rsa_key_from_certificate(pem: str) -> tuple:
    """(n, e) of the RSA public key inside an X.509 certificate given as PEM text."""
    body = re.search(r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", str(pem), re.S)
    if not body:
        raise ValueError("not a certificate")
    der = base64.b64decode(re.sub(r"\s+", "", body.group(1)))
    tag, a, b = _tlv(der, 0)                                   # Certificate
    if tag != 0x30:
        raise ValueError("not a certificate")
    tag, a, b = _tlv(der, a)                                   # tbsCertificate
    if tag != 0x30:
        raise ValueError("not a certificate")
    fields = _children(der, a, b)
    if fields and fields[0][0] == 0xA0:                        # [0] version, when it is there
        fields = fields[1:]
    if len(fields) < 6 or fields[5][0] != 0x30:                # serial, algorithm, issuer, validity, subject, key
        raise ValueError("unexpected certificate layout")
    spki = _children(der, fields[5][1], fields[5][2])          # subjectPublicKeyInfo
    if len(spki) != 2 or spki[0][0] != 0x30 or spki[1][0] != 0x03:
        raise ValueError("unexpected key layout")
    algorithm = _children(der, spki[0][1], spki[0][2])
    if not algorithm or algorithm[0][0] != 0x06 or der[algorithm[0][1]:algorithm[0][2]] != _RSA_OID:
        raise ValueError("not an RSA key")
    bits = der[spki[1][1]:spki[1][2]]
    if not bits or bits[0] != 0:
        raise ValueError("unexpected key layout")
    return _rsa_numbers(bits[1:])


def _rsa_numbers(der: bytes) -> tuple:
    """(n, e) from the DER of RSAPublicKey ::= SEQUENCE { modulus, publicExponent }."""
    tag, a, b = _tlv(der, 0)
    if tag != 0x30:
        raise ValueError("unexpected key layout")
    parts = _children(der, a, b)
    if len(parts) != 2 or parts[0][0] != 0x02 or parts[1][0] != 0x02:
        raise ValueError("unexpected key layout")
    n = int.from_bytes(der[parts[0][1]:parts[0][2]], "big")
    e = int.from_bytes(der[parts[1][1]:parts[1][2]], "big")
    return n, e


def rsa_key_from_jwk(jwk: dict) -> tuple:
    if not isinstance(jwk, dict) or jwk.get("kty") != "RSA":
        raise ValueError("not an RSA key")
    n = int.from_bytes(_b64url(str(jwk.get("n") or "")), "big")
    e = int.from_bytes(_b64url(str(jwk.get("e") or "")), "big")
    return n, e


def rsa_verify_sha256(n: int, e: int, signature: bytes, signed: bytes) -> bool:
    """RSASSA-PKCS1-v1_5 with SHA-256 (the "RS256" of a JSON Web Token)."""
    size = (n.bit_length() + 7) // 8
    if n.bit_length() < MIN_KEY_BITS or e < 3 or e % 2 == 0 or len(signature) != size:
        return False
    value = int.from_bytes(signature, "big")
    if value >= n:
        return False
    decoded = pow(value, e, n).to_bytes(size, "big")
    digest = hashlib.sha256(signed).digest()
    padding = size - len(_SHA256_PREFIX) - len(digest) - 3
    if padding < 8:
        return False
    expected = b"\x00\x01" + b"\xff" * padding + b"\x00" + _SHA256_PREFIX + digest
    return hmac.compare_digest(decoded, expected)


# --------------------------------------------------------------------------- #
# Google's public keys
# --------------------------------------------------------------------------- #

def _loopback(host: str) -> bool:
    if host in ("localhost",):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class KeySource:
    """The published keys, fetched over HTTPS and kept until they are due for a refresh.

    url is Google's address unless a test or a local trial names its own. Plain http is accepted
    for a loopback address only, and only when allow_loopback_http is set (tests and the trial)."""

    def __init__(self, url: str = GOOGLE_KEYS_URL, *, allow_loopback_http: bool = False, fetch=None):
        self.url = url or GOOGLE_KEYS_URL
        self.allow_loopback_http = allow_loopback_http
        self._fetch = fetch or self._download
        self._lock = threading.Lock()
        self._keys: dict = {}
        self._fresh_until = 0.0
        self._last_try = 0.0
        self.problem = ""

    def check_url(self) -> None:
        parts = urllib.parse.urlsplit(self.url)
        if parts.scheme == "https" and parts.hostname:
            return
        if parts.scheme == "http" and parts.hostname and self.allow_loopback_http and _loopback(parts.hostname):
            return
        raise TokenError("keys_unavailable", "the address of the public keys must start with https://", 503)

    def _download(self, url: str) -> tuple:
        request = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "spectranox-admin-center"})
        try:
            with urllib.request.urlopen(request, timeout=8) as resp:    # noqa: S310 - the scheme is checked above
                text = resp.read(256 * 1024).decode("utf-8")
                return text, resp.headers.get("Cache-Control") or ""
        except urllib.error.HTTPError as err:
            err.close()                                               # an error answer holds its connection open
            raise

    @staticmethod
    def parse(text: str) -> dict:
        """kid -> (n, e) from either form Google publishes: a map of certificates, or a JWK set."""
        doc = json.loads(text)
        keys = {}
        if isinstance(doc, dict) and isinstance(doc.get("keys"), list):
            for jwk in doc["keys"]:
                try:
                    keys[str(jwk["kid"])] = rsa_key_from_jwk(jwk)
                except (KeyError, ValueError, TypeError, TokenError):
                    continue
        elif isinstance(doc, dict):
            for kid, pem in doc.items():
                try:
                    keys[str(kid)] = rsa_key_from_certificate(pem)
                except (ValueError, TypeError, binascii.Error):
                    continue
        return {kid: key for kid, key in keys.items() if key[0].bit_length() >= MIN_KEY_BITS}

    def refresh(self, now: float | None = None) -> None:
        now = time.time() if now is None else now
        self.check_url()
        self._last_try = now
        try:
            text, cache_control = self._fetch(self.url)
            keys = self.parse(text)
        except (OSError, ValueError, urllib.error.URLError) as exc:
            self.problem = f"{type(exc).__name__}: {exc}"[:300]
            return
        if not keys:
            self.problem = "the answer held no usable key"
            return
        found = re.search(r"max-age=(\d+)", cache_control or "")
        age = int(found.group(1)) if found else 3600
        self._keys = keys
        self._fresh_until = now + max(300, min(age, 24 * 3600))
        self.problem = ""

    def key(self, kid: str, now: float | None = None):
        """The key with this id. A key that is not known yet (Google changes them about once a
        week) is looked for once more, but not more often than every half minute."""
        now = time.time() if now is None else now
        with self._lock:
            if now >= self._fresh_until or (kid not in self._keys and now - self._last_try >= 30):
                self.refresh(now)
            if kid in self._keys:
                return self._keys[kid]
            if not self._keys:
                raise TokenError("keys_unavailable", "Google's public keys could not be fetched: " + self.problem, 503)
            return None

    def state(self) -> dict:
        with self._lock:
            return {"url": self.url, "keys": len(self._keys), "problem": self.problem,
                    "fresh_until": int(self._fresh_until)}


# --------------------------------------------------------------------------- #
# The token itself
# --------------------------------------------------------------------------- #

def _seconds(value) -> int | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return int(value)


def verify(token: str, project_id: str, keys: KeySource, now: float | None = None) -> dict:
    """The token's claims when it is genuine, current and meant for this project. TokenError otherwise."""
    now = time.time() if now is None else now
    if not PROJECT_RE.fullmatch(str(project_id or "")):
        raise TokenError("not_configured", "the Firebase project is not set", 503)
    if not isinstance(token, str) or not token or len(token) > MAX_TOKEN:
        raise TokenError("malformed", "no token, or one that is too long")
    parts = token.split(".")
    if len(parts) != 3:
        raise TokenError("malformed", "a token has three parts")
    try:
        header = json.loads(_b64url(parts[0]).decode("utf-8"))
        claims = json.loads(_b64url(parts[1]).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise TokenError("malformed", "the token is not JSON") from None
    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise TokenError("malformed", "the token is not JSON objects")
    if header.get("alg") != "RS256":
        raise TokenError("wrong_algorithm", "only RS256 is accepted")
    kid = header.get("kid")
    if not isinstance(kid, str) or not kid or len(kid) > 200:
        raise TokenError("no_key_id", "the token names no key")
    key = keys.key(kid, now)
    if key is None:
        raise TokenError("unknown_key", "the token was signed with a key that Google does not publish")
    signature = _b64url(parts[2])
    if not rsa_verify_sha256(key[0], key[1], signature, (parts[0] + "." + parts[1]).encode("ascii")):
        raise TokenError("bad_signature", "the signature does not match")
    # Signed by Google. Now: for this project, for a real user, and still valid?
    if claims.get("aud") != project_id:
        raise TokenError("wrong_project", "the token is for another project")
    if claims.get("iss") != ISSUER_PREFIX + project_id:
        raise TokenError("wrong_issuer", "the token has another issuer")
    sub = claims.get("sub")
    if not isinstance(sub, str) or not sub or len(sub) > 128:
        raise TokenError("no_user", "the token names no user")
    exp, iat, auth_time = _seconds(claims.get("exp")), _seconds(claims.get("iat")), _seconds(claims.get("auth_time"))
    if exp is None or exp <= now - CLOCK_SKEW:
        raise TokenError("expired", "the token has expired")
    if iat is None or iat > now + CLOCK_SKEW:
        raise TokenError("not_yet_valid", "the token is from the future")
    if auth_time is None or auth_time > now + CLOCK_SKEW:
        raise TokenError("not_yet_valid", "the sign-in time is in the future")
    return claims


def identity(claims: dict) -> dict:
    """What this server uses from a checked token."""
    firebase = claims.get("firebase") if isinstance(claims.get("firebase"), dict) else {}
    phone = claims.get("phone_number")
    email = claims.get("email")
    return {
        "uid": claims["sub"],
        "phone": phone if isinstance(phone, str) and re.fullmatch(r"\+[1-9][0-9]{7,14}", phone) else "",
        "email": email.strip().lower() if isinstance(email, str) and 3 <= len(email) <= 254 and "@" in email else "",
        "email_verified": claims.get("email_verified") is True,
        "provider": firebase.get("sign_in_provider") if isinstance(firebase.get("sign_in_provider"), str) else "",
        "auth_time": int(claims.get("auth_time") or 0),
        "expires": int(claims.get("exp") or 0),
    }
