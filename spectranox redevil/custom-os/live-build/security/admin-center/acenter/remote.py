"""Firebase sign-ins for the conversation link.

A laptop and the website each need a short-lived sign-in for the user's own area of the
database (spectranox/remote/<uid>/...). This module makes them, and the web API key never
leaves the server:

  * custom_token(uid, claims)  - a Firebase custom token: a JWT signed (RS256) with the
                                 service-account private key, carrying the extra claims
                                 (`machine` for a laptop, `app` for the website).
  * exchange(custom_token)     - trades a custom token for an ID token at Google's Identity
                                 Toolkit, using the web API key. The laptop gets the ID token,
                                 so it never holds the web key. Overridable for tests.

Signing uses the openssl command the console already relies on, so no extra library is needed.
The service-account key is <keydir>/service-account.json; the web key is <keydir>/firebase-web.json
({"apiKey": "..."}). Without either, mint_for returns {"ok": false, "reason": "unavailable"} and
nothing is signed.
"""
from __future__ import annotations

import base64
import json
import os
import subprocess
import tempfile
import time
import urllib.request
from pathlib import Path
from typing import Any, Callable

IDENTITY_URL = "https://identitytoolkit.googleapis.com/v1/accounts:signInWithCustomToken"
CUSTOM_TOKEN_AUD = ("https://identitytoolkit.googleapis.com/google.identity.identitytoolkit.v1."
                    "IdentityToolkit")
TOKEN_LIFETIME = 3600          # Firebase ID tokens last one hour
CUSTOM_TTL = 300               # a custom token need only live long enough to be exchanged at once


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


class RemoteTokens:
    def __init__(self, keydir: Path | str, openssl: str | None,
                 exchange_fn: Callable[[str, str], dict[str, Any]] | None = None):
        self.keydir = Path(keydir)
        self.openssl = openssl
        self._exchange_fn = exchange_fn      # (custom_token, web_key) -> {"id_token","expires"}; None => Google

    # -- configuration ----------------------------------------------------- #

    def _service_account(self) -> dict[str, Any] | None:
        path = self.keydir / "service-account.json"
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        if isinstance(data, dict) and data.get("private_key") and data.get("client_email"):
            return data
        return None

    def _web_key(self) -> str:
        try:
            data = json.loads((self.keydir / "firebase-web.json").read_text(encoding="utf-8"))
            return str(data.get("apiKey") or "") if isinstance(data, dict) else ""
        except (OSError, ValueError):
            return ""

    def available(self) -> bool:
        return bool(self.openssl and self._service_account() and (self._web_key() or self._exchange_fn))

    # -- the custom token (RS256 JWT) -------------------------------------- #

    def custom_token(self, uid: str, claims: dict[str, Any]) -> str:
        sa = self._service_account()
        if not sa:
            raise RuntimeError("no service-account key")
        if not self.openssl:
            raise RuntimeError("no openssl")
        now = int(time.time())
        header = {"alg": "RS256", "typ": "JWT"}
        body = {
            "iss": sa["client_email"],
            "sub": sa["client_email"],
            "aud": CUSTOM_TOKEN_AUD,
            "iat": now,
            "exp": now + CUSTOM_TTL,
            "uid": str(uid),
            "claims": dict(claims or {}),
        }
        signing_input = (_b64url(json.dumps(header, separators=(",", ":")).encode("utf-8"))
                         + "." + _b64url(json.dumps(body, separators=(",", ":")).encode("utf-8")))
        sig = self._rs256(signing_input.encode("ascii"), sa["private_key"])
        return signing_input + "." + _b64url(sig)

    def _rs256(self, data: bytes, private_key_pem: str) -> bytes:
        with tempfile.TemporaryDirectory(prefix="spx-rt-") as td:
            keyfile = os.path.join(td, "sa.pem")
            with open(keyfile, "w", encoding="utf-8") as fh:
                fh.write(private_key_pem)
            os.chmod(keyfile, 0o600)
            proc = subprocess.run(
                [self.openssl, "dgst", "-sha256", "-sign", keyfile],
                input=data, capture_output=True,
            )
            if proc.returncode != 0 or not proc.stdout:
                raise RuntimeError("signing failed")
            return proc.stdout

    # -- the exchange ------------------------------------------------------ #

    def exchange(self, custom_token: str) -> dict[str, Any]:
        web_key = self._web_key()
        if self._exchange_fn is not None:
            return self._exchange_fn(custom_token, web_key)
        if not web_key:
            raise RuntimeError("no web key")
        payload = json.dumps({"token": custom_token, "returnSecureToken": True}).encode("utf-8")
        req = urllib.request.Request(
            f"{IDENTITY_URL}?key={web_key}", data=payload, method="POST",
            headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=15) as resp:  # noqa: S310
            data = json.loads(resp.read().decode("utf-8") or "{}")
        return {"id_token": data.get("idToken", ""),
                "expires": int(data.get("expiresIn", TOKEN_LIFETIME))}

    # -- the whole flow ---------------------------------------------------- #

    def mint_app(self, uid: str, db_url: str) -> dict[str, Any]:
        """A custom token for the website page (claim app=true). The browser's Firebase SDK
        signs in with it, so there is no server-side exchange and no web key is needed here."""
        sa = self._service_account()
        if not (self.openssl and sa):
            return {"ok": False, "reason": "unavailable"}
        try:
            ct = self.custom_token(uid, {"app": True})
        except Exception:
            return {"ok": False, "reason": "unavailable"}
        return {"ok": True, "uid": str(uid), "custom_token": ct, "db": db_url}

    def mint_for(self, uid: str, claims: dict[str, Any], db_url: str) -> dict[str, Any]:
        """Returns {"ok": True, "uid", "id_token", "db", "expires"} or {"ok": False, "reason"}.
        Never raises for a missing key or a failed exchange: the caller tells the device
        'unavailable' and the device stays off."""
        if not self.available():
            return {"ok": False, "reason": "unavailable"}
        try:
            ct = self.custom_token(uid, claims)
            got = self.exchange(ct)
        except Exception:
            return {"ok": False, "reason": "unavailable"}
        if not got.get("id_token"):
            return {"ok": False, "reason": "unavailable"}
        return {"ok": True, "uid": str(uid), "id_token": got["id_token"],
                "db": db_url, "expires": int(got.get("expires") or TOKEN_LIFETIME)}
