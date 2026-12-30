"""The website's side of the website API, in a few lines: how a request is signed.

This is what the tests and the trial use, and it is the worked example for whoever writes the
website's server (acenter/site.py has the rule, SITE-API.md the whole description):

    signature = hex( HMAC-SHA256( secret, "<timestamp>.<nonce>.POST.<path>." + body ) )

sent as the headers X-Spectranox-Key, X-Spectranox-Timestamp, X-Spectranox-Nonce and
X-Spectranox-Signature ("sha256=" + signature). The body is signed exactly as it is sent.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
import urllib.error
import urllib.request

PREFIX = "/site/v1/"


def sign(secret: str, timestamp, nonce: str, method: str, path: str, body: bytes) -> str:
    head = f"{timestamp}.{nonce}.{method.upper()}.{path}.".encode("utf-8")
    return hmac.new(secret.encode("utf-8"), head + (body or b""), hashlib.sha256).hexdigest()


class Website:
    """The website's server: signs each call with its key."""

    def __init__(self, base: str, key_id: str, secret: str):
        self.base, self.key_id, self.secret = base.rstrip("/"), key_id, secret

    def call(self, name: str, body=None, *, key_id=None, secret=None, stamp=None, nonce=None, sent=None,
             headers=None, method="POST", signature=None):
        """(status, answer). The keyword arguments exist for the tests, to send what a real website never would."""
        path = PREFIX + name
        raw = json.dumps(body if body is not None else {}).encode("utf-8")
        stamp = str(int(time.time()) if stamp is None else stamp)
        nonce = nonce or secrets.token_urlsafe(18)
        sig = signature or ("sha256=" + sign(secret or self.secret, stamp, nonce, method, path, raw))
        head = {"Content-Type": "application/json", "X-Spectranox-Key": key_id or self.key_id,
                "X-Spectranox-Timestamp": stamp, "X-Spectranox-Nonce": nonce, "X-Spectranox-Signature": sig}
        head.update(headers or {})
        head = {k: v for k, v in head.items() if v is not None}
        req = urllib.request.Request(self.base + path, data=(raw if sent is None else sent) if method != "GET" else None,
                                     method=method, headers=head)
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8") or "{}")
        except urllib.error.HTTPError as err:
            text = err.read().decode("utf-8")
            err.close()
            try:
                return err.code, json.loads(text or "{}")
            except ValueError:
                return err.code, {"raw": text}
