"""A stand-in for Firebase Authentication, for tests and for developing the website on one PC.

It makes an RSA key and a certificate with openssl, publishes the certificate the way Google
publishes its own (a JSON map of key id -> certificate, with a Cache-Control max-age), and makes
ID tokens for any phone number or e-mail address you name. Nothing here talks to Google, and a
token made here is worth nothing against the real project: its key is not Google's.

    fake = FakeFirebase("spectranox-test", openssl="openssl")
    fake.start()                       # fake.url is what goes into "address of the public keys"
    token = fake.token(phone="+919876543210")
"""
from __future__ import annotations

import base64
import hashlib
import json
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from acenter import idtoken    # noqa: E402

_SHA256_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _private_numbers(pem: str) -> tuple:
    """(n, e, d) from an RSA private key in PEM form (PKCS#8 or the older PKCS#1)."""
    body = "".join(line for line in pem.splitlines() if line and not line.startswith("-----"))
    der = base64.b64decode(body)
    tag, a, b = idtoken._tlv(der, 0)
    parts = idtoken._children(der, a, b)
    if len(parts) == 3 and parts[2][0] == 0x04:            # PKCS#8: version, algorithm, the key in an octet string
        der = der[parts[2][1]:parts[2][2]]
        tag, a, b = idtoken._tlv(der, 0)
        parts = idtoken._children(der, a, b)
    numbers = [int.from_bytes(der[x:y], "big") for t, x, y in parts if t == 0x02]
    return numbers[1], numbers[2], numbers[3]                # after the version: n, e, d


class Signer:
    """One RSA key with its certificate."""

    def __init__(self, openssl: str, workdir: Path, name: str = "key", bits: int = 2048):
        key, cert = workdir / f"{name}.pem", workdir / f"{name}-cert.pem"
        subprocess.run([openssl, "req", "-x509", "-newkey", f"rsa:{bits}", "-nodes", "-keyout", str(key),
                        "-out", str(cert), "-days", "30", "-subj", "/CN=securetoken.test"],
                       check=True, capture_output=True)
        self.n, self.e, self.d = _private_numbers(key.read_text(encoding="ascii"))
        self.cert = cert.read_text(encoding="ascii")
        self.kid = hashlib.sha1(self.cert.encode("ascii")).hexdigest()

    def sign(self, signed: bytes) -> bytes:
        size = (self.n.bit_length() + 7) // 8
        digest = hashlib.sha256(signed).digest()
        block = b"\x00\x01" + b"\xff" * (size - len(_SHA256_PREFIX) - len(digest) - 3) + b"\x00" + _SHA256_PREFIX + digest
        return pow(int.from_bytes(block, "big"), self.d, self.n).to_bytes(size, "big")

    def jwk(self) -> dict:
        number = lambda v: _b64(v.to_bytes((v.bit_length() + 7) // 8, "big"))    # noqa: E731
        return {"kty": "RSA", "alg": "RS256", "use": "sig", "kid": self.kid, "n": number(self.n), "e": number(self.e)}


class FakeFirebase:
    def __init__(self, project_id: str = "spectranox-test", *, openssl: str = "openssl", port: int = 0):
        self.project_id = project_id
        self.openssl = openssl
        self.workdir = Path(tempfile.mkdtemp(prefix="spx-fake-firebase-"))
        self.signer = Signer(openssl, self.workdir)
        self.published = [self.signer]              # what the keys address answers with
        self.as_jwk = False                         # answer with a JWK set instead of certificates
        self.max_age = 3600
        self.fetches = 0
        self.down = False                           # answer 503, as if Google could not be reached
        self._port = port
        self.httpd = None
        self.thread = None

    # ---- the keys address
    def start(self) -> "FakeFirebase":
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                parts = urllib.parse.urlsplit(self.path)
                if parts.path == "/mint":
                    return self.mint(urllib.parse.parse_qs(parts.query))
                fake.fetches += 1
                if fake.down:
                    self.send_response(503)
                    self.end_headers()
                    return
                if fake.as_jwk:
                    doc = {"keys": [s.jwk() for s in fake.published]}
                else:
                    doc = {s.kid: s.cert for s in fake.published}
                data = json.dumps(doc).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Cache-Control", f"public, max-age={fake.max_age}, must-revalidate, no-transform")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def mint(self, query):
                """GET /mint?phone=%2B919876543210&email=a@example.com&verified=1&ago=0&uid=...
                A sign-in for a website that is developed on this PC: {"id_token": "..."}."""
                one = lambda name: (query.get(name) or [""])[0]            # noqa: E731
                try:
                    token = fake.token(phone=one("phone") or None, email=one("email") or None,
                                       email_verified=one("verified") in ("1", "true", "yes"),
                                       signed_in_ago=int(one("ago") or 0), uid=one("uid") or None)
                    data, status = json.dumps({"id_token": token, "project_id": fake.project_id}).encode("utf-8"), 200
                except ValueError:
                    data, status = b'{"error": "ago must be a number of seconds"}', 400
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", self._port), Handler)
        self.httpd.daemon_threads = True
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        return self

    @property
    def url(self) -> str:
        return "http://127.0.0.1:%d/certs" % self.httpd.server_address[1]

    @property
    def mint_url(self) -> str:
        return "http://127.0.0.1:%d/mint" % self.httpd.server_address[1]

    def stop(self) -> None:
        if self.httpd:
            self.httpd.shutdown()
            self.httpd.server_close()
            self.thread.join(timeout=5)
        shutil.rmtree(self.workdir, ignore_errors=True)

    def new_signer(self, name: str = "other") -> Signer:
        return Signer(self.openssl, self.workdir, name)

    # ---- sign-ins
    def token(self, *, uid: str | None = None, phone: str | None = None, email: str | None = None,
              email_verified: bool = False, signed_in_ago: int = 0, expires_in: int = 3600,
              provider: str | None = None, signer: Signer | None = None, header: dict | None = None,
              **claims) -> str:
        """An ID token as the browser of a signed-in person holds it. Extra claims replace the
        usual ones (aud="another-project", exp=..., and so on)."""
        now = int(time.time())
        signer = signer or self.signer
        if uid is None:
            uid = "u" + hashlib.sha256((phone or email or secrets.token_hex(8)).encode("utf-8")).hexdigest()[:27]
        identities = {}
        body = {"iss": "https://securetoken.google.com/" + self.project_id, "aud": self.project_id,
                "auth_time": now - signed_in_ago, "user_id": uid, "sub": uid, "iat": now - min(signed_in_ago, 3000),
                "exp": now + expires_in}
        if phone:
            body["phone_number"] = phone
            identities["phone"] = [phone]
        if email:
            body["email"] = email
            body["email_verified"] = bool(email_verified)
            identities["email"] = [email]
        body["firebase"] = {"identities": identities, "sign_in_provider": provider or ("phone" if phone else "password")}
        body.update(claims)
        head = dict({"alg": "RS256", "kid": signer.kid, "typ": "JWT"}, **(header or {}))
        signed = _b64(json.dumps(head, separators=(",", ":")).encode("utf-8")) + "." + \
            _b64(json.dumps(body, separators=(",", ":")).encode("utf-8"))
        return signed + "." + _b64(signer.sign(signed.encode("ascii")))
