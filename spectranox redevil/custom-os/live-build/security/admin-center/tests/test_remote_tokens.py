#!/usr/bin/env python3
"""The Firebase sign-in minter (acenter/remote.py): the custom-token JWT it signs and the
whole mint_for flow. The exchange with Google is stubbed; nothing touches an outside host.
The JWT signature is verified with openssl against the throwaway public key."""
from __future__ import annotations

import base64
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from harness import OPENSSL
from acenter.remote import RemoteTokens, CUSTOM_TOKEN_AUD


def _b64url_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


@unittest.skipUnless(OPENSSL, "openssl is needed to sign")
class RemoteTokenTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="spx-rt-test-"))
        self.keydir = self.tmp / "keys"
        self.keydir.mkdir()
        # a throwaway RSA key pair standing in for a service account
        self.priv = self.tmp / "priv.pem"
        self.pub = self.tmp / "pub.pem"
        subprocess.run([OPENSSL, "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048",
                        "-out", str(self.priv)], check=True, capture_output=True)
        subprocess.run([OPENSSL, "pkey", "-in", str(self.priv), "-pubout", "-out", str(self.pub)],
                       check=True, capture_output=True)
        (self.keydir / "service-account.json").write_text(json.dumps({
            "private_key": self.priv.read_text(encoding="utf-8"),
            "client_email": "svc@spectranox-os.iam.gserviceaccount.com",
        }), encoding="utf-8")
        (self.keydir / "firebase-web.json").write_text(json.dumps({"apiKey": "WEBKEY123"}), encoding="utf-8")

    def _rt(self, exchange=None):
        return RemoteTokens(self.keydir, OPENSSL, exchange_fn=exchange)

    def test_custom_token_is_a_valid_rs256_jwt(self):
        rt = self._rt()
        tok = rt.custom_token("spx-u1", {"machine": "a" * 24})
        header_b64, body_b64, sig_b64 = tok.split(".")
        header = json.loads(_b64url_decode(header_b64))
        body = json.loads(_b64url_decode(body_b64))
        self.assertEqual(header, {"alg": "RS256", "typ": "JWT"})
        self.assertEqual(body["uid"], "spx-u1")
        self.assertEqual(body["claims"], {"machine": "a" * 24})
        self.assertEqual(body["aud"], CUSTOM_TOKEN_AUD)
        self.assertEqual(body["iss"], body["sub"])
        self.assertLess(body["exp"] - body["iat"], 3600)
        # the signature verifies under the public key
        signing_input = (header_b64 + "." + body_b64).encode("ascii")
        sig = _b64url_decode(sig_b64)
        with tempfile.NamedTemporaryFile("wb", suffix=".sig", delete=False) as sf:
            sf.write(sig)
            sig_path = sf.name
        with tempfile.NamedTemporaryFile("wb", suffix=".in", delete=False) as inf:
            inf.write(signing_input)
            in_path = inf.name
        proc = subprocess.run([OPENSSL, "dgst", "-sha256", "-verify", str(self.pub),
                               "-signature", sig_path, in_path], capture_output=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_mint_for_returns_id_token_with_stubbed_exchange(self):
        seen = {}

        def fake_exchange(custom_token, web_key):
            seen["token"] = custom_token
            seen["web_key"] = web_key
            return {"id_token": "ID-TOKEN-XYZ", "expires": 3600}

        rt = self._rt(exchange=fake_exchange)
        out = rt.mint_for("spx-u1", {"machine": "b" * 24}, "https://db.example")
        self.assertTrue(out["ok"])
        self.assertEqual(out["uid"], "spx-u1")
        self.assertEqual(out["id_token"], "ID-TOKEN-XYZ")
        self.assertEqual(out["db"], "https://db.example")
        self.assertEqual(out["expires"], 3600)
        self.assertEqual(seen["web_key"], "WEBKEY123")
        self.assertEqual(len(seen["token"].split(".")), 3)

    def test_unavailable_without_service_account(self):
        (self.keydir / "service-account.json").unlink()
        rt = self._rt(exchange=lambda *a: {"id_token": "x", "expires": 1})
        out = rt.mint_for("spx-u1", {"machine": "b" * 24}, "https://db")
        self.assertEqual(out, {"ok": False, "reason": "unavailable"})

    def test_unavailable_when_exchange_fails(self):
        def boom(custom_token, web_key):
            raise RuntimeError("google said no")
        rt = self._rt(exchange=boom)
        out = rt.mint_for("spx-u1", {"machine": "b" * 24}, "https://db")
        self.assertEqual(out["ok"], False)
        self.assertEqual(out["reason"], "unavailable")

    def test_available_is_false_without_web_key_and_no_stub(self):
        (self.keydir / "firebase-web.json").unlink()
        rt = self._rt()
        self.assertFalse(rt.available())


if __name__ == "__main__":
    unittest.main(verbosity=2)
