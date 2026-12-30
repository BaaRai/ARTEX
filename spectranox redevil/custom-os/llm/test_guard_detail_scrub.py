#!/usr/bin/env python3
"""Tests for what the guard's detail log takes out of a line, and for os_version()
(docs/ERROR-MESSAGES.md, section 5; the fourth round of fixes).

  * the one-time code of a first set-up
  * a password in an address that has no user name
  * "signature" as an everyday word of the log: only a value that looks like one goes
  * headers with another kind of sign-in than Bearer and Basic, private keys of every kind of
    block, more keys known by their beginning, characters that are not seen
  * a version file that cannot be read: the caller goes on, and root finds one line

The fifth round (what the checkers of the fourth found):
  * "Authorization: <any word for the kind> <secret>" loses the secret whatever the word is,
    and the rest of the line and ordinary sentences stay
  * an address or a time before the code of a first set-up does not stop the rule
  * after "signature" only the shape of a real signature goes; names of words and numbers stay
  * "pypi-" and "glpat-" need the shape of a real key
  * the two documents say what the code does now
"""
import contextlib
import importlib.util
import io
import os
import re
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE))
GUARD_FILE = _HERE / "spectranox_guard.py"


def load_guard():
    """A private copy of the guard module (nothing else in this process shares it)."""
    spec = importlib.util.spec_from_file_location("spectranox_guard", str(GUARD_FILE))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


g = load_guard()
IS_ROOT = hasattr(os, "geteuid") and os.geteuid() == 0
SECRET = "Zq7mR2vX9pLw"
MARK = r"\[(hidden|key|license key|private key)\]"


class TakenOut(unittest.TestCase):
    def gone(self, text, secret, becomes=None):
        self.assertIn(secret, text)                                    # the sample holds it ...
        clean = g.scrub_detail(text)
        self.assertNotIn(secret, clean, clean)                         # ... and the log does not
        self.assertRegex(clean, MARK)
        if becomes is not None:
            self.assertEqual(clean, becomes)

    # ---- point 1 ---------------------------------------------------------------------------- #
    def test_the_one_time_code_of_a_first_set_up(self):
        self.gone("Setup token for the /setup page: 9f2c4b1e77aa", "9f2c4b1e77aa",
                  "Setup token for the /setup page: [hidden]")
        self.gone("artex: Setup code for the first sign-in = 9f2c4b1e77aa; started", "9f2c4b1e77aa",
                  "artex: Setup code for the first sign-in = [hidden]; started")
        self.gone('{"line": "setup token: \'9f2c4b1e77aa\'"}', "9f2c4b1e77aa")
        self.gone("the setup token 9f2c4b1e77aa was printed", "9f2c4b1e77aa", "the setup token [hidden] was printed")
        self.gone("the setup code is 482913ab", "482913ab", "the setup code is [hidden]")

    def test_ordinary_words_about_the_set_up_stay(self):
        for text in ("the setup code page could not be opened: timeout",
                     "setup token missing in the journal",
                     "no setup code was printed: the service did not start"):
            with self.subTest(text=text):
                self.assertEqual(g.scrub_detail(text), text)

    # ---- point 2 ---------------------------------------------------------------------------- #
    def test_a_password_in_an_address_also_without_a_user_name(self):
        self.gone("GET http://:hunter2pw@db.example.com/x: refused", "hunter2pw",
                  "GET http://[hidden]@db.example.com/x: refused")
        self.gone("GET https://bob:hunter2pw@db.example.com/x: refused", "hunter2pw",
                  "GET https://[hidden]@db.example.com/x: refused")
        self.gone("redis://:hunter2pw@127.0.0.1:6379/0", "hunter2pw", "redis://[hidden]@127.0.0.1:6379/0")

    def test_an_address_without_a_password_stays(self):
        for text in ("GET http://host.example:8080/a@b: HTTP 404", "mail a@b.example about https://x.example/y",
                     "ssh://git@host.example/repo.git"):
            with self.subTest(text=text):
                self.assertEqual(g.scrub_detail(text), text)

    # ---- point 3 ---------------------------------------------------------------------------- #
    def test_ordinary_words_after_signature_stay(self):
        for text in ("signature: the bundle of release 1.1.0 does not match",
                     "signature: verification failed",
                     "signature = missing",
                     "bad signature: /var/lib/spectranox/update/spectranox-1.1.0.tar.zst.sig is empty",
                     'the reply was {"signature": "not given", "ok": false}',
                     "the signature from https://updates.example.com/stable/a.sig: verification failed",
                     # the three lines of the updater keep working whatever the rule for the word is
                     "sign_check: spectranox-1.1.0.tar.zst with the signature from https://u.example.com/a.sig: bad",
                     "sign_check: the signature of release 1.1.0 is not base64: Error: Incorrect padding",
                     "sign_check: the bundle of release 1.1.0: verification failed"):
            with self.subTest(text=text):
                self.assertEqual(g.scrub_detail(text), text)

    def test_a_value_that_looks_like_a_signature_goes(self):
        long_hex = "3045022100a3f4b2c1d0e9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a3"
        self.gone("signature: " + long_hex, long_hex[12:], "signature: [hidden]")
        self.gone("signature=MEUCIQDx7Yq9Zk3pLmN8vB2cXw4RtY6uI0oP1aS rest", "MEUCIQDx7Yq9", "signature=[hidden] rest")
        self.gone("signature: MEUCIQDxYqZkpLmNvBcXw== rest", "MEUCIQDxYq", "signature: [hidden] rest")
        self.gone('{"signature": "MEUCIQDx7Yq9Zk3pLmN8vB2c", "ok": true}', "MEUCIQDx7Yq9",
                  '{"signature": "[hidden]", "ok": true}')
        self.gone("X-Hub-Signature: sha1=7d38cdd689735b008b3c702edd92eea23791c5f6", "689735b008b3c702",
                  "X-Hub-Signature: [hidden]")
        # short enough that the rule for long hashes has not touched it before
        self.gone("signature: 3045022100a3f4b2c1 rest", "3045022100a3f4b2c1", "signature: [hidden] rest")
        self.gone("signature: deadbeefcafefeed rest", "deadbeefcafefeed", "signature: [hidden] rest")
        self.gone("X-Hub-Signature-256: sha256=7d38cdd689735b00 rest", "7d38cdd689735b00",
                  "X-Hub-Signature-256: [hidden] rest")
        self.gone("signature: ed25519:MEUCIQDx7Yq9Zk3pLmN8vB2c rest", "MEUCIQDx7Yq9", "signature: [hidden] rest")
        self.gone("signature: MEUC/QDx7Yq9+k3pLmN8vB2c rest", "QDx7Yq9", "signature: [hidden] rest")

    def test_a_name_of_words_and_numbers_after_signature_stays(self):
        """Finding 4 of the fourth round's checker: these four became "signature: [hidden]"."""
        for value in ("bundle-release-2026-12-24", "release_1_1_0_stable_amd64", "expected-ed25519-got-rsa",
                      "updates/stable/spectranox-1", "Spectranox-Update-V2-Release", "spectranox-update-v2",
                      "abc123def456ghi789", "verification_failed_for_release_1"):
            for text in (f"signature: {value}", f"signature={value} rest", f'{{"signature": "{value}"}}',
                         f"bad signature: {value}: not accepted"):
                with self.subTest(text=text):
                    self.assertEqual(g.scrub_detail(text), text)
        self.gone("sig=abc123&x=1", "abc123", "sig=[hidden]&x=1")
        # a name that holds another secret word is hidden whatever the value looks like
        self.gone("signature_token: plain", "plain", "signature_token: [hidden]")

    def test_a_named_value_that_was_shortened_before_keeps_no_stray_bracket(self):
        long_hex = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
        for name in ("token", "signature", "api_key"):
            with self.subTest(name=name):
                self.assertEqual(g.scrub_detail(f"{name}: {long_hex} rest"), f"{name}: [hidden] rest")
        self.assertEqual(g.scrub_detail(f"sha256 {long_hex} rest"), "sha256 9f86d081884c...[hidden] rest")

    # ---- point 4 ---------------------------------------------------------------------------- #
    def test_headers(self):
        for what, text, becomes in (
            ("another kind of sign-in", f"Authorization: Token {SECRET}; HTTP 401", "Authorization: [hidden]; HTTP 401"),
            ("an API key kind", f"Authorization: ApiKey {SECRET}", "Authorization: [hidden]"),
            ("a list of fields", f'Authorization: Digest username="bob", realm="x", response="{SECRET}" then',
             "Authorization: [hidden] then"),
            ("fields without quotes", f"Authorization: Digest username=bob, response={SECRET} then",
             "Authorization: [hidden] then"),
            ("through a proxy", f"Proxy-Authorization: NTLM {SECRET}", "Proxy-Authorization: [hidden]"),
            ("in a reply", f'{{"Authorization": "Token {SECRET}"}}', '{"Authorization": "[hidden]"}'),
            ("Bearer keeps its shape", f"Authorization: Bearer {SECRET}", "Authorization: Bearer [hidden]"),
            ("Basic keeps its shape", f"Proxy-Authorization: Basic {SECRET}", "Proxy-Authorization: Basic [hidden]"),
            ("no kind at all", f"Authorization: {SECRET}", "Authorization: [hidden]"),
            ("a cookie", f"Cookie: sid={SECRET}; theme=dark", "Cookie: [hidden]"),
            ("an API key", f"X-Api-Key: {SECRET}", "X-Api-Key: [hidden]"),
            ("a token header", f"X-Auth-Token: {SECRET}", "X-Auth-Token: [hidden]"),
            ("a check of the app", f"X-Firebase-AppCheck: {SECRET}", "X-Firebase-AppCheck: [hidden]"),
            ("a form guard", f"X-CSRF: {SECRET}", "X-CSRF: [hidden]"),
            ("the same, other spelling", f"x-xsrf: {SECRET}", "x-xsrf: [hidden]"),
        ):
            with self.subTest(what=what):
                self.gone(text, SECRET, becomes)

    def test_any_word_may_name_the_kind_of_sign_in(self):
        """Finding 1 (important): with a kind that was not in a list only the kind went, the
        secret stayed ("Authorization: [hidden] MTk4NjIyNDgzNDcx.Cl2FMQ.ZnCjm1XVW7")."""
        for kind, secret in (("Bot", "MTk4NjIyNDgzNDcx.Cl2FMQ.ZnCjm1XVW7"), ("GenieKey", "abcd1234-ab12"),
                             ("Custom", "abc123secretvalue"), ("Token", SECRET), ("Vendor-Key_2", SECRET),
                             ("Splunk", "12345678-abcd-ef01-2345-6789abcdef01"), ("SSWS", "00QCjAl4MlV-WPXM"),
                             ("OAuth2", "abc123def"), ("bot", "onlysmallletters")):
            for name in ("Authorization", "authorization", "Proxy-Authorization", "X-Authorization"):
                with self.subTest(kind=kind, name=name):
                    self.gone(f"{name}: {kind} {secret}", secret, f"{name}: [hidden]")
                    self.gone(f'{{"{name}": "{kind} {secret}", "Accept": "*/*"}}', secret,
                              f'{{"{name}": "[hidden]", "Accept": "*/*"}}')
            if kind != "bot":                      # in the middle of a line the shape decides
                with self.subTest(kind=kind, where="in a longer line"):
                    self.gone(f"sent Authorization: {kind} {secret} and got HTTP 401", secret,
                              "sent Authorization: [hidden] and got HTTP 401")
                    self.gone(f"Authorization={kind} {secret}; HTTP 401", secret, "Authorization=[hidden]; HTTP 401")

    def test_a_list_of_fields_after_any_kind(self):
        for what, text, secret, becomes in (
            ("a signature kind", 'Authorization: Signature keyId="k",signature="abcd1234" then', "abcd1234",
             "Authorization: [hidden] then"),
            ("a shared access signature",
             "Authorization: SharedAccessSignature sr=https%3A%2F%2Fx.example.net&sig=abcDEF12%3D&se=1700000000 then",
             "abcDEF12", "Authorization: [hidden] then"),
            ("a kind of a vendor", f'Authorization: Hawk id="x", ts="1", mac="{SECRET}"; next', SECRET,
             "Authorization: [hidden]; next"),
            ("fields with a semicolon between them", f"Authorization: Vendor a=b;c={SECRET} then", SECRET,
             "Authorization: [hidden] then"),
            ("a cloud's kind",
             "Authorization: AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261224/eu/s3/aws4_request, "
             "SignedHeaders=host;range, Signature=fe5f80f77d5fa3beca038a248ff027d0445342fe2855ddc963176630326f1024 end",
             "fe5f80f77d5f", "Authorization: [hidden] end"),
            ("fields with no kind before them", f'Authorization: keyId="k", secret="{SECRET}" then', SECRET,
             "Authorization: [hidden] then"),
        ):
            with self.subTest(what=what):
                self.gone(text, secret, becomes)

    def test_one_value_with_no_kind_before_it(self):
        self.gone(f"Authorization: {SECRET}", SECRET, "Authorization: [hidden]")
        self.gone(f"Authorization: {SECRET} was refused", SECRET, "Authorization: [hidden] was refused")
        self.gone(f"authorization={SECRET}&x=1 then", SECRET, "authorization=[hidden] then")
        self.gone("Authorization: hunter", "hunter", "Authorization: [hidden]")          # a header on its own
        self.gone("{'Authorization': 'hunter', 'Accept': '*/*'}", "hunter", "{'Authorization': '[hidden]', 'Accept': '*/*'}")
        self.gone("Authorization: Bearer abc", "abc", "Authorization: [hidden]")          # too short for the rule before
        self.gone("Authorization: 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08 x",
                  "9f86d081884c", "Authorization: [hidden] x")

    def test_what_another_rule_took_out_after_authorization_is_left_alone(self):
        for text, becomes in (
            ("Authorization: Bearer [hidden]", "Authorization: Bearer [hidden]"),
            ("Authorization: Bot ghp_abcdefghijklmnopqrstuvwxyz0123456789 x", "Authorization: Bot [key] x"),
            ("Authorization: Bot ghp_abcdefghijklmnopqrstuvwxyz0123456789", "Authorization: Bot [key]"),
            ("Authorization: Key ABCDE-23456-FGHJK-LMNPQ-RSTUV", "Authorization: Key [license key]"),
            ("Authorization: Key ABCDE-23456-FGHJK-LMNPQ-RSTUV tail", "Authorization: Key [license key] tail"),
            ("Authorization: ABCDE-23456-FGHJK-LMNPQ-RSTUV tail", "Authorization: [license key] tail"),
            ("Authorization: Token 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08 x",
             "Authorization: [hidden] x"),
        ):
            with self.subTest(text=text):
                self.assertEqual(g.scrub_detail(text), becomes)

    def test_the_rest_of_the_line_after_authorization_stays(self):
        """Finding 2: the rule ate every name=value to the end of the line."""
        self.gone("authorization: token abc123 status=401 path=/etc/spectranox/x.json took=3s", "abc123",
                  "authorization: [hidden] status=401 path=/etc/spectranox/x.json took=3s")
        self.gone(f"Authorization: Digest username=bob, response={SECRET} status=401 took=3s", SECRET,
                  "Authorization: [hidden] status=401 took=3s")
        self.gone(f"Authorization: {SECRET} status=401 took=3s", SECRET, "Authorization: [hidden] status=401 took=3s")

    def test_an_ordinary_sentence_after_authorization_stays(self):
        """Finding 2: "authorization: key not found in /etc/x" lost two of its words."""
        for text in ("authorization: key not found in /etc/x",
                     "authorization: token expired at 12:00",
                     "authorization: failed status=401 path=/etc/x took=3s",
                     "authorization: failed status=401, path=/etc/x and more",
                     "authorization: HTTPError: HTTP Error 401: Unauthorized",
                     "authorization: failed PermissionError: [Errno 13] Permission denied",
                     "authorization: [Errno 13] denied for this user",
                     "authorization: (PermissionError) while reading the file",
                     "authorization: key /etc/spectranox/keys/guard.pem is missing here",
                     "authorization: failed for https://api.example.com/v1/x: HTTP 401",
                     "authorization: failed, try again later",
                     "authorization: see https://api.example.com/v1/x2 for the rules",
                     "authorization: connection-refused-by-the-server was the answer",
                     "the authorization of this request failed",
                     "no authorization header was sent: the request was refused"):
            with self.subTest(text=text):
                self.assertEqual(g.scrub_detail(text), text)

    def test_the_code_of_a_first_set_up_behind_an_address_or_a_time(self):
        """Finding 3: the rule stopped at the first ":" and hid a piece of the address instead."""
        code = "9f2c4b1e77aa"
        for text, becomes in (
            (f"Setup token for the /setup page (http://127.0.0.1:8080/setup): {code}",
             "Setup token for the /setup page (http://127.0.0.1:8080/setup): [hidden]"),
            (f"Setup token for the /setup page at 10:02: {code}", "Setup token for the /setup page at 10:02: [hidden]"),
            (f"10:02:33 artex: Setup code at https://[::1]:8080/setup = {code}; started",
             "10:02:33 artex: Setup code at https://[::1]:8080/setup = [hidden]; started"),
            (f"Setup token made at 10:02:334455: {code}", "Setup token made at 10:02:334455: [hidden]"),
            (f"Setup token for git@host.example:group1/artex.git: {code}",
             "Setup token for git@host.example:group1/artex.git: [hidden]"),
            (f"Setup-token for the page: {code}.", "Setup-token for the page: [hidden]."),
            (f"setup_code={code}", "setup_code=[hidden]"),
            (f"the setup-token {code} was printed", "the setup-token [hidden] was printed"),
            (f"setup token: abc.{code}.def, next", "setup token: [hidden], next"),
        ):
            with self.subTest(text=text):
                self.gone(text, code, becomes)
        for text in ("setup code = v2 layout", "setup token page at http://127.0.0.1:8080/setup: not reachable",
                     "setup code asked at 10:02: nothing was printed", "setup code: see /var/log/artex/first-run.log"):
            with self.subTest(text=text):
                self.assertEqual(g.scrub_detail(text), text)

    def test_private_keys_of_every_kind_of_block(self):
        body = "MIIEvQIBADANBgkqhkiG9w0B"
        for kind in ("PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "DSA PRIVATE KEY", "OPENSSH PRIVATE KEY",
                     "ENCRYPTED PRIVATE KEY", "PGP PRIVATE KEY BLOCK"):
            with self.subTest(kind=kind):
                self.gone(f"read -----BEGIN {kind}----- {body} -----END {kind}----- after", body,
                          "read [private key] after")
                self.gone(f"read -----BEGIN {kind}-----\n{body}\nAAAA", body, "read [private key]")   # cut off
        self.gone(f"---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ---- {body} ---- END SSH2 ENCRYPTED PRIVATE KEY ---- x",
                  body, "[private key] x")
        # what is public stays: it is what the log is for
        public = "-----BEGIN PUBLIC KEY----- MIIBIjANBgkq -----END PUBLIC KEY-----"
        self.assertEqual(g.scrub_detail(public), public)

    def test_keys_known_by_their_beginning(self):
        for what, key in (
            ("Google", "AIzaSyA1234567890abcdefghijklmnopqrstuvw"),
            ("AWS", "AKIAIOSFODNN7EXAMPLE"),
            ("AWS, for a while", "ASIAIOSFODNN7EXAMPLE"),
            ("GitHub", "ghp_abcdefghijklmnopqrstuvwxyz0123456789"),
            ("GitHub, the long kind", "github_pat_11ABCDEFG0abcdefghijkl_mnopqrstuv"),
            ("an AI service", "sk-abc123def456ghi789"),
            ("an AI service, with a name in it", "sk-ant-api03-abcdefghijKLMNOP"),
            ("GitLab", "glpat-abcdefghij1234567890"),
            ("Hugging Face", "hf_abcdefghijklmnopqrstuvwxyzABCDEF"),
            ("Groq", "gsk_abcdefghijklmnopqrstuvwx"),
            ("npm", "npm_abcdefghijklmnopqrstuvwxyz0123456789"),
            ("PyPI", "pypi-AgEIcHlwaS5vcmcCJGFiY2RlZg"),
            ("a Google sign-in", "ya29.a0AfH6SMBx-abcdefghijklmnopqrstuvwxyz_0123"),
            ("Slack", "xoxb-1234567890-abcdefghij"),
        ):
            with self.subTest(what=what):
                self.gone(f"the request with {key} was refused", key[4:], None)
                self.assertEqual(g.scrub_detail(f"the request with {key} was refused"),
                                 "the request with [key] was refused")
        for text in ("task-list sk-learn", "risk-level high", "ask-me", "hf_hub is missing", "npm_config_cache"):
            with self.subTest(text=text):
                self.assertEqual(g.scrub_detail(text), text)

    def test_pypi_and_glpat_need_the_shape_of_a_real_key(self):
        """Finding 5: "pypi-server-configuration-2026-main" became "[key]"."""
        for text in ("installing pypi-server-configuration-2026-main failed",
                     "glpat-is-not-a-token-but-a-word",
                     "using glpat-server-configuration-2026-main now",
                     "the package pypi-simple-index-mirror-for-the-classroom is missing",
                     "pypi-AgE", "glpat-short-name"):
            with self.subTest(text=text):
                self.assertEqual(g.scrub_detail(text), text)
        for what, key in (("GitLab, with a dash in it", "glpat-AbCd3fGh-jKlMnOpQrSt1"),
                          ("GitLab, with small letters and dashes", "glpat-x7k2m9-q4w8e1r5t6-y3u"),
                          ("GitLab, the newer long kind", "glpat-abcdefghij1234567890.01.abcdef123"),
                          ("GitLab, 20 letters", "glpat-abcdefghijklmnopqrst"),
                          ("GitLab, two pieces", "glpat-abcdefghij-1234567890"),
                          ("PyPI", "pypi-AgEIcHlwaS5vcmcCJGFiY2RlZi0xMjM0")):
            with self.subTest(what=what):
                self.gone(f"the request with {key} was refused", key[6:], "the request with [key] was refused")

    def test_characters_that_are_not_seen(self):
        for what, char in (
            ("right-to-left override", "\u202e"), ("left-to-right mark", "\u200e"), ("isolate", "\u2066"),
            ("Arabic letter mark", "\u061c"), ("zero width space", "\u200b"), ("zero width joiner", "\u200d"),
            ("byte-order mark", "\ufeff"), ("soft hyphen", "\u00ad"), ("word joiner", "\u2060"),
            ("a tag character", "\U000e0041"), ("an annotation mark", "\ufff9"),
            ("private use", "\ue000"), ("private use, far plane", "\U000f0000"), ("half of a character pair", "\ud800"),
            ("not assigned", "\U000e0fff"), ("grapheme joiner", "\u034f"), ("Hangul filler", "\u3164"),
            ("Hangul filler, first form", "\u115f"), ("Hangul filler, half width", "\uffa0"),
            ("Mongolian vowel separator", "\u180e"), ("blank Braille pattern", "\u2800"),
            ("variation selector", "\ufe0f"), ("variation selector, far plane", "\U000e0100"),
        ):
            with self.subTest(what=what):
                self.assertEqual(g.scrub_detail(f"ab{char}cd"), "abcd")
                # ... also when it was put into a key to hide it from the rules
                self.assertEqual(g.scrub_detail(f"ABCDE-23456-FG{char}HJK-LMNPQ-RSTUV"), "[license key]")
                self.assertEqual(g.scrub_detail(f"pass{char}word: {SECRET}"), "password: [hidden]")
        for what, char in (("a line break", "\n"), ("escape", "\x1b"), ("nothing", "\x00"), ("next line", "\x85"),
                           ("line separator", "\u2028"), ("a wide space", "\u3000"), ("a space that does not break",
                                                                                      "\u00a0")):
            with self.subTest(what=what):
                self.assertEqual(g.scrub_detail(f"ab{char}cd"), "ab cd")
        # letters of other languages and their marks are text and stay
        for text in ("caf\u00e9 a\u0301 \u0928\u092e\u0938\u094d\u0924\u0947 \u4f60\u597d",):
            self.assertEqual(g.scrub_detail(text), text)

    def test_what_stayed_before_still_stays(self):
        for text in (
            "writing /var/lib/spectranox/guard/license.json: PermissionError: [Errno 13] Permission denied",
            'the service answered {"ok": false, "code": "unknown_op"}',
            "HTTP 503: HTTPError: HTTP Error 503: Service Unavailable",
            "GET https://updates.example.com/stable/latest.json: URLError: <urlopen error [Errno 111] Connection refused>",
            "the public key: /etc/spectranox/guard-public.pem",
            "Authorization: Bearer [hidden]",
            "the authorization of this request failed",
        ):
            with self.subTest(text=text):
                self.assertEqual(g.scrub_detail(text), text)

    def test_a_long_hostile_text_costs_no_more_than_its_length(self):
        for text in ("://" * 2600, "://a:" * 1600, "://:" * 2000, "http://" + "a:" * 4000, "setup token " * 660,
                     "setup code" + " x" * 4000, "Authorization: Digest " + "a=b, " * 1500,
                     "authorization: token " * 380, "signature: " * 720, "signature=" + "A1" * 4000,
                     "-----BEGIN PRIVATE KEY-----" * 290, "---- BEGIN " * 720, "- " * 4000,
                     "\u034f" * 8000, "\ud800" * 8000, "hf_" * 2600, "ya29." * 1600,
                     # the fifth round's rules
                     "authorization:" * 570, "Authorization: x " + "a=b;c " * 1300, "Authorization: k a=" + ";b" * 3900,
                     "Authorization: k " + 'a="b", ' * 1100, "Authorization: " + "A1" * 3990,
                     "setup token" + ": 1" * 2600, "setup-code" + ":" * 7900, "setup token: " + "a." * 3900,
                     "signature: " + "a-1-" * 1990, "signature: sha256=" + "f" * 7900, "glpat-" + "a-" * 3990,
                     "glpat-" * 1300, "glpat-" + "a." * 3990, "pypi-AgE" * 1000):
            started = time.monotonic()
            g.scrub_detail(text, limit=8000)
            self.assertLess(time.monotonic() - started, 1.0, text[:24])


class TheVersionOfTheOS(unittest.TestCase):
    """os_version(): a version file that cannot be read never stops the caller."""

    CFG = {"version": "4.5.6"}

    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.tmp / "version"
        self.enterContext(mock.patch.object(g, "OS_VERSION_PATH", self.path))
        self.enterContext(mock.patch.object(g, "_VERSION_FAULT_NOTED", set()))
        self.out, self.err = io.StringIO(), io.StringIO()
        self.enterContext(contextlib.redirect_stdout(self.out))
        self.enterContext(contextlib.redirect_stderr(self.err))
        self.addCleanup(lambda: self.assertEqual((self.out.getvalue(), self.err.getvalue()), ("", "")))

    def noted(self):
        return self.enterContext(mock.patch.object(g, "detail_log", return_value=True))

    def test_a_good_file_is_the_version(self):
        log = self.noted()
        self.path.write_text("1.3.2\n", encoding="utf-8")
        self.assertEqual(g.os_version(self.CFG), "1.3.2")
        log.assert_not_called()

    def test_no_file_or_an_empty_one_gives_the_version_of_the_settings_without_a_line(self):
        log = self.noted()
        self.assertEqual(g.os_version(self.CFG), "4.5.6")
        self.assertEqual(g.os_version(), str(g.DEFAULT_CONFIG.get("version", "1.0.0")))
        self.path.write_text("  \n", encoding="utf-8")
        self.assertEqual(g.os_version(self.CFG), "4.5.6")
        log.assert_not_called()

    def test_a_file_that_is_not_utf8_gives_the_version_of_the_settings_and_one_line(self):
        log = self.noted()
        self.path.write_bytes(b"\xff\xfe1\x002\x00")
        for _ in range(3):
            self.assertEqual(g.os_version(self.CFG), "4.5.6")
        self.assertEqual(g.os_version(), str(g.DEFAULT_CONFIG.get("version", "1.0.0")))
        log.assert_called_once()
        part, code, detail = log.call_args.args
        self.assertEqual((part, code), ("guard", "version_unreadable"))
        self.assertIn(str(self.path), detail)
        self.assertIn("UnicodeDecodeError", detail)

    def test_a_file_that_cannot_be_read_gives_the_version_of_the_settings_and_one_line(self):
        log = self.noted()
        self.path.mkdir()                                   # reading it fails for every user, root too
        for _ in range(3):
            self.assertEqual(g.os_version(self.CFG), "4.5.6")
        log.assert_called_once()
        self.assertEqual(log.call_args.args[:2], ("guard", "version_unreadable"))
        self.assertRegex(log.call_args.args[2], r"(IsADirectoryError|PermissionError)")

    def test_each_kind_of_fault_is_noted_once(self):
        log = self.noted()
        self.path.write_bytes(b"\xff")
        g.os_version(self.CFG)
        self.path.unlink()
        self.path.mkdir()
        g.os_version(self.CFG)
        g.os_version(self.CFG)
        self.assertEqual(log.call_count, 2)

    def test_a_log_that_cannot_take_the_line_changes_nothing(self):
        self.path.write_bytes(b"\xff")
        with mock.patch.object(g, "_detail_write", side_effect=OSError(28, "No space left on device")), \
                mock.patch.object(g, "_detail_hand_off", side_effect=OSError(111, "Connection refused")):
            self.assertEqual(g.os_version(self.CFG), "4.5.6")

    def test_the_line_is_in_the_root_only_log_and_nowhere_else(self):
        folder = self.tmp / "log" / "spectranox"
        self.enterContext(mock.patch.object(g, "DETAIL_LOG_DIR", folder))
        self.enterContext(mock.patch.dict(os.environ))
        os.environ.pop("SPECTRANOX_DETAIL_LOG_DIR", None)
        os.environ.pop("SPECTRANOX_DEBUG", None)
        if not IS_ROOT:                         # without root rights the writing is still tried out
            self.enterContext(mock.patch.object(g, "_is_root", return_value=True))
        self.path.write_bytes(b"\xff\xfe")
        self.assertEqual(g.os_version(self.CFG), "4.5.6")
        self.assertEqual(g.os_version(self.CFG), "4.5.6")
        lines = (folder / "detail.log").read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 1)
        self.assertRegex(lines[0], r"\A\S+Z guard version_unreadable the version file " + re.escape(str(self.path))
                         + r": UnicodeDecodeError: .*; the version of the settings is used\Z")

    def test_the_checks_that_use_the_version_get_the_same_answer_as_without_a_file(self):
        """Nothing a check decides changed: an unreadable file counts like a file that is not there."""
        self.noted()
        without = g.os_version(self.CFG)
        self.path.write_bytes(b"\xff")
        self.assertEqual(g.os_version(self.CFG), without)


def kib(count: int) -> str:
    return f"{count // (1024 * 1024)} MiB" if count % (1024 * 1024) == 0 else f"{count // 1024} KiB"


class TheDocuments(unittest.TestCase):
    """The two documents say what the code does (the numbers are read from the code)."""

    DOC = _HERE.parent / "docs" / "ERROR-MESSAGES.md"
    README = _HERE.parent / "live-build" / "security" / "README.md"
    UPDATE_COMMAND = _HERE / "spectranox-update.py"
    UNIT_SCRIPT = _HERE.parent / "live-build" / "scripts" / "apply-guard.sh"

    def doc(self):
        if not self.DOC.is_file():
            self.skipTest("the documents are not beside the programs here")
        return self.DOC.read_text(encoding="utf-8")

    def section5(self):
        text = self.doc()
        return text[text.index("## 5. The shared pieces"):text.index("## 6. The codes of the updater")]

    def test_section_5_has_the_limits_of_the_code(self):
        part = " ".join(self.section5().split())
        self.assertEqual((g.DETAIL_MAX_BYTES, g.DETAIL_USER_MAX_BYTES), (2000, 600))
        for says in (f"cut to {g.DETAIL_MAX_BYTES:,} **bytes**",
                     f"| One detail of root's own lines | {g.DETAIL_MAX_BYTES:,} bytes | `DETAIL_MAX_BYTES` |",
                     f"| One detail handed in for a user's program | {g.DETAIL_USER_MAX_BYTES} bytes | "
                     "`DETAIL_USER_MAX_BYTES` |",
                     f"| Root's own lines in `detail.log` | {kib(g.DETAIL_LOG_MAX_BYTES)};",
                     f"together, in `detail.log` | {kib(g.DETAIL_USER_SHARE_BYTES)};",
                     f"| One file | at most {kib(g.DETAIL_LOG_MAX_BYTES)} + {kib(g.DETAIL_USER_SHARE_BYTES)} |",
                     f"at most {2 * (g.DETAIL_LOG_MAX_BYTES + g.DETAIL_USER_SHARE_BYTES) / (1024 * 1024):g} MiB |",
                     f"hands the line, cut to {g.DETAIL_USER_MAX_BYTES} bytes, to the root service",
                     f"for {g.DETAIL_HAND_OFF_PAUSE_SEC:g} seconds (`DETAIL_HAND_OFF_PAUSE_SEC`)",
                     f"`scrub_detail(text, limit={g.DETAIL_MAX_CHARS})`",
                     "`DETAIL_USER_MAX_BYTES`, `DETAIL_USER_SHARE_BYTES`"):
            with self.subTest(says=says):
                self.assertIn(says, part)
        for gone in ("cut to 2,000 characters", "never takes more than 2 MiB"):
            with self.subTest(gone=gone):
                self.assertNotIn(gone, part)

    def test_section_5_names_what_is_taken_out_and_each_example_of_it_is(self):
        part = self.section5()
        self.assertIn("### What is taken out of a detail", part)
        for shown, secret in (("password: hunter2pw", "hunter2pw"), ("PGPASSWORD=hunter2pw", "hunter2pw"),
                              ("Setup token for the /setup page: 9f2c4b1e77aa", "9f2c4b1e77aa"),
                              ("http://:hunter2pw@host", "hunter2pw"), ("https://user:hunter2pw@host", "hunter2pw")):
            with self.subTest(shown=shown):
                self.assertNotIn(secret, g.scrub_detail(shown))
        for form in ("`password: ...`", "`PGPASSWORD=...`", "`Setup token for the /setup page: ...`",
                     "`http://:password@host`", "`glpat-`", "`pypi-AgE`", "`PGP PRIVATE KEY BLOCK`",
                     "The word `signature`"):
            with self.subTest(form=form):
                self.assertIn(form, part)
        # every secret word the document lists is one of the code, and the other way round
        row = re.search(r"holds a secret word \(([^)]*)\)", part).group(1)
        listed = set(re.findall(r"`([a-z_]+)`", row))
        in_code = {re.sub(r"\[_-\]\?", "_", word) for word in g._SECRET_NAMES.split("|")} - {"authorization"}
        self.assertEqual(listed, {word.replace("app_check", "appcheck") for word in in_code})

    def test_no_sentence_says_any_more_that_the_guard_leaves_passwords_in(self):
        text = " ".join(self.doc().split())
        self.assertNotIn("does not hide these forms yet", text)
        self.assertNotIn("section 5 says 2 MiB", text)
        self.assertNotIn("section 5 says characters", text)
        self.assertIn("`guard.scrub_detail` hides all three forms itself as well", text)

    def test_the_decisions_have_one_heading_and_every_writers_block(self):
        text = self.doc()
        self.assertEqual(len(re.findall(r"(?m)^#+ Decisions taken while the owner was away", text)), 1)
        decisions = text[text.index("## Decisions taken while the owner was away (2026-12-24)"):]
        for block in ("**The shell commands and the build scripts (review rv4)**",
                      "**The license parts and the detail log (review rv3, and rv2-7)**",
                      "**Updates (f-update)**",
                      "**The terminal programs (f-terminal), second round**",
                      "**The root service, its libraries and the checker (review rv2)**",
                      "**The rules of the detail log and the version file (g-guard), fourth round**"):
            with self.subTest(block=block):
                self.assertEqual(decisions.count(block), 1)

    # ---- the fifth round ------------------------------------------------------------------- #
    def test_section_5_says_what_the_rules_of_the_fifth_round_do(self):
        part = self.section5()
        flat = " ".join(part.split())
        # every sample the section shows in code letters behaves as the section says
        for stays in ("bundle-release-2026-12-24", "release_1_1_0_stable_amd64", "expected-ed25519-got-rsa",
                      "updates/stable/spectranox-1"):
            with self.subTest(stays=stays):
                self.assertIn(f"`{stays}`", part)
                self.assertEqual(g.scrub_detail(f"signature: {stays}"), f"signature: {stays}")
        self.assertIn("`authorization: token abc123 status=401 path=/etc/x took=3s`", flat)
        self.assertEqual(g.scrub_detail("authorization: token abc123 status=401 path=/etc/x took=3s"),
                         "authorization: [hidden] status=401 path=/etc/x took=3s")
        self.assertIn("`authorization: key not found in /etc/x`", flat)
        self.assertEqual(g.scrub_detail("authorization: key not found in /etc/x"),
                         "authorization: key not found in /etc/x")
        kinds = re.findall(r"`(\w+)`", re.search(r"With any other word for the kind \(([^)]*);", flat).group(1))
        self.assertEqual(kinds, ["Token", "Bot", "GenieKey", "SharedAccessSignature"])
        for kind in kinds:
            with self.subTest(kind=kind):
                self.assertEqual(g.scrub_detail(f"Authorization: {kind} {SECRET} then"), "Authorization: [hidden] then")
        self.assertEqual(g.scrub_detail("Authorization: PermissionError while reading"),
                         "Authorization: PermissionError while reading")
        for says in ("no list of kinds is kept", "A value with no kind before it goes as well",
                     "also when an address or a time stands before it",
                     "16 or more hex digits, or 16 or more base64 letters in one piece that hold capitals, "
                     "small letters and a digit, or that end in `=`",
                     "a password of small letters only after `Authorization: <kind>` when more words follow"):
            with self.subTest(says=says):
                self.assertIn(says, flat)
        # the limit the section admits to is a real one, and the header on its own is covered
        self.assertEqual(g.scrub_detail("Authorization: Token hunter then more"), "Authorization: Token hunter then more")
        self.assertEqual(g.scrub_detail("Authorization: Token hunter"), "Authorization: [hidden]")
        for gone in ("with any other kind (`Token`, `Digest` and its list of fields, `ApiKey`, `NTLM` ...)",
                     "with a digit in it or `=` at its end"):
            with self.subTest(gone=gone):
                self.assertNotIn(gone, flat)

    def test_the_decisions_say_what_the_scrubber_does_now(self):
        text = " ".join(self.doc().split())
        self.assertNotIn("Only a known list of kinds is treated like this", text)
        self.assertNotIn("with a digit or `=` at its end", text)
        block = text[text.index("**The rules of the detail log (h-guard), fifth round**"):]
        self.assertEqual(text.count("**The rules of the detail log (h-guard), fifth round**"), 1)
        for says in ('"authorization: not given" becomes "authorization: [hidden]"',
                     "up to 80 characters after", '"pypi-AgE" and 16 or more characters',
                     '"glpat-" and 20 or more characters'):
            with self.subTest(says=says):
                self.assertIn(says, block)
        self.assertEqual(g.scrub_detail("authorization: not given"), "authorization: [hidden]")
        code = "9f2c4b1e77aa"
        self.assertNotIn(code, g.scrub_detail("setup token " + "x" * 70 + ": " + code))
        self.assertIn(code, g.scrub_detail("setup token " + "x" * 90 + ": " + code))
        self.assertEqual(g.scrub_detail("k pypi-AgE" + "a1" * 8), "k [key]")
        self.assertEqual(g.scrub_detail("k pypi-AgE" + "a1" * 7 + "a"), "k pypi-AgE" + "a1" * 7 + "a")
        self.assertEqual(g.scrub_detail("k glpat-" + "a1" * 10), "k [key]")
        self.assertEqual(g.scrub_detail("k glpat-" + "a1" * 9 + "a"), "k glpat-" + "a1" * 9 + "a")

    def test_the_cover_switch_and_the_tor_identity_are_described_as_they_are(self):
        text = " ".join(self.doc().split())
        for gone in ("still write their details", "one of those logs has no size limit",
                     "Not done here, because the files belong to other work"):
            with self.subTest(gone=gone):
                self.assertNotIn(gone, text)
        for name, part in (("spectranox_opsec_switch.py", "opsec"), ("spectranox_tor_identity.py", "tor")):
            source = (_HERE / name).read_text(encoding="utf-8")
            with self.subTest(name=name):
                self.assertIn(f"`{name}`", text)
                self.assertIn(f'guard.detail_log("{part}", code, detail)', source)
                self.assertIn(f"`{part}`", text[text.index("*The cover switch and the Tor identity*"):])
                fallback = re.search(r'(?m)^_ROOT_FALLBACK_DIR = "([^"]+)"$', source).group(1)
                self.assertIn(f"for root, `{fallback}` when that one does not pass", text)
                self.assertNotIn("/tmp", re.sub(r"(?m)#.*$|\"\"\".*?\"\"\"", "", source, flags=re.S))
                self.assertIn('"no_safe_folder"', source)
                self.assertIn('os.environ.get("SPECTRANOX_STATE_DIR")', source)
                self.assertIn("stat.S_IMODE(st.st_mode) == 0o700", source)
        tor = (_HERE / "spectranox_tor_identity.py").read_text(encoding="utf-8")
        limit = re.search(r"(?m)^ROTATE_LOG_MAX_BYTES = (\d+) \* 1024$", tor)
        self.assertIsNotNone(limit)
        self.assertIn(f"cut to its last {limit.group(1)} KiB (`ROTATE_LOG_MAX_BYTES`)", text)
        self.assertIn('_state_path("tor-rotate.log")', tor)
        for says in ("`SPECTRANOX_STATE_DIR` names and no other", "the code `no_safe_folder`", "rights 0700",
                     "`tor-rotate.log`: rights 0600"):
            with self.subTest(says=says):
                self.assertIn(says, text)

    def test_the_second_menu_entry_is_described_as_the_pack_writes_it(self):
        text = " ".join(self.doc().split())
        pack = _HERE.parent / "live-build" / "scripts" / "build-desktop-branding-pack.py"
        if not pack.is_file():
            self.skipTest("the build scripts are not beside the programs here")
        source = pack.read_text(encoding="utf-8")
        self.assertIn("Name=Spectranox AI Chat (Terminal)", source)
        self.assertIn('--title="Spectranox AI Chat"', source)
        self.assertNotIn("DeepSeek AI", source)
        self.assertNotIn("Not changed, because another file writes it", text)
        self.assertNotIn('"Spectranox DeepSeek AI"', text)
        self.assertIn('`live-build/scripts/build-desktop-branding-pack.py` writes, was changed in the round after: '
                      'it now also says "Spectranox AI Chat (Terminal)", and its window "Spectranox AI Chat"', text)

    def test_the_readme_names_the_license_and_how_often_the_report_comes(self):
        if not self.README.is_file():
            self.skipTest("the documents are not beside the programs here")
        readme = self.README.read_text(encoding="utf-8")
        rows = {code: (when, unit) for code, when, unit in
                re.findall(r"(?m)^\| (\d+) \| (.*) \| ([^|]+) \|$", readme[readme.index("How `spectranox-update apply`"):])}
        library = (_HERE / "spectranox_update.py").read_text(encoding="utf-8")
        # the library ends an update for these three states of the license, and none of them is "ok"
        states = re.search(r'if lic\["status"\] in \(([^)]*)\):\n\s+return done\("license_" \+ lic\["status"\]\)', library)
        self.assertEqual(re.findall(r'"(\w+)"', states.group(1)), ["revoked", "expired", "stale"])
        for says in ("a license that is revoked", "has run out", "was not checked for too long",
                     "updates are paused until the license is in order"):
            with self.subTest(says=says):
                self.assertIn(says, rows["1"][0])
        self.assertEqual(rows["1"][1].strip(), "failed")
        # the report of exit 76: once in CHECK_REPORT_EVERY while the cause is the same
        every = re.search(r"(?m)^CHECK_REPORT_EVERY = (\d+) \* 3600$", library)
        self.assertEqual(every.group(1), "24")
        self.assertIn('"stage": "check"', library)
        for says in ("an `update_failed` report (stage `check`) at most once a day while the cause stays the same",
                     "again at once when the cause changes"):
            with self.subTest(says=says):
                self.assertIn(says, rows["76"][1])
        self.assertNotIn("you get an `update_failed` report, and the timer asks again", readme)

    def test_the_readme_has_the_exit_codes_of_the_update_command(self):
        if not self.README.is_file():
            self.skipTest("the documents are not beside the programs here")
        source = self.UPDATE_COMMAND.read_text(encoding="utf-8")
        number = {name: int(value) for name, value in re.findall(r"(?m)^(EXIT_[A-Z_]+) = (\d+)$", source)}
        success = [number[name] for name in
                   re.search(r"(?m)^UNIT_SUCCESS_EXIT_CODES = \(([^)]*)\)", source).group(1).split(", ")]
        self.assertEqual(success, [number["EXIT_CHANNEL_UNREACHABLE"], number["EXIT_SERVICE_NOT_READY"]])
        unit = self.UNIT_SCRIPT.read_text(encoding="utf-8")
        unit = unit[unit.index('"$SYSD/spectranox-update.service"'):unit.index('"$SYSD/spectranox-update.timer"')]
        self.assertEqual([int(n) for n in re.search(r"(?m)^SuccessExitStatus=(.*)$", unit).group(1).split()], success)
        readme = self.README.read_text(encoding="utf-8")
        rows = dict(re.findall(r"(?m)^\| (\d+) \| .* \| ([^|]+) \|$", readme[readme.index("How `spectranox-update apply`"):]))
        self.assertEqual({int(code) for code, unit_says in rows.items() if "success" in unit_says}, {0, *success})
        self.assertEqual({int(code) for code, unit_says in rows.items() if unit_says.strip() == "failed"}, {1, 3})
        self.assertIn("`SuccessExitStatus=" + " ".join(map(str, success)) + "`", readme)
        for row in (f"| {number['EXIT_CHANNEL_UNREACHABLE']} | no connection",
                    f"| {number['EXIT_SERVICE_NOT_READY']} | the update service answered, but not with an update list"):
            self.assertIn(row, readme)
        for gone in ("could not reach the update channel", "Any other problem"):
            self.assertNotIn(gone, readme)


if __name__ == "__main__":
    unittest.main()
