#!/usr/bin/env python3
"""Opening the website already signed in, the laptop's side (docs/WEBSITE-SIGN-IN.md).

The real control service on its real socket, the real library and its real door on 127.0.0.1,
against a stand-in website on 127.0.0.1 that follows the contract to the letter: it refuses a
request with a field too many, too few or of another shape. Then the button of the Settings app.
No internet, no real browser.

    python3 -m unittest test_website_sign_in
"""
import hashlib
import http.server
import json
import os
import re
import secrets
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
from pathlib import Path
from unittest import mock

import test_settings_plans as plans_tests
import test_spectranox_control_daemon as base

HERE = os.path.dirname(os.path.abspath(__file__))
hub, dmod, guard = base.hub, base.dmod, base.guard
web = base._load("spectranox_website")
plain = base._load("plain_text_checks")
app = plans_tests.app
ALICE, BOB = 1000, 1001
TOKEN, KEY_HASH, MACHINE = "c" * 64, "ab" * 16, "a1b2c3d4e5f6a1b2c3d4e5f6"
HEX64 = re.compile(r"[0-9a-f]{64}")


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


class Site:
    """The website of the contract."""

    FIELDS = {"ticket": {"laptop", "to", "port"}, "finish": {"laptop", "code"}, "status": {"laptop"},
              "unlink": {"laptop"}}

    def __init__(self):
        self.links, self.tickets, self.connects, self.codes = {}, {}, {}, {}
        self.asked, self.bad, self.other = [], [], []
        self.refuse = None                 # (HTTP status, code): the answer to everything
        self.delay = 0.0
        self.url = None                    # another address in the answer to "ticket"
        self.raw = None                    # another body
        self.move = None                   # an answer that sends the laptop somewhere else
        self.lock = threading.Lock()
        site = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_a):
                pass

            def answer(self, status, obj):
                body = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                try:
                    self.wfile.write(body)
                except OSError:
                    pass

            def do_GET(self):
                site.other.append(self.path)
                self.answer(404, {})

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                if self.path != "/api/os-link.php":
                    site.other.append(self.path)
                    return self.answer(404, {})
                got = json.loads(body)
                site.asked.append(got)
                time.sleep(site.delay)
                if site.move:
                    self.send_response(302)
                    self.send_header("Location", site.move)
                    self.end_headers()
                    return None
                if site.raw is not None:
                    return self.answer(200, site.raw)
                with site.lock:
                    status, out = site.laptop(got)
                return self.answer(status, out)

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, args=(0.05,), daemon=True).start()

    def stop(self):
        self.server.shutdown()
        self.server.server_close()

    def no(self, code, status=400):
        # an unfriendly website: its words repeat what was sent
        return status, {"error": {"code": code, "message": "no: " + json.dumps(self.asked[-1])}}

    def laptop(self, got):
        action = got.get("action")
        if self.refuse:
            return self.no(self.refuse[1], self.refuse[0])
        want = self.FIELDS.get(action, set()) | {"action", "key_hash", "machine", "token"}
        shapes = (isinstance(got.get("laptop"), str) and HEX64.fullmatch(got["laptop"])
                  and re.fullmatch(r"[0-9a-f]{32}", str(got.get("key_hash")))
                  and re.fullmatch(r"[0-9a-f]{24}", str(got.get("machine")))
                  and HEX64.fullmatch(str(got.get("token"))))
        if action not in self.FIELDS or set(got) != want or not shapes:
            self.bad.append(got)
            return self.no("bad_request")
        if (got["key_hash"], got["machine"], got["token"]) != (KEY_HASH, MACHINE, TOKEN):
            return self.no("proof_failed", 403)
        who = sha(got["laptop"])
        if action == "ticket":
            port, to = got["port"], got["to"]
            if type(port) is not int or not (port == 0 or 1024 <= port <= 65535) or not isinstance(to, str) \
                    or not re.fullmatch(r"plans|account|credits|buy:[a-z]{1,40}(:[a-z0-9-]{1,32})?", to):
                self.bad.append(got)
                return self.no("bad_request")
            ticket = secrets.token_hex(32)
            self.tickets[sha(ticket)] = {"who": who, "to": to, "port": port, "ends": time.time() + 120}
            return 200, {"ok": True, "url": self.url or f"{self.base}/os#t={ticket}", "linked": who in self.links}
        if action == "finish":
            held = self.codes.pop(sha(str(got["code"])), None)
            if not HEX64.fullmatch(str(got["code"])) or not held or held["who"] != who or held["ends"] < time.time():
                return self.no("wrong_code", 403)
            self.links[who] = held["account"]
            return 200, dict(held["account"], ok=True)
        if action == "status":
            account = self.links.get(who)
            return 200, dict(account, ok=True, linked=True) if account else {"ok": True, "linked": False}
        self.links.pop(who, None)
        return 200, {"ok": True}

    # what the person's browser does on the page /os
    def open(self, url):
        ticket = self.tickets.pop(sha(url.split("#t=")[1]), None)
        if not ticket or ticket["ends"] < time.time():
            return {"state": "refused"}
        if ticket["who"] in self.links:
            return {"state": "signed_in", "to": ticket["to"], **self.links[ticket["who"]]}
        connect = secrets.token_hex(32)
        self.connects[connect] = ticket
        return {"state": "connect", "connect": connect}

    def connect(self, connect, name="Asha", email="a***@example.com"):
        ticket = self.connects.pop(connect)
        code = secrets.token_hex(32)
        self.codes[sha(code)] = {"who": ticket["who"], "ends": time.time() + 120,
                                 "account": {"name": name, "email": email}}
        return f"http://127.0.0.1:{ticket['port']}/done?code={code}"


def visit(url_or_port, request=None, host=None, more=""):
    """What came back from the door, or None when nobody answers there."""
    if isinstance(url_or_port, str):
        parts = urllib.parse.urlsplit(url_or_port)
        port, request = parts.port, f"GET {parts.path}?{parts.query} HTTP/1.1"
    else:
        port = url_or_port
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
            s.sendall(f"{request}\r\nHost: {host or '127.0.0.1:%d' % port}\r\n{more}\r\n".encode("latin-1"))
            s.settimeout(12)
            buf = b""
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    return buf.decode("latin-1") or None
                buf += chunk
    except OSError:
        return None


def wait(pred, timeout=5.0):
    end = time.time() + timeout
    while time.time() < end and not pred():
        time.sleep(0.02)
    return bool(pred())


class Case(base.ServerCase):
    def setUp(self):
        super().setUp()
        self.site = Site()
        self.addCleanup(self.site.stop)
        self.patch(web, "VAR_DIR", Path(self.d("website")))
        self.patch(guard, "DETAIL_LOG_DIR", Path(self.d("detail")))
        acct = dmod._optional("spectranox_account")
        Path(acct.TOKEN_PATH).write_text(TOKEN + "\n", encoding="ascii")
        self.acct = acct
        self.activate(KEY_HASH)
        self.eps = {"remote": self.site.base + "/api/device-remote.php",
                    "plans_url": self.site.base + "/securityos/license",
                    "credits_url": "https://shop.example.com/credits",
                    "buy_page": self.site.base + "/portal/security-os/buy/"}
        self.patch(hub, "endpoints", lambda state=None: dict(self.eps))
        self.uid = ALICE
        self.patch(dmod, "peer_credentials", lambda conn: (4242, self.uid, self.uid))
        self.answers, self.lines = [], []
        self.patch(dmod, "log", lambda level, text: self.lines.append(str(text)))
        self.addCleanup(lambda: self.daemon._website and self.daemon._website[1].close())

    def call(self, op, args=None, timeout=15.0):
        try:
            got = super().call(op, args, timeout)
        except hub.ControlError as exc:
            self.answers.append(exc.code + exc.message)
            raise
        self.answers.append(json.dumps(got))
        return got

    def refused(self, op, args=None):
        with self.assertRaises(hub.ControlError) as cm:
            self.call(op, args)
        plain.assert_plain(cm.exception.message, sentence=True, where=op)
        return cm.exception.code

    def secret(self, uid=ALICE):
        try:
            return json.loads(Path(self.d("website", f"{uid}.json")).read_text())["laptop"]
        except OSError:
            return ""

    def log(self):
        return "".join(p.read_text() for p in Path(self.d("detail")).glob("*")) if os.path.isdir(self.d("detail")) else ""

    def door(self, uid=ALICE):
        return self.daemon._website[1]._doors.get(uid)

    def connect(self, to="plans", **who):
        url = self.call("website.open", {"to": to})["url"]
        return visit(self.site.connect(self.site.open(url)["connect"], **who))


class TheConnection(Case):
    def test_the_first_time_the_person_connects_and_then_it_is_automatic(self):
        self.assertEqual(self.call("website.status"), {"linked": False, "waiting": False, "name": "", "email": ""})
        self.assertEqual((self.site.asked, self.secret()), ([], ""))            # nothing sent, nothing made
        got = self.call("website.open", {"to": "buy:security:new-year"})
        self.assertEqual(sorted(got), ["url"])
        self.assertRegex(got["url"], "^" + re.escape(self.site.base) + r"/os#t=[0-9a-f]{64}$")
        self.assertIs(self.call("website.status")["waiting"], True)
        self.assertEqual(len(self.site.asked), 1)                               # waiting: the website is not asked
        page = self.site.open(got["url"])
        self.assertEqual(page["state"], "connect")
        back = self.site.connect(page["connect"])
        self.assertEqual(self.site.links, {})                                   # not before the laptop said so
        said = visit(back)
        head, _, body = said.partition("\r\n\r\n")
        self.assertEqual((head.split("\r\n")[0], body), ("HTTP/1.1 303 See Other", ""))
        self.assertIn(f"\r\nLocation: {self.site.base}/os\r\n", head)
        self.assertNotIn(back.split("code=")[1], head)
        self.assertEqual(self.call("website.status"),
                         {"linked": True, "waiting": False, "name": "Asha", "email": "a***@example.com"})
        self.assertTrue(wait(lambda: visit(back) is None))                      # the door is closed
        self.assertEqual([a["action"] for a in self.site.asked].count("finish"), 1)
        # the second time: signed in at once, and no door is left open
        url = self.call("website.open", {"to": "credits"})["url"]
        self.assertEqual(self.site.open(url), {"state": "signed_in", "to": "credits", "name": "Asha",
                                               "email": "a***@example.com"})
        port = self.site.asked[-1]["port"]
        self.assertTrue(wait(lambda: visit(port, "GET / HTTP/1.1") is None))
        self.assertIs(self.call("website.status")["waiting"], False)
        self.assertEqual(self.site.bad, [])

    def test_disconnect_ends_it_and_the_next_connection_has_a_new_secret(self):
        self.connect()
        before = self.secret()
        self.site.refuse = (503, "unavailable")
        self.assertEqual(self.refused("website.unlink"), "website_service_problem")
        self.assertEqual(self.secret(), before)                                 # not ended: nothing forgotten
        self.site.refuse = None
        self.assertEqual(self.call("website.unlink"), {"ok": True})
        self.assertEqual((self.site.links, self.secret()), ({}, ""))
        self.assertIs(self.call("website.status")["linked"], False)
        self.assertEqual(self.site.open(self.call("website.open", {"to": "plans"})["url"])["state"], "connect")
        self.assertNotEqual(self.secret(), before)
        port = self.door().port
        self.call("website.unlink")                                             # also shuts a waiting door
        self.assertTrue(wait(lambda: visit(port, "GET / HTTP/1.1") is None))

    def test_another_system_user_does_not_get_the_first_users_connection(self):
        self.connect()
        self.uid = BOB
        self.assertIs(self.call("website.status")["linked"], False)
        page = self.site.open(self.call("website.open", {"to": "account"})["url"])
        self.assertEqual(page["state"], "connect")
        self.assertNotEqual(self.secret(BOB), self.secret(ALICE))
        self.call("website.unlink")
        self.assertEqual(len(self.site.links), 1)                               # Alice stays connected
        for bad in ({"to": "plans", "uid": ALICE}, {"to": "plans", "user": "alice"}):
            self.assertEqual(self.refused("website.open", bad), "bad_args")
        for op in ("website.status", "website.unlink"):
            self.assertEqual(self.refused(op, {"uid": ALICE}), "bad_args")
        self.uid = 33                                                           # a service account: as for every request
        self.assertEqual(self.refused("website.open", {"to": "plans"}), "denied")

    def test_a_code_made_for_another_laptop_connects_nothing(self):
        """Bob's connect page sends the browser to Alice's door."""
        self.call("website.open", {"to": "plans"})
        alice = self.door().port
        self.uid = BOB
        page = self.site.open(self.call("website.open", {"to": "plans"})["url"])
        back = self.site.connect(page["connect"])
        said = visit(re.sub(r":\d+/", f":{alice}/", back))
        self.assertIn("303 See Other", said)
        self.assertEqual(self.site.links, {})

    def test_a_user_number_that_is_used_again_does_not_inherit_the_secret(self):
        with mock.patch.object(web, "_user_name", return_value="alice"):
            self.connect()
            first = self.secret()
        with mock.patch.object(web, "_user_name", return_value="carol"):
            self.assertIs(self.call("website.status")["linked"], False)
            self.call("website.open", {"to": "plans"})
        self.assertNotEqual(self.secret(), first)

    def test_the_secret_is_root_only_and_a_file_others_could_read_is_not_used(self):
        self.call("website.open", {"to": "plans"})
        path = Path(self.d("website", f"{ALICE}.json"))
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode), 0o700)
        first = self.secret()
        self.call("website.open", {"to": "plans"})
        self.assertEqual(self.secret(), first)                                  # the same one, every time
        path.chmod(0o644)
        self.call("website.open", {"to": "plans"})
        self.assertNotEqual(self.secret(), first)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_pressed_twice_the_same_door_serves_both_pages(self):
        one = self.call("website.open", {"to": "plans"})["url"]
        two = self.call("website.open", {"to": "account"})["url"]
        self.assertEqual(self.site.asked[0]["port"], self.site.asked[1]["port"])
        self.site.open(two)
        self.assertIn("303", visit(self.site.connect(self.site.open(one)["connect"])))
        self.assertIs(self.call("website.status")["linked"], True)


class WhatIsRefused(Case):
    def test_every_refusal_is_one_plain_sentence_and_leaves_no_door_open(self):
        for status, code, want in ((400, "bad_request", "website_refused"), (403, "proof_failed", "website_refused"),
                                   (403, "license_inactive", "website_refused"),
                                   (403, "not_activated", "website_refused"),
                                   (403, "device_blocked", "website_refused"), (429, "throttled", "website_refused"),
                                   (404, "Not a code: " + "d" * 64, "website_refused"),
                                   (500, "internal", "website_service_problem")):
            self.site.refuse = (status, code)
            self.assertEqual(self.refused("website.open", {"to": "plans"}), want, code)
            port = self.site.asked[-1]["port"]
            self.assertGreaterEqual(port, 1024)
            self.assertTrue(wait(lambda: visit(port, "GET / HTTP/1.1") is None), code)
        self.assertEqual(self.refused("website.status"), "website_service_problem")
        self.assertIn("proof_failed", self.log())                               # root can read why
        self.assertNotIn("Not a code", self.log())

    def test_an_address_on_another_host_or_page_is_not_handed_out(self):
        ticket, own = "e" * 64, self.site.base
        for bad in ("https://evil.example.com/os#t=" + ticket, own + "/login#t=" + ticket, own + "/os?t=" + ticket,
                    own + "/os?x=1#t=" + ticket, own + "/os", own + "/os#t=" + ticket + "0", own + "/os/#t=" + ticket,
                    own.replace("http://", "http://me@") + "/os#t=" + ticket, "http://127.0.0.1:9/os#t=" + ticket,
                    own.replace("http", "https") + "/os#t=" + ticket, "javascript:alert(1)", 7):
            self.site.url = bad
            self.daemon._user_rates.clear()
            self.assertEqual(self.refused("website.open", {"to": "plans"}), "website_service_problem", bad)
        self.assertNotIn(ticket, self.log())

    def test_answers_that_are_not_the_agreed_one(self):
        for raw in (b"<html>", b"[]", b"{}", b'{"ok":1}', b'{"ok":true}', b"[" * 5000):
            self.site.raw = raw
            self.assertEqual(self.refused("website.open", {"to": "plans"}), "website_service_problem", raw[:20])
        self.site.raw = json.dumps({"ok": True, "linked": True, "name": "A\u202e\n" + "x" * 500,
                                    "email": "whole@example.com"}).encode()
        got = self.call("website.status")
        self.assertEqual((got["email"], len(got["name"]) <= web.NAME_CHARS, "\u202e" in got["name"]), ("", True, False))

    def test_an_answer_that_sends_the_laptop_elsewhere_is_not_followed(self):
        for there in ("/elsewhere", "http://localhost:1/x"):
            self.site.move = there
            self.assertEqual(self.refused("website.open", {"to": "plans"}), "website_refused")
        self.assertEqual(self.site.other, [])

    def test_no_answer_and_no_internet_are_told_in_time(self):
        self.site.delay = 6
        start = time.monotonic()
        self.assertEqual(self.refused("website.open", {"to": "plans"}), "website_offline")
        self.assertLess(time.monotonic() - start, app.SITE_WAIT_MS / 1000.0)
        self.eps["remote"] = "http://127.0.0.1:9/api/device-remote.php"
        self.assertEqual(self.refused("website.open", {"to": "plans"}), "website_offline")

    def test_without_a_license_or_a_website_nothing_is_sent(self):
        Path(self.acct.TOKEN_PATH).unlink()
        self.assertEqual(self.refused("website.open", {"to": "plans"}), "website_no_license")
        self.assertEqual(self.refused("website.status"), "website_no_license")
        Path(self.acct.TOKEN_PATH).write_text(TOKEN, encoding="ascii")
        self.gstate = None
        self.assertEqual(self.refused("website.open", {"to": "plans"}), "website_no_license")
        self.activate(KEY_HASH)
        self.eps.clear()
        self.assertEqual(self.refused("website.open", {"to": "plans"}), "website_not_set_up")
        self.assertEqual((self.site.asked, self.secret()), ([], ""))

    def test_only_the_names_of_pages_are_taken(self):
        for bad in ("", "admin", "https://evil.example.com/", "buy:", "buy:Security", "buy:a:b:c", "plans\n", None, 3,
                    "buy:security:" + "a" * 33):
            self.assertEqual(self.refused("website.open", {"to": bad}), "bad_args", bad)
        self.assertEqual(self.site.asked, [])

    def test_each_user_has_a_limit(self):
        self.site.refuse = (403, "x")
        for _ in range(dmod.USER_RATES["website.open"]):
            self.refused("website.open", {"to": "plans"})
        self.assertEqual(self.refused("website.open", {"to": "plans"}), "rate")
        self.uid = BOB
        self.assertEqual(self.refused("website.open", {"to": "plans"}), "website_refused")

    def test_the_secret_the_proof_and_the_code_are_nowhere_to_be_read(self):
        real, argv = subprocess.Popen.__init__, []

        def popen(self_, args, *a, **kw):
            argv.append(str(args))
            return real(self_, args, *a, **kw)
        with mock.patch.object(subprocess.Popen, "__init__", popen):
            url = self.call("website.open", {"to": "plans"})["url"]
            mine = self.secret()
            back = self.site.connect(self.site.open(url)["connect"])
            self.site.refuse = (403, "wrong_code")                              # its words repeat the request
            visit(back)
            self.refused("website.status")
            self.site.refuse = None
            self.connect()
            self.call("website.status")
            self.site.url = "https://evil.example.com/os#t=" + mine
            self.refused("website.open", {"to": "plans"})
            self.call("website.unlink")
        self.assertIn("wrong_code", self.log())
        places = {"answers": "".join(self.answers), "detail log": self.log(), "journal": "".join(self.lines),
                  "arguments": "".join(argv) + json.dumps(self.runner.argvs())}
        sent = {a["code"] for a in self.site.asked if "code" in a}
        self.assertEqual(len(sent), 2)
        for name, text in places.items():
            for hidden in (mine, TOKEN, *sent):
                self.assertNotIn(hidden, text, name)


class TheDoor(Case):
    def test_it_takes_nothing_but_one_good_visit(self):
        page = self.site.open(self.call("website.open", {"to": "plans"})["url"])
        port, code = self.door().port, "f" * 64
        good = f"GET /done?code={code} HTTP/1.1"
        for request, host, more in (
                ("GET / HTTP/1.1", None, ""), ("GET /done HTTP/1.1", None, ""), ("GET /done?code= HTTP/1.1", None, ""),
                (f"GET /done?code={'F' * 64} HTTP/1.1", None, ""), (f"GET /done?code={code}0 HTTP/1.1", None, ""),
                (f"GET /done?code={code}&x=1 HTTP/1.1", None, ""), (f"GET /done/?code={code} HTTP/1.1", None, ""),
                (f"GET //done?code={code} HTTP/1.1", None, ""), (f"POST /done?code={code} HTTP/1.1", None, ""),
                (f"HEAD /done?code={code} HTTP/1.1", None, ""), (f"OPTIONS /done?code={code} HTTP/1.1", None, ""),
                (f"GET http://127.0.0.1:{port}/done?code={code} HTTP/1.1", None, ""),
                (good, "evil.example.com", ""), (good, f"localhost:{port}", ""), (good, "127.0.0.1", ""),
                (good, None, f"Host: 127.0.0.1:{port}\r\n"), (good, None, "Sec-Fetch-Dest: image\r\n"),
                (good, None, "Sec-Fetch-Dest: iframe\r\n"), (good, None, "broken line\r\n"),
                (good, None, "X: " + "a" * 70000 + "\r\n")):
            said = visit(port, request, host, more)
            self.assertTrue(said is None or said.startswith("HTTP/1.1 404 "), (request, host, more[:40], said))
            self.assertNotIn("Location", said or "")
        self.assertEqual([a["action"] for a in self.site.asked], ["ticket"])    # none of them was passed on
        back = self.site.connect(page["connect"])
        self.assertIn("303", visit(port, "GET " + back.split(str(port))[1] + " HTTP/1.1", more="Sec-Fetch-Dest: document\r\n"))
        self.assertIs(self.call("website.status")["linked"], True)

    def test_it_listens_on_this_computer_only(self):
        self.call("website.open", {"to": "plans"})
        self.assertEqual(self.door().sock.getsockname()[0], "127.0.0.1")

    def test_silent_visitors_do_not_keep_the_browser_out(self):
        page = self.site.open(self.call("website.open", {"to": "plans"})["url"])
        idle = [socket.create_connection(("127.0.0.1", self.door().port)) for _ in range(4)]
        try:
            self.assertIn("303", visit(self.site.connect(page["connect"])))
        finally:
            for s in idle:
                s.close()

    def test_two_good_visits_at_once_count_once(self):
        back = self.site.connect(self.site.open(self.call("website.open", {"to": "plans"})["url"])["connect"])
        self.site.delay = 0.3
        got = []
        threads = [threading.Thread(target=lambda: got.append(visit(back) or "")) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(sum("303" in g for g in got), 1)
        self.assertEqual([a["action"] for a in self.site.asked].count("finish"), 1)

    def test_it_closes_by_itself(self):
        self.assertEqual(web.DOOR_LIFE, 600.0)
        door = web.Door(lambda code: None, "", life=0.3)
        self.assertTrue(wait(lambda: visit(door.port, "GET / HTTP/1.1") is None))
        self.assertFalse(door.open())

    def test_while_the_website_is_told_the_status_says_waiting(self):
        back = self.site.connect(self.site.open(self.call("website.open", {"to": "plans"})["url"])["connect"])
        self.site.delay = 1.0
        t = threading.Thread(target=visit, args=(back,))
        t.start()
        self.assertTrue(wait(lambda: len(self.site.asked) == 2))
        self.assertIs(self.call("website.status")["waiting"], True)
        t.join()
        self.site.delay = 0
        self.assertIs(self.call("website.status")["linked"], True)


class TheAddress(unittest.TestCase):
    def test_it_comes_from_the_configuration_that_is_there(self):
        for eps, want in (({"remote": "https://spectranox.in/api/device-remote.php"}, "https://spectranox.in"),
                          ({"remote": "https://SPECTRANOX.in:443/shop/api/device-remote.php"}, "https://spectranox.in/shop"),
                          ({"remote": "http://localhost:8080/spectranox/api/device-remote.php"},
                           "http://localhost:8080/spectranox"),
                          ({"plans_api": hub.PLANS_ENDPOINTS["plans_api"]}, "https://spectranox.in"),
                          ({"remote": "http://spectranox.in/api/x.php"}, ""), ({"remote": "http://10.0.2.2/api/x.php"}, ""),
                          ({"remote": "https://a@spectranox.in/api/x.php"}, ""), ({"remote": 5}, ""), ({}, "")):
            self.assertEqual(web.site_base(eps), want, eps)


# --------------------------------------------------------------------------- #
# Settings
# --------------------------------------------------------------------------- #

TICKET = "https://spectranox.in/os#t=" + "9" * 64


class TheButton(unittest.TestCase):
    def setUp(self):
        self.glib = mock.Mock()
        p = mock.patch.object(app, "GLib", self.glib)
        p.start()
        self.addCleanup(p.stop)
        self.backend = plans_tests.Plans("student")
        self.w = plans_tests.Window(self.backend)
        self.w.held = []
        self.said = []

    def press(self, answer=None, to="plans"):
        self.asked = []

        def call(op, args=None, timeout=0):
            self.asked.append((op, args, timeout))
            if isinstance(answer, Exception):
                raise answer
            return answer
        self.backend.call = call
        self.button = mock.Mock()
        self.button.get_label.return_value = "Upgrade"
        self.button.get_size_request.return_value = (-1, -1)
        self.button.get_allocated_width.return_value = 90
        self.w._open_site(to, plans_tests.SITE, lambda ok, why: self.said.append((ok, why)), self.button)

    def answer(self):
        fn, done = self.w.held.pop(0)
        try:
            res = (True, fn())
        except Exception as exc:                                                   # noqa: BLE001
            res = (False, exc)
        self.w._finish_bg(done, res)

    def times_up(self):
        delay, fn, *args = self.glib.timeout_add.call_args.args
        self.assertEqual(delay, 4000)
        self.assertIs(fn(*args), False)

    def test_signed_in_and_only_once(self):
        self.press({"url": TICKET})
        self.assertEqual(self.w.opened, [])                      # it waits, off the window's own thread
        self.button.set_label.assert_called_with(app.SITE_OPENING)
        self.button.set_sensitive.assert_called_with(False)
        self.w._open_site("plans", plans_tests.SITE, self.fail)  # a second press meanwhile does nothing
        self.answer()
        self.times_up()
        self.assertEqual((self.w.opened, self.asked), ([TICKET], [("website.open", {"to": "plans"}, 4.0)]))
        self.button.set_label.assert_called_with("Upgrade")
        self.button.set_sensitive.assert_called_with(True)
        self.assertEqual(self.said, [(True, None)])

    def test_after_four_seconds_the_ordinary_page_opens_and_a_late_answer_is_not_used(self):
        self.press({"url": TICKET})
        self.times_up()
        self.assertEqual(self.w.opened, [plans_tests.SITE])
        self.answer()
        self.assertEqual((self.w.opened, len(self.said)), ([plans_tests.SITE], 1))

    def test_any_failure_opens_the_ordinary_page_once(self):
        for bad in (app.BackendError("website_refused"), app.BackendError("unavailable"), OSError(5, "x"), None, {},
                    {"url": "https://spectranox.in/securityos"}, {"url": "http://evil.example.com/os#t=" + "9" * 64},
                    {"url": "file:///os#t=" + "9" * 64}):
            self.w.opened.clear()
            self.press(bad)
            self.answer()
            self.times_up()
            self.assertEqual(self.w.opened, [plans_tests.SITE], bad)

    def test_which_page_a_button_means(self):
        eps = self.w.snap["endpoints"]
        buy = plans_tests.BUY
        for url, want in ((plans_tests.SITE, "plans"), (buy + "security", "buy:security"),
                          (buy + "security?offer=new-year-26", "buy:security:new-year-26"), (buy, ""),
                          (buy + "security?offer=A", ""), (buy + "sec1", ""), (buy + "a/b", ""),
                          ("https://spectranox.in/securityos/support", ""), ("https://evil.example.com/security", "")):
            self.assertEqual(app.site_target(url, eps), want, url)
        self.press({"url": TICKET}, to="")                       # a page the website has no name for: as before
        self.assertEqual((self.w.opened, self.asked), ([plans_tests.SITE], []))

    def test_against_the_real_service(self):
        """Settings, the socket, the service, the website: a plan button, first signed in, then with
        a website that hands out another host's address."""
        case = TheConnection("test_the_first_time_the_person_connects_and_then_it_is_automatic")
        case.setUp()
        try:
            self.press()
            self.backend.call = app.LiveBackend({"spectranox_control": hub, "spectranox_guard": None}).call
            self.answer()
            self.assertTrue(self.w.opened[0].startswith(case.site.base + "/os#t="))
            case.site.url = "https://evil.example.com/os#t=" + "9" * 64
            self.press()
            self.backend.call = app.LiveBackend({"spectranox_control": hub, "spectranox_guard": None}).call
            self.answer()
            self.assertEqual(self.w.opened[1:], [plans_tests.SITE])
        finally:
            case.doCleanups()


class TheCard(unittest.TestCase):
    def test_every_state_in_plain_words(self):
        states = [None, {"linked": False}, {"linked": False, "waiting": True}, {"linked": True}]
        states += [{"code": c} for c in list(app.ERROR_SENTENCES) + ["error", "internal"]]
        for st in states:
            for busy in ("", "connect", "disconnect"):
                v = app.website_view(st, busy)
                plain.assert_plain(v["sub"], sentence="@" not in v["sub"], where=str(st))
                plain.assert_plain(v["text"], where=str(st))
                self.assertTrue(v["buttons"])
                self.assertFalse(busy and any(on for _k, _t, on in v["buttons"]))

    def test_who_is_connected(self):
        v = app.website_view({"linked": True, "name": "Asha Rao", "email": "a***@example.com"})
        self.assertEqual((v["text"], v["sub"], [b[1] for b in v["buttons"]]),
                         ("Asha Rao", "a***@example.com", ["Open account", "Disconnect"]))
        v = app.website_view({"linked": True, "name": "x" * 90 + "\u202e", "email": "whole@example.com"})
        self.assertEqual((len(v["text"]), v["sub"]), (32, "This laptop is connected to your website account."))


DRIVER = plans_tests.DRIVER.replace("GLib.timeout_add(2600, probe)", r'''
import time as _time
def _open(self, args):
    _time.sleep(float(os.environ["SITE_DELAY"]))
    return {"url": "https://spectranox.in/os#t=" + "9" * 64}
if os.environ.get("SITE_DELAY"):
    app.DemoBackend._op_website_open = _open
def during():
    seen = []
    def look(w):
        if isinstance(w, Gtk.Button) and w.get_label() == app.SITE_OPENING:
            seen.append(w.get_sensitive())
        if isinstance(w, Gtk.Container):
            for c in w.get_children():
                look(c)
    look(held["w"].win)
    print("DURING " + json.dumps(seen), flush=True)
    return False
GLib.timeout_add(3200, during)
GLib.timeout_add(2600, probe)''').replace('"--quit-after", "4"', '"--quit-after", os.environ.get("SITE_QUIT", "4")')


@unittest.skipUnless(plans_tests._display_tools(), "no virtual display or no GTK here")
class TheRealWindow(unittest.TestCase):
    def run_app(self, *args, **kw):
        env = kw.pop("env", {})
        helper = plans_tests.TheRealWindow("run_app")
        helper.DISPLAY = ":152"
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, env):
            helper.driver = os.path.join(tmp, "driver.py")
            Path(helper.driver).write_text(DRIVER, encoding="utf-8")
            real, out = subprocess.run, []

            def run(*a, **k):
                out.append(real(*a, **k))
                return out[-1]
            with mock.patch.object(plans_tests.subprocess, "run", run):
                seen, opened = helper.run_app(*args, **kw)
        during = [json.loads(x[7:]) for x in out[-1].stdout.splitlines() if x.startswith("DURING ")]
        return seen, opened, during[0] if during else None

    def test_the_license_page_shows_the_account_without_scrolling(self):
        for scenario, state, texts, buttons in (
                ("student", "", ["Not connected"], ["Connect"]),
                ("security", "connected", ["Asha Rao", "a***@example.com"], ["Open account", "Disconnect"]),
                ("security", "", ["Not connected"], ["Connect"]),
                ("security", "waiting", ["Finish in the browser"], ["Open again"]),
                ("suspended", "offline", ["Not known right now"], ["Check again"]),
                ("unlicensed", "", [app.ERROR_SENTENCES["website_no_license"]], ["Connect"]),
                ("nodaemon", "", ["Not known right now"], ["Check again"])):
            seen, _opened, _d = self.run_app(scenario, page="license", screen="1366x768", size="",
                                             env={app.WEBSITE_STATE_ENV: state})
            for text in ["Website account", "Spectranox Cloud", *texts]:
                self.assertIn(text, seen["labels"], (scenario, state))
            names = [b["text"] for b in seen["buttons"]]
            for name in buttons:
                self.assertIn(name, names, (scenario, state))
            self.assertTrue(all(b["seen"] for b in seen["buttons"]), (scenario, state, seen["buttons"], seen["window"]))
            self.assertEqual((seen["cut"], seen["broken"]), ([], []), (scenario, state))

    def test_a_plan_button_shows_it_is_working_and_opens_one_page(self):
        seen, opened, during = self.run_app("student", "Upgrade", env={"SITE_DELAY": "1.2", "SITE_QUIT": "8"})
        self.assertEqual((opened, during), ([TICKET], [False]))
        seen, opened, during = self.run_app("student", "Upgrade", env={"SITE_DELAY": "5", "SITE_QUIT": "10"})
        self.assertEqual((opened, during), ([plans_tests.BUY + "security"], [False]))

    def test_buy_credits_opens_one_page(self):
        _seen, opened, _d = self.run_app("security", "Buy credits", page="credits", env={"SITE_DELAY": "0.1"})
        self.assertEqual(opened, [TICKET])

    def test_connect_opens_the_page_or_says_why_not(self):
        _seen, opened, _d = self.run_app("security", "Connect", page="license", env={"SITE_DELAY": "0.1"})
        self.assertEqual(opened, [TICKET])
        _seen, opened, _d = self.run_app("security", "Connect", page="license")
        self.assertEqual(opened, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
