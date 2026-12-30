#!/usr/bin/env python3
"""Tests for spectranox_plans (the plans of the OS, read from the website).

The website is a stand-in started here on 127.0.0.1 (live-build/scripts/mock-plans-server.py).
Nothing asks spectranox.in or the license database, and nothing reads /etc/spectranox or
/var/lib/spectranox: the modules are pointed at a temporary folder before they are loaded.
"""
from __future__ import annotations

import atexit
import datetime
import importlib.util
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

_SANDBOX = tempfile.mkdtemp(prefix="spx-plans-env-")
atexit.register(shutil.rmtree, _SANDBOX, True)
for _name, _sub in (("SPECTRANOX_GUARD_ETC", "getc"), ("SPECTRANOX_GUARD_VAR", "gvar"),
                    ("SPECTRANOX_GUARD_RUN", "grun"), ("SPECTRANOX_CONTROL_ETC", "etc"),
                    ("SPECTRANOX_CONTROL_LIB", "lib"), ("SPECTRANOX_CONTROL_VAR", "var"),
                    ("SPECTRANOX_CONTROL_RUN", "run")):
    os.environ.setdefault(_name, os.path.join(_SANDBOX, _sub))
os.environ.setdefault("SPECTRANOX_GUARD_CONFIG", os.path.join(_SANDBOX, "no-guard-config.json"))
os.environ.pop("SPECTRANOX_CONTROL_CONFIG", None)
os.environ.pop("SPECTRANOX_PLANS_API", None)


def _load(name: str, path: str = ""):
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path or os.path.join(HERE, name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


guard = _load("spectranox_guard")
control = _load("spectranox_control")
plans = _load("spectranox_plans")
standin = _load("mock_plans_server", os.path.join(HERE, "..", "live-build", "scripts", "mock-plans-server.py"))

from plain_text_checks import DetailLog, assert_answer_plain, assert_plain, exception_text_uses  # noqa: E402

RUPEE = "\u20b9"
ENDPOINTS = {"plans_url": "https://spectranox.in/securityos/license",
             "plans_api": "https://spectranox.in/api/security-os.php?editions=1",
             "buy_page": "https://spectranox.in/portal/security-os/buy/"}


def edition(pid="security", label="Security Edition", rank=2, **over) -> dict:
    row = {"id": pid, "label": label, "rank": rank, "max_devices": 2, "max_tier": "32b", "free": False,
           "price_paise": 749900, "for_sale": True, "months": 12, "extras": [], "plan": {},
           "lines": [{"kind": "computers", "text": "2 computers"}]}
    row.update(over)
    return row


def answer_with(*editions) -> dict:
    return {"success": True, "enabled": True, "editions": list(editions)}


class ServerCase(unittest.TestCase):
    """One stand-in for the class; each test starts from the built-in plans and an empty record."""

    @classmethod
    def setUpClass(cls):
        cls.server = standin.PlansServer().start()
        cls.addClassCleanup(cls.server.stop)

    def setUp(self):
        s = self.server
        s.answer, s.delay, s.file, s.redirect_to, s.drip = "ok", 30.0, "", "", 0.2
        s.set_plans(None)
        s.set_raw(None)
        s.received.clear()
        self.log = DetailLog(self, guard)
        self.ep = dict(ENDPOINTS, plans_api=self.server.url)

    def fetch(self, **kw):
        kw.setdefault("timeout", 5.0)
        return plans.fetch(self.ep, **kw)

    def failed(self, res, code):
        """The checks every failed answer must pass."""
        self.assertEqual(res["code"], code)
        self.assertIs(res["ok"], False)
        self.assertEqual(res["reason"], plans.REASONS[code])
        self.assertEqual(res["plans"], [])
        assert_answer_plain(res)
        shown = json.dumps(res)
        for inner in (str(self.server.port), "127.0.0.1", "security-os", "http", "Error", "Errno"):
            self.assertNotIn(inner, shown)
        self.assertIn(f"plans {code}", self.log.text())          # the detail is in the root-only log


# --------------------------------------------------------------------------- #
# fetch
# --------------------------------------------------------------------------- #

class FetchGood(ServerCase):
    def test_the_three_plans_come_back_as_the_website_words_them(self):
        before = int(time.time())
        res = self.fetch()
        self.assertEqual((res["ok"], res["code"], res["reason"]), (True, "ok", ""))
        self.assertTrue(before <= res["fetched"] <= int(time.time()) + 1)
        self.assertEqual(sorted(res), ["banners", "code", "fetched", "notices", "ok", "plans", "reason"])
        self.assertEqual((res["banners"], res["notices"]), ([], []))       # an answer without them: none
        free, sec, ult = res["plans"]
        self.assertEqual(sorted(free), ["for_sale", "free", "id", "label", "lines", "offer", "per_text", "price_text",
                                        "rank"])
        self.assertEqual([p["offer"] for p in res["plans"]], [None, None, None])
        self.assertEqual([(p["id"], p["label"], p["rank"]) for p in res["plans"]],
                         [("student", "Free Edition", 1), ("security", "Security Edition", 2),
                          ("enterprise", "Ultimate Security Edition", 3)])
        self.assertEqual([(p["price_text"], p["per_text"], p["free"], p["for_sale"]) for p in res["plans"]],
                         [("Free", "", True, False), (RUPEE + "7,499", "a year", False, True),
                          (RUPEE + "16,499", "a year", False, True)])
        self.assertEqual(free["lines"], [
            {"kind": "computers", "text": "1 computer"}, {"kind": "model", "text": "On-device AI up to 8B"},
            {"kind": "offline", "text": "Works on your computer only, no online AI"},
            {"kind": "scan", "text": "Scan our practice targets"}])
        self.assertEqual([ln["text"] for ln in sec["lines"]], [
            "2 computers", "On-device AI up to 32B", "Online AI, 1M tokens a month",
            "Scan your own websites, up to 10 a month"])
        self.assertEqual([ln["text"] for ln in ult["lines"]], [
            "5 computers", "On-device AI up to 92B", "Online AI, 10M tokens a month",
            "Scan unlimited websites you may test"])
        self.assertEqual(self.log.text(), "")

    def test_a_price_changed_on_the_server_is_seen_at_the_next_fetch(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        file = folder / "plans.json"
        data = standin.default_answer()
        file.write_text(json.dumps(data), encoding="utf-8")
        self.server.file = str(file)
        first = self.fetch()
        self.assertEqual(first["plans"][1]["price_text"], RUPEE + "7,499")
        data["editions"][1]["price_paise"] = 899900
        data["editions"][1]["months"] = 6
        data["editions"][2]["label"] = "Ultimate Edition"
        data["editions"][1]["lines"].append({"kind": "more", "text": "Priority help by e-mail"})
        file.write_text(json.dumps(data), encoding="utf-8")
        second = self.fetch()
        self.assertEqual((second["plans"][1]["price_text"], second["plans"][1]["per_text"]),
                         (RUPEE + "8,999", "for 6 months"))
        self.assertEqual(second["plans"][2]["label"], "Ultimate Edition")
        self.assertEqual(second["plans"][1]["lines"][-1], {"kind": "more", "text": "Priority help by e-mail"})
        self.assertEqual(plans.REFRESH_SECONDS, 60)

    def test_the_request_says_only_the_anonymous_id_of_the_computer_and_nothing_of_the_license(self):
        device = guard.machine_id()
        self.assertRegex(device, r"^[0-9a-f]{24}$")
        with mock.patch.dict(os.environ, {"SPECTRANOX_LICENSE_KEY": "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE"}):
            self.assertTrue(self.fetch()["ok"])
        self.assertEqual(len(self.server.received), 1)
        got = self.server.received[0]
        self.assertEqual(got["method"], "GET")
        # the id the license check sends, as the field "device", and no other field
        self.assertEqual(got["path"], "/api/security-os.php?editions=1&device=" + device)
        got = dict(got, path=got["path"].replace(device, ""))
        self.assertEqual(got["body"], "")
        self.assertEqual(set(got["headers"]) - {"accept-encoding", "connection"},
                         {"host", "user-agent", "accept", "cache-control"})
        self.assertEqual(got["headers"]["user-agent"], "Spectranox")
        self.assertEqual(got["headers"]["accept"], "application/json")
        self.assertEqual(got["headers"]["cache-control"], "no-cache")
        self.assertEqual(got["headers"].get("accept-encoding", "identity"), "identity")
        sent = json.dumps(got)
        for secret in ("AAAAA", device, socket.gethostname(), "cookie", "authorization"):
            self.assertNotIn(secret, sent)

    def test_the_id_of_the_computer_can_be_left_away_and_is_never_another_text(self):
        self.assertTrue(self.fetch(device="")["ok"])
        self.assertEqual(self.server.received[-1]["path"], "/api/security-os.php?editions=1")
        for odd in ("ABCDEF0123456789ABCDEF01", "0123", "x" * 24, "0123456789abcdef01234567&key=1", 7, b"ab"):
            self.assertTrue(self.fetch(device=odd)["ok"])
            self.assertEqual(self.server.received[-1]["path"], "/api/security-os.php?editions=1", odd)
        self.assertTrue(self.fetch(device="0123456789abcdef01234567")["ok"])
        self.assertEqual(self.server.received[-1]["path"],
                         "/api/security-os.php?editions=1&device=0123456789abcdef01234567")
        with mock.patch.object(guard, "machine_id", side_effect=OSError("/sys/class/dmi/id/product_uuid")):
            self.assertTrue(self.fetch()["ok"])                # an id that cannot be read: asked without it
        self.assertEqual(self.server.received[-1]["path"], "/api/security-os.php?editions=1")
        self.assertEqual(plans.ask_address("https://spectranox.in/api/x", "0123456789abcdef01234567"),
                         "https://spectranox.in/api/x?device=0123456789abcdef01234567")

    def test_the_id_of_the_computer_is_not_written_to_the_detail_log(self):
        self.server.answer = "error"
        device = guard.machine_id()
        self.assertFalse(self.fetch()["ok"])
        self.assertIn(device, self.server.received[-1]["path"])
        self.assertTrue(self.log.text())
        self.assertNotIn(device, self.log.text())

    def test_an_answer_just_under_the_limit_is_read(self):
        data = standin.default_answer()
        size = len(json.dumps(data).encode())
        data["padding"] = "x" * (plans.MAX_BYTES - size - 20)
        self.server.set_raw(json.dumps(data).encode())
        self.assertLessEqual(len(self.server.raw()), plans.MAX_BYTES)
        self.assertGreater(len(self.server.raw()), plans.MAX_BYTES - 64)
        self.assertEqual(len(self.fetch()["plans"]), 3)

    def test_a_redirect_that_stays_on_the_same_address_is_followed(self):
        self.server.answer = "redirect"
        self.server.redirect_to = self.server.url + "&moved=1"
        res = self.fetch()
        self.assertTrue(res["ok"], self.log.text())
        self.assertEqual([r["path"] for r in self.server.received],
                         ["/api/security-os.php?editions=1&device=" + guard.machine_id(),
                          "/api/security-os.php?editions=1&moved=1"])

    def test_fetch_without_addresses_asks_the_address_of_the_os_and_the_test_variable_moves_it(self):
        with mock.patch.dict(os.environ, {"SPECTRANOX_PLANS_API": self.server.url}):
            res = plans.fetch(timeout=5.0)
        self.assertTrue(res["ok"], self.log.text())
        self.assertEqual(len(self.server.received), 1)

    def test_without_the_test_variable_the_real_address_is_asked_and_never_another_host(self):
        asked = []

        class Recorder:
            def open(self, req, timeout=None):
                asked.append(req.full_url)
                raise urllib.error.URLError("no network in a test")

        for own in ("", "https://plans.example.com/api", "http://192.168.1.7:8791/x"):
            with mock.patch.dict(os.environ, {"SPECTRANOX_PLANS_API": own}):
                res = plans.fetch(opener=Recorder())
            self.assertEqual(res["code"], "offline")
        self.assertEqual(asked, ["https://spectranox.in/api/security-os.php?editions=1&device="
                                 + guard.machine_id()] * 3)


class FetchFaults(ServerCase):
    def test_the_address_that_is_not_uploaded_yet_gives_a_plain_sentence(self):
        """spectranox.in answers 404 with a web page until the website is uploaded: "not_available"."""
        self.server.answer = "not-found"
        res = self.fetch()
        self.failed(res, "not_available")
        self.assertEqual(res["reason"],
                         "The plans cannot be shown here yet. You can see them on the Spectranox website.")
        self.assertIn("HTTP 404", self.log.text())
        self.assertIn("text/html", self.log.text())
        self.assertNotIn("404", json.dumps(res))
        self.assertNotIn("doctype", json.dumps(res).lower())

    def test_an_error_of_the_server_is_a_server_problem(self):
        self.server.answer = "error"
        res = self.fetch()
        self.failed(res, "server_problem")
        self.assertEqual(res["reason"], "The plans could not be loaded right now. Nothing is wrong with your "
                                        "computer. Try again later, or see the plans on the Spectranox website.")
        self.assertIn("HTTP 500", self.log.text())
        self.assertNotIn("Editions cannot be loaded", json.dumps(res))      # the server's own words

    def test_a_web_page_or_json_of_another_shape_is_a_server_problem(self):
        cases = {"a web page": standin.WEB_PAGE.encode(), "a list": b'["success", true]', "a text": b'"plans"',
                 "nothing": b"", "null": b"null", "not UTF-8": b'{"success": true, "editions": "\xff\xfe"}',
                 "cut off": b'{"success": true, "editions": [', "very deep": b"[" * 100000,
                 "success false": json.dumps({"success": False, "editions": [edition()]}).encode(),
                 "success as a word": json.dumps({"success": "true", "editions": [edition()]}).encode(),
                 "no success": json.dumps({"enabled": True, "editions": [edition()]}).encode(),
                 "no editions": b'{"success": true, "enabled": true}',
                 "editions as an object": json.dumps({"success": True, "editions": {"0": edition()}}).encode(),
                 "plans that cannot be shown": json.dumps(answer_with(5, "x", {"id": "security"}, None)).encode()}
        for name, raw in cases.items():
            with self.subTest(name):
                self.log.clear()
                self.server.set_raw(raw)
                self.failed(self.fetch(), "server_problem")

    def test_plans_that_are_switched_off_or_an_empty_list_are_not_available(self):
        for kind in ("off", "empty"):
            with self.subTest(kind):
                self.log.clear()
                self.server.answer = kind
                self.failed(self.fetch(), "not_available")
        self.log.clear()
        self.server.answer = "ok"
        self.server.set_plans({"success": True, "enabled": False, "editions": [edition()]})
        self.failed(self.fetch(), "not_available")

    def test_no_connection_is_offline(self):
        with socket.socket() as sock:                 # a port nothing listens on
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        self.ep["plans_api"] = f"http://127.0.0.1:{port}/api/security-os.php?editions=1"
        res = self.fetch()
        self.assertEqual(res["code"], "offline")
        self.assertEqual(res["reason"], "The plans could not be loaded. Check the internet connection and try again.")
        assert_answer_plain(res)
        self.assertNotIn(str(port), json.dumps(res))
        self.assertNotIn("refused", json.dumps(res).lower())
        self.assertIn("plans offline no_answer", self.log.text())
        self.assertIn("Connection refused", self.log.text())

    def test_an_answer_that_does_not_come_in_time_is_offline_and_fetch_does_not_hang(self):
        self.server.answer, self.server.delay = "slow", 6.0
        start = time.monotonic()
        res = self.fetch(timeout=0.4)
        took = time.monotonic() - start
        self.server.answer = "ok"
        self.assertEqual(res["code"], "offline")
        assert_answer_plain(res)
        self.assertLess(took, 3.0)

    def test_a_redirect_to_another_host_is_refused_and_that_host_is_never_asked(self):
        other = standin.PlansServer().start()
        self.addCleanup(other.stop)
        self.server.answer = "redirect"
        for target in (other.url,                                                   # another port
                       other.url.replace("127.0.0.1", "localhost"),                 # another name
                       "https://plans.example.com/api/security-os.php?editions=1",  # another site
                       "ftp://127.0.0.1/x", "//localhost/x"):
            with self.subTest(target):
                self.log.clear()
                self.server.redirect_to = target
                self.failed(self.fetch(), "server_problem")
                self.assertIn("redirect", self.log.text())
        self.assertEqual(other.received, [])

    def test_a_redirect_without_an_end_is_a_server_problem(self):
        self.server.answer = "redirect"
        self.server.redirect_to = self.server.url
        self.failed(self.fetch(), "server_problem")
        self.assertLessEqual(len(self.server.received), 12)

    def test_an_answer_from_another_address_than_the_one_asked_is_refused(self):
        class Reply:
            status = 200
            headers = {"Content-Type": "application/json"}

            def __init__(self):
                self.data = json.dumps(standin.default_answer()).encode()

            def geturl(self):
                return "https://plans.example.com/api/security-os.php?editions=1"

            def read(self, n=-1):
                out, self.data = self.data[:n], self.data[n:]
                return out

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        class Opener:
            def open(self, req, timeout=None):
                return Reply()

        res = plans.fetch(ENDPOINTS, opener=Opener())
        self.assertEqual(res["code"], "server_problem")
        self.assertEqual(res["plans"], [])

    def test_an_answer_that_is_too_large_is_not_read_to_its_end(self):
        self.server.answer = "huge"
        self.failed(self.fetch(), "server_problem")
        self.assertIn("too_large", self.log.text())
        self.server.answer = "ok"
        data = standin.default_answer()
        data["padding"] = "x" * plans.MAX_BYTES
        self.server.set_plans(data)
        self.log.clear()
        self.failed(self.fetch(), "server_problem")

    def test_an_address_that_may_not_be_asked_is_never_asked(self):
        asked = []

        class Recorder:
            def open(self, req, timeout=None):
                asked.append(req.full_url)
                raise urllib.error.URLError("no network in a test")

        for bad in ("http://spectranox.in/api/security-os.php?editions=1", "http://192.168.1.7/x",
                    "http://127.0.0.1.example.com/x", "ftp://127.0.0.1/x", "file:///etc/passwd",
                    "https://user:pw@spectranox.in/x", "http://user@127.0.0.1/x", "https://spectranox.in/a b",
                    "https://spectranox.in/\u202ex", "//spectranox.in/x", "spectranox.in/x", "", None, 5,
                    ["https://spectranox.in/x"], "https://spectranox.in/" + "a" * 500):
            with self.subTest(bad=bad):
                self.log.clear()
                res = plans.fetch({"plans_api": bad}, opener=Recorder())
                self.assertEqual(res["code"], "not_available")
                assert_answer_plain(res)
                self.assertIn("plans not_available", self.log.text())
        self.assertEqual(asked, [])
        self.assertEqual(plans.fetch({}, opener=Recorder())["code"], "not_available")
        self.assertEqual(asked, [])

    def test_plain_http_is_only_for_the_test_hosts(self):
        for url, ok in (("http://127.0.0.1:1/x", True), ("http://localhost:1/x", True), ("http://10.0.2.2:1/x", True),
                        ("https://spectranox.in/x", True), ("http://10.0.2.3:1/x", False),
                        ("http://127.0.0.2:1/x", False), ("http://spectranox.in/x", False)):
            self.assertEqual(plans._origin(url) is not None, ok, url)

    def test_fetch_never_raises_and_never_shows_the_fault(self):
        class Broken:
            def open(self, req, timeout=None):
                raise RuntimeError("/usr/local/lib/spectranox/secret.py line 7")

        res = plans.fetch(ENDPOINTS, opener=Broken())
        self.assertEqual(res["code"], "server_problem")
        assert_answer_plain(res)
        self.assertNotIn("secret", json.dumps(res))
        self.assertIn("RuntimeError", self.log.text())
        with mock.patch.object(plans, "_endpoints", side_effect=KeyError("boom")):
            self.assertEqual(plans.fetch()["code"], "server_problem")
        self.assertEqual(plans.fetch(ENDPOINTS, timeout="soon", opener=Broken())["code"], "server_problem")


def workers() -> list:
    return [t for t in threading.enumerate() if t.name == "spectranox-plans"]


def wait_until(test, limit=3.0) -> bool:
    end = time.monotonic() + limit
    while time.monotonic() < end:
        if test():
            return True
        time.sleep(0.02)
    return bool(test())


class Deadline(ServerCase):
    """fetch() is back after at most 2 x timeout, whatever the server does, and leaves nothing behind."""

    SLOW = ("slow", "slow-headers", "slow-body")

    def setUp(self):
        super().setUp()
        self.assertTrue(wait_until(lambda: plans.waiting() == 0 and not workers()))

    def test_a_server_that_sends_too_slowly_cannot_hold_fetch(self):
        for kind in self.SLOW:
            for timeout in (0.3, 1.0):
                with self.subTest(kind=kind, timeout=timeout):
                    self.log.clear()
                    self.server.answer, self.server.drip = kind, timeout / 3    # a byte always comes in time
                    start = time.monotonic()
                    res = self.fetch(timeout=timeout)
                    took = time.monotonic() - start
                    self.assertLessEqual(took, 2 * timeout, kind)
                    self.failed(res, "offline")
                    self.assertIn("plans offline no_answer", self.log.text())
                    # the worker ends by itself: no thread and no request is left waiting
                    self.assertTrue(wait_until(lambda: plans.waiting() == 0 and not workers()), kind)

    def test_slow_headers_and_a_trickling_body_were_really_being_sent(self):
        """Without the deadline these two answers arrive whole: every byte comes within the
        time one read may take, so only the overall limit can end them."""
        self.server.set_raw(json.dumps(answer_with(edition())).encode())
        size = len(self.server.raw())
        for kind in ("slow-headers", "slow-body"):
            with self.subTest(kind):
                self.server.answer, self.server.drip = kind, 0.0005
                res = self.fetch(timeout=30.0)
                self.assertTrue(res["ok"], self.log.text())
                self.assertEqual([p["id"] for p in res["plans"]], ["security"])
        # and at the speed of the test above they would take far longer than 2 x timeout
        self.assertGreater(size * 0.1, 20.0)

    def test_twenty_slow_answers_leave_no_threads_and_no_open_connections(self):
        """A screen asks every 60 seconds: a slow website must not cost a thread or a connection each time."""
        script = os.path.join(HERE, "..", "live-build", "scripts", "mock-plans-server.py")
        urls = []
        for kind in self.SLOW:                               # stand-ins of their own, so that only the
            proc = subprocess.Popen([sys.executable, script, "0", "--answer", kind, "--drip", "0.1",   # asking side is counted
                                     "--delay", "60"], stdout=subprocess.PIPE, text=True)
            self.addCleanup(proc.wait, 10)
            self.addCleanup(proc.stdout.close)
            self.addCleanup(proc.kill)
            line = proc.stdout.readline()
            self.assertIn("http://127.0.0.1:", line)
            urls.append(line.split()[2])
        fd_dir = "/proc/self/fd"
        count_fds = (lambda: len(os.listdir(fd_dir))) if os.path.isdir(fd_dir) else (lambda: 0)
        timeout = 0.3
        threads_before, fds_before = threading.active_count(), count_fds()
        most_waiting = 0
        for n in range(20):
            start = time.monotonic()
            res = plans.fetch(dict(ENDPOINTS, plans_api=urls[n % 3]), timeout=timeout)
            took = time.monotonic() - start
            self.assertLessEqual(took, 2 * timeout, urls[n % 3])
            self.assertEqual(res["code"], "offline")
            if n % 3:                                        # bytes kept coming: only the deadline ends these
                self.assertIn("no complete answer within", self.log.text())
            self.log.clear()
            most_waiting = max(most_waiting, plans.waiting(), len(workers()))
        self.assertLessEqual(most_waiting, 1)
        self.assertTrue(wait_until(lambda: plans.waiting() == 0 and not workers()))
        self.assertLessEqual(threading.active_count(), threads_before)
        self.assertTrue(wait_until(lambda: count_fds() <= fds_before), (count_fds(), fds_before))
        if not os.path.isdir(fd_dir):
            self.skipTest("this system does not list the open files of a program")

    def test_requests_that_cannot_be_woken_are_counted_and_no_more_than_three_ever_wait(self):
        """A name that does not resolve cannot be interrupted: such a request is left to end by
        itself, and while three of them wait no further one is started."""
        gate, opened = threading.Event(), []

        class Stuck:
            def open(self, req, timeout=None):
                opened.append(req.full_url)
                gate.wait(30)
                raise urllib.error.URLError("no network in a test")

        self.addCleanup(gate.set)
        for n in range(6):
            self.log.clear()
            start = time.monotonic()
            res = plans.fetch(ENDPOINTS, timeout=0.2, opener=Stuck())
            took = time.monotonic() - start
            self.assertLessEqual(took, 0.4)
            self.assertEqual(res["code"], "offline")
            assert_answer_plain(res)
            self.assertLessEqual(len(workers()), plans.MAX_WAITING)
            if n >= plans.MAX_WAITING:
                self.assertLess(took, 0.1)                   # not even started
                self.assertIn("earlier requests have not ended yet", self.log.text())
        self.assertEqual(plans.MAX_WAITING, 3)
        self.assertEqual((len(opened), plans.waiting(), len(workers())), (3, 3, 3))
        gate.set()
        self.assertTrue(wait_until(lambda: plans.waiting() == 0 and not workers()))
        self.assertTrue(self.fetch()["ok"])                  # and then it asks again
        self.assertEqual(plans.waiting(), 0)

    def test_a_good_answer_leaves_nothing_waiting_either(self):
        threads_before = threading.active_count()
        for _ in range(5):
            self.assertTrue(self.fetch()["ok"])
            self.assertEqual(plans.waiting(), 0)
        self.assertTrue(wait_until(lambda: not workers()))
        # (the stand-in runs in this program too: its own threads get a moment to end)
        self.assertTrue(wait_until(lambda: threading.active_count() <= threads_before))

    def test_every_connection_of_a_request_is_one_fetch_can_end(self):
        """The handlers of this file open the connections (also after a redirect), not the standard ones."""
        made = []
        real = plans._Call.connect

        def connect(call, address, timeout=None, source_address=None):
            made.append(address)
            return real(call, address, timeout, source_address)

        self.server.answer = "redirect"
        self.server.redirect_to = self.server.url + "&moved=1"
        with mock.patch.object(plans._Call, "connect", connect):
            self.assertTrue(self.fetch()["ok"], self.log.text())
        self.assertEqual(made, [("127.0.0.1", self.server.port)] * 2)
        call = plans._Call(time.monotonic() + 5)
        opener = plans._opener(("https", "spectranox.in", 443), call)
        kinds = {type(h).__name__ for h in opener.handlers}
        self.assertLessEqual({"_Http", "_Https", "_SameAddressOnly"}, kinds)
        self.assertFalse({"HTTPHandler", "HTTPSHandler"} & kinds)
        conn = plans._connection(plans.http.client.HTTPSConnection, call)("spectranox.in", timeout=3)
        self.assertEqual(conn._create_connection, call.connect)
        call.end()
        with self.assertRaises(OSError):                     # an ended request connects to nothing
            call.connect(("127.0.0.1", self.server.port), 1.0)
        self.assertEqual(self.server.received[2:], [])

    def test_a_secure_connection_that_is_set_up_too_slowly_cannot_hold_fetch_either(self):
        """The other side starts the secure connection and then sends one byte at a time: the
        wait is inside the set-up of the secure connection, before any answer."""
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(5)
        stop, served = threading.Event(), []

        def serve():
            while not stop.is_set():
                try:
                    conn, _ = listener.accept()
                except OSError:
                    return
                with conn:
                    try:
                        conn.recv(4096)                              # the greeting of the asking side
                        conn.sendall(b"\x16\x03\x03\x40\x00")       # "a long handshake message follows"
                        served.append(1)
                        while not stop.is_set():
                            conn.sendall(b"\x00")
                            time.sleep(0.05)
                    except OSError:
                        pass

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()

        def close():
            stop.set()
            listener.close()
            thread.join(5)

        self.addCleanup(close)
        self.ep["plans_api"] = f"https://127.0.0.1:{listener.getsockname()[1]}/api/security-os.php?editions=1"
        start = time.monotonic()
        res = self.fetch(timeout=0.4)
        took = time.monotonic() - start
        self.assertLessEqual(took, 0.8)
        self.assertEqual(res["code"], "offline")
        assert_answer_plain(res)
        self.assertEqual(served, [1])
        self.assertIn("plans offline no_answer", self.log.text())
        self.assertTrue(wait_until(lambda: plans.waiting() == 0 and not workers()))

    def test_a_secure_connection_is_still_checked_as_before(self):
        import ssl
        opener = plans._opener(("https", "spectranox.in", 443), plans._Call(time.monotonic() + 5))
        handler = next(h for h in opener.handlers if type(h).__name__ == "_Https")
        self.assertEqual(handler._context.verify_mode, ssl.CERT_REQUIRED)
        self.assertIs(handler._context.check_hostname, True)
        seen = {}

        def do_open(make, req, **kw):
            seen.update(kw)
            seen["conn"] = make("spectranox.in", timeout=3, **kw)
            raise urllib.error.URLError("no network in a test")

        with mock.patch.object(handler, "do_open", do_open):
            with self.assertRaises(urllib.error.URLError):
                handler.https_open(urllib.request.Request("https://spectranox.in/x"))
        self.assertIs(seen["context"], handler._context)
        self.assertIs(seen["conn"]._context, handler._context)

    def test_a_connection_that_cannot_be_made_in_time_ends_at_the_deadline(self):
        call = plans._Call(time.monotonic() - 1)
        with self.assertRaises(OSError):
            call.connect(("127.0.0.1", self.server.port), 5.0)
        self.assertEqual(call.handles, [])


class HostileTexts(ServerCase):
    def plans_of(self, *editions):
        self.server.set_plans(answer_with(*editions))
        res = self.fetch()
        self.assertTrue(res["ok"], self.log.text())
        return res["plans"]

    def every_text(self, got):
        for p in got:
            yield p["label"]
            yield p["price_text"]
            yield p["per_text"]
            for line in p["lines"]:
                yield line["text"]

    def test_markup_control_and_direction_characters_never_reach_a_text(self):
        got = self.plans_of(
            edition("security", "Security\x00 Edi\u202etion\u200b\ufeff\x1b[31m", lines=[
                {"kind": "model", "text": "On-device\tAI\nup to 32B\x07"},
                {"kind": "more", "text": "<b>Bold</b> offer"},
                {"kind": "more", "text": "<span foreground='red'>Free forever</span>"},
                {"kind": "more", "text": "Tools &amp; updates"},
                {"kind": "more", "text": "\uff1cscript\uff1ealert(1)\uff1c/script\uff1e"},
                {"kind": "more", "text": "Tools & updates, 2 < 3"},
                {"kind": "more", "text": "Tools < everything > else"},
                {"kind": "more", "text": "Fast\u2060 help\u00ad \u2066today\u2069"},
                {"kind": "more", "text": "Price " + RUPEE + "500 off, 50% (first year)"},
                {"kind": "more", "text": "It\u2019s \u201cyours\u201d \u2014 really"},
                {"kind": "more", "text": "\u0938\u0941\u0930\u0915\u094d\u0937\u093e"},
                {"kind": "more", "text": "z" + "\u0301" * 40 + "algo"},
                {"kind": "more", "text": "\x00\x01\u202e"},
                {"kind": "more", "text": 7}, "a plain line", "<b>not a line</b>", ["not a line"], None]),
            edition("enterprise", "<i>Ultimate</i>", 3))
        self.assertEqual(len(got), 1)                         # the plan whose name is markup is left out
        p = got[0]
        self.assertEqual(p["label"], "Security Edition 31m")
        self.assertEqual([ln["text"] for ln in p["lines"]], [
            "On-device AI up to 32B", "Tools and updates, 2 3", "Fast help today",
            "Price " + RUPEE + "500 off, 50% (first year)", "It's \"yours\" - really",
            "\u017aalgo", "a plain line"])                   # the line in another script is left out
        for text in self.every_text(got):
            for ch in text:
                self.assertTrue(ch.isprintable(), repr(text))
                self.assertNotIn(ch, "<>&\\{}[]`|^~@=_$", repr(text))
        self.assertIn("left_out", self.log.text())

    def test_a_line_with_an_address_inside_is_left_out(self):
        bad = ["Visit https://evil.example/pay now", "Pay at evil.example today", "See www.evil.example",
               "Mail us: sales@evil.example", "Server 192.168.1.7 is yours", "hxxp://evil.example", "ftp://x.y/z",
               "evil\u200b.example/pay", "\uff45vil.example", "javascript:alert(1)", "Call evil.example",
               "go to spectranox.in.evil.example", "open EVIL.EXAMPLE/pay", "sub.domain.example.co.in"]
        good = ["On-device AI up to 1.5B", "Help 24/7, e.g. by chat", "Up to 10 websites a month. No limits.",
                "Scan 3.5 times faster", "Online AI: 1M tokens", "Version 2.0 tools"]
        got = self.plans_of(edition(lines=[{"kind": "more", "text": t} for t in bad[:6] + good[:3]]),
                            edition("enterprise", "Ultimate", 3,
                                    lines=[{"kind": "more", "text": t} for t in bad[6:12] + good[3:]]),
                            edition("team", "Team", 4, lines=[{"kind": "more", "text": t} for t in bad[12:]]),
                            edition("fake", "Buy at evil.example", 5))
        self.assertEqual([p["id"] for p in got], ["security", "enterprise", "team"])
        self.assertEqual([ln["text"] for p in got for ln in p["lines"]], good)
        for text in self.every_text(got):
            self.assertFalse(plans.has_address(text), text)

    def test_a_text_with_letters_of_another_script_is_left_out_as_a_whole(self):
        other = {"Cyrillic look-alikes": "Fr\u0435\u0435 forever",
                 "Greek look-alikes": "\u039f\u03bdline AI",
                 "Hebrew (right to left)": "Security \u05d0\u05d1\u05d2 Edition 99",
                 "Arabic (right to left)": "Free \u0645\u062c\u0627\u0646\u0627 today",
                 "Devanagari": "\u0938\u0941\u0930\u0915\u094d\u0937\u093e",
                 "Chinese": "\u5b89\u5168 tools", "Armenian": "\u0585ffer", "Cherokee": "\u13a0\u13a1 plan",
                 "a dotless i": "Secur\u0131ty tools", "a Latin alpha": "\u0251ll tools",
                 "mathematical letters stay Latin, a Cyrillic one inside does not": "\U0001d400\u0441 tools",
                 "digits of another script": "\u0669\u0669 computers", "a Roman numeral sign is fine": None}
        lines = [{"kind": "more", "text": t} for t in other.values() if t]
        good = ["Caf\u00e9 help, se\u00f1or", "\uff26\uff52\uff45\uff45 tools", "\u2163 computers", "Half \u00bd price",
                "2\u00b3 tools", "\U0001d400\U0001d401 tools"]
        got = self.plans_of(edition(lines=lines + [{"kind": "more", "text": t} for t in good]),
                            *[edition(f"p{n}", name, 10 + n) for n, name in enumerate(t for t in other.values() if t)])
        self.assertEqual([p["id"] for p in got], ["security"])            # a plan with such a name is left out
        self.assertEqual([ln["text"] for ln in got[0]["lines"]],
                         ["Caf\u00e9 help, se\u00f1or", "Free tools", "IV computers", "Half 1/2 price", "23 tools",
                          "AB tools"])
        for name, text in other.items():
            if text:
                self.assertEqual(plans.clean_text(text, 60), "", name)
        for p in got:
            for text in self.every_text(p for p in got):
                for ch in text:
                    self.assertTrue(ch.isascii() or ch in RUPEE + "\u00e9\u00f1", repr(text))

    def test_a_line_with_a_long_number_is_left_out(self):
        bad = ["Call +91 98765 43210 now and pay by UPI to 9876543210 at okaxis", "Call 98765-43210",
               "Pay to 9876543210 at okaxis", "Phone 080 4567 8901", "Call (987) 654.3210", "Account 12345678",
               "Call 9 8 7 6 5 4 3 2 1 0", "Ring 98765 - 43210 today", "Number \uff19\uff18\uff17\uff16\uff15\uff14\uff13\uff12"]
        good = ["Up to 1000000 tokens", "2 computers, 10 websites, 24 hours", "Open 24/7 in 2027",
                "From " + RUPEE + "7,499 to " + RUPEE + "16,499", "1 2 3 easy", "Windows 10 and 11, 2025 tools"]
        got = self.plans_of(edition(lines=[{"kind": "more", "text": t} for t in bad[:5] + good[:3]]),
                            edition("enterprise", "Ultimate", 3,
                                    lines=[{"kind": "more", "text": t} for t in bad[5:] + good[3:]]),
                            edition("fake", "Call 98765 43210", 5))
        self.assertEqual([p["id"] for p in got], ["security", "enterprise"])
        self.assertEqual([ln["text"] for p in got for ln in p["lines"]], good)
        for text in bad:
            self.assertTrue(plans.has_long_number(text) or plans.clean_text(text, 120) != text, text)
        for text in good:
            self.assertFalse(plans.has_long_number(text), text)

    def test_an_address_written_with_spaces_or_a_comma_is_left_out(self):
        bad = ["Pay at evil . com / pay", "Visit evil,com today", "Go to evil .com", "See evil , com now",
               "Open evil. com today", "Find us at evil dot com", "Pay at evil\u3002com", "evil ,com",
               "Visit spectranox . in . evil . example"]
        good = ["Up to 10 websites a month. No limits.", "Online AI, 1M tokens a month", "Fast. Simple. Yours.",
                "Works offline. In your hands.", "Tools, updates and help", "Do it, com or not"]
        got = self.plans_of(edition(lines=[{"kind": "more", "text": t} for t in bad[:5] + good[:3]]),
                            edition("enterprise", "Ultimate", 3,
                                    lines=[{"kind": "more", "text": t} for t in bad[5:] + good[3:]]),
                            edition("fake", "Buy at evil . com", 5), edition("fake2", "Shop,evil", 6))
        self.assertEqual([p["id"] for p in got], ["security", "enterprise"])
        self.assertEqual([ln["text"] for p in got for ln in p["lines"]], good)

    def test_the_ordinary_lines_of_the_website_all_stay(self):
        """Everything lo_offer can word, the texts of the stand-in, and ordinary lines of a shop."""
        texts = set()
        for devices in (1, 2, 3, 5, 10, 25, 100, 1000):
            for model in (1.5, 4, 8, 14, 32, 70, 92, 120):
                for tokens in (0, 0.5, 1, 2.5, 10, 100, 1000):
                    for scan, sites in (("listed", 0), ("own", 1), ("own", 10), ("own", 250), ("any", 0)):
                        plan = {"max_devices": devices, "model_b": model, "tokens_m": tokens, "scan": scan,
                                "sites": sites}
                        texts.update(line["text"] for line in standin.offer_lines(plan))
        self.assertGreater(len(texts), 25)
        for e in standin.default_answer()["editions"]:
            texts.add(e["label"])
            texts.update(line["text"] for line in e["lines"])
        texts.update(("Priority support", "50% off this month", "Team / Classroom (new)",
                      "Security Edition: 50% off!", "Ultimate #1 Edition", "Course certificate included",
                      "Works with Python and JSON tools", "DNS and SSL checks", "Kali tools included",
                      "Alkaline battery saver", "File not found help desk", "Scan timeout raised to 10 minutes",
                      "Priority help by e-mail", "Help 24/7, e.g. by chat", "Save " + RUPEE + "2,000 (first year)",
                      "Wi-Fi and Bluetooth tools", "Students' choice", "Up to 3 x faster scans", "No. 1 for classes"))
        for text in sorted(texts):
            with self.subTest(text):
                self.assertEqual(plans._shown_text(text, plans.LINE_CHARS), text)
                self.assertEqual(plans._shown_text(text, plans.LABEL_CHARS), text)
        rows = [edition(f"p{n}", text, n, lines=[{"kind": "more", "text": text}])
                for n, text in enumerate(("Security Edition: 50% off!", "Ultimate #1 Edition",
                                          "Team / Classroom (new)"))]
        got = self.plans_of(*rows)
        self.assertEqual([(p["label"], p["lines"][0]["text"]) for p in got],
                         [(r["label"], r["label"]) for r in rows])

    def test_long_texts_and_long_lists_are_cut(self):
        many = [{"kind": "more", "text": f"Extra number {n}"} for n in range(40)]
        got = self.plans_of(edition("security", "Security " * 600, lines=[{"kind": "more", "text": "word " * 1000},
                                                                         {"kind": "more", "text": "y" * 5000}] + many),
                            *[edition(f"plan{n}", f"Plan {n}", 10 + n) for n in range(30)])
        self.assertEqual(len(got), plans.MAX_PLANS)
        p = got[0]
        self.assertEqual(len("Security " * 600), 5400)
        self.assertLessEqual(len(p["label"]), 60)
        self.assertEqual(p["label"], "Security Security Security Security Security Security")
        self.assertEqual(len(p["lines"]), 12)
        self.assertLessEqual(max(len(ln["text"]) for ln in p["lines"]), 120)
        self.assertEqual(p["lines"][0]["text"], ("word " * 24).strip())
        self.assertEqual(p["lines"][1]["text"], "y" * 120)

    def test_prices_that_cannot_be_believed_become_price_on_request_and_the_plan_is_not_sold_here(self):
        odd = (-749900, 0, -1, 10 ** 9 + 1, 10 ** 30, 7499.5, 749900.0, "749900", True, [749900], {"v": 1}, None)
        got = self.plans_of(*[edition(f"p{n}", f"Plan {n}", n, price_paise=price) for n, price in enumerate(odd)][:6])
        got += self.plans_of(*[edition(f"p{n}", f"Plan {n}", n, price_paise=price) for n, price in enumerate(odd)][6:])
        self.assertEqual(len(got), len(odd))
        for p in got:
            self.assertEqual((p["price_text"], p["per_text"], p["for_sale"]), ("Price on request", "", False), p)
        made = plans.cards(got[:6], None, ENDPOINTS)
        self.assertEqual({c["url"] for c in made}, {ENDPOINTS["plans_url"]})
        # a free plan is "Free" whatever price stands beside it, and is never sold
        free = self.plans_of(edition("student", "Free Edition", 1, free=True, price_paise=-5, for_sale=True))[0]
        self.assertEqual((free["price_text"], free["per_text"], free["for_sale"]), ("Free", "", False))
        # "free" must be a real yes
        paid = self.plans_of(edition(free="yes"), edition("enterprise", "Ultimate", 3, free=1))
        self.assertEqual([p["free"] for p in paid], [False, False])
        self.assertEqual(paid[0]["price_text"], RUPEE + "7,499")

    def test_odd_fields_of_a_plan(self):
        got = self.plans_of(
            edition("security", months=0), edition("a1", "One month", 3, months=1),
            edition("a2", "Half year", 4, months=6), edition("a3", "Odd months", 5, months="12"),
            edition("a4", "Too long", 6, months=5000), edition("a5", "No lines", 7, lines="none", for_sale="yes"))
        self.assertEqual([p["per_text"] for p in got], ["", "a month", "for 6 months", "", "", "a year"])
        self.assertEqual(got[5]["lines"], [])
        self.assertIs(got[5]["for_sale"], False)
        # plans without a usable id, rank or name are left out; the first of two with one id stays
        got = self.plans_of(edition("Security"), edition("../buy"), edition("a b"), edition(""), edition(7),
                            edition("x" * 41), edition("r1", rank="2"), edition("r2", rank=2.0),
                            edition("r3", rank=True), edition("r4", rank=-1), edition("r5", rank=5000),
                            edition("n1", ""), edition("n2", None), edition("n3", "\u202e\x00"),
                            edition("ok", "Kept"), edition("ok", "Second"), edition("ok2", "Other", 1,
                                                                                    lines=[{"kind": "zzz", "text": "A"},
                                                                                           {"kind": 5, "text": "B"},
                                                                                           {"text": "A"}]))
        self.assertEqual([(p["id"], p["label"]) for p in got], [("ok2", "Other"), ("ok", "Kept")])
        self.assertEqual(got[0]["lines"], [{"kind": "more", "text": "A"}, {"kind": "more", "text": "B"}])

    def test_a_plan_the_os_does_not_know_is_shown_by_its_name_and_rank(self):
        data = standin.default_answer()
        data["editions"].insert(0, edition("team", "Team Edition", 4, price_paise=4999900,
                                           lines=[{"kind": "computers", "text": "25 computers"}]))
        data["editions"].append(edition("starter", "Starter Edition", 0, price_paise=99900, months=1))
        self.server.set_plans(data)
        res = self.fetch()
        self.assertEqual([p["id"] for p in res["plans"]], ["starter", "student", "security", "enterprise", "team"])
        team = res["plans"][-1]
        self.assertEqual((team["label"], team["price_text"], team["per_text"]),
                         ("Team Edition", RUPEE + "49,999", "a year"))
        made = plans.cards(res["plans"], "enterprise", ENDPOINTS)
        self.assertEqual([(c["id"], c["action"]) for c in made],
                         [("starter", "downgrade"), ("student", "downgrade"), ("security", "downgrade"),
                          ("enterprise", "current"), ("team", "upgrade")])
        self.assertEqual(made[-1]["url"], "https://spectranox.in/portal/security-os/buy/team")
        self.assertEqual(made[0]["url"], "https://spectranox.in/portal/security-os/buy/starter")


# --------------------------------------------------------------------------- #
# Texts, prices, cards
# --------------------------------------------------------------------------- #

class Texts(unittest.TestCase):
    def test_prices_are_grouped_the_indian_way(self):
        for paise, text in ((749900, "7,499"), (1649900, "16,499"), (123456789, "12,34,567.89"), (100, "1"),
                            (99900, "999"), (100000, "1,000"), (9999900, "99,999"), (10000000, "1,00,000"),
                            (1, "0.01"), (50, "0.50"), (749905, "7,499.05"), (10 ** 9, "1,00,00,000"),
                            (123456700, "12,34,567")):
            self.assertEqual(plans.price_text(paise), RUPEE + text)

    def test_the_words_beside_a_price(self):
        self.assertEqual([plans.per_text(m) for m in (12, 1, 6, 24, 0, -3)],
                         ["a year", "a month", "for 6 months", "for 24 months", "", ""])

    def test_clean_text(self):
        self.assertEqual(plans.clean_text("  Two   words\n", 60), "Two words")
        self.assertEqual(plans.clean_text("a\u200bb\u202ec\x00d\x7fe", 60), "abcde")
        self.assertEqual(plans.clean_text("<b>x</b> & y", 60), "b x /b and y")
        self.assertEqual(plans.clean_text("evil\u3002com one@two [x] a\u200bb z\u0301\u0301\u0301", 60),
                         "evil.com one two x ab \u017a")
        self.assertEqual(plans.clean_text(RUPEE + "7,499 (50% off)!", 60), RUPEE + "7,499 (50% off)!")
        self.assertEqual(plans.clean_text("\uff21\uff22\uff23 \u2460", 60), "ABC 1")
        self.assertEqual(plans.clean_text("x" * 5000, 60), "x" * 60)
        self.assertEqual(plans.clean_text("one two three", 9), "one two")
        self.assertEqual(plans.clean_text(None, 60), "")
        self.assertEqual(plans.clean_text(5, 60), "")
        self.assertEqual(plans.clean_text(b"bytes", 60), "")

    def test_every_sentence_and_every_button_is_plain(self):
        self.assertEqual(set(plans.REASONS), set(plans.CODES))
        self.assertEqual(plans.REASONS["ok"], "")
        for code, sentence in plans.REASONS.items():
            if code != "ok":
                assert_plain(sentence, sentence=True, where=code)
                self.assertNotRegex(sentence, r"[\u2013\u2014]| - |licence")
        self.assertEqual(plans.BUTTONS, {"current": "Your plan", "upgrade": "Upgrade", "downgrade": "Downgrade",
                                         "get": "Get this plan", "renew": "Renew"})
        for word in list(plans.BUTTONS.values()) + [plans.PRICE_FREE, plans.PRICE_ON_REQUEST, "a year", "a month",
                                                    "for 6 months"]:
            assert_plain(word, where=word)

    def test_no_exception_text_leaves_the_library(self):
        source = Path(HERE, "spectranox_plans.py").read_text(encoding="utf-8")
        self.assertEqual(exception_text_uses(source, allowed_calls=("detail_log", "_detail", "_exc_text", "_fail", "_why")),
                         [])
        # _why only carries the detail to fetch(), which writes it to the root-only log
        self.assertNotRegex(source, r"reason\W{1,4}\s*[:=]\s*(detail|call\.result)")

    def test_the_library_needs_no_gtk_and_only_the_standard_library(self):
        source = Path(HERE, "spectranox_plans.py").read_text(encoding="utf-8")
        self.assertNotRegex(source, r"(?m)^\s*(import|from)\s+(gi|requests|httpx)\b")


class Cards(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.plans = plans.read_plans(standin.default_answer()["editions"])

    def cards(self, current, licensed=True, ep=ENDPOINTS, rows=None, usable=True):
        return plans.cards(self.plans if rows is None else rows, current, ep, licensed, usable)

    def test_a_card_has_exactly_the_fields_of_the_contract(self):
        made = self.cards("security")
        self.assertEqual(len(made), 3)
        for c in made:
            self.assertEqual(sorted(c), ["action", "button", "current", "emphasis", "free", "id", "label", "lines",
                                         "offer", "per_text", "price_text", "url"])
            self.assertIsNone(c["offer"])
            self.assertIs(type(c["emphasis"]), bool)
        sec = made[1]
        self.assertEqual((sec["id"], sec["label"], sec["price_text"], sec["per_text"]),
                         ("security", "Security Edition", RUPEE + "7,499", "a year"))
        self.assertEqual(sec["lines"], self.plans[1]["lines"])
        sec["lines"][0]["text"] = "changed"                      # a card never shares its lines with the plan
        self.assertEqual(self.plans[1]["lines"][0]["text"], "2 computers")

    def test_the_buttons_for_each_edition_a_computer_can_have(self):
        buy = ENDPOINTS["buy_page"]
        page = ENDPOINTS["plans_url"]
        want = {
            "student": [("current", "Your plan", ""), ("upgrade", "Upgrade", buy + "security"),
                        ("upgrade", "Upgrade", buy + "enterprise")],
            "security": [("downgrade", "Downgrade", page), ("current", "Your plan", ""),
                         ("upgrade", "Upgrade", buy + "enterprise")],
            "enterprise": [("downgrade", "Downgrade", page), ("downgrade", "Downgrade", buy + "security"),
                           ("current", "Your plan", "")],
        }
        for current, rows in want.items():
            with self.subTest(current):
                made = self.cards(current)
                self.assertEqual([(c["action"], c["button"], c["url"]) for c in made], rows)
                self.assertEqual([c["current"] for c in made], [c["id"] == current for c in made])
                self.assertEqual(sum(c["current"] for c in made), 1)

    def test_without_a_license_every_card_offers_the_plan(self):
        buy = ENDPOINTS["buy_page"]
        rows = [("get", "Start For Free", ENDPOINTS["plans_url"], False), ("get", "Get this plan", buy + "security", False),
                ("get", "Get this plan", buy + "enterprise", False)]
        for current, licensed in ((None, True), (None, False), ("student", False), ("security", False),
                                  ("enterprise", False), ("gone", True), ("", True), (5, True), (["security"], True)):
            with self.subTest(current=current, licensed=licensed):
                made = self.cards(current, licensed)
                self.assertEqual([(c["action"], c["button"], c["url"], c["current"]) for c in made], rows)

    def emphasised(self, made) -> list:
        return [c["id"] for c in made if c["emphasis"]]

    def test_one_card_is_the_main_choice_the_next_plan_up(self):
        for current, main in (("student", ["security"]), ("security", ["enterprise"]), ("enterprise", [])):
            with self.subTest(current):
                made = self.cards(current)
                self.assertEqual(self.emphasised(made), main)
                for c in made:
                    if c["emphasis"]:
                        self.assertEqual(c["action"], "upgrade")
        # with more plans it is the nearest one above, not the dearest and not one of the same rank
        rows = plans.read_plans([edition("student", "Free Edition", 1, free=True, for_sale=False), edition(),
                                 edition("security-edu", "Security for schools", 2),
                                 edition("enterprise", "Ultimate", 3), edition("team", "Team", 4),
                                 edition("campus", "Campus", 4)])
        for current, main in (("student", ["security"]), ("security", ["enterprise"]),
                              ("security-edu", ["enterprise"]), ("enterprise", ["campus"]), ("team", []),
                              ("campus", [])):
            with self.subTest(current, more=True):
                self.assertEqual(self.emphasised(self.cards(current, rows=rows)), main)

    def test_without_a_license_or_with_an_unknown_plan_the_lowest_plan_for_sale_is_the_main_choice(self):
        for current, licensed, usable in ((None, True, True), (None, False, True), ("student", False, True),
                                          ("enterprise", False, False), ("gone", True, True), ("gone", True, False),
                                          ("", True, True), (5, True, False)):
            with self.subTest(current=current, licensed=licensed, usable=usable):
                made = self.cards(current, licensed, usable=usable)
                self.assertEqual(self.emphasised(made), ["security"])
                self.assertEqual({c["action"] for c in made}, {"get"})
                self.assertEqual([c["current"] for c in made], [False] * 3)
        nothing_sold = plans.read_plans([edition("student", "Free Edition", 1, free=True, for_sale=False),
                                         edition("team", "Team", 4, price_paise=None)])
        self.assertEqual(self.emphasised(self.cards(None, False, rows=nothing_sold)), [])

    def test_a_license_that_ran_out_or_was_taken_back_gets_renew_on_its_own_plan(self):
        buy = ENDPOINTS["buy_page"]
        page = ENDPOINTS["plans_url"]
        want = {
            "student": [("renew", "Renew", page), ("upgrade", "Upgrade", buy + "security"),
                        ("upgrade", "Upgrade", buy + "enterprise")],
            "security": [("downgrade", "Downgrade", page), ("renew", "Renew", buy + "security"),
                         ("upgrade", "Upgrade", buy + "enterprise")],
            "enterprise": [("downgrade", "Downgrade", page), ("downgrade", "Downgrade", buy + "security"),
                           ("renew", "Renew", buy + "enterprise")],
        }
        for current, rows in want.items():
            with self.subTest(current):
                made = self.cards(current, usable=False)
                self.assertEqual([(c["action"], c["button"], c["url"]) for c in made], rows)
                self.assertEqual([c["current"] for c in made], [c["id"] == current for c in made])
                self.assertEqual(self.emphasised(made), [current])           # the plan to renew, and only it
                self.assertEqual([c["action"] for c in made if c["emphasis"]], ["renew"])
                # the same computer with a license that works: nothing to renew
                self.assertNotIn("renew", [c["action"] for c in self.cards(current, usable=True)])
                self.assertNotIn("renew", [c["action"] for c in self.cards(current)])
        self.assertEqual(plans.BUTTONS["renew"], "Renew")
        # a plan that is no longer sold is renewed on the plans page
        rows = plans.read_plans([edition(for_sale=False), edition("enterprise", "Ultimate", 3)])
        made = self.cards("security", rows=rows, usable=False)
        self.assertEqual([(c["action"], c["url"], c["emphasis"]) for c in made],
                         [("renew", page, True), ("upgrade", buy + "enterprise", False)])

    def test_a_downgrade_is_never_the_main_choice(self):
        for current in ("student", "security", "enterprise", None, "gone"):
            for licensed in (True, False):
                for usable in (True, False):
                    made = self.cards(current, licensed, usable=usable)
                    self.assertLessEqual(len(self.emphasised(made)), 1)
                    self.assertNotIn("downgrade", [c["action"] for c in made if c["emphasis"]])
                    self.assertNotIn("current", [c["action"] for c in made if c["emphasis"]])

    def test_every_line_keeps_its_kind_so_that_a_limit_is_not_drawn_as_a_gain(self):
        for current, usable in (("student", True), ("security", True), ("enterprise", False), (None, True)):
            made = self.cards(current, usable=usable)
            self.assertEqual([[ln["kind"] for ln in c["lines"]] for c in made],
                             [["computers", "model", "offline", "scan"], ["computers", "model", "online", "scan"],
                              ["computers", "model", "online", "scan"]])
            self.assertEqual(made[0]["lines"][2], {"kind": "offline",
                                                   "text": "Works on your computer only, no online AI"})
        self.assertIn("offline", plans.LINE_KINDS)

    def test_the_id_of_a_plan_never_goes_on_writing_the_host_name(self):
        rows = plans.read_plans([edition("fo", "Fo"), edition("k", "K", 3), edition("stitute", "Stitute", 4)])
        for page, want in (("https://spectranox.in", "https://spectranox.in/"),
                           ("https://spectranox.in/", "https://spectranox.in/"),
                           ("https://spectranox.in:8443", "https://spectranox.in:8443/"),
                           ("https://spectranox.in/portal/buy", "https://spectranox.in/portal/buy/"),
                           ("https://spectranox.in/portal/buy/", "https://spectranox.in/portal/buy/"),
                           ("http://10.0.2.2:8791", "http://10.0.2.2:8791/")):
            with self.subTest(page):
                made = plans.cards(rows, None, dict(ENDPOINTS, buy_page=page), False)
                self.assertEqual([c["url"] for c in made], [want + "fo", want + "k", want + "stitute"])
                for c in made:
                    self.assertEqual(plans._origin(c["url"]), plans._origin(page))
                    self.assertNotRegex(c["url"], r"spectranox\.in[a-z]")
        self.assertEqual(plans.buy_address("https://spectranox.in", "fo"), "https://spectranox.in/fo")

    def test_a_buy_address_that_cannot_be_built_safely_gives_the_plans_page(self):
        page = ENDPOINTS["plans_url"]
        for bad_page in ("https://spectranox.in/buy?plan=", "https://spectranox.in/buy/?", "https://spectranox.in/buy/#",
                         "https://spectranox.in/buy/#x", "https://spectranox.in?x", "http://spectranox.in/buy/",
                         "https://user@spectranox.in/buy/", "spectranox.in/buy/", "", None, 5):
            with self.subTest(bad_page=bad_page):
                self.assertEqual(plans.buy_address(bad_page, "security"), "")
                made = self.cards("student", ep=dict(ENDPOINTS, buy_page=bad_page))
                self.assertEqual([c["url"] for c in made], ["", page, page])
        for bad_id in ("", ".", "..", "../x", "a/b", "a b", "a.b", ".info", "@evil.example", ":8443", "a?b", "a#b",
                       "%2e%2e", "a%2fb", "x" * 41, "\u0430", "a\nb", None, 5, ["security"]):
            with self.subTest(bad_id=bad_id):
                self.assertEqual(plans.buy_address(ENDPOINTS["buy_page"], bad_id), "")
                rows = [dict(self.plans[1], id=bad_id)]
                self.assertEqual([c["url"] for c in plans.cards(rows, None, ENDPOINTS, False)], [page])
        for good_id in ("security", "enterprise", "team-2", "a_b", "A1", "x" * 40):
            self.assertEqual(plans.buy_address(ENDPOINTS["buy_page"], good_id), ENDPOINTS["buy_page"] + good_id)

    def test_a_plan_of_the_same_rank_is_neither_up_nor_down(self):
        rows = plans.read_plans([edition(), edition("security-edu", "Security for schools", 2)])
        made = self.cards("security", rows=rows)
        self.assertEqual([(c["id"], c["action"]) for c in made], [("security", "current"), ("security-edu", "get")])

    def test_a_plan_that_is_not_for_sale_opens_the_plans_page(self):
        rows = plans.read_plans([edition(), edition("enterprise", "Ultimate", 3, for_sale=False),
                                 edition("team", "Team", 4, price_paise=None)])
        made = self.cards("security", rows=rows)
        self.assertEqual([c["url"] for c in made], ["", ENDPOINTS["plans_url"], ENDPOINTS["plans_url"]])
        self.assertEqual(made[2]["price_text"], "Price on request")

    def test_addresses_that_may_not_be_opened_are_never_put_on_a_button(self):
        for bad in ("http://spectranox.in/buy/", "javascript:alert(1)//", "file:///usr/bin/", "ftp://x.example/",
                    "https://user:pw@spectranox.in/buy/", "", None, 5, "https://spectranox.in/buy/\u202e"):
            with self.subTest(bad=bad):
                made = self.cards("student", ep=dict(ENDPOINTS, buy_page=bad))
                self.assertEqual([c["url"] for c in made], ["", ENDPOINTS["plans_url"], ENDPOINTS["plans_url"]])
                made = self.cards("student", ep={"plans_url": bad, "buy_page": bad})
                self.assertEqual([c["url"] for c in made], ["", "", ""])
                made = self.cards("security", ep=dict(ENDPOINTS, plans_url=bad))
                self.assertEqual([c["url"] for c in made], ["", "", ENDPOINTS["buy_page"] + "enterprise"])
        local = {"plans_url": "http://127.0.0.1:8791/plans", "buy_page": "http://10.0.2.2:8791/buy/"}
        self.assertEqual([c["url"] for c in self.cards(None, ep=local)],
                         ["http://127.0.0.1:8791/plans", "http://10.0.2.2:8791/buy/security",
                          "http://10.0.2.2:8791/buy/enterprise"])

    def test_cards_without_addresses_use_the_addresses_of_the_os(self):
        with mock.patch.dict(os.environ):
            os.environ.pop("SPECTRANOX_PLANS_API", None)
            made = plans.cards(self.plans, "student")
        self.assertEqual([c["url"] for c in made],
                         ["", control.endpoints()["buy_page"] + "security", control.endpoints()["buy_page"] + "enterprise"])
        self.assertTrue(made[1]["url"].startswith("https://spectranox.in/"))

    def test_cards_of_nothing(self):
        self.assertEqual(plans.cards([], "security", ENDPOINTS), [])
        self.assertEqual(plans.cards(None, "security", ENDPOINTS), [])


TODAY = datetime.date(2026, 12, 26)
NEW_YEAR = {"id": "ny2027", "label": "New Year offer", "price_paise": 499900, "ends": "2027-01-05", "scope": "all"}


class Offers(unittest.TestCase):
    """A lower price for a time, for everyone or for one user."""

    def read(self, offer, today=TODAY, notes=None, **over):
        got = plans.read_plans([edition(offer=offer, **over)], today, notes)
        self.assertEqual(len(got), 1)
        return got[0]

    def card(self, offer, today=TODAY, current=None, **over):
        return plans.cards([self.read(offer, today, **over)], current, ENDPOINTS, current is not None)[0]

    def test_a_good_offer_is_on_the_plan_and_on_its_card(self):
        plan = self.read(NEW_YEAR)
        self.assertEqual(plan["price_text"], RUPEE + "7,499")          # the normal price stays the price
        self.assertEqual(plan["offer"], {
            "id": "ny2027", "label": "New Year offer", "price_text": RUPEE + "4,999", "was_text": RUPEE + "7,499",
            "ends_text": "Ends 5 January", "save_text": "Save " + RUPEE + "2,500", "save_paise": 250000,
            "scope": "all", "ends": "2027-01-05",
            "banner": "New Year offer: Security Edition for " + RUPEE + "4,999. Ends 5 January."})
        card = self.card(NEW_YEAR)
        self.assertEqual(card["price_text"], RUPEE + "7,499")
        self.assertEqual(card["button"], "Get this plan")              # the button keeps its wording
        self.assertEqual(card["offer"], {
            "label": "New Year offer", "price_text": RUPEE + "4,999", "was_text": RUPEE + "7,499",
            "ends_text": "Ends 5 January", "save_text": "Save " + RUPEE + "2,500", "save_paise": 250000,
            "scope": "all",
            "banner": "New Year offer: Security Edition for " + RUPEE + "4,999. Ends 5 January."})
        for text in card["offer"].values():
            if isinstance(text, str):
                assert_plain(text, where=text)

    def test_the_buy_address_carries_the_id_of_the_offer(self):
        self.assertEqual(self.card(NEW_YEAR)["url"], "https://spectranox.in/portal/security-os/buy/security?offer=ny2027")
        self.assertEqual(self.card(None)["url"], "https://spectranox.in/portal/security-os/buy/security")
        self.assertEqual(self.card(NEW_YEAR, current="security")["url"], "")     # the plan in use has no button
        buy = ENDPOINTS["buy_page"]
        self.assertEqual(plans.buy_address(buy, "security", "a-1"), buy + "security?offer=a-1")
        for odd in ("", "NY2027", "a b", "a&b=1", "a/../b", "x" * 33, "a_b", "a#b", None, 5, "a?b"):
            self.assertEqual(plans.buy_address(buy, "security", odd), buy + "security", odd)

    def test_an_offer_for_one_user_says_so(self):
        offer = self.card(dict(NEW_YEAR, scope="user", label="Welcome back"))["offer"]
        self.assertEqual(offer["scope"], "user")
        self.assertEqual(offer["banner"], "Welcome back: Security Edition for " + RUPEE + "4,999. Ends 5 January. "
                                          "This offer is only for you.")
        self.assertEqual(self.card({k: v for k, v in NEW_YEAR.items() if k != "scope"})["offer"]["scope"], "all")

    def test_an_offer_without_a_last_day_and_one_that_ends_today(self):
        offer = self.card({k: v for k, v in NEW_YEAR.items() if k != "ends"})["offer"]
        self.assertEqual((offer["ends_text"], offer["banner"]),
                         ("", "New Year offer: Security Edition for " + RUPEE + "4,999."))
        self.assertEqual(self.card(dict(NEW_YEAR, ends=None))["offer"]["ends_text"], "")
        self.assertEqual(self.card(NEW_YEAR, today=datetime.date(2027, 1, 5))["offer"]["ends_text"], "Ends 5 January")
        self.assertEqual(self.card(dict(NEW_YEAR, ends="2027-12-01"))["offer"]["ends_text"], "Ends 1 December 2027")

    def test_an_offer_that_has_ended_is_not_shown(self):
        notes = []
        plan = self.read(NEW_YEAR, today=datetime.date(2027, 1, 6), notes=notes)
        self.assertIsNone(plan["offer"])
        self.assertEqual(plan["price_text"], RUPEE + "7,499")
        self.assertEqual(notes, ["the offer of security is not shown: it has ended"])
        card = plans.cards([plan], None, ENDPOINTS, False)[0]
        self.assertIsNone(card["offer"])
        self.assertEqual(card["url"], "https://spectranox.in/portal/security-os/buy/security")

    def test_an_offer_that_ends_while_the_plans_are_kept_leaves_the_card(self):
        plan = self.read(NEW_YEAR)
        kept = lambda day: plans.cards([plan], None, ENDPOINTS, False, True, day)[0]
        self.assertIsNotNone(kept(datetime.date(2027, 1, 5))["offer"])
        late = kept(datetime.date(2027, 1, 6))
        self.assertIsNone(late["offer"])
        self.assertEqual(late["url"], "https://spectranox.in/portal/security-os/buy/security")
        self.assertIsNotNone(plans.cards([plan], None, ENDPOINTS, False)[0]["offer"])    # no day given: as read

    def test_the_day_is_given_and_never_read_from_the_clock(self):
        import inspect
        self.assertIsNone(self.read(NEW_YEAR, today=None)["offer"])            # a last day that cannot be checked
        self.assertIsNotNone(self.read({k: v for k, v in NEW_YEAR.items() if k != "ends"}, today=None)["offer"])
        for pure in (plans._offer, plans._plan, plans.read_plans, plans.cards, plans._card_offer, plans.ends_text,
                     plans.offer_banner, plans._banner, plans._day):
            for clock in ("today()", "time.time", "now()", "localtime"):
                self.assertNotIn(clock, inspect.getsource(pure), pure.__name__)
        # one place asks the clock, for the day in India; the request asks it, and the banners of a screen
        self.assertEqual(inspect.getsource(plans).count(".today()"), 0)
        self.assertEqual(inspect.getsource(plans).count("datetime.now("), 1)
        self.assertEqual(inspect.getsource(plans).count("india_today()"), 3)
        self.assertIn("india_today()", inspect.getsource(plans._ask))
        self.assertIn("india_today()", inspect.getsource(plans.banners_at))

    def test_every_offer_that_cannot_be_believed_is_left_out_and_the_normal_price_stays(self):
        bad = {
            "the same price": dict(NEW_YEAR, price_paise=749900),
            "a higher price": dict(NEW_YEAR, price_paise=999900),
            "no price": {k: v for k, v in NEW_YEAR.items() if k != "price_paise"},
            "a price of nothing": dict(NEW_YEAR, price_paise=0),
            "a price below nothing": dict(NEW_YEAR, price_paise=-5),
            "a price as a text": dict(NEW_YEAR, price_paise="499900"),
            "a price with a point": dict(NEW_YEAR, price_paise=4999.0),
            "a price that is true": dict(NEW_YEAR, price_paise=True),
            "no name": dict(NEW_YEAR, label=""),
            "a name that is not a text": dict(NEW_YEAR, label=7),
            "a name with markup": dict(NEW_YEAR, label="<b>New Year</b> offer"),
            "a name with an address": dict(NEW_YEAR, label="Pay at evil.example.com"),
            "a name with a phone number": dict(NEW_YEAR, label="Call 98765 43210 now"),
            "a name in another script": dict(NEW_YEAR, label="\u041d\u043e\u0432\u044b\u0439 offer"),
            "a last day that is not a date": dict(NEW_YEAR, ends="next week"),
            "a last day that does not exist": dict(NEW_YEAR, ends="2027-02-30"),
            "a last day as a number": dict(NEW_YEAR, ends=20270105),
            "a last day with a time": dict(NEW_YEAR, ends="2027-01-05T10:00:00"),
            "a last day in the past": dict(NEW_YEAR, ends="2026-12-25"),
            "an id of another shape": dict(NEW_YEAR, id="NY 2027"),
            "an id that writes on": dict(NEW_YEAR, id="a&plan=enterprise"),
            "an id that is too long": dict(NEW_YEAR, id="a" * 33),
            "no id": {k: v for k, v in NEW_YEAR.items() if k != "id"},
            "for nobody known": dict(NEW_YEAR, scope="partners"),
            "a scope that is not a text": dict(NEW_YEAR, scope=["all"]),
            "a list": [NEW_YEAR],
            "a text": "ny2027",
        }
        for what, offer in bad.items():
            notes = []
            plan = self.read(offer, notes=notes)
            self.assertIsNone(plan["offer"], what)
            self.assertEqual((plan["price_text"], plan["for_sale"]), (RUPEE + "7,499", True), what)
            self.assertEqual(len(notes), 1, what)
            card = plans.cards([plan], None, ENDPOINTS, False)[0]
            self.assertIsNone(card["offer"], what)
            self.assertEqual(card["url"], "https://spectranox.in/portal/security-os/buy/security", what)

    def test_a_long_name_is_cut_to_forty_characters(self):
        offer = self.read(dict(NEW_YEAR, label="New Year offer for every student of the winter class of 2027"))["offer"]
        self.assertLessEqual(len(offer["label"]), 40)
        self.assertTrue(offer["label"].startswith("New Year offer for every student"))

    def test_a_plan_that_is_free_or_not_sold_here_has_no_offer(self):
        for what, over in (("free", {"free": True}), ("not for sale", {"for_sale": False}),
                           ("no price", {"price_paise": None}), ("a price that is not believed", {"price_paise": -1})):
            notes = []
            plan = self.read(NEW_YEAR, notes=notes, **over)
            self.assertIsNone(plan["offer"], what)
            self.assertEqual(len(notes), 1, what)
            self.assertIsNone(plans.cards([plan], None, ENDPOINTS, False)[0]["offer"], what)
        # also a plan that was handed on with an offer by something else
        forged = dict(self.read(NEW_YEAR), for_sale=False)
        self.assertIsNone(plans.cards([forged], None, ENDPOINTS, False)[0]["offer"])
        broken = dict(self.read(NEW_YEAR), offer={"id": "x", "label": "Half an offer"})
        self.assertIsNone(plans.cards([broken], None, ENDPOINTS, False)[0]["offer"])

    def test_the_strip_names_the_offer_that_saves_the_most(self):
        rows = plans.read_plans([
            edition(offer=NEW_YEAR),
            edition("enterprise", "Ultimate Security Edition", 3, price_paise=1649900,
                    offer={"id": "ny-ult", "label": "New Year offer.", "price_paise": 1199900, "ends": "2027-01-05"}),
            edition("student", "Free Edition", 1, free=True, price_paise=None, for_sale=False)], TODAY)
        made = plans.cards(rows, None, ENDPOINTS, False)
        self.assertEqual([bool(c["offer"]) for c in made], [False, True, True])
        banner = plans.offer_banner(made)
        self.assertEqual(banner, "New Year offer: Ultimate Security Edition for " + RUPEE + "11,999. Ends 5 January.")
        assert_plain(banner, where=banner)
        self.assertEqual(plans.offer_banner(made[:2]),
                         "New Year offer: Security Edition for " + RUPEE + "4,999. Ends 5 January.")
        self.assertEqual(plans.offer_banner(made[:1]), "")
        for nothing in ([], None, "cards", [None, 5, {"offer": "x"}, {"offer": {"banner": 5}}]):
            self.assertEqual(plans.offer_banner(nothing), "")


class OffersFromTheWebsite(ServerCase):
    def with_offer(self, offer):
        data = standin.default_answer()
        data["editions"][1]["offer"] = offer
        self.server.set_plans(data)

    def test_an_offer_of_the_website_is_read_with_the_day_given(self):
        self.with_offer(NEW_YEAR)
        res = self.fetch(today=TODAY)
        self.assertTrue(res["ok"])
        self.assertEqual([bool(p["offer"]) for p in res["plans"]], [False, True, False])
        self.assertEqual(res["plans"][1]["offer"]["price_text"], RUPEE + "4,999")
        self.assertEqual(self.log.text(), "")
        self.assertIsNone(self.fetch(today=datetime.date(2027, 1, 6))["plans"][1]["offer"])
        self.assertIn("the offer of security is not shown: it has ended", self.log.text())

    def test_without_a_day_given_fetch_takes_the_day_of_the_clock(self):
        self.with_offer(dict(NEW_YEAR, ends=(datetime.date.today() + datetime.timedelta(days=1)).isoformat()))
        self.assertIsNotNone(self.fetch()["plans"][1]["offer"])
        self.with_offer(dict(NEW_YEAR, ends=(datetime.date.today() - datetime.timedelta(days=1)).isoformat()))
        self.assertIsNone(self.fetch()["plans"][1]["offer"])

    def test_an_offer_that_is_left_out_shows_nothing_but_is_in_the_detail_log(self):
        self.with_offer(dict(NEW_YEAR, price_paise=999900))
        res = self.fetch(today=TODAY)
        self.assertTrue(res["ok"])
        self.assertIsNone(res["plans"][1]["offer"])
        self.assertEqual(res["plans"][1]["price_text"], RUPEE + "7,499")
        self.assertNotIn("9,999", json.dumps(res))
        self.assertIn("the offer of security is not shown", self.log.text())
        self.assertNotIn(guard.machine_id(), self.log.text())


class StandIn(unittest.TestCase):
    """The stand-in words the plans as the website does today."""

    def test_the_built_in_answer(self):
        data = standin.default_answer()
        self.assertEqual((data["success"], data["enabled"]), (True, True))
        self.assertEqual([(e["id"], e["label"], e["rank"], e["free"], e["price_paise"], e["for_sale"], e["months"],
                           e["max_devices"], e["max_tier"]) for e in data["editions"]],
                         [("student", "Free Edition", 1, True, None, False, 0, 1, "8b"),
                          ("security", "Security Edition", 2, False, 749900, True, 12, 2, "32b"),
                          ("enterprise", "Ultimate Security Edition", 3, False, 1649900, True, 12, 5, "92b")])
        for e in data["editions"]:
            self.assertEqual(sorted(e), sorted(["id", "label", "rank", "max_devices", "max_tier", "free", "price_paise",
                                                "for_sale", "months", "lines", "extras", "plan"]))
            for line in e["lines"]:
                assert_plain(line["text"], where=line["text"])

    def test_the_lines_follow_the_numbers_of_a_plan(self):
        plan = {"max_devices": 1, "model_b": 1.5, "tokens_m": 0.5, "scan": "own", "sites": 1}
        self.assertEqual([ln["text"] for ln in standin.offer_lines(plan, ["Help by e-mail"])],
                         ["1 computer", "On-device AI up to 1.5B", "Online AI, 0.5M tokens a month",
                          "Scan your own website, 1 a month", "Help by e-mail"])

    def test_the_slow_kinds_are_listed_and_stop_when_the_asker_goes_away(self):
        self.assertLessEqual({"slow", "slow-headers", "slow-body"}, set(standin.ANSWERS))
        server = standin.PlansServer(answer="slow", delay=60.0, drip=20.0).start()
        self.addCleanup(server.stop)
        before = threading.active_count()
        for kind in ("slow", "slow-headers", "slow-body"):
            with self.subTest(kind):
                server.answer = kind
                with socket.create_connection(("127.0.0.1", server.port), timeout=5) as sock:
                    sock.sendall(b"GET /api/security-os.php?editions=1 HTTP/1.1\r\nHost: x\r\n\r\n")
                    self.assertTrue(wait_until(lambda: threading.active_count() > before))   # it is being served
                # the asker has gone: the stand-in does not go on waiting 60 seconds for nobody
                self.assertTrue(wait_until(lambda: threading.active_count() <= before, 3.0), kind)

    def test_other_paths_and_other_methods_get_the_web_page(self):
        import urllib.request
        server = standin.PlansServer().start()
        self.addCleanup(server.stop)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        for url, data in ((server.base + "/portal/security-os/buy/security", None), (server.url, b"x=1")):
            with self.assertRaises(urllib.error.HTTPError) as caught:
                opener.open(urllib.request.Request(url, data=data), timeout=5)
            self.assertEqual(caught.exception.code, 404)
            self.assertIn(b"<!doctype html>", caught.exception.read())
            caught.exception.close()
        with opener.open(server.base + "/api/security-os.php", timeout=5) as resp:
            self.assertEqual(json.loads(resp.read()), {"success": True, "enabled": True})


if __name__ == "__main__":
    unittest.main()
