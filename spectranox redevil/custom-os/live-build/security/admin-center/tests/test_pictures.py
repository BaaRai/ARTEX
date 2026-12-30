#!/usr/bin/env python3
"""Profile pictures: checked here, kept on the Bunny CDN (a stand-in on this PC with the same
storage API), shown only to signed-in administrators who may see that person."""
from __future__ import annotations

import base64
import secrets
import struct
import threading
import unittest
import zlib
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from harness import Case
from siteclient import Website

from acenter import cdn, pictures

KEY = "test-access-key-" + "a1b2c3d4" * 4
ZONE = "spx-test"


def png(width=256, height=256) -> bytes:
    """A real PNG: one grey row per line."""
    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)
    rows = b"".join(b"\x00" + b"\x80" * width for _ in range(height))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 0, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b""))


def jpeg(width=256, height=256, end=True) -> bytes:
    """The parts of a JPEG this server reads: start, a JFIF header, the frame header, the end."""
    app0 = b"\xff\xe0" + struct.pack(">H", 16) + b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
    sof = b"\xff\xc0" + struct.pack(">HBHHB", 11, 8, height, width, 1) + b"\x01\x11\x00"
    return b"\xff\xd8" + app0 + sof + b"\xff\xda" + struct.pack(">H", 8) + b"\x01\x01\x00\x00\x3f\x00" + b"\x12" * 64 \
        + (b"\xff\xd9" if end else b"")


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


class FakeBunny:
    """Bunny's storage API on this PC: PUT, GET and DELETE of /zone/path with the AccessKey header."""

    def __init__(self):
        self.files, self.calls = {}, []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _check(self) -> bool:
                outer.calls.append((self.command, self.path, self.headers.get("AccessKey") == KEY))
                if self.headers.get("AccessKey") != KEY:
                    self.send_response(401)
                    self.end_headers()
                    return False
                return True

            def do_PUT(self):
                if self._check():
                    size = int(self.headers.get("Content-Length") or 0)
                    outer.files[self.path] = (self.headers.get("Content-Type"), self.rfile.read(size))
                    self.send_response(201)
                    self.end_headers()

            def do_GET(self):
                if self._check():
                    found = outer.files.get(self.path)
                    if not found:
                        self.send_response(404)
                        self.end_headers()
                        return
                    self.send_response(200)
                    self.send_header("Content-Type", found[0])
                    self.send_header("Content-Length", str(len(found[1])))
                    self.end_headers()
                    self.wfile.write(found[1])

            def do_DELETE(self):
                if self._check():
                    gone = outer.files.pop(self.path, None)
                    self.send_response(200 if gone else 404)
                    self.end_headers()

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = "http://127.0.0.1:%d" % self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()


class TheChecks(unittest.TestCase):
    def test_only_small_png_and_jpeg_pictures(self):
        self.assertEqual(pictures.parse(b64(png()))[0], "image/png")
        self.assertEqual(pictures.parse(b64(jpeg()))[0], "image/jpeg")
        self.assertEqual(pictures.parse("data:image/png;base64," + b64(png()))[0], "image/png")
        for bad, words in ((b"GIF89a" + b"\x00" * 40, "Only PNG and JPEG"),
                           (b"<svg xmlns='http://www.w3.org/2000/svg'><script>x</script></svg>", "Only PNG and JPEG"),
                           (b"<html><body>hi</body></html>", "Only PNG and JPEG"),
                           (png(16, 16), "32 to 1024 pixels"),
                           (png(1500, 40), "32 to 1024 pixels"),
                           (jpeg(end=False), "cut short"),
                           (png() + b"\x00" * (300 * 1024), "too large")):
            with self.assertRaises(pictures.PictureError) as caught:
                pictures.parse(b64(bad))
            self.assertIn(words, str(caught.exception))
        for bad in ("", "not base64 !!", None, 12):
            with self.assertRaises(pictures.PictureError):
                pictures.parse(bad)

    def test_bunny_settings_are_checked(self):
        ok = cdn.Bunny({"storage_zone": ZONE, "storage_key": KEY})
        self.assertTrue(ok.configured)
        self.assertEqual(ok.status()["host"], "storage.bunnycdn.com")
        self.assertNotIn(KEY, str(ok.status()))                            # never the key
        self.assertTrue(cdn.Bunny({"storage_zone": ZONE, "storage_key": KEY, "storage_host": "sg.storage.bunnycdn.com"}).configured)
        for bad in ({"storage_zone": ZONE, "storage_key": KEY, "storage_host": "evil.example"},
                    {"storage_zone": ZONE, "storage_key": KEY, "storage_url": "https://evil.example"},
                    {"storage_zone": "Bad Zone", "storage_key": KEY},
                    {"storage_zone": ZONE, "storage_key": "short"},
                    {"storage_zone": ZONE, "storage_key": KEY, "folder": "../other"}):
            self.assertFalse(cdn.Bunny(bad).configured, bad)
        self.assertFalse(cdn.Bunny(None).configured)


class PictureCase(Case):
    """A console whose files go to a stand-in for Bunny's storage on this PC."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.bunny = FakeBunny()
        cls.app.files = cdn.Bunny({"storage_zone": ZONE, "storage_key": KEY, "storage_url": cls.bunny.url})

    @classmethod
    def tearDownClass(cls):
        cls.bunny.stop()
        super().tearDownClass()

    def me(self, client=None) -> dict:
        return self.ok((client or self.root).get("/api/session"))["admin"]


class Pictures(PictureCase):
    def test_an_administrator_sets_changes_and_removes_their_own(self):
        since = (self.store.one("SELECT MAX(seq) AS n FROM audit") or {}).get("n") or 0
        tag = self.ok(self.root.put("/api/account/picture", {"image": b64(png())}))["picture"]
        me = self.me()
        self.assertEqual(me["picture"], tag)
        path = f"/{ZONE}/spectranox/admin-center/pictures/admin/{me['id']}-{tag}.png"
        self.assertIn(path, self.bunny.files)
        self.assertTrue(all(ok for method, p, ok in self.bunny.calls if p == path))      # with the access key
        status, body = self.root.call("GET", f"/api/pictures/admin/{me['id']}", raw=True)
        self.assertEqual((status, body), (200, png()))
        self.assertEqual(self.root.last_headers.get("Content-Type"), "image/png")
        self.assertEqual(self.root.last_headers.get("X-Content-Type-Options"), "nosniff")
        again = self.ok(self.root.put("/api/account/picture", {"image": b64(jpeg())}))["picture"]
        self.assertNotIn(path, self.bunny.files)                                         # the old one is gone
        self.assertIn(f"/{ZONE}/spectranox/admin-center/pictures/admin/{me['id']}-{again}.jpg", self.bunny.files)
        self.ok(self.root.delete("/api/account/picture"))
        self.assertIsNone(self.me()["picture"])
        self.assertFalse([p for p in self.bunny.files if f"/admin/{me['id']}-" in p])
        self.refused(self.root.get(f"/api/pictures/admin/{me['id']}"), 404)
        mine = self.store.all("SELECT * FROM audit WHERE action='account.picture' AND outcome='ok' AND seq>? AND actor=?",
                              (since, self.root_email))
        self.assertEqual(len(mine), 3)                                                   # set, changed, removed
        self.refused(self.browser().get(f"/api/pictures/admin/{me['id']}"), 401)           # not signed in

    def test_without_bunny_nothing_is_kept(self):
        files = self.app.files
        self.app.files = cdn.Bunny(None)
        try:
            before = dict(self.bunny.files)
            error = self.refused(self.root.put("/api/account/picture", {"image": b64(png())}), 409, "no_file_store")
            self.assertIn("Bunny CDN", error["message"])
            self.assertEqual(self.bunny.files, before)
        finally:
            self.app.files = files
        self.refused(self.root.put("/api/account/picture", {"image": b64(b"GIF89a" + b"\x00" * 40)}), 400, "bad_picture")

    def test_who_may_change_and_see_a_users_picture(self):
        user = self.ok(self.root.post("/api/users", {"name": "Picture Person", "email": f"pic-{secrets.token_hex(3)}@example.test"}))["user"]
        helpdesk = self.admin("helpdesk")
        self.refused(helpdesk.put(f"/api/users/{user['id']}/picture", {"image": b64(png())}), 403)
        tag = self.ok(self.root.put(f"/api/users/{user['id']}/picture", {"image": b64(png())}))["picture"]
        status, body = helpdesk.call("GET", f"/api/pictures/user/{user['id']}", raw=True)  # may see users
        self.assertEqual((status, body), (200, png()))
        row = [u for u in self.ok(self.root.get("/api/users"))["users"] if u["id"] == user["id"]][0]
        self.assertEqual(row["picture"], tag)
        self.ok(self.root.delete(f"/api/users/{user['id']}"))                            # deleting the user ...
        self.assertIsNone(self.store.picture("user", user["id"]))
        self.assertFalse([p for p in self.bunny.files if f"/user/{user['id']}-" in p])    # ... deletes the file

    def test_a_super_administrator_removes_another_administrators_picture(self):
        helpdesk = self.admin("helpdesk")
        self.ok(helpdesk.put("/api/account/picture", {"image": b64(png(64, 64))}))
        hid = self.me(helpdesk)["id"]
        self.refused(helpdesk.delete(f"/api/admins/{self.me()['id']}/picture"), 403)
        self.ok(self.root.delete(f"/api/admins/{hid}/picture"))
        self.assertIsNone(self.me(helpdesk)["picture"])


class TheWebsite(PictureCase):
    """A person changes their own picture on the website: the website calls "picture"."""

    def test_a_person_changes_their_own_picture_on_the_website(self):
        self.init_config()
        self.app.site.save_settings({"identity": "website", "enabled": True})
        made = self.app.site.create_key("Website (test)", [], {"id": "test", "email": "test@spectranox.test"})
        web = Website(self.base, made["id"], made["secret"])
        now = datetime.now(timezone.utc)
        who = {"id": "acct-" + secrets.token_hex(4), "phone": "+9198" + str(secrets.randbelow(10 ** 8)).zfill(8),
               "phone_channel": "whatsapp", "signed_in_at": (now - timedelta(seconds=30)).strftime("%Y-%m-%dT%H:%M:%SZ"),
               "phone_verified_at": (now - timedelta(minutes=2)).strftime("%Y-%m-%dT%H:%M:%SZ")}
        status, body = web.call("account", {"person": who, "name": "Ravi Kumar"})
        self.assertEqual(status, 200, body)
        self.assertIsNone(body["account"]["picture"])
        status, body = web.call("picture", {"person": who, "image": b64(png())})
        self.assertEqual(status, 200, body)
        self.assertEqual(base64.b64decode(body["picture"]["data"]), png())
        self.assertEqual(body["account"]["picture"], body["picture"]["tag"])
        status, body = web.call("picture", {"person": who})                              # read it back
        self.assertEqual((status, body["picture"]["type"]), (200, "image/png"))
        status, body = web.call("picture", {"person": who, "image": b64(b"<svg/>")})
        self.assertEqual((status, body["error"]["code"]), (400, "bad_picture"))
        status, body = web.call("picture", {"person": who, "image": None})               # remove it
        self.assertEqual((status, body["picture"]), (200, None))
        self.assertEqual(len(self.store.all("SELECT * FROM audit WHERE action='site.account.picture'")), 2)


if __name__ == "__main__":
    unittest.main()
