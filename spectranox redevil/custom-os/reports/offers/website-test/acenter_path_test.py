#!/usr/bin/env python3
"""Offers on the website when it asks a real Admin Center (lic_call path).

A throwaway Admin Center (the project's own test harness: temporary database, loopback port) is
started, offers are made in it, and the local website code is served by `php -S` with the three
SPECTRANOX_LICENCE_* variables pointing at it. Nothing outside this PC is called and
config.local.php is not changed. Run:  python acenter_path_test.py
"""
import json, os, subprocess, sys, time, unittest, urllib.request, urllib.error
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
AC = Path(r"D:/artex/spectranox redevil/custom-os/live-build/security/admin-center")
sys.path.insert(0, str(AC / "tests"))
from harness import Case                                          # noqa: E402

PHP = r"C:/xampp/php/php.exe"
SITE = r"C:/xampp/htdocs/spectranox"
PORT, DEAD = 8098, 8097
TOK = json.load(open(HERE / "tokens.json"))
DEVICE = "0123456789abcdef01234567"


def india(days=0):
    return (datetime.now(timezone.utc) + timedelta(minutes=330, days=days)).strftime("%Y-%m-%d")


def http(port, who=None, body=None, query=""):
    req = urllib.request.Request(f"http://127.0.0.1:{port}/api/security-os.php{query}",
                                 data=None if body is None else json.dumps(body).encode(),
                                 headers=dict({"Content-Type": "application/json"}, **({"X-Session-Id": TOK[who]["token"]} if who else {})))
    try:
        with urllib.request.urlopen(req, timeout=40) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        text = e.read().decode(); e.close()
        try:
            return e.code, json.loads(text)
        except ValueError:
            return e.code, {"raw": text[:300]}


def brief(d):
    d = dict(d)
    if isinstance(d.get("orders"), list):
        d["orders"] = [{k: o[k] for k in ("ref", "status", "price_paise", "list_paise", "discount_paise", "coupon", "offer")} for o in d["orders"][:1]]
    for k in ("pay", "licences", "free", "sites"):
        d.pop(k, None)
    if isinstance(d.get("editions"), list):
        d["editions"] = {e["id"]: e.get("offer") for e in d["editions"]}
    if isinstance(d.get("edition"), dict):
        d["edition"] = {"id": d["edition"]["id"], "offer": d["edition"].get("offer")}
    return json.dumps(d)


class Run(Case):
    def serve(self, port, base, key):
        env = dict(os.environ, SPECTRANOX_LICENCE_BASE=base, SPECTRANOX_LICENCE_KEY_ID=key["id"], SPECTRANOX_LICENCE_SECRET=key["secret"])
        p = subprocess.Popen([PHP, "-S", f"127.0.0.1:{port}", "-t", SITE], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(lambda: (p.terminate(), p.wait(10)))
        for _ in range(50):
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/api/security-os.php", timeout=2).close(); return
            except Exception:
                time.sleep(0.2)
        self.fail("php -S did not start")

    def test_the_website_asks_the_admin_center(self):
        say = print
        root = self.root
        self.ok(root.elevate()); self.ok(root.post("/api/settings/init"))
        self.ok(root.put("/api/settings/site", {"enabled": True, "identity": "website"}))
        key = self.ok(root.post("/api/settings/site/keys", {"name": "Website (offers test)"}))["created"]
        self.ok(root.put("/api/offers/prices", {"prices": {"security": 749900, "enterprise": 1649900}}))
        mk = lambda **b: self.ok(root.post("/api/offers", b))["offer"]
        old = mk(edition="security", label="ZZ Test old offer", price_paise=399900)
        self.ok(root.post(f"/api/offers/{old}/end"))
        ny = mk(edition="security", label="ZZ Test New Year offer", price_paise=499900, ends=india(5))
        later = mk(edition="security", label="ZZ Test later offer", price_paise=299900, starts=india(10))
        ent = mk(edition="enterprise", label="ZZ Test Ultimate offer", price_paise=1299900)
        dev = mk(edition="enterprise", label="ZZ Test this computer", price_paise=999900, scope="user", device=DEVICE)
        say("offers made in the test Admin Center:", dict(old=old, ny=ny, later=later, ent=ent, dev=dev))
        self.serve(PORT, self.base, key)

        say("\n--- GET ?editions=1"); s, d = http(PORT, query="?editions=1"); say(s, brief(d))
        self.assertEqual(d["editions"][1]["offer"]["id"], ny); self.assertEqual(d["editions"][2]["offer"]["id"], ent)
        self.assertNotIn("offer", d["editions"][0])
        say(f"--- GET ?editions=1&device={DEVICE}"); s, d = http(PORT, query="?editions=1&device=" + DEVICE); say(s, brief(d))
        self.assertEqual(d["editions"][2]["offer"], {"id": dev, "label": "ZZ Test this computer", "price_paise": 999900, "scope": "user"})

        say("\n--- [a] overview (makes the account of test buyer A in the test Admin Center)")
        s, d = http(PORT, "a", {"action": "overview"}); say(s, brief(d)); self.assertEqual(s, 200, d)
        uid = self.store.all("SELECT id FROM users")[0]["id"]
        mine = mk(edition="security", label="ZZ Test offer for you", price_paise=449900, scope="user", user_id=uid, ends=india(2))
        say("personal offer made for that account:", mine)
        s, d = http(PORT, "a", {"action": "checkout", "edition": "security"}); say("--- [a] checkout", s, brief(d))
        self.assertEqual(d["edition"]["offer"]["id"], mine)
        s, d = http(PORT, "b", {"action": "checkout", "edition": "security"}); say("--- [b] checkout", s, brief(d))
        self.assertEqual(d["edition"]["offer"]["id"], ny)

        def quote(who, want, **body):
            s, d = http(PORT, who, dict({"action": "quote", "edition": "security"}, **body))
            say(f"--- [{who}] quote {json.dumps(body)}\n    {s} {brief(d)}")
            self.assertEqual((d.get("price_paise"), (d.get("offer") or {}).get("id"), d.get("coupon")), want, d)
            return d
        quote("b", (499900, ny, ""), offer=ny)
        self.assertIn("ended", quote("b", (749900, None, ""), offer=old)["offer_message"])
        self.assertIn("not started", quote("b", (749900, None, ""), offer=later)["offer_message"])
        self.assertIn("another edition", quote("b", (749900, None, ""), offer=ent)["offer_message"])
        # B has no account in the Admin Center yet: somebody else's offer "is not available" to them.
        self.assertIn("not available", quote("b", (749900, None, ""), offer=mine)["offer_message"])
        s, d = http(PORT, "b", {"action": "overview"}); self.assertEqual(s, 200, d)
        say("    (test buyer B now has an account in the test Admin Center too)")
        self.assertIn("another account", quote("b", (749900, None, ""), offer=mine)["offer_message"])
        quote("b", (749900, None, ""), offer="zz-no-such-offer")
        quote("a", (449900, mine, ""), offer=mine)
        quote("b", (499900, ny, ""), offer=ny, coupon="ZZTEST10")
        quote("b", (374950, None, "ZZTEST50"), offer=ny, coupon="ZZTEST50")

        say("\n--- orders (no payment is made; each test order is cancelled)")
        s, d = http(PORT, "b", {"action": "order", "edition": "security", "offer": ny, "total": 749900}); say("[b] stale page", s, brief(d))
        self.assertEqual((s, d["code"]), (409, "price_changed"))
        s, d = http(PORT, "b", {"action": "order", "edition": "security", "offer": mine, "total": 449900}); say("[b] A's offer", s, brief(d))
        self.assertEqual((s, d["code"]), (409, "price_changed"))
        s, d = http(PORT, "b", {"action": "order", "edition": "security", "offer": ny, "total": 499900, "note": "ZZ OFFER TEST"}); say("[b] ny", s, brief(d))
        o = d["orders"][0]
        self.assertEqual((o["price_paise"], o["list_paise"], o["discount_paise"], o["offer"], o["coupon"]), (499900, 749900, 250000, ny, ""))
        used = [json.loads(r["detail"]) for r in self.store.all("SELECT detail FROM audit WHERE action='site.offer.used'")]
        say("Admin Center audit log, site.offer.used:", json.dumps(used))
        self.assertEqual([(u["order"], u["offer"], u["price_paise"]) for u in used], [(o["ref"], ny, 499900)])
        s, d = http(PORT, "b", {"action": "order_cancel", "id": d["orders"][0]["id"]}); self.assertEqual(s, 200, d)

        say("\n--- the Admin Center's own file for a website without it (export), kept for the import test")
        exp = self.ok(root.get("/api/offers/export"))
        (HERE / "zz-test-offers-from-admin-center.json").write_text(json.dumps(exp, indent=1), encoding="utf-8")
        say(json.dumps({k: v for k, v in exp.items() if k != "offers"}), [o["id"] for o in exp["offers"]])

        say("\n--- Admin Center not reachable (wrong port): offers are left out, nothing fails")
        self.serve(DEAD, "http://127.0.0.1:9", key)
        s, d = http(DEAD, query="?editions=1"); say(s, brief(d)); self.assertEqual(s, 200)
        self.assertTrue(all("offer" not in e for e in d["editions"]))
        s, d = http(DEAD, "b", {"action": "quote", "edition": "security", "offer": ny}); say(s, brief(d))
        self.assertEqual((s, d["price_paise"], d["offer"]), (200, 749900, None))


if __name__ == "__main__":
    unittest.main(verbosity=1)
