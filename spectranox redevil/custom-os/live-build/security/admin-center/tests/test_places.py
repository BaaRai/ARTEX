"""The number of computers of a licence (docs/COMPUTER-LIMIT.md): the website's device-place and
device-remove calls, the administrator's Remove, plans that get smaller, and many at once.
Run:  python -m unittest test_places
"""
from __future__ import annotations

import sys
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_site import SiteCase                                   # noqa: E402
from acenter import security                                    # noqa: E402
from acenter.accounts import account_token                      # noqa: E402

M = ["%024x" % (0xabc000 + i) for i in range(20)]
YES, ROOM = {"ok": True, "place": True}, {"ok": True, "place": False}


def full(n):
    return {"ok": False, "reason": "limit", "limit": n}


class Places(SiteCase):
    def setUp(self):
        super().setUp()
        self.app.places.by_device = security.Throttle(1000, 300)
        self.app.places.told_full = security.Throttle(1, 86400)
        self.number, token = self.person()
        self.id = token
        made = self.ok(self.web.call("account", {"id_token": token, "name": "Asha"}))
        self.user = made["account"]["id"]
        self.h = self.issue(1, "security")[0]["hash"]
        self.ok(self.root.patch(f"/api/licenses/{self.h}", {"user_id": self.user, "max_devices": 2}))

    def ask(self, machine, action="take", status=200, **more):
        body = {"action": action, "key_hash": self.h, "machine": machine,
                "token": account_token(self.backend.key_of(self.h), self.m.canonical_key), **more}
        code, out = self.web.call("device-place", body)
        self.assertEqual(code, status, out)
        return out if status == 200 else out["error"]["code"]

    def rows(self):
        return set(self.db.read(f"{self.m.ACTIVATIONS}/{self.h}") or {})

    def mine(self):
        return next(x for x in self.ok(self.web.call("licences", {"id_token": self.id}))["licences"] if x["hash"] == self.h)

    def take_off(self, machine, h=None, token=None):
        return self.web.call("device-remove", {"id_token": token or self.id, "hash": h or self.h, "machine": machine})

    def staff(self, machine, action="remove"):
        return self.ok(self.root.post(f"/api/devices/{self.h}/{machine}/state", {"action": action}))

    def test_the_proof_comes_first(self):
        wrong = self.web.call("device-place", {"action": "take", "key_hash": self.h, "machine": M[0], "token": "0" * 64})
        unknown = self.web.call("device-place", {"action": "take", "key_hash": "0" * 32, "machine": M[0], "token": "0" * 64})
        self.assertEqual(wrong, unknown)
        self.assertEqual((wrong[0], wrong[1]["error"]["code"]), (403, "proof_failed"))
        self.assertEqual(self.rows(), set())
        for bad in ({"machine": "x"}, {"machine": [1]}, {"action": "other"}, {"key_hash": self.h + "\n"}):
            self.assertEqual(self.web.call("device-place", {"action": "take", "key_hash": self.h, "machine": M[0], "token": "0" * 64, **bad})[0], 400)
        self.assertEqual(self.ask(M[0], secret="wrong"), YES)     # unknown fields change nothing

    def test_places_removing_and_coming_back(self):
        self.assertEqual(self.ask(M[0], "check"), ROOM)
        self.assertEqual(self.rows(), set())
        self.assertEqual([self.ask(m) for m in M[:3]], [YES, YES, full(2)])
        row = self.db.read(f"{self.m.ACTIVATIONS}/{self.h}/{M[0]}")
        self.assertLess(abs(row["seen"] - time.time() * 1000), 5000)
        self.assertEqual(self.ask(M[2], "check"), full(2))
        got = self.mine()
        self.assertEqual(([d["place"] for d in got["devices"]], got["removals_left"], got["removals_from"]), ([True, True], 3, None))
        uid = self.app.accounts.uid_for(self.store.user(self.user))
        remote = f"{self.m.ROOT}/remote/{uid}"
        for m in M[:2]:
            self.db.write(f"{remote}/devices/{m}", {"on": True})
            self.db.write(f"{remote}/inbox/{m}", {"1-a": {"k": "say"}})
        self.db.write(f"{self.m.ROOT}/machines/{M[0]}", {"key_hash": self.h, "activated": "x"})
        self.db.write(f"{self.m.ROOT}/machines/{M[1]}", {"key_hash": "f" * 32, "activated": "x"})
        out = self.ok(self.take_off(M[0]))
        self.assertEqual((out["name"], out["removals_left"]), ("Computer " + M[0][:6].upper(), 2))
        self.assertEqual(self.rows(), {M[1]})
        for path in (f"{self.m.ROOT}/machines/{M[0]}", f"{remote}/devices/{M[0]}", f"{remote}/inbox/{M[0]}"):
            self.assertIsNone(self.db.read(path))
        self.assertIsNotNone(self.db.read(f"{remote}/devices/{M[1]}"))
        self.assertEqual(self.ask(M[0], "check"), {"ok": False, "reason": "removed"})
        self.activate(self.h, M[0])                               # it writes its row again from what it kept
        self.assertEqual(self.ask(M[0], "check"), {"ok": False, "reason": "removed"})
        self.assertEqual(self.rows(), {M[1]})
        self.assertEqual([self.ask(M[2]), self.ask(M[0])], [YES, full(2)])
        self.ok(self.take_off(M[1]))
        self.assertEqual(self.db.read(f"{self.m.ROOT}/machines/{M[1]}")["key_hash"], "f" * 32)   # about another licence
        self.assertEqual([self.ask(M[0]), self.ask(M[0], "check")], [YES, YES])
        self.assertEqual(self.ok(self.take_off(M[0]))["removals_left"], 0)
        code, no = self.take_off(M[2])
        self.assertEqual((code, no["error"]["code"]), (409, "removals_used"))
        self.assertIn("The next one from ", no["error"]["message"])
        self.assertIsNotNone(self.mine()["removals_from"])
        self.staff(M[2])                                          # an administrator has no limit
        self.assertEqual(self.rows(), set())
        self.assertEqual(self.mine()["removals_left"], 0)
        self.assertTrue(any("removed Computer" in r["summary"] for r in self.store.all("SELECT summary FROM audit")))

    def test_only_the_owner_with_a_fresh_sign_in(self):
        self.ask(M[0])
        _, other = self.person()
        self.ok(self.web.call("account", {"id_token": other}))
        self.refused(self.take_off(M[0], token=other), 404)
        self.refused(self.take_off(M[5]), 404)
        self.set(key_window_min=30)
        old = self.fake.token(phone=self.number, signed_in_ago=31 * 60)
        self.refused(self.take_off(M[0], token=old), 403, "sign_in_again")
        self.assertEqual(self.rows(), {M[0]})

    def test_the_last_place_has_one_winner(self):
        self.ask(M[0])
        for turn in range(3):
            with ThreadPoolExecutor(8) as pool:
                got = list(pool.map(self.ask, M[1:9]))
            self.assertEqual((got.count(YES), got.count(full(2))), (1, 7), got)
            self.assertEqual(len(self.rows()), 2)
            self.staff(M[1 + got.index(YES)])

    def test_a_smaller_plan_switches_nobody_off(self):
        self.ok(self.root.patch(f"/api/licenses/{self.h}", {"max_devices": 4}))
        self.assertEqual([self.ask(m) for m in M[:4]], [YES] * 4)
        self.ok(self.root.patch(f"/api/licenses/{self.h}", {"max_devices": 1}))
        self.assertEqual([self.ask(m, "check") for m in M[:5]], [YES] * 4 + [full(1)])
        lic = self.ok(self.root.get(f"/api/licenses/{self.h}?fresh=1"))["license"]
        self.assertEqual((lic["places"], lic["max_devices"]), (4, 1))
        for m in M[:3]:
            self.staff(m)
        self.assertEqual(self.ask(M[4]), full(1))
        self.staff(M[3])
        self.assertEqual(self.ask(M[4]), YES)

    def test_old_laptops_and_the_day_it_was_switched_on(self):
        for m in M[:3]:
            self.activate(self.h, m)
            time.sleep(0.01)
        self.assertEqual([self.ask(m, "check") for m in M[:3]], [YES, YES, full(2)])
        self.assertEqual([d["place"] for d in self.mine()["devices"]], [True, True, False])
        self.staff(M[0])
        self.assertEqual([self.ask(M[2], "check"), self.ask(M[3])], [YES, full(2)])
        for m in M[1:3]:
            self.staff(m)
        since = self.store.meta("places_since")
        self.addCleanup(self.store.set_meta, "places_since", since)
        for m in M[10:14]:
            self.activate(self.h, m)
        self.store.set_meta("places_since", int(time.time() * 1000) + 60000)
        self.assertEqual([self.ask(m, "check") for m in M[10:15]], [YES] * 4 + [full(2)])

    def test_blocked_and_licence_states(self):
        self.ask(M[0]), self.ask(M[1])
        self.staff(M[0], "block")
        self.assertEqual(self.ask(M[0]), {"ok": False, "reason": "blocked"})
        self.assertEqual(self.ask(M[2]), full(2))                 # it keeps its place until it is removed
        self.staff(M[0])
        self.assertEqual([self.ask(M[0]), self.ask(M[2])], [{"ok": False, "reason": "blocked"}, YES])
        self.staff(M[0], "unblock")
        self.assertEqual(self.ask(M[0], "check"), {"ok": False, "reason": "removed"})
        for action, why in (("suspend", "blocked"), ("resume", None), ("revoke", "revoked"), ("unrevoke", None)):
            self.app.backend.console("license", action, self.h)
            self.assertEqual(self.ask(M[1]), {"ok": False, "reason": why} if why else YES)
        self.ok(self.root.patch(f"/api/licenses/{self.h}", {"expires": "2026-01-01"}))
        self.assertEqual(self.ask(M[1]), {"ok": False, "reason": "expired"})

    def note(self, m, h=None):
        self.db.write(f"{self.m.ROOT}/machines/{m}", {"key_hash": h or self.h, "activated": "x"})

    def noted(self, *ms):
        return [m for m in ms if self.db.read(f"{self.m.ROOT}/machines/{m}")]

    def limit(self, n):
        self.ok(self.root.patch(f"/api/licenses/{self.h}", {"max_devices": n}))

    def test_a_computer_without_a_place_loses_its_note(self):
        self.limit(1)
        self.ask(M[0])
        for m in M[1:4]:
            self.activate(self.h, m)
            self.note(m)
        self.note(M[0])
        self.note(M[3], "f" * 32)
        self.assertEqual(self.ask(M[1], "check"), full(1))
        self.assertEqual(self.noted(*M[:4]), [M[0], M[3]])         # M[3]: about another licence
        self.note(M[5])
        self.assertEqual(self.ask(M[5]), full(1))
        self.assertEqual(self.noted(M[5]), [])

    def test_waiting_or_removed_is_not_activated(self):
        self.limit(1)
        self.ask(M[0])
        self.activate(self.h, M[1])
        holds = self.app.accounts._activated
        self.assertEqual([holds(self.h, m) for m in M[:3]], [True, False, False])
        self.staff(M[0])
        self.activate(self.h, M[0])
        self.assertFalse(holds(self.h, M[0]))

    def test_a_key_typed_without_an_answer(self):
        self.ask(M[0])
        self.staff(M[0])
        time.sleep(2)
        self.assertEqual(self.ask(M[0], typed_ago=60), {"ok": False, "reason": "removed"})
        self.assertEqual(self.ask(M[0], typed_ago=0), YES)
        for odd in ({"typed_ago": "5"}, {"typed_ago": -1}, {"typed_ago": True}, {"changing": "yes"}):
            self.assertEqual(self.ask(M[0], status=400, **odd), "bad_request")

    def test_a_computer_without_a_number_of_its_own(self):
        self.limit(1)
        self.assertEqual([self.ask(m, changing=True) for m in M[:4]], [YES] * 4)
        self.assertEqual(self.rows(), {M[3]})
        self.assertEqual(self.ask(M[2], "check", changing=True), full(1))
        self.assertEqual(self.ask(M[5]), full(1))
        row = f"{self.m.ACTIVATIONS}/{self.h}/{M[3]}"
        self.db.write(row, dict(self.db.read(row), seen=int(time.time() * 1000) - 3 * 86400000))
        self.db.write(f"{self.m.ROOT}/presence/{self.h}/{M[3]}", {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "version": "1"})
        self.assertEqual(self.ask(M[5]), full(1))                  # it is in use
        self.db.write(f"{self.m.ROOT}/presence/{self.h}/{M[3]}", None)
        self.assertEqual(self.ask(M[5]), YES)                      # quiet for three days
        self.assertEqual(self.rows(), {M[5]})
        self.assertEqual(self.ask(M[6], changing=True), full(1))   # an ordinary one never gives way
        self.staff(M[5])
        with ThreadPoolExecutor(8) as pool:
            self.assertEqual(list(pool.map(lambda m: self.ask(m, changing=True), M[6:14])), [YES] * 8)
        self.assertEqual(len(self.rows()), 1)
        self.limit(3)
        for m in M[14:16]:
            self.ask(m, changing=True)
        self.limit(1)
        self.assertEqual(self.ask(M[16], changing=True), YES)      # one for one, never one more
        self.assertEqual(len(self.rows()), 3)

    def test_seen_on_the_website_before_the_number_got_smaller(self):
        self.limit(3)
        for m in M[:3]:
            self.activate(self.h, m)
        self.mine()
        self.db.write(f"{self.m.LICENSES}/{self.h}/max_devices", 1)
        self.assertEqual([self.ask(m, "check") for m in M[:4]], [YES] * 3 + [full(1)])

    def test_no_answer_is_never_a_verdict(self):
        self.ask(M[0])
        self.db.set_rules(deny_read=["spectranox/activations"])
        try:
            self.backend.forget()
            code, out = self.web.call("device-place", {"action": "check", "key_hash": self.h, "machine": M[0],
                                                       "token": account_token(self.backend.key_of(self.h), self.m.canonical_key)})
            self.assertGreaterEqual(code, 500)
            self.assertNotIn("ok", out)
        finally:
            self.db.set_rules()
            self.backend.forget()
        self.assertEqual(self.ask(M[0], "check"), YES)

    def test_one_computer_cannot_flood(self):
        self.app.places.by_device = security.Throttle(3, 300)
        self.assertEqual([self.ask(M[0], "check") for _ in range(3)], [ROOM] * 3)
        self.assertEqual(self.ask(M[0], "check", 429), "throttled")
        self.assertEqual(self.ask(M[1], "check"), ROOM)


if __name__ == "__main__":
    unittest.main()
