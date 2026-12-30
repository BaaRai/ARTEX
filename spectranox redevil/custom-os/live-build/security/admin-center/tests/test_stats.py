#!/usr/bin/env python3
"""The figures behind the graphs: every figure is counted per local day of the administrator,
keeps its parts in a fixed order, and is sent only to a role that may see what it counts."""
from __future__ import annotations

import secrets
import time
import unittest
from datetime import datetime, timezone

from harness import MACHINE_A, MACHINE_B, Case

from acenter import stats

IST = 330            # India: 5 h 30 min east of UTC
NEW_YORK = -300


def iso(t: float) -> str:
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def local_noon(days_ago: int, tz: int = IST, now: float | None = None) -> str:
    """The moment it was noon, local time, so many days ago: far from either midnight."""
    now = time.time() if now is None else now
    today = int((now + tz * 60) // 86400)
    return iso((today - days_ago) * 86400 + 12 * 3600 - tz * 60)


class Days(unittest.TestCase):
    NOW = datetime(2026, 12, 23, 0, 10, tzinfo=timezone.utc).timestamp()     # 05:40 on the 23rd in India

    def test_a_day_runs_from_local_midnight_to_midnight(self):
        w = stats.Window(7, IST, now=self.NOW)
        self.assertEqual(w.labels[-1], "2026-12-23")
        self.assertEqual(w.labels[0], "2026-12-17")
        self.assertEqual(len(w.labels), 7)
        self.assertEqual(w.since, "2026-12-16T18:30:00Z")                        # midnight of the 17th in India
        self.assertEqual(w.index("2026-12-22T18:29:59Z"), 5)                     # 23:59:59 on the 22nd
        self.assertEqual(w.index("2026-12-22T18:30:00Z"), 6)                     # midnight: the 23rd
        self.assertEqual(w.index("2026-12-23T00:00:00+05:30"), 6)               # the same moment, written in India
        self.assertIsNone(w.index("2026-12-16T18:29:59Z"))                       # before the first day
        self.assertIsNone(w.index("2026-12-23T18:30:00Z"))                       # tomorrow there
        earlier = w.before()                                                     # the week before, to compare with
        self.assertEqual((earlier.labels[0], earlier.labels[-1]), ("2026-12-10", "2026-12-16"))
        self.assertEqual(earlier.since, "2026-12-09T18:30:00Z")
        self.assertEqual(earlier.index("2026-12-16T18:29:59Z"), 6)
        self.assertIsNone(earlier.index("2026-12-16T18:30:00Z"))

    def test_the_same_moment_falls_on_another_day_elsewhere(self):
        utc = stats.Window(7, 0, now=self.NOW)
        self.assertEqual(utc.labels[-1], "2026-12-23")
        self.assertEqual(utc.index("2026-12-22T18:30:00Z"), 5)                   # still the 22nd in London
        ny = stats.Window(7, NEW_YORK, now=self.NOW)
        self.assertEqual(ny.labels[-1], "2026-12-22")                            # 19:10 on the 22nd in New York
        self.assertEqual(ny.index("2026-12-22T18:30:00Z"), 6)

    def test_what_a_stored_moment_may_look_like(self):
        w = stats.Window(30, IST, now=self.NOW)
        day = w.labels.index
        self.assertEqual(w.index("2026-12-20"), day("2026-12-20"))               # a date alone is that day
        self.assertEqual(w.index("2026-12-20T10:00:00.123456Z"), day("2026-12-20"))
        self.assertEqual(w.index("2026-12-20 10:00"), day("2026-12-20"))         # no zone: UTC
        self.assertEqual(w.index(datetime(2026, 12, 20, 10, tzinfo=timezone.utc).timestamp()), day("2026-12-20"))
        self.assertEqual(w.index(datetime(2026, 12, 20, 10, tzinfo=timezone.utc).timestamp() * 1000), day("2026-12-20"))
        for bad in ("", "yesterday", "2026-02-30T00:00:00Z", "2026-12-20T25:00:00Z", True, None, {}, "2026-12-20Tx"):
            self.assertIsNone(w.index(bad), bad)

    def test_parts_keep_their_order_and_other_only_when_needed(self):
        w = stats.Window(7, 0, now=self.NOW)
        parts = (("a", "A", ("a",)), ("b", "B", ("b", "bb")))
        rows = [("2026-12-23T01:00:00Z", "b", 2), ("2026-12-23T02:00:00Z", "bb", 1), ("2026-12-20T00:00:00Z", "a", 1)]
        got = stats.count(w, rows, parts, other=True)
        self.assertEqual([s["id"] for s in got], ["a", "b"])                    # nothing else: no Other
        self.assertEqual(got[1]["values"][-1], 3)
        self.assertEqual(got[0]["values"][w.labels.index("2026-12-20")], 1)
        got = stats.count(w, rows + [("2026-12-23T03:00:00Z", "gone", 4)], parts, other=True)
        self.assertEqual([s["id"] for s in got], ["a", "b", "other"])
        self.assertEqual(got[2]["values"][-1], 4)
        self.assertEqual(stats.count(w, [], parts)[0]["values"], [0] * 7)        # an empty part is still sent


class Figures(Case):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        assert cls.root.elevate()[0] == 200
        assert cls.root.post("/api/settings/init")[0] == 200

    def get(self, client=None, **query):
        query.setdefault("tz", str(IST))
        path = "/api/stats?" + "&".join(f"{k}={v}" for k, v in query.items())
        return (client or self.root).get(path)

    def figure(self, name, **query) -> dict:
        return self.ok(self.get(figures=name, **query))["figures"][name]

    def series(self, name, **query) -> dict:
        return {s["id"]: s["values"] for s in self.figure(name, **query)["series"]}

    def spend(self, key_hash, when, amount, edition="student", machine=MACHINE_A):
        self.store.run("INSERT INTO credit_spends (ts, day, hash, machine, kind, item, amount, balance, edition, nonce) "
                       "VALUES (?, ?, ?, ?, 'tools', 'run_nmap', ?, 0, ?, ?)",
                       (when, when[:10], key_hash, machine, amount, edition, secrets.token_hex(8)))

    def test_alerts_by_severity_on_their_own_day(self):
        before = self.series("alerts", days="7")
        week_before = self.figure("alerts", days="7")["before"]
        for when, severity in ((local_noon(0), "critical"), (local_noon(0), "high"), (local_noon(2), "medium"),
                               (local_noon(3), "low"), (local_noon(3), "info"), (local_noon(9), "critical")):
            self.store.run("INSERT INTO soc_alerts (id, rule, dedup, severity, title, first_seen, last_seen) "
                           "VALUES (?, 'test', ?, ?, 'Test alert', ?, ?)",
                           (secrets.token_hex(6), secrets.token_hex(6), severity, when, when))
        body = self.ok(self.get(figures="alerts", days="7"))
        self.assertEqual(len(body["days"]), 7)
        fig = body["figures"]["alerts"]
        self.assertEqual([(s["id"], s["label"]) for s in fig["series"]],
                         [("urgent", "Critical or high"), ("medium", "Medium"), ("low", "Low or info")])
        got = {s["id"]: s["values"] for s in fig["series"]}
        self.assertEqual(got["urgent"][-1] - before["urgent"][-1], 2)
        self.assertEqual(got["medium"][-3] - before["medium"][-3], 1)
        self.assertEqual(got["low"][-4] - before["low"][-4], 2)
        self.assertEqual(sum(got["urgent"]) - sum(before["urgent"]), 2)          # nine days ago is outside a week
        self.assertEqual(fig["before"] - week_before, 1)                         # ... and inside the week before it
        self.assertEqual(fig["total"], sum(sum(v) for v in got.values()))
        ranking = {r["id"]: r for r in fig["top"]}                               # which rules fired most
        self.assertEqual(ranking["test"]["label"], "Test alert")
        self.assertGreaterEqual(ranking["test"]["value"], 5)
        self.assertEqual([r["value"] for r in fig["top"]], sorted((r["value"] for r in fig["top"]), reverse=True))

    def test_credits_by_edition_and_for_one_licence(self):
        a = self.issue(1, "security")[0]["hash"]
        b = self.issue(1, "enterprise")[0]["hash"]
        before = self.series("credits")
        self.spend(a, local_noon(1), 5, "security")
        self.spend(a, local_noon(1), 2, "security")
        self.spend(b, local_noon(0), 7, "enterprise")
        fig = self.figure("credits")
        self.assertEqual([(s["id"], s["label"]) for s in fig["series"]],          # every edition, cheapest first
                         [("student", "Free Edition"), ("security", "Security Edition"),
                          ("enterprise", "Ultimate Security Edition")])
        got = {s["id"]: s["values"] for s in fig["series"]}
        self.assertEqual(got["security"][-2] - before["security"][-2], 7)
        self.assertEqual(got["enterprise"][-1] - before["enterprise"][-1], 7)
        one = self.series("credits", license=a)
        self.assertEqual(list(one), ["all"])                                     # one licence: one series
        self.assertEqual(sum(one["all"]), 7)
        ranking = self.figure("credits", license=a)["top"]                       # what the credits went on
        self.assertEqual(ranking[0]["id"], "tools:run_nmap")
        self.assertEqual(ranking[0]["value"], 7)
        self.assertEqual(ranking[0]["uses"], 2)                                  # two uses made those 7 credits
        self.assertNotEqual(ranking[0]["label"], "run_nmap")                     # its name, not its id
        self.spend(b, local_noon(0), 3, "retired")                               # an edition that is gone
        self.assertEqual(self.series("credits")["other"][-1], 3)
        self.assertEqual(self.series("credits", license=b)["all"][-1], 10)      # 7 + 3, whatever the edition

    def test_devices_added_by_the_licence_s_edition(self):
        lic = self.issue(1, "security")[0]["hash"]
        before = self.series("devices")
        self.activate(lic, MACHINE_A, when=local_noon(4))
        self.activate(lic, MACHINE_B, when=local_noon(0))
        got = self.series("devices", fresh="1")
        self.assertEqual(got["security"][-5] - before["security"][-5], 1)
        self.assertEqual(got["security"][-1] - before["security"][-1], 1)
        self.assertEqual(sum(self.series("devices", license=lic, fresh="1")["all"]), 2)

    def test_licences_accounts_free_licences_and_audit(self):
        lic_before, acc_before, free_before = self.series("licences"), self.series("accounts"), self.series("free")
        self.issue(2, "student")
        self.ok(self.root.post("/api/users", {"name": "Graph Person", "email": "graph@example.test"}))
        self.store.add_free_claim(secrets.token_hex(16), "u_test", secrets.token_hex(16), local_noon(0)[:10])
        lic, acc, free = self.series("licences", fresh="1"), self.series("accounts"), self.series("free")
        self.assertEqual(lic["student"][-1] - lic_before["student"][-1], 2)
        self.assertEqual(acc["admin"][-1] - acc_before["admin"][-1], 1)
        self.assertEqual(list(acc), ["device", "website", "admin"])
        self.assertEqual(free["free"][-1] - free_before["free"][-1], 1)
        helpdesk = self.admin("helpdesk")
        audit_before = self.series("audit")
        self.refused(helpdesk.post("/api/admins", {"email": "x@spectranox.test", "name": "X", "role": "auditor"}), 403)
        audit = self.series("audit")
        self.assertEqual(list(audit), ["ok", "denied", "failed"])
        self.assertEqual(audit["denied"][-1] - audit_before["denied"][-1], 1)

    def test_security_events_from_the_console(self):
        before = self.series("events")
        stranger = self.browser()
        stranger.login(self.root_email, "not the password")
        fig = self.figure("events")
        got = {s["id"]: s["values"] for s in fig["series"]}
        self.assertEqual(got["medium"][-1] - before["medium"][-1], 1)            # a refused sign-in
        self.assertIn("access", [r["id"] for r in fig["top"]])                   # by area, with its name
        self.assertTrue(all(r["label"] != r["id"] for r in fig["top"] if r["id"] in ("access", "account")))

    def test_a_role_gets_only_what_it_may_see(self):
        helpdesk = self.admin("helpdesk")
        body = self.ok(self.get(helpdesk, figures="alerts,audit,credits"))
        self.assertEqual(sorted(body["figures"]), ["alerts", "credits"])
        self.assertEqual(body["denied"], ["audit"])
        self.refused(self.browser().get("/api/stats?figures=alerts"), 401, "signed_out")

    def test_what_is_refused(self):
        lic = self.issue(1)[0]["hash"]
        for query, words in (({"figures": "alerts,weather"}, "Unknown figure: weather"),
                             ({"figures": ""}, "Name the figures"),
                             ({"figures": "alerts", "days": "10"}, "days must be 7, 14, 30 or 90"),
                             ({"figures": "alerts", "days": "-7"}, "days must be"),
                             ({"figures": "alerts", "tz": "900"}, "tz must be"),
                             ({"figures": "alerts", "tz": "abc"}, "tz must be"),
                             ({"figures": "credits", "license": "nothex"}, "license must be a licence hash"),
                             ({"figures": "alerts", "license": lic}, "cannot be counted for one licence")):
            error = self.refused(self.get(**query), 400, "bad_request")
            self.assertIn(words, error["message"], query)

    def test_every_period_and_the_same_figure_once(self):
        for days in stats.RANGES:
            body = self.ok(self.get(figures="audit,audit", days=str(days)))
            self.assertEqual(list(body["figures"]), ["audit"])
            self.assertEqual(len(body["days"]), days)
            self.assertTrue(all(len(s["values"]) == days for s in body["figures"]["audit"]["series"]))
            self.assertEqual(body["tz"], IST)


if __name__ == "__main__":
    unittest.main()
