#!/usr/bin/env python3
"""How the console looks and is arranged: what the organisation sets for everyone, and what each
administrator arranges for themself (kept on the server, so it follows them to every device)."""
from __future__ import annotations

import json
import unittest

from harness import Case


class Appearance(Case):
    def test_the_sign_in_page_gets_names_and_colours_and_nothing_else(self):
        visitor = self.browser()
        body = self.ok(visitor.get("/api/appearance"))
        self.assertEqual(set(body), {"appearance"})
        self.assertEqual(set(body["appearance"]), {"product", "organisation", "theme", "mode", "accent", "signin_note",
                                                   "support"})
        self.assertEqual(body["appearance"]["product"], "Admin Center")
        session = self.ok(visitor.get("/api/session"))
        self.assertFalse(session["authenticated"])
        self.assertEqual(session["appearance"], body["appearance"])
        self.assertNotIn("prefs", session)

    def test_a_super_administrator_sets_it_for_everyone(self):
        saved = self.ok(self.root.put("/api/settings/appearance", {
            "product": "  Security   Console ", "organisation": "Acme Labs", "theme": "emerald", "mode": "dark",
            "accent": "#12AB9F", "signin_note": "Authorised staff only.\nEvery sign-in is logged.",
            "support": "it-help@acme.example"}))["appearance"]
        self.assertEqual(saved["product"], "Security   Console")
        self.assertEqual((saved["organisation"], saved["theme"], saved["mode"], saved["accent"]),
                         ("Acme Labs", "emerald", "dark", "#12ab9f"))
        self.assertEqual(saved["signin_note"], "Authorised staff only. Every sign-in is logged.")    # one line
        self.assertEqual(self.ok(self.browser().get("/api/appearance"))["appearance"], saved)
        entry = self.ok(self.root.get("/api/audit?action=settings.appearance"))["entries"][0]
        self.assertIn("theme", entry["summary"])
        # what is not a known choice keeps what was there; an empty name goes back to the built-in one
        again = self.ok(self.root.put("/api/settings/appearance", {
            "theme": "<script>", "mode": "neon", "accent": "red", "product": "   "}))["appearance"]
        self.assertEqual((again["theme"], again["mode"], again["accent"], again["product"]),
                         ("emerald", "dark", "", "Admin Center"))
        self.assertEqual(again["organisation"], "Acme Labs")                # what was not sent stays

    def test_only_who_manages_settings_may_change_it(self):
        for role in ("license_admin", "policy_admin", "helpdesk", "auditor"):
            client = self.admin(role)
            self.refused(client.put("/api/settings/appearance", {"product": "Mine"}), 403, "forbidden")
        self.refused(self.browser().put("/api/settings/appearance", {"product": "Mine"}), 401)


class OwnArrangement(Case):
    def test_it_is_kept_on_the_server_for_each_administrator(self):
        session = self.root.refresh()
        self.assertEqual(session["prefs"]["density"], "comfortable")
        self.assertIn("indigo", [t["id"] for t in session["choices"]["themes"]])
        mine = {"theme": "midnight", "mode": "dark", "accent": "#FF6600", "density": "compact", "text": "large",
                "width": "full", "sidebar": "rail", "motion": "reduced",
                "nav": {"order": ["home", "security", "licenses"], "hidden": ["catalog"], "bar": ["home", "devices"]},
                "home": {"order": ["alerts", "licences"], "hidden": ["shortcuts"]},
                "tables": {"licenses": {"hidden": ["created"], "size": 25}}}
        saved = self.ok(self.root.put("/api/account/prefs", {"prefs": mine}))["prefs"]
        self.assertEqual(saved, dict(mine, accent="#ff6600"))
        # another browser of the same administrator (their phone) gets the same arrangement
        phone = self.browser()
        self.ok(phone.login(self.root_email))
        self.assertEqual(phone.refresh()["prefs"], saved)
        self.assertEqual(self.ok(phone.get("/api/account/prefs"))["prefs"], saved)
        # and another administrator has their own
        other = self.admin("helpdesk")
        self.assertEqual(other.refresh()["prefs"]["theme"], "")
        self.ok(other.put("/api/account/prefs", {"prefs": {"theme": "crimson"}}))
        self.assertEqual(self.root.refresh()["prefs"]["theme"], "midnight")

    def test_one_part_can_be_changed_without_sending_the_rest(self):
        self.ok(self.root.put("/api/account/prefs", {"prefs": {"theme": "slate", "nav": {"hidden": ["reports"]}}}))
        after = self.ok(self.root.put("/api/account/prefs", {"merge": {"mode": "dark", "nav": {"order": ["home", "users"]}}}))["prefs"]
        self.assertEqual((after["theme"], after["mode"]), ("slate", "dark"))
        self.assertEqual(after["nav"], {"order": ["home", "users"], "hidden": ["reports"], "bar": []})
        self.assertEqual(self.ok(self.root.delete("/api/account/prefs"))["prefs"]["theme"], "")
        self.assertEqual(self.root.refresh()["prefs"]["nav"]["hidden"], [])

    def test_only_known_choices_are_kept(self):
        bad = {"theme": "hacker", "mode": "disco", "accent": "javascript:alert(1)", "density": "tiny", "text": 14,
               "width": ["full"], "sidebar": None, "motion": "wild", "extra": {"x": 1},
               "nav": {"order": ["home", "../../etc", "<img src=x>", "Users", "home", 7, "ok_id-2"], "hidden": "all",
                       "bar": ["a", "b", "c", "d", "e", "f"]},
               "home": "everything",
               "tables": {"licenses": {"hidden": ["created", "DROP TABLE"], "size": 33},
                          "bad name": {"size": 25}, "users": "wide", "devices": {"size": 100}}}
        saved = self.ok(self.root.put("/api/account/prefs", {"prefs": bad}))["prefs"]
        self.assertEqual((saved["theme"], saved["mode"], saved["accent"]), ("", "", ""))
        self.assertEqual((saved["density"], saved["text"], saved["width"], saved["sidebar"], saved["motion"]),
                         ("comfortable", "normal", "centered", "open", "full"))
        self.assertEqual(saved["nav"], {"order": ["home", "ok_id-2"], "hidden": [], "bar": ["a", "b", "c", "d"]})
        self.assertEqual(saved["home"], {"order": [], "hidden": []})
        self.assertEqual(saved["tables"], {"licenses": {"hidden": ["created"]}, "devices": {"size": 100}})
        self.assertNotIn("extra", saved)
        text = json.dumps(saved)
        for piece in ("script", "javascript", "<", "DROP"):
            self.assertNotIn(piece, text)
        self.refused(self.root.put("/api/account/prefs", {"nothing": 1}), 400, "bad_request")

    def test_what_is_kept_has_a_size_limit(self):
        tables = {f"table{i}": {"hidden": [f"column_with_a_long_name_number_{j:03d}" for j in range(30)]}
                  for i in range(40)}
        self.refused(self.root.put("/api/account/prefs", {"prefs": {"tables": tables}}), 413, "too_large")

    def test_a_signed_out_browser_gets_nothing(self):
        visitor = self.browser()
        self.refused(visitor.get("/api/account/prefs"), 401)
        self.refused(visitor.put("/api/account/prefs", {"prefs": {"theme": "slate"}}), 401)


if __name__ == "__main__":
    unittest.main()
