#!/usr/bin/env python3
"""A trial run of the Admin Center on this PC, with sample data.

    python trial.py [--port 8771] [--site-file FILE] [--vouch] [--keep-password FILE]

Nothing here touches the real licence database, the real signing key or the real ledger: it
starts the stand-in database in this process, makes a throwaway key in a temporary folder,
fills in sample organisations, users, licences and devices the way administrators and devices
would, and serves the console on 127.0.0.1. The sign-in for the trial is printed at the start.
Everything is deleted when the script stops.

The website connection is open in the trial, with a stand-in for Firebase sign-in on this PC
(fakefirebase.py), or with --vouch the way a website that verifies phone numbers itself (a
WhatsApp code) works: it vouches for each person in its signed request. --site-file writes what a
website under development needs to talk to this trial (address, key, secret, and with Firebase
where to get test sign-ins). See ../SITE-API.md.
"""
from __future__ import annotations

import argparse
import atexit
import hashlib
import json
import random
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import fakefirebase                                        # noqa: E402
import harness                                             # noqa: E402
from harness import Client, accounts, mockdb, server_mod   # noqa: E402
from siteclient import Website                             # noqa: E402
from acenter import api3, soc as soc_mod                   # noqa: E402
from acenter.app import App                                # noqa: E402
from acenter.backend import Backend                        # noqa: E402
from acenter.store import Store                            # noqa: E402

EMAIL = "admin@trial.local"


def iso(days_ago: float = 0.0) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")


def machine(n: int) -> str:
    """The n-th sample device ID: 24 hex digits, as a device's hardware hash looks."""
    return hashlib.sha256(f"spectranox-trial-device-{n}".encode()).hexdigest()[:24]


class Seeder:
    def __init__(self, base, db, backend, password):
        self.c = Client(base)
        self.db, self.backend, self.m = db, backend, backend.mod
        status, body = self.c.login(EMAIL, password)
        assert status == 200, body

    def call(self, method, path, body=None):
        status, out = self.c.call(method, path, body)
        if status == 403 and out.get("error", {}).get("code") == "elevation_required":
            self.c.post("/api/session/elevate", {"password": self.password})
            status, out = self.c.call(method, path, body)
        assert status == 200, (method, path, status, out)
        return out

    def activate(self, key_hash, mach, version="1.0.0", days_ago=3.0, checkin=0.05, mode="offline", tier="4b", scope=None):
        m = self.m
        self.db.write(f"{m.ACTIVATIONS}/{key_hash}/{mach}", {
            "machine": mach, "activated": iso(days_ago), "seen": int((time.time() - days_ago * 86400) * 1000),
            "product": "Spectranox Security OS", "version": version})
        self.db.write(f"{m.ROOT}/machines/{mach}", {"key_hash": key_hash, "activated": iso(days_ago)})
        if checkin is not None:
            rec = {"ts": iso(checkin), "version": version, "edition": "student", "mode": mode, "tier": tier, "live": False}
            if scope:
                rec["scope"] = scope
            self.db.write(f"{m.PRESENCE}/{key_hash}/{mach}", rec)
        self.backend.forget()

    def event(self, kind, mach, detail, days_ago=0.2, version="1.0.0"):
        stamp = datetime.now(timezone.utc) - timedelta(days=days_ago)
        eid = f"{mach}-{stamp.strftime('%Y%m%dT%H%M%SZ')}-{secrets.token_hex(3)}"
        self.db.write(f"{self.m.EVENTS}/{kind}/{eid}", {
            "kind": kind, "machine": mach, "ts": stamp.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "product": "Spectranox Security OS", "version": version, "detail": json.dumps(detail)})

    def use(self, key, mach, kind, item):
        """What a device asks when something that costs credits starts."""
        status, out = Client(self.c.base).call("POST", "/device/v1/credits/spend", {
            "key_hash": self.m.key_hash(key), "machine": mach, "kind": kind, "item": item,
            "token": accounts.account_token(key, self.m.canonical_key), "nonce": secrets.token_hex(16)})
        assert status == 200, (kind, item, status, out)

    def register(self, key, mach, name, email, phone):
        body = {"key_hash": self.m.key_hash(key), "machine": mach, "name": name, "email": email, "phone": phone,
                "token": accounts.account_token(key, self.m.canonical_key),
                "verifier": accounts.password_verifier("Trial-User-Password-1", email)}
        status, out = Client(self.c.base).call("POST", "/device/v1/account/register", body)
        assert status == 200, out

    def run(self, password):
        self.password = password
        call = self.call
        call("POST", "/api/settings/init")
        # The website's own pages: a person's licences at portal/security-os (sign-in needed),
        # requests for a paid edition, more credits and help at portal/support.
        call("PUT", "/api/settings/endpoints", {"endpoints": dict(WEBSITE_PAGES)})
        college = call("POST", "/api/orgs", {"name": "Vidya Institute of Technology", "kind": "college",
                                             "contact_name": "Dr. Meera Iyer", "contact_email": "meera.iyer@vidya.example"})["org"]
        company = call("POST", "/api/orgs", {"name": "Northwind Security Pvt Ltd", "kind": "company",
                                             "contact_name": "Arjun Menon", "contact_email": "arjun@northwind.example"})["org"]
        batch = call("POST", "/api/groups", {"name": "Batch 12 exam lab", "org_id": college["id"],
                                             "description": "Final-year students, campus lab"})["group"]
        red = call("POST", "/api/groups", {"name": "Red team", "org_id": company["id"],
                                           "description": "Client engagements"})["group"]
        call("PUT", "/api/guardrails/layer", {"layer": {
            "policy": {"mode": "blocklist", "block": ["*.gov", "*.mil", "*.gov.in"], "report_violations": True,
                       "note": "Scan only systems you have written permission to test."},
            "guardrails": {"tools": {"manage_packages": "ask"}, "locks": {"audit_log": True, "offensive_filter": True}}}})
        call("PUT", f"/api/groups/{batch['id']}/layer", {"layer": {
            "policy": {"mode": "allowlist", "allow": ["lab.vidya.example", "10.20.0.0/16"], "enforcement": "tools",
                       "note": "Exam lab: scan only the lab range."},
            "guardrails": {"tools": {"run_system_command": "ask", "web_search_and_download": "deny"},
                           "limits": {"max_tool_calls_per_session": 40}, "locks": {"guardrails_on": True}},
            "features": {"ai.cloud": False, "ai.byo": False}, "config": {"diagnostics": "errors"}}})
        call("PUT", f"/api/groups/{red['id']}/layer", {"layer": {
            "policy": {"mode": "blocklist", "block": ["=payments.client.example"], "enforcement": "tools"}}})
        # Sample rules for the editions, so the pages show what a level of their own looks like:
        # the Free Edition is limited, the Security Edition a little, the Ultimate one not at all.
        call("PUT", "/api/guardrails/editions/student", {
            "features": {"ctf": False},
            "layer": {"guardrails": {"tools": {"manage_packages": "deny", "run_system_command": "ask",
                                               "schedule_automation": "deny", "desktop_control": "ask"},
                                     "limits": {"max_tool_calls_per_session": 60},
                                     "note": "Not part of the Free Edition. Upgrade to use it."},
                      "config": {"update_channel": "stable"}}})
        call("PUT", "/api/guardrails/editions/security", {
            "layer": {"guardrails": {"tools": {"schedule_automation": "ask"}}}})

        students = call("POST", "/api/licenses", {"count": 8, "edition": "student", "credits": 100, "label": "Batch 12",
                                                  "expires": (datetime.now(timezone.utc) + timedelta(days=190)).strftime("%Y-%m-%d"),
                                                  "org_id": college["id"], "group_id": batch["id"]})["licenses"]
        team = call("POST", "/api/licenses", {"count": 3, "edition": "security", "credits": 2500, "label": "Northwind red team",
                                              "org_id": company["id"], "group_id": red["id"]})["licenses"]
        ent = call("POST", "/api/licenses", {"count": 1, "edition": "enterprise", "credits": 12000,
                                             "label": "Northwind SOC", "org_id": company["id"]})["licenses"][0]
        solo = call("POST", "/api/licenses", {"count": 1, "edition": "student", "label": "Order 1042",
                                              "expires": (datetime.now(timezone.utc) + timedelta(days=9)).strftime("%Y-%m-%d")})["licenses"][0]
        old = call("POST", "/api/licenses", {"count": 1, "edition": "student", "label": "Order 0871 (refunded)"})["licenses"][0]

        people = [("Asha Rao", "asha.rao@vidya.example", "+919876543210"), ("Rohit Verma", "rohit.verma@vidya.example", "+919812345678"),
                  ("Fatima Sheikh", "fatima.s@vidya.example", "+919900112233"), ("Karthik Nair", "karthik.n@vidya.example", "+919845012345"),
                  ("Sneha Patil", "sneha.patil@vidya.example", "+919922334455")]
        n = 0
        for i, lic in enumerate(students):
            mach = machine(n)
            n += 1
            if i < 6:
                self.activate(lic["hash"], mach, version="1.0.0" if i % 3 else "1.0.1",
                              days_ago=20 - i, checkin=[0.02, 0.1, 0.4, 3.5, 12.0, None][i], scope="ok" if i < 4 else None)
            if i < 5:
                self.register(lic["key"], mach, *people[i])
        # one student licence used on two machines (limit 1)
        extra = machine(n)
        n += 1
        self.activate(students[1]["hash"], extra, days_ago=1.5, checkin=0.3)
        team_people = [("Arjun Menon", "arjun@northwind.example", "+914422334455"), ("Priya D'Souza", "priya@northwind.example", "+919000111222")]
        team_machines = []
        for i, lic in enumerate(team):
            for j in range(2 if i == 0 else 1):
                mach = machine(n)
                n += 1
                team_machines.append((lic, mach))
                self.activate(lic["hash"], mach, version="1.0.1", days_ago=40 - i * 3 - j, checkin=0.01 + i * 0.2, mode="online", tier="24b", scope="ok")
        self.register(team[0]["key"], team_machines[0][1], *team_people[0])
        self.register(team[1]["key"], team_machines[2][1], *team_people[1])
        soc = [machine(n + k) for k in range(3)]
        n += 3
        for k, mach in enumerate(soc):
            self.activate(ent["hash"], mach, version="1.0.1", days_ago=60 - k, checkin=0.03 * (k + 1), mode="online", tier="48b", scope="ok")
        self.register(ent["key"], soc[0], "Dev Kapoor", "dev.kapoor@northwind.example", "+919811122233")
        solo_m = machine(n)
        n += 1
        self.activate(solo["hash"], solo_m, days_ago=350, checkin=9.0)
        self.register(solo["key"], solo_m, "Ishaan Gupta", "ishaan.g@example.com", "+919711223344")

        call("PATCH", f"/api/devices/{students[0]['hash']}/{machine(0)}", {"name": "Lab PC 01", "notes": "Room 204, row A"})
        call("PATCH", f"/api/devices/{students[1]['hash']}/{machine(1)}", {"name": "Lab PC 02"})
        call("PATCH", f"/api/devices/{ent['hash']}/{soc[0]}", {"name": "SOC analyst 1"})
        call("PUT", f"/api/devices/{students[0]['hash']}/{machine(0)}/layer", {"layer": {
            "guardrails": {"tools": {"manage_packages": "deny"}, "limits": {"max_tool_calls_per_session": 15},
                           "note": "Exam machine: ask your instructor."},
            "policy": {"block": ["=grades.vidya.example"]}}})
        call("PUT", f"/api/licenses/{ent['hash']}/layer", {"layer": {"config": {"update_channel": "beta"},
                                                                     "policy": {"report_violations": True}}})
        call("POST", f"/api/devices/{team[0]['hash']}/{team_machines[1][1]}/state", {"action": "block", "reason": "Laptop reported lost"})
        call("POST", f"/api/licenses/{students[6]['hash']}/state", {"action": "suspend", "reason": "Fee not paid"})
        call("POST", f"/api/licenses/{old['hash']}/state", {"action": "revoke", "reason": "Refunded on request"})
        call("POST", f"/api/licenses/{team[2]['hash']}/state", {"action": "cancel",
             "period_end": (datetime.now(timezone.utc) + timedelta(days=24)).strftime("%Y-%m-%d")})
        # Two OS administrators: one licence that works, and one that is suspended.
        call("PUT", f"/api/licenses/{ent['hash']}/os-admin", {"on": True})
        call("PUT", f"/api/licenses/{students[6]['hash']}/os-admin", {"on": True})
        call("POST", f"/api/licenses/{ent['hash']}/credits", {"op": "remove", "amount": 1840, "note": "Usage correction"})
        # Sample prices and a few uses: the Free Edition pays for scans and CTF runs, the Security
        # Edition pays less, the Ultimate Security Edition has everything included.
        call("PUT", "/api/credits/prices", {
            "everyone": {"tools": {"run_nmap": 2, "full_recon_scan": 5, "run_subdomains": 1},
                         "features": {"ctf": 10, "models.download": 5}},
            "editions": {"security": {"tools": {"run_nmap": 1}, "features": {"ctf": 5}},
                         "enterprise": {"tools": {"run_nmap": 0, "full_recon_scan": 0, "run_subdomains": 0},
                                        "features": {"ctf": 0, "models.download": 0}}}})
        # Sample offers: one for everyone that runs now, one that comes later, one for a single
        # licence, and one that was ended by hand.
        in_days = lambda n: (datetime.now(timezone.utc) + timedelta(days=n)).strftime("%Y-%m-%d")   # noqa: E731
        call("PUT", "/api/offers/prices", {"prices": {"security": 749900, "enterprise": 1649900}})
        call("POST", "/api/offers", {"id": "new-year", "edition": "security", "label": "New Year offer",
                                     "price_paise": 499900, "ends": in_days(10)})
        call("POST", "/api/offers", {"id": "republic-day", "edition": "enterprise", "label": "Republic Day offer",
                                     "price_paise": 1299900, "starts": in_days(30), "ends": in_days(33)})
        call("POST", "/api/offers", {"id": "lab-upgrade", "edition": "security", "label": "Lab upgrade price",
                                     "price_paise": 399900, "scope": "user", "license": students[0]["hash"]})
        call("POST", "/api/offers", {"id": "launch-week", "edition": "enterprise", "label": "Launch week",
                                     "price_paise": 1499900, "ends": in_days(3)})
        call("POST", "/api/offers/launch-week/end")
        # Sample plans, audiences, banners and notices for some: what each edition is sold as, a
        # group made by hand, an offer and a price for groups, banners for everyone and for the
        # Free Edition, and a notice for one group.
        call("PUT", "/api/plans/student", {"lines": ["1 computer", "On-device AI up to 4B", "Scan our practice targets"]})
        call("PUT", "/api/plans/security", {"months": 12, "lines": ["2 computers", "On-device AI up to 24B",
                                                                    "Scan your own websites, up to 5 a month"]})
        call("PUT", "/api/plans/enterprise", {"months": 12, "lines": ["5 computers", "On-device AI up to 48B",
                                                                      "Online AI, 20M tokens a month",
                                                                      "Scan unlimited websites you may test"]})
        users = {u["email"]: u["id"] for u in call("GET", "/api/users")["users"]}
        early = call("POST", "/api/audiences", {"name": "Early buyers", "description": "Bought in the first month"})["group"]
        call("POST", f"/api/audiences/{early}/members", {"add": [
            {"kind": "user", "ref": users[people[0][1]]}, {"kind": "user", "ref": users[people[1][1]]},
            {"kind": "license", "ref": team[0]["hash"]}, {"kind": "device", "ref": machine(77)}]})
        partners = call("POST", "/api/audiences", {"name": "College partners"})["group"]
        call("POST", f"/api/audiences/{partners}/members", {"add": [{"kind": "license", "ref": s["hash"]} for s in students[:4]]})
        call("POST", "/api/offers", {"id": "upgrade-week", "edition": "security", "label": "Upgrade week",
                                     "price_paise": 599900, "ends": in_days(6), "scope": "group",
                                     "groups": ["edition:student", early]})
        call("POST", "/api/plans/overrides", {"edition": "security", "audience": {"kind": "groups", "groups": [partners]},
                                              "price_paise": 649900, "note": "College rate"})
        call("POST", "/api/plans/overrides", {"edition": "enterprise", "for_sale": False,
                                              "audience": {"kind": "groups", "groups": ["edition:student"]}})
        call("POST", "/api/banners", {"title": "New Year offer", "text": "Security Edition for Rs 4,999 until the offer ends.",
                                      "style": "offer", "places": ["plans", "desktop"], "ends": in_days(10),
                                      "button_label": "See the plans", "target": "plans"})
        call("POST", "/api/banners", {"title": "Ready for more?", "text": "Move up to the Security Edition and scan your own websites.",
                                      "places": ["plans", "licence"], "button_label": "Security Edition",
                                      "target": "edition:security", "audience": {"kind": "groups", "groups": ["edition:student"]}})
        call("POST", "/api/banners", {"title": "Your licence has ended", "text": "Renew it to keep Spectranox AI and updates.",
                                      "style": "warning", "places": ["licence", "desktop"], "starts": in_days(4),
                                      "audience": {"kind": "groups", "groups": ["state:ended"]}})
        old_banner = call("POST", "/api/banners", {"title": "Launch week", "text": "Thank you for a great first week.",
                                                   "places": ["desktop"]})["banner"]
        call("POST", f"/api/banners/{old_banner}/end")
        call("POST", "/api/notices", {"title": "Thank you for buying early", "severity": "info", "days": 14,
                                      "body": "As an early buyer you get the next model first. Open Settings, AI.",
                                      "audience": {"kind": "groups", "groups": [early]}})
        call("POST", "/api/notices", {"title": "Your invoice is ready", "body": "It is on your account page on the website.",
                                      "audience": {"kind": "person", "user_id": users[people[2][1]]}})
        for lic, mach, uses in ((students[0], machine(0), [("tools", "run_nmap")] * 3 + [("tools", "run_subdomains")]),
                                (students[1], machine(1), [("tools", "full_recon_scan"), ("tools", "run_nmap")]),
                                (students[2], machine(2), [("features", "models.download"), ("tools", "run_nmap")] * 2),
                                (team[0], team_machines[0][1], [("features", "ctf"), ("tools", "run_nmap")] * 2)):
            for kind, item in uses:
                self.use(lic["key"], mach, kind, item)
        call("POST", "/api/users", {"name": "Neha Joshi", "email": "neha.joshi@vidya.example", "org_id": college["id"],
                                    "external_id": "VIT-2027-118"})
        call("POST", "/api/notices", {"title": "Maintenance tonight", "severity": "warning", "days": 2,
                                      "body": "Spectranox Cloud is offline from 22:00 to 23:00 IST for an upgrade."})
        call("POST", "/api/notices", {"title": "New 8B model available", "body": "Open Settings, AI, to download it.",
                                      "editions": ["security", "enterprise"]})

        self.event("scope_violation", machine(2), {"tool": "nmap", "target": "portal.agency.gov", "rule": "*.gov", "mode": "allowlist"}, 0.3)
        self.event("scope_violation", machine(3), {"tool": "run_nmap", "target": "203.0.113.50", "rule": None, "mode": "allowlist"}, 1.2)
        self.event("integrity_mismatch", machine(4), {"changed": ["/usr/local/bin/spectranox-scope"], "missing": []}, 2.0)
        self.event("license_unknown_activation_attempt", "f" * 24, {"why": "unknown key"}, 0.6)
        self.event("client_error", soc[1], {"component": "spectranox-ai", "type": "TimeoutError", "message": "the model did not answer in 120 s"}, 0.1, "1.0.1")
        self.event("feedback", soc[0], {"category": "idea", "rating": 5, "text": "Please add a report template for web application tests."}, 4.0, "1.0.1")
        self.event("license_activated", machine(0), {}, 20)
        self.event("update_applied", soc[2], {"version": "1.0.1"}, 6.0, "1.0.1")
        self.backend.forget()
        self.made = {
            "licences": [(students, 76), (team, 46), ([ent], 63), ([solo], 352), ([old], 121)],
            "people": [(people[i][1], 20 - i) for i in range(5)] + [(team_people[0][1], 40), (team_people[1][1], 37),
                                                                     ("dev.kapoor@northwind.example", 60),
                                                                     ("ishaan.g@example.com", 350),
                                                                     ("neha.joshi@vidya.example", 12)],
            # (licence, device, edition, activated days ago, prices, credits it started with)
            "users_of_credits": [(students[i], machine(i), "student", 20 - i, FREE_PRICES, 100) for i in range(6)]
                                + [(team[0], team_machines[0][1], "security", 40, SECURITY_PRICES, 2500),
                                   (team[1], team_machines[2][1], "security", 37, SECURITY_PRICES, 2500)],
            "machines": [machine(i) for i in range(6)] + [m for _, m in team_machines] + soc,
        }


# The sample prices above, as the trial's history uses them: (kind, item, credits, how often).
FREE_PRICES = (("tools", "run_nmap", 2, 5), ("tools", "run_subdomains", 1, 3), ("tools", "full_recon_scan", 5, 1),
               ("features", "models.download", 5, 1))
SECURITY_PRICES = (("features", "ctf", 5, 3), ("tools", "run_nmap", 1, 5), ("tools", "full_recon_scan", 5, 2),
                   ("tools", "run_subdomains", 1, 2))


WEBSITE_PAGES = (("buy_url", "https://spectranox.in/portal/security-os"),
                 ("account_url", "https://spectranox.in/portal/security-os"),
                 ("upgrade_url", "https://spectranox.in/portal/support"),
                 ("credits_url", "https://spectranox.in/portal/support"),
                 ("support_url", "https://spectranox.in/portal/support"))


def kept_password(path: str) -> str:
    """The trial's sign-in password from *path*, or a new one saved there for the next start."""
    file = Path(path)
    try:
        saved = file.read_text(encoding="ascii").strip()
    except (OSError, UnicodeDecodeError):
        saved = ""
    if len(saved) >= 12 and saved.isprintable() and " " not in saved:
        return saved
    password = "Sx7-" + secrets.token_urlsafe(12)
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(password, encoding="ascii", newline="\n")
    return password


def sample_history(store, db, backend, made: dict) -> None:
    """Earlier days for the trial's graphs: when the sample licences were issued and the sample
    people made their accounts, the credits their devices used on the days before today, and
    security alerts of the last two months that were looked into and closed. Only the trial does
    this: a real console counts only what really happened. The audit log is left as it is (its
    entries are chained; they cannot be dated back)."""
    m = backend.mod
    rng = random.Random(1223)
    for lics, days in made["licences"]:
        for k, lic in enumerate(lics):
            db.write(f"{m.LICENSES}/{lic['hash']}/created", iso(days + k * 0.01))
    for email, days in made["people"]:
        store.run("UPDATE users SET created=? WHERE email=?", (iso(days - 0.05), email))
    for lic, mach, edition, active, prices, start in made["users_of_credits"]:
        rec = db.read(f"{m.LICENSES}/{lic['hash']}") or {}
        held = rec.get("credits") or {}
        balance = int(held.get("balance") or start)
        uses = []
        for day in range(active - 1, 0, -1):
            weekend = (datetime.now(timezone.utc) - timedelta(days=day)).weekday() >= 5
            for _ in range(rng.choices((0, 1, 2, 3), (35, 35, 20, 10) if not weekend else (70, 25, 5, 0))[0]):
                kind, item, amount, _ = rng.choices(prices, [p[3] for p in prices])[0]
                uses.append((iso(day - rng.uniform(0.05, 0.9)), kind, item, amount))
        spent = sum(u[3] for u in uses)
        if spent > balance * 0.7:                       # keep the sample plausible: never most of the credits
            uses = uses[: max(0, int(len(uses) * balance * 0.7 / spent))]
            spent = sum(u[3] for u in uses)
        left = balance + spent
        for ts, kind, item, amount in sorted(uses):
            left -= amount
            store.run("INSERT INTO credit_spends (ts, day, hash, machine, kind, item, amount, balance, edition, nonce) "
                      "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                      (ts, ts[:10], lic["hash"], mach, kind, item, amount, left, edition, secrets.token_hex(16)))
        if spent:                                       # the licence's own counters agree with its uses
            db.write(f"{m.LICENSES}/{lic['hash']}/credits/balance", balance - spent)
            db.write(f"{m.LICENSES}/{lic['hash']}/credits/used", int(held.get("used") or 0) + spent)
    rules = {r["id"]: r for r in soc_mod.RULES}
    picks = ["scope_violations"] * 6 + ["signin_failures"] * 3 + ["unknown_keys"] * 4 + ["update_failures"] * 3 \
        + ["seats_exceeded"] * 2 + ["credits_refused"] * 2 + ["recovery_codes"] * 2 + ["integrity"] + ["role_refusals"] * 2
    for n in range(26):
        rule = rules[rng.choice(picks)]
        days = rng.uniform(1.2, 58)
        first, last = iso(days), iso(days - rng.uniform(0.001, 0.05))
        mach = rng.choice(made["machines"]) if rule["category"] in ("scope", "integrity", "update") else ""
        store.run("INSERT INTO soc_alerts (id, rule, dedup, severity, status, title, summary, category, machine, count, "
                  "first_seen, last_seen, closed_reason, closed_at) VALUES (?, ?, ?, ?, 'closed', ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                  ("al" + secrets.token_hex(8), rule["id"], f"{rule['id']}:sample-{n}", rule["severity"], rule["title"],
                   "Sample history for the trial.", rule["category"], mach, rng.randint(1, 4), first, last,
                   "Looked into: expected activity (sample history).", iso(days - rng.uniform(0.06, 1.0))))
    backend.forget()


def vouched(pid: str, number: str, email: str = "", email_verified: bool = False) -> dict:
    """What a website that verifies phone numbers itself (a WhatsApp code) says about a person who
    did so yesterday and signed in just now."""
    who = {"id": pid, "phone": number, "phone_verified_at": iso(1.0), "phone_channel": "whatsapp",
           "signed_in_at": iso(0.0)}
    if email:
        who.update(email=email, email_verified=email_verified)
    return who


def seed_website(web: Website, firebase, backend, db, store=None) -> None:
    """Three people who registered on the website: one with the Free Edition licence on a device,
    one who has not taken the licence yet, one whose sign-in was refused. firebase None: the
    website vouches for people itself (--vouch)."""
    def done(result):
        status, body = result
        assert status == 200, body
        return body

    def who(number, pid, email="", verified=False, **odd):
        if firebase is None:
            return {"person": dict(vouched(pid, number, email, verified), **odd)}
        return {"id_token": firebase.token(phone=number, email=email or None, email_verified=verified, **odd)}

    first = who("+919800000001", "trial-1001", "kavya.reddy@example.com", True)
    done(web.call("account", dict(first, name="Kavya Reddy", consent={"terms": "2026-12"})))
    lic = done(web.call("free", first))["licence"]
    m = backend.mod
    db.write(f"{m.ACTIVATIONS}/{lic['hash']}/{machine(41)}",
             {"machine": machine(41), "activated": iso(0.2), "seen": int(time.time() * 1000),
              "product": "Spectranox Security OS", "version": "1.0.1"})
    db.write(f"{m.ROOT}/machines/{machine(41)}", {"key_hash": lic["hash"], "activated": iso(0.2)})
    db.write(f"{m.PRESENCE}/{lic['hash']}/{machine(41)}",
             {"ts": iso(0.01), "version": "1.0.1", "edition": lic["edition"], "mode": "offline", "tier": "4b", "live": False})
    if store is not None:                               # the name an administrator gave it (devices report none)
        store.set_device_meta(lic["hash"], machine(41), name="Kavya's laptop")
    done(web.call("account", dict(who("+919800000002", "trial-1002"), name="Rahul Nair", email="rahul.nair@example.com")))
    if firebase is None:
        web.call("account", {"person": dict(vouched("trial-1003", "+919800000003"), phone="98000 00003")})
    else:
        web.call("account", {"id_token": firebase.token(phone="+919800000003", aud="another-project")})
    backend.forget()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--port", type=int, default=8771)
    parser.add_argument("--empty", action="store_true", help="no sample data, and no administrator: shows the first set-up")
    parser.add_argument("--password-file", metavar="FILE", help="also write the trial's sign-in password to this file "
                                                               "(for scripts that take pictures of the pages)")
    parser.add_argument("--bunny-standin", action="store_true", help="keep profile pictures in a stand-in for the Bunny "
                        "CDN's storage on this PC (as the tests do) instead of not keeping them at all")
    parser.add_argument("--keep-password", metavar="FILE", help="sign-in password kept from one start to the next, so a "
                        "browser can remember it: read from FILE, or made once and saved there; FILE is never removed")
    parser.add_argument("--site-file", metavar="FILE", help="write what a website needs to call this trial: address, "
                                                           "key, secret, project, and where to get test sign-ins")
    parser.add_argument("--firebase-port", type=int, default=0, help="port of the stand-in for Firebase sign-in "
                                                                     "(default: the console's port plus 10)")
    parser.add_argument("--vouch", action="store_true", help="the website verifies people itself (for example a "
                                                             "WhatsApp code) and vouches for them: no Firebase")
    args = parser.parse_args()
    for leftover in (args.password_file, args.site_file):
        if leftover:
            # A trial that was stopped hard leaves its files behind: until this one has written its
            # own, a script waiting for them must not read the old password or key.
            Path(leftover).unlink(missing_ok=True)
    if not harness.OPENSSL:
        print("openssl was not found: it is needed to sign.", file=sys.stderr)
        return 1
    tmp = Path(tempfile.mkdtemp(prefix="spx-admin-trial-"))
    atexit.register(shutil.rmtree, tmp, True)
    keydir = tmp / "keys"
    keydir.mkdir()
    subprocess.run([harness.OPENSSL, "genpkey", "-algorithm", "ed25519", "-out", str(keydir / "guard-private.pem")],
                   check=True, capture_output=True)
    db, db_url = mockdb.start(port=0)
    backend = Backend(server_mod.CONSOLE, keydir=keydir, db_url=db_url)
    store = Store(str(tmp / "data" / "admin-center.sqlite3"))
    app = App(store=store, backend=backend, data_dir=tmp / "data", mfa="optional", outbox=tmp / "outbox")
    if args.bunny_standin:
        from test_pictures import KEY, ZONE, FakeBunny       # the tests' stand-in for Bunny's storage API
        from acenter import cdn
        standin = FakeBunny()
        atexit.register(standin.stop)
        app.files = cdn.Bunny({"storage_zone": ZONE, "storage_key": KEY, "storage_url": standin.url})
    handler = type("TrialHandler", (server_mod.Handler,), {
        "app": app, "settings": {"tls": False, "behind_proxy": False, "hosts": {"127.0.0.1", "localhost"},
                                 "quiet": True, "debug": True}})
    httpd = ThreadingHTTPServer(("127.0.0.1", args.port), handler)
    httpd.daemon_threads = True
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{args.port}"
    print(f"Admin Center trial: {base}/   (stand-in database {db_url}, throwaway key, sample data)")
    if args.empty:
        print(f"Set-up code: {app.setup_code}")
    else:
        password = kept_password(args.keep_password) if args.keep_password else "Sx7-" + secrets.token_urlsafe(12)
        setup = Client(base)
        status, body = setup.post("/api/setup", {"code": app.setup_code, "name": "Trial Administrator", "email": EMAIL,
                                                 "password": password})
        if status != 200 and args.keep_password:
            print(f"The password in {args.keep_password} is not accepted: {body}. Delete the file for a new one.",
                  file=sys.stderr)
            return 1
        assert status == 200, body
        seeder = Seeder(base, db, backend, password)
        seeder.run(password)
        sample_history(store, db, backend, seeder.made)
        print(f"Sign in as {EMAIL} with the password {password}")
        if args.keep_password:
            print(f"The same password is used at every start: it is kept in {args.keep_password}")
        if args.password_file:
            Path(args.password_file).write_text(password, encoding="ascii")
            atexit.register(lambda: Path(args.password_file).unlink(missing_ok=True))
        print("User recovery codes are written to " + str(tmp / "outbox"))
    # The website connection: open, with sign-ins checked against a stand-in on this PC, or with
    # the website vouching for people itself.
    firebase = None
    if args.vouch:
        app.site.save_settings({"identity": "website", "enabled": True, "free": {"enabled": True, "credits": 100}})
    else:
        firebase = fakefirebase.FakeFirebase("spectranox-trial", openssl=harness.OPENSSL,
                                             port=args.firebase_port or args.port + 10).start()
        atexit.register(firebase.stop)
        app.site.save_settings({"project_id": firebase.project_id, "keys_url": firebase.url, "enabled": True,
                                "free": {"enabled": True, "credits": 100}})
    trial_admin = {"id": "trial", "email": EMAIL}
    site_key = app.site.create_key("Website (trial)", [], trial_admin)
    web = Website(base, site_key["id"], site_key["secret"])
    if not args.empty:
        seed_website(web, firebase, backend, db, store)
    if firebase is None:
        print("Website connection: open. The website vouches for people itself (\"person\" in each call).")
    else:
        print(f"Website connection: open. Test sign-ins: {firebase.mint_url}?phone=%2B919800000001")
    if args.site_file:
        site_info = {"base": base, "prefix": "/site/v1/", "key_id": site_key["id"], "secret": site_key["secret"],
                     "identity": "website" if firebase is None else "firebase"}
        if firebase is not None:
            site_info.update(project_id=firebase.project_id, public_keys=firebase.url, mint=firebase.mint_url)
        site_info["note"] = "A trial on this PC: stand-in database" + ("" if firebase is None else ", stand-in sign-in") \
            + ". Nothing here is real."
        Path(args.site_file).write_text(json.dumps(site_info, indent=1), encoding="ascii", newline="\n")
        atexit.register(lambda: Path(args.site_file).unlink(missing_ok=True))
        print("What a website needs to call this trial is in " + str(args.site_file))
    sys.stdout.flush()
    app.soc.posture = lambda: api3.posture(app)      # as the real server does: keep looking for alerts
    app.soc.start()
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass
    finally:
        app.soc.stop()
        httpd.shutdown()
        backend.close()
        store.close()
        db.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
