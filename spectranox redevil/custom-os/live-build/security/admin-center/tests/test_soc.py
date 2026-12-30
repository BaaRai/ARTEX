#!/usr/bin/env python3
"""Security operations: events, detection rules, alerts and their delivery to a SIEM.

Devices' reports are written into the stand-in licence database the way devices write them;
SIEM servers are small listeners on this machine that record what arrives. Nothing leaves it.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import socket
import socketserver
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

from harness import MACHINE_A, MACHINE_B, MACHINE_C, PASSWORD, Case
from acenter import soc as soc_mod


class HttpReceiver:
    """Stands in for a SIEM's HTTP endpoint: records every POST."""

    def __init__(self, status: int = 200):
        self.got, self.status = [], status
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):                                       # noqa: N802
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                outer.got.append({"path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()},
                                  "body": body})
                self.send_response(outer.status)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *_):
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.url = "http://127.0.0.1:%d" % self.httpd.server_address[1]

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()

    def json(self, i=-1):
        return json.loads(self.got[i]["body"].decode("utf-8"))


class TcpReceiver:
    def __init__(self):
        self.data = b""
        outer = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                while True:
                    chunk = self.request.recv(65536)
                    if not chunk:
                        break
                    outer.data += chunk

        self.server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.port = self.server.server_address[1]

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class SocCase(Case):
    def setUp(self):
        self.app.login_by_ip._hits.clear()
        st = self.store
        for table in ("soc_alerts", "soc_seen", "soc_outbox"):
            st.run(f"DELETE FROM {table}")
        st.run("DELETE FROM meta WHERE key IN ('soc_rules', 'soc_connector_status')")
        top = st.one("SELECT MAX(seq) AS n FROM audit")["n"] or 0
        st.set_meta("soc_audit_cursor", str(top))          # what earlier tests did is not this test's business
        if self.app.soc.path.exists():
            self.app.soc.path.unlink()
        self.app.soc._names = {}
        self.app.soc.test_mode = True              # "Check now" as often as a test needs
        # every test starts with no device having reported or activated anything
        for path in (self.m.EVENTS, self.m.ACTIVATIONS, self.m.PRESENCE, self.m.ROOT + "/machines"):
            self.db.write(path, None)
        self.backend.forget()
        self.app.soc._device_cache = (0.0, [], "")
        self.ok(self.root.elevate())

    def device_event(self, kind, machine, detail=None, minutes_ago=1.0):
        stamp = datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)
        eid = f"{machine}-{stamp.strftime('%Y%m%dT%H%M%SZ')}-{secrets.token_hex(3)}"
        self.db.write(f"{self.m.EVENTS}/{kind}/{eid}", {
            "kind": kind, "machine": machine, "ts": stamp.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "product": "Spectranox Security OS", "version": "1.0.0", "detail": json.dumps(detail or {})})
        self.backend.forget()
        return eid

    def scan(self, client=None):
        return self.ok((client or self.root).post("/api/soc/scan"))

    def alerts(self, **query):
        text = "&".join(f"{k}={v}" for k, v in query.items())
        return self.ok(self.root.get("/api/soc/alerts" + ("?" + text if text else "")))["alerts"]

    def licensed_device(self, machine, **extra):
        made = self.issue(1, "security", **extra)[0]
        self.activate(made["hash"], machine)
        return made["hash"]


class Detection(SocCase):
    def test_a_failed_integrity_check_opens_one_critical_alert_for_the_device(self):
        key_hash = self.licensed_device(MACHINE_A)
        self.ok(self.root.patch(f"/api/devices/{key_hash}/{MACHINE_A}", {"name": "lab-pc-07"}))
        self.device_event("integrity_mismatch", MACHINE_A, {"changed": 3, "first": "/usr/local/bin/spectranox-guard"})
        self.assertEqual(self.scan()["alerts"], 1)
        rows = self.alerts()
        self.assertEqual(len(rows), 1)
        alert = rows[0]
        self.assertEqual((alert["rule"], alert["severity"], alert["status"], alert["machine"], alert["hash"]),
                         ("integrity", "critical", "open", MACHINE_A, key_hash))
        self.assertEqual(alert["device_name"], "lab-pc-07")
        self.assertIn("changed: 3", alert["summary"])
        # looking again finds nothing new; the same thing happening again adds to the open alert
        self.assertEqual(self.scan()["alerts"], 0)
        self.device_event("integrity_mismatch", MACHINE_A, {"changed": 4})
        self.scan()
        rows = self.alerts()
        self.assertEqual((len(rows), rows[0]["count"]), (1, 2))
        full = self.ok(self.root.get("/api/soc/alerts/" + alert["id"]))["alert"]
        self.assertEqual(len(full["events"]), 2)
        self.assertIn("Block the device", full["advice"])
        # another device is another alert
        self.licensed_device(MACHINE_B)
        self.device_event("integrity_mismatch", MACHINE_B)
        self.scan()
        self.assertEqual(len(self.alerts()), 2)

    def test_after_an_alert_is_closed_the_same_thing_opens_a_new_one(self):
        self.licensed_device(MACHINE_A)
        self.device_event("integrity_mismatch", MACHINE_A)
        self.scan()
        first = self.alerts()[0]
        self.ok(self.root.patch("/api/soc/alerts/" + first["id"], {"action": "close", "reason": "Re-installed."}))
        self.assertEqual(self.alerts(), [])
        self.device_event("integrity_mismatch", MACHINE_A)
        self.scan()
        again = self.alerts()
        self.assertEqual(len(again), 1)
        self.assertNotEqual(again[0]["id"], first["id"])
        self.assertEqual(len(self.alerts(status="closed")), 1)

    def test_a_rule_with_a_count_waits_for_it_inside_its_time_window(self):
        self.licensed_device(MACHINE_C)
        self.device_event("scope_violation", MACHINE_C, {"target": "203.0.113.9"}, minutes_ago=300)   # long ago
        self.device_event("scope_violation", MACHINE_C, {"target": "203.0.113.9"}, minutes_ago=20)
        self.device_event("scope_violation", MACHINE_C, {"target": "203.0.113.10"}, minutes_ago=10)
        self.scan()
        self.assertEqual(self.alerts(), [])                           # two inside the hour: not yet
        self.device_event("scope_violation", MACHINE_C, {"target": "203.0.113.11"}, minutes_ago=1)
        self.scan()
        rows = self.alerts()
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]["rule"], rows[0]["severity"], rows[0]["count"]), ("scope_violations", "high", 3))
        self.assertIn("3 times within 60 minutes", rows[0]["summary"])
        self.device_event("scope_violation", MACHINE_C, {"target": "203.0.113.12"}, minutes_ago=0.5)
        self.scan()
        self.assertEqual(self.alerts()[0]["count"], 4)                # while it is open, one more adds to it

    def test_refused_sign_ins_from_one_address_raise_an_alert(self):
        victim = self.admin("license_admin")
        for _ in range(5):
            self.refused(self.browser().call("POST", "/api/login", {"email": victim.email, "password": "wrong-guess-12345"}), 401)
        self.scan()
        rows = [a for a in self.alerts() if a["rule"] == "signin_failures"]
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]["severity"], rows[0]["subject"], rows[0]["category"]), ("high", "127.0.0.1", "access"))
        self.assertGreaterEqual(rows[0]["count"], 5)

    def test_an_administrator_who_keeps_trying_what_their_role_excludes(self):
        auditor = self.admin("auditor")
        for _ in range(3):
            self.refused(auditor.post("/api/licenses", {"count": 1, "edition": "student"}), 403, "forbidden")
        self.scan()
        rows = [a for a in self.alerts() if a["rule"] == "role_refusals"]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["subject"], auditor.email)

    def test_a_new_super_administrator_is_noticed_and_other_roles_are_not(self):
        self.ok(self.root.post("/api/admins", {"email": "second-root@spectranox.test", "name": "Second Root",
                                               "role": "super_admin"}))
        self.ok(self.root.post("/api/admins", {"email": "desk@spectranox.test", "name": "Desk", "role": "helpdesk"}))
        self.scan()
        rows = [a for a in self.alerts() if a["rule"] == "new_super_admin"]
        self.assertEqual([a["subject"] for a in rows], ["second-root@spectranox.test"])

    def test_a_licence_on_too_many_devices_and_its_end(self):
        key_hash = self.licensed_device(MACHINE_A, max_devices=1)
        self.activate(key_hash, MACHINE_B)
        self.scan()
        rows = [a for a in self.alerts() if a["rule"] == "seats_exceeded"]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["hash"], key_hash)
        self.assertIn("2 devices are active, the licence allows 1", rows[0]["summary"])
        self.scan()
        self.assertEqual(len([a for a in self.alerts() if a["rule"] == "seats_exceeded"]), 1)
        self.ok(self.root.post(f"/api/devices/{key_hash}/{MACHINE_B}/state", {"action": "block", "reason": "Too many."}))
        self.scan()
        self.assertEqual([a for a in self.alerts() if a["rule"] == "seats_exceeded"], [])
        closed = [a for a in self.alerts(status="closed") if a["rule"] == "seats_exceeded"]
        self.assertIn("No longer the case", closed[0]["closed_reason"])

    def test_old_history_is_not_dug_up_on_the_first_run(self):
        victim = self.admin("license_admin")
        old = (datetime.now(timezone.utc) - timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%SZ")
        with mock.patch("acenter.audit.now_iso", return_value=old):       # five refused sign-ins, three days ago
            for _ in range(5):
                self.refused(self.browser().call("POST", "/api/login", {"email": victim.email,
                                                                        "password": "wrong-guess-12345"}), 401)
        self.store.run("DELETE FROM meta WHERE key='soc_audit_cursor'")    # the console has never looked before
        self.scan()
        self.assertEqual(self.alerts(), [])
        self.assertGreater(int(self.store.meta("soc_audit_cursor")), 0)
        self.assertTrue(self.ok(self.root.get("/api/audit/verify"))["ok"])  # and the log itself is untouched


class Rules(SocCase):
    def test_a_rule_can_be_switched_off_and_tuned(self):
        rules = self.ok(self.root.get("/api/soc/rules"))["rules"]
        self.assertEqual(len(rules), len(soc_mod.RULES))
        self.assertTrue(all(r["enabled"] and not r["changed"] for r in rules))
        self.licensed_device(MACHINE_A)
        off = self.ok(self.root.put("/api/soc/rules/integrity", {"enabled": False}))["rule"]
        self.assertTrue(off["changed"])
        self.device_event("integrity_mismatch", MACHINE_A)
        self.scan()
        self.assertEqual(self.alerts(), [])
        tuned = self.ok(self.root.put("/api/soc/rules/scope_violations", {"severity": "critical", "threshold": 1,
                                                                         "window": 5}))["rule"]
        self.assertEqual((tuned["severity"], tuned["threshold"], tuned["window"]), ("critical", 1, 5))
        self.assertEqual(tuned["default"], {"severity": "high", "threshold": 3, "window": 60})
        self.device_event("scope_violation", MACHINE_A, {"target": "198.51.100.7"})
        self.scan()
        rows = self.alerts()
        self.assertEqual([(a["rule"], a["severity"]) for a in rows], [("scope_violations", "critical")])
        back = self.ok(self.root.put("/api/soc/rules/scope_violations", {"reset": True}))["rule"]
        self.assertFalse(back["changed"])
        entry = self.ok(self.root.get("/api/audit?action=soc.rule"))["entries"][0]
        self.assertIn("Scans outside the permitted targets", entry["summary"])

    def test_what_cannot_be_set(self):
        self.refused(self.root.put("/api/soc/rules/integrity", {"severity": "urgent"}), 400, "bad_choice")
        self.refused(self.root.put("/api/soc/rules/integrity", {"threshold": 0}), 400, "bad_number")
        self.refused(self.root.put("/api/soc/rules/integrity", {"threshold": "3"}), 400, "bad_number")
        self.refused(self.root.put("/api/soc/rules/integrity", {"window": 999999}), 400, "bad_number")
        self.refused(self.root.put("/api/soc/rules/seats_exceeded", {"threshold": 2}), 400, "bad_choice")
        self.refused(self.root.put("/api/soc/rules/no_such_rule", {"enabled": False}), 404, "not_found")

    def test_who_may_do_what(self):
        auditor, helpdesk, policy = self.admin("auditor"), self.admin("helpdesk"), self.admin("policy_admin")
        for client in (auditor, helpdesk, policy):
            self.ok(client.get("/api/soc/overview"))
            self.ok(client.get("/api/soc/rules"))
            self.ok(client.get("/api/soc/events"))
        for client in (auditor, helpdesk):
            self.refused(client.put("/api/soc/rules/integrity", {"enabled": False}), 403, "forbidden")
            self.refused(client.get("/api/soc/connectors"), 403, "forbidden")
        self.ok(policy.put("/api/soc/rules/unknown_keys", {"threshold": 9}))
        self.ok(policy.get("/api/soc/connectors"))
        # a connector sends data out of the console: the password is asked for again
        self.refused(policy.post("/api/soc/connectors", {"type": "webhook", "name": "x", "url": "https://siem.example/in"}),
                     403, "elevation_required")
        self.refused(self.browser().get("/api/soc/alerts"), 401)


class Triage(SocCase):
    def test_an_alert_is_acknowledged_assigned_noted_closed_and_reopened(self):
        self.licensed_device(MACHINE_A)
        self.device_event("license_revoked_activation_attempt", MACHINE_A)
        self.scan()
        alert_id = self.alerts()[0]["id"]
        helpdesk = self.admin("helpdesk")
        got = self.ok(helpdesk.patch("/api/soc/alerts/" + alert_id, {"action": "acknowledge"}))["alert"]
        self.assertEqual((got["status"], got["assignee"]), ("acknowledged", helpdesk.email))
        got = self.ok(self.root.patch("/api/soc/alerts/" + alert_id, {"action": "assign"}))["alert"]
        self.assertEqual(got["assignee"], self.root_email)
        got = self.ok(self.root.patch("/api/soc/alerts/" + alert_id, {"action": "note", "note": "Called the owner."}))["alert"]
        self.assertEqual(got["notes"][-1]["text"], "Called the owner.")
        self.refused(self.root.patch("/api/soc/alerts/" + alert_id, {"action": "close"}), 400, "reason_required")
        got = self.ok(self.root.patch("/api/soc/alerts/" + alert_id, {"action": "close", "reason": "Old key, user informed."}))["alert"]
        self.assertEqual((got["status"], got["closed_reason"]), ("closed", "Old key, user informed."))
        self.refused(self.root.patch("/api/soc/alerts/" + alert_id, {"action": "acknowledge"}), 409, "closed")
        got = self.ok(self.root.patch("/api/soc/alerts/" + alert_id, {"action": "reopen"}))["alert"]
        self.assertEqual((got["status"], got["closed_reason"]), ("open", ""))
        self.assertEqual([n["action"] for n in got["notes"]], ["acknowledge", "assign", "note", "close", "reopen"])
        self.refused(self.root.patch("/api/soc/alerts/" + alert_id, {"action": "delete"}), 400, "bad_action")
        self.refused(self.root.patch("/api/soc/alerts/al-000000000000", {"action": "acknowledge"}), 404, "not_found")
        self.refused(self.admin("auditor").patch("/api/soc/alerts/" + alert_id, {"action": "acknowledge"}), 403, "forbidden")
        entries = self.ok(self.root.get("/api/audit?action=soc.alert&target_id=" + alert_id))["entries"]
        self.assertEqual(sorted(e["detail"]["action"] for e in entries if e["outcome"] == "ok"),
                         ["acknowledge", "assign", "close", "note", "reopen"])

    def test_several_alerts_at_once_and_the_overview(self):
        for machine in (MACHINE_A, MACHINE_B, MACHINE_C):
            self.licensed_device(machine)
            self.device_event("integrity_mismatch", machine)
        self.scan()
        ids = [a["id"] for a in self.alerts()]
        self.assertEqual(len(ids), 3)
        view = self.ok(self.root.get("/api/soc/overview"))
        self.assertEqual((view["open"], view["active"]["critical"], view["closed"]), (3, 3, 0))
        self.assertEqual(len(view["trend"]), 14)
        self.assertEqual(view["trend"][-1]["critical"], 3)
        self.assertEqual(len(view["devices"]), 3)
        self.assertEqual(self.ok(self.root.post("/api/soc/alerts/bulk", {"ids": ids[:2], "action": "acknowledge"}))["done"], 2)
        self.refused(self.root.post("/api/soc/alerts/bulk", {"ids": ids, "action": "close"}), 400, "reason_required")
        self.assertEqual(self.ok(self.root.post("/api/soc/alerts/bulk", {"ids": ids + ["nonsense"], "action": "close",
                                                                        "reason": "Lab exercise."}))["done"], 3)
        view = self.ok(self.root.get("/api/soc/overview"))
        self.assertEqual((view["open"], view["acknowledged"], view["closed"]), (0, 0, 3))
        self.assertEqual(self.alerts(severity="critical", status="closed")[0]["closed_reason"], "Lab exercise.")
        self.refused(self.root.get("/api/soc/alerts?status=nonsense"), 400, "bad_filter")

    def test_the_event_list_reads_both_sources_and_can_be_narrowed(self):
        key_hash = self.licensed_device(MACHINE_A)
        self.device_event("integrity_mismatch", MACHINE_A, {"changed": 2})
        self.device_event("update_applied", MACHINE_A, {"to": "1.0.1"})
        self.refused(self.browser().call("POST", "/api/login", {"email": self.root_email, "password": "nope-nope-nope"}), 401)
        every = self.ok(self.root.get("/api/soc/events"))["events"]
        kinds = {e["kind"] for e in every}
        self.assertTrue({"integrity_mismatch", "update_applied", "signin.refused"} <= kinds, kinds)
        self.assertEqual([e["ts"] for e in every], sorted((e["ts"] for e in every), reverse=True))
        high = self.ok(self.root.get("/api/soc/events?severity=high"))["events"]
        self.assertTrue(high and all(e["severity"] in ("critical", "high") for e in high))
        only_device = self.ok(self.root.get(f"/api/soc/events?source=device&machine={MACHINE_A}"))["events"]
        self.assertTrue(only_device and all(e["source"] == "device" and e["hash"] == key_hash for e in only_device))
        self.assertEqual({e["kind"] for e in self.ok(self.root.get("/api/soc/events?q=sign-in+refused"))["events"]},
                         {"signin.refused"})
        self.assertEqual(self.ok(self.root.get("/api/soc/events?category=update"))["events"][0]["kind"], "update_applied")
        self.refused(self.root.get("/api/soc/events?severity=loud"), 400, "bad_filter")
        self.refused(self.root.get("/api/soc/events?machine=xyz"), 400, "bad_filter")


class Connectors(SocCase):
    def setUp(self):
        super().setUp()
        self.receiver = HttpReceiver()
        self.addCleanup(self.receiver.close)

    def add(self, **fields):
        body = dict({"type": "webhook", "name": "Test SIEM", "url": self.receiver.url + "/in", "min_severity": "low"},
                    **fields)
        reply = self.ok(self.root.post("/api/soc/connectors", body))
        return next(c for c in reply["connectors"] if c["name"] == body["name"])

    def raise_alert(self, machine=MACHINE_A, kind="integrity_mismatch", detail=None):
        self.licensed_device(machine)
        self.device_event(kind, machine, detail)
        self.scan()

    def test_what_an_administrator_enters_is_checked_and_secrets_stay_on_the_server(self):
        post = lambda body: self.root.post("/api/soc/connectors", body)                       # noqa: E731
        self.refused(post({"type": "pigeon", "name": "x"}), 400, "bad_type")
        self.refused(post({"type": "webhook", "name": "", "url": "https://siem.example/in"}), 400, "bad_name")
        for url in ("http://siem.example/in", "ftp://siem.example", "https://user:pw@siem.example/", "siem.example", ""):
            self.refused(post({"type": "webhook", "name": "x", "url": url}), 400, "bad_url")
        self.refused(post({"type": "splunk_hec", "name": "x", "url": "https://splunk.example:8088/services/collector"}),
                     400, "bad_secret")
        self.refused(post({"type": "syslog", "name": "x", "host": "bad host!", "port": 514}), 400, "bad_host")
        self.refused(post({"type": "syslog", "name": "x", "host": "siem.example", "port": 70000}), 400, "bad_host")
        self.refused(post({"type": "webhook", "name": "x", "url": "https://siem.example/in", "min_severity": "loud"}),
                     400, "bad_choice")
        made = self.add(name="Hooks", token="tok-SECRET-123", secret="sign-SECRET-456", format="ocsf")
        self.assertEqual((made["token_set"], made["secret_set"], made["format"]), (True, True, "ocsf"))
        listing = json.dumps(self.ok(self.root.get("/api/soc/connectors")))
        self.assertNotIn("SECRET", listing)
        self.assertIn("CEF:0|Spectranox|", listing)                     # the samples show what a SIEM receives
        stored = self.app.soc.connector(made["id"])
        self.assertEqual((stored["token"], stored["secret"]), ("tok-SECRET-123", "sign-SECRET-456"))
        # changing the name keeps the secrets; an empty value removes one
        changed = self.ok(self.root.put("/api/soc/connectors/" + made["id"], {"name": "Hooks 2", "secret": ""}))["connectors"][0]
        self.assertEqual((changed["name"], changed["token_set"], changed["secret_set"]), ("Hooks 2", True, False))
        self.refused(self.root.put("/api/soc/connectors/" + made["id"], {"type": "syslog", "host": "x.example", "port": 514}),
                     400, "bad_type")
        shield = self.add(type="shield", name="Shield", url="https://soc.example")
        self.assertEqual(shield["url"], "https://soc.example/api/siem_ingest.php")
        self.ok(self.root.delete("/api/soc/connectors/" + made["id"]))
        self.assertEqual([c["name"] for c in self.ok(self.root.get("/api/soc/connectors"))["connectors"]], ["Shield"])
        summaries = [e["summary"] for e in self.ok(self.root.get("/api/audit?action=soc.connector"))["entries"]]
        self.assertTrue(any("Added the SIEM connector Hooks" in s for s in summaries))
        self.assertNotIn("SECRET", json.dumps(self.ok(self.root.get("/api/audit?action=soc.connector"))))

    def test_an_alert_arrives_signed_at_a_webhook(self):
        self.add(secret="shared-secret-1", token="bearer-token-1")
        self.raise_alert(detail={"changed": 2})
        self.assertEqual(len(self.receiver.got), 1)
        got = self.receiver.got[0]
        record = json.loads(got["body"])
        self.assertEqual((record["type"], record["severity"], record["rule"], record["status"], record["change"]),
                         ("alert", "critical", "integrity", "open", "opened"))
        self.assertNotIn("resolution", record)
        self.assertEqual(record["device"]["id"], MACHINE_A)
        self.assertEqual(got["headers"]["authorization"], "Bearer bearer-token-1")
        stamp = got["headers"]["x-spectranox-timestamp"]
        want = "sha256=" + hmac.new(b"shared-secret-1", stamp.encode() + b"." + got["body"], hashlib.sha256).hexdigest()
        self.assertEqual(got["headers"]["x-spectranox-signature"], want)
        self.assertLess(abs(time.time() - int(stamp)), 60)
        # closing it tells the SIEM too
        alert_id = self.alerts()[0]["id"]
        self.ok(self.root.patch("/api/soc/alerts/" + alert_id, {"action": "close", "reason": "Handled."}))
        self.app.soc.flush()
        closed = self.receiver.json()
        self.assertEqual((closed["id"], closed["status"], closed["change"], closed["resolution"]),
                         (alert_id, "closed", "closed", "Handled."))             # with what was found or done
        self.assertRegex(closed["closed_at"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        status = self.ok(self.root.get("/api/soc/connectors"))["connectors"][0]
        self.assertEqual((status["sent"], status["failed"], status["queued"]), (2, 0, 0))
        self.assertTrue(status["last_ok"])

    def test_users_personal_details_are_not_forwarded(self):
        key_hash = self.licensed_device(MACHINE_B)
        user = self.ok(self.root.post("/api/users", {"name": "Priya Nair", "email": "priya.nair@example.com",
                                                     "phone": "+919812345678"}))["user"]
        self.ok(self.root.patch(f"/api/licenses/{key_hash}", {"user_id": user["id"]}))
        self.add(what="all", min_severity="info")
        self.device_event("integrity_mismatch", MACHINE_B)
        self.scan()
        sent = b" ".join(g["body"] for g in self.receiver.got).decode("utf-8")
        self.assertIn(MACHINE_B, sent)
        for private in ("priya", "Priya", "9812345678", "example.com"):
            self.assertNotIn(private, sent)

    def test_only_what_the_connector_asked_for_is_sent(self):
        self.add(name="Alerts from high", min_severity="high")
        self.raise_alert(MACHINE_A, "update_failed")                    # one failed update: no alert at all
        self.device_event("update_failed", MACHINE_A)
        self.scan()                                                     # two in a day: a medium alert
        self.assertEqual([a["rule"] for a in self.alerts()], ["update_failures"])
        self.assertEqual(self.receiver.got, [])                         # below "high": not sent
        self.raise_alert(MACHINE_C, "integrity_mismatch")
        self.assertEqual([json.loads(g["body"])["rule"] for g in self.receiver.got], ["integrity"])
        everything = HttpReceiver()
        self.addCleanup(everything.close)
        self.add(name="Everything", url=everything.url + "/all", what="all", min_severity="info")
        self.raise_alert(MACHINE_B, "integrity_mismatch")
        kinds = [json.loads(g["body"])["type"] for g in everything.got]
        self.assertIn("event", kinds)
        self.assertIn("alert", kinds)

    def test_each_kind_of_connector_speaks_its_own_format(self):
        hec, ocsf, shield = HttpReceiver(), HttpReceiver(), HttpReceiver()
        tcp = TcpReceiver()
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.bind(("127.0.0.1", 0))
        udp.settimeout(5)
        for item in (hec, ocsf, shield, tcp):
            self.addCleanup(item.close)
        self.addCleanup(udp.close)
        self.add(type="splunk_hec", name="Splunk", url=hec.url + "/services/collector/event", token="hec-token-9")
        self.add(name="OCSF", url=ocsf.url + "/ocsf", format="ocsf")
        self.add(type="shield", name="Shield", url=shield.url)
        self.add(type="syslog", name="Syslog TCP", host="127.0.0.1", port=tcp.port, transport="tcp", format="cef")
        self.add(type="syslog", name="Syslog UDP", host="127.0.0.1", port=udp.getsockname()[1], transport="udp",
                 format="json")
        key_hash = self.licensed_device(MACHINE_A)
        self.ok(self.root.patch(f"/api/devices/{key_hash}/{MACHINE_A}", {"name": "lab|pc=07"}))
        self.device_event("integrity_mismatch", MACHINE_A, {"changed": 1})
        self.scan()
        # Splunk HEC
        self.assertEqual(hec.got[0]["headers"]["authorization"], "Splunk hec-token-9")
        self.assertEqual(hec.got[0]["path"], "/services/collector/event")
        event = hec.json()
        self.assertEqual((event["sourcetype"], event["host"], event["event"]["rule"]),
                         ("spectranox:soc:alert", MACHINE_A, "integrity"))
        # OCSF detection finding
        finding = ocsf.json()
        self.assertEqual((finding["class_uid"], finding["severity_id"], finding["status_id"], finding["device"]["uid"]),
                         (2004, 5, 1, MACHINE_A))
        self.assertEqual(finding["metadata"]["product"]["vendor_name"], "Spectranox")
        # the Shield SOC console's ingest endpoint
        self.assertEqual(shield.got[0]["path"], "/api/siem_ingest.php")
        item = shield.json()["events"][0]
        self.assertEqual((item["severity"], item["eventType"], item["deviceId"], item["platform"], item["user"]),
                         ("CRITICAL", "SPECTRANOX_OS_INTEGRITY", MACHINE_A, "linux", "System"))
        # syslog over TCP: octet counting, RFC 5424 header, CEF with its separators escaped
        for _ in range(50):
            if b"CEF:0" in tcp.data:
                break
            time.sleep(0.05)
        length, _, rest = tcp.data.partition(b" ")
        self.assertEqual(int(length), len(rest))
        line = rest.decode("utf-8")
        self.assertRegex(line, r"^<106>1 \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ \S+ spectranox-admin-center - alert - CEF:0\|Spectranox\|")
        self.assertIn("|integrity|System files changed on a device|10|", line)
        self.assertIn("dvchost=lab|pc\\=07", line)
        self.assertIn("deviceExternalId=" + MACHINE_A, line)
        # syslog over UDP with a JSON body
        datagram = udp.recv(65535).decode("utf-8")
        self.assertTrue(datagram.startswith("<106>1 "))
        self.assertEqual(json.loads(datagram[datagram.index("{"):])["rule"], "integrity")

    def test_a_siem_that_is_down_gets_it_later(self):
        down = HttpReceiver(status=503)
        self.addCleanup(down.close)
        made = self.add(name="Flaky", url=down.url + "/in")
        self.raise_alert()
        status = next(c for c in self.ok(self.root.get("/api/soc/connectors"))["connectors"] if c["id"] == made["id"])
        self.assertEqual((status["sent"], status["failed"], status["queued"]), (0, 1, 1))
        self.assertIn("503", status["last_error"])
        self.assertEqual(self.app.soc.flush()["sent"], 0)               # not due yet: it waits before trying again
        down.status = 200
        self.assertEqual(self.app.soc.flush(time.time() + 3600), {"sent": 1, "failed": 0, "dropped": 0})
        status = next(c for c in self.ok(self.root.get("/api/soc/connectors"))["connectors"] if c["id"] == made["id"])
        self.assertEqual((status["sent"], status["queued"]), (1, 0))
        # a switched-off connector gets nothing, and what waited for it is dropped
        down.status = 503
        self.device_event("integrity_mismatch", MACHINE_A)
        self.scan()
        self.ok(self.root.put("/api/soc/connectors/" + made["id"], {"enabled": False}))
        self.assertEqual(self.app.soc.flush(time.time() + 7200)["dropped"], 1)

    def test_the_test_button_says_whether_it_arrived(self):
        made = self.add()
        self.assertTrue(self.ok(self.root.post(f"/api/soc/connectors/{made['id']}/test"))["ok"])
        self.assertEqual(self.receiver.json()["title"], "Test message from the Admin Center")
        self.receiver.status = 401
        reply = self.ok(self.root.post(f"/api/soc/connectors/{made['id']}/test"))
        self.assertEqual(reply["ok"], False)
        self.assertIn("401", reply["error"])
        self.assertEqual(self.alerts(), [])                             # a test message is not an alert


class CheckNow(SocCase):
    def test_pressing_check_now_again_and_again_reads_nothing_twice(self):
        self.app.soc.test_mode = False
        self.licensed_device(MACHINE_A)
        with mock.patch.object(self.backend, "event_kinds", wraps=self.backend.event_kinds) as reads:
            first = self.scan()
            self.assertIn("device", first["ran"])
            self.assertEqual(reads.call_count, 1)              # the licence database was asked once
            again = self.scan()
            self.assertEqual(again["ran"], [])                 # within a few seconds: nothing is read again
            self.assertEqual(reads.call_count, 1)


class AuditLogWatch(SocCase):
    def test_a_changed_audit_log_is_a_critical_alert(self):
        self.scan()
        self.assertEqual([a for a in self.alerts() if a["rule"] == "audit_chain"], [])
        row = self.store.one("SELECT seq FROM audit ORDER BY seq ASC LIMIT 1")
        self.store.run("UPDATE audit SET summary='nothing to see here' WHERE seq=?", (row["seq"],))   # behind the console's back
        self.scan()
        rows = [a for a in self.alerts() if a["rule"] == "audit_chain"]
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]["severity"], rows[0]["category"]), ("critical", "integrity"))
        self.assertIn(f"Entry {row['seq']}", rows[0]["summary"])
        self.scan()
        self.assertEqual(len([a for a in self.alerts() if a["rule"] == "audit_chain"]), 1)


class Formats(unittest.TestCase):
    def test_cef_escapes_what_would_break_a_line(self):
        record = {"type": "alert", "id": "al-1", "ts": "2026-12-20T10:00:00Z", "severity": "high", "rule": "a|b",
                  "title": "pipe | and \\ back\nline", "summary": "a=b\r\nc", "category": "scope", "count": 2,
                  "status": "open", "device": {"id": "m1", "name": "n=1"}}
        line = soc_mod.to_cef(record)
        self.assertNotIn("\n", line)
        self.assertNotIn("\r", line)
        self.assertEqual(line.split("|")[0], "CEF:0")
        self.assertIn("|a\\|b|pipe \\| and \\\\ back line|8|", line)
        self.assertIn("msg=a\\=b  c", line)
        self.assertIn("dvchost=n\\=1", line)
        self.assertIn("rt=1797760800000", line)

    def test_what_happened_to_an_alert_is_said_in_every_format(self):
        import calendar
        closed_at = "2026-12-21T08:30:00Z"
        seconds = calendar.timegm((2026, 12, 21, 8, 30, 0))
        opened = {"type": "alert", "id": "al-1", "ts": "2026-12-20T10:00:00Z", "severity": "critical", "rule": "integrity",
                  "title": "System files changed on a device", "summary": "changed: 2", "category": "integrity",
                  "count": 1, "status": "open", "change": "opened", "changed_at": "2026-12-20T10:00:05Z",
                  "device": {"id": "m1", "name": "lab-pc-07"}}
        closed = dict(opened, status="closed", change="closed", changed_at=closed_at, closed_at=closed_at,
                      resolution="Re-installed from a verified image")
        grown = dict(opened, change="updated", changed_at=closed_at, count=3)
        # CEF
        line = soc_mod.to_cef(closed)
        self.assertIn("cs2Label=status cs2=closed", line)
        self.assertIn("cs4Label=change cs4=closed cs5Label=resolution cs5=Re-installed from a verified image", line)
        self.assertNotIn("resolution", soc_mod.to_cef(opened))
        # OCSF: Create, Update, Close; the resolution is the finding's comment
        first, more, last = soc_mod.to_ocsf(opened), soc_mod.to_ocsf(grown), soc_mod.to_ocsf(closed)
        self.assertEqual((first["activity_id"], first["type_uid"], first["status_id"], first["status"]), (1, 200401, 1, "New"))
        self.assertNotIn("comment", first)
        self.assertEqual((more["activity_id"], more["type_uid"], more["activity_name"]), (2, 200402, "Update"))
        self.assertEqual((last["activity_id"], last["type_uid"], last["status_id"], last["status"], last["comment"]),
                         (3, 200403, 4, "Resolved", "Re-installed from a verified image"))
        # Shield lists every message as an event of its own: later ones are named, and handling is not a new critical event
        item = soc_mod.to_shield(opened)
        self.assertEqual((item["id"], item["severity"], item["eventType"]), ("al-1", "CRITICAL", "SPECTRANOX_OS_INTEGRITY"))
        self.assertEqual(item["description"], "System files changed on a device: changed: 2")
        item = soc_mod.to_shield(grown)
        self.assertEqual((item["id"], item["severity"], item["eventType"]),
                         (f"al-1-updated-{seconds}", "CRITICAL", "SPECTRANOX_OS_INTEGRITY"))
        self.assertTrue(item["description"].startswith("Update: System files changed"))
        item = soc_mod.to_shield(closed)
        self.assertEqual((item["id"], item["severity"], item["eventType"], item["timestamp"]),
                         (f"al-1-closed-{seconds}", "INFO", "SPECTRANOX_OS_INTEGRITY_CLOSED", seconds * 1000))
        self.assertEqual(item["description"], "Closed: System files changed on a device: changed: 2. "
                                              "Resolution: Re-installed from a verified image")
        # a record from before this field existed still goes out as it did
        old = {k: v for k, v in opened.items() if k not in ("change", "changed_at")}
        self.assertEqual(soc_mod.to_shield(old)["id"], "al-1")
        self.assertEqual(soc_mod.to_ocsf(dict(old, status="closed"))["activity_id"], 3)

    def test_syslog_priority_follows_the_severity(self):
        for severity, pri in (("critical", 106), ("high", 107), ("medium", 108), ("low", 109), ("info", 110)):
            message = soc_mod.to_syslog({"severity": severity, "ts": "2026-12-20T10:00:00Z", "type": "alert"}, "x", "host one")
            self.assertTrue(message.startswith(f"<{pri}>1 2026-12-20T10:00:00Z hostone spectranox-admin-center - alert - x".encode()))


if __name__ == "__main__":
    unittest.main()
