#!/usr/bin/env python3
"""Contract test: what the device code writes must fit the database rules.

The rules (live-build/security/firebase-rules.json) are read here and every
record a device sends without credentials (events, activation rows, machine
bindings, presence) is checked against them: the allowed child names (the keys
of the rule node other than .read, .write, .validate and $other), the required
children (hasChildren), the types (isString, isBoolean, "=== now"), the
regular expressions inside matches(/.../) and the numbers in "length <= N".

The payloads are made by the real functions (report_event, flush_outbox,
activate_license, send_feedback, queue_error_record, heartbeat); only the
transport (_firebase_put, _firebase_get) is replaced, by a recorder. Nothing
touches a network. If the rules or the code change so that the two no longer
agree, this test fails.

The reader of the rules below understands a fixed set of rule terms. A rules
file that uses any other term (a bound written with "<", a pattern with a flag,
a bound placed at another level) FAILS the test EveryRuleTermIsUnderstood, so
that a change to the rules cannot slip past this test by being unreadable to it.
When that happens: teach the reader the new term, then extend the checks.
"""
from __future__ import annotations

import importlib.util
import json
import re
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
RULES_PATH = HERE / ".." / "live-build" / "security" / "firebase-rules.json"

# Private copies of the device modules (they work out their folders when loaded
# and find each other through sys.modules); the names are given back at once.
_NAMES = ("spectranox_guard", "spectranox_control")
_OTHERS = {name: sys.modules.pop(name, None) for name in _NAMES}
try:
    for _name in _NAMES:
        _spec = importlib.util.spec_from_file_location(_name, str(HERE / (_name + ".py")))
        _mod = importlib.util.module_from_spec(_spec)
        sys.modules[_name] = _mod
        _spec.loader.exec_module(_mod)
    guard = sys.modules["spectranox_guard"]
    control = sys.modules["spectranox_control"]
finally:
    for _name, _mod in _OTHERS.items():
        if _mod is not None:
            sys.modules[_name] = _mod
        else:
            sys.modules.pop(_name, None)
assert control.guard is guard

BASE = "https://db.invalid"           # never contacted: the transport is a recorder
KEY = "ABCDE-23456-FGHJK-LMNPQ-RSTUV"
META = {".read", ".write", ".validate", "$other"}


# --------------------------------------------------------------------------- #
# Reading the rules
# --------------------------------------------------------------------------- #

def js_len(text: str) -> int:
    """String length as the rules count it (UTF-16 code units)."""
    return len(text.encode("utf-16-le", "surrogatepass")) // 2


def js_regex(pattern: str) -> re.Pattern:
    """A rules pattern /^...$/ as a Python pattern for fullmatch (the anchors dropped)."""
    if pattern.startswith("^"):
        pattern = pattern[1:]
    if pattern.endswith("$"):
        pattern = pattern[:-1]
    return re.compile(pattern)


class NodeRules:
    """What one rule node (e.g. events/$kind/$id) accepts, read from the rules text."""

    def __init__(self, name: str, chain: list):
        self.name = name
        node = chain[-1][1]
        self.node = node
        self.allowed = {k for k in node if k not in META}
        self.other_refused = node.get("$other", {}).get(".validate") is False
        own = node.get(".validate", "")
        m = re.search(r"hasChildren\(\[([^\]]*)\]\)", own)
        self.required = set(re.findall(r"'([^']+)'", m.group(1))) if m else set()
        # $variable patterns along the path, from every level's .write and .validate
        self.path_patterns = {}
        for _, level in chain:
            for expr in (level.get(".write"), level.get(".validate")):
                if isinstance(expr, str):
                    for var, pat in re.findall(r"(\$\w+)\.matches\(/(.*?)/\)", expr):
                        self.path_patterns[var] = js_regex(pat)
        self.children = {}
        for key in self.allowed:
            expr = node[key].get(".validate", "")
            kind = ("string" if "isString()" in expr else "boolean" if "isBoolean()" in expr
                    else "server_time" if re.search(r"=== now\b", expr) else "any")
            bound = re.search(r"length <= (\d+)", expr)
            pats = [js_regex(p) for p in re.findall(r"newData\.val\(\)\.matches\(/(.*?)/\)", expr)]
            self.children[key] = {"type": kind, "max": int(bound.group(1)) if bound else None, "patterns": pats}
        # patterns the node's own .validate sets on a child: newData.child('x').val().matches(/.../)
        for key, pat in re.findall(r"newData\.child\('(\w+)'\)\.val\(\)\.matches\(/(.*?)/\)", own):
            if key in self.children:
                self.children[key]["patterns"].append(js_regex(pat))

    def problems(self, path_vars: dict, payload) -> list:
        """Every way *payload* at a path with *path_vars* breaks these rules (empty: it fits)."""
        out = []
        if not isinstance(payload, dict):
            return [f"{self.name}: the record is not an object"]
        for var, value in path_vars.items():
            pat = self.path_patterns.get(var)
            if pat is not None and not pat.fullmatch(value):
                out.append(f"{self.name}: {var}={value!r} does not match {pat.pattern}")
            if len(value.encode("utf-8")) > 768 or set(value) & set(".$#[]/"):
                out.append(f"{self.name}: {var}={value!r} is not a valid database key")
        for key in sorted(set(payload) - self.allowed):
            out.append(f"{self.name}: child {key!r} is not allowed (allowed: {sorted(self.allowed)})")
        for key in sorted(self.required - set(payload)):
            out.append(f"{self.name}: required child {key!r} is missing")
        for key, value in payload.items():
            spec = self.children.get(key)
            if spec is None:
                continue
            if value is None:
                out.append(f"{self.name}: {key} is null")
            elif spec["type"] == "string":
                if not isinstance(value, str):
                    out.append(f"{self.name}: {key} must be a string, is {type(value).__name__}")
                    continue
                if spec["max"] is not None and js_len(value) > spec["max"]:
                    out.append(f"{self.name}: {key} is {js_len(value)} long, the rules allow {spec['max']}")
                for pat in spec["patterns"]:
                    if not pat.fullmatch(value):
                        out.append(f"{self.name}: {key}={value!r} does not match {pat.pattern}")
            elif spec["type"] == "boolean" and not isinstance(value, bool):
                out.append(f"{self.name}: {key} must be a boolean, is {type(value).__name__}")
            elif spec["type"] == "server_time" and value != {".sv": "timestamp"}:
                out.append(f"{self.name}: {key} must be the server time {{'.sv': 'timestamp'}}, is {value!r}")
        return out


RULES = json.loads(RULES_PATH.read_text(encoding="utf-8"))["rules"]
SPX = RULES["spectranox"]
NODES = {
    "events": NodeRules("events", [("events", SPX["events"]), ("$kind", SPX["events"]["$kind"]),
                                   ("$id", SPX["events"]["$kind"]["$id"])]),
    "activations": NodeRules("activations", [("activations", SPX["activations"]),
                                             ("$keyhash", SPX["activations"]["$keyhash"]),
                                             ("$machine", SPX["activations"]["$keyhash"]["$machine"])]),
    "machines": NodeRules("machines", [("machines", SPX["machines"]), ("$machine", SPX["machines"]["$machine"])]),
    "presence": NodeRules("presence", [("presence", SPX["presence"]), ("$keyhash", SPX["presence"]["$keyhash"]),
                                       ("$machine", SPX["presence"]["$keyhash"]["$machine"])]),
}
PATH_VARS = {"events": ("$kind", "$id"), "activations": ("$keyhash", "$machine"),
             "machines": ("$machine",), "presence": ("$keyhash", "$machine")}


# --------------------------------------------------------------------------- #
# Making real payloads
# --------------------------------------------------------------------------- #

class Device(unittest.TestCase):
    """A sandboxed device whose database writes are recorded, never sent."""

    def setUp(self):
        tmp = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="spx-contract-")))
        var, run = tmp / "var", tmp / "run"
        for name, value in (("VAR_DIR", var), ("RUN_DIR", run), ("OUTBOX_DIR", var / "outbox"),
                            ("REJECTED_DIR", var / "rejected"), ("STATE_PATH", var / "state.json"),
                            ("LICENSE_STATE_PATH", var / "license.json"), ("MACHINE_ID_CACHE", run / "machine-id"),
                            ("OS_VERSION_PATH", tmp / "version"), ("CONFIG_PATH", tmp / "no-guard.json")):
            self.enterContext(mock.patch.object(guard, name, value))
        self.enterContext(mock.patch.object(guard, "_can_connect", return_value=False))
        self.enterContext(mock.patch.object(guard, "_raw_machine_source", return_value="dmi:contract-test"))
        self.cfg = dict(guard.DEFAULT_CONFIG, firebase_db_url=BASE, network_timeout_sec=1)
        self.enterContext(mock.patch.object(guard, "load_config", return_value=dict(self.cfg)))
        self.writes = []

        def record(url, payload, timeout):
            self.writes.append((url, json.loads(json.dumps(payload))))     # exactly what goes on the wire
            return True

        def no_reads(url, timeout):
            if "/licenses/" in url:
                return {"issued": True}
            return None

        self.enterContext(mock.patch.object(guard, "_firebase_put", side_effect=record))
        self.enterContext(mock.patch.object(guard, "_firebase_get", side_effect=no_reads))

    def flush(self):
        out = guard.flush_outbox(self.cfg)
        self.assertEqual(out["remaining"], 0, out)

    def by_node(self) -> list:
        """[(node name, {path var: value}, payload)] for every recorded write."""
        rows = []
        for url, payload in self.writes:
            self.assertTrue(url.startswith(BASE + "/spectranox/") and url.endswith(".json"), url)
            parts = url[len(BASE) + 1:-5].split("/")
            node = parts[1]
            self.assertIn(node, NODES, f"the device wrote outside the four device nodes: {url}")
            rest = parts[2:]
            names = PATH_VARS[node]
            self.assertEqual(len(rest), len(names), url)
            rows.append((node, dict(zip(names, rest)), payload))
        return rows

    def assert_fits(self, rows=None):
        rows = self.by_node() if rows is None else rows
        self.assertTrue(rows, "nothing was written")
        for node, path_vars, payload in rows:
            rules = NODES[node]
            self.assertEqual(rules.problems(path_vars, payload), [], (node, path_vars, payload))
            if node == "events":
                self.assertEqual(payload["kind"], path_vars["$kind"])
                self.assertTrue(path_vars["$id"].startswith(payload["machine"] + "-"), path_vars)
            if node == "activations":
                self.assertEqual(payload["machine"], path_vars["$machine"])
                self.assertEqual(payload.get("seen"), {".sv": "timestamp"})
        return rows


class TheRulesAreRead(unittest.TestCase):
    """The parser above must find what it checks, or every other test would pass by finding nothing."""

    def test_the_four_device_nodes_have_names_bounds_and_patterns(self):
        ev = NODES["events"]
        self.assertTrue(ev.allowed and ev.required and ev.other_refused)
        self.assertIn("$id", ev.path_patterns)
        self.assertIn("$kind", ev.path_patterns)
        self.assertTrue(any(c["max"] for c in ev.children.values()))
        self.assertTrue(ev.children["machine"]["patterns"])
        act = NODES["activations"]
        self.assertEqual(act.children["seen"]["type"], "server_time")
        self.assertIn("$keyhash", act.path_patterns)
        self.assertTrue(NODES["machines"].required)
        self.assertTrue(NODES["machines"].children["key_hash"]["patterns"])   # from the node's own .validate
        pres = NODES["presence"]
        self.assertTrue(pres.children["scope"]["patterns"])
        self.assertEqual(pres.children["live"]["type"], "boolean")
        for node in NODES.values():
            self.assertTrue(node.other_refused, node.name)          # nothing but the named children
            self.assertTrue(all(c["type"] != "any" for c in node.children.values()), node.name)

    def test_the_checker_catches_what_the_rules_refuse(self):
        m = "ab" * 12
        good = {"kind": "x", "machine": m, "ts": "2026-12-22T00:00:00Z", "detail": "{}"}
        ids = {"$kind": "x", "$id": f"{m}-20261222T000000Z-abcdef"}
        self.assertEqual(NODES["events"].problems(ids, good), [])
        for bad in (dict(good, extra=1), dict(good, detail={"a": 1}), dict(good, detail="x" * 12001),
                    dict(good, version="v" * 41), dict(good, product="p" * 65), dict(good, machine="XYZ")):
            self.assertTrue(NODES["events"].problems(ids, bad), bad)
        self.assertTrue(NODES["events"].problems(dict(ids, **{"$kind": "a.b"}), good))
        self.assertTrue(NODES["events"].problems(dict(ids, **{"$id": "nope"}), good))
        self.assertTrue(NODES["presence"].problems({"$keyhash": "0" * 32, "$machine": m},
                                                   {"ts": "t", "version": "v", "scope": "maybe"}))
        self.assertTrue(NODES["activations"].problems({"$keyhash": "0" * 32, "$machine": m},
                                                      {"machine": m, "activated": "t", "seen": 5}))


class EventsFitTheRules(Device):
    def test_events_of_several_kinds_fit(self):
        nested = {"outer.key": {"in.ner": {"deep": [1, {"x.y": None}, "z"]}, "n": 1.5}, "ok": True}
        for kind, detail in (("unseal", None), ("integrity_mismatch", {"files": [f"/usr/bin/t{i}" for i in range(3000)]}),
                             ("recon.done/x y", nested), ("scope_violation", {"tool": "nmap", "target": "10.0.0.1"}),
                             ("k" * 100, {"a": "b"}), ("diagnostics", {"big": "é" * 30000})):
            guard.report_event(kind, detail, self.cfg)
        self.flush()
        rows = self.assert_fits()
        self.assertEqual(len(rows), 6)
        details = {p["kind"]: json.loads(p["detail"]) for _, _, p in rows}
        self.assertEqual(details["recon_done_x_y"], nested)                 # dotted keys survive inside the text
        self.assertIs(details["integrity_mismatch"]["truncated"], True)     # too long: cut, and says so
        self.assertIs(details["diagnostics"]["truncated"], True)
        self.assertEqual(details["unseal"], {})

    def test_feedback_of_4000_non_latin_characters_fits(self):
        text = ("नमस्ते दुनिया 😀 Привет мир 你好世界 ") * 200
        text = text[:4000]
        with mock.patch.object(control, "_is_root", return_value=True), \
                mock.patch.object(control, "_who", return_value={"edition": "student", "mode": "online",
                                                                 "tier": "4b", "key_hash": "0" * 32}), \
                mock.patch.object(control, "diagnostics_snapshot",
                                  return_value={"hardware": {"gpu.name": "x" * 9000, "list": list(range(500))}}), \
                mock.patch.object(guard, "os_version", return_value="1.0.0"):
            self.assertTrue(control.send_feedback(text, "bug", 5)["queued"])
            self.assertTrue(control.send_feedback(text, "idea", None, include_diagnostics=True)["queued"])
        self.flush()
        rows = self.assert_fits()
        self.assertEqual([p["kind"] for _, _, p in rows], ["feedback", "feedback"])
        first = json.loads(rows[0][2]["detail"])
        self.assertEqual(first["text"], text.strip())                        # whole: it fits
        self.assertGreater(js_len(rows[0][2]["detail"]), 4000)
        second = json.loads(rows[1][2]["detail"])
        self.assertIs(second["truncated"], True)                             # with diagnostics it does not
        self.assertTrue(second["head"].startswith('{"category":"idea"'))

    def test_a_client_error_report_fits(self):
        record = {"component": "settings.app", "type": "KeyError", "message": "boom \x1b[2J" + "m" * 1000,
                  "where": [["/usr/lib/a.py", "f", 3]] * 20, "context": {"op.name": "x", "nested": {"a": 1}}}
        with mock.patch.object(control, "diagnostics_level", return_value="full"), \
                mock.patch.object(control, "_rate_check", return_value=(True, "")), \
                mock.patch.object(control, "_who", return_value={"edition": "student", "mode": "offline",
                                                                 "tier": "4b", "key_hash": "0" * 32}):
            self.assertTrue(control.queue_error_record(record)["queued"])
        self.flush()
        (_, _, payload), = self.assert_fits()
        self.assertEqual(payload["kind"], "client_error")

    def test_an_event_from_an_old_outbox_with_odd_values_fits(self):
        guard.OUTBOX_DIR.mkdir(parents=True)
        old = {"kind": "tamper", "machine": guard.machine_id(), "product": 12345, "version": None,
               "ts": "2026-12-22T00:00:00Z" * 4, "detail": "a plain string", "stray": "field"}
        (guard.OUTBOX_DIR / "0000000000000001-aaaaaaaa.json").write_text(json.dumps(old), encoding="utf-8")
        with mock.patch.object(guard, "_too_old", return_value=False):
            self.flush()
        (_, _, payload), = self.assert_fits()
        self.assertEqual(payload["product"], "12345")
        self.assertNotIn("version", payload)
        self.assertEqual(json.loads(payload["detail"]), "a plain string")


class ActivationFitsTheRules(Device):
    def test_activation_row_machine_binding_and_event_fit_in_that_order(self):
        res = guard.activate_license(KEY, self.cfg)
        self.assertTrue(res["ok"], res)
        rows = self.assert_fits()
        self.assertEqual([n for n, _, _ in rows], ["activations", "machines", "events"])
        (_, avars, act), (_, mvars, binding), _ = rows
        self.assertEqual(act["seen"], {".sv": "timestamp"})
        self.assertEqual(avars["$keyhash"], binding["key_hash"])
        self.assertEqual(avars["$machine"], mvars["$machine"])

    def test_long_product_and_version_names_are_cut_to_the_rules(self):
        cfg = dict(self.cfg, product="Spectranox " * 20)
        with mock.patch.object(guard, "os_version", return_value="1.0.0-" + "rc" * 40):
            self.assertTrue(guard.activate_license(KEY, cfg)["ok"])
        self.assert_fits()


class PresenceFitsTheRules(Device):
    def beat(self, edition="student", mode="online", tier="4b", version="1.0.0", live=False, scope=""):
        with mock.patch.object(control, "load_state", return_value={"license": {"key_hash": "0" * 32}}), \
                mock.patch.object(control, "entitlements", return_value={"licensed": True, "edition": edition}), \
                mock.patch.object(control, "diagnostics_level", return_value="full"), \
                mock.patch.object(control, "_is_root", return_value=True), \
                mock.patch.object(control, "_ai_settings", return_value={}), \
                mock.patch.object(control, "_ai_mode_tier", return_value=(mode, tier)), \
                mock.patch.object(control, "scope_wrappers_state", return_value=scope), \
                mock.patch.object(control, "load_config", return_value={}), \
                mock.patch.object(guard, "os_version", return_value=version), \
                mock.patch.object(guard, "is_live_boot", return_value=live):
            self.assertTrue(control.heartbeat()["queued"])

    def test_presence_records_fit_whatever_the_machine_reports(self):
        self.beat()
        self.beat(scope="ok", live=True)
        self.beat(edition="e" * 100, mode="m" * 100, tier="t" * 50, version="v" * 100, scope="missing")
        self.beat(edition=None, mode=None, tier=4, scope="weird")
        self.beat(live="yes", scope=None)
        self.flush()
        rows = self.assert_fits()
        self.assertEqual([n for n, _, _ in rows], ["presence"] * 5)
        payloads = [p for _, _, p in rows]
        self.assertEqual(set(payloads[0]), {"ts", "version", "edition", "mode", "tier", "live"})
        self.assertEqual(payloads[1]["scope"], "ok")
        self.assertNotIn("edition", payloads[3])
        self.assertNotIn("tier", payloads[3])
        self.assertNotIn("scope", payloads[3])
        self.assertIs(payloads[4]["live"], True)


class EveryKeySentIsAllowed(Device):
    def test_all_device_writes_together(self):
        self.assertTrue(guard.activate_license(KEY, self.cfg)["ok"])
        guard.report_event("feedback", {"text": "x" * 20000}, self.cfg)
        guard.report_event("unseal", None, self.cfg)
        rows = self.assert_fits()                  # per record: keys, types, patterns and bounds
        sent = {}
        for node, _, payload in rows:
            sent.setdefault(node, set()).update(payload)
        self.assertEqual(set(sent), {"activations", "machines", "events"})
        for node, keys in sent.items():
            self.assertLessEqual(keys, NODES[node].allowed, node)
        for node, _, payload in rows:              # every string the device sends has a bound, and keeps it
            for key, value in payload.items():
                if isinstance(value, str) and NODES[node].children[key]["max"] is not None:
                    self.assertLessEqual(js_len(value), NODES[node].children[key]["max"], (node, key))


# --------------------------------------------------------------------------- #
# The reader must understand every term of the rules it stands in for
# --------------------------------------------------------------------------- #

_RX = r"/\^[^/]*\$/"                 # an anchored pattern without flags: /^...$/
KNOWN_TERMS = [re.compile(t) for t in (
    r"newData\.exists\(\)",
    r"!data\.exists\(\)",
    r"\$\w+\.matches\(" + _RX + r"\)",
    r"newData\.hasChildren\(\[[^\]]*\]\)",
    r"newData\.child\('\w+'\)\.isString\(\)",
    r"newData\.child\('\w+'\)\.val\(\)\.matches\(" + _RX + r"\)",
    r"newData\.child\('\w+'\)\.val\(\) === \$\w+",
    r"\$\w+\.beginsWith\(newData\.child\('\w+'\)\.val\(\) \+ '-'\)",
    r"newData\.isString\(\)",
    r"newData\.isBoolean\(\)",
    r"newData\.val\(\)\.length <= \d+",
    r"newData\.val\(\)\.matches\(" + _RX + r"\)",
    r"newData\.val\(\) === now",
    r"root\.child\('spectranox/licenses/' \+ \$keyhash\)\.exists\(\)",
    r"root\.child\('spectranox/licenses/' \+ \$keyhash \+ '/revoked'\)\.val\(\) !== true",
    r"root\.child\('spectranox/licenses/' \+ newData\.child\('key_hash'\)\.val\(\)\)\.exists\(\)",
    r"root\.child\('spectranox/activations/' \+ newData\.child\('key_hash'\)\.val\(\) \+ '/' \+ \$machine\)\.exists\(\)",
)]


def rule_terms(node, where=""):
    """Every (place, term) of the .read/.write/.validate expressions in a rule tree."""
    for key, value in node.items():
        if key in (".read", ".write", ".validate"):
            if isinstance(value, bool):
                continue
            for term in str(value).split("&&"):
                yield f"{where}/{key}", term.strip()
        elif isinstance(value, dict):
            yield from rule_terms(value, f"{where}/{key}")


class EveryRuleTermIsUnderstood(unittest.TestCase):
    def test_no_rule_of_a_device_node_uses_a_term_this_test_cannot_read(self):
        unknown = []
        for name in NODES:
            for place, term in rule_terms(SPX[name], name):
                if not any(known.fullmatch(term) for known in KNOWN_TERMS):
                    unknown.append(f"{place}: {term}")
        self.assertEqual(unknown, [], "the rules use terms this contract test does not understand; "
                                      "teach it the term before trusting it")

    def test_the_reader_refuses_what_it_would_misread(self):
        def understood(term):
            return any(known.fullmatch(term) for known in KNOWN_TERMS)
        for term in ("newData.val().length < 20",                       # a strict bound
                     "newData.val().matches(/^[0-9]+$/i)",              # a pattern with a flag
                     "newData.child('detail').val().length <= 8000",    # a bound at the node's level
                     "newData.val().length <= 40 || true",              # an escape hatch
                     "auth != null", "true"):
            self.assertFalse(understood(term), term)
        for term in ("newData.val().length <= 40", "newData.val() === now", "!data.exists()"):
            self.assertTrue(understood(term), term)

    def test_nothing_can_be_read_or_written_outside_the_known_nodes(self):
        self.assertIs(RULES[".read"], False)
        self.assertIs(RULES[".write"], False)
        self.assertEqual(set(RULES), {".read", ".write", "spectranox"})
        self.assertEqual(set(SPX), {"licenses", "machines", "activations", "events", "public",
                                    "presence", "remote", "usage", "gateway"})
        # the remote area is readable and writable only by the signed-in owner (auth.uid),
        # never anonymously; a device never writes here (the remote link does, with auth)
        self.assertIn("auth.uid === $uid", SPX["remote"]["$uid"][".read"])
        for name in ("usage", "gateway"):
            self.assertEqual(SPX[name], {".read": False, ".write": False})
        self.assertEqual(SPX["public"], {".read": True, ".write": False})
        self.assertIs(SPX["licenses"]["$keyhash"][".write"], False)
        # what a device wrote can never be removed or replaced by a device
        self.assertIn("!data.exists()", SPX["events"]["$kind"]["$id"][".write"])
        self.assertIn("!data.exists()", SPX["activations"]["$keyhash"]["$machine"][".write"])
        for node in (SPX["events"]["$kind"]["$id"], SPX["activations"]["$keyhash"]["$machine"],
                     SPX["machines"]["$machine"], SPX["presence"]["$keyhash"]["$machine"]):
            self.assertIn("newData.exists()", node[".write"])


class RetriesAndOldRecords(Device):
    def test_a_retried_event_gets_a_new_id_each_time(self):
        # Events are create-only: a second send under the same id would be refused for ever.
        attempts = []

        def flaky(url, payload, timeout):
            attempts.append(url)
            if len(attempts) < 3:
                raise urllib.error.URLError("offline")
            self.writes.append((url, json.loads(json.dumps(payload))))
            return True
        with mock.patch.object(guard, "_firebase_put", side_effect=flaky):
            guard.report_event("unseal", {"live": True}, self.cfg)        # first try, at once
            guard.flush_outbox(self.cfg)                                   # second try
            self.assertEqual(guard.flush_outbox(self.cfg)["remaining"], 0)  # third try: delivered
        self.assertEqual(len(attempts), 3)
        self.assertEqual(len(set(attempts)), 3, "every attempt must use an id of its own")
        self.assert_fits()

    def test_an_activation_queued_by_an_earlier_version_is_made_to_fit(self):
        machine = guard.machine_id()
        key_hash = guard.license_key_hash(KEY)
        guard.OUTBOX_DIR.mkdir(parents=True)
        old_row = {"_put": f"spectranox/activations/{key_hash}/{machine}",
                   "payload": {"machine": machine, "activated": "2026-12-01T00:00:00Z",
                               "product": "Spectranox " * 20, "version": "1.0.0", "stray": "field"}}
        old_binding = {"_put": f"spectranox/machines/{machine}",
                       "payload": {"key_hash": key_hash, "activated": "2026-12-01T00:00:00Z", "stray": 1}}
        (guard.OUTBOX_DIR / "0000000000000001-aaaaaaaa.json").write_text(json.dumps(old_row), encoding="utf-8")
        (guard.OUTBOX_DIR / "0000000000000002-bbbbbbbb.json").write_text(json.dumps(old_binding), encoding="utf-8")
        with mock.patch.object(guard, "_too_old", return_value=False):
            self.flush()
        rows = self.assert_fits()
        self.assertEqual([n for n, _, _ in rows], ["activations", "machines"])
        self.assertEqual(rows[0][2]["seen"], {".sv": "timestamp"})

    def test_a_refused_record_waits_longer_each_time_and_holds_nothing_back(self):
        calls = []

        def refuse_feedback(url, payload, timeout):
            calls.append(url)
            if "/events/feedback/" in url:
                raise urllib.error.HTTPError(url, 401, "Permission denied", None, None)
            self.writes.append((url, json.loads(json.dumps(payload))))
            return True
        clock = [1_800_000_000.0]
        with mock.patch.object(guard, "_firebase_put", side_effect=refuse_feedback), \
                mock.patch.object(guard.time, "time", side_effect=lambda: clock[0]):
            guard.report_event("feedback", {"text": "x"}, self.cfg, defer=True)
            guard.report_event("unseal", None, self.cfg, defer=True)
            out = guard.flush_outbox(self.cfg)
            self.assertEqual((out["sent"], out["skipped"], out["remaining"]), (1, 1, 1))   # the refused one did not block
            tries = lambda: sum("/events/feedback/" in u for u in calls)
            self.assertEqual(tries(), 1)
            guard.flush_outbox(self.cfg)                       # at once again: no request is spent on it
            self.assertEqual(tries(), 1)
            clock[0] += guard.REFUSED_BACKOFF_MIN_SEC + 1      # 15 minutes later: tried again
            guard.flush_outbox(self.cfg)
            self.assertEqual(tries(), 2)
            clock[0] += guard.REFUSED_BACKOFF_MIN_SEC + 1      # the wait has doubled: not yet
            guard.flush_outbox(self.cfg)
            self.assertEqual(tries(), 2)
            clock[0] += guard.REFUSED_BACKOFF_MIN_SEC          # 30 minutes after the second refusal: again
            guard.flush_outbox(self.cfg)
            self.assertEqual(tries(), 3)
            clock[0] += guard.MAX_REFUSED_AGE_HOURS * 3600     # two days on: set aside, whatever the wait says
            out = guard.flush_outbox(self.cfg)
            self.assertEqual((out["rejected"], out["remaining"]), (1, 0))
            self.assertFalse((guard.OUTBOX_DIR / ".refused").exists(), "the waiting list is emptied with it")


if __name__ == "__main__":
    unittest.main(verbosity=2)
