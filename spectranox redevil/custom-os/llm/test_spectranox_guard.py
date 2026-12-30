#!/usr/bin/env python3
"""Tests for the Spectranox Guard core. No network: the license server is a
stand-in, and keys are throwaway Ed25519 pairs made with openssl."""
import contextlib
import importlib.util
import io
import json
import shutil
import subprocess
import tempfile
import time
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

_HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("spectranox_guard", str(_HERE / "spectranox_guard.py"))
g = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(g)

HAVE_OPENSSL = shutil.which("openssl") is not None
KEY = "ABCDE-23456-FGHJK-LMNPQ-RSTUV"


def http_error(code):
    return urllib.error.HTTPError("http://x", code, "err", {}, io.BytesIO(b"{}"))


class Sandbox(unittest.TestCase):
    """Every test gets its own state folders."""

    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        var, run = self.tmp / "var", self.tmp / "run"
        for name, value in (("VAR_DIR", var), ("RUN_DIR", run), ("OUTBOX_DIR", var / "outbox"),
                            ("REJECTED_DIR", var / "rejected"), ("STATE_PATH", var / "state.json"),
                            ("LICENSE_STATE_PATH", var / "license.json"),
                            ("MACHINE_ID_CACHE", run / "machine-id"),
                            ("OS_VERSION_PATH", self.tmp / "version")):
            self.enterContext(mock.patch.object(g, name, value))
        # No test opens a real connection: the reachability probe says "no" unless a test replaces it.
        self.enterContext(mock.patch.object(g, "_can_connect", return_value=False))
        self.cfg = dict(g.DEFAULT_CONFIG, firebase_db_url="https://db.example", network_timeout_sec=1)


class LicenseFormat(unittest.TestCase):
    def test_valid_and_invalid(self):
        # 25 letters and numbers, however they are typed
        for good in (KEY, " abcde-23456-fghjk-lmnpq-rstuv ", "abcde23456fghjklmnpqrstuv",
                     "ABCDE 23456 FGHJK LMNPQ RSTUV", "ABCDE-23456-FGHJK-LMNPQ-RSTUV-"):
            self.assertTrue(g.valid_license_format(good), good)
            self.assertEqual(g.normalize_license_key(good), KEY)
        for bad in ("", "ABCDE", "ABCDE-23456-FGHJK-LMNPQ-RSTU", "ABCDE-23456-FGHJK-LMNPQ-RSTUVW",
                    "ABCDE-23456-FGHJK-LMNPQ-RST!V", "SPTX-ABCD-2345-EFGH-JKLM", None):
            self.assertFalse(g.valid_license_format(bad), bad)
        self.assertEqual(len(g.KEY_PATTERN.replace("-", "")), 25)

    def test_key_hash_is_stable(self):
        self.assertEqual(g.license_key_hash(KEY), g.license_key_hash(" abcde 23456 fghjk lmnpq rstuv "))
        self.assertEqual(g.license_key_hash(KEY), g.license_key_hash("abcde23456fghjklmnpqrstuv"))
        self.assertEqual(len(g.license_key_hash(KEY)), 32)
        self.assertNotEqual(g.license_key_hash(KEY), g.license_key_hash("ABCDE-23456-FGHJK-LMNPQ-RSTUW"))


class LicenseGenerator(unittest.TestCase):
    """The vendor's key tool must agree with the OS about what a key is."""

    @classmethod
    def setUpClass(cls):
        path = Path(__file__).resolve().parent.parent / "live-build" / "security" / "new-license.py"
        if not path.is_file():
            raise unittest.SkipTest(f"{path} not present")
        spec = importlib.util.spec_from_file_location("new_license", path)
        cls.tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.tool)

    def test_generated_keys_are_keys_to_the_os(self):
        seen = set()
        for _ in range(200):
            key = self.tool.new_key()
            self.assertTrue(g.valid_license_format(key), key)
            self.assertEqual(g.normalize_license_key(key), key)
            self.assertEqual(self.tool.key_hash(key), g.license_key_hash(key))
            self.assertEqual(self.tool.key_hash(key.lower().replace("-", " ")), g.license_key_hash(key))
            seen.add(key)
        self.assertEqual(len(seen), 200)
        for ch in "0O1I":                                # none of the characters that get misread
            self.assertNotIn(ch, self.tool.ALPHABET)

    def test_ledger_issue_revoke_export(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(self.tool, "LEDGER", Path(tmp) / "licenses.json"), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(self.tool.main(["new", "3", "--label", "batch A", "--expires", "2031-12-31"]), 0)
            ledger = self.tool.load()
            self.assertEqual(len(ledger), 3)
            h, rec = sorted(ledger.items())[0]
            self.assertEqual(h, g.license_key_hash(rec["key"]))
            self.assertEqual(self.tool.main(["revoke", rec["key"].lower(), "--reason", "refund"]), 0)
            self.assertEqual(self.tool.main(["export"]), 0)
            node = json.loads((Path(tmp) / "licenses-to-import.json").read_text(encoding="utf-8"))
            self.assertEqual(set(node), set(ledger))
            self.assertTrue(node[h]["revoked"])
            self.assertEqual(sum(1 for v in node.values() if v.get("revoked")), 1)
            text = json.dumps(node)
            for r in ledger.values():                    # what is published holds no key and no label
                self.assertNotIn(r["key"], text)
            self.assertNotIn("batch A", text)
            self.assertTrue(all(v["issued"] and v["expires"] == "2031-12-31" for v in node.values()))
            self.assertEqual(self.tool.main(["unrevoke", h]), 0)
            self.assertFalse(self.tool.load()[h]["revoked"])
            self.assertEqual(self.tool.main(["list"]), 0)
        self.assertIn("batch A", out.getvalue())


class MachineId(Sandbox):
    def test_same_id_every_time_and_anonymous(self):
        with mock.patch.object(g, "_raw_machine_source", return_value="dmi:1234-abcd"):
            first, second = g.machine_id(), g.machine_id()
        self.assertEqual(first, second)
        self.assertRegex(first, r"^[0-9a-f]{24}$")
        self.assertNotIn("1234", first)

    def test_hardware_id_comes_before_the_per_boot_one(self):
        # On a live system /etc/machine-id changes at every boot; hardware does not.
        with mock.patch.object(g, "_dmi", side_effect=lambda n: "aaaa-bbbb" if n == "product_uuid" else ""):
            self.assertEqual(g._raw_machine_source(), "dmi:aaaa-bbbb")

    def test_placeholder_hardware_ids_are_ignored(self):
        with mock.patch.object(g, "_dmi", return_value="00000000-0000-0000-0000-000000000000"):
            self.assertFalse(g._raw_machine_source().startswith("dmi:"))

    def test_empty_stored_id_does_not_collapse_to_a_constant(self):
        (self.tmp / "var").mkdir()
        (self.tmp / "var" / "machine-id").write_text("")
        with mock.patch.object(g, "_dmi", return_value=""), \
             mock.patch.object(Path, "read_text", return_value=""):      # every id file is empty
            source = g._raw_machine_source()
        self.assertTrue(source.startswith("rnd:") and len(source) > 20)


class Reporter(Sandbox):
    def test_event_carries_no_host_name_or_raw_key(self):
        event = g._event_envelope("unseal", {"a": 1}, self.cfg)
        self.assertEqual(set(event), {"kind", "machine", "product", "version", "ts", "detail"})

    def test_kind_is_made_safe_for_the_database(self):
        self.assertEqual(g._event_envelope("recon.done/x", None, self.cfg)["kind"], "recon_done_x")

    def test_offline_event_is_kept_then_sent(self):
        with mock.patch.object(g, "_send_one", return_value=False):
            res = g.report_event("tamper", {"a": 1}, self.cfg)
        self.assertFalse(res["delivered"])
        self.assertEqual(g._outbox_count(), 1)
        sent = []
        with mock.patch.object(g, "_send_one", side_effect=lambda e, c: sent.append(e) or True):
            out = g.flush_outbox(self.cfg)
        self.assertEqual((out["sent"], g._outbox_count()), (1, 0))
        self.assertEqual((sent[0]["kind"], sent[0]["detail"]), ("tamper", {"a": 1}))

    def test_deferred_event_makes_no_network_call(self):
        with mock.patch.object(g, "_send_one", side_effect=AssertionError("network used")):
            res = g.report_event("unseal", None, self.cfg, defer=True)
        self.assertFalse(res["delivered"])
        self.assertEqual(g._outbox_count(), 1)

    def test_flush_stops_when_the_network_drops_and_keeps_the_rest(self):
        with mock.patch.object(g, "_send_one", return_value=False):
            for i in range(3):
                g.report_event("unseal", {"i": i}, self.cfg)
        calls = []
        with mock.patch.object(g, "_send_one", side_effect=lambda e, c: calls.append(1) or len(calls) == 1):
            out = g.flush_outbox(self.cfg)
        self.assertEqual((out["sent"], g._outbox_count()), (1, 2))

    def test_an_entry_the_server_refuses_for_good_does_not_block_the_queue(self):
        with mock.patch.object(g, "_send_one", return_value=False):
            g.report_event("bad", None, self.cfg)
            g.report_event("good", None, self.cfg)
        with mock.patch.object(g, "_send_one", side_effect=lambda e, c: None if e["kind"] == "bad" else True):
            out = g.flush_outbox(self.cfg)
        self.assertEqual((out["sent"], out["rejected"], g._outbox_count()), (1, 1, 0))
        self.assertEqual(len(list(g.REJECTED_DIR.glob("*.json"))), 1)

    def test_http_400_is_final_401_is_a_refusal_and_503_is_retried(self):
        for codes, expected in (((400, 413, 414), None), ((401, 403, 404), g.REFUSED), ((429, 500, 503), False)):
            for code in codes:
                err = http_error(code)
                self.addCleanup(err.close)
                with mock.patch.object(g, "_firebase_put", side_effect=err):
                    self.assertEqual(g._put("https://db.example/x.json", {}, self.cfg), expected, code)
        with mock.patch.object(g, "_firebase_put", side_effect=OSError("down")):
            self.assertIs(g._put("https://db.example/x.json", {}, self.cfg), False)

    def queue(self, *kinds):
        with mock.patch.object(g, "_send_one", return_value=False):
            for kind in kinds:
                g.report_event(kind, {"k": kind}, self.cfg)

    def test_a_refused_entry_is_skipped_and_kept_and_does_not_hold_back_the_rest(self):
        self.queue("refused", "a", "b")
        sent = []
        with mock.patch.object(g, "_send_one",
                               side_effect=lambda e, c: g.REFUSED if e["kind"] == "refused" else sent.append(e["kind"]) or True):
            out = g.flush_outbox(self.cfg)
        self.assertEqual(sent, ["a", "b"])
        self.assertEqual((out["sent"], out["skipped"], out["rejected"], out["remaining"]), (2, 1, 0, 1))
        self.assertFalse(g.REJECTED_DIR.exists() and list(g.REJECTED_DIR.glob("*.json")))
        # A refused entry waits before it is tried again (15 minutes the first time): a flush
        # straight after spends no request on it.
        with mock.patch.object(g, "_send_one", return_value=True) as again:
            out = g.flush_outbox(self.cfg)
            self.assertEqual((out["sent"], out["skipped"], again.call_count), (0, 1, 0))
        # Once the wait is over and the database accepts it: it goes, and nothing is left.
        later = time.time() + g.REFUSED_BACKOFF_MIN_SEC + 5
        with mock.patch.object(g, "_send_one", return_value=True), \
                mock.patch.object(g.time, "time", return_value=later):
            self.assertEqual(g.flush_outbox(self.cfg)["sent"], 1)
        self.assertEqual(g._outbox_count(), 0)
        self.assertFalse((g.OUTBOX_DIR / ".refused").exists())

    def test_a_network_failure_still_stops_the_flush_in_order(self):
        self.queue("refused", "offline", "later")
        seen = []

        def send(e, c):
            seen.append(e["kind"])
            return g.REFUSED if e["kind"] == "refused" else False

        with mock.patch.object(g, "_send_one", side_effect=send):
            out = g.flush_outbox(self.cfg)
        self.assertEqual(seen, ["refused", "offline"])     # "later" is not tried after the failure
        self.assertEqual((out["sent"], out["skipped"], out["remaining"]), (0, 1, 3))

    def test_an_entry_still_refused_after_48_hours_is_set_aside(self):
        g.OUTBOX_DIR.mkdir(parents=True)
        now_ms = int(g.time.time() * 1000)
        event = g._event_envelope("old", {}, self.cfg)
        for hours, tag in ((49, "aaaaaaaa"), (47, "bbbbbbbb")):
            name = f"{now_ms - hours * 3600 * 1000:016d}-{0:012d}-{tag}.json"
            (g.OUTBOX_DIR / name).write_text(json.dumps(event), encoding="utf-8")
        with mock.patch.object(g, "_send_one", return_value=g.REFUSED):
            out = g.flush_outbox(self.cfg)
        self.assertEqual((out["rejected"], out["skipped"], out["remaining"]), (1, 1, 1))
        self.assertTrue(next(g.REJECTED_DIR.glob("*.json")).name.endswith("aaaaaaaa.json"))
        self.assertTrue(next(g.OUTBOX_DIR.glob("*.json")).name.endswith("bbbbbbbb.json"))

    def test_a_refused_immediate_send_keeps_the_event_in_the_outbox(self):
        with mock.patch.object(g, "_send_one", return_value=g.REFUSED):
            res = g.report_event("tamper", {"a": 1}, self.cfg)
        self.assertFalse(res["delivered"])
        self.assertEqual(g._outbox_count(), 1)

    def test_entries_queued_in_the_same_millisecond_keep_their_order(self):
        with mock.patch.object(g.time, "time", return_value=1_800_000_000.0):
            paths = [g._queue_put(f"spectranox/x/{i}", {"i": i}) for i in range(300)]
        names = [p.name for p in paths]
        self.assertEqual(sorted(names), names)
        self.assertEqual(len(set(names)), 300)
        self.assertTrue(all(n.startswith(f"{1_800_000_000_000:016d}-") for n in names))
        self.assertFalse(any(g._too_old(p, 10 ** 12) for p in paths))     # the age check still reads the time
        order = []
        with mock.patch.object(g, "_deliver", side_effect=lambda e, c: order.append(e["payload"]["i"]) or True):
            g.flush_outbox(self.cfg)
        self.assertEqual(order, list(range(300)))

    def test_a_small_clock_step_back_does_not_reorder_the_outbox(self):
        times = iter([1_800_000_010.0, 1_800_000_000.0])        # the clock steps back 10 s
        with mock.patch.object(g.time, "time", side_effect=lambda: next(times)):
            first, second = g._queue_put("a/1", {}), g._queue_put("a/2", {})
        self.assertLess(first.name, second.name)


class EventWire(Sandbox):
    """What goes over the wire for an event: exactly what firebase-rules.json accepts."""

    def wire(self, kind, detail, **cfg):
        sent = []
        cfg = dict(self.cfg, **cfg)
        with mock.patch.object(g, "_raw_machine_source", return_value="dmi:wire"), \
                mock.patch.object(g, "_firebase_put", side_effect=lambda u, p, t: sent.append((u, p)) or True):
            self.assertTrue(g.report_event(kind, detail, cfg)["delivered"])
        (url, payload), = sent
        return url, payload

    def test_only_the_six_keys_and_detail_as_one_json_string(self):
        url, p = self.wire("feedback", {"text": "hi", "b": {"x.y": [1, 2]}, "a": None})
        self.assertEqual(set(p), {"kind", "machine", "product", "version", "ts", "detail"})
        self.assertIsInstance(p["detail"], str)
        self.assertEqual(p["detail"], '{"a":null,"b":{"x.y":[1,2]},"text":"hi"}')   # compact, sorted
        self.assertRegex(p["machine"], r"^[0-9a-f]{24}$")
        self.assertRegex(url, r"/spectranox/events/feedback/[0-9a-f]{24}-[0-9A-Za-z]{1,40}-[0-9a-f]{6}\.json$")
        self.assertIn(f"/{p['machine']}-", url)

    def test_values_that_are_none_are_left_out_and_strings_are_cut(self):
        _, p = self.wire("x", None, product=None)
        self.assertNotIn("product", p)
        self.assertEqual(p["detail"], "{}")
        _, p = self.wire("x", {}, product="P" * 100)
        self.assertEqual(p["product"], "P" * 64)
        event = dict(g._event_envelope("x", {}, self.cfg), version="v" * 99, ts="2026-12-22T00:00:00Z" * 5,
                     machine="ab" * 12, extra="dropped")
        rec = g._event_wire(event)
        self.assertEqual((len(rec["version"]), len(rec["ts"])), (40, 40))
        self.assertNotIn("extra", rec)
        self.assertIsNone(g._event_wire(dict(event, machine="not-a-machine")))
        self.assertIsNone(g._send_one(dict(event, machine="ABC"), self.cfg))      # never accepted: set aside

    def test_detail_with_non_json_values_is_still_sent(self):
        from datetime import date
        _, p = self.wire("x", {"when": date(2026, 1, 2), "path": Path("/a")})
        self.assertEqual(json.loads(p["detail"]), {"when": "2026-01-02", "path": "/a"})

    def test_a_long_detail_is_replaced_by_a_truncated_record_that_fits(self):
        for text in ("ж" * 20000, "😀" * 9000, 'q"\\' * 7000, "x" * 11980):
            detail = {"text": text}
            original = json.dumps(detail, separators=(",", ":"), sort_keys=True, ensure_ascii=False)
            out = g._detail_text(detail)
            self.assertLessEqual(g._utf16_len(out), g.EVENT_DETAIL_MAX)
            if g._utf16_len(original) <= g.EVENT_DETAIL_MAX:
                self.assertEqual(out, original)
                continue
            back = json.loads(out)
            self.assertEqual(set(back), {"truncated", "size", "head"})
            self.assertIs(back["truncated"], True)
            self.assertEqual(back["size"], g._utf16_len(original))
            self.assertTrue(original.startswith(back["head"]))
            self.assertGreater(len(back["head"]), 1000)
            # As long as fits: one more character would not.
            longer = json.dumps({"truncated": True, "size": back["size"], "head": original[:len(back["head"]) + 1]},
                                separators=(",", ":"), sort_keys=True, ensure_ascii=False)
            self.assertGreater(g._utf16_len(longer), g.EVENT_DETAIL_MAX)

    def test_the_outbox_keeps_the_detail_as_an_object(self):
        with mock.patch.object(g, "_send_one", return_value=False):
            g.report_event("tamper", {"a": {"b": 1}}, self.cfg)
        stored = json.loads(next(g.OUTBOX_DIR.glob("*.json")).read_text(encoding="utf-8"))
        self.assertEqual(stored["detail"], {"a": {"b": 1}})

    def test_an_unreadable_entry_is_kept_for_the_next_run(self):
        with mock.patch.object(g, "_send_one", return_value=False):
            g.report_event("tamper", None, self.cfg)
        with mock.patch.object(Path, "read_text", side_effect=OSError("EIO")):
            g.flush_outbox(self.cfg)
        self.assertEqual(g._outbox_count(), 1)

    def test_a_corrupt_entry_is_set_aside(self):
        g.OUTBOX_DIR.mkdir(parents=True)
        (g.OUTBOX_DIR / "0000000000000001-aaaaaaaa.json").write_text("{not json")
        out = g.flush_outbox(self.cfg)
        self.assertEqual((out["rejected"], g._outbox_count()), (1, 0))

    def test_no_server_configured_still_keeps_the_event(self):
        res = g.report_event("integrity_mismatch", {"x": 1}, dict(self.cfg, firebase_db_url=""))
        self.assertFalse(res["delivered"])
        self.assertEqual(g._outbox_count(), 1)

    def test_outbox_is_bounded(self):
        with mock.patch.object(g, "MAX_OUTBOX_EVENTS", 5), mock.patch.object(g, "_send_one", return_value=False):
            for i in range(9):
                g.report_event("unseal", {"i": i}, self.cfg)
        self.assertEqual(g._outbox_count(), 5)

    def test_unseal_is_reported_once(self):
        cfg = dict(self.cfg, firebase_db_url="")
        self.assertTrue(g.mark_unseal_if_first_boot(cfg))
        self.assertFalse(g.mark_unseal_if_first_boot(cfg))

    def test_unseal_is_retried_if_it_could_not_even_be_queued(self):
        cfg = dict(self.cfg, firebase_db_url="")
        with mock.patch.object(g, "_spool_event", side_effect=OSError("disk full")):
            self.assertFalse(g.mark_unseal_if_first_boot(cfg))
        self.assertTrue(g.mark_unseal_if_first_boot(cfg))

    def test_network_probe_uses_only_the_configured_hosts(self):
        seen = []
        with mock.patch.object(g, "_can_connect", side_effect=lambda h, p, timeout=3.0: seen.append((h, p)) or False):
            self.assertFalse(g.have_network(dict(self.cfg, firebase_db_url="http://127.0.0.1:18080", update_url="")))
            self.assertEqual(seen, [("127.0.0.1", 18080)])
            del seen[:]
            self.assertFalse(g.have_network(dict(self.cfg, firebase_db_url="http://127.0.0.1:18080",
                                                 update_url="https://updates.example/os")))
        self.assertEqual(seen, [("127.0.0.1", 18080), ("updates.example", 443)])   # these two and no other


@unittest.skipUnless(HAVE_OPENSSL, "openssl required")
class Signing(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.priv, self.pub = self.tmp / "priv.pem", self.tmp / "pub.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(self.priv)],
                       check=True, capture_output=True)
        subprocess.run(["openssl", "pkey", "-in", str(self.priv), "-pubout", "-out", str(self.pub)],
                       check=True, capture_output=True)

    def sign(self, data: bytes) -> bytes:
        d, s = self.tmp / "d.bin", self.tmp / "s.bin"
        d.write_bytes(data)
        subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", str(self.priv), "-rawin",
                        "-in", str(d), "-out", str(s)], check=True, capture_output=True)
        return s.read_bytes()

    def tree(self):
        root = self.tmp / "root"
        (root / "usr/local/bin").mkdir(parents=True)
        (root / "usr/local/bin/spectranox").write_text("#!/bin/sh\necho hi\n")
        manifest = g.build_manifest(root, ["/usr/local/bin/spectranox"])
        (root / "m.json").write_text(json.dumps(manifest))
        (root / "m.json.sig").write_bytes(self.sign(g.canonical_manifest_bytes(manifest)))
        return root, manifest

    def check(self, root):
        return g.verify_integrity(root=root, manifest_path=root / "m.json",
                                  sig_path=root / "m.json.sig", public_key_path=self.pub)

    def test_signature_round_trip(self):
        ok, msg = g.verify_signature(b"payload", self.sign(b"payload"), self.pub)
        self.assertTrue(ok, msg)

    def test_changed_data_fails(self):
        self.assertFalse(g.verify_signature(b"tampered", self.sign(b"original"), self.pub)[0])

    def test_signature_from_another_key_fails(self):
        other = self.tmp / "other.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(other)],
                       check=True, capture_output=True)
        d, s = self.tmp / "d2.bin", self.tmp / "s2.bin"
        d.write_bytes(b"payload")
        subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", str(other), "-rawin",
                        "-in", str(d), "-out", str(s)], check=True, capture_output=True)
        self.assertFalse(g.verify_signature(b"payload", s.read_bytes(), self.pub)[0])

    def test_untouched_tree_verifies(self):
        root, _ = self.tree()
        res = self.check(root)
        self.assertTrue(res["ok"], res["reason"])
        self.assertEqual(res["checked"], 1)

    def test_changed_file_is_found(self):
        root, _ = self.tree()
        (root / "usr/local/bin/spectranox").write_text("#!/bin/sh\necho EVIL\n")
        res = self.check(root)
        self.assertFalse(res["ok"])
        self.assertEqual(res["mismatches"], ["/usr/local/bin/spectranox"])

    def test_deleted_file_is_found(self):
        root, _ = self.tree()
        (root / "usr/local/bin/spectranox").unlink()
        res = self.check(root)
        self.assertFalse(res["ok"])
        self.assertEqual(res["missing"], ["/usr/local/bin/spectranox"])

    def test_rewriting_the_manifest_without_the_key_is_found(self):
        root, manifest = self.tree()
        target = root / "usr/local/bin/spectranox"
        target.write_text("evil")
        manifest["files"]["/usr/local/bin/spectranox"] = g.sha256_file(target)
        (root / "m.json").write_text(json.dumps(manifest))
        res = self.check(root)
        self.assertFalse(res["ok"])
        self.assertFalse(res["signature_ok"])

    def test_missing_signature_is_never_ok(self):
        root, _ = self.tree()
        (root / "m.json.sig").unlink()
        self.assertFalse(self.check(root)["ok"])


class Activation(Sandbox):
    ISSUED = {"issued": True}

    def server(self, licenses=None, machines=None, fail=None):
        """Stand-in for the license server's GET."""
        licenses, machines = licenses or {}, machines or {}

        def get(url, timeout):
            if fail is not None:
                raise fail
            name = url.rsplit("/", 1)[1][:-5]
            return (machines if "/machines/" in url else licenses).get(name)

        return mock.patch.object(g, "_firebase_get", side_effect=get)

    def test_issued_key_activates_and_tells_the_server(self):
        puts = {}
        with self.server({g.license_key_hash(KEY): self.ISSUED}), \
             mock.patch.object(g, "_firebase_put", side_effect=lambda u, p, t: puts.update({u: p}) or True), \
             mock.patch.object(g, "_raw_machine_source", return_value="dmi:test"):
            res = g.activate_license(KEY, self.cfg)
            machine = g.machine_id()
        self.assertTrue(res["ok"], res["reason"])
        self.assertTrue(g.is_activated(self.cfg))
        kinds = sorted(u.split("db.example/")[1].split("/")[1] for u in puts)
        self.assertEqual(kinds, ["activations", "events", "machines"])
        mapping = next(p for u, p in puts.items() if "/machines/" in u)
        self.assertEqual(mapping["key_hash"], g.license_key_hash(KEY))
        act = next(p for u, p in puts.items() if "/activations/" in u)
        self.assertEqual(act["seen"], {".sv": "timestamp"})
        self.assertEqual(set(act), {"machine", "activated", "product", "version", "seen"})
        self.assertEqual(list(puts).index(next(u for u in puts if "/activations/" in u)),
                         list(puts).index(next(u for u in puts if "/machines/" in u)) - 1)   # row before mapping
        self.assertTrue(any(u.endswith(f"/machines/{machine}.json") for u in puts))
        self.assertNotIn(KEY, json.dumps(puts))          # the key itself never leaves
        self.assertEqual(g._outbox_count(), 0)

    def test_offline_activation_is_refused_and_nothing_is_saved(self):
        with self.server(fail=OSError("unreachable")), mock.patch.object(g, "_firebase_put", side_effect=OSError):
            res = g.activate_license(KEY, self.cfg)
        self.assertEqual((res["ok"], res["code"]), (False, "offline"))
        self.assertIsNone(g.load_license_state())
        self.assertFalse(g.is_activated(self.cfg))

    def test_a_network_that_blocks_the_server_is_told_apart_from_no_network(self):
        seen = []
        cfg = dict(self.cfg, update_url="https://updates.example/os", site_url="https://site.example/os")
        with self.server(fail=OSError("unreachable")), mock.patch.object(g, "_firebase_put", side_effect=OSError), \
                mock.patch.object(g, "_can_connect", side_effect=lambda h, p, timeout=3.0: seen.append(h) or True):
            res = g.activate_license(KEY, cfg)
        self.assertEqual((res["ok"], res["code"], res["reason"]), (False, "blocked", g.MSG_BLOCKED))
        self.assertEqual(seen, ["updates.example"])       # the vendor's own host, and only until one answers
        self.assertIsNone(g.load_license_state())         # still nothing is activated

    def test_server_that_refuses_requests_is_reported_as_such(self):
        with self.server(fail=http_error(401)):
            res = g.activate_license(KEY, self.cfg)
        self.assertEqual((res["ok"], res["code"]), (False, "denied"))
        self.assertIsNone(g.load_license_state())

    def test_a_key_that_was_never_issued_is_refused(self):
        with self.server({}), mock.patch.object(g, "_firebase_put", return_value=True):
            res = g.activate_license(KEY, self.cfg)
        self.assertEqual((res["ok"], res["code"]), (False, "unknown"))
        self.assertIsNone(g.load_license_state())

    def test_revoked_key_is_refused(self):
        with self.server({g.license_key_hash(KEY): {"issued": True, "revoked": True}}), \
             mock.patch.object(g, "_firebase_put", return_value=True):
            res = g.activate_license(KEY, self.cfg)
        self.assertEqual((res["ok"], res["code"]), (False, "revoked"))
        self.assertIsNone(g.load_license_state())

    def test_expired_key_is_refused(self):
        with self.server({g.license_key_hash(KEY): {"issued": True, "expires": "2020-01-01"}}), \
             mock.patch.object(g, "_firebase_put", return_value=True):
            res = g.activate_license(KEY, self.cfg)
        self.assertEqual((res["ok"], res["code"]), (False, "expired"))

    def test_badly_formed_key_never_reaches_the_server(self):
        with mock.patch.object(g, "_firebase_get", side_effect=AssertionError("network used")):
            self.assertEqual(g.activate_license("hello", self.cfg)["code"], "format")

    def test_activation_record_is_retried_if_the_network_drops(self):
        with self.server({g.license_key_hash(KEY): self.ISSUED}), \
             mock.patch.object(g, "_firebase_put", side_effect=OSError("dropped")):
            self.assertTrue(g.activate_license(KEY, self.cfg)["ok"])
        self.assertEqual(g._outbox_count(), 3)            # activation record, mapping, event
        with mock.patch.object(g, "_firebase_put", return_value=True):
            self.assertEqual(g.flush_outbox(self.cfg)["sent"], 3)

    def test_known_machine_is_recognised_without_a_key(self):
        h = g.license_key_hash(KEY)
        with mock.patch.object(g, "_raw_machine_source", return_value="dmi:test"):
            m = g.machine_id()
            with self.server({h: self.ISSUED}, {m: {"key_hash": h, "activated": "2026-01-01T00:00:00Z"}}):
                res = g.restore_activation(self.cfg)
        self.assertEqual((res["ok"], res["code"]), (True, "restored"))
        self.assertTrue(g.is_activated(self.cfg))

    def test_unknown_machine_is_not_recognised(self):
        with self.server({}, {}):
            res = g.restore_activation(self.cfg)
        self.assertFalse(res["ok"])
        self.assertFalse(g.is_activated(self.cfg))

    def test_known_machine_with_a_revoked_key_is_not_recognised(self):
        h = g.license_key_hash(KEY)
        with mock.patch.object(g, "_raw_machine_source", return_value="dmi:test"):
            m = g.machine_id()
            with self.server({h: {"issued": True, "revoked": True}}, {m: {"key_hash": h}}):
                res = g.restore_activation(self.cfg)
        self.assertEqual((res["ok"], res["code"]), (False, "revoked"))

    def activated(self):
        with self.server({g.license_key_hash(KEY): self.ISSUED}), mock.patch.object(g, "_firebase_put", return_value=True):
            self.assertTrue(g.activate_license(KEY, self.cfg)["ok"])

    def test_revocation_found_online_brings_the_gate_back(self):
        self.activated()
        self.assertFalse(g.activation_required(self.cfg))
        with self.server({g.license_key_hash(KEY): {"issued": True, "revoked": True}}), \
             mock.patch.object(g, "_firebase_put", return_value=True):
            res = g.recheck_license(self.cfg)
        self.assertEqual((res["status"], res["changed"]), ("revoked", True))
        self.assertFalse(g.is_activated(self.cfg))        # holds without a network from now on
        self.assertEqual(g.license_status(self.cfg)["status"], "revoked")
        self.assertTrue(g.activation_required(self.cfg))

    def test_deleted_key_counts_as_revoked(self):
        self.activated()
        with self.server({}), mock.patch.object(g, "_firebase_put", return_value=True):
            self.assertEqual(g.recheck_license(self.cfg)["status"], "revoked")

    def test_recheck_offline_changes_nothing(self):
        self.activated()
        with self.server(fail=OSError("unreachable")):
            res = g.recheck_license(self.cfg)
        self.assertEqual((res["checked"], res["changed"]), (False, False))
        self.assertTrue(g.is_activated(self.cfg))

    def test_gate_can_be_switched_off_or_bypassed(self):
        self.assertTrue(g.activation_required(self.cfg))                       # not activated yet
        self.assertFalse(g.activation_required(dict(self.cfg, require_activation=False)))
        real = Path.read_text

        def fake(path, *a, **k):
            if path.as_posix() == "/proc/cmdline":
                return "boot=live quiet spectranox-noactivate\n"
            return real(path, *a, **k)

        with mock.patch.object(Path, "read_text", autospec=True, side_effect=fake):
            self.assertFalse(g.activation_required(self.cfg))

    def test_enforce_mode_goes_stale_after_the_offline_limit(self):
        self.activated()
        state = g.load_license_state()
        state["last_checked"] = "2020-01-01T00:00:00Z"
        g._save_license_state(state)
        self.assertEqual(g.license_status(dict(self.cfg, license_mode="enforce"))["status"], "stale")
        self.assertEqual(g.license_status(dict(self.cfg, license_mode="warn"))["status"], "active")

    def test_provisioned_key_is_read_from_the_kernel_command_line(self):
        real = Path.read_text

        def fake(path, *a, **k):
            if path.as_posix() == "/proc/cmdline":
                return f"boot=live spectranox.key={KEY.lower()} quiet\n"
            return real(path, *a, **k)

        with mock.patch.object(Path, "read_text", autospec=True, side_effect=fake):
            self.assertEqual(g.find_provisioned_key(), KEY)


class ActivationAgainstTheStandIn(Sandbox):
    """Activation against the stand-in database (mock-rtdb.py), with the two rules
    of firebase-rules.json that matter here played by hand: activation rows are
    create-only, and a machine binding needs its activation row first."""

    def setUp(self):
        super().setUp()
        mock_path = _HERE.parent / "live-build" / "scripts" / "mock-rtdb.py"
        spec = importlib.util.spec_from_file_location("mock_rtdb_for_guard", str(mock_path))
        rtdb = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(rtdb)
        self.kh = g.license_key_hash(KEY)
        self.server, url = rtdb.start(0, {"spectranox": {"licenses": {self.kh: {"issued": True}}}})
        self.addCleanup(self.server.stop)
        self.cfg = dict(self.cfg, firebase_db_url=url)
        self.enterContext(mock.patch.object(g, "_raw_machine_source", return_value="dmi:stand-in"))
        self.enterContext(mock.patch.dict("os.environ", {"no_proxy": "*", "NO_PROXY": "*"}))
        self.refusals = []
        server = self.server

        def denied(kind, parts):
            if kind != "write":
                return False
            path = "/".join(parts)
            if parts[:2] == ["spectranox", "activations"] and server.read(path) is not None:
                self.refusals.append(path)
                return True                                   # create-only
            if parts[:2] == ["spectranox", "machines"] and \
                    server.read(f"spectranox/activations/{self.kh}/{parts[2]}") is None:
                self.refusals.append(path)
                return True                                   # the activation row must exist first
            return False

        self.server.denied = denied

    def test_activation_writes_the_row_with_the_server_time_then_the_binding(self):
        before = int(g.time.time() * 1000)
        self.assertTrue(g.activate_license(KEY, self.cfg)["ok"])
        m = g.machine_id()
        row = self.server.read(f"spectranox/activations/{self.kh}/{m}")
        self.assertIsInstance(row["seen"], int)                # the database's clock, not the device's
        self.assertGreaterEqual(row["seen"], before)
        self.assertEqual(self.server.read(f"spectranox/machines/{m}")["key_hash"], self.kh)
        self.assertEqual((self.refusals, g._outbox_count()), ([], 0))
        event, = self.server.read("spectranox/events/license_activated").values()
        self.assertEqual(json.loads(event["detail"])["key_hash"], self.kh)

    def test_a_second_activation_of_the_same_machine_is_harmless(self):
        self.assertTrue(g.activate_license(KEY, self.cfg)["ok"])
        m = g.machine_id()
        first = self.server.read(f"spectranox/activations/{self.kh}/{m}")
        res = g.activate_license(KEY, self.cfg)
        self.assertTrue(res["ok"], res)
        self.assertEqual(self.refusals, [f"spectranox/activations/{self.kh}/{m}"])
        self.assertEqual(self.server.read(f"spectranox/activations/{self.kh}/{m}"), first)   # unchanged
        self.assertEqual(len(self.server.read("spectranox/events/license_activated")), 2)   # both reported
        self.assertEqual(g._outbox_count(), 1)                 # only the refused row waits
        later = g.time.time() + 49 * 3600
        with mock.patch.object(g.time, "time", return_value=later):
            out = g.flush_outbox(self.cfg)
        self.assertEqual((out["rejected"], g._outbox_count()), (1, 0))   # set aside after two days

    def test_an_event_queued_before_the_activation_does_not_block_it(self):
        self.server.denied = lambda kind, parts: kind == "write" and parts[:3] == ["spectranox", "events", "blocked"]
        with mock.patch.object(g, "_send_one", return_value=False):
            g.report_event("blocked", {}, self.cfg)
        self.assertTrue(g.activate_license(KEY, self.cfg)["ok"])
        self.assertIsNotNone(self.server.read(f"spectranox/machines/{g.machine_id()}"))
        self.assertEqual(g._outbox_count(), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
