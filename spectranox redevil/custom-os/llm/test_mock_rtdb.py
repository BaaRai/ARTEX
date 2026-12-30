"""Tests for live-build/scripts/mock-rtdb.py, the Realtime Database stand-in."""
import http.client
import importlib.util
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
MODULE_PATH = os.path.normpath(os.path.join(HERE, "..", "live-build", "scripts", "mock-rtdb.py"))

_spec = importlib.util.spec_from_file_location("mock_rtdb", MODULE_PATH)
rtdb = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rtdb)


def request(port, method, path, body=None, headers=None, raw_body=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        data = raw_body
        if body is not None:
            data = json.dumps(body).encode("utf-8")
        conn.request(method, path, body=data, headers=headers or {})
        resp = conn.getresponse()
        payload = resp.read()
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, payload
    finally:
        conn.close()


def jrequest(port, method, path, body=None, headers=None):
    status, hdrs, payload = request(port, method, path, body, headers)
    return status, hdrs, (json.loads(payload) if payload else None)


class SSE:
    """A minimal server-sent events client over a raw socket."""

    def __init__(self, port, path, headers=None):
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        lines = ["GET %s HTTP/1.1" % path, "Host: 127.0.0.1",
                 "Accept: text/event-stream"]
        for name, value in (headers or {}).items():
            lines.append("%s: %s" % (name, value))
        self.sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("ascii"))
        self.buf = b""
        head = self._read_until(b"\r\n\r\n").decode("latin-1").split("\r\n")
        self.status = int(head[0].split()[1])
        self.headers = {}
        for line in head[1:]:
            name, _, value = line.partition(":")
            self.headers[name.strip().lower()] = value.strip()

    def _read_until(self, sep, timeout=5.0):
        deadline = time.monotonic() + timeout
        while sep not in self.buf:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("no data")
            self.sock.settimeout(remaining)
            try:
                data = self.sock.recv(65536)
            except socket.timeout:
                raise TimeoutError("no data") from None
            if not data:
                raise EOFError("closed")
            self.buf += data
        idx = self.buf.index(sep)
        out, self.buf = self.buf[:idx], self.buf[idx + len(sep):]
        return out

    def next_event(self, timeout=5.0):
        block = self._read_until(b"\n\n", timeout).decode("utf-8")
        name, data = None, None
        for line in block.split("\n"):
            if line.startswith("event:"):
                name = line[6:].strip()
            elif line.startswith("data:"):
                data = json.loads(line[5:].strip())
        return name, data

    def assert_quiet(self, test, seconds=0.5):
        with test.assertRaises(TimeoutError):
            self.next_event(timeout=seconds)

    def rest(self):
        chunks = [self.buf]
        self.sock.settimeout(5)
        while True:
            data = self.sock.recv(65536)
            if not data:
                break
            chunks.append(data)
        return b"".join(chunks)

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


class ServerCase(unittest.TestCase):
    seed = None

    def setUp(self):
        self.server, self.base = rtdb.start(0, self.seed)
        self.port = self.server.server_address[1]
        self.streams = []

    def tearDown(self):
        for s in self.streams:
            s.close()
        self.server.stop()

    def stream(self, path, headers=None):
        s = SSE(self.port, path, headers)
        self.streams.append(s)
        return s

    def opened(self, path):
        s = self.stream(path)
        self.assertEqual(s.status, 200)
        return s, s.next_event()


class RestSemanticsTest(ServerCase):

    def test_a_get_of_a_missing_node_answers_null_with_200(self):
        self.assertEqual(jrequest(self.port, "GET", "/nothing/here.json")[::2], (200, None))

    def test_an_empty_database_answers_null_at_the_root(self):
        self.assertEqual(jrequest(self.port, "GET", "/.json")[::2], (200, None))

    def test_a_path_without_the_json_suffix_answers_404(self):
        status, _, body = jrequest(self.port, "GET", "/a/b")
        self.assertEqual(status, 404)
        self.assertIn("error", body)

    def test_put_replaces_the_whole_node_and_answers_the_data_written(self):
        jrequest(self.port, "PUT", "/a.json", {"x": 1, "y": 2})
        status, _, body = jrequest(self.port, "PUT", "/a.json", {"z": 3})
        self.assertEqual((status, body), (200, {"z": 3}))
        self.assertEqual(jrequest(self.port, "GET", "/a.json")[2], {"z": 3})

    def test_put_creates_missing_parents_and_replaces_a_primitive_parent(self):
        jrequest(self.port, "PUT", "/a.json", 5)
        jrequest(self.port, "PUT", "/a/b/c.json", "deep")
        self.assertEqual(jrequest(self.port, "GET", "/a.json")[2], {"b": {"c": "deep"}})

    def test_patch_updates_only_the_named_children(self):
        jrequest(self.port, "PUT", "/a.json", {"x": 1, "y": 2})
        status, _, body = jrequest(self.port, "PATCH", "/a.json", {"y": 20, "w": 4})
        self.assertEqual((status, body), (200, {"y": 20, "w": 4}))
        self.assertEqual(jrequest(self.port, "GET", "/a.json")[2], {"x": 1, "y": 20, "w": 4})

    def test_patch_with_a_null_child_deletes_that_child(self):
        jrequest(self.port, "PUT", "/a.json", {"x": 1, "y": 2})
        jrequest(self.port, "PATCH", "/a.json", {"y": None})
        self.assertEqual(jrequest(self.port, "GET", "/a.json")[2], {"x": 1})

    def test_patch_accepts_multi_path_keys(self):
        jrequest(self.port, "PUT", "/.json", {"u": {"1": {"name": "a", "age": 3}}})
        status, _, _ = jrequest(self.port, "PATCH", "/.json",
                                {"u/1/name": "b", "posts/p1/title": "t"})
        self.assertEqual(status, 200)
        self.assertEqual(jrequest(self.port, "GET", "/.json")[2],
                         {"u": {"1": {"name": "b", "age": 3}}, "posts": {"p1": {"title": "t"}}})

    def test_patch_with_overlapping_paths_is_rejected_with_400(self):
        status, _, body = jrequest(self.port, "PATCH", "/.json", {"a": {"b": 1}, "a/b": 2})
        self.assertEqual(status, 400)
        self.assertIn("error", body)
        self.assertEqual(jrequest(self.port, "GET", "/.json")[2], None)

    def test_patch_with_a_body_that_is_not_an_object_is_rejected_with_400(self):
        self.assertEqual(jrequest(self.port, "PATCH", "/a.json", [1, 2])[0], 400)

    def test_post_pushes_under_a_generated_time_ordered_key(self):
        keys = []
        for i in range(30):
            status, _, body = jrequest(self.port, "POST", "/log.json", {"n": i})
            self.assertEqual(status, 200)
            self.assertEqual(list(body), ["name"])
            keys.append(body["name"])
        self.assertEqual(keys, sorted(keys))
        self.assertEqual(len(set(keys)), 30)
        self.assertTrue(all(len(k) == 20 for k in keys))
        stored = jrequest(self.port, "GET", "/log.json")[2]
        self.assertEqual([stored[k]["n"] for k in sorted(stored)], list(range(30)))

    def test_push_ids_stay_ordered_within_one_millisecond(self):
        with mock.patch.object(rtdb.time, "time", return_value=1700000000.0):
            with self.server.lock:
                ids = [self.server._push_id() for _ in range(500)]
        self.assertEqual(ids, sorted(ids))
        self.assertEqual(len(set(ids)), 500)

    def test_delete_answers_null_and_removes_the_node(self):
        jrequest(self.port, "PUT", "/a.json", {"x": 1, "y": 2})
        self.assertEqual(jrequest(self.port, "DELETE", "/a/x.json")[::2], (200, None))
        self.assertEqual(jrequest(self.port, "GET", "/a.json")[2], {"y": 2})

    def test_nulls_empty_objects_and_empty_lists_vanish_and_empty_parents_are_pruned(self):
        status, _, body = jrequest(self.port, "PUT", "/a.json",
                                   {"keep": 1, "n": None, "e": {}, "l": [], "deep": {"x": {}}})
        self.assertEqual((status, body), (200, {"keep": 1}))
        self.assertEqual(self.server.tree, {"a": {"keep": 1}})
        jrequest(self.port, "PUT", "/p/q/r/s.json", 1)
        jrequest(self.port, "DELETE", "/p/q/r/s.json")
        self.assertNotIn("p", self.server.tree)
        jrequest(self.port, "PUT", "/a/keep.json", {})
        self.assertEqual(self.server.tree, {})

    def test_a_list_is_stored_and_read_back_as_a_list_and_a_deleted_element_leaves_a_gap(self):
        jrequest(self.port, "PUT", "/l.json", ["a", "b", "c"])
        self.assertEqual(self.server.tree["l"], ["a", "b", "c"])
        self.assertEqual(jrequest(self.port, "GET", "/l/1.json")[2], "b")
        jrequest(self.port, "DELETE", "/l/1.json")
        self.assertEqual(jrequest(self.port, "GET", "/l.json")[2], ["a", None, "c"])
        jrequest(self.port, "DELETE", "/l/0.json")
        self.assertEqual(jrequest(self.port, "GET", "/l.json")[2], {"2": "c"})

    def test_shallow_true_answers_keys_with_true_and_primitives_as_they_are(self):
        jrequest(self.port, "PUT", "/a.json", {"x": {"deep": 1}, "y": 2})
        self.assertEqual(jrequest(self.port, "GET", "/a.json?shallow=true")[2],
                         {"x": True, "y": True})
        self.assertEqual(jrequest(self.port, "GET", "/a/y.json?shallow=true")[2], 2)

    def test_print_silent_answers_204_with_no_body(self):
        status, _, payload = request(self.port, "PUT", "/a.json?print=silent", {"x": 1})
        self.assertEqual((status, payload), (204, b""))
        status, _, payload = request(self.port, "GET", "/a.json?print=silent")
        self.assertEqual((status, payload), (204, b""))
        self.assertEqual(self.server.read("a"), {"x": 1})

    def test_print_pretty_indents_the_answer(self):
        jrequest(self.port, "PUT", "/a.json", {"x": 1})
        _, _, payload = request(self.port, "GET", "/a.json?print=pretty")
        self.assertIn(b"\n  \"x\": 1", payload)

    def test_an_unparseable_or_missing_body_is_rejected_with_400(self):
        status, _, payload = request(self.port, "PUT", "/a.json", raw_body=b"{nope")
        self.assertEqual(status, 400)
        self.assertIn("error", json.loads(payload))
        self.assertEqual(request(self.port, "PUT", "/a.json", raw_body=b"")[0], 400)

    def test_a_key_or_path_with_a_forbidden_character_is_rejected_with_400(self):
        self.assertEqual(jrequest(self.port, "PUT", "/a.json", {"bad.key": 1})[0], 400)
        self.assertEqual(jrequest(self.port, "PUT", "/a$b.json", 1)[0], 400)
        self.assertEqual(self.server.tree, {})

    def test_the_method_override_header_turns_a_post_into_a_put(self):
        jrequest(self.port, "POST", "/a.json", {"x": 1},
                 headers={"X-HTTP-Method-Override": "PUT"})
        self.assertEqual(self.server.read("a"), {"x": 1})
        jrequest(self.port, "POST", "/a.json?x-http-method-override=DELETE")
        self.assertIsNone(self.server.read("a"))

    def test_head_is_not_allowed(self):
        self.assertEqual(request(self.port, "HEAD", "/a.json")[0], 405)

    def test_a_primitive_at_the_root_is_rejected(self):
        self.assertEqual(jrequest(self.port, "PUT", "/.json", 5)[0], 400)

    def test_a_put_of_null_at_the_root_empties_the_database(self):
        jrequest(self.port, "PUT", "/a.json", 1)
        status, _, payload = request(self.port, "PUT", "/.json", raw_body=b"null")
        self.assertEqual((status, payload), (200, b"null"))
        self.assertEqual(self.server.tree, {})

    def test_percent_encoded_path_segments_are_decoded(self):
        jrequest(self.port, "PUT", "/a%20b.json", 1)
        self.assertEqual(self.server.tree, {"a b": 1})


class EtagTest(ServerCase):

    def tag(self, path):
        status, hdrs, _ = request(self.port, "GET", path, headers={"X-Firebase-ETag": "true"})
        self.assertEqual(status, 200)
        return hdrs["etag"]

    def test_an_etag_is_sent_only_when_asked_for(self):
        jrequest(self.port, "PUT", "/a.json", 1)
        self.assertNotIn("etag", request(self.port, "GET", "/a.json")[1])
        self.assertTrue(self.tag("/a.json"))

    def test_the_etag_changes_exactly_when_the_value_changes(self):
        request(self.port, "PUT", "/a.json", raw_body=b'{"x": 1, "y": 2}')
        first = self.tag("/a.json")
        request(self.port, "PUT", "/a.json", raw_body=b'{"y": 2, "x": 1}')
        self.assertEqual(self.tag("/a.json"), first)
        jrequest(self.port, "PATCH", "/a.json", {"y": 3})
        self.assertNotEqual(self.tag("/a.json"), first)

    def test_a_missing_location_has_the_null_etag(self):
        self.assertEqual(self.tag("/none.json"), "null_etag")

    def test_if_none_match_with_the_current_etag_answers_304_with_no_body(self):
        jrequest(self.port, "PUT", "/a.json", {"x": 1})
        tag = self.tag("/a.json")
        status, hdrs, payload = request(self.port, "GET", "/a.json",
                                        headers={"If-None-Match": tag})
        self.assertEqual((status, payload), (304, b""))
        self.assertEqual(hdrs["etag"], tag)

    def test_if_none_match_with_an_old_etag_answers_200_and_the_body(self):
        jrequest(self.port, "PUT", "/a.json", {"x": 1})
        old = self.tag("/a.json")
        jrequest(self.port, "PUT", "/a.json", {"x": 2})
        status, hdrs, payload = request(self.port, "GET", "/a.json",
                                        headers={"If-None-Match": old,
                                                 "X-Firebase-ETag": "true"})
        self.assertEqual((status, json.loads(payload)), (200, {"x": 2}))
        self.assertNotEqual(hdrs["etag"], old)

    def test_print_silent_with_an_etag_request_answers_204_and_the_same_etag(self):
        jrequest(self.port, "PUT", "/a.json", {"x": 1})
        status, hdrs, _ = request(self.port, "GET", "/a.json?print=silent",
                                  headers={"X-Firebase-ETag": "true"})
        self.assertEqual(status, 204)
        self.assertEqual(hdrs["etag"], self.tag("/a.json"))

    def test_if_match_on_put_writes_when_the_etag_matches(self):
        jrequest(self.port, "PUT", "/c.json", 1)
        status, hdrs, body = jrequest(self.port, "PUT", "/c.json", 2,
                                      headers={"if-match": self.tag("/c.json")})
        self.assertEqual((status, body), (200, 2))
        self.assertEqual(hdrs["etag"], self.tag("/c.json"))

    def test_if_match_on_put_answers_412_with_the_current_value_and_its_etag(self):
        jrequest(self.port, "PUT", "/c.json", {"v": 1})
        stale = self.tag("/c.json")
        jrequest(self.port, "PUT", "/c.json", {"v": 2})
        status, hdrs, body = jrequest(self.port, "PUT", "/c.json", {"v": 9},
                                      headers={"if-match": stale})
        self.assertEqual((status, body), (412, {"v": 2}))
        self.assertEqual(hdrs["etag"], self.tag("/c.json"))
        self.assertEqual(self.server.read("c"), {"v": 2})

    def test_if_match_on_delete_answers_412_on_mismatch_and_deletes_on_match(self):
        jrequest(self.port, "PUT", "/c.json", 1)
        self.assertEqual(jrequest(self.port, "DELETE", "/c.json",
                                  headers={"if-match": "wrong"})[0], 412)
        self.assertEqual(self.server.read("c"), 1)
        status, _, body = jrequest(self.port, "DELETE", "/c.json",
                                   headers={"if-match": self.tag("/c.json")})
        self.assertEqual((status, body), (200, None))
        self.assertIsNone(self.server.read("c"))

    def test_null_etag_matches_an_empty_location(self):
        status, _, _ = jrequest(self.port, "PUT", "/new.json", "first",
                                headers={"if-match": "null_etag"})
        self.assertEqual(status, 200)
        status, _, body = jrequest(self.port, "PUT", "/new.json", "second",
                                   headers={"if-match": "null_etag"})
        self.assertEqual((status, body), (412, "first"))

    def test_if_match_on_get_post_and_patch_is_rejected_with_400(self):
        headers = {"if-match": "null_etag"}
        self.assertEqual(jrequest(self.port, "GET", "/a.json", headers=headers)[0], 400)
        self.assertEqual(jrequest(self.port, "POST", "/a.json", 1, headers=headers)[0], 400)
        self.assertEqual(jrequest(self.port, "PATCH", "/a.json", {"x": 1},
                                  headers=headers)[0], 400)
        self.assertEqual(self.server.tree, {})

    def test_an_etag_request_on_patch_is_rejected_with_400(self):
        self.assertEqual(jrequest(self.port, "PATCH", "/a.json", {"x": 1},
                                  headers={"X-Firebase-ETag": "true"})[0], 400)

    def test_shallow_with_an_etag_request_is_rejected_with_400(self):
        self.assertEqual(request(self.port, "GET", "/a.json?shallow=true",
                                 headers={"X-Firebase-ETag": "true"})[0], 400)


class ServerValueTest(ServerCase):

    def test_a_timestamp_server_value_becomes_the_server_time_in_milliseconds(self):
        before = int(time.time() * 1000)
        _, _, body = jrequest(self.port, "PUT", "/t.json", {"at": {".sv": "timestamp"}})
        after = int(time.time() * 1000)
        self.assertTrue(before <= body["at"] <= after)
        self.assertEqual(self.server.read("t/at"), body["at"])

    def test_increment_adds_to_the_stored_number(self):
        jrequest(self.port, "PUT", "/n.json", 10)
        jrequest(self.port, "PUT", "/n.json", {".sv": {"increment": 5}})
        jrequest(self.port, "PUT", "/n.json", {".sv": {"increment": -2.5}})
        self.assertEqual(self.server.read("n"), 12.5)

    def test_increment_of_a_missing_value_stores_the_delta(self):
        jrequest(self.port, "PUT", "/m.json", {".sv": {"increment": 7}})
        self.assertEqual(self.server.read("m"), 7)

    def test_increment_of_a_non_number_stores_the_delta(self):
        jrequest(self.port, "PUT", "/s.json", "text")
        jrequest(self.port, "PUT", "/s.json", {".sv": {"increment": 3}})
        self.assertEqual(self.server.read("s"), 3)

    def test_server_values_inside_a_patch_resolve_at_their_own_location(self):
        jrequest(self.port, "PUT", "/u.json", {"credits": 100, "uses": {"n": 1}})
        status, _, body = jrequest(self.port, "PATCH", "/u.json", {
            "credits": {".sv": {"increment": -30}},
            "uses/n": {".sv": {"increment": 1}},
            "seen": {"at": {".sv": "timestamp"}}})
        self.assertEqual(status, 200)
        stored = self.server.read("u")
        self.assertEqual(stored["credits"], 70)
        self.assertEqual(stored["uses"], {"n": 2})
        self.assertIsInstance(stored["seen"]["at"], int)
        self.assertEqual(body["credits"], 70)

    def test_a_timestamp_at_any_depth_of_put_post_and_patch_becomes_an_integer(self):
        before = int(time.time() * 1000)
        jrequest(self.port, "PUT", "/a/k/m.json", {"machine": "m", "seen": {".sv": "timestamp"},
                                                   "deep": {"x": [1, {"at": {".sv": "timestamp"}}]}})
        _, _, body = jrequest(self.port, "POST", "/p.json", {"in": {"side": {".sv": "timestamp"}}})
        jrequest(self.port, "PATCH", "/a/k.json", {"n/seen": {".sv": "timestamp"}})
        after = int(time.time() * 1000)
        stored = self.server.read("a/k")
        for value in (stored["m"]["seen"], stored["m"]["deep"]["x"][1]["at"], stored["n"]["seen"],
                      self.server.read("p/" + body["name"] + "/in/side")):
            self.assertIs(type(value), int)
            self.assertTrue(before <= value <= after)
        self.assertEqual(stored["m"]["machine"], "m")
        self.assertEqual(jrequest(self.port, "PUT", "/bad.json",
                                  {"seen": {".sv": "timestamp", "x": 1}})[0], 400)

    def test_server_write_resolves_server_values_too(self):
        self.server.write("k", {".sv": {"increment": 2}})
        self.server.write("/k.json", {".sv": {"increment": 2}})
        self.assertEqual(self.server.tree["k"], 4)

    def test_an_unknown_server_value_is_rejected_with_400(self):
        self.assertEqual(jrequest(self.port, "PUT", "/x.json", {".sv": "bogus"})[0], 400)
        self.assertEqual(jrequest(self.port, "PUT", "/x.json",
                                  {".sv": {"increment": "1"}})[0], 400)
        self.assertEqual(self.server.tree, {})


class ControlEndpointTest(ServerCase):
    seed = {"spectranox": {"licenses": {"h1": {"issued": True}}}, "open": 1}

    def test_dump_answers_the_whole_tree(self):
        self.assertEqual(jrequest(self.port, "GET", "/__dump")[::2], (200, self.seed))

    def test_the_older_license_server_requests_still_work(self):
        status, _, body = jrequest(self.port, "PUT", "/spectranox/phone_home/d1.json", {"ok": 1})
        self.assertEqual((status, body), (200, {"ok": 1}))
        self.assertEqual(jrequest(self.port, "GET", "/spectranox/licenses/h1.json")[2],
                         {"issued": True})
        self.assertEqual(jrequest(self.port, "GET", "/spectranox/licenses/zz.json")[::2],
                         (200, None))
        dump = jrequest(self.port, "GET", "/__dump")[2]
        self.assertEqual(dump["spectranox"]["phone_home"], {"d1": {"ok": 1}})
        self.assertEqual(request(self.port, "GET", "/spectranox")[0], 404)

    def test_deny_read_answers_401_with_a_json_error_and_other_paths_still_work(self):
        status, _, _ = jrequest(self.port, "POST", "/__rules",
                                {"deny_read": ["/spectranox/licenses"]})
        self.assertEqual(status, 200)
        self.assertEqual(jrequest(self.port, "GET", "/spectranox/licenses/h1.json")[::2],
                         (401, {"error": "Permission denied"}))
        self.assertEqual(jrequest(self.port, "GET", "/open.json")[::2], (200, 1))
        jrequest(self.port, "POST", "/__rules", {})
        self.assertEqual(jrequest(self.port, "GET", "/spectranox/licenses/h1.json")[0], 200)

    def test_deny_write_answers_401_and_leaves_the_data_unchanged(self):
        jrequest(self.port, "POST", "/__rules", {"deny_write": ["spectranox"]})
        for method, body in (("PUT", 1), ("POST", 1), ("DELETE", None)):
            self.assertEqual(jrequest(self.port, method, "/spectranox/licenses.json", body)[::2],
                             (401, {"error": "Permission denied"}))
        self.assertEqual(jrequest(self.port, "PATCH", "/.json",
                                  {"spectranox/licenses/h1": None})[0], 401)
        self.assertEqual(self.server.dump(), self.seed)
        self.assertEqual(jrequest(self.port, "GET", "/spectranox/licenses/h1.json")[0], 200)
        self.assertEqual(jrequest(self.port, "PUT", "/open.json", 2)[0], 200)

    def test_a_denied_stream_request_answers_401_with_plain_text(self):
        jrequest(self.port, "POST", "/__rules", {"deny_read": ["/"]})
        s = self.stream("/spectranox.json")
        self.assertEqual(s.status, 401)
        self.assertTrue(s.headers["content-type"].startswith("text/plain"))
        self.assertEqual(s.rest(), b"Permission denied")

    def test_bad_rules_are_rejected_with_400(self):
        self.assertEqual(jrequest(self.port, "POST", "/__rules", {"deny_read": "x"})[0], 400)

    def test_fail_answers_the_given_status_for_count_requests_then_recovers(self):
        jrequest(self.port, "POST", "/__fail", {"status": 503, "count": 2})
        self.assertEqual(jrequest(self.port, "GET", "/open.json")[0], 503)
        self.assertEqual(jrequest(self.port, "PUT", "/open.json", 5)[0], 503)
        self.assertEqual(jrequest(self.port, "GET", "/open.json")[::2], (200, 1))

    def test_fail_also_refuses_a_stream_request(self):
        jrequest(self.port, "POST", "/__fail", {"status": 500, "count": 1})
        self.assertEqual(self.stream("/open.json").status, 500)

    def test_delay_holds_each_answer_for_the_given_seconds(self):
        jrequest(self.port, "POST", "/__delay", {"seconds": 0.4})
        began = time.monotonic()
        self.assertEqual(jrequest(self.port, "GET", "/open.json")[2], 1)
        self.assertGreaterEqual(time.monotonic() - began, 0.4)
        jrequest(self.port, "POST", "/__delay", {"seconds": 0})
        began = time.monotonic()
        jrequest(self.port, "GET", "/open.json")
        self.assertLess(time.monotonic() - began, 0.3)

    def test_control_endpoints_need_post(self):
        self.assertEqual(request(self.port, "GET", "/__rules")[0], 405)


class StreamingTest(ServerCase):
    seed = {"a": {"b": {"c": 1}, "x": 5}}

    def test_the_first_event_is_a_put_at_root_with_the_current_value(self):
        s, first = self.opened("/a.json")
        self.assertTrue(s.headers["content-type"].startswith("text/event-stream"))
        self.assertEqual(first, ("put", {"path": "/", "data": {"b": {"c": 1}, "x": 5}}))

    def test_a_stream_on_a_node_that_does_not_exist_starts_with_null(self):
        s, first = self.opened("/nope/yet.json")
        self.assertEqual(first, ("put", {"path": "/", "data": None}))
        self.server.write("nope/yet", {"now": 1})
        self.assertEqual(s.next_event(), ("put", {"path": "/", "data": {"now": 1}}))

    def test_a_put_at_the_location_sends_a_put_at_root(self):
        s, _ = self.opened("/a/b.json")
        jrequest(self.port, "PUT", "/a/b.json", {"c": 2})
        self.assertEqual(s.next_event(), ("put", {"path": "/", "data": {"c": 2}}))

    def test_a_put_below_the_location_sends_a_put_with_the_relative_path(self):
        s, _ = self.opened("/a.json")
        jrequest(self.port, "PUT", "/a/b/c.json", {"d": 1})
        self.assertEqual(s.next_event(), ("put", {"path": "/b/c", "data": {"d": 1}}))

    def test_a_delete_below_the_location_sends_a_put_with_null(self):
        s, _ = self.opened("/a.json")
        jrequest(self.port, "DELETE", "/a/x.json")
        self.assertEqual(s.next_event(), ("put", {"path": "/x", "data": None}))

    def test_a_patch_below_the_location_sends_a_patch_with_the_relative_path(self):
        s, _ = self.opened("/a.json")
        jrequest(self.port, "PATCH", "/a/b.json", {"c": 9, "e/f": 1})
        self.assertEqual(s.next_event(),
                         ("patch", {"path": "/b", "data": {"c": 9, "e/f": 1}}))

    def test_a_patch_at_the_location_sends_a_patch_at_root(self):
        s, _ = self.opened("/a.json")
        jrequest(self.port, "PATCH", "/a.json", {"x": 6})
        self.assertEqual(s.next_event(), ("patch", {"path": "/", "data": {"x": 6}}))

    def test_a_push_below_the_location_sends_a_put_under_the_new_key(self):
        s, _ = self.opened("/a.json")
        key = jrequest(self.port, "POST", "/a/log.json", {"m": 1})[2]["name"]
        self.assertEqual(s.next_event(), ("put", {"path": "/log/" + key, "data": {"m": 1}}))

    def test_a_write_above_the_location_sends_a_put_at_root_with_the_new_value(self):
        s, _ = self.opened("/a/b.json")
        jrequest(self.port, "PUT", "/a.json", {"b": {"c": 3}})
        self.assertEqual(s.next_event(), ("put", {"path": "/", "data": {"c": 3}}))
        jrequest(self.port, "PATCH", "/.json", {"a/b/c": 4})
        self.assertEqual(s.next_event(), ("put", {"path": "/", "data": {"c": 4}}))
        jrequest(self.port, "DELETE", "/a.json")
        self.assertEqual(s.next_event(), ("put", {"path": "/", "data": None}))

    def test_a_write_above_that_does_not_change_the_location_sends_nothing(self):
        s, _ = self.opened("/a/b.json")
        jrequest(self.port, "PATCH", "/a.json", {"x": 7})
        jrequest(self.port, "PUT", "/a.json", {"b": {"c": 1}, "x": 8})
        jrequest(self.port, "PUT", "/a/b/c.json", 2)
        self.assertEqual(s.next_event(), ("put", {"path": "/c", "data": 2}))

    def test_writes_elsewhere_send_nothing(self):
        s, _ = self.opened("/a/b.json")
        jrequest(self.port, "PUT", "/other.json", 1)
        jrequest(self.port, "PUT", "/a/x.json", 1)
        s.assert_quiet(self)

    def test_server_write_notifies_streams(self):
        s, _ = self.opened("/a.json")
        self.server.write("a/x", 42)
        self.assertEqual(s.next_event(), ("put", {"path": "/x", "data": 42}))

    def test_events_arrive_in_write_order(self):
        s, _ = self.opened("/a.json")
        for i in range(20):
            self.server.write("a/x", i)
        self.assertEqual([s.next_event()[1]["data"] for _ in range(20)], list(range(20)))

    def test_keep_alive_is_sent_when_the_stream_is_idle(self):
        with mock.patch.object(rtdb, "KEEPALIVE_SEC", 0.3):
            s, _ = self.opened("/a.json")
            self.assertEqual(s.next_event(timeout=3), ("keep-alive", None))
            self.assertEqual(s.next_event(timeout=3), ("keep-alive", None))

    def test_a_client_that_disconnects_is_removed(self):
        s, _ = self.opened("/a.json")
        self.assertEqual(len(self.server.listeners), 1)
        s.close()
        deadline = time.monotonic() + 3
        while self.server.listeners and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertEqual(len(self.server.listeners), 0)
        self.assertEqual(jrequest(self.port, "PUT", "/a/x.json", 1)[0], 200)

    def test_many_concurrent_streams_each_get_every_event(self):
        streams = [self.opened("/a.json")[0] for _ in range(25)]
        self.assertEqual(len(self.server.listeners), 25)
        jrequest(self.port, "PUT", "/a/x.json", 1)
        jrequest(self.port, "PATCH", "/a.json", {"y": 2})
        for s in streams:
            self.assertEqual(s.next_event(), ("put", {"path": "/x", "data": 1}))
            self.assertEqual(s.next_event(), ("patch", {"path": "/", "data": {"y": 2}}))


class LifecycleTest(unittest.TestCase):

    def test_stop_returns_promptly_with_open_streams_and_ends_them(self):
        server, _ = rtdb.start()
        port = server.server_address[1]
        streams = [SSE(port, "/a.json") for _ in range(5)]
        for s in streams:
            s.next_event()
        began = time.monotonic()
        server.stop()
        self.assertLess(time.monotonic() - began, 3)
        for s in streams:
            with self.assertRaises(EOFError):
                s.next_event(timeout=3)
            s.close()
        server.stop()

    def test_the_server_binds_to_loopback_only(self):
        server, base = rtdb.start()
        try:
            self.assertEqual(server.server_address[0], "127.0.0.1")
            self.assertTrue(base.startswith("http://127.0.0.1:"))
        finally:
            server.stop()

    def test_concurrent_increments_from_many_threads_are_all_applied(self):
        server, _ = rtdb.start()
        port = server.server_address[1]
        try:
            def bump():
                for _ in range(10):
                    request(port, "PUT", "/n.json", {".sv": {"increment": 1}})

            threads = [threading.Thread(target=bump) for _ in range(10)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            self.assertEqual(server.read("n"), 100)
        finally:
            server.stop()

    def test_start_accepts_a_seed_dict_or_a_seed_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "seed.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"from": "file", "gone": None}, fh)
            for seed, expected in ((path, {"from": "file"}), ({"from": "dict"}, {"from": "dict"})):
                server, _ = rtdb.start(0, seed)
                try:
                    self.assertEqual(server.tree, expected)
                finally:
                    server.stop()

    def test_a_seed_that_is_not_an_object_is_refused(self):
        with self.assertRaises(ValueError):
            rtdb.start(0, 5)

    def test_the_command_line_serves_the_seed_on_the_given_port(self):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        with tempfile.TemporaryDirectory() as tmp:
            seed = os.path.join(tmp, "seed.json")
            with open(seed, "w", encoding="utf-8") as fh:
                json.dump({"hello": "world"}, fh)
            proc = subprocess.Popen([sys.executable, MODULE_PATH, str(port), seed],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            try:
                line = proc.stdout.readline().decode()
                self.assertIn("http://127.0.0.1:%d" % port, line)
                self.assertEqual(jrequest(port, "GET", "/hello.json")[::2], (200, "world"))
            finally:
                proc.terminate()
                proc.wait(10)
                proc.stdout.close()
                proc.stderr.close()

    def test_the_command_line_without_a_port_prints_usage(self):
        proc = subprocess.run([sys.executable, MODULE_PATH], capture_output=True, timeout=20)
        self.assertEqual(proc.returncode, 2)
        self.assertIn(b"usage", proc.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
