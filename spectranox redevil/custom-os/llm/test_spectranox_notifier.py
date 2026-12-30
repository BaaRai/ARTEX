"""Tests for the notice toast agent (live-build/home-ui/spectranox-notifier.py) and the unread-count
reader the desktop shell uses for the dot on its bell (live-build/home-ui/spectranox-shell.py).

Only the pure parts are tested here; the toast itself is checked by rendering it under Xvfb.
"""

import ast
import importlib.util
import json
import os
import stat
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
HOME_UI = os.path.join(HERE, "..", "live-build", "home-ui")
NOTIFIER_PATH = os.path.join(HOME_UI, "spectranox-notifier.py")
SHELL_PATH = os.path.join(HOME_UI, "spectranox-shell.py")


def load_notifier():
    spec = importlib.util.spec_from_file_location("spectranox_notifier_under_test", NOTIFIER_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def load_unread_reader():
    """Only the shell's unread_notice_count function, compiled from its source with ast."""
    with open(SHELL_PATH, encoding="utf-8") as fh:
        source = fh.read()
    tree = ast.parse(source)
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "unread_notice_count":
            ns = {}
            exec(compile(ast.get_source_segment(source, node), SHELL_PATH, "exec"), ns)
            return ns["unread_notice_count"]
    raise AssertionError("unread_notice_count not found in the shell")


N = load_notifier()


def notice(nid, **kw):
    n = {"id": nid, "title": "Title " + nid, "body": "Body " + nid, "severity": "info",
         "created": "2026-12-01T00:00:00Z", "expires": None, "url": "", "url_ok": False, "url_label": "",
         "popup": True, "source": "vendor", "read": False}
    n.update(kw)
    return n


class DecideTests(unittest.TestCase):
    def test_a_new_unread_popup_notice_gives_one_toast_with_its_text_and_page(self):
        toasts = N.decide({"notices": [notice("n1", severity="warning")]}, [], False)
        self.assertEqual(toasts, [{"id": "n1", "title": "Title n1", "body": "Body n1",
                                   "severity": "warning", "page": "notices"}])

    def test_a_notice_already_shown_in_this_session_gives_no_toast(self):
        self.assertEqual(N.decide({"notices": [notice("n1")]}, ["n1"], False), [])
        self.assertEqual(N.decide({"notices": [notice("n1")]}, {"n1"}, False), [])

    def test_a_read_notice_gives_no_toast_whether_read_is_true_or_a_time(self):
        state = {"notices": [notice("a", read=True), notice("b", read="2026-12-02T10:00:00Z")]}
        self.assertEqual(N.decide(state, [], False), [])

    def test_a_notice_without_popup_true_gives_no_toast(self):
        state = {"notices": [notice("a", popup=False), notice("b", popup="true")]}
        del state["notices"][0]["popup"]
        state["notices"].append(notice("c", popup=False))
        self.assertEqual(N.decide(state, [], False), [])

    def test_do_not_disturb_hides_everything_when_nothing_is_critical(self):
        state = {"notices": [notice("a", severity="info"), notice("b", severity="warning")]}
        self.assertEqual(N.decide(state, [], True), [])

    def test_do_not_disturb_still_lets_critical_notices_through(self):
        state = {"notices": [notice("c", severity="critical"), notice("a"), notice("w", severity="warning")]}
        self.assertEqual([t["id"] for t in N.decide(state, [], True)], ["c"])
        self.assertEqual([t["id"] for t in N.decide(state, [], False)], ["c", "a", "w"])

    def test_system_notices_open_the_matching_settings_page(self):
        expected = {"sys-update-1.4.2": "updates", "sys-update-required": "updates",
                    "sys-license-expiring": "license", "sys-license-revoked": "license",
                    "sys-license-expired": "license", "sys-license-suspended": "license",
                    "sys-license-stale": "license", "sys-device-blocked": "license",
                    "sys-credits-low": "license", "sys-credits-out": "license",
                    "sys-banner": "notices", "vendor-welcome": "notices"}
        state = {"notices": [notice(i, source="system") for i in expected]}
        got = {t["id"]: t["page"] for t in N.decide(state, [], False)}
        self.assertEqual(got, expected)

    def test_a_corrupt_state_gives_no_toast_and_does_not_raise(self):
        for state in (None, "text", 42, [], {}, {"notices": None}, {"notices": "x"}, {"notices": {"id": "a"}},
                      {"notices": [None, 1, "a", [], {"id": 5, "popup": True}, {"id": "", "popup": True},
                                   {"popup": True}]}):
            self.assertEqual(N.decide(state, [], False), [], state)
        self.assertEqual(N.decide({"notices": [notice("a")]}, None, False)[0]["id"], "a")
        self.assertEqual(N.decide({"notices": [notice("a")]}, 7, False)[0]["id"], "a")

    def test_a_state_file_that_is_not_json_reads_as_empty_and_gives_no_toast(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "state.json")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write('{"notices": [ {"id": "a", ')
            with mock.patch.object(N, "STATE_PATH", path):
                self.assertEqual(N.read_state(), {})
                self.assertEqual(N.decide(N.read_state(), [], False), [])
            self.assertEqual(N.read_state(os.path.join(d, "missing.json")), {})

    def test_order_is_kept_and_a_duplicated_id_gives_one_toast(self):
        state = {"notices": [notice("b"), notice("a"), notice("b")]}
        self.assertEqual([t["id"] for t in N.decide(state, [], False)], ["b", "a"])

    def test_text_is_kept_plain_and_cleaned_of_control_characters(self):
        state = {"notices": [notice("a", title="<b>Bold</b> &amp;\x07 now\nnext", body="line1\r\nline2\x00end",
                                    severity="CRITICAL")]}
        t = N.decide(state, [], False)[0]
        self.assertEqual(t["title"], "<b>Bold</b> &amp;  now next")
        self.assertEqual(t["body"], "line1\nline2 end")
        self.assertEqual(t["severity"], "critical")

    def test_an_unknown_severity_is_info_and_an_empty_title_gets_a_default(self):
        t = N.decide({"notices": [notice("a", severity="urgent", title="", body=None)]}, [], False)[0]
        self.assertEqual((t["severity"], t["title"], t["body"]), ("info", N.DEFAULT_TITLE, ""))

    def test_long_text_is_cut_to_the_limits(self):
        t = N.decide({"notices": [notice("a", title="t" * 999, body="b" * 9999)]}, [], False)[0]
        self.assertEqual((len(t["title"]), len(t["body"])), (N.TITLE_MAX, N.BODY_MAX))


class ShownStoreTests(unittest.TestCase):
    def test_shown_ids_survive_a_save_and_load_in_order(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, N.SHOWN_NAME)
            self.assertTrue(N.save_shown(["a", "b", "a", 3, "c"], path))
            self.assertEqual(N.load_shown(path), ["a", "b", "c"])
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
            self.assertEqual(os.listdir(d), [N.SHOWN_NAME])

    def test_a_missing_or_corrupt_store_loads_as_empty(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, N.SHOWN_NAME)
            self.assertEqual(N.load_shown(path), [])
            for text in ("not json", "[1, 2]", '{"shown": "a"}', '{"shown": [1, null, "ok"]}'):
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(text)
                self.assertEqual(N.load_shown(path), ["ok"] if "ok" in text else [])

    def test_the_store_keeps_only_the_newest_ids(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, N.SHOWN_NAME)
            N.save_shown(["id%d" % i for i in range(N.SHOWN_LIMIT + 20)], path)
            ids = N.load_shown(path)
            self.assertEqual(len(ids), N.SHOWN_LIMIT)
            self.assertEqual(ids[0], "id20")

    def test_the_default_store_lives_in_the_session_runtime_folder(self):
        with tempfile.TemporaryDirectory() as d:
            with mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": d}):
                self.assertEqual(N.shown_path(), os.path.join(d, "spectranox-notifier-shown.json"))
                self.assertTrue(N.save_shown(["x"]))
                self.assertEqual(N.load_shown(), ["x"])

    def test_a_store_that_cannot_be_written_reports_false_without_raising(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertFalse(N.save_shown(["a"], os.path.join(d, "no-such-folder", "x.json")))


class AgentTests(unittest.TestCase):
    def test_without_a_display_the_agent_exits_quietly_with_status_0(self):
        env = {k: v for k, v in os.environ.items() if k not in ("DISPLAY", "WAYLAND_DISPLAY")}
        with mock.patch.dict(os.environ, env, clear=True):
            with mock.patch.object(N, "load_gui", side_effect=AssertionError("GTK must not load")):
                self.assertEqual(N.main(["--once"]), 0)
                self.assertEqual(N.main(["--demo"]), 0)

    def test_only_one_instance_holds_the_lock_for_a_display(self):
        with tempfile.TemporaryDirectory() as d:
            with mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": d}):
                first = N.acquire_lock(":95")
                self.assertIsNotNone(first)
                self.assertIsNone(N.acquire_lock(":95"))
                other = N.acquire_lock(":96")
                self.assertIsNotNone(other)
                self.assertTrue(os.path.exists(os.path.join(d, "spectranox-notifier-95.lock")))
                first.close()
                again = N.acquire_lock(":95")
                self.assertIsNotNone(again)
                again.close()
                other.close()

    def test_do_not_disturb_reads_as_off_when_xfconf_is_missing_and_on_when_it_says_true(self):
        with mock.patch.object(N, "DND_CMD", ["/nonexistent/xfconf-query"]):
            self.assertFalse(N.read_dnd())
        with mock.patch.object(N, "DND_CMD", ["sh", "-c", "echo true"]):
            self.assertTrue(N.read_dnd())
        with mock.patch.object(N, "DND_CMD", ["sh", "-c", "echo false"]):
            self.assertFalse(N.read_dnd())

    def test_the_state_stamp_changes_when_the_file_is_rewritten(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "state.json")
            self.assertIsNone(N.state_stamp(path))
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("{}")
            first = N.state_stamp(path)
            with open(path + ".new", "w", encoding="utf-8") as fh:
                fh.write('{"notices": []}')
            os.replace(path + ".new", path)
            self.assertNotEqual(N.state_stamp(path), first)


class EndedNoticesTests(unittest.TestCase):
    """A problem that is over takes its toast with it (seen on a started system on 2026-12-27:
    "Too many computers" stayed on the screen after the license was active again)."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        env = mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": self.dir.name, "XDG_STATE_HOME": self.dir.name})
        env.start()
        self.addCleanup(env.stop)
        self.state = {}
        for name, value in (("make_toast_class", lambda _m: self.toast), ("read_state", lambda *_a: self.state),
                            ("read_dnd", lambda: False)):
            patch = mock.patch.object(N, name, value)
            patch.start()
            self.addCleanup(patch.stop)
        self.agent = N.Notifier(mock.MagicMock())

    @staticmethod
    def toast(toast, _click, _close, stack_index=0):
        win = mock.MagicMock()
        win.toast, win.geom, win.s = toast, [0, 0, 300, 80], 1.0
        return win

    def see(self, *notices):
        self.state = {"notices": list(notices)}
        self.agent.check(force=True)
        return self.agent.current.toast["id"] if self.agent.current else None

    def test_the_toast_goes_when_the_problem_is_over(self):
        self.assertEqual(self.see(notice("sys-license-limit", severity="critical")), "sys-license-limit")
        win = self.agent.current
        self.assertIsNone(self.see())
        win.destroy.assert_called_once()

    def test_it_shows_again_when_the_problem_comes_back(self):
        limit = notice("sys-license-limit", severity="critical")
        self.see(limit)
        self.see()
        self.assertEqual(self.see(limit), "sys-license-limit")

    def test_a_toast_the_person_closed_stays_closed_while_the_problem_lasts(self):
        limit = notice("sys-license-limit", severity="critical")
        self.see(limit)
        self.agent._closed(self.agent.current)
        self.assertIsNone(self.see(limit))

    def test_a_vendor_notice_that_ended_goes_too_and_does_not_come_back(self):
        self.assertEqual(self.see(notice("n-1")), "n-1")
        self.assertIsNone(self.see())
        self.assertIsNone(self.see(notice("n-1")))

    def test_read_in_the_settings_app(self):
        self.see(notice("n-1"))
        self.assertIsNone(self.see(notice("n-1", read=True)))

    def test_waiting_ones_go_and_the_next_one_shows(self):
        a, b, c = notice("sys-a"), notice("sys-b"), notice("n-c")
        self.assertEqual(self.see(a, b, c), "sys-a")
        self.assertEqual(self.see(c), "n-c")
        self.assertEqual(self.agent.queue, [])

    def test_a_state_that_cannot_be_read_changes_nothing(self):
        self.see(notice("sys-a"))
        for broken in ({}, {"notices": None}, {"notices": {}}):
            self.state = broken
            self.agent.check(force=True)
            self.assertEqual(self.agent.current.toast["id"], "sys-a")


class ShellUnreadCountTests(unittest.TestCase):
    def setUp(self):
        self.count = load_unread_reader()
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "state.json")

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, data, mtime):
        with open(self.path, "w", encoding="utf-8") as fh:
            fh.write(data if isinstance(data, str) else json.dumps(data))
        os.utime(self.path, (mtime, mtime))

    def test_it_counts_the_notices_that_are_not_read(self):
        self.write({"notices": [notice("a"), notice("b", read=True), notice("c", read=False),
                                notice("d", read="2026-12-02T10:00:00Z"), "junk"]}, 1000)
        self.assertEqual(self.count({}, self.path, now=100.0), 2)

    def test_it_reads_the_file_at_most_every_five_seconds(self):
        cache = {}
        self.write({"notices": [notice("a")]}, 1000)
        self.assertEqual(self.count(cache, self.path, now=100.0), 1)
        self.write({"notices": [notice("a"), notice("b"), notice("c")]}, 2000)
        self.assertEqual(self.count(cache, self.path, now=104.0), 1)
        self.assertEqual(self.count(cache, self.path, now=105.5), 3)

    def test_it_does_not_parse_again_while_the_mtime_is_unchanged(self):
        cache = {}
        self.write({"notices": [notice("a")]}, 1000)
        self.assertEqual(self.count(cache, self.path, now=100.0), 1)
        with mock.patch("json.load", side_effect=AssertionError("parsed again")):
            self.assertEqual(self.count(cache, self.path, now=200.0), 1)

    def test_a_missing_or_corrupt_state_file_counts_as_zero(self):
        self.assertEqual(self.count({}, self.path, now=1.0), 0)
        for i, text in enumerate(("{not json", "[]", '{"notices": 5}', "null")):
            self.write(text, 1000 + i)
            self.assertEqual(self.count({}, self.path, now=1.0), 0, text)

    def test_it_never_raises_even_with_a_broken_cache(self):
        self.write({"notices": [notice("a")]}, 1000)
        self.assertEqual(self.count({"count": "x", "checked": "y"}, self.path, now=1.0), 0)

    def test_the_default_path_follows_the_control_var_override(self):
        os.makedirs(os.path.join(self.tmp.name, "control"))
        with open(os.path.join(self.tmp.name, "control", "state.json"), "w", encoding="utf-8") as fh:
            json.dump({"notices": [notice("a"), notice("b")]}, fh)
        with mock.patch.dict(os.environ, {"SPECTRANOX_CONTROL_VAR": self.tmp.name}):
            self.assertEqual(self.count({}), 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
