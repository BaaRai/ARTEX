#!/usr/bin/env python3
"""
Integration tests for the "ai-command" package: making the earlier-built tools a working,
plain-words part of the OS and the AI.

Covered (no real opsec/engage/ctf/scan/remote work is ever started here -- the engine and the
remote link are faked, and the admin check is forced off, so nothing touches the network):
  1. The cover one-switch as an AI tool (opsec_switch): catalog + handler wiring; status answered
     from the indicator; on/off without admin rights return the exact sudo command in plain words;
     on/off with admin rights call the engine's single entry point.
  2. The CLI cover command goes through the guardrail under its own name and confirms before "on".
  3. `spectranox remote on|off|status` wired to the agreed remote API, with a plain fallback.
  4. Platform by plain words is read-only (open a page / check only) in the prompt + training.
  5. BlackArch pack engine is found where the OS installs it as well as beside the source, and
     installing stays behind the manage_packages confirmation.
  6. engage/ctf are offered as a command to type, never started by the AI.
  7. `spectranox help` and the AI's "what can you do" list every tool.
"""

from __future__ import annotations

import importlib.util
import inspect
import json
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

LLM_DIR = Path(__file__).resolve().parent
if str(LLM_DIR) not in sys.path:
    sys.path.insert(0, str(LLM_DIR))

import spectranox_kali_tools as kt          # noqa: E402
import spectranox_defaults as defaults      # noqa: E402
import spectranox_os_actions as osa         # noqa: E402

_CLI_SPEC = importlib.util.spec_from_file_location("spectranox_cli_tools_itest", LLM_DIR / "spectranox-cli.py")
assert _CLI_SPEC and _CLI_SPEC.loader
cli = importlib.util.module_from_spec(_CLI_SPEC)
_CLI_SPEC.loader.exec_module(cli)


def _fake_opsec(indicator_state="exposed", fresh=True):
    """A stand-in for the real cover engine so no real networking is ever touched."""
    m = types.SimpleNamespace()
    m.calls = []

    def read_indicator(now=None):
        return {"state": indicator_state, "mode": "tor", "checked": 1, "age": 0, "fresh": fresh}

    def run_action(action, **kw):
        m.calls.append(("run_action", action))
        return {"ok": True, "indicator": "COVERED" if action == "on" else "EXPOSED",
                "message": "Covered." if action == "on" else "Exposed."}

    def cover(*a, **k):
        m.calls.append(("cover", a, k))
        return {"ok": True, "indicator": "COVERED", "message": "Covered."}

    def expose(*a, **k):
        m.calls.append(("expose", a, k))
        return {"ok": True, "indicator": "EXPOSED", "message": "Exposed."}

    def status():
        m.calls.append(("status",))
        return {"ok": True, "indicator": "EXPOSED", "message": "Exposed."}

    m.read_indicator = read_indicator
    m.run_action = run_action
    m.cover = cover
    m.expose = expose
    m.status = status
    return m


# --------------------------------------------------------------------------- #
# 1. Cover one-switch as an AI tool (OPSEC-7)
# --------------------------------------------------------------------------- #
class TestOpsecAiTool(unittest.TestCase):
    def test_catalog_and_handler_registered(self):
        meta = kt.KALI_TOOL_CATALOG.get("opsec_switch")
        self.assertIsNotNone(meta, "opsec_switch must be in the tool catalog")
        self.assertEqual(meta["mode"], "python")
        self.assertIn("opsec_switch", kt._PY_TOOL_HANDLERS)
        # keywords so plain words reach it
        kw = " ".join(meta["keywords"]).lower()
        for phrase in ("am i covered", "hide me", "cover me", "expose me"):
            self.assertIn(phrase, kw)

    def test_status_reads_indicator_any_time(self):
        with mock.patch.object(kt, "_load_sibling", return_value=_fake_opsec("covered")):
            res = kt.run_kali_tool(name="opsec_switch", command="am i covered")
        self.assertTrue(res["ok"])
        self.assertEqual(res["indicator"], "COVERED")
        self.assertIn("covered", res["message"].lower())

    def test_status_exposed_plain(self):
        with mock.patch.object(kt, "_load_sibling", return_value=_fake_opsec("exposed")):
            res = kt.run_kali_tool(name="opsec_switch", command="status")
        self.assertEqual(res["indicator"], "EXPOSED")
        self.assertIn("exposed", res["message"].lower())

    def test_on_without_admin_gives_exact_sudo_command(self):
        fake = _fake_opsec()
        with mock.patch.object(kt, "_load_sibling", return_value=fake), \
             mock.patch.object(kt, "_is_admin_here", return_value=False):
            res = kt.run_kali_tool(name="opsec_switch", command="cover me")
        self.assertTrue(res["ok"])
        self.assertTrue(res.get("needs_admin"))
        self.assertEqual(res["command"], "sudo spectranox opsec on")
        low = res["message"].lower()
        # plain words for what turning it on does
        self.assertIn("connections", low)
        self.assertIn("coming in", low)
        self.assertIn("address", low)
        # the engine must NOT have been run when there are no admin rights
        self.assertEqual(fake.calls, [])

    def test_off_without_admin_gives_exact_sudo_command(self):
        fake = _fake_opsec()
        with mock.patch.object(kt, "_load_sibling", return_value=fake), \
             mock.patch.object(kt, "_is_admin_here", return_value=False):
            res = kt.run_kali_tool(name="opsec_switch", command="expose me")
        self.assertEqual(res["command"], "sudo spectranox opsec off")
        self.assertEqual(fake.calls, [])

    def test_on_with_admin_calls_engine_entry(self):
        fake = _fake_opsec()
        with mock.patch.object(kt, "_load_sibling", return_value=fake), \
             mock.patch.object(kt, "_is_admin_here", return_value=True):
            res = kt.run_kali_tool(name="opsec_switch", command="turn the cover on")
        self.assertTrue(res["ok"])
        self.assertIn(("run_action", "on"), fake.calls)

    def test_no_internals_leak_in_messages(self):
        with mock.patch.object(kt, "_load_sibling", return_value=_fake_opsec("exposed")):
            res = kt.run_kali_tool(name="opsec_switch", command="status")
        text = res["message"]
        for bad in ("/run/", "Traceback", "Exception", "iptables", "torrc"):
            self.assertNotIn(bad, text)


# --------------------------------------------------------------------------- #
# 2. CLI cover command: guardrail under its own name + confirm before "on"
# --------------------------------------------------------------------------- #
class _Args:
    def __init__(self, **kw):
        self.__dict__.update(kw)


class _FakeGr:
    def __init__(self, allow=True):
        self.allow = allow
        self.calls = []

    def authorize_action(self, tool_name, tool_args, initiator="user", auto_yes=False, **kw):
        self.calls.append((tool_name, dict(tool_args), auto_yes))
        return (self.allow, "ok" if self.allow else "blocked by the safety settings")


class TestOpsecCliGate(unittest.TestCase):
    def _args(self, sub, **extra):
        base = dict(opsec_cmd=sub, opsec_mode="tor", opsec_skip_mac=False,
                    opsec_dry_run=False, opsec_yes=False, opsec_vpn_server=None, opsec_proxy=None)
        base.update(extra)
        return _Args(**base)

    def test_parser_has_yes_remote_and_help(self):
        ap = cli.build_arg_parser()
        ns = ap.parse_args(["opsec", "on", "--yes"])
        self.assertTrue(ns.opsec_yes)
        ns2 = ap.parse_args(["remote", "status"])
        self.assertEqual(ns2.remote_cmd, "status")
        ns3 = ap.parse_args(["help"])
        self.assertEqual(ns3.cmd, "help")

    def test_on_denied_by_guardrail_does_not_run_engine(self):
        fake = _fake_opsec()
        gr = _FakeGr(allow=False)
        with mock.patch.object(cli, "_load_sibling", return_value=fake):
            rc = cli.handle_opsec_command(self._args("on"), gr)
        self.assertEqual(rc, 1)
        self.assertEqual(fake.calls, [])                      # engine never touched
        self.assertEqual(gr.calls[0][0], "opsec_switch")      # own tool name

    def test_on_allowed_runs_engine_with_own_tool_name(self):
        fake = _fake_opsec()
        gr = _FakeGr(allow=True)
        with mock.patch.object(cli, "_load_sibling", return_value=fake):
            cli.handle_opsec_command(self._args("on"), gr)
        self.assertEqual(gr.calls[0][0], "opsec_switch")
        self.assertTrue(any(c[0] == "cover" for c in fake.calls))

    def test_status_is_not_gated(self):
        fake = _fake_opsec()
        gr = _FakeGr(allow=False)
        with mock.patch.object(cli, "_load_sibling", return_value=fake):
            cli.handle_opsec_command(self._args("status"), gr)
        self.assertEqual(gr.calls, [])                        # status only reads, never gated

    def test_dry_run_is_not_gated(self):
        fake = _fake_opsec()
        gr = _FakeGr(allow=False)
        with mock.patch.object(cli, "_load_sibling", return_value=fake):
            cli.handle_opsec_command(self._args("on", opsec_dry_run=True), gr)
        self.assertEqual(gr.calls, [])

    def test_tool_words_label(self):
        self.assertIn("cover", cli._tool_words("opsec_switch").lower())


# The list of checks and the help of `spectranox opsec`: the switch's own words, nothing older.
_OLD_OPSEC_WORDS = ("kill-switch", "kill switch", "tunnel", "DNS", "MAC", "leak", "randomiz", "seal",
                    "normal networking", "Expose me")


class TestOpsecCliWords(unittest.TestCase):
    ALL = ("killswitch", "tunnel_up", "tunnel_reachable", "through_tunnel", "ip_changed", "names_resolve",
           "dns_direct_blocked", "direct_blocked")

    def setUp(self):
        import spectranox_opsec_switch as real
        self.real = real

    def _shown(self, result, labels=None):
        import contextlib
        import io
        fake = _fake_opsec()
        fake.status = lambda: result
        fake.CHECK_LABELS = self.real.CHECK_LABELS if labels is None else labels
        fake.check_label = self.real.check_label
        if labels is not None:
            fake.check_label = lambda key, mode: labels[key].format(name="Tor")
        out = io.StringIO()
        args = _Args(opsec_cmd="status", opsec_mode="tor", opsec_skip_mac=False, opsec_dry_run=False,
                     opsec_yes=False, opsec_vpn_server=None, opsec_proxy=None)
        with mock.patch.object(cli, "_load_sibling", return_value=fake), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = cli.handle_opsec_command(args, None)
        return code, out.getvalue()

    def _result(self, mode="tor", **wrong):
        checks = dict.fromkeys(self.ALL, True)
        checks.update(wrong)
        checks["covered"] = all(checks.values())
        return {"ok": True, "active": True, "mode": mode, "indicator": "COVERED" if checks["covered"]
                else "LOCKED (NOT COVERED)", "checks": checks, "message": "You are COVERED."}

    def test_every_check_is_listed_in_the_switchs_own_words(self):
        self.assertEqual(tuple(self.real.CHECK_LABELS), self.ALL)
        code, text = self._shown(self._result())
        self.assertEqual(code, 0)
        places = []
        for key in self.ALL:
            words = self.real.check_label(key, "tor")
            self.assertIn(words, text, key)
            places.append(text.index(words))
        self.assertEqual(places, sorted(places), "the order of the switch")
        # The two checks the old list of this command did not know.
        self.assertIn("names of websites are looked up through Tor", text)
        self.assertIn("ordinary programs go out through Tor", text)
        self.assertEqual(text.count("[ok]"), len(self.ALL))
        self.assertNotIn("[NO]", text)
        self.assertNotIn("covered\n", text.split("You are COVERED.", 1)[1])     # "covered" is no check line

    def test_no_older_word_is_left(self):
        for mode in ("tor", "vpn", "proxychains"):
            _, text = self._shown(self._result(mode))
            for old in _OLD_OPSEC_WORDS + ("public address changed", "reachable"):
                self.assertNotIn(old.lower(), text.lower(), (mode, old))
            for key in self.ALL:
                self.assertNotIn(key, text, key)                 # never the bare name of a check

    def test_the_words_follow_what_is_gone_through(self):
        _, text = self._shown(self._result("vpn"))
        self.assertIn("your VPN is connected", text)
        self.assertNotIn("Tor", text)
        _, text = self._shown(self._result("proxychains"))
        self.assertIn("the proxy is connected", text)

    def test_a_check_that_did_not_pass_is_marked(self):
        _, text = self._shown(self._result(names_resolve=False))
        line = [ln for ln in text.splitlines() if "names of websites" in ln][0]
        self.assertIn("[NO]", line)
        self.assertNotIn("[ok]", line)
        self.assertEqual(text.count("[NO]"), 1)
        self.assertEqual(text.count("[ok]"), len(self.ALL) - 1)

    def test_a_check_the_switch_gains_is_shown_without_a_change_here(self):
        labels = dict(self.real.CHECK_LABELS, brand_new="a check that was added later for {name}")
        result = self._result()
        result["checks"]["brand_new"] = True
        _, text = self._shown(result, labels)
        self.assertIn("a check that was added later for Tor", text)

    def test_the_note_of_the_switch_is_shown_once_on_its_own_line(self):
        result = dict(self._result(), note=self.real.MSG_NOT_KEPT_FRESH)
        _, text = self._shown(result)
        hits = [ln for ln in text.splitlines() if self.real.MSG_NOT_KEPT_FRESH in ln]
        self.assertEqual(len(hits), 1)
        self.assertNotIn("names of websites", hits[0])
        _, text = self._shown(self._result())
        self.assertNotIn("not checked lately", text)

    def _help(self, *words):
        import contextlib
        import io
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out), self.assertRaises(SystemExit):
            cli.build_arg_parser().parse_args(list(words) + ["--help"])
        return " ".join(out.getvalue().split())

    def test_the_help_is_in_plain_words(self):
        top = cli.build_arg_parser().format_help()
        line = " ".join(top.split())
        self.assertIn("OPSEC: cover everything this computer sends to the internet", line)
        self.assertNotIn("kill-switch", top)
        self.assertNotIn("DNS-leak", top)
        self.assertNotIn("MAC randomization", top)
        for words in (("opsec",), ("opsec", "on"), ("opsec", "off")):
            text = self._help(*words)
            for old in _OLD_OPSEC_WORDS + ("ip:port", "local Tor", "route ", "opsec_", "randomize"):
                self.assertNotIn(old, text, (words, old))          # (the option --no-mac keeps its name)
                self.assertNotIn(old.capitalize(), text, (words, old))
        on = self._help("opsec", "on")
        for piece in ("What to go through (default: tor)", "Keep the address of the network card as it is",
                      "a colon and its port number", "Tor on this computer", "Show what would be done, change nothing",
                      "--vpn-server ADDRESS:PORT", "--proxy PROXY", "--yes"):
            self.assertIn(piece, on)
        self.assertIn("Stop covering: use the internet directly again", self._help("opsec"))
        self.assertIn("Am I covered or exposed?", self._help("opsec"))

    def test_the_plan_in_words_has_no_older_word(self):
        from plain_text_checks import assert_plain
        for sub, mode, skip in (("on", "tor", False), ("on", "vpn", True), ("on", "proxychains", False),
                                ("on", "something else", False), ("off", "tor", False)):
            lines = cli._opsec_plan_words(sub, mode, skip)
            for line in lines:
                assert_plain(line, where=f"{sub} {mode}")
                for old in _OLD_OPSEC_WORDS:
                    self.assertNotIn(old.lower(), line.lower(), (sub, mode, old))
        self.assertIn("the firewall (everything that does not go through your VPN is blocked)",
                      cli._opsec_plan_words("on", "vpn", True))
        self.assertIn("the firewall (everything that does not go through Tor is blocked)",
                      cli._opsec_plan_words("on", "tor", False))
        self.assertEqual(len(cli._opsec_plan_words("on", "tor", False)), 3)     # card, firewall, where it goes
        self.assertEqual(len(cli._opsec_plan_words("on", "tor", True)), 2)
        off = cli._opsec_plan_words("off", "tor", False)
        self.assertEqual(len(off), 1)
        for piece in ("name look-ups", "network card", "the firewall", "put back"):
            self.assertIn(piece, off[0])


# --------------------------------------------------------------------------- #
# 3. Remote control CLI command (R5)
# --------------------------------------------------------------------------- #
def _fake_remote():
    m = types.SimpleNamespace()
    m.calls = []

    def remote_set_on(on, start_program=None):
        m.calls.append(("set_on", on))
        return {"ok": True, "code": "connecting" if on else "off",
                "reason": "Remote control is on." if on else "Remote control is off."}

    def remote_status():
        m.calls.append(("status",))
        return {"on": False, "online": False, "account": False, "code": "off",
                "reason": "Remote control is off."}

    def remote_is_on():
        return False

    m.remote_set_on = remote_set_on
    m.remote_status = remote_status
    m.remote_is_on = remote_is_on
    return m


class TestRemoteCli(unittest.TestCase):
    def test_on(self):
        fake = _fake_remote()
        with mock.patch.object(cli, "_load_sibling", return_value=fake):
            rc = cli.handle_remote_command(_Args(remote_cmd="on"))
        self.assertEqual(rc, 0)
        self.assertIn(("set_on", True), fake.calls)

    def test_off(self):
        fake = _fake_remote()
        with mock.patch.object(cli, "_load_sibling", return_value=fake):
            rc = cli.handle_remote_command(_Args(remote_cmd="off"))
        self.assertEqual(rc, 0)
        self.assertIn(("set_on", False), fake.calls)

    def test_status(self):
        fake = _fake_remote()
        with mock.patch.object(cli, "_load_sibling", return_value=fake):
            rc = cli.handle_remote_command(_Args(remote_cmd="status"))
        self.assertEqual(rc, 0)
        self.assertIn(("status",), fake.calls)

    def test_missing_function_plain_sentence(self):
        empty = types.SimpleNamespace()                       # API not present
        with mock.patch.object(cli, "_load_sibling", return_value=empty):
            rc = cli.handle_remote_command(_Args(remote_cmd="status"))
        self.assertEqual(rc, 1)                                # fixed plain sentence, no crash


# --------------------------------------------------------------------------- #
# 4. Platform by plain words is read-only (prompt + training)
# --------------------------------------------------------------------------- #
class TestPlatformReadOnly(unittest.TestCase):
    def test_prompt_points_to_readonly_commands(self):
        p = defaults.DEFAULT_SYSTEM_PROMPT
        self.assertIn("spectranox-settings --page license", p)
        self.assertIn("spectranox-settings --page plans", p)
        self.assertIn("spectranox-update check", p)
        self.assertIn("READ-ONLY", p)
        # it must never tell the model to change the licence or install an update on its own
        self.assertIn("never install an update", p)

    def test_training_updates_row_is_check_only(self):
        data = json.loads((LLM_DIR / "training-ai-command-fixes.json").read_text(encoding="utf-8"))
        rows = {r["id"]: r for r in data["training_examples"]}
        self.assertIn("tool-491", rows)
        self.assertIn("spectranox-update check", rows["tool-491"]["assistant"])
        self.assertNotIn("update apply", rows["tool-491"]["assistant"])


# --------------------------------------------------------------------------- #
# 5. BlackArch pack found where the OS installs it + stays behind confirmation
# --------------------------------------------------------------------------- #
class TestBlackArchPack(unittest.TestCase):
    def test_engine_lookup_includes_os_install_path(self):
        src = inspect.getsource(osa.manage_os_packages)
        self.assertIn("/usr/local/lib/spectranox/spectranox_blackarch.py", src)
        self.assertIn("spectranox_blackarch.py", src)         # beside-the-source candidate

    def test_pack_reaches_engine_not_missing_message(self):
        # stats() only reads the manifest -- no network, no subprocess.
        res = osa.manage_os_packages("stats", pack="blackarch")
        self.assertTrue(res.get("ok"), res)
        self.assertNotIn("error", res)

    def test_install_stays_behind_confirmation(self):
        # The manage_packages tool (which carries the pack install) is "ask" by default.
        pol = defaults.default_guardrails_policy_dict()["tools"]["manage_packages"]
        self.assertEqual(pol["mode"], "ask")
        self.assertEqual(pol["ai_initiated_mode"], "ask")


# --------------------------------------------------------------------------- #
# 6. engage / ctf offered as a command, never started by the AI
# --------------------------------------------------------------------------- #
class TestEngageCtfReachable(unittest.TestCase):
    def test_prompt_offers_command_and_checkpoint(self):
        p = defaults.DEFAULT_SYSTEM_PROMPT
        self.assertIn("spectranox engage <address>", p)
        self.assertIn("spectranox ctf <address>", p)
        self.assertIn("STOPS and asks", p)
        self.assertIn("Do not emit a tool call to start engage or ctf", p)

    def test_training_rows_are_plain_commands_not_tool_calls(self):
        data = json.loads((LLM_DIR / "training-ai-command-fixes.json").read_text(encoding="utf-8"))
        rows = {r["id"]: r for r in data["training_examples"]}
        for rid in ("tool-493", "tool-494"):
            self.assertIn(rid, rows)
            a = rows[rid]["assistant"]
            self.assertNotIn('"tool"', a)                     # not a tool call -> not auto-started
        self.assertIn("spectranox engage", rows["tool-493"]["assistant"])
        self.assertIn("spectranox ctf", rows["tool-494"]["assistant"])


# --------------------------------------------------------------------------- #
# 7. help overview lists every tool (CLI + AI)
# --------------------------------------------------------------------------- #
class TestHelpOverview(unittest.TestCase):
    EXPECT = ("scan", "engage", "ctf", "opsec", "remote", "protocol",
              "plans", "update", "settings", "chat")

    def test_cli_overview_lists_everything(self):
        text = "\n".join(cli.TOOLS_OVERVIEW_LINES).lower()
        for name in self.EXPECT:
            self.assertIn(name, text, f"`spectranox help` must mention {name}")
        self.assertIn("sudo protocol", "\n".join(cli.TOOLS_OVERVIEW_LINES))

    def test_ai_what_can_you_do_lists_everything(self):
        persona = defaults.default_identity_and_persona()
        blob = json.dumps(persona)
        self.assertIn("what can you do", blob.lower())
        self.assertIn("spectranox opsec on", blob)
        self.assertIn("spectranox remote on", blob)
        self.assertIn("spectranox engage", blob)
        self.assertIn("spectranox ctf", blob)
        self.assertIn("sudo protocol lockdown", blob)


if __name__ == "__main__":
    unittest.main()


class TheReaderOfTheOutputHasGone(unittest.TestCase):
    """Seen on the installed OS (24 December 2026): "spectranox remote status | head -1" printed
    "had to stop" and Python's own "BrokenPipeError: [Errno 32] Broken pipe"."""

    def test_a_closed_pipe_says_nothing_and_is_no_failure(self):
        import os as _os
        import subprocess as _subprocess
        import sys as _sys
        here = _os.path.dirname(_os.path.abspath(__file__))
        for words in (["help"], ["remote", "status"], ["opsec", "status"]):
            with self.subTest(command=" ".join(words)):
                proc = _subprocess.Popen([_sys.executable, "-B", _os.path.join(here, "spectranox-cli.py")] + words,
                                         stdout=_subprocess.PIPE, stderr=_subprocess.PIPE, text=True)
                proc.stdout.readline()          # take one line, then stop reading
                proc.stdout.close()
                err = proc.stderr.read()
                proc.stderr.close()
                code = proc.wait(timeout=60)
                self.assertNotIn("BrokenPipe", err)
                self.assertNotIn("Errno", err)
                self.assertNotIn("had to stop", err)
                self.assertNotIn("Exception ignored", err)
                self.assertEqual(code, 0, err)
