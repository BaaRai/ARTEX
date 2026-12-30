#!/usr/bin/env python3
"""The second look at the shell commands (review rv4, 2026-12-24): what still got through.

The owner's rule (docs/ERROR-MESSAGES.md): a message a user can see is plain, holds nothing of
the inside of the OS, and is true. The first round took the addresses and replies out of the
texts the scripts write themselves. This module is about what their TOOLS said in their place
(jq, sed, bash), and about plain sentences that were not true:

  rv4-1   a chat that died with "Argument list too long" once the conversation passed 128 KB
  rv4-2   jq's own error under the status, with a piece of the engine's reply
  rv4-3   the engine's address taken from the build computer's settings file
  rv4-4   "not on this computer yet" / "running" said about a reply that could not be read
  rv4-5   the list of sizes in the engine's words; the menu name of the terminal chat
  rv4-6   sed's and bash's own words: a settings file that cannot be read, no home folder, the
          start-up-image hook on a rule it cannot rewrite
  rv4-7   a full disk, a failed secure connection and a missing program blamed on the internet
  rv4-9   ARTEX's database password as a program argument
  rv4-10  the checker let a tool's own error lines pass (the rules are SHELL_NOISE in
          test_scripts_show_no_internals.py)
  rv4-11  passwords in a detail before it is handed to root's log
  rv4-12  the engine that starts when it is first used, and a locked-down computer

Each command is run for real with the stand-in tools of test_scripts_show_no_internals.py.
(rv4-8, the artwork packages, is in test_package_settings.py.)
"""
import json
import os
import re
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import test_scripts_show_no_internals as base  # noqa: E402
from plain_text_checks import assert_plain  # noqa: E402

Stage = base.Stage
BASH, DEEPSEEK, ARTEX, BOOTSTRAP, GUARD, HOOKS = base.BASH, base.DEEPSEEK, base.ARTEX, base.BOOTSTRAP, base.GUARD, base.HOOKS
ENGINE, MODELS, TAGS, WEB_PAGE = base.ENGINE, base.MODELS, base.TAGS, base.WEB_PAGE
ENGINE_DOWN, ENGINE_TROUBLE, NO_ANSWER = base.ENGINE_DOWN, base.ENGINE_TROUBLE, base.NO_ANSWER
IS_ROOT = base.IS_ROOT
runs_the_scripts, as_root = base.runs_the_scripts, base.as_root

ENGINE_LOCKED = "The AI is switched off while this computer is locked down. It works again when the lockdown is lifted."
PART_MISSING = "A part this command needs is missing on this computer. Contact support."
SETPRIV = shutil.which("setpriv")
OTHER_USER = [SETPRIV or "setpriv", "--reuid", "65534", "--regid", "65534", "--clear-groups"]
as_another_user = unittest.skipUnless(base.ON_LINUX and base.TOOLS and IS_ROOT and SETPRIV,
                                      "run as root with setpriv: the command is run as a user without rights")


class EngineStage(Stage):
    def engine_up(self, tags=TAGS, running='{"models":[]}'):
        self.curl("/api/version", '{"version":"0.40.25"}')
        self.curl("/api/tags", tags)
        self.curl("/api/ps", running)

    def ctl(self, *args, **kw):
        return self.run_script(DEEPSEEK, *args, **kw)

    def sent(self):
        """What the last request carried on standard input, read as JSON."""
        return json.loads((self.state / "last_body").read_text(encoding="utf-8"))

    def open_to_others(self):
        """The stage can be used by a user without rights (the stand-in tools write their notes)."""
        self.tmp.chmod(0o755)
        for folder in (self.state, self.home):
            folder.chmod(0o777)
        (self.state / "curl.json").chmod(0o644)

    def lock_down(self):
        """The two files a lockdown holds the engine's service with, under a stand-in root."""
        root = self.tmp / "machine"
        (root / "etc/spectranox").mkdir(parents=True, exist_ok=True)
        (root / "etc/spectranox/doomsday.armed").write_text("{}\n", encoding="utf-8")
        hold = root / "etc/systemd/system/ollama.service.d"
        hold.mkdir(parents=True, exist_ok=True)
        (hold / "90-spectranox-doomsday.conf").write_text("[Unit]\nConditionPathExists=!/etc/spectranox/doomsday.armed\n",
                                                          encoding="utf-8")
        return str(root)


# ----------------------------------------------------------------------------- rv4-1

@runs_the_scripts
class LongConversations(EngineStage):
    """One argument of a program holds about 128 KB. The conversation was handed to jq and to
    curl as an argument, so a long chat ended with bash's own words and was lost."""

    LONG_REPLY = "word " * 13999 + "last."      # 70,000 characters

    def chat_answers(self, text, **rule):
        self.curl("/api/chat", json.dumps({"message": {"role": "assistant", "content": text}}), **rule)

    def test_a_chat_goes_on_when_the_conversation_is_longer_than_one_argument_can_be(self):
        self.engine_up()
        self.chat_answers(self.LONG_REPLY)
        res = self.ctl("chat", stdin="one\ntwo\nthree\n/exit\n")
        self.assertEqual((res.returncode, res.stderr), (0, ""))
        self.assertEqual(res.stdout.count(self.LONG_REPLY), 3, "all three questions were answered")
        body = self.sent()
        self.assertGreater((self.state / "last_body").stat().st_size, 131072, "longer than one argument may be")
        self.assertEqual([m["role"] for m in body["messages"]], ["user", "assistant", "user", "assistant", "user"])
        self.assertEqual([m["content"] for m in body["messages"]], ["one", self.LONG_REPLY, "two", self.LONG_REPLY, "three"])
        self.assertEqual(body["model"], "spectranox-deepseek-7b")
        self.assertIs(body["stream"], False)

    def test_one_question_longer_than_an_argument_can_be(self):
        self.engine_up()
        self.chat_answers("Short answer.")
        question = "a" * 200000
        res = self.ctl("chat", stdin=question + "\nand then?\n/exit\n")
        self.assertEqual((res.returncode, res.stderr), (0, ""))
        self.assertEqual(res.stdout.count("Short answer."), 2)
        self.assertEqual([m["content"] for m in self.sent()["messages"]], [question, "Short answer.", "and then?"])

    def test_a_long_question_on_the_command_line(self):
        self.engine_up()
        self.curl("/api/generate", '{"response":"Hello"}\n{"response":" there."}\n{"done":true}\n')
        words = ["word"] * 43200                # 216,000 characters once they are one text
        res = self.ctl("ask", *words)
        self.assertEqual((res.returncode, res.stdout, res.stderr), (0, "Hello there.\n", ""))
        body = self.sent()
        self.assertEqual(body["prompt"], " ".join(words))
        self.assertEqual((body["model"], body["stream"]), ("spectranox-deepseek-7b", True))

    def test_what_is_typed_reaches_the_engine_letter_for_letter(self):
        self.engine_up()
        self.chat_answers('It said "yes" \\ and\ttabs.')
        typed = 'quotes " and \' and \\ and $HOME and `id` and ünïcode'
        res = self.ctl("chat", stdin=typed + "\nnext\n/exit\n")
        self.assertEqual((res.returncode, res.stderr), (0, ""))
        self.assertEqual([m["content"] for m in self.sent()["messages"]], [typed, 'It said "yes" \\ and\ttabs.', "next"])
        self.assertIn('It said "yes" \\ and\ttabs.', res.stdout)

    def test_an_answer_of_another_shape_is_one_plain_sentence_and_the_chat_goes_on(self):
        for reply in ('{"message":"just a text"}', '{"message":{"content":5}}', "{}", "[]", '"text"',
                      '{"message":{"role":"assistant"}}'):
            with self.subTest(reply=reply):
                self.rules = []
                for old in self.state.glob("once-*"):
                    old.unlink()
                self.engine_up()
                self.curl("/api/chat", reply, once=True)
                self.chat_answers("Hello.")
                res = self.ctl("chat", stdin="first\nsecond\n/exit\n")
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertEqual(res.stderr, NO_ANSWER + "\n")
                self.assertEqual(res.stdout.count("Hello."), 1)
                self.assertNoNoise(res.stdout + res.stderr)
                self.assertEqual([m["content"] for m in self.sent()["messages"]], ["second"],
                                 "the question that got no answer was taken back out")
        self.assertDetail("ai no_answer POST", "the answer holds no text", "not an answer")

    def test_the_script_hands_no_conversation_over_as_an_argument(self):
        text = DEEPSEEK.read_text(encoding="utf-8")
        for old in ('--argjson messages', '--arg prompt', '--arg c "$user_input"', '--arg c "$reply"'):
            self.assertNotIn(old, text)
        for part in ("cmd_ask", "cmd_chat"):
            body = re.search(rf"^{part}\(\) \{{\n.*?^\}}\n", text, re.S | re.M).group(0)
            self.assertNotIn('-d "$payload"', body, "the request goes to curl on standard input")
            self.assertIn("--data-binary @-", body)


# ----------------------------------------------------------------------------- rv4-2 and rv4-4

@runs_the_scripts
class RepliesOfAnotherShape(EngineStage):
    """The engine in a virtual machine is the host computer's, of any version: a reply can be
    laid out differently. jq's own error line then carried a piece of the reply."""

    def test_a_model_without_a_size_is_still_listed(self):
        self.engine_up(tags='{"models":[{"name":"deepseek-r1:7b"}]}')
        res = self.ctl("status")
        self.assertEqual((res.returncode, res.stderr), (0, ""))
        self.assertIn("Models on this computer:\n  - deepseek-r1:7b\n", res.stdout)
        self.assertAllPlain(res.stdout, allow=MODELS)

    def test_a_size_that_is_not_a_number_is_left_out(self):
        self.engine_up(running='{"models":[{"name":"deepseek-r1:7b","size":"big","size_vram":"all"}]}')
        res = self.ctl("status")
        self.assertEqual((res.returncode, res.stderr), (0, ""))
        self.assertIn("In use right now:\n  - deepseek-r1:7b\n", res.stdout)
        self.assertNotIn("big", res.stdout)
        self.rules = []
        self.engine_up(running='{"models":[{"name":"deepseek-r1:7b","size":5368709120,"size_vram":"all"}]}')
        self.assertIn("  - deepseek-r1:7b (5 GB in memory, 0 GB of it on the graphics card)\n", self.ctl("status").stdout)

    def test_a_list_of_models_that_is_no_list_is_one_plain_sentence(self):
        for name, tags, running in (("a text for the list", '{"models":"SECRETSTRING"}', '{"models":[]}'),
                                    ("an entry that is a text", '{"models":["SECRETSTRING"]}', '{"models":[]}'),
                                    ("a name that is a number", '{"models":[{"name":5,"note":"SECRETSTRING"}]}', '{"models":[]}'),
                                    ("the running list", TAGS, '{"models":"SECRETSTRING"}'),
                                    ("a running entry without a name", TAGS, '{"models":[{"model":"SECRETSTRING"}]}')):
            with self.subTest(case=name):
                self.rules = []
                self.engine_up(tags=tags, running=running)
                res = self.ctl("status")
                self.assertShown(res, ENGINE_TROUBLE)
                self.assertEqual(res.stdout, "", "no half status above the sentence")
                self.assertNotIn("SECRETSTRING", res.stdout + res.stderr)
        self.assertDetail("ai engine_trouble", "SECRETSTRING")

    def test_something_else_at_the_engines_address_is_never_called_the_engine(self):
        for name, body in (("a web page", WEB_PAGE), ("an empty reply", ""), ("a list", "[]"), ("a text", '"ok"')):
            for args in (("status",), ("list",), ("ask", "hello"), ("apply-profiles",), ("chat",), ("rm", "7b"), ("pull", "7b")):
                with self.subTest(case=name, command=args[0]):
                    self.rules = []
                    self.curl("/api/", body)
                    res = self.ctl(*args)
                    self.assertShown(res, ENGINE_TROUBLE)
                    self.assertEqual(res.stdout, "", "neither 'running' nor 'not on this computer' is said")

    def test_a_list_that_cannot_be_read_is_not_taken_for_no_model(self):
        for name, tags in (("a web page", WEB_PAGE), ("an empty reply", ""), ("a text for the list", '{"models":"none"}'),
                           ("entries that are numbers", '{"models":[1,2]}')):
            for args in (("list",), ("ask", "hello"), ("apply-profiles",), ("chat",), ("rm", "7b")):
                with self.subTest(case=name, command=args[0]):
                    self.rules = []
                    self.engine_up(tags=tags)
                    res = self.ctl(*args, stdin="/exit\n")
                    self.assertShown(res, ENGINE_TROUBLE)
                    self.assertNotIn("not on this computer", res.stdout + res.stderr)
                    self.assertEqual(res.stdout, "")
                    self.assertNotIn("/api/delete", self.calls())
                    self.assertNotIn("/api/create", self.calls())

    def test_a_list_that_can_be_read_still_says_what_is_missing(self):
        self.engine_up(tags='{"models":[]}')
        res = self.ctl("ask", "hello")
        self.assertShown(res, "The 7b model is not on this computer yet. Download it with 'deepseek-ctl pull 7b'.")
        self.rules = []
        self.engine_up(tags="{}")          # an engine that leaves the list out when it has no model
        self.assertEqual(self.ctl("apply-profiles").returncode, 0)

    def test_a_size_that_does_not_exist_gets_one_sentence_not_two(self):
        self.engine_up()
        for args in (("ask", "--tier", "zz", "hi"), ("chat", "--tier", "zz")):
            res = self.ctl(*args)
            self.assertShown(res, "There is no model size 'zz'. Choose 1.5b, 7b or 8b.", allow=("zz",))
            self.assertNotIn("pull zz", res.stderr, "a download that would be refused is not advised")
        res = self.ctl("ask", "--tier", "14b", "hi")
        self.assertShown(res, "The 14b size is not available on this system. Choose 1.5b, 7b or 8b.")

    def test_the_chat_keeps_its_model_when_the_list_cannot_be_read_any_more(self):
        self.engine_up()
        self.curl("/api/chat", '{"message":{"role":"assistant","content":"Hello."}}')
        # the list is read once at the start; then the address answers with a web page
        self.rules[1]["once"] = True
        self.curl("/api/tags", WEB_PAGE)
        # (an address of its own: with the built-in one the list is asked once more, for the
        # engine of the host computer)
        res = self.ctl("chat", stdin="/tier 1.5b\nhi\n/exit\n", OLLAMA_HOST="http://127.0.0.1:11999")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stderr, ENGINE_TROUBLE + "\n")
        self.assertIn("Hello.", res.stdout)
        self.assertNotIn("Now using", res.stdout)


# ----------------------------------------------------------------------------- rv4-5

@runs_the_scripts
class TheListOfSizes(EngineStage):
    HERE = json.dumps({"models": [{"name": "deepseek-r1:7b", "size": 1}, {"name": "spectranox-deepseek-7b:latest", "size": 1},
                                  {"name": "deepseek-r1:8b", "size": 1}]})

    def test_the_list_is_in_everyday_words(self):
        self.engine_up(tags=self.HERE)
        res = self.ctl("list")
        self.assertEqual((res.returncode, res.stderr), (0, ""))
        lines = res.stdout.splitlines()
        self.assertEqual([re.split(r"\s{2,}", line.rstrip()) for line in lines[:4]],
                         [["Size", "Downloaded", "In use"], ["1.5b", "no"], ["7b", "yes", "yes"], ["8b", "yes, not set up yet"]])
        self.assertEqual(lines[4:], ["", "To set up a downloaded model, run 'deepseek-ctl apply-profiles'."])
        self.assertQuiet(res.stdout, also=MODELS + ("TIER", "BASE", "PROFILE", "pulled", "base-only", "spectranox-deepseek", "*"))
        self.assertAllPlain(res.stdout)
        assert_plain(lines[5], sentence=True)

    def test_nothing_to_set_up_means_no_advice(self):
        self.engine_up()
        res = self.ctl("list")
        self.assertEqual(len(res.stdout.splitlines()), 4)
        self.assertNotIn("apply-profiles", res.stdout)

    def test_a_size_that_was_switched_on_is_listed_and_the_chosen_one_is_marked(self):
        self.config.write_text('DEEPSEEK_SUPPORTED_TIERS="1.5b 7b 8b"\nDEEPSEEK_MODEL_14B="deepseek-r1:14b"\n', encoding="utf-8")
        self.engine_up(tags='{"models":[{"name":"deepseek-r1:14b"}]}')
        self.assertEqual(self.ctl("use", "14b").returncode, 0)
        rows = [re.split(r"\s{2,}", line.rstrip()) for line in self.ctl("list").stdout.splitlines()]
        self.assertEqual(rows[1:5], [["1.5b", "no"], ["7b", "no"], ["8b", "no"], ["14b", "yes, not set up yet", "yes"]])

    @as_root
    def test_root_sees_the_engines_names_with_the_debug_switch_on_a_terminal(self):
        self.engine_up(tags=self.HERE)
        code, out, shown = self.run_on_terminal(DEEPSEEK, "list", SPECTRANOX_DEBUG="1")
        self.assertEqual(code, 0, shown)
        self.assertIn("detail: 7b is the model deepseek-r1:7b, set up as spectranox-deepseek-7b", shown)
        self.assertIn("detail: 8b is the model deepseek-r1:8b, set up as (not set up)", shown)
        self.assertQuiet(out, also=MODELS)
        self.assertEqual(self.run_on_terminal(DEEPSEEK, "list")[2], "", "not without the switch")

    def test_the_menu_entry_of_the_terminal_chat_does_not_name_the_model_family(self):
        text = (HOOKS / "0200-xfce-theme.hook.chroot").read_text(encoding="utf-8")
        entry = re.search(r"cat > /usr/share/applications/spectranox-deepseek\.desktop <<EOF\n(.*?)\nEOF\n", text, re.S).group(1)
        fields = dict(line.split("=", 1) for line in entry.splitlines() if "=" in line)
        self.assertEqual(fields["Name"], "${OS_NAME} AI Chat (Terminal)")
        self.assertEqual(re.findall(r'--title="([^"]*)"', fields["Exec"]), ["${OS_NAME} AI Chat"])
        self.assertIn("'deepseek-ctl status; echo; deepseek-ctl chat; exec bash'", fields["Exec"], "what it runs is as it was")
        for key in ("Name", "Comment"):
            self.assertNotRegex(fields[key], r"(?i)deepseek|ollama|llm")
            assert_plain(fields[key].replace("${OS_NAME}", "Spectranox Security OS"))


# ----------------------------------------------------------------------------- rv4-3 and rv4-6

@runs_the_scripts
class SettingsFileAndHome(EngineStage):
    def installed_settings(self, text):
        """The settings file where the installed OS has it, under a stand-in root."""
        root = self.tmp / "machine"
        (root / "etc/spectranox").mkdir(parents=True, exist_ok=True)
        path = root / "etc/spectranox/os-config.env"
        path.write_text(text, encoding="utf-8")
        return {"SPECTRANOX_TEST_ROOT": str(root), "OS_CONFIG_FILE": str(path)}

    BUILD_FILE = 'OLLAMA_HOST_URL="http://ollama:11434"\nDEEPSEEK_SUPPORTED_TIERS="1.5b 7b 8b"\nDEEPSEEK_DEFAULT_TIER="8b"\n'

    def test_the_build_containers_name_in_the_installed_file_is_not_the_engines_address(self):
        self.curl("ollama:11434", exit=6, stderr="curl: (6) Could not resolve host: ollama")
        self.curl("127.0.0.1:11434/api/version", '{"version":"0.40.25"}')
        self.curl("127.0.0.1:11434/api/tags", TAGS)
        self.curl("127.0.0.1:11434/api/ps", '{"models":[]}')
        res = self.ctl("status", **self.installed_settings(self.BUILD_FILE))
        self.assertEqual((res.returncode, res.stderr), (0, ""), "the engine runs, and that is what is said")
        self.assertIn("AI engine: running", res.stdout)
        self.assertNotIn("ollama:11434", self.calls())
        self.assertIn("Model in use: 8b", res.stdout, "the rest of the file is still read")

    def test_an_address_set_in_the_environment_still_wins(self):
        self.curl("10.9.9.9:11434/api/version", '{"version":"0.40.25"}')
        self.curl("10.9.9.9:11434/api/tags", TAGS)
        self.curl("10.9.9.9:11434/api/ps", '{"models":[]}')
        for name in ("OLLAMA_HOST", "OLLAMA_HOST_URL"):
            with self.subTest(variable=name):
                res = self.ctl("status", **self.installed_settings(self.BUILD_FILE), **{name: "http://10.9.9.9:11434"})
                self.assertEqual((res.returncode, res.stderr), (0, ""))

    @as_another_user
    def test_a_settings_file_that_cannot_be_read_is_left_out_without_a_word(self):
        self.engine_up()
        self.open_to_others()
        self.config.write_text(self.BUILD_FILE, encoding="utf-8")
        self.config.chmod(0o000)
        for args in (("status",), ("help",), ("list",)):
            with self.subTest(command=args[0]):
                res = self.ctl(*args, before=OTHER_USER)
                self.assertEqual((res.returncode, res.stderr), (0, ""))
                self.assertNoNoise(res.stdout, allow=MODELS)
        self.assertIn("Model in use: 7b", self.ctl("status", before=OTHER_USER).stdout, "the built-in values are used")

    def test_a_settings_file_with_a_mistake_in_it_prints_nothing_of_its_own(self):
        self.config.write_text('DEEPSEEK_SUPPORTED_TIERS="1.5b 7b 8b"\nthis is (not a setting\nif [ ; then\n', encoding="utf-8")
        res = self.ctl("help")
        self.assertEqual((res.returncode, res.stderr), (0, ""))

    def test_without_a_home_folder_the_commands_work_and_use_says_why_it_cannot_save(self):
        self.engine_up()
        gone = ("HOME", "XDG_CONFIG_HOME")
        for args in (("status",), ("list",), ("help",)):
            with self.subTest(command=args[0]):
                res = self.ctl(*args, drop=gone)
                self.assertEqual((res.returncode, res.stderr), (0, ""))
        res = self.ctl("use", "8b", drop=gone)
        self.assertShown(res, "Your choice could not be saved because this account has no home folder. "
                              "Sign in with your own account and try again.")
        self.assertEqual(res.stdout, "")
        self.assertDetail("ai no_home neither HOME nor XDG_CONFIG_HOME is set")
        self.curl("/api/chat", '{"message":{"role":"assistant","content":"Hello."}}')
        res = self.ctl("chat", stdin="/tier 7b\nhi\n/exit\n", drop=gone)
        self.assertEqual((res.returncode, res.stderr), (0, ""))
        self.assertIn("Now using the 7b model.", res.stdout)

    def test_a_choice_file_that_holds_something_else_is_read_as_one_line(self):
        self.engine_up()
        (self.home / ".config/spectranox").mkdir(parents=True)
        (self.home / ".config/spectranox/active-tier").write_text("8b\r\nsecond line\n", encoding="utf-8")
        self.assertIn("Model in use: 8b -> deepseek-r1:8b", self.ctl("status").stdout)


# ----------------------------------------------------------------------------- rv4-12

@runs_the_scripts
class TheEngineThatStartsWhenUsed(EngineStage):
    """The engine of this computer is started by the first connection to its address. A command
    that does not need the engine must not connect; a held-off engine is not "not running yet"."""

    def setUp(self):
        super().setUp()
        # the default address, as in the OS: only then the host computer's engine is looked for
        self.config.write_text('DEEPSEEK_SUPPORTED_TIERS="1.5b 7b 8b"\n', encoding="utf-8")

    def test_help_and_use_do_not_connect_to_the_engine(self):
        self.engine_up()
        for args in ((), ("help",), ("--help",), ("use", "8b"), ("use",), ("use", "zz"), ("nonsense",)):
            with self.subTest(command=" ".join(args)):
                self.ctl(*args)
                self.assertNotIn("curl", self.calls(), "nothing was asked, so nothing was started")

    def test_the_host_computers_engine_is_looked_for_only_by_a_command_that_needs_the_engine(self):
        self.curl("/api/version", '{"version":"0.40.25"}')
        self.curl("127.0.0.1:11434/api/tags", '{"models":[]}')
        self.curl("10.0.2.2:11434/api/tags", TAGS)
        self.curl("/api/ps", '{"models":[]}')
        res = self.ctl("status")
        self.assertEqual((res.returncode, res.stderr), (0, ""))
        self.assertIn("curl GET http://10.0.2.2:11434/api/version", self.calls())
        self.assertIn("  - deepseek-r1:7b (4.36 GB)", res.stdout)
        self.assertQuiet(res.stdout)

    def test_an_engine_that_is_just_starting_is_waited_for_not_taken_for_empty(self):
        self.curl("/api/version", '{"version":"0.40.25"}')
        self.curl("127.0.0.1:11434/api/tags", exit=28, once=True)      # took the connection, no answer in time
        self.curl("127.0.0.1:11434/api/tags", TAGS)
        self.curl("10.0.2.2:11434/api/tags", json.dumps({"models": [{"name": "another:1b", "size": 1}]}))
        self.curl("/api/ps", '{"models":[]}')
        res = self.ctl("status")
        self.assertEqual((res.returncode, res.stderr), (0, ""))
        self.assertNotIn("10.0.2.2", self.calls(), "this computer's own engine is used")
        self.assertNotIn("another", res.stdout)

    def test_a_reply_that_is_no_list_does_not_count_as_models(self):
        self.curl("127.0.0.1:11434/api/tags", '{"models":"SECRETSTRING"}')
        self.curl("10.0.2.2:11434/api/tags", '{"models":"SECRETSTRING"}')
        res = self.ctl("status")
        self.assertShown(res, ENGINE_DOWN)
        self.assertIn(f"curl GET {ENGINE}/api/version", self.calls(), "the text was not counted as models of the host")

    def test_a_locked_down_computer_is_told_that_the_ai_is_switched_off(self):
        root = self.lock_down()
        for args in (("status",), ("list",), ("ask", "hello"), ("chat",), ("pull", "7b"), ("rm", "7b")):
            with self.subTest(command=args[0]):
                res = self.ctl(*args, SPECTRANOX_TEST_ROOT=root)
                self.assertShown(res, ENGINE_LOCKED)
                self.assertNotIn("Wait a minute", res.stderr)
        self.assertDetail("ai engine_locked GET", "the lockdown holds the engine off")
        os.unlink(Path(root) / "etc/spectranox/doomsday.armed")
        self.assertShown(self.ctl("status", SPECTRANOX_TEST_ROOT=root), ENGINE_DOWN)

    def test_a_running_engine_is_not_called_locked(self):
        self.engine_up()
        res = self.ctl("status", SPECTRANOX_TEST_ROOT=self.lock_down())
        self.assertEqual((res.returncode, res.stderr), (0, ""))


@runs_the_scripts
class ArtexStatusIsTrue(EngineStage):
    def setUp(self):
        super().setUp()
        self.run_dir = self.tmp / "run-artex"
        self.run_dir.mkdir()
        (self.run_dir / "runtime.env").write_text(f"ARTEX_LLM_PROVIDER=ollama\nARTEX_LLM_BASE_URL={ENGINE}/v1\n", encoding="utf-8")

    def status(self, **env):
        res = self.run_script(ARTEX, "status", **env)
        self.assertEqual((res.returncode, res.stderr), (0, ""))
        self.assertAllPlain(res.stdout)
        return res.stdout.splitlines()

    def test_something_else_at_artexs_address_is_not_called_artex(self):
        for name, body in (("a web page", WEB_PAGE), ("an empty reply", ""), ("a text", "ok"), ("a list", "[]")):
            with self.subTest(case=name):
                self.rules = []
                self.curl(":8787/api/health", body)
                self.assertEqual(self.status()[0], "ARTEX: not running")
                res = self.run_script(ARTEX, "health")
                self.assertEqual((res.returncode, res.stdout, res.stderr), (1, "ARTEX: not running\n", ""))
        self.rules = []
        self.curl(":8787/api/health", '{"ok":true}')
        self.assertEqual(self.status()[0], "ARTEX: running")

    def test_something_else_at_the_engines_address_is_not_called_the_engine(self):
        for name, body in (("a web page", WEB_PAGE), ("an empty reply", ""), ("a list", "[]")):
            with self.subTest(case=name):
                self.rules = []
                self.curl(":11434/api/tags", body)
                self.assertEqual(self.status()[2], "AI engine: not running")
        self.rules = []
        self.curl(":11434/api/tags", '{"models":[]}')
        self.assertEqual(self.status()[2], "AI engine: running")

    def test_an_engine_that_starts_when_used_is_said_so_and_is_not_started_by_the_question(self):
        self.mark("unit_spectranox-ai-door.socket", "active\n")
        self.curl(":11434/api/tags", '{"models":[]}')
        self.assertEqual(self.status()[2], "AI engine: starts when it is first used")
        self.assertNotIn(":11434", self.calls(), "the status did not knock at the engine's address")
        self.mark("unit_ollama.service", "activating\n")
        self.assertEqual(self.status()[2], "AI engine: starting, not ready yet")
        self.assertNotIn(":11434", self.calls())
        self.mark("unit_ollama.service", "active\n")
        self.assertEqual(self.status()[2], "AI engine: running")
        self.rules = []
        self.curl("no-such-address", "")          # no rule fits any more: nothing answers
        self.assertEqual(self.status()[2], "AI engine: starting, not ready yet", "started, but it does not answer yet")

    def test_a_locked_down_computer(self):
        root = self.lock_down()
        self.mark("unit_spectranox-ai-door.socket", "active\n")
        self.assertEqual(self.status(SPECTRANOX_TEST_ROOT=root)[2], "AI engine: switched off while this computer is locked down")
        self.assertNotIn(":11434", self.calls())
        (self.state / "unit_spectranox-ai-door.socket").unlink()          # a system without the on-demand start
        self.assertEqual(self.status(SPECTRANOX_TEST_ROOT=root)[2], "AI engine: switched off while this computer is locked down")
        self.assertEqual(self.status()[2], "AI engine: not running")

    def test_an_engine_on_another_computer_is_asked_as_before(self):
        (self.run_dir / "runtime.env").write_text("ARTEX_LLM_PROVIDER=ollama\nARTEX_LLM_BASE_URL=http://10.0.2.2:11434/v1\n",
                                                  encoding="utf-8")
        self.mark("unit_spectranox-ai-door.socket", "active\n")
        self.curl("10.0.2.2:11434/api/tags", '{"models":[]}')
        self.assertEqual(self.status()[2], "AI engine: running")


# ----------------------------------------------------------------------------- rv4-7

LATEST = base.LATEST
DISK = "The download could not be saved, so nothing was changed. Free some disk space and try again."
NOT_SECURE = ("A secure connection to the download site could not be made, so nothing was changed. "
              "Check the date and time of this computer and the internet connection, then try again.")


@as_root
class ArtexUpdateSaysTheRealCause(EngineStage):
    def update(self, *args, **env):
        return self.run_script(ARTEX, "update", *args, **env)

    def test_a_full_disk_is_not_blamed_on_the_internet(self):
        self.curl(LATEST, exit=23, stderr="curl: (23) Failure writing output to destination, passed 1369 returned 0")
        res = self.update()
        self.assertShown(res, DISK)
        self.assertNotIn("internet", res.stderr)
        self.rules = []
        self.curl("/releases/download/v1.5.0/", exit=23, stderr="curl: (23) client returned ERROR on write of 16384 bytes")
        res = self.update("v1.5.0")
        self.assertShown(res, DISK)
        self.assertEqual(res.stdout, "Downloading ARTEX v1.5.0...\n")
        self.assertDetail("artex disk_full GET", "curl exit 23", "Failure writing output")
        self.assertNotIn("systemctl stop", self.calls())

    def test_a_connection_that_cannot_be_made_securely_says_what_to_check(self):
        self.curl(LATEST, exit=60, stderr="curl: (60) SSL certificate problem: certificate is not yet valid")
        self.assertShown(self.update(), NOT_SECURE)
        self.rules = []
        self.curl("/releases/download/v1.5.0/", exit=35, stderr="curl: (35) OpenSSL SSL_connect: SSL_ERROR_SYSCALL")
        self.assertShown(self.update("v1.5.0"), NOT_SECURE)
        self.assertDetail("artex not_secure GET", "certificate is not yet valid", "SSL_ERROR_SYSCALL")

    def test_no_internet_and_a_version_that_is_not_there_are_said_as_before(self):
        self.curl(LATEST, exit=6, stderr="curl: (6) Could not resolve host: api.github.com")
        self.assertShown(self.update(), "Could not look for a new ARTEX version. Check the internet connection and try again.")
        self.curl("/releases/download/v9.9.9/", exit=22, stderr="curl: (22) The requested URL returned error: 404")
        self.assertShown(self.update("v9.9.9"), "That ARTEX version is not offered for download, so nothing was changed. "
                                                "Check the version and try again.")

    def path_without(self, *names):
        slim = self.tmp / "slim"
        slim.mkdir()
        for folder in ("/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"):
            if not os.path.isdir(folder):
                continue
            for entry in os.scandir(folder):
                if entry.name not in names and not os.path.lexists(slim / entry.name):
                    os.symlink(entry.path, slim / entry.name)
        return f"{self.bin}:{slim}"

    def test_a_missing_program_is_said_before_anything_is_downloaded(self):
        for missing in ("unzip", "sha256sum"):
            with self.subTest(missing=missing):
                shutil.rmtree(self.tmp / "slim", ignore_errors=True)
                res = self.update("v1.5.0", PATH=self.path_without(missing))
                self.assertShown(res, PART_MISSING)
                self.assertEqual(res.stdout, "")
                self.assertNotIn("curl", self.calls(), "nothing was downloaded")
                self.assertNotIn("unpacked", res.stderr)
        self.assertDetail("artex part_missing the program 'unzip' is not installed", "the program 'sha256sum' is not installed")


# ----------------------------------------------------------------------------- rv4-11

SECRET_LINES = ("Dec 24 10:02:09 spectranox artex[1440]: db password: hunter2 rejected\n"
                "Dec 24 10:02:10 spectranox artex[1440]: starting with PGPASSWORD=xyz-77 ARTEX_JWT_SECRET='two words' api_key: \"k-99\"\n"
                "Dec 24 10:02:11 spectranox artex[1440]: {\"password\": \"quoted-pw\", \"user\": \"artex\"}\n"
                "Dec 24 10:02:12 spectranox artex[1440]: Setup token for the /setup page: 9f2c4b1e77aa\n"
                "Dec 24 10:02:13 spectranox artex[1440]: your setup code = 4411aa then\n"
                "Dec 24 10:02:14 spectranox artex[1440]: PostgreSQL did not become ready on 127.0.0.1:5432\n")
SECRETS = ("hunter2", "xyz-77", "two words", "k-99", "quoted-pw", "9f2c4b1e77aa", "4411aa")


@runs_the_scripts
class SecretsStayOutOfTheDetail(EngineStage):
    """The detail log is root's, and still no place for a password: what follows a name such
    as "password:" or "PGPASSWORD=" is taken out before the detail is handed on."""

    def hidden_by(self, script):
        work = self.tmp / "hide.sh"
        work.write_text("set -euo pipefail\n" + base.shell_function(script.read_text(encoding="utf-8"), "spx_hide_secrets")
                        + 'printf \'%s\' "$LINES" | spx_hide_secrets\n', encoding="utf-8", newline="\n")
        res = self.run_script(work, LINES=SECRET_LINES)
        self.assertEqual((res.returncode, res.stderr), (0, ""))
        return res.stdout

    def test_both_scripts_take_passwords_and_the_setup_code_out(self):
        for script in (ARTEX, BOOTSTRAP):
            with self.subTest(script=script.name):
                out = self.hidden_by(script)
                for secret in SECRETS:
                    self.assertNotIn(secret, out)
                self.assertEqual(out.count("[hidden]"), 7)
                self.assertIn("password: [hidden] rejected", out, "the rest of the line stays")
                self.assertIn('"user": "artex"', out)
                self.assertIn("PostgreSQL did not become ready on 127.0.0.1:5432", out, "what the log is for stays")
        self.assertEqual(self.hidden_by(ARTEX), self.hidden_by(BOOTSTRAP), "one rule in both")

    @as_root
    def test_a_start_that_fails_hands_no_password_to_the_log(self):
        self.mark("journal", SECRET_LINES)
        self.mark("systemctl_fail", "Job for artex.service failed because the control process exited with error code.\n")
        res = self.run_script(ARTEX, "start")
        self.assertShown(res, base.NOT_STARTED)
        text = self.detail_text()
        self.assertIn("artex not_started systemctl start artex.service", text)
        self.assertIn("did not become ready", text)
        for secret in SECRETS:
            self.assertNotIn(secret, text)

    @as_root
    def test_the_bootstrap_hands_no_password_to_the_log(self):
        work = self.tmp / "work"
        work.mkdir()
        os.symlink(GUARD, work / "spectranox_guard.py")
        script = work / "run.sh"
        text = BOOTSTRAP.read_text(encoding="utf-8")
        script.write_text("set -euo pipefail\n" + "".join(base.shell_function(text, n) for n in ("spx_hide_secrets", "note_detail"))
                          + 'note_detail database_setup "$LINES"\n', encoding="utf-8", newline="\n")
        res = self.run_script(script, LINES=SECRET_LINES)
        self.assertEqual((res.returncode, res.stdout, res.stderr), (0, "", ""))
        logged = self.detail_text()
        self.assertIn("artex database_setup", logged)
        for secret in SECRETS:
            self.assertNotIn(secret, logged)


# ----------------------------------------------------------------------------- rv4-9

STUB_SU = r'''#!{bash}
echo "su $*" >> "$STUB_STATE/calls"
cat > "$STUB_STATE/su_stdin.$$"
case "$*" in *pg_database*) echo 1 ;; esac
exit 0
'''
STUB_PYTHON = r'''#!{bash}
printf 'python3' >> "$STUB_STATE/python_args"
printf ' [%s]' "$@" >> "$STUB_STATE/python_args"
printf ' env:%s\n' "$(env | grep -c DB_PASSWORD)" >> "$STUB_STATE/python_args"
exec {python} "$@"
'''


@as_root
class TheDatabasePasswordIsNoArgument(EngineStage):
    """Every user can list the arguments of running programs: the new database password of
    ARTEX was one of them while its settings file was written."""

    def test_the_new_password_reaches_the_settings_file_but_no_argument_list(self):
        real_python = shutil.which("python3")
        self.tool("su", STUB_SU.format(bash=BASH))
        text = BOOTSTRAP.read_text(encoding="utf-8")
        work = self.tmp / "work"
        work.mkdir()
        config = work / "config.json"
        script = work / "run.sh"
        script.write_text(
            "set -euo pipefail\n"
            + "".join(base.shell_function(text, n) for n in ("log", "spx_hide_secrets", "note_detail", "fail", "run_step"))
            # (this function holds a "}" at the start of a line inside its Python part)
            + re.search(r"^ensure_database_and_config\(\) \{\n.*?^\}\n(?=\n# Prints the AI engine origin)", text,
                        re.S | re.M).group(0)
            + f'ARTEX_CONFIG="{config}"\nARTEX_SKILL_DIR="{work}/skills"\nensure_database_and_config\n',
            encoding="utf-8", newline="\n")
        self.tool("python3", STUB_PYTHON.format(bash=BASH, python=real_python))
        res = self.run_script(script)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stderr.splitlines(), ["[artex-bootstrap] Setting up the database for ARTEX...",
                                                   "[artex-bootstrap] ARTEX's settings were saved."])
        saved = json.loads(config.read_text(encoding="utf-8"))
        password = saved["database"]["password"]
        self.assertRegex(password, r"^[0-9a-f]{48}$")
        self.assertEqual((saved["database"]["user"], saved["database"]["dbname"], saved["skill_dir"]),
                         ("artex", "artex", f"{work}/skills"), "the file is as it was")
        self.assertEqual(config.stat().st_mode & 0o777, 0o600)
        args = (self.state / "python_args").read_text(encoding="utf-8")
        self.assertIn(f"[{config}] [artex] [artex] [{work}/skills] env:1", args, "the call that writes the file")
        self.assertNotIn(password, args, "not an argument of the program that writes the file")
        self.assertNotIn(password, self.calls(), "not an argument of any other program")
        sql = "".join(p.read_text(encoding="utf-8") for p in self.state.glob("su_stdin.*"))
        self.assertIn(f"PASSWORD '{password}'", sql, "the database gets it on standard input, as before")

    def test_the_installed_script_does_not_name_the_base_system(self):
        self.assertNotRegex(BOOTSTRAP.read_text(encoding="utf-8"), r"(?i)kali|offsec|backtrack")


# ----------------------------------------------------------------------------- rv4-6 (c)

@as_another_user
class TheStartUpImageHookSaysNothingOfItsTools(EngineStage):
    """Inside a kernel update: sed's and grep's own words (a rule that cannot be rewritten or
    read) were printed, although the hook "prints nothing"."""

    def setUp(self):
        super().setUp()
        self.tmp.chmod(0o755)
        self.root = self.tmp / "root"
        (self.root / "etc/initramfs-tools").mkdir(parents=True)
        (self.root / "etc/initramfs-tools/initramfs.conf").write_text("MODULES=most\n", encoding="utf-8")
        res = subprocess.run([BASH, str(base.IMAGE_RULES), str(self.root)], capture_output=True, text=True, timeout=120)
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.hook = self.root / "etc/initramfs-tools/hooks/spectranox-live-disks"
        self.guard_dir = self.tmp / "machine/usr/local/lib/spectranox"
        self.guard_dir.mkdir(parents=True)
        (self.guard_dir / "spectranox_guard.py").write_text(base.RECORDER, encoding="utf-8")
        self.guard_dir.chmod(0o777)
        self.dest = self.tmp / "packaged"
        self.rule = self.dest / "usr/lib/udev/rules.d/69-lvm.rules"
        self.rule.parent.mkdir(parents=True)
        self.rule.write_text(base.LVM_RULE, encoding="utf-8")

    def run_hook(self):
        return subprocess.run([*OTHER_USER, "sh", str(self.hook)], capture_output=True, text=True, timeout=60,
                              env=dict(os.environ, DESTDIR=str(self.dest), SPECTRANOX_TEST_ROOT=str(self.tmp / "machine")))

    def handed_in(self):
        try:
            return [json.loads(line) for line in (self.guard_dir / "handed-in.jsonl").read_text(encoding="utf-8").splitlines()]
        except OSError:
            return []

    def test_a_rule_that_cannot_be_rewritten_is_a_note_for_root_not_a_printed_line(self):
        res = self.run_hook()          # a user without rights: the folder of the rule cannot be written
        self.assertEqual((res.returncode, res.stdout, res.stderr), (0, "", ""))
        self.assertEqual(self.rule.read_text(encoding="utf-8"), base.LVM_RULE, "nothing was changed")
        (note,) = self.handed_in()
        self.assertEqual(note["args"], ["detail-log", "start-up-image", "lvm_rule_not_written"])
        self.assertIn("could not be rewritten", note["detail"])
        self.assertIn("sed:", note["detail"], "what sed said is kept for root")
        self.assertIn("A system installed on a disk is not affected.", note["detail"])

    def test_a_rule_that_cannot_be_read_prints_nothing(self):
        self.rule.chmod(0o000)
        res = self.run_hook()
        self.assertEqual((res.returncode, res.stdout, res.stderr), (0, "", ""))
        self.assertEqual([n["args"][2] for n in self.handed_in()], ["lvm_rule_layout"])


# ----------------------------------------------------------------------------- rv4-3: the installed settings file

@runs_the_scripts
class TheInstalledSettingsFile(EngineStage):
    """The build computer's settings file is copied into the OS, where every user can read it.
    Hook 0300 (the last hook that reads it) takes out what only the build needs."""

    def cleaned(self, text):
        hook = (HOOKS / "0300-install-ollama-deepseek.hook.chroot").read_text(encoding="utf-8")
        block = re.search(r"^if \[ -f /etc/spectranox/os-config\.env \]; then\n  sed -i .*?^fi\n", hook, re.S | re.M)
        self.assertIsNotNone(block, "the step of hook 0300 that cleans the file")
        path = self.tmp / "installed.env"
        path.write_text(text, encoding="utf-8")
        script = self.tmp / "clean.sh"
        script.write_text("set -eu\n" + block.group(0).replace("/etc/spectranox/os-config.env", str(path)), encoding="utf-8",
                          newline="\n")
        res = subprocess.run(["sh", str(script)], capture_output=True, text=True, timeout=60)
        self.assertEqual((res.returncode, res.stdout, res.stderr), (0, "", ""))
        return path, path.read_text(encoding="utf-8")

    def test_the_build_computers_folders_and_the_first_password_are_taken_out(self):
        source = (base.OS_DIR / "os-config.env")
        text = source.read_text(encoding="utf-8").replace("\r\n", "\n") if source.is_file() else (
            'OS_NAME="Spectranox Security OS"\nOS_USER="spectranox"\nOS_PASSWORD="first-pw"\n'
            '# --- Host Storage Paths (Kept on C: to avoid filling D:) ---\nBUILD_ROOT="C:/SpectranoxOS-Build"\n'
            'OLLAMA_MODELS_DIR="C:/SpectranoxOS-Models"\nOLLAMA_HOST_URL="http://ollama:11434"\nDEEPSEEK_DEFAULT_TIER="7b"\n'
            'DEEPSEEK_SUPPORTED_TIERS="1.5b 7b 8b"\n')
        for needed in ("OS_PASSWORD=", "BUILD_ROOT=", "OLLAMA_MODELS_DIR=", "OLLAMA_HOST_URL="):
            self.assertIn(needed, text, "the build's file has it")
        path, out = self.cleaned(text)
        for gone in ("OS_PASSWORD", "BUILD_ROOT", "OLLAMA_MODELS_DIR", "C:/", "Host Storage Paths", "ollama:11434"):
            self.assertNotIn(gone, out)
        self.assertIn('OLLAMA_HOST_URL="http://127.0.0.1:11434"\n', out)
        kept = [line for line in text.splitlines()
                if not re.match(r"\s*(OS_PASSWORD|BUILD_ROOT|OLLAMA_MODELS_DIR|OLLAMA_HOST_URL)=|# --- Host Storage Paths", line)]
        self.assertEqual([line for line in out.splitlines() if not line.startswith("OLLAMA_HOST_URL=")], kept,
                         "every other line is as it was")
        # the commands of the OS still read it
        self.curl("/api/version", '{"version":"0.40.25"}')
        self.curl("/api/tags", TAGS)
        self.curl("/api/ps", '{"models":[]}')
        res = self.ctl("status", OS_CONFIG_FILE=str(path))
        self.assertEqual((res.returncode, res.stderr), (0, ""))

    def test_another_address_in_the_file_becomes_this_computers_too(self):
        _path, out = self.cleaned('OLLAMA_HOST_URL="http://spectranox-ollama:11434"\nOS_PASSWORD=x\n')
        self.assertEqual(out, 'OLLAMA_HOST_URL="http://127.0.0.1:11434"\n')


# ----------------------------------------------------------------------------- rv4-10

# What a tool, the shell, the system or a service says in its own words. None of it may pass
# as a plain line (the reviewer's list, and more of the same kinds).
LEAKS = (
    'jq: error (at <unknown>): Cannot iterate over string ("SECRETSTRING")',
    "jq: error (at <stdin>:0): null (null) and number (1073741824) cannot be divided",
    "jq: error: syntax error, unexpected INVALID_CHARACTER (Unix shell quoting issues?) at <top-level>, line 1:",
    "bash: line 51: HOME: unbound variable",
    "/usr/local/bin/deepseek-ctl: line 612: /usr/bin/jq: Argument list too long",
    "bash: jq: command not found",
    "sh: 1: unzip: not found",
    "Argument list too long",
    "deepseek-ctl: line 22: syntax error near unexpected token `('",
    "sed: can't read cfg.env: Permission denied",
    "sed: couldn't open temporary file sedyV8al1: Permission denied",
    "grep: 69-lvm.rules: No such file or directory",
    "cat: active-tier: Is a directory",
    "mkdir: cannot create directory 'extract': No space left on device",
    "install: cannot stat 'artex': No such file or directory",
    'psql: error: connection to server failed: FATAL:  password authentication failed for user "artex"',
    "FATAL:  database \"artex\" does not exist",
    "PANIC: could not write to file",
    "ERROR: relation mcp_servers does not exist",
    "curl: (60) SSL certificate problem: self-signed certificate",
    "curl: (52) Empty reply from server",
    "curl: (6) Could not resolve host: ollama",
    "curl: (7) Failed to connect to the server",
    "curl: (23) Failure writing output to destination",
    "curl: (28) Operation timed out after 2001 milliseconds",
    "Could not resolve host",
    "Empty reply from server",
    "The requested URL returned error: 403",
    "returned error: 403",
    "Segmentation fault (core dumped)",
    "Segmentation fault",
    "Killed",
    "Bus error",
    "llama runner process has terminated: signal: killed",
    "the engine listens on port 11434",
    "on port 11434",
    "ollama",
    "Ollama is not running",
    "The postgres server is down",
    "PostgreSQL did not become ready",
    "exit 143",
    "exited with 1",
    "curl exit 7",
    "systemd[1]: Started ollama.service",
    "systemd[1]: Started",
    "Job for artex.service failed because the control process exited with error code.",
    'See "systemctl status artex.service" and "journalctl -xeu artex.service" for details.',
    "Cannot allocate memory",
    "Out of memory: Killed process 1440",
    "Disk quota exceeded",
    "Text file busy",
    "Exec format error",
    "Invalid argument",
    "Bad file descriptor",
    "Resource temporarily unavailable",
    "Too many levels of symbolic links",
    "The key is 9F2C-4B1E",
    "dpkg: error: dpkg frontend lock was locked by another process",
    "python3: can't open file 'guard': [Errno 2] No such file or directory",
    "unzip:  cannot find or open artex.zip",
    "sha256sum: WARNING: 1 computed checksum did NOT match",
    "warning: here-document at line 3 delimited by end-of-file",
    "ambiguous redirect",
    "terminated by signal 9",
    "received SIGTERM",
)


class TheCheckerKnowsAToolsOwnWords(unittest.TestCase):
    def test_none_of_these_lines_passes_as_plain(self):
        self.assertGreaterEqual(len(LEAKS), 59)
        passed = [line for line in LEAKS if not base.all_problems_in(line)]
        self.assertEqual(passed, [], "lines of a tool that the checks let through")

    def test_the_shell_rules_alone_catch_what_the_shared_checker_misses(self):
        missed_before = ('bash: jq: command not found', 'Argument list too long', 'curl: (52) Empty reply from server',
                         'Could not resolve host', 'returned error: 403', 'Segmentation fault (core dumped)', 'on port 11434',
                         'ollama', 'exit 143', 'systemd[1]: Started', 'Cannot allocate memory', 'Disk quota exceeded',
                         'The key is 9F2C-4B1E', 'bash: line 51: HOME: unbound variable',
                         'llama runner process has terminated: signal: killed',
                         'jq: error (at <unknown>): Cannot iterate over string ("SECRETSTRING")',
                         'psql: error: connection to server failed: FATAL:  password authentication failed for user "artex"',
                         'curl: (60) SSL certificate problem: self-signed certificate')
        for line in missed_before:
            with self.subTest(line=line):
                self.assertNotEqual(base.shell_noise_in(line), [])

    def test_the_sentences_of_the_commands_pass(self):
        """The rules do not cry wolf: every fixed sentence the scripts print is plain to them."""
        sentences = []
        for script in (DEEPSEEK, ARTEX, BOOTSTRAP):
            text = script.read_text(encoding="utf-8")
            sentences += re.findall(r'^MSG_\w+="([^"$]+)"$', text, re.M)
            sentences += re.findall(r'spx_fail [a-z_]+ "([^"$]+)"', text)
            sentences += re.findall(r'^\s+(?:fail|run_step) \w+ "([^"$]+)"', text, re.M)
        self.assertGreater(len(sentences), 25)
        for sentence in sentences:
            with self.subTest(sentence=sentence):
                self.assertEqual(base.all_problems_in(sentence, allow=("sudo artex-ctl start", "sudo artex-ctl restart")), [])
                assert_plain(sentence, allow=("sudo artex-ctl start", "sudo artex-ctl restart"), sentence=True)

    def test_what_the_user_typed_may_be_shown_back(self):
        self.assertEqual(base.shell_noise_in("There is no model size 'curl'. Choose 1.5b, 7b or 8b.", allow=("curl",)), [])
        self.assertNotEqual(base.shell_noise_in("There is no model size 'curl'. Choose 1.5b, 7b or 8b."), [])


if __name__ == "__main__":
    unittest.main()
