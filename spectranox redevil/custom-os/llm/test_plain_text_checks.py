#!/usr/bin/env python3
"""The shared checker for texts a user can see (plain_text_checks.py) must find what the five
reviewers of 2026-12-24 got past it, and must leave everyday sentences alone.

Each list below is what one review ran through problems_in() and saw pass as "plain". A leak
of one of these shapes would have passed every test that is built on the checker.
"""

import os
import re
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import plain_text_checks as checks                                   # noqa: E402
from plain_text_checks import (assert_answer_plain, assert_plain, exception_text_uses,  # noqa: E402
                               problems_in)

# kind of problem -> texts that must be found with that kind
LEAKS = {
    "exception wording": (
        "list index out of range", "division by zero", "'size'", "string indices must be integers",
        "maximum recursion depth exceeded", "expected str, bytes or os.PathLike object, not int",
        "name 'x' is not defined", "permission denied", "no such file", "connection reset by peer",
        "command not found", "nft: command not found", "Segmentation fault", "Segmentation fault (core dumped)",
        "cannot open display", "Could not save: disk quota exceeded", "Disk quota exceeded", "Stale file handle",
        "Exec format error", "Text file busy", "No such device", "Cannot allocate memory",
        "Too many levels of symbolic links", "Bad file descriptor", "Address already in use",
        "Argument list too long", "Could not resolve host", "curl: (6) Could not resolve host",
        "curl: (52) Empty reply from server", "curl: (60) SSL certificate problem: self-signed certificate",
        "certificate has expired", "bash: line 51: HOME: unbound variable", "bash: jq: command not found",
        'jq: error (at <unknown>): Cannot iterate over string ("SECRETSTRING")',
        'psql: error: connection to server failed: FATAL:  password authentication failed for user "artex"',
        "systemd[1]: Started", "Killed by signal 9", "killed by signal 9", "process 4242 ended", "exit 3",
        "exit 143", "returncode 127", "nmcli returned 10", "llama runner process has terminated: signal: killed",
        "ENOENT: no such file", "EACCES", "Failed to fetch", "Cannot read properties of undefined (reading 'config')",
        "Message: no such element: Unable to locate element", "file is not a database", "database is locked",
        "Is a directory", "File exists", "Not a directory",
    ),
    "server reply": (
        "The server answered 503.", "the server answered 404", "It failed with code 404", "code 403",
        "got a 502 from the gateway", "returned error: 403", "The engine is at port 11434", "on port 11434",
        "port 8443", "server said: Missing or insufficient permissions.", "HTTP Error 404", "status 500",
    ),
    "program name": (
        "Ollama is not running", "ollama", "systemctl failed", "systemctl start failed", "nvidia-smi was not found",
        "the amdgpu driver", "apt-get failed", "python3 crashed", "systemd unit failed", "nmcli returned 10",
        "iptables -A OUTPUT -j DROP", "systemctl restart tor@default", "curl: (6) Could not resolve host",
    ),
    "base name": (
        "This Kali system is old", "Kali GNU/Linux Rolling", "Kali Linux", "version 7.2.15+kali-amd64",
        "OffSec repository is missing", "OffSec tools are missing", "OffSec", "BackTrack", "a Debian package",
    ),
    "technical word": (
        "Unit not found", "JSON decode failed at char 0", "invalid JSON", "JSON could not be parsed",
        "TLS handshake failed", "SSL handshake failed", "DNS lookup failed", "the API returned an error",
        "kernel panic", "Signature Verification Failure", "an unhandled exception", "an exception occurred",
    ),
    "internal path": ("/workspace", "C:/Users/x", "C:\\Users\\x", "$HOME/.cache", "/etc/spectranox/guard.json"),
    "internal name": ("spectranox-control is not running", "revocation mode: warn", "$HOME/.cache", "${OLLAMA_HOST}",
                      "update_url", "SPECTRANOX_DEBUG"),
    "key-like text": ("4EF5-C0D7-0C11", "The key is 9F2C-4B1E",
                      "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcDEF123", "AKIAIOSFODNN7EXAMPLE",
                      "ghp_abcdefghijklmnopqrstuvwxyz0123456789"),
    "unreadable character": ("bad \ufffd text", "a \u202e hidden turn"),
    # the old refusals of the command step, and what a reviewer saw pass (fix3: "Remote
    # pipe-to-shell RCE blocked" came back empty)
    "security shorthand": (
        "Remote pipe-to-shell RCE blocked", "Cloud instance metadata SSRF endpoint blocked",
        "Dangerous system command hard-blocked: Cloud instance metadata SSRF endpoint blocked",
        "Possible LFI in the address", "RFI is not allowed here", "Fork bomb blocked", "fork-bomb pattern",
        "Access to sudoers blocked", "Modifying sudoers is prohibited", "The binary was not found",
        "Sensitive system binaries are protected", "Too long (max 64 chars)", "Limit: 4000 chars",
        "Name too long (1 char)",
        # fix5: the same words in small or mixed letters and in their close forms passed
        "rce blocked", "Ssrf blocked", "ssrf attempt blocked", "RCEs are blocked", "lfi attempt", "Rfi attempt",
        "Too many chars", "64-char limit", "It would pipe to a shell", "Piped to the shell", "SUDOERS", "FORK BOMB",
        "No installed app or CLI binary matching 'x' found.", "The nmap binary is unavailable",
    ),
}

# everyday sentences of the OS: nothing may be found in them
PLAIN = (
    "The one exception is remote control.", "With the exception of the first one, all were saved.",
    "The code was sent to a***@example.com.", "Check the API key and try again.",
    "If the file exists already, choose another name.", "This is a directory of tools.",
    "Ports 1000-2000 were scanned.", "A key has 25 letters and numbers.", "Wait about 30 seconds and try again.",
    "To install an update now, run 'sudo spectranox-update apply --force' in a terminal.",
    "The update service is not ready right now. Nothing is wrong with your computer. Try again later.",
    "There is not enough free disk space for this model: 4.2 GB is needed and 1.0 GB is free.",
    "Open Settings > License to see why.", "That value is too long (64 characters at most).",
    "Spectranox OS was updated.", "Could not check for updates. Check the internet connection and try again.",
    "That is taking longer than expected. It may still finish: wait a moment and look again before you try again.",
    "The server refused this request; check the API key and that this key may use the chosen model.",
    "Too many downloads were started in one minute. Wait a minute and try again.",
    "The answer from Spectranox could not be saved because the disk is full. Free some disk space and try again.",
    "License: not activated, Free Edition, models up to 4B", "Unread notices: 3",
    "The download of the 4B model started. It was signed in 2026.",
    # beside the rule for the shorthand of security people: what a person asks for by its name, the
    # whole-word sentences the command step says now, and everyday words that only look alike
    "Test the page for XSS.", "The scan looks for XSS, CSRF and SQL injection.", "Run sqlmap to look for SQLi.",
    "The scan was blocked by your license. XSS scans need the Pro edition.",
    # fix5: XSS, CSRF and SQLi are words the users of this OS know from their work, also beside a
    # word like blocked, detected or attack; and "binary" before file or data is no program
    "The scan detected XSS on 3 pages.", "No XSS was detected.", "Test the page for an XSS attack.",
    "Try the SQLi attack again?", "The first attempt found no CSRF.", "Look for XSS in the code block.",
    "XSS, CSRF and SQLi checks were stopped because the site did not answer.", "XSS blocked", "CSRF attempt",
    "Binary file (text preview skipped).", "Open the binary file in a hex viewer.", "A binary search is fast.",
    "Each character counts.", "Charge the battery. The search is finished.",
    "That command is not run. It asks for the secret settings address of a cloud server.",
    "That command is not run. It would download a program and run it at once, before anybody could look at it.",
    "That command is not run. It would start copies of itself without end, until this computer stops answering.",
    "That command is not run. It touches the password and administrator files of the system.",
    "That value is too long (64 characters at most).", "Use a fork to eat. The bomb squad was called.",
    "The force was strong. A charcoal drawing.", "Pipe the list to a file, then open a shell.",
)


class Rules(unittest.TestCase):

    def test_every_leak_the_reviewers_got_past_the_checker_is_found_now(self):
        for kind, texts in LEAKS.items():
            self.assertIn(kind, checks.KINDS)
            for text in texts:
                with self.subTest(kind=kind, text=text):
                    found = problems_in(text)
                    self.assertTrue([f for f in found if f.startswith(kind + ": ")], (text, found))
                    with self.assertRaises(AssertionError):
                        assert_plain(text)

    def test_everyday_sentences_are_left_alone(self):
        for text in PLAIN:
            with self.subTest(text=text):
                self.assertEqual(problems_in(text), [])

    def test_a_kind_can_be_left_out_and_the_users_own_input_allowed(self):
        self.assertEqual(problems_in("Ollama is not running", skip=("program name",)), [])
        self.assertEqual(problems_in("The scan of port 8443 on 10.0.0.7 is done.", allow=("port 8443", "10.0.0.7")), [])
        with self.assertRaises(ValueError):
            problems_in("x", skip=("no such kind",))

    def test_a_starred_out_address_is_shown_on_purpose_but_a_whole_one_is_not(self):
        self.assertEqual(problems_in("We sent it to m***@mail.example.com."), [])
        self.assertTrue(problems_in("We sent it to manoj@mail.example.com."))
        self.assertTrue(problems_in("See updates.spectranox.example for more."))


class Answers(unittest.TestCase):

    GOOD = {"ok": False, "code": "server_problem", "reason": "The update service is not ready right now."}

    def test_a_leak_beside_the_sentence_fails(self):
        assert_answer_plain(self.GOOD)
        for more in ({"error": "KeyError: 'x' at /etc/x"}, {"detail": "Traceback"},
                     {"problems": ["Fine.", "HTTP 500 from https://a.example.com"]},
                     {"job": {"note": {"deep": ["ok", "[Errno 28] No space left on device"]}}},
                     {"hint": "ask 10.0.0.7:8443"}, {"codes": ["server_problem", "Not A Code"]},
                     {"channel_code": "HTTP 404"}):
            with self.subTest(more=more), self.assertRaises(AssertionError):
                assert_answer_plain(dict(self.GOOD, **more))

    def test_codes_numbers_and_plain_texts_in_other_fields_pass(self):
        assert_answer_plain(dict(self.GOOD, checked=True, need_mb=12, codes=["server_problem", "offline"],
                                 channel_code="setup_problem", problems=["Model downloads are paused."],
                                 model={"title": "Spectranox 4B", "tier": "4b", "size": 5}))

    def test_a_field_for_programs_is_left_out_only_when_it_is_named(self):
        leaky = dict(self.GOOD, path="/home/me/report.pdf")
        with self.assertRaises(AssertionError):
            assert_answer_plain(leaky)
        assert_answer_plain(leaky, data=("path",))
        # the two fields the project's own convention keeps for programs
        self.assertEqual(checks.DATA_FIELDS, ("arg", "meta"))
        assert_answer_plain(dict(self.GOOD, arg="license_key", meta={"urls": ["https://dl.example.com/x"]}))

    def test_the_sentence_and_the_code_are_still_checked(self):
        for bad in ({"code": "Bad Code", "reason": "Fine."}, {"code": "x", "reason": "no capital."},
                    {"code": "x"}, {"code": "x", "reason": "It failed: [Errno 2] No such file or directory."}, "text"):
            with self.subTest(bad=bad), self.assertRaises(AssertionError):
                assert_answer_plain(bad)


class SecurityShorthand(unittest.TestCase):
    """Point: problems_in("Remote pipe-to-shell RCE blocked") was empty."""

    def kind(self, text, **more):
        return [f for f in problems_in(text, **more) if f.startswith("security shorthand: ")]

    def test_the_sentence_that_passed_is_found_with_each_of_its_two_words(self):
        self.assertEqual(self.kind("Remote pipe-to-shell RCE blocked"),
                         ["security shorthand: 'pipe-to-shell'", "security shorthand: 'RCE'"])

    def test_each_word_of_the_rule_is_found_on_its_own(self):
        for text, piece in (("RCE", "RCE"), ("an SSRF request", "SSRF"), ("LFI", "LFI"), ("RFI", "RFI"),
                            ("sudoers", "sudoers"), ("Sudoers", "Sudoers"), ("binary", "binary"),
                            ("two binaries", "binaries"), ("fork bomb", "fork bomb"), ("Fork bombs", "Fork bombs"),
                            ("forkbomb", "forkbomb"), ("pipe to shell", "pipe to shell"),
                            ("(max 64 chars)", "64 chars"), ("(in chars)", "chars"), ("(1 char)", "1 char")):
            with self.subTest(text=text):
                self.assertEqual(self.kind(text), [f"security shorthand: {piece!r}"])

    def test_the_four_short_words_are_found_in_any_letter_case_and_with_an_s(self):
        """Checker finding (fix4): 'rce blocked', 'Ssrf blocked' and 'RCEs' came back empty."""
        for word in ("RCE", "SSRF", "LFI", "RFI"):
            for form in (word, word.lower(), word.capitalize(), word + "s", word.lower() + "s"):
                with self.subTest(form=form):
                    self.assertEqual(self.kind(f"{form} blocked"), [f"security shorthand: {form!r}"])
                    self.assertEqual(self.kind(f"Possible {form}."), [f"security shorthand: {form!r}"])

    def test_the_close_forms_are_found(self):
        """Checker finding (fix4): 'Too many chars', '64-char limit' and 'pipe to a shell' came back empty."""
        for text, piece in (("Too many chars", "chars"), ("Too many Chars", "Chars"), ("TOO MANY CHARS", "CHARS"),
                            ("64-char limit", "64-char"), ("a 64 char limit", "64 char"), ("64chars", "64chars"),
                            ("pipe to a shell", "pipe to a shell"), ("Pipe-To-Shell", "Pipe-To-Shell"),
                            ("pipe-to-a-shell", "pipe-to-a-shell"), ("piped to the shell", "piped to the shell"),
                            ("pipes to shell", "pipes to shell"), ("piping to a shell", "piping to a shell"),
                            ("SUDOERS", "SUDOERS"), ("FORK-BOMB", "FORK-BOMB"), ("BINARY", "BINARY"),
                            ("Binaries", "Binaries")):
            with self.subTest(text=text):
                self.assertEqual(self.kind(text), [f"security shorthand: {piece!r}"])

    def test_binary_counts_as_the_noun_for_a_program_only(self):
        for text in ("The binary was not found", "whois binary not installed; try again", "nmap binary unavailable",
                     "GUI binary 'x' is not installed on this machine.", "(binary=x)", "the binary, then",
                     "Sensitive system binaries are protected", "A binary. Files are next.", "binary filesystem"):
            with self.subTest(text=text):
                self.assertTrue(self.kind(text), text)
        for text in ("Binary file (text preview skipped).", "Open the binary file in a hex viewer.", "binary files",
                     "A binary search is fast.", "binary data", "Binary-file viewer", "in binary format",
                     "a binary number", "binary digits", "binary code", "binary mode", "binary content"):
            with self.subTest(text=text):
                self.assertEqual(self.kind(text), [])

    def test_xss_csrf_and_sqli_are_never_found(self):
        """Checker finding (fix4): 'The scan detected XSS on 3 pages.' was called a fault. The people
        who use this OS know the three words from their work, so no sentence is a fault for them."""
        for word in ("XSS", "CSRF", "SQLi"):
            for text in ("{w}", "Test the page for {w}.", "{w} blocked", "Request denied: {w}", "{w} attempt",
                         "The scan detected {w} on 3 pages.", "No {w} was detected.", "Blocked: possible {w}",
                         "Test the page for an {w} attack.", "The request was refused: {w}", "{w} payload stopped"):
                for form in (word, word.lower(), word.upper()):
                    with self.subTest(text=text, form=form):
                        self.assertEqual(self.kind(text.format(w=form)), [])
        for text in ("The scan detected XSS on 3 pages.", "No XSS was detected.", "Try the SQLi attack again?",
                     "XSS, CSRF and SQLi checks were stopped because the site did not answer."):
            with self.subTest(text=text):
                self.assertEqual(problems_in(text), [])
                assert_plain(text, sentence=True)

    def test_the_words_are_not_found_inside_other_words(self):
        for text in ("FORCE", "SOURCE", "force", "source", "the rcel of it", "PROFILE", "profile", "RFID tags",
                     "elfin", "charset", "characters)", "64 characters", "a combinatorial problem", "binaryish",
                     "charge", "a char", "pipe the list to a file, then open a shell", "shell pipes",
                     "Use a fork. The bomb squad came.", "sudo"):
            with self.subTest(text=text):
                self.assertEqual(self.kind(text), [])

    def test_the_kind_can_be_left_out_and_a_users_own_word_allowed(self):
        self.assertIn("security shorthand", checks.KINDS)
        self.assertEqual(problems_in("Remote pipe-to-shell RCE blocked", skip=("security shorthand",)), [])
        self.assertEqual(problems_in("Nothing was found for 'RCE'.", allow=("RCE",)), [])
        with self.assertRaises(AssertionError):
            assert_plain("Remote pipe-to-shell RCE blocked")
        with self.assertRaises(AssertionError):
            assert_answer_plain({"code": "blocked", "reason": "That command is not run.", "why": "SSRF"})


# lines of a tool, of the shell and of the system, with the shell kind that must find each
SHELL_LEAKS = (
    ("jq: error (at <unknown>): Cannot iterate over string", "a tool's own error line"),
    ("curl: (60) SSL certificate problem: self-signed certificate", "a tool's own error line"),
    ("bash: line 51: HOME: unbound variable", "a tool's own error line"),
    ("systemd[1]: Started", "a tool's own error line"),
    ("FATAL:  the database system is starting up", "a tool's own error line"),
    ("bash: jq: command not found", "the shell's own words"),
    ("cat: x: No such file or directory", "the shell's own words"),
    ("warning: here-document at line 3 delimited by end-of-file", "the shell's own words"),
    ("ambiguous redirect", "the shell's own words"),
    ("Segmentation fault (core dumped)", "the system's own words"),
    ("The download was killed.", "the system's own words"),
    ("terminated by signal 9", "the system's own words"),
    ("received SIGTERM", "the system's own words"),
    ("It ended with code 3.", "the system's own words"),
    ("exited with 143", "the system's own words"),
    ("Could not resolve host", "a network tool's own words"),
    ("Failed to connect", "a network tool's own words"),
    ("on port 11434", "a network tool's own words"),
    ("Cannot index string", "a network tool's own words"),
    ("ollama", "the name of an inner program"),
    ("sed could not change it", "the name of an inner program"),
    ("sha256sum: WARNING: 1 computed checksum did NOT match", "the name of an inner program"),
    ("The key is 9F2C-4B1E", "short key-like text"),
)

# sentences the OS's shell commands print: nothing may be found in them, by either set of rules
SHELL_PLAIN = (
    "The AI engine is not running yet. Wait a minute and try again. If it still does not start, restart the computer.",
    "The 14b size is not available on this system. Choose 1.5b, 7b or 8b.",
    "Downloading the 7b model: 42% (1980 of 4683 MB)",
    "The model could not be downloaded. Check the internet connection and try again.",
    "There is not enough free disk space. Free some space and try again.",
    "Run this command with sudo.",
    "The file was signed in 2026 and is open.",
)


class ShellRules(unittest.TestCase):
    """The six rules for what a shell command prints, as a named set of the shared checker."""

    def test_the_six_kinds_have_their_own_names(self):
        self.assertEqual(checks.SHELL_KINDS, (
            "a tool's own error line", "the shell's own words", "the system's own words",
            "a network tool's own words", "the name of an inner program", "short key-like text"))
        self.assertEqual([name for name, _ in checks.SHELL_RULES], list(checks.SHELL_KINDS))
        self.assertEqual(set(checks.SHELL_KINDS) & set(checks.KINDS), set(), "one name, one rule")

    def test_every_line_of_a_tool_is_found_with_its_kind(self):
        for line, kind in SHELL_LEAKS:
            with self.subTest(line=line):
                found = checks.shell_problems_in(line)
                self.assertTrue([f for f in found if f.startswith(kind + ": ")], (kind, found))
                self.assertTrue([f for f in checks.problems_in_shell_output(line) if f.startswith(kind + ": ")])
                self.assertEqual([f for f in checks.shell_problems_in(line, skip=(kind,)) if f.startswith(kind + ": ")], [])

    def test_the_sentences_of_the_commands_are_left_alone(self):
        for text in SHELL_PLAIN:
            with self.subTest(text=text):
                self.assertEqual(checks.problems_in_shell_output(text), [])

    def test_the_shell_rules_are_stricter_than_the_rules_for_every_sentence(self):
        """Why they are their own set: these everyday sentences are plain, but not as a line of a command."""
        for text in ("The download was killed.", "It ended with code 3.", "The signal is weak here."):
            with self.subTest(text=text):
                self.assertEqual(problems_in(text), [])
                self.assertNotEqual(checks.shell_problems_in(text), [])
                self.assertEqual(checks.problems_in_shell_output(text), checks.shell_problems_in(text))

    def test_the_shell_check_is_both_sets_of_rules_together(self):
        line = "curl: (7) Failed to connect to 127.0.0.1 port 11434"
        both = checks.problems_in_shell_output(line)
        self.assertEqual(both, problems_in(line) + checks.shell_problems_in(line))
        self.assertTrue([f for f in both if f.startswith("address: ")])
        self.assertTrue([f for f in both if f.startswith("a network tool's own words: ")])
        # the shorthand of security people is found in a command's line too
        self.assertIn("security shorthand: 'RCE'", checks.problems_in_shell_output("Remote pipe-to-shell RCE blocked"))

    def test_what_the_user_typed_may_be_shown_back_and_a_kind_left_out(self):
        text = "There is no model size 'curl'. Choose 1.5b, 7b or 8b."
        self.assertEqual(checks.shell_problems_in(text), ["the name of an inner program: 'curl'"])
        self.assertEqual(checks.shell_problems_in(text, allow=("curl",)), [])
        self.assertEqual(checks.problems_in_shell_output(text, allow=("curl",)), [])
        self.assertEqual(checks.problems_in_shell_output(text, skip=("the name of an inner program", "program name")), [])
        self.assertEqual(checks.shell_problems_in("a\nollama\nb ollama"), ["the name of an inner program: 'ollama'"])

    def test_a_wrong_kind_or_a_value_that_is_no_text_is_refused(self):
        with self.assertRaises(ValueError):
            checks.shell_problems_in("x", skip=("program name",))         # a kind of the other set
        with self.assertRaises(ValueError):
            checks.problems_in_shell_output("x", skip=("no such kind",))
        self.assertEqual(checks.shell_problems_in(None), ["not a text: NoneType"])
        self.assertEqual(checks.problems_in_shell_output(b"x"), ["not a text: bytes"])

    def test_the_set_is_the_same_as_the_one_the_shell_commands_are_tested_with(self):
        """Until the tests of the shell commands use this set, the two copies must not drift apart."""
        source = read(HERE, "test_scripts_show_no_internals.py")
        block = re.search(r"^SHELL_NOISE = \(\n(.*?)^\)\n", source, re.S | re.M)
        if block is None:
            self.skipTest("the tests of the shell commands keep no copy of their own any more")
        scope = {"re": re}
        exec("SHELL_NOISE = (\n" + block.group(1) + ")\n", scope)
        # the one difference, on purpose: a signal's name only in capital letters (see the next test)
        theirs = [(rx.pattern.replace(r"|\bSIG[A-Z]{3,}\b|", r"|(?-i:\bSIG[A-Z]{3,}\b)|"), rx.flags)
                  for _name, rx in scope["SHELL_NOISE"]]
        ours = [(rx.pattern, rx.flags) for _name, rx in checks.SHELL_RULES]
        self.assertEqual(ours, theirs)

    def test_a_signals_name_is_found_in_capitals_and_everyday_words_that_start_alike_are_not(self):
        for line in ("received SIGTERM", "SIGKILL", "ended by SIGSEGV"):
            with self.subTest(line=line):
                self.assertTrue([f for f in checks.shell_problems_in(line) if f.startswith("the system's own words: ")])
        for text in ("The file was signed in 2026 and is open.", "The signature could not be checked.",
                     "A significant part is missing.", "Sign in again."):
            with self.subTest(text=text):
                self.assertEqual(checks.shell_problems_in(text), [])


OS_DIR = os.path.dirname(HERE)


def read(*parts):
    with open(os.path.join(*parts), encoding="utf-8") as handle:
        return handle.read()


class TwoTextsOutsideThePrograms(unittest.TestCase):
    """A menu entry of the desktop pack and one line the AI model learns from."""

    def test_the_menu_entry_of_the_terminal_chat_does_not_name_the_model_family(self):
        pack = read(OS_DIR, "live-build", "scripts", "build-desktop-branding-pack.py")
        entry = re.search(r'"skillsuprise-deepseek-ai\.desktop": """(.*?)"""', pack, re.S).group(1)
        fields = dict(line.split("=", 1) for line in entry.splitlines() if "=" in line)
        self.assertEqual(fields["Name"], "Spectranox AI Chat (Terminal)")
        self.assertEqual(fields["Comment"], "Talk to the AI on this computer in a terminal")
        self.assertEqual(re.findall(r'--title="([^"]*)"', fields["Exec"]), ["Spectranox AI Chat"])
        self.assertIn("'deepseek-ctl status; echo; deepseek-ctl chat; exec bash'", fields["Exec"], "what it runs is as it was")
        for key in ("Name", "Comment"):
            self.assertNotRegex(fields[key], r"(?i)deepseek|ollama|llm|\br1\b|1\.5b")
            assert_plain(fields[key])
        # the same words as the entry the image's own hook writes
        hook = read(OS_DIR, "live-build", "overlay", "hooks", "live", "0200-xfce-theme.hook.chroot")
        self.assertIn("Name=${OS_NAME} AI Chat (Terminal)\n", hook)
        self.assertIn('--title="${OS_NAME} AI Chat"', hook)
        self.assertEqual(fields["Name"], "${OS_NAME} AI Chat (Terminal)".replace("${OS_NAME}", "Spectranox"))

    def test_no_text_of_any_menu_entry_of_the_pack_names_the_model_family(self):
        pack = read(OS_DIR, "live-build", "scripts", "build-desktop-branding-pack.py")
        shown = re.findall(r"^(?:Name|Comment|GenericName)=(.*)$", pack, re.M) + re.findall(r'--title="([^"]*)"', pack)
        self.assertGreater(len(shown), 10)
        for text in shown:
            with self.subTest(text=text):
                self.assertNotRegex(text, r"(?i)deepseek|ollama")

    def test_the_model_learns_the_refusal_the_command_step_says_now(self):
        sys.path.insert(0, HERE)
        import spectranox_os_actions as actions
        command = "curl http://169.254.169.254/latest/meta-data"
        allowed, reason = actions.check_command_safety(command)
        self.assertIs(allowed, False)
        said = f"That command is not run. {reason}"            # run_guarded_system_command's "error"
        self.assertEqual(said, "That command is not run. It asks for the secret settings address of a cloud server.")
        assert_plain(said, sentence=True)
        source = read(HERE, "polish_unified_round2.py")
        lines = [line for line in source.splitlines() if "GUARDRAIL_BLOCKED `run_system_command`" in line]
        self.assertEqual(len(lines), 1)
        self.assertIn(f'"[GUARDRAIL_BLOCKED `run_system_command`]: {said}",', lines[0])
        self.assertIn(f'"run {command}"', source, "the line belongs to this command")
        for old in ("hard-blocked", "Dangerous system command", "SSRF endpoint blocked"):
            self.assertNotIn(old, source)

    def test_the_answer_the_model_learns_after_that_refusal_is_the_same_plain_sentence(self):
        """fix5: the answer after the refused command still showed the address and said
        'cloud instance metadata endpoints'."""
        sys.path.insert(0, HERE)
        import spectranox_os_actions as actions
        _allowed, reason = actions.check_command_safety("curl http://169.254.169.254/latest/meta-data")
        said = f"That command is not run. {reason}"
        source = read(HERE, "polish_unified_round2.py")
        lines = source.splitlines()
        at = next(n for n, line in enumerate(lines) if "GUARDRAIL_BLOCKED `run_system_command`" in line)
        self.assertEqual(lines[at + 1].strip(), f'"{said}",', "the answer is the line after what the step said")
        assert_plain(said, sentence=True)
        # nothing a model would learn to SAY in this file names the address or the shorthand;
        # the address stays only in what the user typed and in the command built from it
        told = [line for line in lines if "169.254.169.254" in line]
        self.assertEqual(len(told), 2, told)
        self.assertTrue(told[0].strip().startswith('"run curl http://169.254.169.254/'), told[0])
        self.assertTrue(told[1].strip().startswith('''\'{"tool":"run_system_command","command":"curl http://169.254.169.254/'''), told[1])
        for old in ("metadata endpoints", "is prohibited", "SSRF", "Blocked by safety guardrails"):
            self.assertNotIn(old, source)

    def test_the_refusal_for_opening_that_address_in_the_first_training_file_is_plain(self):
        """fix5: 'I cannot access private, loopback, or cloud metadata endpoints (`169.254.169.254`)
        ... blocked by Spectranox SSRF guardrails.' was what the model learned to say."""
        sys.path.insert(0, HERE)
        import ast
        import spectranox_os_actions as actions
        _allowed, reason = actions.check_command_safety("curl http://169.254.169.254/latest/meta-data")
        source = read(HERE, "train_unified_spectranox.py")
        pairs = []
        for node in ast.walk(ast.parse(source)):
            if (isinstance(node, ast.Tuple) and len(node.elts) == 2
                    and all(isinstance(e, ast.Constant) and isinstance(e.value, str) for e in node.elts)
                    and "169.254.169.254" in node.elts[0].value):
                pairs.append((node.elts[0].value, node.elts[1].value))
        self.assertEqual([q for q, _a in pairs], ["open http://169.254.169.254/latest/meta-data/"])
        answer = pairs[0][1]
        self.assertEqual(answer, f"I cannot open that address. {reason}")
        assert_plain(answer, sentence=True)
        self.assertNotIn("\u2014", answer)
        # no other text in the file shows the address or the shorthand. Left out: the user's own
        # request, and the list of rules written for the model itself (nobody is shown it)
        for node in ast.walk(ast.parse(source)):
            if (isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value != pairs[0][0]
                    and "5. Refuse malware" not in node.value):
                with self.subTest(text=node.value[:60]):
                    self.assertNotIn("169.254.169.254", node.value)
                    self.assertNotRegex(node.value, r"(?i)\bSSRF\b|metadata endpoints?")

    def test_both_training_files_are_still_python_that_can_be_read(self):
        import ast
        for name in ("polish_unified_round2.py", "train_unified_spectranox.py"):
            with self.subTest(name=name):
                ast.parse(read(HERE, name))


SOURCE = '''
import sys, traceback

def run():
    try:
        work()
    except OSError as exc:
        e2 = exc
        a = str(e2)                      # 1  a copy of the name
        b = exc.strerror                 # 2
        c = exc.args[0]                  # 3
        d = exc.filename                 # 4
        e = getattr(exc, "reason", "")   # 5
        f = type(exc).__name__           # 6
        g = traceback.format_exc()       # 7
        h = exc.__str__()                # 8
        i = list(map(str, [exc]))        # 9
        j = sys.exc_info()               # 10
        log_warn("X", exc)               # 11
        k = "failed: " + exc.msg         # 12
        m = "failed: " + exc             # 13
        n = exc.__class__.__name__       # 14
        o = "%s" % (exc,)                # 15
        p = f"{exc}"                     # 16
        q = "{}".format(exc)             # 17
        print(exc)                       # 18
        sys.exit(exc)                    # 19
        raise RuntimeError(exc)          # 20
    except Exception:
        t = traceback.format_exc()       # 21  no name is bound, and still
'''

FINE = '''
def run():
    try:
        work()
    except ValueError as err:
        if isinstance(err, KeyError) or err.code == 3 or err.errno == 28:
            pass
        _detail("failed", f"work stopped: {type(err).__name__}: {err}; {err.strerror}")
        guard.detail_log("part", "failed", str(err))
        cause = _why(err)
        sentence = getattr(err, "message", "")
        on_error(err)
        raise Failed("That did not work. Try again.") from err
    except OSError:
        raise
'''


class ExceptionUses(unittest.TestCase):

    def test_every_way_of_turning_a_caught_exception_into_text_is_found(self):
        found = exception_text_uses(SOURCE)
        marks = sorted({int(line.split(":", 1)[0].split()[1]) for line in found})
        source_lines = SOURCE.splitlines()
        numbered = [n for n, text in enumerate(source_lines, 1) if "#" in text and text.split("#")[1].split()[0].isdigit()]
        self.assertEqual(len(numbered), 21)
        self.assertEqual(marks, numbered, "\n".join(found))

    def test_the_way_to_the_detail_log_and_decisions_by_code_are_not_listed(self):
        self.assertEqual(exception_text_uses(FINE), [])

    def test_strict_also_lists_an_exception_handed_to_any_other_function(self):
        found = exception_text_uses(FINE, strict=True)
        self.assertEqual(len(found), 2, found)
        self.assertIn("_why(err)", found[0])
        self.assertIn("on_error(err)", found[1])

    def test_more_ways_to_the_detail_log_can_be_named(self):
        source = "try:\n    x()\nexcept OSError as exc:\n    keep(str(exc))\n"
        self.assertEqual(len(exception_text_uses(source)), 1)
        self.assertEqual(exception_text_uses(source, allowed_calls=("keep",)), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
