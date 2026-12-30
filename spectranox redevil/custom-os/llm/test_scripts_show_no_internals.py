#!/usr/bin/env python3
"""What the shell commands and the generated texts of the OS show a person.

The owner's rule (2026-12-24, docs/ERROR-MESSAGES.md): a message a user can see says in plain
words what did not work and what to do. It holds no address, no reply of a service, no file
path of the OS, no log line, no setting name. It must also be true.

Each command is run for real, with stand-in tools first on PATH (curl, systemctl, journalctl,
psql ...), and a failure is forced: a refused connection, a web page instead of JSON, an HTTP
error, a full disk, a missing file, a wrong checksum. What is printed is checked with the
shared checker (plain_text_checks.py); the detail is looked for in the root-only detail log.

  deepseek-ctl.sh     the AI engine's address, name and replies; model sizes that are offered
                      but refused; a failed download that said nothing and ended as a success
  artex-ctl.sh        addresses, raw replies, log lines, the setup code inside its log line,
                      tracebacks of the update, database errors
  artex-bootstrap.sh  the lines it writes to the system journal
  apply-hacker-terminal.sh, apply-image-rules.sh, hooks 0100 / 0200 / 0300, the browsers'
  start page, the notifier: the texts they put into the OS
"""
import json
import os
import re
import select
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from plain_text_checks import assert_plain, exception_text_uses, problems_in  # noqa: E402

OS_DIR = HERE.parent
DEEPSEEK = HERE / "deepseek-ctl.sh"
ARTEX = HERE / "artex-ctl.sh"
BOOTSTRAP = HERE / "artex-bootstrap.sh"
GUARD = HERE / "spectranox_guard.py"
SCRIPTS = OS_DIR / "live-build" / "scripts"
HOOKS = OS_DIR / "live-build" / "overlay" / "hooks" / "live"
TERMINAL = SCRIPTS / "apply-hacker-terminal.sh"
IMAGE_RULES = SCRIPTS / "apply-image-rules.sh"
HOMEPAGE = OS_DIR / "live-build" / "home-ui" / "web" / "homepage.html"
NOTIFIER = OS_DIR / "live-build" / "home-ui" / "spectranox-notifier.py"

BASH = shutil.which("bash") or "/bin/bash"
ON_LINUX = sys.platform.startswith("linux")
IS_ROOT = hasattr(os, "geteuid") and os.geteuid() == 0
TOOLS = all(shutil.which(t) for t in ("bash", "jq", "sed", "awk", "python3"))
runs_the_scripts = unittest.skipUnless(ON_LINUX and TOOLS, "runs the shell scripts (Linux with bash and jq)")
as_root = unittest.skipUnless(ON_LINUX and TOOLS and IS_ROOT, "run as root: the detail log and the debug switch are root's")

ENGINE = "http://127.0.0.1:11434"
ARTEX_ADDRESS = "http://127.0.0.1:8787"

# ----------------------------------------------------------------------------- stand-in tools

# curl: answers from $STUB_STATE/curl.json, a list of rules. The first rule whose "match" is in
# the address (and whose "method", "flag" and "no_flag" fit) decides: "exit", "stderr", "body" or
# "body_file". No rule: connection refused, as curl says it. A rule with "once" decides one
# request only. What is sent with "--data-binary @-" (on standard input) is kept in last_body.
STUB_CURL = r'''#!/usr/bin/env python3
import json, os, sys
state = os.environ["STUB_STATE"]
args = sys.argv[1:]
url, out, method, flags, i = "", None, "GET", "", 0
while i < len(args):
    a = args[i]
    if a in ("-o", "-X", "-d", "--data-binary", "-H", "--max-time", "--retry"):
        if a == "-o":
            out = args[i + 1]
        elif a == "-X":
            method = args[i + 1]
        elif a in ("-d", "--data-binary"):
            if method == "GET":
                method = "POST"
            if args[i + 1] == "@-":
                with open(os.path.join(state, "last_body"), "wb") as fh:
                    fh.write(sys.stdin.buffer.read())
        i += 2
        continue
    if a.startswith("http://") or a.startswith("https://"):
        url = a
    elif a.startswith("-") and not a.startswith("--"):
        flags += a[1:]
    i += 1
with open(os.path.join(state, "calls"), "a", encoding="utf-8") as fh:
    fh.write("curl %s %s\n" % (method, url))
try:
    rules = json.load(open(os.path.join(state, "curl.json"), encoding="utf-8"))
except OSError:
    rules = []
rule = None
for n, r in enumerate(rules):
    if r["match"] not in url or r.get("method", method) != method:
        continue
    if "flag" in r and not os.path.exists(os.path.join(state, r["flag"])):
        continue
    if "no_flag" in r and os.path.exists(os.path.join(state, r["no_flag"])):
        continue
    if r.get("once"):
        used = os.path.join(state, "once-%d" % n)
        if os.path.exists(used):
            continue
        open(used, "w").close()
    rule = r
    break
if rule is None:
    rule = {"exit": 7, "stderr": "curl: (7) Failed to connect to 127.0.0.1 port 11434 after 0 ms: Could not connect to server"}
code = int(rule.get("exit", 0))
if rule.get("stderr") and ("S" in flags or "s" not in flags):
    sys.stderr.write(rule["stderr"] + "\n")
body = rule.get("body", "")
data = open(rule["body_file"], "rb").read() if "body_file" in rule else body.encode("utf-8")
if code == 0 or rule.get("body_on_error"):
    if out:
        open(out, "wb").write(data)
    else:
        sys.stdout.buffer.write(data)
        sys.stdout.flush()
sys.exit(code)
'''

STUB_SYSTEMCTL = r'''#!{bash}
echo "systemctl $*" >> "$STUB_STATE/calls"
case "$1" in
  start|restart)
    if [ "$2" = "artex.service" ]; then
      if [ -f "$STUB_STATE/systemctl_fail" ]; then cat "$STUB_STATE/systemctl_fail" >&2; exit 1; fi
      [ -f "$STUB_STATE/never_healthy" ] || : > "$STUB_STATE/started"
    fi
    exit 0 ;;
  stop)
    if [ -f "$STUB_STATE/stop_fail" ]; then cat "$STUB_STATE/stop_fail" >&2; exit 1; fi
    rm -f "$STUB_STATE/started"; exit 0 ;;
  is-active)
    # any unit but ARTEX's own: what the file unit_<name> says (inactive without one)
    if [ "$2" != "artex.service" ]; then
      if [ -f "$STUB_STATE/unit_$2" ]; then
        cat "$STUB_STATE/unit_$2"
        if grep -qx active "$STUB_STATE/unit_$2"; then exit 0; fi
        exit 3
      fi
      echo inactive; exit 3
    fi
    if [ -f "$STUB_STATE/started" ]; then echo active; exit 0; fi
    if [ -f "$STUB_STATE/is_active" ]; then cat "$STUB_STATE/is_active"; exit 3; fi
    echo inactive; exit 3 ;;
esac
exit 1
'''

STUB_JOURNALCTL = r'''#!{bash}
echo "journalctl $*" >> "$STUB_STATE/calls"
[ -f "$STUB_STATE/journal" ] && cat "$STUB_STATE/journal"
exit 0
'''

STUB_SLEEP = r'''#!{bash}
exit 0
'''

# sudo: runs the command (the tests run as root), or only notes it when sudo_only_notes is set.
STUB_SUDO = r'''#!{bash}
echo "sudo $*" >> "$STUB_STATE/calls"
[ -f "$STUB_STATE/sudo_only_notes" ] && exit 0
while [ "${{1#-}}" != "$1" ]; do shift; done
exec "$@"
'''

STUB_ID_USER = r'''#!{bash}
if [ "$1" = "-u" ]; then echo 1000; else exec /usr/bin/id "$@"; fi
'''

STUB_PSQL = r'''#!{bash}
echo "psql $*" >> "$STUB_STATE/calls"
cat > "$STUB_STATE/psql_stdin"
if [ -f "$STUB_STATE/psql_fail" ]; then cat "$STUB_STATE/psql_fail" >&2; exit 2; fi
exit 0
'''

STUB_PG_ISREADY = r'''#!{bash}
[ -f "$STUB_STATE/db_up" ]
'''

STUB_PG_LSCLUSTERS = r'''#!{bash}
[ -f "$STUB_STATE/db_up" ] && echo "17  main    5432 online postgres /var/lib/postgresql/17/main /var/log/postgresql/postgresql-17-main.log"
exit 0
'''

STUB_BROWSER = r'''#!{bash}
echo "firefox-esr $*" >> "$STUB_STATE/calls"
'''

STUB_RUN = r'''#!{bash}
exec {bash} "{script}" "$@"
'''

# What the old texts showed. None of it may be printed by the commands any more.
NEVER_SHOWN = ("127.0.0.1", "10.0.2.2", "11434", "8787", "8788", "5432", "Ollama", "ollama", "spectranox-ollama",
               "container", "os-config", "DEEPSEEK_", "ARTEX_", "RTX", "VRAM", "num_ctx", "Traceback", "curl:",
               "journal", "/opt/", "/etc/", "/run/", "/var/", "/tmp/", "psql", "PostgreSQL", "manifest", "sha256",
               "api/", "http://", "https://", "Errno", "exit status")


# ----------------------------------------------------------------------------- a tool's own words
# What a shell command lets through when one of its tools fails: the tool's own error line, the
# shell's, the system's. The shared checker (plain_text_checks.py) looks for Python's and a
# server's shapes; these are the shapes of the shell commands (review rv4-10). A printed line
# has to pass both.
SHELL_NOISE = (
    ("a tool's own error line", re.compile(
        r"(?:^|[\s(])[\w.+/-]*\w: (?:(?i:error|warning|fatal|panic)\b|\(\d+\))"      # jq: error ..., curl: (60) ...
        r"|: line \d+:|\bline \d+: "                                                 # bash: line 51: ...
        r"|\b(?:ERROR|FATAL|PANIC|WARNING):|\[\d+\]: ")),                             # FATAL:  ..., systemd[1]: ...
    ("the shell's own words", re.compile(
        r"(?i)command not found|unbound variable|argument list too long|syntax error near|bad substitution"
        r"|no such file or directory|not a valid identifier|ambiguous redirect|cannot (?:open|create|execute|access|stat)\b"
        r"|can't (?:read|open)|couldn't open|here-document")),
    ("the system's own words", re.compile(
        r"(?i)cannot allocate memory|out of memory|disk quota exceeded|segmentation fault|core dumped|bus error"
        r"|\bkilled\b|\bsignal\b|\bSIG[A-Z]{3,}\b|text file busy|exec format error|invalid argument|bad file descriptor"
        r"|resource temporarily unavailable|too many levels of symbolic links|function not implemented"
        r"|interrupted system call|\bexit(?:ed)? (?:with )?-?\d+\b|\bcode \d+\b")),
    ("a network tool's own words", re.compile(
        r"(?i)empty reply from server|could not resolve host|failed to connect|couldn't connect|returned error"
        r"|ssl certificate problem|self-signed certificate|recv failure|operation timed out|\bport \d+\b"
        r"|connection to server|password authentication failed|cannot iterate over|cannot be divided|cannot index")),
    ("the name of an inner program", re.compile(
        r"(?i)\b(?:ollama|llama|postgres(?:ql)?|psql|systemd|systemctl|journal(?:ctl|d)?|jq|curl|nginx|dpkg|apt-get|"
        r"unzip|sha256sum|mktemp|sed|grep|awk|python3?|bash)\b")),
    ("key-like text", re.compile(r"\b[0-9A-F]{4}(?:-[0-9A-F]{4})+\b")),
)


def shell_noise_in(text, allow=()):
    """What in *text* is a tool's, the shell's or the system's own wording, or the name of an
    inner program, as a list of "kind: 'the piece found'". Empty when there is none."""
    work = text
    for piece in sorted((str(a) for a in allow if a), key=len, reverse=True):
        work = work.replace(piece, " ")
    found = []
    for kind, rx in SHELL_NOISE:
        for m in rx.finditer(work):
            found.append(f"{kind}: {m.group(0).strip()!r}")
    return found


def all_problems_in(text, allow=(), skip=()):
    """The shared checker and the shell rules together."""
    return problems_in(text, allow=allow, skip=skip) + shell_noise_in(text, allow=allow)


class Stage(unittest.TestCase):
    """A temp folder with the stand-in tools, their state, and a home folder."""

    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="scripts-plain-")))
        self.bin = self.tmp / "bin"
        self.state = self.tmp / "state"
        self.home = self.tmp / "home"
        self.detail = self.tmp / "detail"          # made by the guard itself, with rights 0700
        for folder in (self.bin, self.state, self.home):
            folder.mkdir()
        self.tool("curl", STUB_CURL)
        for name, body in (("systemctl", STUB_SYSTEMCTL), ("journalctl", STUB_JOURNALCTL), ("sleep", STUB_SLEEP),
                           ("sudo", STUB_SUDO), ("psql", STUB_PSQL), ("pg_isready", STUB_PG_ISREADY),
                           ("pg_lsclusters", STUB_PG_LSCLUSTERS), ("firefox-esr", STUB_BROWSER)):
            self.tool(name, body.format(bash=BASH))
        self.config = self.tmp / "os-config.env"
        self.config.write_text('OLLAMA_HOST_URL="%s"\nDEEPSEEK_SUPPORTED_TIERS="1.5b 7b 8b"\nDEEPSEEK_MODEL_14B=""\n' % ENGINE,
                               encoding="utf-8")
        self.rules = []

    def tool(self, name, body):
        path = self.bin / name
        path.write_text(body, encoding="utf-8", newline="\n")
        path.chmod(0o755)

    def mark(self, name, text=""):
        (self.state / name).write_text(text, encoding="utf-8")

    def curl(self, match, body="", exit=0, stderr="", **more):
        """One more rule for the stand-in curl (rules are tried in the order they were given)."""
        self.rules.append(dict(match=match, body=body, exit=exit, stderr=stderr, **more))
        (self.state / "curl.json").write_text(json.dumps(self.rules), encoding="utf-8")

    def calls(self):
        path = self.state / "calls"
        return path.read_text(encoding="utf-8") if path.exists() else ""

    def env(self, **extra):
        env = {"PATH": f"{self.bin}:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME": str(self.home),
               "STUB_STATE": str(self.state), "OS_CONFIG_FILE": str(self.config), "LC_ALL": "C",
               "SPECTRANOX_DETAIL_LOG_DIR": str(self.detail), "ARTEX_HOME": str(self.tmp / "artex"),
               "ARTEX_RUNTIME_DIR": str(self.tmp / "run-artex")}
        env.update(extra)
        return env

    def run_script(self, script, *args, stdin="", drop=(), before=(), **env):
        """*drop*: names taken out of the environment. *before*: a command put in front (another user)."""
        full = self.env(**env)
        for name in drop:
            full.pop(name, None)
        return subprocess.run([*before, BASH, str(script), *args], input=stdin, capture_output=True, text=True, timeout=120,
                              env=full)

    def assertNoNoise(self, text, allow=()):
        """No line of *text* is a tool's, the shell's or the system's own wording."""
        for line in text.splitlines():
            self.assertEqual(shell_noise_in(line, allow=allow), [], f"in the printed line {line!r}")

    def run_on_terminal(self, script, *args, **env):
        """The same, with a terminal as standard error (the debug switch prints only to one).
        Returns (exit code, standard output, what the terminal got)."""
        import pty
        master, slave = pty.openpty()
        try:
            proc = subprocess.Popen([BASH, str(script), *args], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=slave, env=self.env(**env))
            os.close(slave)
            slave = None
            out = proc.stdout.read().decode("utf-8", "replace")
            proc.stdout.close()
            code = proc.wait(timeout=120)
            shown = b""
            while select.select([master], [], [], 0.2)[0]:
                try:
                    chunk = os.read(master, 65536)
                except OSError:
                    break
                if not chunk:
                    break
                shown += chunk
        finally:
            os.close(master)
            if slave is not None:
                os.close(slave)
        return code, out, shown.decode("utf-8", "replace").replace("\r\n", "\n")

    def detail_text(self):
        try:
            return (self.detail / "detail.log").read_text(encoding="utf-8")
        except OSError:
            return ""

    def assertDetail(self, *pieces):
        """The detail is in the root-only log (looked at when the test runs as root: a program
        without root rights hands the line to the root service, which is not there in a test)."""
        if not IS_ROOT:
            return
        text = self.detail_text()
        for piece in pieces:
            self.assertIn(piece, text, "kept for root in the detail log")

    def assertShown(self, res, sentence, code=1, allow=()):
        """The command ended with *code* and printed exactly this one plain sentence as its error."""
        self.assertEqual(res.stderr, sentence + "\n", res.stdout)
        self.assertEqual(res.returncode, code, res.stderr)
        assert_plain(sentence, allow=allow, sentence=True)
        self.assertNoNoise(sentence, allow=allow)
        self.assertQuiet(res.stdout + res.stderr)

    def assertQuiet(self, text, also=()):
        for piece in NEVER_SHOWN + tuple(also):
            self.assertNotIn(piece, text)

    def assertAllPlain(self, text, allow=(), skip=()):
        """Every printed line passes the shared checker."""
        for line in text.splitlines():
            if line.strip():
                assert_plain(line.strip(), allow=allow, skip=skip, where="a printed line")
        self.assertNoNoise(text, allow=allow)


# ----------------------------------------------------------------------------- deepseek-ctl

ENGINE_DOWN = ("The AI engine is not running yet. Wait a minute and try again. "
               "If it still does not start, restart the computer.")
ENGINE_TROUBLE = "The AI engine did not answer as expected. Try again. If it keeps happening, restart the computer."
NO_ANSWER = "The AI did not answer. Try again. If it keeps happening, restart the computer."
MODELS = ("deepseek-r1:7b", "deepseek-r1:1.5b", "deepseek-r1:8b", "spectranox-deepseek-7b:latest",
          "spectranox-deepseek-7b", "deepseek-r1:14b")
WEB_PAGE = "<!doctype html><html><head><title>Welcome</title></head><body>nginx/1.24.0</body></html>"
TAGS = json.dumps({"models": [{"name": "deepseek-r1:7b", "size": 4683075271},
                              {"name": "spectranox-deepseek-7b:latest", "size": 4683075400}]})


@runs_the_scripts
class DeepseekCtl(Stage):
    def engine_up(self, tags=TAGS, running='{"models":[]}'):
        self.curl("/api/version", '{"version":"0.40.25"}')
        self.curl("/api/tags", tags)
        self.curl("/api/ps", running)

    def ctl(self, *args, **kw):
        return self.run_script(DEEPSEEK, *args, **kw)

    # ---- scripts-1: the engine does not answer
    def test_an_engine_that_does_not_answer_is_said_in_plain_words_by_every_command(self):
        for args in (("status",), ("list",), ("pull", "7b"), ("apply-profiles",), ("ask", "hello"), ("chat",),
                     ("rm", "7b")):
            with self.subTest(command=args[0]):
                res = self.ctl(*args)
                self.assertShown(res, ENGINE_DOWN)
                self.assertEqual(res.stdout, "", "nothing else is printed")
        self.assertDetail(f"ai engine_down GET {ENGINE}/api/version: curl exit 7", "Failed to connect")

    def test_the_sentence_names_no_container_of_the_build_computer(self):
        res = self.ctl("status")
        self.assertNotIn("container", res.stderr)
        self.assertNotIn("service is running", res.stderr)

    def test_an_address_that_answers_with_an_error_is_not_called_not_running(self):
        self.curl("/api/version", exit=22, stderr="curl: (22) The requested URL returned error: 502")
        res = self.ctl("status")
        self.assertShown(res, ENGINE_TROUBLE)
        self.assertDetail("ai engine_trouble", "error: 502")

    def test_a_web_page_instead_of_the_engines_answer(self):
        self.curl("/api/version", WEB_PAGE)
        self.curl("/api/tags", WEB_PAGE)
        res = self.ctl("status")
        self.assertShown(res, ENGINE_TROUBLE)
        self.assertNotIn("html", res.stdout + res.stderr)
        self.assertDetail("ai engine_trouble", "<!doctype html>")

    # ---- scripts-2: the status
    def test_the_status_shows_no_address_no_engine_name_and_no_version(self):
        self.engine_up(running=json.dumps({"models": [{"name": "deepseek-r1:7b", "size": 5368709120,
                                                        "size_vram": 4294967296}]}))
        res = self.ctl("status")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stderr, "")
        self.assertEqual(res.stdout.splitlines(), [
            "=== Spectranox Security AI ===",
            "AI engine: running",
            "Model in use: 7b -> spectranox-deepseek-7b",
            "",
            "Models on this computer:",
            "  - deepseek-r1:7b (4.36 GB)",
            "  - spectranox-deepseek-7b:latest (4.36 GB)",
            "",
            "In use right now:",
            "  - deepseek-r1:7b (5 GB in memory, 4 GB of it on the graphics card)"])
        self.assertQuiet(res.stdout, also=("0.40.25", "Host"))
        self.assertAllPlain(res.stdout, allow=MODELS)

    def test_the_status_with_no_model_says_how_to_get_one(self):
        self.engine_up(tags='{"models":[]}')
        res = self.ctl("status")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("  (none yet. Download one with: deepseek-ctl pull <1.5b|7b|8b>)", res.stdout)
        self.assertIn("  (none)", res.stdout)
        self.assertAllPlain(res.stdout)

    @as_root
    def test_root_sees_the_address_and_the_version_with_the_debug_switch_on_a_terminal(self):
        self.engine_up()
        code, out, shown = self.run_on_terminal(DEEPSEEK, "status", SPECTRANOX_DEBUG="1")
        self.assertEqual(code, 0, shown)
        self.assertIn(f"detail: the engine's address is {ENGINE}, its version 0.40.25", shown)
        self.assertQuiet(out)
        # ... and nobody else: without the switch, without a terminal, without root rights
        code, out, shown = self.run_on_terminal(DEEPSEEK, "status")
        self.assertEqual(shown, "")
        res = self.ctl("status", SPECTRANOX_DEBUG="1")
        self.assertEqual(res.stderr, "", "standard error is not a terminal")
        self.tool("id", STUB_ID_USER.format(bash=BASH))
        code, out, shown = self.run_on_terminal(DEEPSEEK, "status", SPECTRANOX_DEBUG="1")
        self.assertEqual(shown, "", "not root")

    @as_root
    def test_the_detail_of_a_failure_is_shown_to_root_with_the_debug_switch(self):
        code, out, shown = self.run_on_terminal(DEEPSEEK, "status", SPECTRANOX_DEBUG="1")
        self.assertEqual(code, 1)
        self.assertEqual(shown.splitlines()[0], ENGINE_DOWN)
        self.assertIn(f"detail: GET {ENGINE}/api/version: curl exit 7", shown)
        self.tool("id", STUB_ID_USER.format(bash=BASH))
        code, out, shown = self.run_on_terminal(DEEPSEEK, "status", SPECTRANOX_DEBUG="1")
        self.assertEqual(shown, ENGINE_DOWN + "\n", "a user without root rights sees the sentence only")

    # ---- scripts-9: model sizes
    def test_a_size_this_system_does_not_offer_is_refused_in_plain_words(self):
        for size, sentence in (("14b", "The 14b size is not available on this system. Choose 1.5b, 7b or 8b."),
                               ("4b", "The 4b size is not available on this system. Choose 1.5b, 7b or 8b."),
                               ("9B", "The 9b size is not available on this system. Choose 1.5b, 7b or 8b."),
                               ("huge", "There is no model size 'huge'. Choose 1.5b, 7b or 8b.")):
            with self.subTest(size=size):
                res = self.ctl("use", size)
                self.assertShown(res, sentence, allow=("huge",))
                self.assertFalse((self.home / ".config/spectranox/active-tier").exists(), "nothing was chosen")

    def test_no_text_offers_a_size_the_command_refuses(self):
        self.engine_up()
        texts = {"help": self.ctl("help").stdout, "no command": self.ctl().stdout, "list": self.ctl("list").stdout,
                 "use": self.ctl("use").stderr, "rm": self.ctl("rm").stderr, "pull": self.ctl("pull").stderr,
                 "ask": self.ctl("ask").stderr, "chat": self.ctl("chat", stdin="/exit\n").stdout}
        for where, text in texts.items():
            with self.subTest(where=where):
                self.assertTrue(text.strip(), where)
                sizes = set(re.findall(r"(?<![\w.])\d+(?:\.\d+)?b\b", text))
                self.assertTrue(sizes, where)
                self.assertEqual(sizes, {"1.5b", "7b", "8b"})
                self.assertQuiet(text)
        for size in ("1.5b", "7b", "8b"):
            res = self.ctl("use", size)
            self.assertEqual((res.returncode, res.stderr), (0, ""), size)
            self.assertEqual(res.stdout, f"The AI now uses the {size} model size.\n")
            assert_plain(res.stdout.strip(), sentence=True)

    def test_a_size_that_was_switched_on_is_offered_and_taken(self):
        self.config.write_text('DEEPSEEK_SUPPORTED_TIERS="1.5b 7b 8b"\nDEEPSEEK_MODEL_14B="deepseek-r1:14b"\n', encoding="utf-8")
        self.assertIn("<1.5b|7b|8b|14b>", self.ctl("help").stdout)
        self.assertEqual(self.ctl("use", "14b").returncode, 0)
        res = self.ctl("use", "9b")
        self.assertShown(res, "The 9b size is not available on this system. Choose 1.5b, 7b, 8b or 14b.")

    def test_the_help_is_plain(self):
        text = self.ctl("help").stdout
        self.assertTrue(text.startswith("deepseek-ctl"))
        self.assertQuiet(text, also=("Modelfile", "Tier", "tiers", "DeepSeek-R1", "tuned"))
        self.assertAllPlain(text, allow=("export-jsonl",))

    def test_a_choice_that_cannot_be_saved_is_said(self):
        (self.home / ".config").write_text("a file where the folder should be", encoding="utf-8")
        res = self.ctl("use", "7b")
        self.assertShown(res, "Your choice could not be saved. Free some disk space and try again.")

    # ---- scripts-10 and the download that failed in silence
    PULL_OK = "\n".join(json.dumps(x) for x in (
        {"status": "pulling manifest"},
        {"status": "pulling 6e9f90f02bb3", "digest": "sha256:6e9f90f02bb3", "total": 4910481408, "completed": 2076180480},
        {"status": "pulling 6e9f90f02bb3", "digest": "sha256:6e9f90f02bb3", "total": 4910481408, "completed": 4910481408},
        {"status": "verifying sha256 digest"}, {"status": "writing manifest"}, {"status": "success"})) + "\n"

    def test_a_download_shows_our_words_not_the_engines(self):
        self.engine_up()
        self.curl("/api/pull", self.PULL_OK)
        self.curl("/api/create", '{"status":"success"}')
        res = self.ctl("pull", "7b")
        self.assertEqual((res.returncode, res.stderr), (0, ""), res.stdout)
        lines = [part for line in res.stdout.split("\n") for part in line.split("\r") if part.strip()]
        self.assertEqual(lines, ["Downloading the 7b model...",
                                 "  Downloading the 7b model:  42% (1980 of 4683 MB)",
                                 "  Downloading the 7b model: 100% (4683 of 4683 MB)",
                                 "  Checking the download...", "  Finishing...",
                                 "Setting up the 7b model...", "The 7b model is ready."])
        self.assertQuiet(res.stdout, also=("pulling", "6e9f90f02bb3", "digest", "success", "verifying", "registry"))
        self.assertAllPlain(res.stdout)
        self.assertIn("curl POST %s/api/create" % ENGINE, self.calls())

    def pull_fails(self, reply, sentence, *detail, **rule):
        self.engine_up()
        self.curl("/api/pull", reply, **rule)
        self.curl("/api/create", '{"status":"success"}')
        res = self.ctl("pull", "7b")
        self.assertEqual(res.stderr, sentence + "\n", res.stdout)
        self.assertEqual(res.returncode, 1, "a failed download does not end as a success")
        assert_plain(sentence, sentence=True)
        self.assertQuiet(res.stdout + res.stderr)
        self.assertNotIn("ready", res.stdout)
        self.assertNotIn("/api/create", self.calls(), "nothing is set up after a failed download")
        self.assertDetail(*detail)

    def test_a_download_the_engine_gives_up_on_says_so_and_fails(self):
        self.pull_fails('{"status":"pulling manifest"}\n{"error":"max retries exceeded: Get \\"https://registry.ollama.ai/v2/\\": dial tcp: lookup registry.ollama.ai: no such host"}\n',
                        "The download did not finish. Check the internet connection and try again.",
                        "ai download POST", "no such host")

    def test_a_full_disk_during_a_download_is_named(self):
        self.pull_fails('{"status":"pulling manifest"}\n{"error":"write /var/lib/ollama/.ollama/models/blobs/sha256-6e9f-partial: no space left on device"}\n',
                        "The download did not finish because the disk is full. Free some disk space and try again.",
                        "ai disk_full", "no space left on device")

    def test_a_model_the_download_site_does_not_have_is_not_blamed_on_the_internet(self):
        self.pull_fails('{"status":"pulling manifest"}\n{"error":"pull model manifest: file does not exist"}\n',
                        "The 7b model is not offered for download right now. Choose another size or try again later.",
                        "ai not_offered", "file does not exist")

    def test_a_refused_download_request_says_so_and_fails(self):
        self.pull_fails("", "The download did not finish. Check the internet connection and try again.",
                        "ai download", "curl exit 22", exit=22, stderr="curl: (22) The requested URL returned error: 500")

    def test_a_download_that_just_stops_is_not_a_success(self):
        self.pull_fails('{"status":"pulling manifest"}\n{"status":"pulling 6e9f","total":100,"completed":40}\n',
                        "The download did not finish. Check the internet connection and try again.",
                        "the engine stopped before it said it was done")

    def test_a_web_page_instead_of_the_download_progress(self):
        self.pull_fails(WEB_PAGE + "\n", "The download did not finish. Check the internet connection and try again.",
                        "<!doctype html>")

    def test_a_model_that_cannot_be_set_up_says_so_and_fails(self):
        self.engine_up()
        self.curl("/api/create", '{"error":"open /var/lib/ollama/.ollama/models/manifests: permission denied"}')
        res = self.ctl("apply-profiles")
        self.assertEqual(res.stderr, "The 7b model could not be set up. Try again. If it still fails, restart the computer.\n")
        self.assertEqual(res.returncode, 1)
        self.assertQuiet(res.stdout + res.stderr, also=("permission denied", "num_ctx", "profile"))
        self.assertAllPlain(res.stdout + res.stderr)
        self.assertIn("The 1.5b model is not on this computer yet, so it was left out.", res.stdout)
        self.assertDetail("ai setup_failed", "permission denied")

    # ---- a question that gets no answer
    def test_a_question_is_answered(self):
        self.engine_up()
        self.curl("/api/generate", '{"response":"Hello"}\n{"response":" there."}\n{"done":true}\n')
        res = self.ctl("ask", "say", "hello")
        self.assertEqual((res.returncode, res.stdout, res.stderr), (0, "Hello there.\n", ""))

    def test_a_question_that_gets_no_answer_says_so(self):
        for name, rule in (("refused", dict(body="", exit=7, stderr="curl: (7) Failed to connect to 127.0.0.1 port 11434")),
                           ("engine error", dict(body='{"error":"model requires more system memory (5.6 GiB) than is available (2.1 GiB)"}\n')),
                           ("web page", dict(body=WEB_PAGE + "\n"))):
            with self.subTest(case=name):
                self.rules = []
                self.engine_up()
                self.curl("/api/generate", **rule)
                res = self.ctl("ask", "hello")
                self.assertEqual(res.stderr, NO_ANSWER + "\n")
                self.assertEqual(res.returncode, 1)
                self.assertQuiet(res.stdout + res.stderr, also=("memory", "html", "jq"))
        self.assertDetail("ai no_answer", "Failed to connect", "requires more system memory", "<!doctype html>")

    def test_a_model_that_is_not_downloaded_is_said_with_the_command_to_get_it(self):
        self.engine_up(tags='{"models":[]}')
        for args in (("ask", "hello"), ("chat",)):
            res = self.ctl(*args)
            self.assertShown(res, "The 7b model is not on this computer yet. Download it with 'deepseek-ctl pull 7b'.")

    def test_a_chat_goes_on_after_a_reply_that_did_not_come(self):
        self.engine_up()
        self.curl("/api/chat", exit=7, stderr="curl: (7) Failed to connect", no_flag="chat_works")
        self.curl("/api/chat", '{"message":{"role":"assistant","content":"Hello."}}')
        res = self.ctl("chat", stdin="hi\n/exit\n")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stderr, NO_ANSWER + "\n")
        self.assertQuiet(res.stdout + res.stderr)
        self.mark("chat_works")
        res = self.ctl("chat", stdin="hi\n/exit\n")
        self.assertEqual(res.stderr, "")
        self.assertIn("Hello.", res.stdout)
        self.assertAllPlain(res.stdout)

    def test_the_chat_says_the_truth_about_a_size_it_cannot_switch_to(self):
        self.engine_up()
        res = self.ctl("chat", stdin="/tier 14b\n/tier 8b\n/exit\n")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stderr.splitlines(), [
            "The 14b size is not available on this system. Choose 1.5b, 7b or 8b.",
            "The 8b model is not on this computer yet. Download it with 'deepseek-ctl pull 8b'."])
        self.assertNotIn("deepseek-ctl pull 14b", res.stdout + res.stderr, "a download that would be refused is not advised")

    # ---- removing
    def test_removing_says_what_really_happened(self):
        self.engine_up()
        self.curl("/api/delete", "", method="DELETE")
        res = self.ctl("rm", "7b")
        self.assertEqual((res.returncode, res.stdout, res.stderr), (0, "The 7b model was removed from this computer.\n", ""))
        res = self.ctl("rm", "8b")
        self.assertEqual((res.returncode, res.stdout), (0, "The 8b model is not on this computer, so there was nothing to remove.\n"))

    def test_a_model_that_cannot_be_removed_is_not_called_done(self):
        self.engine_up()
        self.curl("/api/delete", exit=22, stderr="curl: (22) The requested URL returned error: 500", method="DELETE")
        res = self.ctl("rm", "7b")
        self.assertShown(res, "The 7b model could not be removed. Try again. If it still fails, restart the computer.")
        self.assertEqual(res.stdout, "")
        self.assertDetail("ai not_removed DELETE", "error: 500")

    def test_the_list_shows_the_offered_sizes_and_no_address(self):
        self.engine_up()
        res = self.ctl("list")
        self.assertEqual((res.returncode, res.stderr), (0, ""))
        rows = [line.split() for line in res.stdout.splitlines() if line.strip()]
        self.assertEqual([r[0] for r in rows], ["Size", "1.5b", "7b", "8b"])
        self.assertEqual(rows[2], ["7b", "yes", "yes"])
        self.assertQuiet(res.stdout, also=MODELS)

    def test_the_script_holds_none_of_the_old_texts(self):
        text = DEEPSEEK.read_text(encoding="utf-8")
        for old in ("Cannot reach Ollama", "spectranox-ollama", "in os-config.env", "RTX 3050", "Ollama Host",
                    "Loaded in VRAM", "from Ollama registry", "is not pulled yet", "ERROR:"):
            self.assertNotIn(old, text)


# ----------------------------------------------------------------------------- artex-ctl

NOT_STARTED = "ARTEX did not start. Wait a minute and try again. If it still fails, restart the computer."
NOT_SET_UP = "ARTEX is not set up yet. Start it once with: sudo artex-ctl start. Then run this again."
NOT_RUNNING = "ARTEX is not running. Start it with: sudo artex-ctl start. Then run this again."
JOURNAL = ("Dec 24 10:02:09 spectranox artex-bootstrap.sh[1432]: [artex-bootstrap] ERROR: PostgreSQL did not become ready on 127.0.0.1:5432\n"
           "Dec 24 10:02:10 spectranox artex-bootstrap.sh[1432]: [artex-bootstrap] Generated /opt/artex/config.json (mode 0600)\n"
           "Dec 24 10:02:11 spectranox artex[1440]: [isolation] executor uid 10001 verified\n")
TOKEN_LINE = "Dec 24 10:02:12 spectranox artex[1440]: 2026/12/24 10:02:12 Setup token for the /setup page: 9f2cab77de41\n"
SETUP_CODE = "9f2cab77de41"
LATEST = "https://api.github.com/repos/BaaRai/ARTEX/releases/latest"


@runs_the_scripts
class ArtexCtl(Stage):
    def setUp(self):
        super().setUp()
        self.tool("artex-ctl", STUB_RUN.format(bash=BASH, script=ARTEX))
        self.artex_home = self.tmp / "artex"
        self.run_dir = self.tmp / "run-artex"
        self.mark("journal", JOURNAL)

    def ctl(self, *args, **kw):
        return self.run_script(ARTEX, *args, **kw)

    def healthy(self, **when):
        self.curl(":8787/api/health", '{"status":"ok","version":"1.4.2","db":"up"}', **when)

    def runtime_env(self, base=ENGINE + "/v1", provider="ollama"):
        self.run_dir.mkdir(exist_ok=True)
        (self.run_dir / "runtime.env").write_text(
            f"ARTEX_ADDR=127.0.0.1:8787\nARTEX_PROXY=127.0.0.1:8788\nARTEX_SANDBOX=off\nARTEX_LLM_PROVIDER={provider}\n"
            f"ARTEX_LLM_BASE_URL={base}\nARTEX_LLM_PRIVATE_ENDPOINTS=10.0.2.2:11434,127.0.0.1:11434,localhost:11434\n",
            encoding="utf-8")

    # ---- scripts-4: the status
    @as_root
    def test_the_status_is_four_plain_lines(self):
        self.healthy()
        self.mark("db_up")
        self.runtime_env()
        self.curl(":11434/api/tags", '{"models":[]}')
        res = self.ctl("status")
        self.assertEqual((res.returncode, res.stderr), (0, ""))
        self.assertEqual(res.stdout.splitlines(), ["ARTEX: running", "Its database: running", "AI engine: running",
                                                   "To open ARTEX, use the menu or type 'artex-ctl open'."])
        self.assertQuiet(res.stdout, also=("Health", "status\":", "online", "isolation", "1.4.2"))
        self.assertAllPlain(res.stdout)
        self.assertEqual(self.ctl().stdout, res.stdout, "no command means the status")

    @as_root
    def test_the_status_when_nothing_runs(self):
        self.runtime_env()
        res = self.ctl("status")
        self.assertEqual((res.returncode, res.stderr), (0, ""))
        self.assertEqual(res.stdout.splitlines()[:3], ["ARTEX: not running", "Its database: not running", "AI engine: not running"])
        self.assertQuiet(res.stdout, also=("unreachable", "isolation"))
        self.mark("is_active", "activating\n")
        self.assertEqual(self.ctl("status").stdout.splitlines()[0], "ARTEX: starting, not ready yet")

    def test_the_status_does_not_guess_about_the_ai_engine(self):
        res = self.ctl("status")
        line = res.stdout.splitlines()[2]
        if IS_ROOT:
            self.assertEqual(line, "AI engine: not checked, because ARTEX has not been started yet")
        else:
            self.assertEqual(line, "AI engine: not checked. To see it, run 'sudo artex-ctl status'.")
        self.assertAllPlain(res.stdout)
        self.runtime_env(base="https://api.example.com/v1", provider="openai")
        if IS_ROOT:
            self.assertEqual(self.ctl("status").stdout.splitlines()[2], "AI engine: an online AI service is set")

    @as_root
    def test_root_sees_the_details_of_the_status_with_the_debug_switch_on_a_terminal(self):
        self.healthy()
        self.mark("db_up")
        self.runtime_env()
        code, out, shown = self.run_on_terminal(ARTEX, "status", SPECTRANOX_DEBUG="1")
        self.assertEqual(code, 0)
        for piece in (f"detail: ARTEX is asked at {ARTEX_ADDRESS}/api/health", "detail: ARTEX_LLM_BASE_URL=",
                      "detail: ARTEX_PROXY=127.0.0.1:8788", "[isolation] executor uid 10001 verified", "5432 online"):
            self.assertIn(piece, shown)
        self.assertQuiet(out)
        self.assertEqual(self.run_on_terminal(ARTEX, "status")[2], "", "not without the switch")
        self.assertEqual(self.ctl("status", SPECTRANOX_DEBUG="1").stderr, "", "not without a terminal")
        self.tool("id", STUB_ID_USER.format(bash=BASH))
        self.assertEqual(self.run_on_terminal(ARTEX, "status", SPECTRANOX_DEBUG="1")[2], "", "not without root rights")

    # ---- scripts-5: start and restart
    @as_root
    def test_a_start_that_works_says_so_without_an_address(self):
        self.healthy(flag="started")
        self.mark("journal", JOURNAL + TOKEN_LINE)
        for how, sentence in (("start", "ARTEX is running."), ("restart", "ARTEX was restarted and is running.")):
            res = self.ctl(how)
            self.assertEqual((res.returncode, res.stderr), (0, ""), how)
            self.assertEqual(res.stdout.splitlines(), [sentence, f"Your one-time setup code: {SETUP_CODE}",
                                                       "Type it on the ARTEX page in the browser."])
            self.assertQuiet(res.stdout, also=("healthy", "status\":"))
            self.assertAllPlain(res.stdout, allow=(SETUP_CODE,))

    @as_root
    def test_a_start_that_fails_shows_one_sentence_and_no_log_line(self):
        self.mark("systemctl_fail", 'Job for artex.service failed because the control process exited with error code.\n'
                                    'See "systemctl status artex.service" and "journalctl -xeu artex.service" for details.\n')
        for how in ("start", "restart"):
            res = self.ctl(how)
            self.assertShown(res, NOT_STARTED)
            self.assertEqual(res.stdout, "")
            self.assertQuiet(res.stderr, also=("artex-bootstrap", "Job for", "systemctl", "Generated", "Dec 24"))
        self.assertDetail("artex not_started systemctl start artex.service: exit 1", "Job for artex.service failed",
                          "PostgreSQL did not become ready on 127.0.0.1:5432")

    @as_root
    def test_a_service_that_starts_but_never_answers_is_not_called_started(self):
        self.mark("never_healthy")
        res = self.ctl("start")
        self.assertShown(res, NOT_STARTED)
        self.assertNotIn("20s", res.stderr)
        self.assertNotIn("started", res.stderr.replace("did not start", ""))
        self.assertDetail("gave no answer in 150 tries")

    @as_root
    def test_the_setup_code_is_kept_out_of_the_detail_log(self):
        self.mark("never_healthy")
        self.mark("journal", JOURNAL + TOKEN_LINE)
        self.ctl("start")
        self.assertDetail("not_started")
        self.assertNotIn(SETUP_CODE, self.detail_text())

    @as_root
    def test_stopping(self):
        self.assertEqual(self.ctl("stop").stdout, "ARTEX is stopped.\n")
        self.mark("stop_fail", "Failed to stop artex.service: Unit artex.service not loaded.\n")
        res = self.ctl("stop")
        self.assertShown(res, "ARTEX could not be stopped. Try again. If it still fails, restart the computer.")
        self.assertDetail("artex not_stopped", "Unit artex.service not loaded")

    def test_the_log_is_for_root_only(self):
        self.tool("id", STUB_ID_USER.format(bash=BASH))
        self.mark("sudo_only_notes")
        for args in (("logs", "--no-follow"), ("logs",)):
            res = self.ctl(*args)
            self.assertEqual(res.stdout + res.stderr, "", "no log line without root rights")
        self.assertEqual(self.calls().count("sudo -E"), 2)
        self.assertNotIn("journalctl", self.calls())

    @as_root
    def test_root_reads_the_log(self):
        res = self.ctl("logs", "--no-follow")
        self.assertEqual(res.stdout, JOURNAL)

    # ---- scripts-6: the setup code
    @as_root
    def test_the_setup_code_is_shown_without_its_log_line(self):
        self.mark("journal", JOURNAL + TOKEN_LINE)
        res = self.ctl("token")
        self.assertEqual((res.returncode, res.stderr), (0, ""))
        self.assertEqual(res.stdout, f"Your one-time setup code: {SETUP_CODE}\nType it on the ARTEX page in the browser.\n")
        self.assertQuiet(res.stdout, also=("Dec 24", "spectranox artex", "[1440]", "/setup"))

    @as_root
    def test_no_setup_code_is_said_in_plain_words(self):
        res = self.ctl("token")
        self.assertEqual(res.stdout, "No setup code is waiting. ARTEX is already set up, or it has not started yet.\n")
        assert_plain(res.stdout.strip(), sentence=True)

    @as_root
    def test_opening_shows_no_address(self):
        self.healthy(flag="started")
        self.mark("journal", JOURNAL + TOKEN_LINE)
        res = self.ctl("open", DISPLAY=":0")
        self.assertEqual((res.returncode, res.stderr), (0, ""))
        self.assertEqual(res.stdout.splitlines(), ["ARTEX is running.", f"Your one-time setup code: {SETUP_CODE}",
                                                   "Type it on the ARTEX page in the browser.", "Opening ARTEX in the browser."])
        self.assertQuiet(res.stdout)
        for _ in range(100):                       # the browser is started in the background
            if "firefox-esr" in self.calls():
                break
            time.sleep(0.05)
        self.assertIn("firefox-esr " + ARTEX_ADDRESS, self.calls(), "the browser still gets the address")
        res = self.ctl("open")
        self.assertEqual(res.stdout.splitlines()[-1], "ARTEX opens in a web browser. Open it from the menu of the desktop.")
        self.assertAllPlain(res.stdout, allow=(SETUP_CODE,))
        self.assertEqual(self.ctl("health").stdout, "ARTEX: running\n")

    @as_root
    def test_opening_when_artex_does_not_start(self):
        self.mark("never_healthy")
        res = self.ctl("open", DISPLAY=":0")
        self.assertShown(res, NOT_STARTED)
        self.assertNotIn("firefox-esr", self.calls())
        res = self.ctl("health")
        self.assertEqual((res.returncode, res.stdout), (1, "ARTEX: not running\n"))

    # ---- scripts-7: the update
    def release(self, tag="v1.5.0", checksum=None):
        name = f"artex-{tag[1:]}-linux-amd64.zip"
        archive = self.tmp / name
        with zipfile.ZipFile(archive, "w") as z:
            z.writestr("artex", "#!/bin/sh\necho artex\n")
            z.writestr("skills/web/SKILL.md", "# web\n")
        import hashlib
        digest = checksum or hashlib.sha256(archive.read_bytes()).hexdigest()
        self.curl(f"/releases/download/{tag}/{name}", body_file=str(archive))
        self.curl(f"/releases/download/{tag}/SHA256SUMS", f"{digest}  {name}\n")
        return name

    @as_root
    def test_an_update_without_internet_says_so_and_shows_no_traceback(self):
        self.curl(LATEST, exit=6, stderr="curl: (6) Could not resolve host: api.github.com")
        res = self.ctl("update")
        self.assertShown(res, "Could not look for a new ARTEX version. Check the internet connection and try again.")
        self.assertQuiet(res.stderr, also=("JSONDecodeError", "Expecting value", "github", "KeyError"))
        self.assertDetail(f"artex offline GET {LATEST}: curl exit 6", "Could not resolve host")
        self.assertNotIn("systemctl stop", self.calls(), "the running ARTEX is left alone")

    @as_root
    def test_an_update_site_that_answers_with_something_else_is_not_called_no_internet(self):
        sentence = "The download site did not say which ARTEX version is the newest. Try again later."
        for name, rule in (("refused", dict(exit=22, stderr="curl: (22) The requested URL returned error: 403")),
                           ("web page", dict(body=WEB_PAGE)),
                           ("other JSON", dict(body='{"message":"API rate limit exceeded"}')),
                           ("empty", dict(body=""))):
            with self.subTest(case=name):
                self.rules = []
                self.curl(LATEST, **rule)
                res = self.ctl("update")
                self.assertShown(res, sentence)
                self.assertNotIn("internet", res.stderr)
                self.assertQuiet(res.stderr, also=("JSONDecodeError", "Expecting value", "KeyError", "tag_name", "403"))
        self.assertDetail("artex server_problem", "error: 403", "<!doctype html>", "API rate limit exceeded")

    @as_root
    def test_a_download_that_was_changed_is_not_installed(self):
        self.healthy()
        self.release(checksum="0" * 64)
        res = self.ctl("update", "v1.5.0")
        self.assertShown(res, "The download was damaged or changed, so nothing was installed. Try again.")
        self.assertEqual(res.stdout, "Downloading ARTEX v1.5.0...\n")
        self.assertFalse((self.artex_home / "artex").exists())
        self.assertNotIn("systemctl stop", self.calls(), "the running ARTEX is left alone")
        self.assertDetail("artex damaged sha256sum", "FAILED")

    @as_root
    def test_a_version_that_is_not_there_and_a_download_that_breaks(self):
        self.curl("/releases/download/v9.9.9/", exit=22, stderr="curl: (22) The requested URL returned error: 404")
        res = self.ctl("update", "v9.9.9")
        self.assertShown(res, "That ARTEX version is not offered for download, so nothing was changed. "
                              "Check the version and try again.")
        self.rules = []
        self.curl("/releases/download/v1.5.0/", exit=56, stderr="curl: (56) Recv failure: Connection reset by peer")
        res = self.ctl("update", "v1.5.0")
        self.assertShown(res, "The download did not finish, so nothing was changed. "
                              "Check the internet connection and try again.")
        self.assertDetail("artex not_offered", "error: 404", "artex offline", "Connection reset by peer")

    @as_root
    def test_a_download_that_cannot_be_unpacked_leaves_artex_running(self):
        import hashlib
        name = "artex-1.5.0-linux-amd64.zip"
        broken = self.tmp / name
        broken.write_bytes(b"this is not a zip file")
        self.curl(f"/releases/download/v1.5.0/{name}", body_file=str(broken))
        self.curl("/releases/download/v1.5.0/SHA256SUMS", f"{hashlib.sha256(broken.read_bytes()).hexdigest()}  {name}\n")
        res = self.ctl("update", "v1.5.0")
        self.assertShown(res, "The download could not be unpacked, so nothing was installed. Try again.")
        self.assertNotIn("systemctl stop", self.calls())
        self.assertDetail("artex unpack unzip")

    @as_root
    def test_an_update_that_works(self):
        self.curl(LATEST, '{"tag_name":"v1.5.0","name":"ARTEX 1.5.0"}')
        self.release()
        self.healthy(flag="started")
        self.artex_home.mkdir()
        res = self.ctl("update")
        self.assertEqual((res.returncode, res.stderr), (0, ""), res.stdout)
        self.assertEqual(res.stdout.splitlines(), ["Downloading ARTEX v1.5.0...", "Installing ARTEX v1.5.0...",
                                                   "ARTEX was updated to v1.5.0 and is running."])
        self.assertQuiet(res.stdout, also=("github", ".zip", ": OK"))
        self.assertEqual((self.artex_home / "VERSION").read_text(), "v1.5.0\n")
        self.assertTrue(os.access(self.artex_home / "artex", os.X_OK))
        self.assertTrue((self.artex_home / "skills/web/SKILL.md").is_file())
        self.assertEqual(list(Path("/tmp").glob("artex-update.*")), [], "the work folder is gone")

    @as_root
    def test_an_update_that_installs_but_does_not_start_is_not_silent(self):
        self.release()
        self.mark("never_healthy")
        self.artex_home.mkdir()
        res = self.ctl("update", "v1.5.0")
        self.assertShown(res, "ARTEX was updated to v1.5.0, but it did not start. Restart the computer.", allow=("v1.5.0",))

    @as_root
    def test_an_update_that_cannot_be_written(self):
        self.release()
        self.healthy(flag="started")
        self.artex_home.write_text("a file where the folder should be", encoding="utf-8")
        res = self.ctl("update", "v1.5.0")
        self.assertShown(res, "ARTEX could not be updated completely. Free some disk space, then run the update again.")
        self.assertQuiet(res.stderr, also=("install:", "Not a directory", "cannot"))
        self.assertDetail("artex install installing v1.5.0")

    @as_root
    def test_a_version_that_is_not_one(self):
        res = self.ctl("update", "v1;reboot")
        self.assertShown(res, "That is not a version: 'v1;reboot'. Write it like v1.2.3.", allow=("v1;reboot", "v1.2.3"))
        self.assertNotIn("curl", self.calls())

    # ---- scripts-8: HexStrike
    def set_up_artex(self, text=None):
        self.artex_home.mkdir(exist_ok=True)
        (self.artex_home / "config.json").write_text(
            text if text is not None else json.dumps({"database": {"host": "127.0.0.1", "port": 5432, "user": "artex",
                                                                   "password": "s3cr3t-db-pass", "dbname": "artex"}}),
            encoding="utf-8")

    @as_root
    def test_hexstrike_before_artex_is_set_up_or_running(self):
        res = self.ctl("mcp-hexstrike")
        self.assertShown(res, NOT_SET_UP)
        self.set_up_artex()
        res = self.ctl("mcp-hexstrike")
        self.assertShown(res, NOT_RUNNING)
        self.assertQuiet(res.stderr, also=("config.json", "mcp_servers", "schema", "healthy"))
        self.assertNotIn("psql", self.calls())
        self.assertDetail("artex not_set_up", "config.json does not exist", "artex not_running")

    HEXSTRIKE_PLACES = ("/opt/hexstrike-ai", "/usr/share/hexstrike-ai", "/usr/lib/hexstrike-ai", "/usr/local/share/hexstrike-ai")

    @as_root
    def test_hexstrike_that_is_not_installed_is_added_switched_off(self):
        script = ARTEX
        if shutil.which("hexstrike-mcp") or any((Path(p) / "hexstrike_mcp.py").is_file() for p in self.HEXSTRIKE_PLACES):
            # HexStrike is installed on the machine that runs the tests: a copy of the command
            # that looks for it where it is not (the guard is found beside the copy, as a link).
            work = self.tmp / "copy"
            work.mkdir()
            text = ARTEX.read_text(encoding="utf-8").replace("command -v hexstrike-mcp", "command -v hexstrike-mcp-not-here")
            for place in self.HEXSTRIKE_PLACES[1:]:
                text = text.replace(place + "/", place + "-not-here/")
            script = work / "artex-ctl.sh"
            script.write_text(text, encoding="utf-8", newline="\n")
            os.symlink(GUARD, work / "spectranox_guard.py")
        self.set_up_artex()
        self.healthy()
        res = self.run_script(script, "mcp-hexstrike", "--enable")
        self.assertEqual((res.returncode, res.stderr), (0, ""), res.stdout)
        self.assertEqual(res.stdout.splitlines(), [
            "HexStrike is not installed on this computer, so it was added switched off.",
            "After you install it, run 'sudo artex-ctl mcp-hexstrike --enable --bridge FILE', where FILE is the bridge file of HexStrike.",
            "You can switch it on or off in ARTEX under System > MCP.",
            "Treat what HexStrike reports as a hint to check, not as proof."])
        self.assertQuiet(res.stdout, also=("upserted", "enabled=", "bridge=", "backend=", "hexstrike_mcp", "DISABLED", "row"))
        self.assertAllPlain(res.stdout)
        sql = (self.state / "psql_stdin").read_text(encoding="utf-8")
        self.assertIn("'{}'::jsonb, false, 600)", sql)
        self.assertIn('["/opt/hexstrike-ai/hexstrike_mcp.py", "--server", "http://127.0.0.1:8888"]', sql)

    @as_root
    def test_hexstrike_with_its_bridge_named_is_switched_on(self):
        self.set_up_artex()
        self.healthy()
        bridge = self.tmp / "hexstrike_mcp.py"
        bridge.write_text("", encoding="utf-8")
        res = self.ctl("mcp-hexstrike", "--enable", "--bridge", str(bridge), "--server", "http://127.0.0.1:9999")
        self.assertEqual((res.returncode, res.stderr), (0, ""), res.stdout)
        self.assertEqual(res.stdout.splitlines()[0], "HexStrike was added to ARTEX and is switched on.")
        self.assertQuiet(res.stdout, also=(str(bridge), "9999"))
        sql = (self.state / "psql_stdin").read_text(encoding="utf-8")
        self.assertIn(json.dumps([str(bridge), "--server", "http://127.0.0.1:9999"]), sql)
        self.assertIn("'{}'::jsonb, true, 600)", sql)
        res = self.ctl("mcp-hexstrike", HEXSTRIKE_MCP=str(bridge))
        self.assertEqual(res.stdout.splitlines()[0],
                         "HexStrike was added to ARTEX, switched off. To switch it on, run 'sudo artex-ctl mcp-hexstrike --enable'.")

    @as_root
    def test_a_database_error_is_not_printed(self):
        self.set_up_artex()
        self.healthy()
        self.mark("psql_fail", 'psql: error: connection to server at "127.0.0.1", port 5432 failed: FATAL:  '
                               'password authentication failed for user "artex"\n')
        res = self.ctl("mcp-hexstrike")
        self.assertShown(res, "HexStrike could not be added. Restart ARTEX with: sudo artex-ctl restart. Then run this again.")
        self.assertEqual(res.stdout, "", "nothing is called added")
        self.assertQuiet(res.stderr, also=("FATAL", "authentication", "mcp_servers"))
        self.assertDetail("artex not_added psql", "password authentication failed")
        self.assertNotIn("s3cr3t-db-pass", self.detail_text())

    @as_root
    def test_settings_that_cannot_be_read_show_no_traceback(self):
        self.set_up_artex(text="<html>not the settings</html>")
        self.healthy()
        res = self.ctl("mcp-hexstrike")
        self.assertShown(res, "ARTEX's settings could not be read. Start it once with: sudo artex-ctl start. Then run this again.")
        self.assertQuiet(res.stderr, also=("JSONDecodeError", "Expecting value", "File \"<stdin>\""))
        self.assertNotIn("psql", self.calls())
        self.assertDetail("artex settings_unreadable", "JSONDecodeError")

    def test_the_help_is_plain(self):
        text = self.ctl("help").stdout
        self.assertTrue(text.startswith("Usage: artex-ctl"))
        self.assertQuiet(text, also=("HEXSTRIKE_", "systemd", "/setup", "SHA-256", "GitHub", "health"))
        self.assertAllPlain(text, allow=("vX.Y.Z",))
        res = self.ctl("frobnicate")
        self.assertEqual(res.returncode, 1)
        self.assertEqual(res.stderr, "Unknown command: frobnicate\n")

    def test_the_script_holds_none_of_the_old_texts(self):
        text = ARTEX.read_text(encoding="utf-8")
        for old in ("within 20s", "health endpoint", "Started and healthy", "journal logs", "=== Health",
                    "Runtime LLM Bridge", "upserted", "mcp_servers schema", "not found; run", "(unreachable)",
                    'echo "$tok"', "ARTEX Console:"):
            self.assertNotIn(old, text)
        self.assertEqual(text.count("journalctl -u \"$ARTEX_SERVICE\" --no-pager -n 80"), 1, "the log, for root")
        self.assertRegex(text, r"cmd_logs\(\) \{\n  need_root logs")


# ----------------------------------------------------------------------------- artex-bootstrap

def shell_function(script: str, name: str) -> str:
    m = re.search(rf"^{re.escape(name)}\(\) \{{\n.*?^\}}\n", script, re.S | re.M)
    if not m:
        raise AssertionError(f"function {name}() not found")
    return m.group(0)


@runs_the_scripts
class ArtexBootstrap(Stage):
    """Its lines go to the system journal, which the desktop user can read."""

    def setUp(self):
        super().setUp()
        self.text = BOOTSTRAP.read_text(encoding="utf-8")
        # The guard is found beside the script: here a link to the one of the source tree.
        self.work = self.tmp / "work"
        self.work.mkdir()
        os.symlink(GUARD, self.work / "spectranox_guard.py")

    def run_functions(self, names, body):
        script = self.work / "run.sh"
        script.write_text("set -euo pipefail\n" + "".join(shell_function(self.text, n) for n in names) + body,
                          encoding="utf-8", newline="\n")
        return self.run_script(script)

    HELPERS = ("log", "spx_hide_secrets", "note_detail", "fail", "run_step")

    def test_every_journal_line_is_a_fixed_plain_line(self):
        lines = re.findall(r'^\s*log "((?:[^"\\]|\\.)*)"', self.text, re.M)
        lines += re.findall(r'^\s*fail \w+ "((?:[^"\\]|\\.)*)"', self.text, re.M)
        lines += re.findall(r'^\s*local \w+_line="((?:[^"\\]|\\.)*)"', self.text, re.M)
        lines += re.findall(r'^\s*local line="((?:[^"\\]|\\.)*)"', self.text, re.M)
        lines += re.findall(r'^\s*echo "\[artex-bootstrap\] ((?:[^"\\]|\\.)*)"', self.text, re.M)
        fixed = [line for line in lines if not re.fullmatch(r"\$[\w*]+", line)]     # "$db_line": a fixed line by its name
        self.assertGreaterEqual(len(fixed), 14, fixed)
        for line in fixed:
            with self.subTest(line=line):
                self.assertNotIn("$", line, "nothing is filled in: no address, path or setting can get into the line")
                assert_plain(line, where="a journal line")
                self.assertNotRegex(line, r"PostgreSQL|Ollama|LLM|config\.json|ERROR")
        # every way to the journal goes through log() or the one echo for a run without root rights
        self.assertEqual(len(re.findall(r">&2", self.text)), 3, "log(), the debug line for root, the not-root line")
        self.assertNotRegex(self.text, r'log "[^"\n]*\$(?!2")')

    def test_a_database_that_does_not_start_is_one_plain_line_in_the_journal(self):
        res = self.run_functions(self.HELPERS + ("ensure_postgres_running",), "ensure_postgres_running\n")
        self.assertEqual(res.returncode, 1)
        self.assertEqual(res.stderr.splitlines(), ["[artex-bootstrap] Starting the database...",
                                                   "[artex-bootstrap] The database ARTEX needs did not start. Restart the computer."])
        self.assertQuiet(res.stdout + res.stderr)
        self.assertDetail("artex database_down PostgreSQL did not become ready on 127.0.0.1:5432")

    def test_a_setup_step_that_fails_keeps_its_own_words_out_of_the_journal(self):
        target = self.tmp / "a-file"
        target.write_text("", encoding="utf-8")
        res = self.run_functions(self.HELPERS, f'run_step folders "The folders could not be prepared." mkdir "{target}/inside"\n'
                                               'echo "not reached"\n')
        self.assertEqual(res.returncode, 1)
        self.assertEqual(res.stderr, "[artex-bootstrap] The folders could not be prepared.\n")
        self.assertEqual(res.stdout, "")
        self.assertDetail("artex folders mkdir", "Not a directory")
        ok = self.run_functions(self.HELPERS, f'run_step folders "x" mkdir "{self.tmp}/made"\necho reached\n')
        self.assertEqual((ok.returncode, ok.stdout, ok.stderr), (0, "reached\n", ""))

    def test_the_slow_engine_line_names_no_address(self):
        self.tool("ollama", "#!%s\nexit 0\n" % BASH)
        res = self.run_functions(self.HELPERS + ("choose_ollama_origin",), "choose_ollama_origin\n", )
        self.assertEqual(res.stdout.strip(), ENGINE, "the address goes to ARTEX, on standard output")
        self.assertEqual(res.stderr, "[artex-bootstrap] The AI engine on this computer did not answer yet; "
                                     "ARTEX uses it as soon as it runs.\n")
        self.assertDetail("artex engine_slow no answer from http://127.0.0.1:11434/api/tags")

    def test_start_settings_that_cannot_be_written_are_one_plain_line(self):
        body = ('ARTEX_CONFIG=/x/config.json ARTEX_JWT_KEY_DIR=/x/keys ARTEX_SKILL_DIR=/x/skills ARTEX_DATA_DIR=/x/data\n'
                'ARTEX_RUNTIME_ENV="%s"\nwrite_runtime_env\necho written\n')
        res = self.run_functions(self.HELPERS + ("write_runtime_env",), body % (self.tmp / "no-such-folder" / "runtime.env"))
        self.assertEqual((res.returncode, res.stdout), (1, ""))
        self.assertEqual(res.stderr, "[artex-bootstrap] ARTEX's start settings could not be saved. Restart the computer.\n")
        self.assertDetail("artex settings_write writing", "no-such-folder/runtime.env failed")
        if IS_ROOT:
            target = self.tmp / "runtime.env"
            res = self.run_functions(self.HELPERS + ("write_runtime_env",), body % target)
            self.assertEqual((res.returncode, res.stdout, res.stderr), (0, "written\n", ""))
            self.assertEqual(target.stat().st_mode & 0o777, 0o600)
            self.assertIn("ARTEX_ADDR=127.0.0.1:8787\n", target.read_text(encoding="utf-8"), "the file itself is as it was")

    def test_run_without_root_rights_it_says_what_to_type(self):
        self.tool("id", STUB_ID_USER.format(bash=BASH))
        res = self.run_script(BOOTSTRAP)
        self.assertEqual(res.returncode, 1)
        self.assertEqual(res.stderr, "[artex-bootstrap] This step is run by the system itself. To start ARTEX, type 'sudo artex-ctl start'.\n")
        assert_plain(res.stderr.strip())
        self.assertNotIn("uid", res.stderr)

    def test_the_start_line_holds_no_address_and_the_settings_go_to_roots_log(self):
        self.assertIn('log "Starting ARTEX."\n  note_detail starting "address ${ARTEX_ADDR', self.text)
        self.assertNotIn("Launching ARTEX", self.text)
        self.assertNotIn("Generated ${ARTEX_CONFIG}", self.text)


# ----------------------------------------------------------------------------- texts put into the OS

def desktop_entries(folder: Path) -> dict:
    out = {}
    for path in sorted(folder.glob("*.desktop")) + sorted(folder.parent.glob("desktop-directories/*.directory")):
        fields = dict(line.split("=", 1) for line in path.read_text(encoding="utf-8").splitlines() if "=" in line)
        out[path.name] = fields
    return out


@runs_the_scripts
class MenuEntries(Stage):
    """apply-hacker-terminal.sh writes the folder 'AI Tools & Frameworks' of the menu."""

    def setUp(self):
        super().setUp()
        self.root = self.tmp / "root"
        self.root.mkdir()
        res = subprocess.run([BASH, str(TERMINAL), str(self.root)], capture_output=True, text=True, timeout=120)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.entries = desktop_entries(self.root / "usr/share/applications")

    def test_the_status_entry_runs_the_plain_status_only(self):
        entry = self.entries["spectranox-ollama-status.desktop"]
        self.assertEqual(entry["Name"], "AI Engine Status")
        self.assertNotIn("systemctl", entry["Exec"], "its output shows the unit's file, process numbers and log lines")
        self.assertIn("'deepseek-ctl status; exec bash'", entry["Exec"])
        self.assertEqual(re.findall(r'--title="([^"]*)"', entry["Exec"]), ["AI Engine Status"])

    def test_what_the_entry_opens_is_plain_when_the_engine_is_down(self):
        command = re.search(r"bash -lc '([^']*)'", self.entries["spectranox-ollama-status.desktop"]["Exec"]).group(1)
        self.assertEqual(command, "deepseek-ctl status; exec bash")
        self.tool("deepseek-ctl", STUB_RUN.format(bash=BASH, script=DEEPSEEK))
        res = subprocess.run([BASH, "-c", command.replace("; exec bash", "")], capture_output=True, text=True, timeout=60,
                             env=self.env())
        self.assertEqual(res.stdout, "")
        self.assertEqual(res.stderr, ENGINE_DOWN + "\n")

    def test_names_and_tooltips_are_plain(self):
        self.assertEqual(len(self.entries), 6)
        for name, fields in self.entries.items():
            for key in ("Name", "Comment"):
                with self.subTest(entry=name, field=key):
                    text = fields[key]
                    self.assertNotRegex(text, r"Ollama|LLM|daemon|runtime|Runtime")
                    assert_plain(text, where=f"{key} of {name}")


LVM_RULE = ('SUBSYSTEM!="block", GOTO="lvm_end"\nLABEL="lvm_scan"\n'
            'ENV{SYSTEMD_READY}="1"\nIMPORT{program}="/sbin/lvm pvscan --cache --listvg --checkcomplete"\nLABEL="lvm_end"\n')
RECORDER = '''#!/usr/bin/env python3
import json, os, sys
here = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(here, "handed-in.jsonl"), "a", encoding="utf-8") as fh:
    fh.write(json.dumps({"args": sys.argv[1:], "detail": sys.stdin.read()}) + "\\n")
'''


@runs_the_scripts
class StartUpImageHook(Stage):
    """The initramfs hook apply-image-rules.sh installs runs inside every kernel update, also
    on an installed system. It used to print a WARNING about "a live boot from this initramfs"."""

    def setUp(self):
        super().setUp()
        self.root = self.tmp / "root"
        (self.root / "etc/initramfs-tools").mkdir(parents=True)
        (self.root / "etc/initramfs-tools/initramfs.conf").write_text("MODULES=most\n", encoding="utf-8")
        res = subprocess.run([BASH, str(IMAGE_RULES), str(self.root)], capture_output=True, text=True, timeout=120)
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.hook = self.root / "etc/initramfs-tools/hooks/spectranox-live-disks"
        self.machine = self.tmp / "machine"
        self.guard_dir = self.machine / "usr/local/lib/spectranox"

    def with_guard(self):
        self.guard_dir.mkdir(parents=True)
        (self.guard_dir / "spectranox_guard.py").write_text(RECORDER, encoding="utf-8")

    def handed_in(self):
        try:
            return [json.loads(line) for line in (self.guard_dir / "handed-in.jsonl").read_text(encoding="utf-8").splitlines()]
        except OSError:
            return []

    def run_hook(self, dest):
        return subprocess.run(["sh", str(self.hook)], capture_output=True, text=True, timeout=60,
                              env=dict(os.environ, DESTDIR=str(dest), SPECTRANOX_TEST_ROOT=str(self.machine)))

    def changed_layout(self):
        dest = self.tmp / "other-layout"
        rule = dest / "usr/lib/udev/rules.d/69-lvm.rules"
        rule.parent.mkdir(parents=True)
        rule.write_text(LVM_RULE.replace('LABEL="lvm_scan"', 'LABEL="lvm_probe"'), encoding="utf-8")
        return dest

    def moved_rule(self):
        dest = self.tmp / "rule-moved"
        (dest / "usr/sbin").mkdir(parents=True)
        (dest / "usr/sbin/lvm").write_text("", encoding="utf-8")
        return dest

    def test_nothing_is_printed_into_a_kernel_update(self):
        self.with_guard()
        for dest in (self.changed_layout(), self.moved_rule()):
            res = self.run_hook(dest)
            self.assertEqual((res.returncode, res.stdout, res.stderr), (0, "", ""), dest.name)

    def test_what_it_found_is_handed_to_roots_log_on_standard_input(self):
        self.with_guard()
        self.run_hook(self.changed_layout())
        self.run_hook(self.moved_rule())
        first, second = self.handed_in()
        self.assertEqual(first["args"], ["detail-log", "start-up-image", "lvm_rule_layout"])
        self.assertEqual(second["args"], ["detail-log", "start-up-image", "lvm_rule_missing"])
        for record in (first, second):
            self.assertIn("spectranox-live-disks", record["detail"])
            # true on an installed system too: it says when the finding matters, and that it does not here
            self.assertIn("only when this initramfs is used to start from a live disk", record["detail"])
            self.assertIn("A system installed on a disk is not affected.", record["detail"])

    def test_without_the_guard_it_is_silent_and_still_never_fails(self):
        for dest in (self.changed_layout(), self.moved_rule()):
            res = self.run_hook(dest)
            self.assertEqual((res.returncode, res.stdout, res.stderr), (0, "", ""))
        self.assertEqual(self.handed_in(), [])

    def test_a_rule_as_packaged_gets_the_condition_and_nothing_is_reported(self):
        self.with_guard()
        dest = self.tmp / "packaged"
        rule = dest / "usr/lib/udev/rules.d/69-lvm.rules"
        rule.parent.mkdir(parents=True)
        rule.write_text(LVM_RULE, encoding="utf-8")
        res = self.run_hook(dest)
        self.assertEqual((res.returncode, res.stdout, res.stderr), (0, "", ""))
        self.assertIn('ENV{boot}=="live", GOTO="lvm_end"', rule.read_text(encoding="utf-8"))
        self.assertEqual(self.handed_in(), [])

    @as_root
    def test_the_real_guard_takes_the_line_as_the_hook_hands_it_in(self):
        res = subprocess.run("printf '%s' 'the rule is not laid out as expected' | python3 \"$GUARD\" detail-log start-up-image lvm_rule_layout",
                             shell=True, capture_output=True, text=True, timeout=60, env=self.env(GUARD=str(GUARD)))
        self.assertEqual((res.returncode, res.stdout, res.stderr), (0, "", ""))
        self.assertDetail("start-up-image lvm_rule_layout the rule is not laid out as expected")


@runs_the_scripts
class HookTexts(Stage):
    """The login message, a menu tooltip and the engine's name at start-up (hooks 0100, 0200, 0300)."""

    SIZE = re.compile(r"(?<![\w.])\d+(?:\.\d+)?b\b")

    def motd(self):
        text = (HOOKS / "0100-rebrand-os.hook.chroot").read_text(encoding="utf-8")
        body = re.search(r"cat > /etc/motd <<EOF\n(.*?)\nEOF\n", text, re.S).group(1)
        return (body.replace("${OS_PRETTY_NAME}", "Spectranox Security OS 1.0")
                    .replace("${OS_HOMEPAGE#https://}", "spectranox.in/securityos"))

    def tooltip(self):
        text = (HOOKS / "0200-xfce-theme.hook.chroot").read_text(encoding="utf-8")
        entry = re.search(r"cat > /usr/share/applications/spectranox-deepseek\.desktop <<EOF\n(.*?)\nEOF\n", text, re.S).group(1)
        return dict(line.split("=", 1) for line in entry.splitlines() if "=" in line)["Comment"]

    def test_every_size_the_login_message_and_the_tooltip_offer_is_taken_by_the_command(self):
        for where, text in (("login message", self.motd()), ("tooltip", self.tooltip())):
            sizes = sorted(set(self.SIZE.findall(text)))
            self.assertEqual(sizes, ["1.5b", "7b", "8b"], where)
            for size in sizes:
                res = self.run_script(DEEPSEEK, "use", size)
                self.assertEqual((res.returncode, res.stderr), (0, ""), f"{where} offers {size}")
        self.assertEqual(self.run_script(DEEPSEEK, "use", "14b").returncode, 1, "the size both used to offer")

    def test_every_command_of_the_login_message_exists(self):
        commands = re.findall(r"^    (deepseek-ctl \w+)", self.motd(), re.M)
        self.assertEqual(len(commands), 5)
        usage = self.run_script(DEEPSEEK, "help").stdout
        for command in commands:
            self.assertIn("  " + command, usage)

    def test_the_login_message_is_plain(self):
        text = self.motd()
        self.assertNotRegex(text, r"Ollama|VRAM|DeepSeek|tier|Tier|Standalone|Workstation \+")
        self.assertAllPlain(text.replace("=", "").replace("-" * 68, ""),
                            allow=("spectranox.in/securityos/documentation", "spectranox.in/securityos/support"))

    def test_the_tooltip_is_plain(self):
        text = self.tooltip()
        self.assertNotRegex(text, r"LLM|DeepSeek-R1|14b")
        assert_plain(text)

    def test_the_engines_start_up_line_is_plain(self):
        text = (HOOKS / "0300-install-ollama-deepseek.hook.chroot").read_text(encoding="utf-8")
        unit = re.search(r"cat > /etc/systemd/system/ollama\.service <<'EOF'\n(.*?)\nEOF\n", text, re.S).group(1)
        self.assertEqual(re.findall(r"^Description=(.*)$", unit, re.M), ["AI engine"])
        assert_plain("AI engine")
        self.assertIn("ExecStart=/usr/local/bin/ollama serve", unit, "only the text changed")


class StartPage(unittest.TestCase):
    """The browsers' start page is shipped as it is: View page source shows all of it."""

    def test_the_page_holds_no_note_about_the_inside_of_the_os(self):
        page = HOMEPAGE.read_text(encoding="utf-8")
        self.assertNotIn("<!--", page, "a comment ships with the page")
        for piece in ("/etc/", "/usr/", "guard.json", "apply-debranding", "debrand"):
            self.assertNotIn(piece, page)
        self.assertIn("<title>Spectranox Security OS</title>", page)
        self.assertIn("@VERSION@", page, "the rest of the page is as it was")


class Notifier(unittest.TestCase):
    """The pop-ups under the top bar: read for this work, nothing had to change. Kept that way."""

    def test_no_caught_error_is_turned_into_text(self):
        source = NOTIFIER.read_text(encoding="utf-8")
        self.assertEqual(exception_text_uses(source), [])
        self.assertNotRegex(source, r"traceback\.|print_exc|str\(e(?:xc|rr)?\)")

    def test_its_own_fixed_texts_are_plain(self):
        source = NOTIFIER.read_text(encoding="utf-8")
        title = re.search(r'^DEFAULT_TITLE = "([^"]+)"', source, re.M)
        self.assertIsNotNone(title)
        assert_plain(title.group(1))
        for text in re.findall(r'"(?:title|body)": "([^"]+)"', source):
            assert_plain(text, where="a sample pop-up")
        self.assertEqual(problems_in(re.search(r'description="([^"]+)"', source).group(1)), [])


if __name__ == "__main__":
    unittest.main()
