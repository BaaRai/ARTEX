"""The AI engine, ARTEX and its database start when they are first used, and a command
that waits for one of them says how far it is.

  - the AI command: the first request after a start of the computer wakes the engine;
    instead of "AI is offline" the wait is shown with a percentage (spectranox-cli.py);
  - artex-ctl: starting ARTEX shows a percentage on a terminal and nothing elsewhere.

Run from llm/:  python3 -m unittest test_ai_engine_on_demand
"""

import importlib.util
import io
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
ARTEX_CTL = HERE / "artex-ctl.sh"


def load_cli():
    spec = importlib.util.spec_from_file_location(f"spectranox_cli_{uuid.uuid4().hex[:8]}", HERE / "spectranox-cli.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class Terminal(io.StringIO):
    def isatty(self):
        return True


class EngineStartsOnFirstUse(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cli = load_cli()

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="engine-door-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.door = self.tmp / "spectranox-ai-door.socket"
        self.note = self.tmp / "cache" / "ai-engine-start-seconds"
        for name, value in (("_ENGINE_DOOR", self.door), ("_ENGINE_START_NOTE", self.note),
                            ("_ai_gate_message", lambda: ""), ("_active_backend", lambda: None)):
            patcher = mock.patch.object(self.cli, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.clock = [0.0]
        for target, value in (("monotonic", lambda: self.clock[0]), ("sleep", self.sleep)):
            patcher = mock.patch.object(self.cli.time, target, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def sleep(self, seconds):
        self.clock[0] += seconds

    def engine(self, ready_after):
        """An engine that answers once that many seconds have passed; every failed try costs 1 s."""
        def answer(url, timeout=0, **_kw):
            if self.clock[0] < ready_after:
                self.clock[0] += 1.0
                raise TimeoutError("timed out")
            if url.endswith("/api/version"):
                return {"version": "9.9"}
            return {"models": [{"name": "spectranox-security-ai:latest"}]}
        return mock.patch.object(self.cli, "_http_json", answer)

    def test_only_this_computers_own_engine_behind_its_door_is_waited_for(self):
        self.assertFalse(self.cli._engine_starts_on_demand("http://127.0.0.1:11434"), "no door on this computer")
        self.door.write_text("[Socket]\n", encoding="utf-8")
        self.assertTrue(self.cli._engine_starts_on_demand("http://127.0.0.1:11434"))
        self.assertTrue(self.cli._engine_starts_on_demand("http://localhost:11434/"))
        self.assertFalse(self.cli._engine_starts_on_demand("http://10.0.2.2:11434"), "another machine: not ours to wake")
        self.assertFalse(self.cli._engine_starts_on_demand("http://127.0.0.1:8080"))

    def test_the_first_request_waits_with_a_percentage_instead_of_saying_offline(self):
        self.door.write_text("[Socket]\n", encoding="utf-8")
        screen = Terminal()
        with self.engine(ready_after=6.0), mock.patch.object(self.cli.sys, "stderr", screen):
            ok, models, version = self.cli.probe_ollama("http://127.0.0.1:11434", timeout=2.5)
        self.assertEqual((ok, models, version), (True, ["spectranox-security-ai:latest"], "9.9"))
        shown = screen.getvalue()
        steps = [int(part.split("%")[0].split()[-1]) for part in shown.split("\r") if "%" in part]
        self.assertGreaterEqual(len(steps), 3, shown)
        self.assertEqual(steps, sorted(steps), "the percentage never goes back")
        self.assertEqual(steps[-1], 100)
        self.assertTrue(all(step <= 99 for step in steps[:-1]), "100 only when the engine has answered")
        self.assertIn("Starting the AI engine...", shown)
        self.assertTrue(shown.endswith("100%  ready\r\033[K"))   # full, then the line is cleared
        for word in ("Ollama", "ollama", "11434", "127.0.0.1", "http", "socket", "systemd"):
            self.assertNotIn(word, shown, "plain words only on the screen")
        self.assertAlmostEqual(float(self.note.read_text(encoding="utf-8")), 6.0, delta=1.5,
                               msg="how long it took is kept: the next percentage is measured against it")

    def test_the_percentage_is_measured_against_the_last_start_and_stops_at_99(self):
        self.door.write_text("[Socket]\n", encoding="utf-8")
        self.note.parent.mkdir(parents=True)
        self.note.write_text("4.0\n", encoding="utf-8")
        screen = Terminal()
        with self.engine(ready_after=20.0), mock.patch.object(self.cli.sys, "stderr", screen):
            self.cli._wait_for_engine("http://127.0.0.1:11434")
        steps = [int(part.split("%")[0].split()[-1]) for part in screen.getvalue().split("\r") if "%" in part]
        self.assertIn(99, steps, "longer than last time: it waits at 99, it does not claim to be done")
        self.assertEqual(steps.count(100), 1)

    def test_without_a_terminal_one_plain_line_is_written(self):
        self.door.write_text("[Socket]\n", encoding="utf-8")
        out = io.StringIO()
        with self.engine(ready_after=3.0), mock.patch.object(self.cli.sys, "stderr", out):
            self.assertTrue(self.cli.probe_ollama("http://127.0.0.1:11434")[0])
        self.assertEqual(out.getvalue().count("\n"), 1)
        self.assertNotIn("\r", out.getvalue())
        self.assertIn("Starting the AI engine", out.getvalue())

    def test_an_engine_that_never_comes_is_given_up_on_and_reported_as_before(self):
        self.door.write_text("[Socket]\n", encoding="utf-8")
        screen = Terminal()
        with self.engine(ready_after=10_000.0), mock.patch.object(self.cli.sys, "stderr", screen):
            self.assertEqual(self.cli.probe_ollama("http://127.0.0.1:11434"), (False, [], ""))
        self.assertLess(self.clock[0], self.cli._ENGINE_WAIT_LONGEST + 10)
        self.assertNotIn("100%", screen.getvalue())
        self.assertFalse(self.note.exists())

    def test_an_engine_elsewhere_is_not_waited_for(self):
        with self.engine(ready_after=5.0):
            self.assertEqual(self.cli.probe_ollama("http://127.0.0.1:11434"), (False, [], ""), "no door: as before")
        self.assertLess(self.clock[0], 2.0)


@unittest.skipUnless(shutil.which("bash") and os.name == "posix", "needs bash on Linux")
class ArtexStartShowsHowFarItIs(unittest.TestCase):
    def wait(self, ready_after, tries, what):
        tmp = Path(tempfile.mkdtemp(prefix="artex-wait-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        text = ARTEX_CTL.read_text(encoding="utf-8").replace("\r\n", "\n")
        function = text[text.index("wait_healthy() {"):]
        function = function[:function.index("\n}\n") + 3]
        script = tmp / "wait.sh"
        script.write_text("n=0\nis_healthy() { n=$((n + 1)); [ \"$n\" -gt %d ]; }\nsleep() { :; }\n%s\nwait_healthy %d %s\n"
                          % (ready_after, function, tries, what), encoding="utf-8")
        return subprocess.run(["bash", script.as_posix()], capture_output=True, text=True)

    def test_nothing_is_written_where_there_is_no_terminal(self):
        run = self.wait(3, 10, '"Starting ARTEX"')
        self.assertEqual((run.returncode, run.stdout, run.stderr), (0, "", ""))
        self.assertEqual(self.wait(50, 10, '"Starting ARTEX"').returncode, 1)

    def test_on_a_terminal_the_wait_is_shown_and_ends_at_100_only_when_artex_answers(self):
        text = ARTEX_CTL.read_text(encoding="utf-8")
        self.assertIn('wait_healthy 150 "Starting ARTEX"', text, "a first start sets the database up: it is given 75 seconds")
        self.assertIn("printf '\\r%s... %3d%%  ' \"$what\" \"$pct\" >&2", text)
        self.assertIn("(( pct > 99 )) && pct=99", text)
        self.assertIn("printf '\\r%s... 100%%  ready\\n' \"$what\" >&2", text)
        if not shutil.which("script"):
            self.skipTest("needs script(1) for a terminal")
        tmp = Path(tempfile.mkdtemp(prefix="artex-tty-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        function = text.replace("\r\n", "\n")
        function = function[function.index("wait_healthy() {"):]
        function = function[:function.index("\n}\n") + 3]
        (tmp / "wait.sh").write_text("n=0\nis_healthy() { n=$((n + 1)); [ \"$n\" -gt 4 ]; }\nsleep() { :; }\n%s\n"
                                     "wait_healthy 10 'Starting ARTEX'\n" % function, encoding="utf-8")
        run = subprocess.run(["script", "-qec", f"bash {tmp / 'wait.sh'}", "/dev/null"], capture_output=True, text=True)
        shown = run.stdout
        self.assertIn("Starting ARTEX...", shown)
        self.assertIn("100%  ready", shown)
        steps = [int(n) for n in re.findall(r"(\d+)%", shown)]
        self.assertEqual(steps, sorted(steps))
        self.assertEqual(steps[-1], 100)
        self.assertTrue(all(step <= 99 for step in steps[:-1]))


if __name__ == "__main__":
    unittest.main(verbosity=2)
