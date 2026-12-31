#!/usr/bin/env python3
"""The quick starter of the spectranox command (live-build/home-ui/fast-start/spectranox-fast):
it may make the command faster, never different."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
LB = HERE.parent / "live-build"
STARTER = LB / "home-ui" / "fast-start" / "spectranox-fast"
SCRIPTS = LB / "scripts"

PROGRAM = '''import sys, os
print("name", __name__)
print("file", __file__)
print("argv", sys.argv)
print("path0", sys.path[0])
print("main", sys.modules["__main__"].__file__)
print("left", sorted(k for k in globals() if not k.startswith("__") and k not in ("sys", "os")))
if "--boom" in sys.argv:
    raise RuntimeError("from the program")
sys.exit(7)
'''


@unittest.skipUnless(os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() != 0,
                     "run as an ordinary user: root takes no paths from the environment")
class StarterTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="sx-fast-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.prog = self.tmp / "prog.py"
        self.prog.write_text(PROGRAM, encoding="utf-8")
        self.copy = self.tmp / "fast" / "prog.code"
        self.env = dict(os.environ, SPECTRANOX_FAST_REAL=str(self.prog), SPECTRANOX_FAST_COPY=str(self.copy))
        self.env.pop("SPECTRANOX_FAST_BUILD", None)

    def run_it(self, *args, build=False):
        env = dict(self.env, SPECTRANOX_FAST_BUILD="1") if build else self.env
        return subprocess.run([sys.executable, str(STARTER), *args], env=env, capture_output=True, text=True, timeout=60)

    def plain(self, *args):
        return subprocess.run([sys.executable, str(self.prog), *args], capture_output=True, text=True, timeout=60)

    def test_with_and_without_the_prepared_copy_the_program_runs_exactly_as_started_by_python(self):
        want = self.plain("a", "b c")
        self.assertEqual(want.returncode, 7)
        without = self.run_it("a", "b c")
        self.assertEqual((without.returncode, without.stdout, without.stderr), (7, want.stdout, want.stderr))
        self.assertFalse(self.copy.exists(), "an ordinary user's start makes no copy")
        made = self.run_it(build=True)
        self.assertEqual((made.returncode, made.stdout.strip()), (0, "spectranox: the prepared copy was made"))
        self.assertEqual(self.run_it(build=True).stdout.strip(), "spectranox: the prepared copy is current")
        self.assertEqual(self.copy.stat().st_mode & 0o777, 0o644)
        fast = self.run_it("a", "b c")
        self.assertEqual((fast.returncode, fast.stdout, fast.stderr), (7, want.stdout, want.stderr))
        self.assertIn("left []", fast.stdout, "nothing of the starter is left in the program's names")

    def test_it_really_runs_the_copy_and_an_error_names_the_program(self):
        self.run_it(build=True)
        self.prog.chmod(0o644)
        # proof that the copy is what runs: with the same stamp but other code inside, that code runs
        import marshal
        head = self.copy.read_bytes().split(b"\n", 1)[0] + b"\n"
        self.copy.write_bytes(head + marshal.dumps(compile("print('from the copy')", str(self.prog), "exec")))
        self.assertEqual(self.run_it().stdout.strip(), "from the copy")
        self.run_it(build=False)
        self.copy.unlink()
        self.run_it(build=True)
        boom = self.run_it("--boom")
        self.assertEqual(boom.returncode, 1)
        self.assertIn(f'File "{self.prog}", line 9', boom.stderr)
        self.assertIn("RuntimeError: from the program", boom.stderr)

    def test_a_copy_that_is_stale_damaged_or_open_to_others_is_never_run(self):
        import marshal
        self.run_it(build=True)
        marker = marshal.dumps(compile("print('WRONG: the copy ran')", "x", "exec"))
        head = self.copy.read_bytes().split(b"\n", 1)[0] + b"\n"

        def poisoned():
            self.copy.write_bytes(head + marker)
            os.chmod(self.copy, 0o644)

        # the program changed after the copy was made
        poisoned()
        self.prog.write_text(PROGRAM.replace("sys.exit(7)", "sys.exit(8)"), encoding="utf-8")
        res = self.run_it()
        self.assertEqual(res.returncode, 8)
        self.assertNotIn("WRONG", res.stdout)
        # others may write the copy, or its folder
        self.prog.write_text(PROGRAM, encoding="utf-8")
        poisoned()
        self.assertIn("WRONG", self.run_it().stdout, "(the poisoned copy does run while it counts as current)")
        os.chmod(self.copy, 0o666)
        self.assertNotIn("WRONG", self.run_it().stdout)
        os.chmod(self.copy, 0o644)
        os.chmod(self.copy.parent, 0o777)
        self.assertNotIn("WRONG", self.run_it().stdout)
        os.chmod(self.copy.parent, 0o755)
        # a link in its place, a damaged body, an empty file
        target = self.tmp / "elsewhere.code"
        target.write_bytes(head + marker)
        self.copy.unlink()
        self.copy.symlink_to(target)
        self.assertNotIn("WRONG", self.run_it().stdout)
        self.copy.unlink()
        for body in (head + b"not a code object", b"", head):
            self.copy.write_bytes(body)
            res = self.run_it()
            self.assertEqual((res.returncode, res.stderr), (7, ""), body[:30])
        # no program at all: no error text of the starter's own
        self.prog.unlink()
        gone = self.run_it()
        self.assertNotEqual(gone.returncode, 0)
        self.assertNotIn("spectranox-fast", gone.stderr.replace(str(STARTER), ""))

    def test_the_installer_puts_it_in_front_of_the_command_and_is_wired_everywhere(self):
        root = self.tmp / "root"
        (root / "usr/local/bin").mkdir(parents=True)
        script = self.tmp / "apply.sh"
        script.write_text(SCRIPTS.joinpath("apply-fast-start.sh").read_text(encoding="utf-8").replace("\r\n", "\n"), encoding="utf-8", newline="\n")
        env = dict(os.environ, HOME_UI=str(LB / "home-ui"))
        res = subprocess.run(["bash", str(script), str(root)], env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("skipped", res.stdout)
        self.assertFalse((root / "usr/local/sbin/spectranox").exists())
        (root / "usr/local/bin/spectranox").write_text(PROGRAM, encoding="utf-8")
        for _ in range(2):
            res = subprocess.run(["bash", str(script), str(root)], env=env, capture_output=True, text=True, timeout=60)
            self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual((root / "usr/local/sbin/spectranox").read_bytes(), STARTER.read_bytes().replace(b"\r\n", b"\n"))
        self.assertTrue(os.access(root / "usr/local/sbin/spectranox", os.X_OK))
        self.assertEqual(os.readlink(root / "etc/systemd/system/timers.target.wants/spectranox-fast-start.timer"),
                         "../spectranox-fast-start.timer")
        unit = (root / "etc/systemd/system/spectranox-fast-start.service").read_text()
        self.assertIn("Environment=SPECTRANOX_FAST_BUILD=1", unit)
        self.assertIn("ExecStart=/usr/bin/python3 /usr/local/sbin/spectranox", unit)
        self.assertNotIn("WantedBy", unit, "only its timer starts it: nothing is added to the start-up itself")
        for name in ("patch-iso-packages.sh", "patch-iso-terminal-ai.sh", "build-iso.sh", "make-dev-disk.sh"):
            self.assertIn("apply-fast-start.sh", SCRIPTS.joinpath(name).read_text(encoding="utf-8"), name)
        self.assertIn("list usr/local/sbin -maxdepth 1 -type f -name 'spectranox'",
                      SCRIPTS.joinpath("sign-manifest.sh").read_text(encoding="utf-8"), "the starter is a signed file")


if __name__ == "__main__":
    unittest.main()
