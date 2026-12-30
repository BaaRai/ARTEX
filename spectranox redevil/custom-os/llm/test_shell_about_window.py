#!/usr/bin/env python3
"""The About window of the desktop shell (live-build/home-ui/spectranox-shell.py) names the
kernel's version without the name of the base system, however the kernel carries it.

The shell needs GTK and a display; only the one function is taken out of the file and run."""
import ast
import os
import re
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from plain_text_checks import assert_plain                                          # noqa: E402

SHELL = Path(os.environ.get("SPECTRANOX_SHELL_FILE")
             or HERE / ".." / "live-build" / "home-ui" / "spectranox-shell.py")


def kernel_version_function():
    source = SHELL.read_text(encoding="utf-8")
    tree = ast.parse(source)
    nodes = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name in ("kernel_version",
                                                                                   "_kernel_release")]
    space = {"re": re, "os": os}
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(SHELL), "exec"), space)    # noqa: S102
    return space["kernel_version"]


class TheKernelLineOfTheAboutWindow(unittest.TestCase):
    def setUp(self):
        self.kernel_version = kernel_version_function()

    def test_the_base_systems_name_is_taken_out_however_it_is_written(self):
        for release, shown in (("7.2.15+kali-amd64", "7.2.15-amd64"), ("5.10.0-kali7-amd64", "5.10.0-amd64"),
                               ("6.12.38+kali1-amd64", "6.12.38-amd64"), ("6.8.11-KALI2-arm64", "6.8.11-arm64"),
                               ("6.1.0-kali", "6.1.0"), ("6.12.9-amd64", "6.12.9-amd64"),
                               ("6.1.0-18-amd64", "6.1.0-18-amd64"), ("6.5.0+debian1-amd64", "6.5.0-amd64"),
                               ("6.6.9.kali3", "6.6.9")):
            with self.subTest(release=release):
                said = self.kernel_version(release)
                self.assertEqual(said, shown)
                self.assertNotRegex(said.lower(), r"kali|offsec|debian")
                assert_plain("Kernel " + said)

    def test_nothing_but_the_signs_of_a_version_is_shown(self):
        self.assertEqual(self.kernel_version("6.1.0 (builder@host) /usr/src #1 SMP"), "6.1.0builderhostusrsrc1SMP")
        self.assertEqual(self.kernel_version("kali"), "unknown")
        self.assertEqual(self.kernel_version("\u202e<b>"), "b")
        self.assertLessEqual(len(self.kernel_version("9" * 500)), 48)
        self.assertTrue(self.kernel_version())                  # the kernel of the machine the test runs on

    def test_the_window_uses_it(self):
        self.assertIn('dlg.set_comments("Kernel %s" % kernel_version())', SHELL.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
