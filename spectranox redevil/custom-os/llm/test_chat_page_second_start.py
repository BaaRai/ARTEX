#!/usr/bin/env python3
"""The Spectranox AI page, started a second time while it runs (a second click on its menu
entry), shows the running page again. Seen on a real start (2026-12-31): the second start
ended with an error text and opened nothing."""
from __future__ import annotations

import importlib.util
import io
import os
import socket
import stat
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent


def load():
    spec = importlib.util.spec_from_file_location("spectranox_chat_second_start", HERE / "spectranox-chat.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@unittest.skipUnless(os.name == "posix", "the note's owner and mode are checked as on the OS")
class SecondStartTests(unittest.TestCase):
    def setUp(self):
        self.chat = load()
        self.run_dir = tempfile.mkdtemp(prefix="sx-chat-run-")
        self.addCleanup(__import__("shutil").rmtree, self.run_dir, True)
        self.env = mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": self.run_dir})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.taken = socket.socket()
        self.taken.bind(("127.0.0.1", 0))
        self.taken.listen(1)
        self.addCleanup(self.taken.close)
        self.port = self.taken.getsockname()[1]
        parts = (object(), object(), None, mock.Mock(), False)
        self.parts = mock.patch.object(self.chat, "build_page_parts", return_value=parts)
        self.parts.start()
        self.addCleanup(self.parts.stop)
        self.gate = mock.patch.object(self.chat, "PlanGate", return_value=None)
        self.gate.start()
        self.addCleanup(self.gate.stop)

    def start_again(self, *more):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err), mock.patch("webbrowser.open") as opened:
            rc = self.chat.main(["--port", str(self.port), *more])
        return rc, out.getvalue(), err.getvalue(), opened

    def test_the_running_page_is_shown_again(self):
        url = f"http://127.0.0.1:{self.port}/?token=abc"
        self.chat._note_page_address(url)
        note = Path(self.run_dir) / "spectranox-chat.url"
        self.assertEqual(stat.S_IMODE(note.stat().st_mode), 0o600)
        rc, out, err, opened = self.start_again("--open")
        self.assertEqual((rc, err), (0, ""))
        self.assertIn(self.chat.MSG_PAGE_ALREADY_OPEN, out)
        opened.assert_called_once_with(url)
        rc, _out, _err, opened = self.start_again()          # without --open: said, nothing opened
        self.assertEqual(rc, 0)
        opened.assert_not_called()

    def test_without_a_note_it_says_so_in_plain_words(self):
        rc, out, err, opened = self.start_again("--open")
        self.assertEqual(rc, 1)
        self.assertEqual(err.strip(), self.chat.MSG_PAGE_BUSY)
        opened.assert_not_called()
        for text in (out, err):
            self.assertNotRegex(text, r"Traceback|OSError|Errno|socketserver|/usr/")

    def test_a_note_others_could_write_or_with_another_address_is_not_used(self):
        note = Path(self.run_dir) / "spectranox-chat.url"
        note.write_text(f"http://127.0.0.1:{self.port}/?token=abc\n")
        os.chmod(note, 0o644)
        self.assertEqual(self.chat._noted_page_address(), "")
        os.chmod(note, 0o600)
        self.assertTrue(self.chat._noted_page_address())
        note.write_text("https://example.com/\n")
        os.chmod(note, 0o600)
        self.assertEqual(self.chat._noted_page_address(), "")
        self.chat._note_page_address("")
        self.assertFalse(note.exists())


if __name__ == "__main__":
    unittest.main()
