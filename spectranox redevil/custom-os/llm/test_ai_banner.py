#!/usr/bin/env python3
"""The AI terminal's start-up branding banner (owner change 6, Excel 2026-12-25).

The owner wanted the `spectranox` terminal to open like Metasploit's msfconsole or
the SET toolkit: a large SPECTRANOX, a tagline, and an aligned block with the tool
counts, company and website, with the one-line status kept underneath. These tests
pin that it holds the name, tagline, both tool lines, the company and the website;
that colour, no-colour and ASCII-only modes are clean; and that nothing is wider
than 80 columns.
"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import os
import re
import sys
import unittest
from pathlib import Path
from unittest import mock

LLM_DIR = Path(__file__).resolve().parent
if str(LLM_DIR) not in sys.path:
    sys.path.insert(0, str(LLM_DIR))

import spectranox_defaults as defaults  # noqa: E402


def _load_cli():
    spec = importlib.util.spec_from_file_location(
        "spectranox_cli_banner_under_test", LLM_DIR / "spectranox-cli.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


cli = _load_cli()

ANSI = re.compile(r"\x1b\[[0-9;]*m")


def strip_ansi(text: str) -> str:
    return ANSI.sub("", text)


class TestBrandDefaults(unittest.TestCase):
    def test_release_date_and_brand_constants_exist(self):
        self.assertEqual(defaults.RELEASE_DATE, "2026-12-25")
        self.assertEqual(defaults.BRAND_NAME, "SPECTRANOX")
        self.assertEqual(defaults.BRAND_TAGLINE, "SECURITY OS v1.0")
        self.assertEqual(defaults.BRAND_TOOLS_LINE, "2,000+ Security Tools")
        self.assertEqual(defaults.BRAND_AI_TOOLS_LINE, "79 AI Automation Tools")
        self.assertEqual(defaults.BRAND_COMPANY, "Skills Uprise Spectranox Technologies Pvt Ltd")
        self.assertEqual(defaults.BRAND_WEBSITE, "spectranox.in")


class TestBannerContent(unittest.TestCase):
    def _plain(self, **kw):
        return "\n".join(strip_ansi(ln) for ln in cli.build_brand_banner(**kw))

    def test_holds_name_tagline_counts_company_website(self):
        text = self._plain(use_color=False, ascii_only=True, width=80)
        # The name is drawn in block letters; the first row of S/P/E/... is "#####".
        self.assertIn("#####", text)
        self.assertIn("SECURITY OS v1.0", text)
        self.assertIn("2,000+ Security Tools", text)
        self.assertIn("79 AI Automation Tools", text)
        self.assertIn("Skills Uprise Spectranox Technologies Pvt Ltd", text)
        self.assertIn("spectranox.in", text)

    def test_uses_the_release_date(self):
        text = self._plain(use_color=False, ascii_only=True, width=80)
        self.assertIn("2026-12-25", text)

    def test_block_letters_render_all_five_rows(self):
        # At width 70 there is no room for the hooded figure, so the wordmark rows
        # stand alone and are pure block letters.
        lines = [strip_ansi(ln) for ln in cli.build_brand_banner(
            use_color=False, ascii_only=True, width=70)]
        hash_rows = [ln for ln in lines if ln.strip() and set(ln.strip()) <= {"#", " "}]
        self.assertGreaterEqual(len(hash_rows), 5)


class TestBannerColourModes(unittest.TestCase):
    def test_colour_mode_has_ansi_codes(self):
        out = "".join(cli.build_brand_banner(use_color=True, ascii_only=False, width=80))
        self.assertIn("\x1b[", out)
        # The wordmark is now SPECTRA in white and NOX in red (no longer green).
        self.assertIn("38;2;240;242;248", out)  # white SPECTRA
        self.assertIn("38;2;255;43;43", out)    # red NOX
        self.assertNotIn("\x1b[1;92m", out)     # the old green wordmark is gone

    def test_no_colour_mode_has_no_ansi_codes(self):
        out = "".join(cli.build_brand_banner(use_color=False, ascii_only=False, width=80))
        self.assertNotIn("\x1b", out)

    def test_ascii_only_is_pure_ascii(self):
        out = "".join(cli.build_brand_banner(use_color=False, ascii_only=True, width=80))
        self.assertTrue(out.isascii(), "ASCII fallback must not emit non-ASCII characters")
        self.assertNotIn("\u2588", out)   # the hooded figure degrades to plain ASCII
        self.assertNotIn("\u2502", out)

    def test_utf8_mode_uses_block_art_and_rule(self):
        out = "".join(cli.build_brand_banner(use_color=False, ascii_only=False, width=80))
        self.assertIn("\u2588", out)  # the hooded figure's block art
        self.assertIn("\u2500", out)  # the thin rule under the tagline

    def test_ascii_fallback_still_clean_with_colour(self):
        out = "".join(cli.build_brand_banner(use_color=True, ascii_only=True, width=80))
        self.assertTrue(strip_ansi(out).isascii())


class TestBannerWidth(unittest.TestCase):
    def test_never_wider_than_80_columns(self):
        for w in (80, 100, 70, 61, 60, 40, 24):
            for ascii_only in (True, False):
                lines = cli.build_brand_banner(use_color=True, ascii_only=ascii_only, width=w)
                for ln in lines:
                    self.assertLessEqual(len(strip_ansi(ln)), 80,
                                         f"line wider than 80 at width={w}: {strip_ansi(ln)!r}")

    def test_fits_requested_width(self):
        for w in (80, 70, 61, 50, 40, 30):
            lines = cli.build_brand_banner(use_color=False, ascii_only=True, width=w)
            for ln in lines:
                self.assertLessEqual(len(ln), w,
                                     f"line wider than width {w}: {ln!r}")

    def test_narrow_terminal_does_not_break_the_art(self):
        # Too narrow for the block letters: the name drops to one line, nothing wraps.
        lines = [strip_ansi(ln) for ln in cli.build_brand_banner(
            use_color=False, ascii_only=True, width=30)]
        self.assertIn("SPECTRANOX", "\n".join(lines))


class TestPrintBanner(unittest.TestCase):
    """The whole start-up output: branding block plus the one-line status kept under it."""

    def _run(self, model="demo"):
        out = io.StringIO()
        with mock.patch.object(cli, "_route_banner_note", return_value=""), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            cli.print_banner("http://10.0.2.2:11434", "0.5", model, [])
        return strip_ansi(out.getvalue())

    def test_status_line_is_kept_under_the_banner(self):
        text = self._run("spectranox-security-ai:7b")
        self.assertIn("AI ready: spectranox-security-ai:7b", text)
        self.assertIn("mode:", text)
        self.assertIn("/help", text)

    def test_banner_appears_before_the_status_line(self):
        text = self._run("demo")
        self.assertIn("SECURITY OS v1.0", text)
        self.assertLess(text.index("SECURITY OS v1.0"), text.index("AI ready: demo"))

    def test_does_not_leak_the_ai_address(self):
        text = self._run("demo")
        for secret in ("10.0.2.2", "11434", "http://"):
            self.assertNotIn(secret, text, secret)

    def test_no_model_shows_warning_bar_not_ready_line(self):
        out = io.StringIO()
        with mock.patch.object(cli, "_route_banner_note", return_value=""), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            cli.print_banner("http://10.0.2.2:11434", "0.5", None, [])
        text = strip_ansi(out.getvalue())
        self.assertIn("No model selected. Add a model in Settings > AI.", text)
        self.assertIn("mode:", text)
        self.assertNotIn("AI ready", text)


class TestWarningBarAndPrompt(unittest.TestCase):
    """The red warning bar (shown only with no model) and the depicted prompt line."""

    def test_warning_bar_has_red_background_and_text(self):
        bar = cli._warning_bar(
            "AI running \u2022 No model selected. Add a model in Settings > AI.",
            80, use_color=True, ascii_only=False)
        self.assertIn("No model selected. Add a model in Settings > AI.", strip_ansi(bar))
        self.assertIn("\x1b[48;2;61;2;4m", bar)      # the dark red of the owner's artwork
        self.assertIn("\u26a0", bar)                 # warning icon

    def test_warning_bar_no_colour_emits_no_escapes(self):
        bar = cli._warning_bar("x", 80, use_color=False, ascii_only=True)
        self.assertNotIn("\x1b", bar)
        self.assertTrue(bar.isascii())

    def test_prompt_has_green_dot_before_mode_and_red_name(self):
        line = cli._prompt_depiction(80, use_color=True, ascii_only=False)
        plain = strip_ansi(line)
        self.assertIn("spectranox ~ >", plain)
        self.assertIn("\u25cf", plain)               # the dot
        self.assertLess(plain.index("\u25cf"), plain.index("mode:"))
        self.assertIn("\x1b[92m", line)              # green dot
        self.assertIn("\x1b[38;2;255;43;43m", line)  # red `spectranox`

    def test_prompt_no_colour_emits_no_escapes(self):
        line = cli._prompt_depiction(80, use_color=False, ascii_only=True)
        self.assertNotIn("\x1b", line)
        self.assertTrue(line.isascii())


class TheOwnersArtwork(unittest.TestCase):
    """The start-up screen follows the picture the owner gave (2026-12-26, "its not identical")."""

    def lines(self, cols, fine=True):
        return [strip_ansi(x) for x in cli.build_art_banner(cols, fine)]

    def test_every_width_fits_and_holds_the_facts(self):
        for cols in (90, 100, 110, 130, 149, 150, 200):
            for fine in (True, False):
                got = self.lines(cols, fine)
                self.assertTrue(got, cols)
                self.assertLessEqual(max(map(len, got)), cols, (cols, fine))
                text = "\n".join(got)
                for fact in ("2,000+ Security Tools", "79 AI Automation Tools", "spectranox.in", "Released 2026-12-25",
                             "Skills Uprise Spectranox Technologies Pvt Ltd"):
                    self.assertIn(fact, text, cols)
                self.assertIn("SECURITYOSv1.0", text.replace(" ", ""))

    def test_fine_blocks_only_where_the_terminal_draws_them(self):
        fine, plain = ("".join(self.lines(150, f)) for f in (True, False))
        self.assertTrue(any(0x1CD00 <= ord(c) <= 0x1CEFF for c in fine))
        self.assertFalse(any(ord(c) > 0xFFFF for c in plain))

    def test_the_colours_are_white_for_spectra_and_red_for_nox(self):
        raw = "".join(cli.build_art_banner(150, True))
        self.assertIn("38;2;244;244;240", raw)
        self.assertIn("38;2;250;10;10", raw)

    def test_a_narrow_window_or_a_missing_picture_gives_the_plain_banner(self):
        self.assertEqual(cli.build_art_banner(89, True), [])
        with mock.patch.object(cli, "_load_sibling", side_effect=ImportError("gone")):
            self.assertEqual(cli.build_art_banner(150, True), [])

    def test_the_terminal_is_not_asked_when_there_is_none(self):
        with mock.patch.dict(os.environ, {"TERM": "linux"}):
            self.assertFalse(cli._terminal_draws_octants())
        with mock.patch.object(cli.sys, "stdin", io.StringIO()):
            self.assertFalse(cli._terminal_draws_octants())

    def test_the_first_prompt_stands_on_the_line_of_the_mode(self):
        with mock.patch.object(cli, "_PROMPT_ON_THIS_LINE", True), mock.patch.object(cli, "USE_COLOR", True):
            self.assertTrue(strip_ansi(cli._input_prompt("")).startswith("spectranox ~ "))
            self.assertTrue(strip_ansi(cli._input_prompt("")).startswith("\nspectranox ~ "))
        with mock.patch.object(cli, "USE_COLOR", False):
            self.assertEqual(cli._input_prompt("[auto]"), "\nspectranox[auto] ~ > ")


if __name__ == "__main__":
    unittest.main()
