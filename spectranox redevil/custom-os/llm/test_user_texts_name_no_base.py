#!/usr/bin/env python3
"""
No base-system name in the texts users of Spectranox OS read.

The owner's rule: the name of the system Spectranox OS is built on, the name of its maker and
its old name are not shown or spoken where a user of the OS can see or hear them. These tests
check the places where the AI's own words and the app lists come from:

- the built-in topics in spectranox_defaults (the Studio shows them, training uses them)
- CTF_SYSTEM (the system prompt of `spectranox ctf`), the /help text of `sudo spectranox`
  and the message shown when the part that runs tools cannot be loaded
- the help texts of `protocol` and its message when it refuses a real run
- the brief the Studio gives the model when it asks it for new questions and answers
- both app lists, read from fake menu folders: `spectranox apps` / list_apps in
  spectranox-cli.py, and discover_kali_tools in spectranox_kali_tools.py
- open_app, study_app, the tool list and run_spectranox_tool on menu entries made like the
  real ones (the menu's helper scripts, its browser starter, pkexec, sudo, the terminal
  wrapper, a service starter, a tool the menu names differently from its program and an app
  with "&" in its name): every field they return and every line they print, what really
  launches or runs, that the app named is the one picked wherever it stands in the list, and
  that studying an app runs nothing but a known program or the menu's own help command
- the theme names spectranox_os_actions sets (dark mode, light mode, reset, and a theme
  asked for by its old name, written in any of the ways a user or the model writes it)
- the /status lines for a part that did not load
- the training scripts, the deepseek Modelfiles and the HexStrike skill text
- every Spectranox file that ships, against an explicit list of the technical lines that may
  keep the name, so that a new mention a user could see fails here

Technical names may keep the word: module and file names, tool aliases, package names, and
programs whose own name contains it (SiriKali). The parts that read Linux menu folders or set
Linux desktop settings are skipped on Windows.
"""

from __future__ import annotations

import argparse
import ast
import contextlib
import importlib.util
import inspect
import io
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import tokenize
import types
import unittest
import uuid
from pathlib import Path
from unittest import mock

LLM_DIR = Path(__file__).resolve().parent
OS_DIR = LLM_DIR.parent
if str(LLM_DIR) not in sys.path:
    sys.path.insert(0, str(LLM_DIR))

import spectranox_defaults as defaults  # noqa: E402
import spectranox_kali_tools as kt  # noqa: E402
import spectranox_os_actions as osa  # noqa: E402

# The base system's names as a word, the way the owner's rule reads them: "Kali", "kali-linux",
# "OffSec" and "BackTrack" count; "SiriKali", a program's own name, does not.
BASE_NAME = re.compile(r"(?<![A-Za-z0-9])(kali|offsec|backtrack)(?![A-Za-z0-9])", re.IGNORECASE)
# The plain search of the plan (grep -ciE 'kali|offsec|backtrack'), for texts with no program names.
ANY_BASE_NAME = re.compile(r"kali|offsec|backtrack", re.IGNORECASE)
# An old theme or colour scheme name, by the rule the OS used to rename them, with or without the
# dash ("KaliDark" is a colour scheme's name): the build rewrites each such name it finds.
OLD_THEME = re.compile(r"(?i)(?<![A-Za-z0-9_])kali[-_ ]?(?:dark|light|green|orange|pink|purple|red|slate|teal|yellow)")
ANSI = re.compile(r"\x1b\[[0-9;]*m")
PROTOCOL = LLM_DIR / "spectranox-protocol.py"
REAL_WHICH = shutil.which


def _load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(f"{name}_{uuid.uuid4().hex[:8]}", path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


cli = _load(LLM_DIR / "spectranox-cli.py", "spectranox_cli_names")
# As in test_spectranox_cli.py: no license, AI settings or scan policy on this machine may change
# what these tests see.
for _control_module in ("spectranox_control", "spectranox_ai_settings", "spectranox_ai_providers",
                        "spectranox_policy"):
    cli._LAZY_MODULES[_control_module] = None
studio = _load(LLM_DIR / "spectranox-studio.py", "spectranox_studio_names")


def base_names(text: str) -> list[str]:
    """Each match with a little of the text around it, so a failure shows where it is."""
    return [text[max(0, m.start() - 50): m.end() + 50] for m in BASE_NAME.finditer(text)]


def one_line(text: str) -> str:
    """Help text as one line: argparse wraps it to the width of the terminal."""
    return " ".join(ANSI.sub("", text).split())


def entry(**fields: str) -> str:
    """A menu entry (.desktop file) with these fields."""
    return "[Desktop Entry]\nType=Application\n" + "".join(f"{k}={v}\n" for k, v in fields.items())


def hidden(text: str) -> str:
    """The OS's file of the same name that hides an entry: the entry, plus NoDisplay=true."""
    return text + "NoDisplay=true\n"


NMAP = entry(Name="nmap", Comment="Network exploration tool and security / port scanner",
             Exec='/usr/share/kali-menu/exec-in-shell "nmap -h"', Terminal="true",
             Categories="kali-network-information;kali-reconnaissance;Network;")
TWEAKS = entry(Name="Kali Tweaks", Comment="Change system settings", Exec="kali-tweaks", Terminal="true",
               Categories="Settings;")
NETHUNTER = entry(Name="NetHunter", Comment="Tools for phones", Exec="nethunter", Terminal="true",
                  Categories="Utility;")


def real_menu(root: Path) -> tuple[dict[str, str], dict[str, Path]]:
    """Menu files made like the run 15 image's (their Name, Exec, Terminal and Categories), with
    the base system's menu folders under ROOT, and the programs the image has on PATH. The
    menu's helper scripts exist there, so anything that ran one would be seen; none is ever run
    here (each would only fail)."""
    menu = root / "usr" / "share" / "kali-menu"
    shell, helpers = menu / "exec-in-shell", menu / "helper-scripts"
    browser = root / "usr" / "share" / "kali-themes" / "default-browser"
    bin_dir = root / "usr-bin"
    scripts = [shell, browser] + [helpers / f"{n}.sh" for n in ("metasploit-framework", "hydra", "impacket-scripts",
                                                                 "passing-the-hash", "wireshark")]
    on_path = [bin_dir / n for n in ("hydra", "wireshark", "fern-wifi-cracker", "legion", "unhide", "yersinia", "nmap",
                                     "sudo", "pkexec", "x-www-browser", "pwsh", "faraday-start", "nikto", "gobuster",
                                     "logseq")]
    for path in scripts + on_path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        path.chmod(0o755)
    wrapped = lambda cmd: f'{shell} "{cmd}"'   # noqa: E731
    files = {
        "kali-metasploit-framework.desktop": entry(
            Name="metasploit-framework", Comment="Framework for exploit development and vulnerability research",
            Exec=wrapped(helpers / "metasploit-framework.sh"), Terminal="true",
            Categories="kali-initial-access;kali-execution;kali-privilege-escalation;kali-command-and-control"),
        "kali-hydra.desktop": entry(
            Name="hydra", Comment="A very fast network logon cracker which supports many different services",
            Exec=wrapped(helpers / "hydra.sh"), Terminal="true", Categories="kali-brute-force;kali-credential-access"),
        "kali-impacket-scripts.desktop": entry(
            Name="impacket-scripts", Comment="Links to useful impacket scripts examples",
            Exec=wrapped(helpers / "impacket-scripts.sh"), Terminal="true",
            Categories="kali-pass-the-hash;kali-pass-the-hash;kali-application-layer-protocol;kali-respond"),
        "kali-passing-the-hash.desktop": entry(
            Name="passing-the-hash", Comment="Patched tools to use password hashes as authentication input",
            Exec=wrapped(helpers / "passing-the-hash.sh"), Terminal="true", Categories="kali-pass-the-hash;kali-pass-the-hash"),
        "org.wireshark.Wireshark.desktop": entry(
            Name="wireshark", Comment="Interactively dump and analyze network traffic",
            Exec=f"{helpers / 'wireshark.sh'} %f", Terminal="false",
            Categories="kali-network-sniffing;kali-discovery;kali-respond"),
        "default-browser.desktop": entry(
            Name="Web Browser", Comment="Browse the web", Exec=f"{browser} %u", Terminal="false",
            Categories="Network;WebBrowser;"),
        "kali-fern-wifi-cracker.desktop": entry(
            Name="fern-wifi-cracker", Comment="Automated Wi-Fi cracker", Exec="pkexec fern-wifi-cracker",
            Terminal="false", Categories="kali-wifi-credential-access"),
        "kali-legion.desktop": entry(
            Name="legion", Comment="semi-automated network penetration testing tool", Exec="pkexec legion",
            Terminal="false", Categories="kali-network-information;kali-reconnaissance"),
        "kali-unhide.desktop": entry(
            Name="unhide", Comment="Forensic tool to find hidden processes", Exec=wrapped("sudo unhide -h"),
            Terminal="true", Categories="kali-forensics;kali-respond"),
        "kali-yersinia.desktop": entry(
            Name="yersinia", Comment="A Framework for layer 2 attacks", Exec=wrapped("sudo yersinia -I"),
            Terminal="true", Categories="kali-system-network-configuration-discovery"),
        "kali-nmap.desktop": NMAP.replace("/usr/share/kali-menu/exec-in-shell", str(shell)),
        "kali-tweaks.desktop": TWEAKS,
        # The menu names this tool differently from the program it runs.
        "kali-pwsh.desktop": entry(
            Name="PowerShell", Comment="PowerShell command-line shell and .NET REPL", Exec=wrapped("pwsh"),
            Terminal="true", Categories="System;Utility;kali-services-and-other-tools"),
        # A program on PATH that starts a database and a service whatever it is given.
        "kali-faraday-start.desktop": entry(
            Name="faraday-start", Comment="Collaborative Penetration Test IDE", Exec=wrapped("faraday-start"),
            Terminal="true", Categories="kali-reporting-tools;kali-system-services"),
        # The menu's own commands ask most tools for their help, each with its own option.
        "kali-nikto.desktop": entry(
            Name="nikto", Comment="Scan web server for known vulnerabilities", Exec=wrapped("nikto --Help"),
            Terminal="true", Categories="kali-web-vulnerability-scanning"),
        "kali-gobuster.desktop": entry(
            Name="gobuster", Comment="Directory/file, DNS and virtual host brute-forcing tool written in Go",
            Exec=wrapped("gobuster help"), Terminal="true", Categories="kali-web-scanning;kali-reconnaissance"),
        "skillsuprise-logseq.desktop": entry(
            Name="Logseq Reports & Notes", Comment="Privacy-first knowledge graph and security reporting notebook",
            Exec="logseq %U", Terminal="false", Categories="X-SkillsUprise;"),
    }
    return files, {"bin": bin_dir, "helpers": helpers, "browser": browser, "shell": shell}


# What the lists show for each real menu entry: its name -> (the id shown, the command shown).
REAL_SHOWN = {
    "metasploit-framework": ("metasploit-framework", "metasploit-framework"),
    "hydra": ("hydra", "hydra"),
    "impacket-scripts": ("impacket-scripts", "impacket-scripts"),
    "passing-the-hash": ("passing-the-hash", "passing-the-hash"),
    "wireshark": ("org.wireshark.Wireshark", "wireshark %f"),
    "Web Browser": ("default-browser", "default-browser %u"),
    "fern-wifi-cracker": ("fern-wifi-cracker", "pkexec fern-wifi-cracker"),
    "legion": ("legion", "pkexec legion"),
    "unhide": ("unhide", "sudo unhide -h"),
    "yersinia": ("yersinia", "sudo yersinia -I"),
    "nmap": ("nmap", "nmap -h"),
    "PowerShell": ("pwsh", "pwsh"),
    "faraday-start": ("faraday-start", "faraday-start"),
    "nikto": ("nikto", "nikto --Help"),
    "gobuster": ("gobuster", "gobuster help"),
    "Logseq Reports & Notes": ("skillsuprise-logseq", "logseq %U"),
}
# The helper scripts whose plain name is no program on PATH (the image has none of these names).
OFF_PATH_HELPERS = ("metasploit-framework", "impacket-scripts", "passing-the-hash")


def recorder(calls: list, stdout: str = "", stderr: str = ""):
    """A stand-in for subprocess.run that records what would run and runs nothing."""
    def run(argv, *args, **kwargs):
        calls.append((list(argv) if isinstance(argv, (list, tuple)) else argv, kwargs))
        return subprocess.CompletedProcess(argv, 0, stdout=stdout, stderr=stderr)
    return run


def launched(exec_line: str) -> list[str]:
    """What the menu itself starts for an Exec line: its words without the field codes (%f, %u)."""
    return [w for w in shlex.split(exec_line) if not re.fullmatch(r"%[fFuUdDnNickvm]", w)]


class _TempHome(unittest.TestCase):
    """A temporary folder, and the command line's home, settings and audit log inside it."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.home = self.root / "home"
        self.home.mkdir()

    @contextlib.contextmanager
    def cli_in_temp_home(self):
        gr = cli.GuardrailEngine(policy_path=self.root / "policy.json")
        with mock.patch.object(cli, "ACTIVE_GUARDRAILS", gr), \
                mock.patch.object(cli, "candidate_user_homes", return_value=[self.home]):
            yield


class TestTheProjectFilesAreTested(unittest.TestCase):
    def test_the_modules_come_from_this_folder(self):
        # The builder also holds older copies in /usr/local/lib/spectranox. A test of those would
        # say nothing about the files in the project.
        for name in ("spectranox_defaults", "spectranox_kali_tools", "spectranox_os_actions",
                     "spectranox_customization"):
            self.assertEqual(Path(sys.modules[name].__file__).resolve().parent, LLM_DIR, name)
        self.assertIs(kt.osa, osa)


class TestTheAIsOwnWords(_TempHome):
    def test_no_built_in_topic_names_the_base_system(self):
        found = {}
        for tid, *_ in defaults.TOPIC_ORDER:
            hits = base_names(json.dumps(defaults.get_factory_topic(tid), ensure_ascii=False))
            if hits:
                found[tid] = hits
        self.assertEqual(found, {})

    def test_the_built_in_items_that_named_it_now_say_it_plainly(self):
        eco = defaults.get_factory_topic("ecosystem_and_os")["training_examples"]
        parrot = next(e for e in eco if e["user"] == "What Parrot OS tools are unified inside Spectranox Security OS 1.0?")
        self.assertTrue(parrot["assistant"].startswith("Spectranox Security OS 1.0 includes these Parrot OS tools: `anonsurf`"))
        self.assertIn("It also has common security tools such as `nmap`", parrot["assistant"])

        tools = {e["user"]: e["assistant"] for e in defaults.get_factory_topic("agentic_tools_and_routing")["training_examples"]}
        self.assertEqual(json.loads(tools["Change GTK theme to Spectranox-Dark"]),
                         {"tool": "customize_desktop", "setting": "theme", "value": "Spectranox-Dark"})
        self.assertEqual(json.loads(tools["watch a Linux tutorial video on youtube"])["query"], "Linux tutorial")
        self.assertEqual(json.loads(tools["search google for linux firewall setup"])["query"], "linux firewall setup")
        dark = next(u for u in tools if u.startswith("[TOOL_RESULT for `customize_desktop(dark_mode)`]"))
        self.assertIn('"applied": ["GTK=Spectranox-Dark", "XFWM4=Spectranox-Dark", "Icons=Papirus-Dark"]', dark)
        self.assertIn("(`GTK=Spectranox-Dark`, `XFWM4=Spectranox-Dark`, `Icons=Papirus-Dark`)", tools[dark])

    def test_the_ctf_prompt_does_not_name_it(self):
        self.assertEqual(base_names(cli.CTF_SYSTEM), [])
        self.assertIn("3. Every standard Spectranox OS tool is ALREADY INSTALLED", cli.CTF_SYSTEM)

    def test_the_help_of_sudo_spectranox_does_not_name_it(self):
        out = io.StringIO()
        with self.cli_in_temp_home(), mock.patch.object(cli, "print_banner"), \
                mock.patch("builtins.input", side_effect=["/help", "/exit"]), contextlib.redirect_stdout(out):
            cli.run_interactive_session(None, "", None, [])
        text = ANSI.sub("", out.getvalue())
        self.assertIn('"search google for nftables firewall setup", "open github.com and extract links"', text)
        self.assertIn("/think / /clear / /exit", text)          # the whole help text was printed
        self.assertEqual(base_names(text), [])

    def test_the_message_when_the_tool_part_does_not_load_does_not_name_it(self):
        for tool in ("discover_spectranox_tools", "run_spectranox_tool"):
            with self.cli_in_temp_home(), mock.patch.object(cli, "get_spectranox_tools", return_value=None), \
                    contextlib.redirect_stdout(io.StringIO()):
                out, label = cli.execute_targeted_action(tool, {"query": "nmap", "name": "nmap", "command": "nmap -h"},
                                                         None, None)
            self.assertEqual(out, "# Spectranox tools are not available\n"
                                  "The part of Spectranox AI that runs tools could not be loaded.", tool)
            self.assertEqual(label, tool)

    def test_the_status_lines_of_parts_that_did_not_load_name_what_they_do(self):
        failed = {"spectranox_kali_tools": "not_loaded", "spectranox_os_actions": "not_loaded",
                  "spectranox_customization": "not_loaded"}
        with mock.patch.object(cli, "MODULE_LOAD_FAILURES", dict(failed)):
            lines = cli.module_load_failure_lines()
        # Since the rule "no error shows the OS's internals" (docs/ERROR-MESSAGES.md): one plain
        # sentence for each part, named by what it does, without the reason it did not load.
        tail = (" part of Spectranox AI is not working on this computer. Restart the computer; if it stays "
                "that way, update or reinstall Spectranox.")
        self.assertEqual(lines, ["The AI customization" + tail, "The Spectranox tools" + tail,
                                 "The desktop actions" + tail])
        self.assertEqual(base_names("\n".join(lines)), [])


class TestProtocolTexts(unittest.TestCase):
    """`protocol --help`, every `protocol <command> --help`, and the message of a refused run."""

    def setUp(self) -> None:
        # protocol loads its engine (spectranox_doomsday) as it starts. These texts do not use it,
        # so a stand-in answers the two questions the refusal asks.
        engine = types.SimpleNamespace(in_container=lambda: False, looks_like_target_os=lambda: False)
        old = sys.modules.get("spectranox_doomsday")
        sys.modules["spectranox_doomsday"] = engine
        try:
            self.protocol = _load(PROTOCOL, "protocol_names")
        finally:
            if old is None:
                sys.modules.pop("spectranox_doomsday", None)
            else:
                sys.modules["spectranox_doomsday"] = old

    def help_of(self, *argv: str) -> str:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as stop:
            self.protocol.build_parser().parse_args([*argv, "--help"])
        self.assertEqual(stop.exception.code, 0)
        return one_line(out.getvalue())

    def test_no_help_text_names_it(self):
        parser = self.protocol.build_parser()
        commands = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction)).choices
        texts = {"protocol --help": self.help_of()}
        texts.update({f"protocol {name} --help": self.help_of(name) for name in commands})
        self.assertGreaterEqual(len(texts), 7)
        for where, text in texts.items():
            self.assertIsNone(ANY_BASE_NAME.search(text), where)
            # --force is shared by every command, so every help text carries its words
            self.assertIn("allow a real run on a computer that is not running Spectranox OS, or inside a container",
                          text, where)

    def test_the_help_printed_by_the_real_command_does_not_name_it(self):
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", COLUMNS="200")
        for argv in (["--help"], ["lockdown", "--help"]):
            run = subprocess.run([sys.executable, str(PROTOCOL), *argv], capture_output=True, text=True,
                                 timeout=120, env=env, check=False)
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertIn("--force", run.stdout)
            self.assertIsNone(ANY_BASE_NAME.search(run.stdout + run.stderr), argv)

    def test_the_refusal_does_not_name_it(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as stop:
            self.protocol._require_target_os(False, False)
        self.assertEqual(stop.exception.code, 3)
        text = ANSI.sub("", out.getvalue())
        self.assertIn("protocol: this computer does not seem to be running Spectranox OS.", text)
        self.assertIsNone(ANY_BASE_NAME.search(text))

    def test_the_description_at_the_top_of_the_file_does_not_name_it(self):
        doc = self.protocol.__doc__ or ""
        self.assertIn("on a computer that is not running Spectranox OS, or in a container", doc)
        self.assertIsNone(ANY_BASE_NAME.search(doc))


class TestStudioBrief(unittest.TestCase):
    def test_no_brief_the_studio_gives_the_model_names_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            cm = studio.CustomizationManager(tmp)
            briefs = {tid: studio._build_topic_grounding_brief(cm, tid) for tid, *_ in defaults.TOPIC_ORDER}
        self.assertIn("- Ecosystem: Spectranox Security OS 1.0 (with Parrot OS tools),", briefs["ecosystem_and_os"])
        self.assertEqual({tid: base_names(b) for tid, b in briefs.items() if base_names(b)}, {})


@unittest.skipUnless(os.name != "nt", "the app list reads Linux menu folders")
class TestTheCommandLinesAppList(_TempHome):
    """discover_installed_apps and list_apps (`spectranox apps`), on fake menu folders."""

    def setUp(self) -> None:
        super().setUp()
        self.system = self.root / "usr-share-applications"
        self.overrides = self.root / "usr-local-share-applications"
        own = self.home / ".local" / "share" / "applications"
        for d in (self.system, self.overrides, own):
            d.mkdir(parents=True)
        files = {
            self.system / "kali-tweaks.desktop": TWEAKS,
            self.overrides / "kali-tweaks.desktop": hidden(TWEAKS),          # the OS hides it
            self.system / "kali-nethunter.desktop": NETHUNTER,
            self.overrides / "kali-nethunter.desktop": hidden(NETHUNTER),    # hidden only by the OS's file
            self.system / "offsec-training.desktop": entry(Name="OffSec Training", Exec="xdg-open https://example.com/training",
                                                           Categories="Education;"),
            self.system / "texdoctk.desktop": entry(Name="TeXdoctk", Exec="texdoctk", Hidden="true",
                                                    Categories="Office;"),
            self.system / "kali-nmap.desktop": NMAP,
            self.system / "sirikali.desktop": entry(Name="SiriKali", Comment="Manage encrypted folders",
                                                    Exec="sirikali", Categories="Utility;Security;"),
            own / "sirikali.desktop": entry(Name="SiriKali", Comment="Encrypted folders, my own settings",
                                            Exec="sirikali", Categories="Utility;Security;"),
        }
        for path, text in files.items():
            path.write_text(text, encoding="utf-8")
        for patch in (mock.patch.object(cli, "SYSTEM_APP_DIRS", (self.system, self.overrides)),
                      mock.patch.object(cli, "find_nmap_binary", return_value=None),
                      mock.patch.object(cli, "find_browser_binary", return_value=None),
                      mock.patch.object(cli.shutil, "which", return_value=None)):   # no extra CLI tools
            patch.start()
            self.addCleanup(patch.stop)

    def test_only_entries_the_menu_shows_are_listed(self):
        with self.cli_in_temp_home():
            apps = cli.discover_installed_apps("", 40)
        self.assertEqual([a["name"] for a in apps], ["nmap", "SiriKali"])
        nmap, siri = apps
        self.assertEqual(nmap["categories"], "network-information;reconnaissance;Network")
        self.assertEqual(nmap["id"], "kali-nmap")               # kept inside, so open_app can match it
        self.assertEqual(siri["comment"], "Encrypted folders, my own settings")   # the user's own file wins
        self.assertNotIn("desktop_file", nmap)
        for app in apps:
            self.assertEqual(base_names(" ".join([app["name"], app["comment"], app["categories"]])), [], app)

    def test_the_list_users_read_does_not_name_it(self):
        for query in ("", "nmap", "kali"):
            with self.cli_in_temp_home(), contextlib.redirect_stdout(io.StringIO()):
                text, _ = cli.execute_targeted_action("list_apps", {"query": query}, None, None)
            self.assertEqual(base_names(text), [], query)
            self.assertIn("- **nmap** (`nmap`) — Network exploration tool and security / port scanner "
                          "[network-information;reconnaissance;Network]", text, query)
        self.assertIn("- **SiriKali** (`sirikali`)", text)     # a program's own name stays

    def test_hidden_and_base_named_entries_are_not_found_by_name(self):
        with self.cli_in_temp_home():
            for word in ("tweaks", "nethunter", "training", "texdoctk"):
                self.assertEqual(cli.discover_installed_apps(word, 40), [], word)

    def test_opening_and_studying_an_app_show_the_plain_command(self):
        # The AI shows and repeats what open_app and study_app return: the command without the
        # menu's wrapper (a path of the base system's menu package), the id without its prefix.
        with self.cli_in_temp_home(), contextlib.redirect_stdout(io.StringIO()) as out:
            opened = cli.open_application("nmap", dry_run=True)
            studied = cli.study_application("nmap")
        self.assertEqual(opened["exec"], "nmap -h")
        self.assertEqual(studied["desktop_entry"]["id"], "nmap")
        self.assertEqual(studied["desktop_entry"]["exec"], "nmap -h")
        self.assertEqual(base_names(json.dumps(opened) + json.dumps(studied["desktop_entry"])), [])
        self.assertEqual(base_names(out.getvalue()), [], out.getvalue())
        with self.cli_in_temp_home():
            self.assertIn("exec-in-shell", cli.discover_installed_apps("nmap", 5)[0]["exec"],
                          "what is launched is still the menu's own command")

    def test_an_entry_whose_id_comment_and_arguments_name_it_is_shown_without_them(self):
        (self.system / "org.kali.scanner.desktop").write_text(entry(
            Name="Net Scanner", Comment="A scanner made for Kali", Exec="netscan --gui /usr/share/kali-data/profiles",
            Categories="Network;"), encoding="utf-8")
        with self.cli_in_temp_home(), contextlib.redirect_stdout(io.StringIO()) as out, \
                mock.patch("subprocess.Popen") as popen:
            app = next(a for a in cli.discover_installed_apps("", 40) if a["name"] == "Net Scanner")
            by_shown_id = [a["name"] for a in cli.discover_installed_apps("net-scanner", 40)]
            text, _ = cli.execute_targeted_action("list_apps", {"query": "scanner"}, None, None)
            opened = [cli.open_application(asked) for asked in ("net-scanner", "org.kali.scanner", "Net Scanner")]
        self.assertEqual((app["id"], app["comment"]), ("org.kali.scanner", ""))     # the real id stays inside
        self.assertEqual(by_shown_id, ["Net Scanner"])                               # found by the id the list shows
        self.assertIn("- **Net Scanner** (`net-scanner`) —  [Network]", text)
        # Shown: the program alone, as its arguments name the base system. Launched: the whole command.
        self.assertEqual(opened, [{"ok": True, "app": "Net Scanner", "exec": "netscan"}] * 3)
        self.assertEqual([c[0][0] for c in popen.call_args_list],
                         [["netscan", "--gui", "/usr/share/kali-data/profiles"]] * 3)
        self.assertEqual(base_names(text + json.dumps(opened) + out.getvalue()), [])

    def test_a_command_that_cannot_be_shown_without_the_name_is_shown_by_the_entrys_name(self):
        cases = (   # the menu command, the entry's name -> what is shown
            ('/usr/share/kali-menu/exec-in-shell "nmap -h"', "nmap", "nmap -h"),
            ("/usr/share/kali-menu/helper-scripts/wireshark.sh %f", "wireshark", "wireshark %f"),
            ("sudo -E /usr/share/kali-menu/helper-scripts/john.sh", "john", "sudo -E john"),
            # The program is the word after sudo, pkexec and env, their options and what those take.
            ("sudo -u bob /usr/share/kali-menu/helper-scripts/john.sh --test", "john", "sudo -u bob john --test"),
            ("sudo -Eu bob /usr/share/kali-menu/helper-scripts/john.sh", "john", "sudo -Eu bob john"),
            ("sudo -ubob -- /usr/share/kali-menu/helper-scripts/john.sh", "john", "sudo -ubob -- john"),
            ("pkexec --user root /usr/share/kali-menu/helper-scripts/john.sh", "john", "pkexec --user root john"),
            ("env -u A B=1 /usr/share/kali-menu/helper-scripts/john.sh", "john", "env -u A B=1 john"),
            ("/usr/bin/sudo env A=1 /usr/share/kali-menu/helper-scripts/john.sh", "john", "/usr/bin/sudo env A=1 john"),
            ("netscan --gui /usr/share/kali-data/profiles", "Net Scanner", "netscan"),         # the program alone
            ("sudo netscan --gui /usr/share/kali-data/profiles", "Net Scanner", "sudo netscan"),
            ("kali-odd --run", "Odd Tool", "Odd Tool"),                                        # the entry's name
            ("kali-odd --run", "Kali Odd", ""),                                                # nothing
            ("sirikali -d %U", "SiriKali", "sirikali -d %U"),                                  # a program's own name
        )
        for command, name, shown in cases:
            self.assertEqual(cli._shown_exec(command, name), shown, command)
            if "exec-in-shell" not in command:      # the tool list takes the menu's wrapper off first
                self.assertEqual(kt._shown_command(command, name), shown, command)


@unittest.skipUnless(os.name != "nt", "the app list reads Linux menu folders")
class TestTheAppANameAsksFor(_TempHome):
    """open_app and study_app pick the app whose name or id is asked for, wherever it stands in
    the list: in the real menu more than a hundred tools match "help" (their commands say
    --help) before the Help app, and many match "dig" (digital-forensics) before the dig program."""

    def setUp(self) -> None:
        super().setUp()
        self.system = self.root / "usr-share-applications"
        self.system.mkdir()
        for n in range(20):
            (self.system / f"kali-tool{n:02d}.desktop").write_text(entry(
                Name=f"tool{n:02d}", Comment="A forensic tool", Terminal="true",
                Exec=f'/usr/share/kali-menu/exec-in-shell "tool{n:02d} --help"',
                Categories="kali-digital-forensics"), encoding="utf-8")
        (self.system / "org.gnome.Yelp.desktop").write_text(entry(
            Name="Help", Comment="Get help with GNOME", Exec="yelp %u", Terminal="false",
            Categories="GNOME;GTK;Core;Documentation;Utility;"), encoding="utf-8")
        # Its real id is offsec-tool; the list shows it as `tool`, a word every tool above matches.
        (self.system / "offsec-tool.desktop").write_text(entry(
            Name="Toolbox", Comment="Many small programs", Exec="toolbox", Terminal="false",
            Categories="Utility;"), encoding="utf-8")
        on_path = {"dig": "/usr/bin/dig"}
        for patch in (mock.patch.object(cli, "SYSTEM_APP_DIRS", (self.system,)),
                      mock.patch.object(cli, "find_nmap_binary", return_value=None),
                      mock.patch.object(cli, "find_browser_binary", return_value=None),
                      mock.patch.object(cli.shutil, "which", side_effect=lambda cmd, *a, **kw: on_path.get(cmd))):
            patch.start()
            self.addCleanup(patch.stop)

    def test_the_app_named_is_opened_also_when_many_others_match_the_word_first(self):
        cases = (("Help", "Help"), ("help", "Help"), ("org.gnome.Yelp", "Help"), ("dig", "dig"),
                 ("tool07", "tool07"), ("kali-tool19", "tool19"), ("tool", "Toolbox"), ("offsec-tool", "Toolbox"))
        with self.cli_in_temp_home():
            matching = [a["name"] for a in cli.discover_installed_apps("help", 100)]
            self.assertEqual((matching[0], matching.index("Help")), ("tool00", 20))
            self.assertEqual([a["name"] for a in cli.discover_installed_apps("dig", 100)][-1], "dig")
            for asked, app in cases:
                self.assertEqual(cli.open_application(asked, dry_run=True)["app"], app, asked)

    def test_the_app_named_is_the_one_studied(self):
        with self.cli_in_temp_home(), contextlib.redirect_stdout(io.StringIO()), \
                mock.patch("subprocess.run", side_effect=recorder([])):
            for asked, app in (("Help", "Help"), ("dig", "dig"), ("kali-tool19", "tool19")):
                self.assertEqual(cli.study_application(asked)["desktop_entry"]["name"], app, asked)

    def test_a_word_that_names_no_app_finds_the_first_app_it_matches(self):
        with self.cli_in_temp_home():
            self.assertEqual(cli.open_application("forensic", dry_run=True)["app"], "tool00")
            self.assertFalse(cli.open_application("no such app", dry_run=True)["ok"])


class TestTheToolList(unittest.TestCase):
    """discover_kali_tools (the AI's discover_spectranox_tools), on fake menu folders."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        system, overrides = root / "usr-share-applications", root / "usr-local-share-applications"
        system.mkdir()
        overrides.mkdir()
        files = {
            system / "kali-tweaks.desktop": TWEAKS,
            overrides / "kali-tweaks.desktop": hidden(TWEAKS),
            system / "kali-nethunter.desktop": NETHUNTER,
            overrides / "kali-nethunter.desktop": hidden(NETHUNTER),
            system / "kali-docs.desktop": entry(Name="Kali Docs", Exec="xdg-open https://example.com/docs",
                                                Categories="kali-docs;"),
            system / "kali-texdoctk.desktop": entry(Name="TeXdoctk", Exec="texdoctk", Hidden="true",
                                                    Categories="Office;"),
            system / "kali-nmap.desktop": NMAP,
            system / "kali-netdiscover.desktop": entry(Name="netdiscover", Terminal="true",
                                                       Exec='/usr/share/kali-menu/exec-in-shell "sudo netdiscover -h"',
                                                       Categories="kali-identify-live-hosts;kali-info-gathering;"),
        }
        for path, text in files.items():
            path.write_text(text, encoding="utf-8")
        for patch in (mock.patch.object(kt, "APPS_DIR", system), mock.patch.object(kt, "APP_OVERRIDES", overrides)):
            patch.start()
            self.addCleanup(patch.stop)

    def menu_tools(self, query: str = "") -> dict[str, dict]:
        """Only the menu's tools: without the built-in list, which has its own nmap."""
        with mock.patch.object(kt, "KALI_TOOL_CATALOG", {}):
            return {t["name"]: t for t in kt.discover_kali_tools(query, 50)}

    def test_only_tools_the_menu_shows_are_found(self):
        tools = self.menu_tools()
        self.assertEqual(sorted(tools), ["netdiscover", "nmap"])
        self.assertEqual(tools["nmap"], {
            "name": "nmap", "category": "network-information", "mode": "cli", "installed": True,
            "binary": "nmap", "default_cmd": "nmap -h",
            "summary": "Network exploration tool and security / port scanner",
        })
        self.assertEqual(tools["netdiscover"]["binary"], "netdiscover")
        self.assertEqual(tools["netdiscover"]["default_cmd"], "sudo netdiscover -h")
        self.assertEqual(tools["netdiscover"]["summary"], "Installed security tool (identify-live-hosts)")
        self.assertEqual(base_names(json.dumps(tools)), [])

    def test_hidden_and_base_named_tools_are_not_found_by_name(self):
        for word in ("tweaks", "nethunter", "docs", "texdoctk"):
            self.assertEqual(self.menu_tools(word), {}, word)

    def test_the_whole_list_with_the_built_in_tools_does_not_name_it(self):
        found = kt.discover_kali_tools("", 500)
        self.assertGreater(len(found), 2)
        self.assertIn("netdiscover", [t["name"] for t in found])
        self.assertEqual(base_names(json.dumps(found)), [])

    def test_a_comment_that_names_it_is_not_the_tools_summary(self):
        (kt.APPS_DIR / "kali-arping.desktop").write_text(entry(
            Name="arping", Comment="Send ARP requests (the Kali build)", Terminal="true",
            Exec='/usr/share/kali-menu/exec-in-shell "arping --help"', Categories="kali-remote-system-discovery;"),
            encoding="utf-8")
        tool = self.menu_tools("arping")["arping"]
        self.assertEqual(tool["summary"], "Installed security tool (remote-system-discovery)")
        self.assertEqual(base_names(json.dumps(tool)), [])

    def test_the_terminal_window_title_does_not_name_it(self):
        self.assertEqual(inspect.signature(kt._spawn_in_terminal_window).parameters["title"].default, "Spectranox Tool")

    @unittest.skipUnless(os.name != "nt", "opens a Linux terminal window")
    def test_a_terminal_opened_without_a_title_shows_the_plain_one(self):
        which = {"xfce4-terminal": "/usr/bin/xfce4-terminal"}
        with mock.patch.object(kt.shutil, "which", side_effect=which.get), \
                mock.patch.object(kt, "_spawn_as_desktop_user") as spawn, \
                mock.patch.object(kt, "_spawn_root_gui") as spawn_root:
            res = kt._spawn_in_terminal_window("nmap -h", as_root=False)
        argv = spawn.call_args[0][0]
        self.assertEqual(argv[argv.index("--title") + 1], "Spectranox Tool")
        self.assertEqual(res["title"], "Spectranox Tool")
        spawn_root.assert_not_called()


@unittest.skipUnless(os.name != "nt", "reads Linux menu folders and runs Linux programs")
class TestTheRealMenu(_TempHome):
    """open_app, study_app, list_apps, the tool list and run_spectranox_tool on menu entries made
    like the real ones: the menu's helper scripts (with and without its terminal wrapper), its
    browser starter, entries started through pkexec and sudo, tools the menu asks for their help,
    a service starter, a tool the menu names differently from its program, an app with "&" in
    its name, and one the OS hides."""

    def setUp(self) -> None:
        super().setUp()
        self.system = self.root / "usr-share-applications"
        self.overrides = self.root / "usr-local-share-applications"
        self.system.mkdir()
        self.overrides.mkdir()
        files, self.paths = real_menu(self.root)
        for name, text in files.items():
            (self.system / name).write_text(text, encoding="utf-8")
        (self.overrides / "kali-tweaks.desktop").write_text(hidden(TWEAKS), encoding="utf-8")
        self.exec_of = {re.search(r"^Name=(.*)$", t, re.M).group(1): re.search(r"^Exec=(.*)$", t, re.M).group(1)
                        for t in files.values()}
        self.real_id = {re.search(r"^Name=(.*)$", t, re.M).group(1): n[:-len(".desktop")] for n, t in files.items()}
        bin_dir = str(self.paths["bin"])
        for patch in (mock.patch.object(cli, "SYSTEM_APP_DIRS", (self.system, self.overrides)),
                      mock.patch.object(kt, "APPS_DIR", self.system),
                      mock.patch.object(kt, "APP_OVERRIDES", self.overrides),
                      mock.patch.object(cli, "find_nmap_binary", return_value=str(self.paths["bin"] / "nmap")),
                      mock.patch.object(cli, "find_browser_binary", return_value=None),
                      # Programs are found as the image finds them: on its PATH, which has no `man` here.
                      mock.patch("shutil.which", side_effect=lambda cmd, mode=os.F_OK | os.X_OK, path=None:
                                 REAL_WHICH(cmd, mode, path=bin_dir)),
                      mock.patch.object(kt, "_vendor_scope_check", return_value=(True, "")),
                      mock.patch.object(kt.os, "geteuid", return_value=1000),
                      mock.patch.dict(os.environ, {"SUDO_USER": ""})):
            patch.start()
            self.addCleanup(patch.stop)
        os.environ.pop("SUDO_USER", None)

    # -- the app list: open_app, study_app, list_apps ---------------------------------------------
    def test_every_app_is_shown_by_plain_names_and_launches_its_own_command(self):
        for name, (shown_id, shown_cmd) in REAL_SHOWN.items():
            for asked in (name, shown_id, self.real_id[name]):
                with self.cli_in_temp_home(), contextlib.redirect_stdout(io.StringIO()) as out, \
                        mock.patch("subprocess.Popen") as popen:
                    dry = cli.open_application(asked, dry_run=True)
                    opened = cli.open_application(asked)
                where = f"{name} asked as {asked!r}"
                self.assertEqual(dry, {"ok": True, "app": name, "exec": shown_cmd, "dry_run": True}, where)
                self.assertEqual(opened, {"ok": True, "app": name, "exec": shown_cmd}, where)
                # What launches is the menu's own command, wrapper and helper script included.
                self.assertEqual(popen.call_args[0][0], launched(self.exec_of[name]), where)
                self.assertIn(f"Launching application: {name} ({shown_cmd})", out.getvalue(), where)
                self.assertEqual(base_names(out.getvalue() + json.dumps(dry) + json.dumps(opened)), [], where)

    def test_the_launch_line_for_a_helper_script_names_the_program(self):
        with self.cli_in_temp_home(), contextlib.redirect_stdout(io.StringIO()) as out, mock.patch("subprocess.Popen"):
            cli.open_application("wireshark")
            cli.open_application("web browser")
        text = ANSI.sub("", out.getvalue())
        self.assertIn("Launching application: wireshark (wireshark %f)", text)
        self.assertIn("Launching application: Web Browser (default-browser %u)", text)
        self.assertNotIn("helper-scripts", text)
        self.assertNotIn(str(self.root), text)

    def test_a_launch_that_fails_names_the_program_not_the_menus_path(self):
        missing = FileNotFoundError(2, "No such file or directory")
        missing.filename = str(self.paths["helpers"] / "wireshark.sh")
        with self.cli_in_temp_home(), contextlib.redirect_stdout(io.StringIO()) as out, \
                mock.patch("subprocess.Popen", side_effect=missing):
            res = cli.open_application("wireshark")
        self.assertFalse(res["ok"])
        self.assertIn("wireshark", res["error"])
        self.assertEqual(base_names(json.dumps(res) + out.getvalue()), [])

    def test_studying_a_helper_script_entry_runs_nothing(self):
        # The menu's helper scripts ignore what they are given: metasploit-framework.sh runs
        # `sudo msfdb init && msfconsole` as root. A study may run nothing of the menu's own.
        for asked in ("metasploit-framework", "metasploit", "kali-metasploit-framework", "impacket-scripts",
                      "kali-impacket-scripts", "passing-the-hash", "Web Browser", "default-browser"):
            calls: list = []
            with self.cli_in_temp_home(), contextlib.redirect_stdout(io.StringIO()) as out, \
                    mock.patch("subprocess.run", side_effect=recorder(calls)):
                res = cli.study_application(asked)
            self.assertTrue(res["ok"], asked)
            self.assertEqual(calls, [], asked)
            self.assertEqual(res["binary_path"], "", asked)
            self.assertEqual(base_names(json.dumps(res) + out.getvalue()), [], asked)

    def test_studying_by_a_path_runs_nothing(self):
        # Asked for by a path, an app is only shown: no program is looked for, so none can run.
        helpers, bin_dir = self.paths["helpers"], self.paths["bin"]
        for asked in (str(helpers / "metasploit-framework.sh"), str(helpers / "hydra.sh"), str(bin_dir / "hydra"),
                      str(bin_dir / "unhide"), str(self.paths["shell"])):
            calls: list = []
            with self.cli_in_temp_home(), contextlib.redirect_stdout(io.StringIO()) as out, \
                    mock.patch("subprocess.run", side_effect=recorder(calls)):
                res = cli.study_application(asked)
            self.assertEqual(calls, [], asked)
            self.assertEqual(res["binary_path"], "", asked)
            self.assertEqual(base_names(json.dumps(res) + out.getvalue()), [], asked)

    def test_studying_runs_only_a_known_program_or_the_menus_own_help_command(self):
        # Studying is allowed without a question, so it may change nothing. A program found on PATH
        # is run only when it is known to answer and do nothing else: a program of the built-in
        # list with --version and --help, or a program the menu's own command asks for its help,
        # with that same option. Never with input.
        found = {n: str(self.paths["bin"] / n) for n in ("nmap", "unhide", "nikto", "gobuster", "hydra", "yersinia",
                                                         "faraday-start", "pwsh", "sudo", "pkexec", "legion",
                                                         "wireshark", "logseq")}
        cases = {   # asked -> (the program found, what is run)
            "nmap": ("nmap", [[found["nmap"], "--version"], [found["nmap"], "--help"]]),        # a known program
            "kali-nmap": ("nmap", [[found["nmap"], "--version"], [found["nmap"], "--help"]]),
            "unhide": ("unhide", [[found["unhide"], "-h"]]),      # the menu runs `sudo unhide -h`: unhide, not sudo
            "kali-unhide": ("unhide", [[found["unhide"], "-h"]]),
            "nikto": ("nikto", [[found["nikto"], "--Help"]]),     # the option as the menu writes it
            "gobuster": ("gobuster", [[found["gobuster"], "help"]]),
            "hydra": ("hydra", []),                  # on PATH, but the menu starts a wizard for it
            "kali-hydra": ("hydra", []),
            "yersinia": ("yersinia", []),            # the menu runs `sudo yersinia -I`: no help option
            "kali-yersinia": ("yersinia", []),
            "faraday-start": ("faraday-start", []),  # on PATH: it starts a service whatever it is given
            "kali-faraday-start": ("faraday-start", []),
            "PowerShell": ("pwsh", []),              # a shell
            "pwsh": ("pwsh", []),
            "sudo": ("sudo", []),                    # named by the user: no known program, no menu entry of its own
            "pkexec": ("pkexec", []),
            "legion": ("legion", []),                # windows
            "wireshark": ("wireshark", []),
            "Logseq Reports & Notes": ("logseq", []),
        }
        for asked, (program, runs) in cases.items():
            calls: list = []
            with self.cli_in_temp_home(), contextlib.redirect_stdout(io.StringIO()) as out, \
                    mock.patch("subprocess.run", side_effect=recorder(calls, stdout="1.0\n")):
                res = cli.study_application(asked)
            self.assertEqual([argv for argv, _ in calls], runs, asked)
            self.assertTrue(all(kw.get("stdin") is subprocess.DEVNULL for _, kw in calls), asked)
            self.assertEqual(res["binary_path"], found[program], asked)
            self.assertEqual("note" in res, not runs, asked)        # found and not run: the result says so
            self.assertEqual(res["help_excerpt"], "1.0" if runs else "", asked)
            self.assertEqual(base_names(json.dumps(res) + out.getvalue()), [], asked)
        self.assertIn("was not run", res["note"])

    def test_a_program_that_acts_whatever_it_is_given_is_not_run_by_a_study(self):
        # Nothing is recorded here: the programs are real and would really run. The menu's service
        # starters act on --version and --help as on anything else.
        bin_dir = self.paths["bin"]
        for name in ("faraday-start", "unhide"):
            (bin_dir / name).write_text(f'#!/bin/sh\necho "{name} was given: $*"\n: > "$0.ran"\n', encoding="utf-8")
        with self.cli_in_temp_home(), contextlib.redirect_stdout(io.StringIO()):
            acted = cli.study_application("faraday-start")
            helped = cli.study_application("unhide")
        self.assertFalse((bin_dir / "faraday-start.ran").exists(), "a study ran a program that is no help command")
        self.assertEqual((acted["ok"], acted["version_output"], acted["help_excerpt"]), (True, "", ""))
        self.assertTrue((bin_dir / "unhide.ran").exists())           # the menu's own help command does run
        self.assertEqual(helped["help_excerpt"], "unhide was given: -h")

    def test_the_manual_page_is_asked_for_as_a_name_never_as_an_option(self):
        man = self.paths["bin"] / "man"
        man.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        man.chmod(0o755)
        # "-framework" finds the metasploit-framework entry, whose program is not on PATH: the page
        # asked for is the word itself.
        for asked, page in (("unhide", "unhide"), ("hydra", "hydra"), ("-framework", "-framework")):
            calls: list = []
            with self.cli_in_temp_home(), contextlib.redirect_stdout(io.StringIO()), \
                    mock.patch("subprocess.run", side_effect=recorder(
                        calls, stdout="NAME\n  the tool\nAUTHOR\n  This page was written for Kali Linux.\n")):
                res = cli.study_application(asked)
            pages = [(argv, kw.get("stdin")) for argv, kw in calls if argv[0] == "man"]
            self.assertEqual(pages, [(["man", "-P", "cat", "--", page], subprocess.DEVNULL)], asked)
            self.assertEqual(res["man_excerpt"], "NAME\n  the tool\nAUTHOR", asked)   # without the line that names it

    def test_a_menu_command_that_is_no_plain_help_command_is_not_run(self):
        bin_dir, wrapped = self.paths["bin"], lambda cmd: f'{self.paths["shell"]} "{cmd}"'   # noqa: E731
        entries = {   # name -> (the menu's command, in a terminal, what a study runs)
            "pathtool": (wrapped(f"{bin_dir / 'unhide'} -h"), "true", []),           # a path, though with a help option
            "guitool": ("nikto --Help", "false", []),                                # a window
            "multitool": (wrapped("gobuster help dir"), "true", []),                 # more than the help option
            "othertool": (wrapped("sudo unhide --version"), "true", []),             # no help option
            "envtool": (wrapped("env LANG=C pkexec --user root unhide -h"), "true",
                        [[str(bin_dir / "unhide"), "-h"]]),                          # the program after env and pkexec
        }
        for name, (command, terminal, _runs) in entries.items():
            (self.system / f"{name}.desktop").write_text(entry(Name=name, Exec=command, Terminal=terminal),
                                                         encoding="utf-8")
        for name, (_command, _terminal, runs) in entries.items():
            calls: list = []
            with self.cli_in_temp_home(), contextlib.redirect_stdout(io.StringIO()), \
                    mock.patch("subprocess.run", side_effect=recorder(calls)):
                res = cli.study_application(name)
            self.assertEqual([argv for argv, _ in calls], runs, name)
            self.assertEqual(res["desktop_entry"]["name"], name)
            if name == "pathtool":
                self.assertEqual(res["binary_path"], "")       # a path in a menu command is no program to study

    def test_a_hidden_tool_named_by_its_command_still_opens(self):
        # The OS hides the entry, so its menu name finds nothing; the command typed is found on PATH
        # and shown as found.
        tweaks = self.paths["bin"] / "kali-tweaks"
        tweaks.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        tweaks.chmod(0o755)
        with self.cli_in_temp_home(), contextlib.redirect_stdout(io.StringIO()), mock.patch("subprocess.Popen") as popen:
            by_name = cli.open_application("Kali Tweaks")
            by_command = cli.open_application("kali-tweaks")
        self.assertEqual(by_name, {"ok": False, "error": "Application 'Kali Tweaks' was not found on this system."})
        self.assertEqual(by_command, {"ok": True, "app": "kali-tweaks", "exec": str(tweaks)})
        self.assertEqual([c[0][0] for c in popen.call_args_list], [[str(tweaks)]])

    def test_an_app_whose_name_has_an_ampersand_opens_by_that_name(self):
        # A name with a shell character is refused, unless it is the name of a listed app itself.
        name = "Logseq Reports & Notes"
        with self.cli_in_temp_home(), contextlib.redirect_stdout(io.StringIO()), \
                mock.patch("subprocess.Popen") as popen, mock.patch("subprocess.run", side_effect=recorder([])):
            opened = cli.open_application(name)
            studied = cli.study_application(name.upper())
            refused = [cli.open_application(bad) for bad in (
                "Reports & Notes", "wireshark & reboot", "wireshark; rm -rf /", "nmap | sh", "$(reboot)",
                "Logseq Reports & Notes; reboot", "`reboot`")]
            unstudied = cli.study_application("Reports & Notes")
        self.assertEqual(opened, {"ok": True, "app": name, "exec": "logseq %U"})
        popen.assert_called_once()
        self.assertEqual(popen.call_args[0][0], ["logseq"])
        self.assertEqual(studied["desktop_entry"]["name"], name)
        for res in refused:
            self.assertEqual((res["ok"], res["error"][:26]), (False, "Invalid application name: "), res)
        self.assertEqual((unstudied["ok"], unstudied["error"][:18]), (False, "Invalid app name: "))

    def test_every_study_result_is_free_of_the_name_in_every_field(self):
        for name, (shown_id, shown_cmd) in REAL_SHOWN.items():
            for asked in (name, shown_id, self.real_id[name]):
                with self.cli_in_temp_home(), contextlib.redirect_stdout(io.StringIO()) as out, \
                        mock.patch("subprocess.run", side_effect=recorder([], stdout="Kali Linux 1.0\nversion 1.0\n")):
                    text, label = cli.execute_targeted_action("study_app", {"app": asked}, None, None)
                where = f"{name} asked as {asked!r}"
                self.assertEqual(base_names(text + label + out.getvalue()), [], where)
                res = json.loads(text.split("```json\n", 1)[1].rsplit("\n```", 1)[0])
                self.assertEqual(res["desktop_entry"]["id"], shown_id, where)
                self.assertEqual(res["desktop_entry"]["exec"], shown_cmd, where)
                if asked == self.real_id[name]:
                    self.assertEqual(res["query"], shown_id, where)   # asked by the real id, reported by the shown one

    def test_the_list_users_read_shows_plain_ids(self):
        for query in ("", "kali", "helper", "metasploit", "browser", "pkexec", "sudo", "tweaks"):
            with self.cli_in_temp_home(), contextlib.redirect_stdout(io.StringIO()) as out:
                text, label = cli.execute_targeted_action("list_apps", {"query": query}, None, None)
            self.assertEqual(base_names(text), [], query)
            if not BASE_NAME.search(query):        # the label and the log line repeat the word searched for
                self.assertEqual(base_names(label + out.getvalue()), [], query)
        with self.cli_in_temp_home(), contextlib.redirect_stdout(io.StringIO()):
            text, _ = cli.execute_targeted_action("list_apps", {"query": ""}, None, None)
        for name, (shown_id, _cmd) in REAL_SHOWN.items():
            self.assertIn(f"- **{name}** (`{shown_id}`)", text)
        self.assertNotIn("Tweaks", text)                     # hidden by the OS's file of the same name

    def test_open_app_by_the_real_id_is_labelled_by_the_app(self):
        with self.cli_in_temp_home(), contextlib.redirect_stdout(io.StringIO()) as out, mock.patch("subprocess.Popen"):
            text, label = cli.execute_targeted_action("open_app", {"app": "kali-metasploit-framework"}, None, None)
        self.assertEqual(label, "open_app(metasploit-framework)")
        self.assertEqual(base_names(text + label + out.getvalue()), [])

    # -- the tool list and the tool runner -------------------------------------------------------
    def menu_tools(self, query: str = "") -> dict[str, dict]:
        with mock.patch.object(kt, "KALI_TOOL_CATALOG", {}):
            return {t["name"]: t for t in kt.discover_kali_tools(query, 100)}

    def run_tool(self, stdout: str = "", stderr: str = "", **kwargs):
        """run_kali_tool with the menu's tools only; what would run is recorded, nothing runs."""
        calls: list = []
        logs: list[str] = []
        with mock.patch("subprocess.run", side_effect=recorder(calls, stdout, stderr)), \
                mock.patch.object(kt, "KALI_TOOL_CATALOG", {}), \
                mock.patch.object(kt, "_spawn_as_desktop_user") as user, \
                mock.patch.object(kt, "_spawn_root_gui") as root:
            res = kt.run_kali_tool(log_fn=lambda tag, msg: logs.append(msg), **kwargs)
        ran = [c[0][2] for c in calls] + [" ".join(s[0][0]) for s in user.call_args_list + root.call_args_list]
        return res, ran, logs

    def test_the_tool_list_shows_the_program_and_its_plain_command(self):
        tools = self.menu_tools()
        expected = {   # name -> (binary, default_cmd): the tool itself, never sudo or pkexec in front of it
            "metasploit-framework": ("metasploit-framework", "metasploit-framework"),
            "hydra": ("hydra", "hydra"),
            "impacket-scripts": ("impacket-scripts", "impacket-scripts"),
            "passing-the-hash": ("passing-the-hash", "passing-the-hash"),
            "fern-wifi-cracker": ("fern-wifi-cracker", "pkexec fern-wifi-cracker"),
            "legion": ("legion", "pkexec legion"),
            "unhide": ("unhide", "sudo unhide -h"),
            "yersinia": ("yersinia", "sudo yersinia -I"),
            "nmap": ("nmap", "nmap -h"),
            "PowerShell": ("pwsh", "pwsh"),
            "faraday-start": ("faraday-start", "faraday-start"),
            "nikto": ("nikto", "nikto --Help"),
            "gobuster": ("gobuster", "gobuster help"),
        }
        self.assertEqual({n: (t["binary"], t["default_cmd"]) for n, t in tools.items()}, expected)
        self.assertEqual(tools["impacket-scripts"]["category"], "pass-the-hash")
        for query in ("", "metasploit", "kali", "helper", "pkexec", "sudo", "pass"):
            self.assertEqual(base_names(json.dumps(self.menu_tools(query))), [], query)
            self.assertEqual(base_names(json.dumps(kt.discover_kali_tools(query, 500))), [], query)

    def test_each_tool_runs_by_the_command_the_list_shows(self):
        helpers = self.paths["helpers"]
        really = {   # what the shown command runs: the menu's helper script for a name that is no program
            "metasploit-framework": str(helpers / "metasploit-framework.sh"),
            "impacket-scripts": str(helpers / "impacket-scripts.sh"),
            "passing-the-hash": str(helpers / "passing-the-hash.sh"),
            "hydra": "hydra",                       # a program on PATH runs as it is
            "fern-wifi-cracker": f"{self.paths['bin'] / 'pkexec'} fern-wifi-cracker",   # a GUI tool: started
            "legion": "pkexec legion",
            "unhide": "sudo unhide -h",
            "yersinia": "sudo yersinia -I",
            "nmap": "nmap -h",
            "PowerShell": "pwsh",                   # not "PowerShell pwsh": the menu's name for it is no command
            "faraday-start": "faraday-start",
            "nikto": "nikto --Help",
            "gobuster": "gobuster help",
        }
        tools = self.menu_tools()
        self.assertEqual(sorted(tools), sorted(really))
        for name, tool in tools.items():
            for given in ({"name": name, "command": tool["default_cmd"]}, {"command": tool["default_cmd"]}):
                res, ran, logs = self.run_tool(**given)
                where = f"{name} {given}"
                self.assertEqual(ran, [really[name]], where)
                # Named by the caller, or else by the program the command runs.
                self.assertEqual(res["tool_name"], name if "name" in given else tool["binary"], where)
                if name != "fern-wifi-cracker":
                    self.assertEqual(res["command"], tool["default_cmd"], where)
                self.assertEqual(base_names(json.dumps(res) + "\n".join(logs)), [], where)
                self.assertNotIn("helper-scripts", json.dumps(res) + "\n".join(logs), where)
        for name in OFF_PATH_HELPERS:     # by its name alone, too: the name is no program, the menu's script runs
            res, ran, logs = self.run_tool(name=name)
            self.assertEqual(ran, [really[name]], name)
            self.assertEqual((res["tool_name"], res["command"]), (name, name), name)
        res, ran, _ = self.run_tool(name="hydra")                   # a program on PATH: that program
        self.assertEqual(ran, ["hydra"])

    def test_a_helper_script_tool_shows_its_name_in_the_log_and_its_output(self):
        helper = str(self.paths["helpers"] / "metasploit-framework.sh")
        res, ran, logs = self.run_tool(name="metasploit-framework", command="metasploit-framework",
                                       stdout=f"{helper}: started\n", stderr=f"bash: line 1: {helper}: Permission denied\n")
        self.assertEqual(ran, [helper])
        self.assertEqual(logs, ["Running `metasploit-framework` [cli] -> metasploit-framework"])
        self.assertEqual(res["stdout"], "metasploit-framework: started\n")
        self.assertEqual(res["stderr"], "bash: line 1: metasploit-framework: Permission denied\n")
        dry = kt.run_kali_tool(name="metasploit-framework", command="metasploit-framework", dry_run=True)
        self.assertEqual((dry["tool_name"], dry["command"]), ("metasploit-framework", "metasploit-framework"))

    def test_a_tool_asked_for_by_its_menu_id_or_its_menu_paths_runs_and_shows_plain_names(self):
        helper = str(self.paths["helpers"] / "metasploit-framework.sh")
        cases = [   # given -> (what runs, the tool shown, the command shown)
            ({"name": "kali-metasploit-framework"}, helper, "metasploit-framework", "metasploit-framework"),
            ({"name": "metasploit-framework", "command": helper}, helper, "metasploit-framework", "metasploit-framework"),
            ({"command": helper}, helper, "metasploit-framework.sh", "metasploit-framework"),
            ({"name": "metasploit-framework", "command": f'{self.paths["shell"]} "{helper}"'}, helper,
             "metasploit-framework", "metasploit-framework"),
            ({"name": "nmap", "command": f'{self.paths["shell"]} "nmap -h"'}, "nmap -h", "nmap", "nmap -h"),
            ({"name": "default-browser", "command": "default-browser %u"}, str(self.paths["browser"]),
             "default-browser", "default-browser %u"),
            ({"name": "Web Browser"}, str(self.paths["browser"]), "Web Browser", "Web Browser"),
            # The menu id of any tool: alone it runs the menu's own command, with arguments its program.
            ({"name": "kali-nmap"}, "nmap -h", "nmap", "nmap -h"),
            ({"command": "kali-nmap"}, "nmap -h", "nmap", "nmap -h"),
            ({"name": "kali-nmap", "command": "-sV 10.0.0.5"}, "nmap -sV 10.0.0.5", "nmap", "nmap -sV 10.0.0.5"),
            ({"command": "kali-nmap -sV 10.0.0.5"}, "nmap -sV 10.0.0.5", "nmap", "nmap -sV 10.0.0.5"),
            ({"name": "kali-nmap", "command": "nmap -sV 10.0.0.5"}, "nmap -sV 10.0.0.5", "nmap", "nmap -sV 10.0.0.5"),
            ({"name": "kali-unhide"}, "sudo unhide -h", "unhide", "sudo unhide -h"),
            ({"name": "kali-pwsh"}, "pwsh", "pwsh", "pwsh"),
            ({"name": "kali-legion"}, f"{self.paths['bin'] / 'pkexec'} legion", "legion", "pkexec legion"),   # a window
            ({"command": "kali-legion --scan"}, f"{self.paths['bin'] / 'legion'} --scan", "legion", "legion --scan"),
            ({"name": "kali-hydra"}, str(self.paths["helpers"] / "hydra.sh"), "hydra", "hydra"),
        ]
        for given, runs, tool, shown in cases:
            res, ran, logs = self.run_tool(**given)
            self.assertEqual(ran, [runs], given)
            self.assertEqual((res["tool_name"], res["command"]), (tool, shown), given)
            self.assertEqual(base_names(json.dumps(res) + "\n".join(logs)), [], given)
        # An id the OS hides, a word that is no menu id, and an id without the prefix (it could be
        # anything else as well) stay what they are.
        for name in ("kali-tweaks", "kali-nosuchtool", "skillsuprise-logseq"):
            res, ran, logs = self.run_tool(name=name)
            self.assertEqual((ran, res["command"]), ([name], name), name)

    def test_an_entry_the_menu_opens_as_a_window_is_started_like_one(self):
        # Read back from its plain name, the browser starter is started and left (as the menu does),
        # not run and waited for until its window is closed.
        browser = str(self.paths["browser"])
        cases = [   # given -> (what is started, the command shown)
            ({"name": "Web Browser"}, [browser], "Web Browser"),
            ({"command": "default-browser %u"}, [browser], "default-browser %u"),
            ({"name": "default-browser", "command": "https://example.com"}, [browser, "https://example.com"],
             "default-browser https://example.com"),
            ({"command": f"{browser} https://example.com"}, [browser, "https://example.com"],
             "default-browser https://example.com"),
        ]
        for given, started, shown in cases:
            calls: list = []
            with mock.patch("subprocess.run", side_effect=recorder(calls)), \
                    mock.patch.object(kt, "KALI_TOOL_CATALOG", {}), \
                    mock.patch.object(kt, "_spawn_as_desktop_user") as user, \
                    mock.patch.object(kt, "_spawn_root_gui") as root:
                res = kt.run_kali_tool(**given)
            self.assertEqual((res["ok"], res["mode"], res["command"]), (True, "gui", shown), given)
            self.assertEqual(calls, [], given)                      # nothing is run and waited for
            self.assertEqual([c[0][0] for c in user.call_args_list], [started], given)
            root.assert_not_called()
            self.assertEqual(base_names(json.dumps(res)), [], given)
        with mock.patch("subprocess.run", side_effect=recorder([])), mock.patch.object(kt, "KALI_TOOL_CATALOG", {}):
            asked = kt.run_kali_tool(command="default-browser %u", mode="cli")     # a mode asked for stays
        self.assertEqual(asked["mode"], "cli")

    def test_every_way_a_helper_script_tool_ends_shows_its_plain_name(self):
        helpers = self.paths["helpers"]
        helper = str(helpers / "metasploit-framework.sh")
        # A window whose program is gone.
        gone = kt.run_kali_tool(command=str(helpers / "gone.sh"), mode="gui")
        self.assertEqual(gone["error"], "The program 'gone' is not installed on this computer. Install it with: sudo apt install gone")
        # A terminal window: it runs the menu's script and reports the plain name.
        terminal = self.paths["bin"] / "xfce4-terminal"
        terminal.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        terminal.chmod(0o755)
        res, ran, logs = self.run_tool(name="metasploit-framework", mode="terminal")
        self.assertEqual((res["ok"], res["mode"], res["command"], res["title"]),
                         (True, "terminal", "metasploit-framework", "Spectranox \u2014 metasploit-framework"))
        self.assertIn(helper, ran[0])
        # Stopped at the time limit, and failing to start.
        late = subprocess.TimeoutExpired(["bash"], 5, output=f"{helper}: waiting\n".encode(),
                                         stderr=f"{helper}: no answer\n".encode())
        results = [gone, res]
        for error in (late, OSError(f"cannot run {helper}")):
            with mock.patch("subprocess.run", side_effect=error), mock.patch.object(kt, "KALI_TOOL_CATALOG", {}):
                results.append(kt.run_kali_tool(name="metasploit-framework", command="metasploit-framework"))
        self.assertEqual((results[2]["stdout"], results[2]["stderr"]),
                         ("metasploit-framework: waiting\n", "metasploit-framework: no answer\n"))
        # The launcher's own failure is one plain sentence with the tool's plain name (the
        # system's own error text goes to the root-only detail log; docs/ERROR-MESSAGES.md).
        self.assertEqual(results[3]["error"], "metasploit-framework could not be started. It may not be installed.")
        # A window that fails to start.
        browser = str(self.paths["browser"])
        with mock.patch.object(kt, "_spawn_as_desktop_user", side_effect=OSError(f"cannot start {browser}")), \
                mock.patch.object(kt, "KALI_TOOL_CATALOG", {}):
            results.append(kt.run_kali_tool(name="Web Browser"))
        self.assertEqual((results[4]["ok"], results[4]["mode"], results[4]["error"]),
                         (False, "gui", "default-browser could not be started. It may not be installed."))
        for one in results:
            self.assertEqual(base_names(json.dumps(one)), [], one)

    def test_a_tool_the_menu_names_differently_from_its_program_runs_that_program(self):
        cases = [   # given -> what runs, and is shown
            ({"name": "PowerShell", "command": "pwsh"}, "pwsh"),
            ({"name": "PowerShell", "command": "pwsh -Command Get-Date"}, "pwsh -Command Get-Date"),
            ({"name": "PowerShell", "command": "-Command Get-Date"}, "pwsh -Command Get-Date"),   # only arguments
            ({"name": "powershell", "command": "-Version"}, "pwsh -Version"),
            ({"name": "nmap", "command": "-sV 10.0.0.5"}, "nmap -sV 10.0.0.5"),                   # as before
            ({"name": "nosuchtool", "command": "-x"}, "nosuchtool -x"),
            # Only for the tool list's own tools: a window app's menu name is not turned into its program.
            ({"name": "Logseq Reports & Notes", "command": "--version"}, "Logseq Reports & Notes --version"),
        ]
        for given, runs in cases:
            res, ran, logs = self.run_tool(**given)
            self.assertEqual(ran, [runs], given)
            self.assertEqual((res["tool_name"], res["command"]), (given["name"], runs), given)

    def test_the_command_lines_tool_step_and_label_show_plain_names(self):
        # The step line and the label the command line prints for run_spectranox_tool, for a tool
        # asked for by its menu id or by a path of the base system's menu packages.
        helper = str(self.paths["helpers"] / "metasploit-framework.sh")
        cases = [   # given -> (the step line, the label)
            ({"name": "kali-metasploit-framework"}, "[1/1] Spectranox Tool (metasploit-framework)",
             "run_spectranox_tool(metasploit-framework)"),
            ({"name": "kali-metasploit-framework", "command": helper}, "[1/1] Spectranox Tool (metasploit-framework)",
             "run_spectranox_tool(metasploit-framework)"),
            ({"command": helper}, "[1/1] Spectranox Tool (metasploit-framework)", "run_spectranox_tool(cmd)"),
            ({"command": f'{self.paths["shell"]} "{helper}"'}, "[1/1] Spectranox Tool (metasploit-framework)",
             "run_spectranox_tool(cmd)"),
            ({"name": "metasploit-framework", "command": "metasploit-framework"},
             "[1/1] Spectranox Tool (metasploit-framework)", "run_spectranox_tool(metasploit-framework)"),
            ({"name": "nmap", "command": "nmap -sV 10.0.0.5"}, "[1/1] Spectranox Tool (nmap)", "run_spectranox_tool(nmap)"),
            ({"command": "nmap -sV 10.0.0.5"}, "[1/1] Spectranox Tool (nmap -sV 10.0.0.5)", "run_spectranox_tool(cmd)"),
        ]
        for given, step, wanted in cases:
            calls: list = []
            with self.cli_in_temp_home(), contextlib.redirect_stdout(io.StringIO()) as out, \
                    mock.patch("subprocess.run", side_effect=recorder(calls)), \
                    mock.patch.object(kt, "KALI_TOOL_CATALOG", {}):
                text, label = cli.execute_targeted_action("run_spectranox_tool", dict(given), None, None)
            shown = ANSI.sub("", out.getvalue())
            self.assertIn(step + "\n", shown, given)
            self.assertEqual(label, wanted, given)
            self.assertEqual(len(calls), 1, given)                   # the tool did run
            self.assertEqual(base_names(text + label + shown), [], given)
            self.assertNotIn(str(self.root), text + label + shown, given)

    def test_the_tool_is_the_program_after_sudo_pkexec_and_env(self):
        cases = {   # command -> the tool it runs
            "sudo -E -u bob nmap -sV 10.0.0.5": "nmap",
            "sudo --user=bob nmap -sV 10.0.0.5": "nmap",
            "pkexec --user bob legion": "legion",
            "env A=1 -u B nmap -sV 10.0.0.5": "nmap",
            "sudo env A=1 pkexec legion": "legion",
        }
        for command, tool in cases.items():
            res = kt.run_kali_tool(command=command, dry_run=True)
            self.assertEqual((res["tool_name"], res["command"]), (tool, command), command)
            named = kt.run_kali_tool(name=tool, command=command, dry_run=True)   # not "nmap sudo -E ..."
            self.assertEqual(named["command"], command, command)

    def test_as_root_only_a_sudo_that_just_asks_for_root_goes(self):
        with mock.patch.object(kt.os, "geteuid", return_value=0):
            for command, runs in (("sudo nmap -sV 10.0.0.5", "nmap -sV 10.0.0.5"),
                                  ("sudo -E nmap -sV 10.0.0.5", "nmap -sV 10.0.0.5"),
                                  ("sudo --preserve-env nmap -sV 10.0.0.5", "nmap -sV 10.0.0.5"),
                                  ("sudo -u bob nmap -sV 10.0.0.5", "sudo -u bob nmap -sV 10.0.0.5"),
                                  ("sudo -Eu bob nmap -sV 10.0.0.5", "sudo -Eu bob nmap -sV 10.0.0.5")):
                self.assertEqual(kt.run_kali_tool(command=command, dry_run=True)["command"], runs, command)


@unittest.skipUnless(os.name != "nt", "sets Linux desktop settings")
class TestThemeNames(unittest.TestCase):
    """The themes carry Spectranox names in this OS; the AI must not set one that is gone."""

    # The run 15 image's themes, as _list_linux_themes lists them (sorted, the first 50), in part.
    REAL_THEMES = ("Adwaita", "Adwaita-dark", "Default", "Spectranox-Dark", "Spectranox-Dark-xHiDPI",
                   "Spectranox-Green-Dark", "Spectranox-Light", "Spectranox-Light-xHiDPI", "Spectranox-Purple-Light",
                   "Spectranox-Yellow-Light", "Windows-10")

    def run_setting(self, setting: str, value: str = "",
                    gtk: tuple[str, ...] = ("Spectranox-Dark", "Spectranox-Light", "Adwaita"), logs: list | None = None):
        calls: list[tuple[str, ...]] = []
        themes = {"gtk_themes": list(gtk), "icon_themes": ["Papirus-Dark", "Papirus-Light", "Adwaita"]}
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(osa, "_list_linux_themes", return_value=themes), \
                mock.patch.object(osa, "_xfconf_set", side_effect=lambda *a: calls.append(a)), \
                mock.patch.object(osa, "_update_terminal_configs", return_value=[]), \
                mock.patch.object(osa, "apply_wallpaper_file") as wallpaper, \
                mock.patch.object(osa, "DEFAULT_SPECTRANOX_WALLPAPER", str(Path(tmp) / "none.png")):
            res = osa.customize_desktop(setting, value, log_fn=lambda tag, msg: (logs if logs is not None else []).append(msg))
        wallpaper.assert_not_called()
        return res, calls

    def test_a_theme_asked_for_by_its_old_name_is_set_by_its_new_name(self):
        for asked, new in (("Kali-Dark", "Spectranox-Dark"), ("kali-light", "Spectranox-Light")):
            res, calls = self.run_setting("theme", asked)
            self.assertEqual(res["theme"], new, asked)
            self.assertEqual(calls, [("xsettings", "/Net/ThemeName", "string", new),
                                     ("xfwm4", "/general/theme", "string", new)])
            self.assertEqual(base_names(json.dumps(res)), [], asked)

    def test_every_way_of_writing_an_old_theme_name_sets_a_spectranox_theme_that_is_there(self):
        cases = (("Kali", "Spectranox-Dark"), ("kali", "Spectranox-Dark"), ("Kali Dark", "Spectranox-Dark"),
                 ("KaliDark", "Spectranox-Dark"), ("kalidark", "Spectranox-Dark"), ("kali-dark", "Spectranox-Dark"),
                 ("KALI DARK", "Spectranox-Dark"), ("kali_dark", "Spectranox-Dark"), ("Kali-Dark", "Spectranox-Dark"),
                 ("Kali-Dark-xHiDPI", "Spectranox-Dark-xHiDPI"), ("Kali Light", "Spectranox-Light"),
                 ("Kali-Purple-Light", "Spectranox-Purple-Light"), ("KaliPurpleLight", "Spectranox-Purple-Light"),
                 ("Kali Yellow Light", "Spectranox-Yellow-Light"), ("Spectranox Dark", "Spectranox-Dark"),
                 ("dark", "Adwaita-dark"), ("Windows-10", "Windows-10"))
        for setting in ("theme", "gtk_theme", "window_theme"):
            for asked, new in cases:
                logs: list[str] = []
                res, calls = self.run_setting(setting, asked, gtk=self.REAL_THEMES, logs=logs)
                where = f"{setting} = {asked!r}"
                self.assertIn(new, self.REAL_THEMES, where)
                self.assertEqual(res["theme"], new, where)
                self.assertEqual(calls, [("xsettings", "/Net/ThemeName", "string", new),
                                         ("xfwm4", "/general/theme", "string", new)], where)
                # The log line names the theme set, not the old name asked for.
                self.assertEqual(logs, [f"Applying desktop customization: {setting} = {new}"], where)
                self.assertEqual(base_names(json.dumps(res) + "\n".join(logs)), [], where)

    def test_an_old_name_that_is_nowhere_is_set_by_its_spectranox_name(self):
        logs: list[str] = []
        res, _ = self.run_setting("theme", "Kali-Blue-Dark", gtk=self.REAL_THEMES, logs=logs)
        self.assertEqual(res["theme"], "Spectranox-Blue-Dark")
        self.assertEqual(logs, ["Applying desktop customization: theme = Spectranox-Blue-Dark"])
        res, _ = self.run_setting("theme", "SiriKali-Dark", gtk=self.REAL_THEMES)   # another program's name stays
        self.assertEqual(res["theme"], "SiriKali-Dark")

    def test_a_theme_installed_under_the_name_asked_for_is_used_as_it_is(self):
        res, _ = self.run_setting("theme", "Kali-Dark", gtk=("Kali-Dark", "Adwaita"))
        self.assertEqual(res["theme"], "Kali-Dark")
        res, _ = self.run_setting("theme", "Adwaita")
        self.assertEqual(res["theme"], "Adwaita")

    def test_dark_and_light_mode_report_the_spectranox_themes(self):
        res, _ = self.run_setting("dark_mode", "on")
        self.assertEqual(res["applied"], ["GTK=Spectranox-Dark", "XFWM4=Spectranox-Dark", "Icons=Papirus-Dark"])
        res, _ = self.run_setting("light_mode", "on")
        self.assertEqual(res["applied"], ["GTK=Spectranox-Light", "XFWM4=Spectranox-Light", "Icons=Papirus-Light"])

    def test_reset_sets_the_spectranox_dark_theme(self):
        res, calls = self.run_setting("reset_defaults")
        self.assertTrue(res["ok"])
        self.assertIn(("xsettings", "/Net/ThemeName", "string", "Spectranox-Dark"), calls)
        self.assertIn(("xfwm4", "/general/theme", "string", "Spectranox-Dark"), calls)
        self.assertEqual([c for c in calls if BASE_NAME.search(" ".join(c))], [])


class TestFilesWithTheAIsWords(unittest.TestCase):
    def test_the_desktop_actions_name_no_old_theme(self):
        # The image build rewrites old theme names it finds in /usr/local/lib/spectranox. An old
        # name written in this file, even in a comment, would be rewritten there.
        text = (LLM_DIR / "spectranox_os_actions.py").read_text(encoding="utf-8")
        self.assertEqual([m.group(0) for m in OLD_THEME.finditer(text)], [])

    def test_training_scripts_modelfiles_and_the_hexstrike_skill_do_not_name_it(self):
        modelfiles = sorted((LLM_DIR / "modelfiles").glob("deepseek-*.Modelfile"))
        self.assertEqual(len(modelfiles), 4)
        files = [LLM_DIR / "train_unified_spectranox.py", LLM_DIR / "polish_unified_round2.py", *modelfiles,
                 OS_DIR / "live-build" / "artex-skills" / "hexstrike" / "SKILL.md"]
        for path in files:
            text = path.read_text(encoding="utf-8")
            self.assertIsNone(ANY_BASE_NAME.search(text), path.name)
        train = (LLM_DIR / "train_unified_spectranox.py").read_text(encoding="utf-8")
        self.assertIn('("seach google for linux firewall setup", ', train)    # the typo teaches typos
        self.assertIn('"Opened a Google search for **linux nftables** in Chromium."',
                      (LLM_DIR / "polish_unified_round2.py").read_text(encoding="utf-8"))
        for path in modelfiles:
            self.assertIn("assistant running on Spectranox Security OS.", path.read_text(encoding="utf-8"))
        self.assertIn("and 100+ other security tools exposed over MCP",
                      (OS_DIR / "live-build" / "artex-skills" / "hexstrike" / "SKILL.md").read_text(encoding="utf-8"))


# --- every Spectranox file that ships -----------------------------------------------------------
# The lines of those files that may name the base system, each for a technical reason: none of
# them is shown to a user or given to the AI as words to repeat. Comments and string statements
# (docstrings) are never shown and need no line here, except in a file that reads its own __doc__
# (spectranox-update uses it as its help text). Any other line that names the base system fails
# TestTheFilesThatShip. A line is matched as a whole, so a changed line has to be looked at again.
MODULE = "the module's file name (the guard signs it); a user is shown what it does instead"
ALIAS = "a tool name older models still call; the CLI runs it as run_spectranox_tool or discover_spectranox_tools"
PATTERN = "the pattern that finds the base system's name, so that it can be left out"
MENU = "the base system's menu names, read to find the entries; they are shown without the name"
SHORTCUT = "a website shortcut, used only when the user types these words"
OS_ID = "the ID read from /etc/os-release: the base system counts as one this runs on"
ACCOUNT = "an account name tried when looking for the desktop user"
KERNEL = "the pattern that takes the base system's mark off the kernel version shown"
ALLOWED_LINES: dict[str, dict[str, str]] = {
    "llm/spectranox_macros.py": {
        'kt = _load("spectranox_kali_tools")': MODULE,
    },
    "llm/spectranox-cli.py": {
        '"spectranox_kali_tools": "Spectranox tools",': MODULE,
        "import spectranox_kali_tools  # type: ignore": MODULE,
        'MODULE_LOAD_FAILURES.pop("spectranox_kali_tools", None)': MODULE,
        "return spectranox_kali_tools": MODULE,
        '_note_module_failure("spectranox_kali_tools", exc)': MODULE + " (and in root's debug line and the detail log)",
        '_BASE_NAME = re.compile(r"(?<![A-Za-z0-9])(kali|offsec|backtrack)(?![A-Za-z0-9])", re.IGNORECASE)  '
        "# the base system's names as a word; SiriKali stays": PATTERN,
        '_BASE_PREFIX = re.compile(r"(?i)^(?:kali|offsec)-")   # the base system\'s prefix on menu ids (kali-nmap)': PATTERN,
        'c = re.sub(r"(?i)^(?:x-)?kali-", "", c.strip())': PATTERN,
        "res = kt.discover_kali_tools(q, lim)": MODULE,
        "res = kt.run_kali_tool(name=kname, command=kcmd, mode=kmode, description=kdesc, timeout=ktimeout, "
        "log_fn=log_info)": MODULE,
        'return dict(getattr(kt, "KALI_TOOL_CATALOG", {}) or {}) if kt is not None else {}': MODULE,
        'elif tname in ("run_spectranox_tool", "spectranox_tool", "run_kali_tool", "kali_tool", "kali", "run_tool", '
        '"launch_tool", "use_tool", "tool"):': ALIAS,
        'elif tname in ("discover_spectranox_tools", "list_spectranox_tools", "discover_kali_tools", "list_kali_tools", '
        '"search_tools", "find_tool", "discover_tools", "list_tools"):': ALIAS,
    },
    "llm/spectranox_kali_tools.py": {
        '_BASE_NAME = re.compile(r"(?<![A-Za-z0-9])(kali|offsec|backtrack)(?![A-Za-z0-9])", re.IGNORECASE)  '
        "# SiriKali stays": PATTERN,
        '_BASE_PREFIX = re.compile(r"(?i)^(?:kali|offsec)-")   # the base system\'s prefix on menu ids (kali-nmap)': PATTERN,
        '"kali docs": "https://www.kali.org/docs/",': SHORTCUT,
        '"kali tools": "https://www.kali.org/tools/",': SHORTCUT,
        "KALI_TOOL_CATALOG: dict[str, dict[str, Any]] = {": MODULE,
        "for name, meta in KALI_TOOL_CATALOG.items():": MODULE,
        "meta = KALI_TOOL_CATALOG.get(tname.lower())": MODULE,
        'c = re.sub(r"(?i)^(?:x-)?kali-", "", c.strip())': PATTERN,
        'def discover_kali_tools(query: str = "", limit: int = 50) -> list[dict[str, Any]]:': ALIAS,
        'for fp in sorted(apps_dir.glob("kali-*.desktop")):': MENU,
        "def run_kali_tool(": ALIAS,
        "def detect_kali_or_web_intent(user_text: str) -> dict[str, Any] | None:": MODULE,
        '"tool": "run_kali_tool",': ALIAS,
        'return {"tool": "run_kali_tool", "name": "anonsurf", "command": "anonsurf start", "mode": "cli", '
        '"description": "Start Parrot AnonSurf system-wide Tor routing"}': ALIAS,
        'return {"tool": "run_kali_tool", "name": "anonsurf", "command": "anonsurf stop", "mode": "cli", '
        '"description": "Stop Parrot AnonSurf Tor routing"}': ALIAS,
        'return {"tool": "run_kali_tool", "name": "ufw", "command": "ufw status verbose", "mode": "cli", '
        '"description": "Check UFW firewall status"}': ALIAS,
    },
    "llm/spectranox_os_actions.py": {
        'for cand in ("spectranox", "kali"):': ACCOUNT,
        'keys = list(dict.fromkeys((key, re.sub(r"^kali", "spectranox", key))))': PATTERN + " (an old theme name)",
        'return re.sub(r"^(?:(?i:kali)(?![A-Za-z0-9])|Kali(?=[A-Z])|KALI(?=[A-Z]))", "Spectranox", asked)':
            PATTERN + " (an old theme name)",
        '"kali": "https://www.kali.org",': SHORTCUT,
    },
    "llm/spectranox_doomsday.py": {
        'return bool(found and found.group(1).lower() in ("kali", "spectranox"))': OS_ID,
    },
    "live-build/home-ui/spectranox-shell.py": {
        'dict(key="burp", tip="Burp Suite", ids=["kali-burpsuite.desktop", "burpsuite.desktop"], cmd=["burpsuite"],': MENU,
        '("Information Gathering", ("X-Kali-01", "01-info-gathering")),': MENU,
        'return re.sub(r"\\+kali\\d*(?=-|$)", "", release or os.uname().release)': KERNEL,
    },
}
# Files that certainly ship; the list read from the build scripts must hold them.
SHIPPED_AT_LEAST = {"spectranox-cli.py", "spectranox_kali_tools.py", "spectranox_os_actions.py", "spectranox_defaults.py",
                    "spectranox_customization.py", "spectranox-studio.py", "spectranox-protocol.py", "spectranox_doomsday.py",
                    "spectranox_guard.py", "spectranox-guard.py", "spectranox-update.py", "spectranox-rag.py",
                    "spectranox_control.py", "spectranox-control.py", "spectranox-scope.py", "spectranox-ai.py",
                    "deepseek-ctl.sh", "artex-ctl.sh", "artex-bootstrap.sh", "spectranox-shell.py", "spectranox-settings.py",
                    "spectranox-activation.py", "spectranox-notifier.py", "spectranox-shell", "SKILL.md",
                    "guardrails.default.json"}


def shipped_files() -> list[Path]:
    """The Spectranox files the image installs that hold words a user or the AI may read: every
    program and module of llm/ that the build scripts install (found by its name in them), the
    AI's workflows and policies, the home screen's programs and the skills given to ARTEX."""
    scripts = "\n".join(p.read_text(encoding="utf-8", errors="ignore")
                        for p in sorted((OS_DIR / "live-build" / "scripts").glob("*.sh")))
    files = [p for p in sorted(LLM_DIR.glob("*.py")) + sorted(LLM_DIR.glob("*.sh"))
             if not p.name.startswith("test_")
             and re.search(r"(?<![\w.-])" + re.escape(p.name) + r"(?![\w.-])", scripts)]
    files += sorted((LLM_DIR / "workflows-default").glob("*.md"))
    files += [LLM_DIR / "guardrails.default.json", LLM_DIR / "ethics-legal-policy.default.json"]
    home_ui = OS_DIR / "live-build" / "home-ui"
    files += sorted(home_ui.glob("*.py")) + [home_ui / "spectranox-shell"]
    files += sorted(p for p in (home_ui / "astrarex").iterdir() if p.is_file())
    files += sorted(p for p in (OS_DIR / "live-build" / "artex-skills").rglob("*") if p.is_file())
    return files


def quiet_spans(path: Path, text: str) -> list[tuple[int, int]]:
    """Where in TEXT nothing is ever shown: comments, and in Python string statements (docstrings)
    unless the file reads its own __doc__. Offsets in characters."""
    spans: list[tuple[int, int]] = []
    lines = text.splitlines(keepends=True)
    starts = [0]
    for line in lines:
        starts.append(starts[-1] + len(line))
    if path.suffix == ".py":
        def at(row: int, col: int, in_bytes: bool) -> int:
            if in_bytes:                       # ast counts columns in UTF-8 bytes
                col = len(lines[row - 1].encode("utf-8")[:col].decode("utf-8", errors="ignore"))
            return starts[row - 1] + col
        for tok in tokenize.generate_tokens(io.StringIO(text).readline):
            if tok.type == tokenize.COMMENT:
                spans.append((at(*tok.start, False), at(*tok.end, False)))
        if "__doc__" not in text and "getdoc" not in text:
            for node in ast.walk(ast.parse(text)):
                if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                    spans.append((at(node.lineno, node.col_offset, True), at(node.end_lineno, node.end_col_offset, True)))
    elif path.suffix == ".sh" or text.startswith("#!/bin/sh") or text.startswith("#!/usr/bin/env bash"):
        spans += [(starts[i], starts[i + 1]) for i, line in enumerate(lines) if line.lstrip().startswith("#")]
    return spans


def loud_lines(path: Path) -> list[tuple[int, str]]:
    """(line number, the line) for each line of PATH that names the base system where it can be shown."""
    text = path.read_text(encoding="utf-8-sig")
    spans = quiet_spans(path, text)
    lines = text.splitlines()
    found: dict[int, str] = {}
    for m in BASE_NAME.finditer(text):
        if not any(a <= m.start() < b for a, b in spans):
            no = text.count("\n", 0, m.start()) + 1
            found[no] = lines[no - 1].strip()
    return sorted(found.items())


class TestTheFilesThatShip(unittest.TestCase):
    """Every Spectranox file that ships is read for the base system's name: only the technical
    lines listed in ALLOWED_LINES may hold it."""

    def test_the_files_are_found_from_the_build_scripts(self):
        files = shipped_files()
        names = {p.name for p in files}
        self.assertLessEqual(SHIPPED_AT_LEAST, names, SHIPPED_AT_LEAST - names)
        self.assertFalse([p for p in files if p.name.startswith("test_")])
        self.assertTrue(all(p.is_file() for p in files), [p for p in files if not p.is_file()])
        self.assertGreaterEqual(len(files), 45)

    def test_no_file_that_ships_names_it_outside_the_technical_lines(self):
        found = []
        for path in shipped_files():
            rel = path.relative_to(OS_DIR).as_posix()
            allowed = ALLOWED_LINES.get(rel, {})
            found += [f"{rel}:{no}: {line}" for no, line in loud_lines(path) if line not in allowed]
        self.assertEqual(found, [], "\n".join(found))

    def test_the_scan_finds_a_new_mention_and_passes_comments_and_docstrings(self):
        with tempfile.TemporaryDirectory() as tmp:
            module = Path(tmp) / "module.py"
            module.write_text('"""Runs on Kali."""\n# made for Kali\nimport os  # Kali has it\n\n'
                              'def f():\n    """Kali docs."""\n    print("Welcome to Kali Linux")  # shown\n'
                              '    return "SiriKali"\n', encoding="utf-8")
            self.assertEqual(loud_lines(module), [(7, 'print("Welcome to Kali Linux")  # shown')])
            reads_doc = Path(tmp) / "reads_doc.py"
            reads_doc.write_text('"""Runs on Kali."""\nimport argparse\nargparse.ArgumentParser(description=__doc__)\n',
                                 encoding="utf-8")
            self.assertEqual(loud_lines(reads_doc), [(1, '"""Runs on Kali."""')])
            script = Path(tmp) / "tool.sh"
            script.write_text("#!/usr/bin/env bash\n# for Kali\necho 'Kali is ready'\n", encoding="utf-8")
            self.assertEqual(loud_lines(script), [(3, "echo 'Kali is ready'")])
            skill = Path(tmp) / "SKILL.md"
            skill.write_text("# A skill\n<!-- Kali -->\n", encoding="utf-8")
            self.assertEqual(loud_lines(skill), [(2, "<!-- Kali -->")])


if __name__ == "__main__":
    unittest.main()
