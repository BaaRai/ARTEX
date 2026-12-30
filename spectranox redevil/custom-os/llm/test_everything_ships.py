"""Everything the project built is a working part of the image.

The image is made two ways: patch-iso-packages.sh puts the project's parts into the
original base image (the path the next image and the test machine take), and
build-iso.sh builds one from nothing. Each has install lists that are kept by hand, so
a program can be written, tested and still never reach a user. These tests install
the project's parts into two empty folders exactly as the two paths do, and then ask:

  * does every library, data file and command that an installed program loads or
    starts go into the image too, at the place it is loaded from?   (by name)
  * does every entry of every install list have its source file?
  * does the check of a finished image (image-checks.sh: product_files, read by
    patch-iso-packages.sh, make-dev-disk.sh and verify-iso.sh) name every one of
    those files by its path?
  * do both paths install the control layer (scope and permitted targets, the
    conversation page, the remote link, the plans) and the guard?
  * do the package lists name what the cover switch and the timed scans need?

Run from llm/:  python3 -m unittest test_everything_ships
"""

import ast
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
OS_DIR = HERE.parent
LB = OS_DIR / "live-build"
SCRIPTS = LB / "scripts"
SECURITY = LB / "security"
HOME_UI = LB / "home-ui"
LAUNCHERS = HOME_UI / "launchers"
HOOKS = LB / "overlay" / "hooks" / "live"
PACKAGE_LISTS = LB / "package-lists"
PATCH = SCRIPTS / "patch-iso-packages.sh"
BUILD_ISO = SCRIPTS / "build-iso.sh"
PATCH_TERMINAL = SCRIPTS / "patch-iso-terminal-ai.sh"
SYNC_TOOLS = SCRIPTS / "sync-container-tools.sh"
IMAGE_CHECKS = SCRIPTS / "image-checks.sh"
VERIFY_ISO = SCRIPTS / "verify-iso.sh"
DEV_DISK = SCRIPTS / "make-dev-disk.sh"
ON_DEMAND = SCRIPTS / "apply-on-demand-services.sh"
ON_LINUX = sys.platform.startswith("linux")
LIB = "usr/local/lib/spectranox"


def read_lf(path):
    """File text with Windows line endings removed, as every install step reads it."""
    return Path(path).read_bytes().replace(b"\r\n", b"\n").decode("utf-8")


def digest_of_source(path):
    return hashlib.sha256(Path(path).read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def have(cmd):
    return shutil.which(cmd) is not None


# --------------------------------------------------------------------------
# The project's own files: what a program can load, and where it is kept.
# --------------------------------------------------------------------------
def project_sources():
    """name -> file, for every program, library and data file kept in llm/ and home-ui/."""
    found = {}
    for folder, suffixes in ((HERE, (".py", ".json", ".sh")), (HOME_UI, (".py", ""))):
        for path in sorted(folder.iterdir()):
            if not path.is_file() or path.suffix not in suffixes:
                continue
            if path.name.startswith(("test_", "_")) or path.name == "conftest.py":      # "_": a scratch file of a running job
                continue
            assert path.name not in found, f"{path.name} is in llm/ and in home-ui/"
            found[path.name] = path
    return found


SOURCES = project_sources()
# A library is loaded by its module name: "spectranox_guard" is llm/spectranox_guard.py.
MODULES = {name[:-3]: path for name, path in SOURCES.items() if name.endswith(".py") and name[:-3].isidentifier()}

# What a shipped program names but does not load on a user's machine. Each entry says why;
# test_no_exemption_is_kept_for_nothing takes an entry out again when nothing names it.
NOT_LOADED_IN_THE_IMAGE = {
    "plain_text_checks.py": "the guard takes its presence for a development folder (tests may then point it at a "
                            "stand-in server): it must never be in an image",
}


def names_in_python(text):
    """Every module a Python program imports and every short text it holds outside its
    descriptions: a library is loaded by a name the program carries as a text."""
    tree = ast.parse(text.lstrip("\ufeff"))
    described = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            body = getattr(node, "body", [])
            if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant):
                described.add(id(body[0].value))
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            names.add(node.module.split(".")[0])
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in described:
            if 0 < len(node.value) <= 200 and "\n" not in node.value and " " not in node.value.strip():
                names.add(node.value.strip())
    return names


def names_in_other_text(text):
    """File names and paths a shell program or a launcher holds."""
    return set(re.findall(r"[A-Za-z0-9_./@-]+", text))


def is_python(path):
    if path.suffix == ".py":
        return True
    if path.suffix:
        return False
    first = read_lf(path).split("\n", 1)[0]
    return first.startswith("#!") and "python" in first


def loads_of(path):
    """What the program at PATH (a source file) loads: source name -> the places in the image
    it is looked for at (any one of them will do; none named: any place will do)."""
    if path.suffix == ".json":
        return {}
    text = read_lf(path)
    python = is_python(path)
    found = {}
    for name in (names_in_python(text) if python else names_in_other_text(text)):
        last = name.rsplit("/", 1)[-1]
        if python and name in MODULES:
            loaded, want = MODULES[name].name, f"{LIB}/{name}.py"
        elif last in SOURCES:
            loaded = last
            if name.startswith(("/usr/", "/etc/", "/opt/")):
                want = name.lstrip("/")                      # the program names the place itself
            elif last.endswith(".py") and last[:-3] in MODULES:
                want = f"{LIB}/{last}"                       # a library: beside the others
            else:
                want = None
        else:
            continue
        found.setdefault(loaded, set())
        if want:
            found[loaded].add(want)
    found.pop(path.name, None)
    return found


# --------------------------------------------------------------------------
# The two ways an image gets the project's parts, run on empty folders.
# --------------------------------------------------------------------------
def run(cmd, env=None, timeout=600):
    return subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=timeout)


def files_of(root):
    """Every file and link under ROOT, as a path from its top."""
    out = set()
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d != "__pycache__"]
        for name in filenames + [d for d in dirnames if os.path.islink(os.path.join(dirpath, d))]:
            out.add(os.path.relpath(os.path.join(dirpath, name), root).replace(os.sep, "/"))
    return out


def patch_parts_section():
    text = read_lf(PATCH)
    return text[text.index("# --- the project's own parts"):text.index("# --- the initramfs ---")]


def guard_command(root):
    """apply-guard.sh as guard-root.sh, apply-guard-to-iso.sh and make-dev-disk.sh run it; its
    last step is apply-control.sh."""
    return ["bash", "-c", 'bash <(sed \'s/\\r$//\' "$1") "$2" "$3" "$4"', "guard",
            (SCRIPTS / "apply-guard.sh").as_posix(), root.as_posix(), HERE.as_posix(), LB.as_posix()]


def build_iso_staging_lines():
    """The lines of build-iso.sh that put the project's programs, home screen and protocol
    command where the build takes them from, with the project's folder in place of /workspace."""
    wanted = re.compile(r"includes\.chroot/(usr/local/|usr/bin|etc/spectranox/(guardrails|ethics)|"
                        r"opt/spectranox-desktop/(home-ui|doomsday-src|apply-home-ui|apply-doomsday))")
    out, in_loop = [], False
    for line in read_lf(BUILD_ISO).split("\n"):
        stripped = line.strip()
        if re.match(r"for (pyf|part) in ", stripped):
            in_loop = True
        if in_loop or (wanted.search(stripped) and re.match(r"(sed|chmod|ln|mkdir|cp) ", stripped)):
            out.append(stripped)
        if in_loop and stripped == "done":
            in_loop = False
    return "\n".join(out).replace("/workspace/", OS_DIR.as_posix() + "/")


class Roots:
    """The two folders, made once for the whole module."""
    made = None

    @classmethod
    def get(cls):
        if cls.made is None:
            cls.made = cls.make()
        return cls.made

    @classmethod
    def make(cls):
        tmp = Path(tempfile.mkdtemp(prefix="everything-ships-"))
        unittest.addModuleCleanup(shutil.rmtree, tmp, True)
        result = {}

        # --- the patch (patch-iso-packages.sh, and make-dev-disk.sh which runs the same functions)
        root, work = tmp / "patch-root", tmp / "patch-work"
        (root / "etc/xdg/autostart").mkdir(parents=True)
        work.mkdir()
        script = tmp / "parts.sh"
        script.write_text("set -euo pipefail\n" + patch_parts_section() + "\ninstall_home_screen\ninstall_programs\n",
                          encoding="utf-8", newline="\n")
        env = dict(os.environ, SQ=root.as_posix(), WORK=work.as_posix(), SCRIPTS=SCRIPTS.as_posix(),
                   HOME_UI=HOME_UI.as_posix(), LLM_DIR=HERE.as_posix(), LB_DIR=LB.as_posix())
        res = run(["bash", script.as_posix()], env=env)
        log = "step 5a of patch-iso-packages.sh:\n" + res.stdout + res.stderr
        own = files_of(root) if res.returncode == 0 else set()
        ok = res.returncode == 0
        if ok:
            res = run(guard_command(root))
            log += "\nthe guard (guard-root.sh):\n" + res.stdout + res.stderr
            ok = res.returncode == 0
        result["the patch (patch-iso-packages.sh)"] = dict(root=root, ok=ok, log=log, own=own,
                                                           guarded=(files_of(root) - own) if ok else set())

        # --- the full build (build-iso.sh stages, hooks 0200 and 0600 install, apply-guard-to-iso.sh)
        variant = tmp / "variant"
        root = variant / "includes.chroot"
        for d in ("usr/local/bin", "etc/spectranox", "etc/xdg/autostart", "opt/spectranox-desktop"):
            (root / d).mkdir(parents=True)
        stage = tmp / "stage.sh"
        stage.write_text("set -euo pipefail\n" + build_iso_staging_lines() + "\n", encoding="utf-8", newline="\n")
        res = run(["bash", stage.as_posix()], env=dict(os.environ, VARIANT_DIR=variant.as_posix()))
        log = "what build-iso.sh stages:\n" + res.stdout + res.stderr
        ok = res.returncode == 0
        staged = root / "opt/spectranox-desktop"
        if ok:      # hook 0200: /opt/spectranox-desktop/apply-home-ui.sh "/" /opt/spectranox-desktop/home-ui
            res = run(["bash", (staged / "apply-home-ui.sh").as_posix(), root.as_posix(), (staged / "home-ui").as_posix()],
                      env=dict(os.environ, SPECTRANOX_CHAT_FILE=""))
            log += "\nhook 0200 (apply-home-ui.sh):\n" + res.stdout + res.stderr
            ok = res.returncode == 0
        if ok:      # hook 0600: /opt/spectranox-desktop/apply-doomsday.sh "/" /opt/spectranox-desktop/doomsday-src
            res = run(["bash", (staged / "apply-doomsday.sh").as_posix(), root.as_posix(), (staged / "doomsday-src").as_posix(),
                       (tmp / "no-such-folder").as_posix()])
            log += "\nhook 0600 (apply-doomsday.sh):\n" + res.stdout + res.stderr
            ok = res.returncode == 0
        own = set()
        if ok:
            shutil.rmtree(staged)       # hook 0600 ends with: rm -rf /opt/spectranox-desktop
            own = files_of(root)
            res = run(guard_command(root))
            log += "\nthe guard (apply-guard-to-iso.sh):\n" + res.stdout + res.stderr
            ok = res.returncode == 0
        result["the full build (build-iso.sh)"] = dict(root=root, ok=ok, log=log, own=own,
                                                       guarded=(files_of(root) - own) if ok else set())
        return result


def in_image(root, rel):
    """The file at REL inside ROOT, links followed as the image would follow them; None when
    there is none."""
    seen = 0
    path = Path(root, rel)
    while path.is_symlink() and seen < 10:
        target = os.readlink(path)
        path = Path(root, target.lstrip("/")) if target.startswith("/") else path.parent / target
        seen += 1
    return path if path.is_file() else None


def shipped_digests(root):
    out = {}
    for rel in files_of(root):
        path = Path(root, rel)
        if path.is_file() and not path.is_symlink():
            out.setdefault(hashlib.sha256(path.read_bytes()).hexdigest(), rel)
    return out


def shipped_sources(root):
    """source name -> where it is in ROOT, for every project file that is there as it is in the project."""
    digests = shipped_digests(root)
    found = {}
    for name, path in SOURCES.items():
        if path.is_file() and digest_of_source(path) in digests:
            found[name] = digests[digest_of_source(path)]
    return found


def product_files(*args):
    """What image-checks.sh says a finished image must hold."""
    res = run(["bash", "-c", 'source <(sed \'s/\\r$//\' "$1"); shift; product_files "$@"', "checks", IMAGE_CHECKS.as_posix(), *args])
    if res.returncode != 0:
        raise AssertionError("image-checks.sh has no usable product_files: " + res.stderr)
    return [line for line in res.stdout.split("\n") if line]


# Files an install step makes whose names are not fixed, or that the image has anyway.
def is_counted(rel):
    if rel.startswith("etc/spectranox/workflows/"):        # one file for each of llm/workflows-default/*.md
        return False
    if rel in ("etc/os-release", "usr/lib/os-release"):    # the base system's; the guard only adds lines
        return False
    if rel == "etc/sudoers.d/spectranox-path":             # only the patches write it: it repeats the path the
        return False                                       # base system's own sudo settings already give
    return True


# --------------------------------------------------------------------------
# 1. Every install list entry has its source file (any platform: read from the texts)
# --------------------------------------------------------------------------
def program_files():
    block = re.search(r"^PROGRAM_FILES=\((.*?)\)$", read_lf(PATCH), re.S | re.M).group(1)
    return [tuple(word.split(":", 1)) for word in block.split()]


def array_of(script, name):
    block = re.search(rf"^{name}=\((.*?)\)$", read_lf(script), re.S | re.M).group(1)
    return [word.strip('"') for word in block.split() if not word.startswith("#")]


class InstallListsHaveTheirSourcesTests(unittest.TestCase):
    def test_every_entry_of_every_install_list_has_its_source_file(self):
        lists = {
            "patch-iso-packages.sh PROGRAM_FILES": [HERE / src for src, _ in program_files()],
            "build-iso.sh": [OS_DIR / m for m in re.findall(r"/workspace/((?:llm|live-build/home-ui)/[A-Za-z0-9_./-]+)", read_lf(BUILD_ISO))]
                            + [HERE / w for line in re.findall(r"^for (?:pyf|part) in ([^;]+); do", read_lf(BUILD_ISO), re.M) for w in line.split()],
            "patch-iso-terminal-ai.sh": [OS_DIR / m for m in re.findall(r"/workspace/((?:llm|live-build/home-ui)/[A-Za-z0-9_./-]+)", read_lf(PATCH_TERMINAL))],
            "sync-container-tools.sh": [OS_DIR / m for m in re.findall(r"/workspace/(llm/[A-Za-z0-9_./-]+)", read_lf(SYNC_TOOLS))],
            "apply-control.sh MODULES": [HERE / m for m in array_of(SCRIPTS / "apply-control.sh", "MODULES")],
            "apply-control.sh COMMANDS": [HERE / pair.split(":")[0] for pair in array_of(SCRIPTS / "apply-control.sh", "COMMANDS")],
            "apply-control.sh GTK_APPS": [HOME_UI / g for g in array_of(SCRIPTS / "apply-control.sh", "GTK_APPS")],
            "apply-guard.sh": [HERE / m for m in re.findall(r'"\$LLM_DIR/([A-Za-z0-9_.-]+)"', read_lf(SCRIPTS / "apply-guard.sh"))]
                              + [LB / m for m in re.findall(r'"\$LB_DIR/([A-Za-z0-9_./-]+)"', read_lf(SCRIPTS / "apply-guard.sh"))
                                 if not m.startswith("scripts/")],
            "apply-doomsday.sh": [HERE / m for m in re.findall(r'"\$LLM_DIR/([A-Za-z0-9_.-]+)"', read_lf(SCRIPTS / "apply-doomsday.sh"))],
        }
        for name, paths in lists.items():
            with self.subTest(list=name):
                self.assertGreater(len(paths), 0, f"{name}: the list was not found as this test reads it")
                missing = [f"{name} names {p.relative_to(OS_DIR).as_posix()}, which is not in the project"
                           for p in paths if not p.exists()]
                self.assertEqual(missing, [], "\n".join(missing))

    def test_the_lists_are_read_whole(self):
        self.assertIn(("spectranox-cli.py", "usr/local/bin/spectranox"), program_files())
        self.assertIn("spectranox_policy.py", array_of(SCRIPTS / "apply-control.sh", "MODULES"))
        self.assertIn("spectranox-chat.py:spectranox-chat", array_of(SCRIPTS / "apply-control.sh", "COMMANDS"))

    def test_there_are_launchers_to_install(self):
        self.assertGreaterEqual(len(list(LAUNCHERS.glob("*.desktop"))), 3, "home-ui/launchers holds the tools' menu entries")

    def test_the_other_install_lists_follow_the_patch(self):
        """The terminal patch and the builder's own copy ship every library and data file of
        PROGRAM_FILES at the same place."""
        terminal = set(re.findall(r'/workspace/llm/(\S+) > "\$\{SQ\}/(\S+)"', read_lf(PATCH_TERMINAL)))
        sync = set(re.findall(r"/workspace/llm/(\S+) > /(\S+)", read_lf(SYNC_TOOLS)))
        for src, dest in program_files():
            with self.subTest(file=src):
                self.assertIn((src, dest), terminal, f"patch-iso-terminal-ai.sh does not install {src} to /{dest}")
                self.assertIn((src, dest), sync, f"sync-container-tools.sh does not install {src} to /{dest}")

    def test_the_builder_s_copy_is_read_once_before_it_is_called_synced(self):
        text = read_lf(SYNC_TOOLS)
        compiled = re.search(r"python3 -m py_compile((?:[^\n]*\\\n)+[^\n]*)", text).group(1)
        self.assertIn("/usr/local/lib/spectranox/spectranox_blackarch.py", compiled)
        self.assertIn("json.load(open(sys.argv[1], encoding=\"utf-8\"))' /usr/local/lib/spectranox/blackarch-pack.json\n", text)
        self.assertLess(text.index("blackarch-pack.json\n", text.index("json.load")), text.index('echo "[OK] Synced'))

    def test_the_full_build_stages_what_the_patch_installs(self):
        staged = set(re.findall(r'/workspace/llm/(\S+) > "\$VARIANT_DIR/includes\.chroot/(\S+)"', read_lf(BUILD_ISO)))
        for words, dest in re.findall(r'^for (?:pyf|part) in ([^;]+); do\n\s+sed [^\n]*> "\$VARIANT_DIR/includes\.chroot/(\S+)/\$\{(?:pyf|part)\}"',
                                      read_lf(BUILD_ISO), re.M):
            staged.update((w, f"{dest}/{w}") for w in words.split())
        for src, dest in program_files():
            with self.subTest(file=src):
                self.assertIn((src, dest), staged, f"build-iso.sh does not put {src} at /{dest}")


# --------------------------------------------------------------------------
# 2. What an installed program loads is installed, by both paths
# --------------------------------------------------------------------------
@unittest.skipUnless(ON_LINUX and have("bash"), "installs the project's parts into empty folders with the build's own scripts")
class EverythingLoadedIsShippedTests(unittest.TestCase):
    def roots(self):
        roots = Roots.get()
        for name, made in roots.items():
            self.assertTrue(made["ok"], f"{name}: the project's parts could not be installed as that path installs them:\n{made['log']}")
        return roots

    def test_both_paths_install_without_a_fault(self):
        self.roots()

    def closure(self, root):
        """Every project file the shipped programs load, by following what each one names:
        name -> (a file that names it, the places it is looked for at)."""
        shipped = shipped_sources(root)
        reached, todo, done = {}, sorted(shipped), set()
        while todo:
            name = todo.pop()
            if name in done or not SOURCES[name].is_file():
                continue
            done.add(name)
            for loaded, wants in loads_of(SOURCES[name]).items():
                if loaded in NOT_LOADED_IN_THE_IMAGE:
                    continue
                by, places = reached.get(loaded, (name, set()))
                reached[loaded] = (by, places | wants)
                todo.append(loaded)
        return shipped, reached

    def test_every_library_and_file_a_shipped_program_loads_is_in_the_image(self):
        for path_name, made in self.roots().items():
            shipped, reached = self.closure(made["root"])
            self.assertIn("spectranox-cli.py", shipped, f"{path_name}: the AI command itself was not found in the folder")
            self.assertGreater(len(reached), 20, "the programs name their libraries")
            self.assertIn(f"{LIB}/spectranox_blackarch.py", reached["spectranox_blackarch.py"][1])
            self.assertIn(f"{LIB}/blackarch-pack.json", reached["blackarch-pack.json"][1])
            self.assertIn(f"{LIB}/spectranox_plans.py", reached["spectranox_plans.py"][1])
            self.assertIn(f"{LIB}/spectranox_opsec_switch.py", reached["spectranox_opsec_switch.py"][1])
            for loaded, (by, places) in sorted(reached.items()):
                with self.subTest(path=path_name, file=loaded):
                    self.assertIn(loaded, shipped, f"{path_name} does not install {loaded}, which {by} loads")
                    if places:
                        want = digest_of_source(SOURCES[loaded])
                        there = [p for p in sorted(places) if in_image(made["root"], p)
                                 and hashlib.sha256(in_image(made["root"], p).read_bytes()).hexdigest() == want]
                        self.assertNotEqual(there, [], f"{path_name} does not install the project's {loaded} at "
                                                       f"{' or '.join('/' + p for p in sorted(places))}, where it is looked for")

    def test_what_must_never_be_in_an_image_is_in_neither(self):
        for path_name, made in self.roots().items():
            names = {rel.rsplit("/", 1)[-1] for rel in files_of(made["root"])}
            shipped = shipped_sources(made["root"])
            for name, why in NOT_LOADED_IN_THE_IMAGE.items():
                with self.subTest(path=path_name, file=name):
                    self.assertNotIn(name, names, why)
                    self.assertNotIn(name, shipped, why)

    def test_no_exemption_is_kept_for_nothing(self):
        named = set()
        for name, path in SOURCES.items():
            if path.is_file():
                named.update(loads_of(path))
        for name in NOT_LOADED_IN_THE_IMAGE:
            with self.subTest(file=name):
                self.assertIn(name, SOURCES, f"{name} is no longer in the project")
                self.assertIn(name, named, f"no program names {name} any more: take it out of NOT_LOADED_IN_THE_IMAGE")

    # ---- commands that launchers and units start --------------------------------------------
    COMMAND = re.compile(r"(?<![\w/.-])((?:spectranox|deepseek)(?:-[a-z0-9]+)*|protocol)(?![\w./-])")
    OWN_PATH = re.compile(r"(?<![\w.-])/(usr/local/[A-Za-z0-9_./@-]+|usr/bin/(?:spectranox|protocol|deepseek)[A-Za-z0-9_.-]*)")

    def started_by(self, root):
        """(the file that starts it, a command name or a path from the top) for every start line."""
        out = []
        for rel in sorted(files_of(root)):
            path = Path(root, rel)
            if path.is_symlink() or not path.is_file():
                continue
            if rel.endswith(".desktop"):
                keys = ("Exec=", "TryExec=")
            elif rel.startswith("etc/systemd/system/") and rel.endswith((".service", ".conf")):
                keys = ("ExecStart=", "ExecStartPre=", "ExecStartPost=", "ExecStop=", "ExecStopPost=", "ExecCondition=", "ExecReload=")
            elif rel.startswith(("etc/udev/rules.d/", "etc/NetworkManager/dispatcher.d/")):
                keys = ("",)
            else:
                continue
            for line in path.read_text(encoding="utf-8", errors="replace").split("\n"):
                if not line.startswith(keys) or line.lstrip().startswith("#"):
                    continue
                value = line.split("=", 1)[1] if keys != ("",) else line
                out += [(rel, "/" + m) for m in self.OWN_PATH.findall(value)]
                if keys != ("",):
                    out += [(rel, m) for m in self.COMMAND.findall(value)]
        return out

    def test_every_command_a_launcher_or_a_unit_starts_is_in_the_image(self):
        for path_name, made in self.roots().items():
            root = made["root"]
            started = self.started_by(root)
            self.assertTrue(any(what == "spectranox-chat" for _, what in started), "the conversation page's launcher was read")
            self.assertTrue(any(what == "/usr/local/bin/protocol" for _, what in started), "the protocol command's unit was read")
            for by, what in sorted(set(started)):
                with self.subTest(path=path_name, starts=what, by=by):
                    if what.startswith("/"):
                        places = [what.lstrip("/")]
                    else:
                        places = [f"usr/local/bin/{what}", f"usr/bin/{what}"]
                    self.assertTrue(any(in_image(root, p) for p in places),
                                    f"{path_name}: /{by} starts {what}, which is not in the image")

    def test_the_conversation_page_opens_with_the_agreed_command(self):
        entries = [read_lf(p) for p in LAUNCHERS.glob("*.desktop")]
        self.assertTrue(any(re.search(r"^Exec=spectranox-chat --open$", text, re.M) for text in entries),
                        "a launcher opens the conversation page with: spectranox-chat --open")

    def test_every_launcher_of_the_project_is_in_the_image(self):
        for path_name, made in self.roots().items():
            for launcher in sorted(LAUNCHERS.glob("*.desktop")):
                with self.subTest(path=path_name, launcher=launcher.name):
                    self.assertIsNotNone(in_image(made["root"], f"usr/share/applications/{launcher.name}"),
                                         f"{path_name} does not install the launcher {launcher.name}")
            for entry in sorted((LAUNCHERS / "autostart").glob("*.desktop")):
                with self.subTest(path=path_name, autostart=entry.name):
                    self.assertIsNotNone(in_image(made["root"], f"etc/xdg/autostart/{entry.name}"),
                                         f"{path_name} does not install the session start entry {entry.name}")

    # ---- the two paths end with the same files, and the image check names each ---------------
    def test_both_paths_put_the_same_files_into_the_image(self):
        roots = self.roots()
        (patch_name, patch), (full_name, full) = roots.items()
        for part in ("own", "guarded"):
            a, b = {f for f in patch[part] if is_counted(f)}, {f for f in full[part] if is_counted(f)}
            with self.subTest(part=part):
                only = [f"only {patch_name} installs /{f}" for f in sorted(a - b)] + [f"only {full_name} installs /{f}" for f in sorted(b - a)]
                self.assertEqual(only, [], "\n".join(only))

    def test_the_check_of_a_finished_image_names_every_file_by_its_path(self):
        listed = {"own": product_files(), "guarded": product_files("guard")}
        self.assertEqual(len(listed["own"]), len(set(listed["own"])), "product_files names a file twice")
        self.assertEqual(len(listed["guarded"]), len(set(listed["guarded"])), "product_files guard names a file twice")
        self.assertEqual(set(listed["own"]) & set(listed["guarded"]), set())
        for path_name, made in self.roots().items():
            for part, words in (("own", "product_files"), ("guarded", "product_files guard")):
                installed = {f for f in made[part] if is_counted(f)}
                for f in sorted(installed - set(listed[part])):
                    with self.subTest(path=path_name, file=f):
                        self.fail(f"{path_name} installs /{f}, and {words} in image-checks.sh does not name it: a finished image is not checked for it")
                for f in sorted(set(listed[part]) - installed):
                    with self.subTest(path=path_name, file=f):
                        self.fail(f"{words} in image-checks.sh names /{f}, which {path_name} does not install")

    def test_the_named_parts_are_each_checked_by_path(self):
        """The parts the owner listed, by the path a user's machine loads them from."""
        own, guarded = set(product_files()), set(product_files("guard"))
        for f in (f"{LIB}/spectranox_opsec_switch.py", f"{LIB}/spectranox_tor_identity.py", f"{LIB}/spectranox_blackarch.py",
                  f"{LIB}/blackarch-pack.json", "usr/local/bin/protocol", "usr/bin/protocol", f"{LIB}/spectranox_doomsday.py",
                  "etc/systemd/system/spectranox-doomsday-enforce.service",
                  "etc/systemd/system/multi-user.target.wants/spectranox-doomsday-enforce.service",
                  "etc/systemd/system/spectranox-lockdown-clear.service", "etc/systemd/system/spectranox-doomsday-netdown@.service",
                  "usr/share/applications/spectranox-chat-page.desktop", "usr/share/applications/spectranox-cover.desktop",
                  "usr/share/applications/spectranox-studio.desktop", "etc/xdg/autostart/spectranox-remote-link.desktop"):
            with self.subTest(file=f):
                self.assertIn(f, own)
        for f in (f"{LIB}/spectranox_plans.py", "usr/local/bin/spectranox-chat", "usr/bin/spectranox-chat", f"{LIB}/spectranox_chat.py",
                  f"{LIB}/spectranox_remote.py", f"{LIB}/spectranox_policy.py", "usr/local/bin/spectranox-scope",
                  "usr/local/bin/spectranox-control", "etc/systemd/system/spectranox-control.service",
                  "etc/systemd/system/multi-user.target.wants/spectranox-control.service",
                  f"{LIB}/spectranox-settings.py", "usr/local/bin/spectranox-settings", "usr/share/applications/spectranox-settings.desktop",
                  f"{LIB}/control.json", f"{LIB}/scope-shims.list"):
            with self.subTest(file=f):
                self.assertIn(f, guarded)


# --------------------------------------------------------------------------
# 3. The finished image is held against that list
# --------------------------------------------------------------------------
@unittest.skipUnless(have("bash"), "needs bash")
class FinishedImageIsCheckedTests(unittest.TestCase):
    def must_have(self, guard):
        """MUST_HAVE as patch-iso-packages.sh builds it before check_new_image reads it."""
        text = read_lf(PATCH)
        block = text[text.index("\nMUST_HAVE=(") + 1:text.index("# Boot records, system area, squashfs")]
        body = ('source <(sed \'s/\\r$//\' "$1")\nRULE_FILES=(); SETTINGS_UNITS=()\n' + block + '\nprintf "%s\\n" "${MUST_HAVE[@]}"\n')
        res = run(["bash", "-c", body, "must-have", IMAGE_CHECKS.as_posix()], env=dict(os.environ, SPECTRANOX_GUARD=guard))
        self.assertEqual(res.returncode, 0, res.stderr)
        return res.stdout.split()

    def test_the_patch_holds_its_image_against_every_product_file(self):
        with_guard, without = self.must_have("true"), self.must_have("false")
        for f in product_files():
            with self.subTest(file=f):
                self.assertIn(f, with_guard)
                self.assertIn(f, without)
        for f in product_files("guard"):
            with self.subTest(file=f):
                self.assertIn(f, with_guard, "the control layer and the guard are checked in a guarded image")
                self.assertNotIn(f, without, "an image made without the guard has no control layer to check")

    def test_check_new_image_stops_at_a_missing_file(self):
        text = read_lf(PATCH)
        check = text[text.index("check_new_image() {"):text.index("# The one place the note is written")]
        self.assertIn('for f in "${MUST_HAVE[@]}"; do', check)
        self.assertIn('is missing from the new image" >&2; return 1', check)

    def test_the_test_machine_reads_the_same_list(self):
        """make-dev-disk.sh reads the MUST_HAVE lines of the patch and loads the patch as a
        library (which reads image-checks.sh), so product_files is there when it does."""
        text = read_lf(DEV_DISK)
        self.assertIn("dev_must_have_block()", text)
        res = run(["bash", "-c", 'source <(sed \'s/\\r$//\' "$1"); export SCRIPTS="$2"; '
                                 'eval "$(sed \'s/\\r$//\' "$3" | awk \'/^dev_must_have_block\\(\\) \\{/,/^}/\')"; '
                                 'eval "$(sed \'s/\\r$//\' "$3" | awk \'/^dev_must_have\\(\\) \\{/,/^}/\')"; '
                                 'RULE_FILES=(); SETTINGS_UNITS=(); SPECTRANOX_GUARD=true; dev_must_have',
                   "dev", IMAGE_CHECKS.as_posix(), SCRIPTS.as_posix(), DEV_DISK.as_posix()])
        self.assertEqual(res.returncode, 0, res.stderr)
        names = res.stdout.split()
        for f in product_files() + product_files("guard"):
            with self.subTest(file=f):
                self.assertIn(f, names)

    def test_the_report_of_an_image_names_each_file_and_says_what_is_missing(self):
        tmp = Path(tempfile.mkdtemp(prefix="product-report-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        everything = product_files() + product_files("guard")
        gone = [f"{LIB}/spectranox_blackarch.py", "usr/share/applications/spectranox-chat-page.desktop", "usr/local/bin/spectranox-chat"]
        (tmp / "list").write_text("".join(f"squashfs-root/{f}\n" for f in everything if f not in gone), encoding="utf-8")
        res = run(["bash", "-c", 'source <(sed \'s/\\r$//\' "$1"); product_files_report "$2"', "report", IMAGE_CHECKS.as_posix(),
                   (tmp / "list").as_posix()])
        self.assertEqual(res.returncode, 0, res.stderr)
        lines = res.stdout.split("\n")
        for f in everything:
            with self.subTest(file=f):
                self.assertIn(f"  [MISSING] /{f}" if f in gone else f"  [IN ISO]  /{f}", lines)
        self.assertIn(f"  [FAULT] {len(gone)} of the {len(everything)} files of Spectranox's own programs are not in the image", res.stdout)
        (tmp / "list").write_text("".join(f"squashfs-root/{f}\n" for f in everything), encoding="utf-8")
        res = run(["bash", "-c", 'source <(sed \'s/\\r$//\' "$1"); product_files_report "$2"', "report", IMAGE_CHECKS.as_posix(),
                   (tmp / "list").as_posix()])
        self.assertNotIn("MISSING", res.stdout)
        self.assertIn(f"  [OK]    all {len(everything)} files of Spectranox's own programs are in the image", res.stdout)

    def test_verify_iso_prints_that_report(self):
        text = read_lf(VERIFY_ISO)
        self.assertIn('unsquashfs -l "$TMP_VERIFY/filesystem.squashfs" > "$SQUASH_LIST"', text)
        self.assertIn('\nproduct_files_report "$SQUASH_LIST"\n', text)
        self.assertLess(text.index('> "$SQUASH_LIST"'), text.index('product_files_report "$SQUASH_LIST"'))

    def test_the_full_build_holds_its_image_against_the_same_list(self):
        """build-iso.sh looks at the ISO it built before it goes to the output folder (the files
        of every image) and at the image the guard step wrote (the guard and the control layer)."""
        text = read_lf(BUILD_ISO)
        first = text.index('PARTS_MISSING="$(product_files_missing_of_iso "$BUILT_ISO" "${LB_REPO_DIR}/parts-check")"')
        moved = text.index('mv -f "$BUILT_ISO" "$FINAL_ISO"')
        guard = text.index('bash /workspace/live-build/security/apply-guard-to-iso.sh "$FINAL_ISO"')
        second = text.index('PARTS_MISSING="$(product_files_missing_of_iso "$FINAL_ISO" "${LB_REPO_DIR}/parts-check" guard)"')
        self.assertLess(text.index("source <(sed 's/\\r$//' /workspace/live-build/scripts/image-checks.sh)"), first)
        self.assertLess(first, moved, "an ISO that lacks a program does not reach the output folder")
        self.assertLess(guard, second)
        between = text[first:moved]
        self.assertIn("exit 1", between)
        self.assertIn("not put in the output folder", between)
        self.assertIn("exit 1", text[second:text.index("SUCCESS! Standalone OS ISO Built")])

    @unittest.skipUnless(ON_LINUX and have("mksquashfs") and have("unsquashfs"), "makes a small squashfs")
    def test_a_squashfs_is_held_against_the_list(self):
        tmp = Path(tempfile.mkdtemp(prefix="product-missing-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        everything = product_files("all")
        self.assertEqual(sorted(everything), sorted(product_files() + product_files("guard")))
        gone = [f"{LIB}/blackarch-pack.json", "usr/local/bin/spectranox-scope", "etc/systemd/system/spectranox-control.service"]
        root = tmp / "root"
        for f in everything:
            if f in gone:
                continue
            (root / f).parent.mkdir(parents=True, exist_ok=True)
            (root / f).write_text("x", encoding="utf-8")
        res = run(["mksquashfs", root.as_posix(), (tmp / "image.squashfs").as_posix(), "-noappend", "-quiet"])
        self.assertEqual(res.returncode, 0, res.stderr)

        def missing(*which):
            res = run(["bash", "-c", 'source <(sed \'s/\\r$//\' "$1"); shift; product_files_missing "$@"', "missing",
                       IMAGE_CHECKS.as_posix(), (tmp / "image.squashfs").as_posix(), *which])
            return res.returncode, res.stdout.split(), res.stderr

        self.assertEqual(missing("all"), (0, sorted(gone), ""))
        self.assertEqual(missing(), (0, [f"{LIB}/blackarch-pack.json"], ""))
        self.assertEqual(missing("guard"), (0, sorted(gone[1:]), ""))
        (tmp / "image.squashfs").write_text("not a squashfs", encoding="utf-8")
        rc, out, err = missing("all")
        self.assertEqual((rc, out), (1, []))
        self.assertIn("could not be listed", err)


    @unittest.skipUnless(ON_LINUX and have("mksquashfs") and have("xorriso") and hasattr(os, "geteuid") and os.geteuid() == 0,
                         "needs root, xorriso and squashfs-tools")
    def test_an_iso_file_is_opened_looked_at_and_closed_again(self):
        tmp = Path(tempfile.mkdtemp(prefix="product-iso-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        gone = "usr/local/bin/spectranox-chat"
        root, disc = tmp / "root", tmp / "disc"
        for f in product_files("all"):
            if f != gone:
                (root / f).parent.mkdir(parents=True, exist_ok=True)
                (root / f).write_text("x", encoding="utf-8")
        (disc / "live").mkdir(parents=True)
        subprocess.run(["mksquashfs", root.as_posix(), (disc / "live/filesystem.squashfs").as_posix(), "-noappend", "-quiet"],
                       check=True, capture_output=True, timeout=120)
        subprocess.run(["xorriso", "-as", "mkisofs", "-quiet", "-R", "-o", (tmp / "image.iso").as_posix(), disc.as_posix()],
                       check=True, capture_output=True, timeout=120)

        def look(image, *which):
            res = run(["bash", "-c", 'source <(sed \'s/\\r$//\' "$1"); shift; product_files_missing_of_iso "$@"', "look",
                       IMAGE_CHECKS.as_posix(), image.as_posix(), (tmp / "parts-check").as_posix(), *which])
            mounted = [line for line in Path("/proc/mounts").read_text().splitlines() if tmp.as_posix() in line]
            self.assertEqual(mounted, [], "nothing stays mounted")
            self.assertFalse((tmp / "parts-check").exists(), "the work folder is removed")
            return res

        res = look(tmp / "image.iso", "guard")
        if "could not be opened" in res.stderr:
            self.skipTest("this container may not loop-mount an ISO")
        self.assertEqual((res.returncode, res.stdout, res.stderr), (0, gone + "\n", ""))
        res = look(tmp / "image.iso")
        self.assertEqual((res.returncode, res.stdout, res.stderr), (0, "", ""), "the files of every image are all there")
        (tmp / "other.iso").write_text("not an ISO", encoding="utf-8")
        res = look(tmp / "other.iso", "all")
        self.assertEqual((res.returncode, res.stdout), (1, ""))
        self.assertIn("could not be opened", res.stderr)


# --------------------------------------------------------------------------
# 4. Both paths install the control layer and the guard
# --------------------------------------------------------------------------
class ControlLayerIsInstalledTests(unittest.TestCase):
    """Scope and permitted targets fail open when the control layer is not there, so an
    image without it would let the AI scan anything."""

    def test_the_guard_installer_ends_with_the_control_layer(self):
        guard = read_lf(SCRIPTS / "apply-guard.sh")
        call = '\nbash <(sed \'s/\\r$//\' "$LB_DIR/scripts/apply-control.sh") "${ROOT:-/}" "$LLM_DIR" "$LB_DIR"\n'
        self.assertIn(call, guard)
        after = [line for line in guard[guard.index(call) + len(call):].split("\n") if line.strip() and not line.startswith("#")]
        self.assertEqual(after, ['echo "  [guard] installed (display manager unit: ${DM_UNIT:-display-manager.service})"'],
                         "nothing but the last message comes after it: no exit before it is reached")
        self.assertNotRegex(guard[:guard.index(call)].split("ln -sf ../spectranox-update.timer")[1], r"(?m)^\s*(exit|return)\b")

    def test_the_patch_runs_the_guard_installer(self):
        self.assertIn('\nbash "${SECURITY}/guard-root.sh" "$SQ" "$KEYDIR"\n', read_lf(PATCH))
        self.assertIn('\nbash <(sed \'s/\\r$//\' "${SCRIPTS}/apply-guard.sh") "$ROOT"\n', read_lf(SECURITY / "guard-root.sh"))

    def test_the_test_machine_runs_the_guard_installer(self):
        self.assertIn('bash <(sed \'s/\\r$//\' "${SCRIPTS}/apply-guard.sh") "$SQ" "$LLM_DIR" "$LB_DIR"', read_lf(DEV_DISK))

    def test_the_full_build_runs_the_guard_installer(self):
        self.assertIn('bash /workspace/live-build/security/apply-guard-to-iso.sh "$FINAL_ISO"', read_lf(BUILD_ISO))
        self.assertIn('\nbash "${SCRIPTS}/apply-guard.sh" "$SQ"\n', read_lf(SECURITY / "apply-guard-to-iso.sh"))

    def test_the_full_build_hooks_install_the_home_screen_and_the_protocol_command_as_this_test_does(self):
        self.assertIn('/opt/spectranox-desktop/apply-home-ui.sh "/" /opt/spectranox-desktop/home-ui',
                      read_lf(HOOKS / "0200-xfce-theme.hook.chroot"))
        self.assertIn('/opt/spectranox-desktop/apply-doomsday.sh "/" /opt/spectranox-desktop/doomsday-src',
                      read_lf(HOOKS / "0600-spectranox-optimize.hook.chroot"))

    def test_the_control_layer_carries_scope_chat_remote_and_plans(self):
        modules = array_of(SCRIPTS / "apply-control.sh", "MODULES")
        commands = array_of(SCRIPTS / "apply-control.sh", "COMMANDS")
        for module in ("spectranox_control.py", "spectranox_policy.py", "spectranox_chat.py", "spectranox_remote.py",
                       "spectranox_plans.py", "spectranox_account.py", "spectranox_website.py"):
            with self.subTest(module=module):
                self.assertIn(module, modules)
        for pair in ("spectranox-control.py:spectranox-control", "spectranox-scope.py:spectranox-scope",
                     "spectranox-chat.py:spectranox-chat"):
            with self.subTest(command=pair):
                self.assertIn(pair, commands)


# --------------------------------------------------------------------------
# 5. Packages the tools need, and the service timed scans need
# --------------------------------------------------------------------------
def packages_of(list_name):
    return [line.strip() for line in read_lf(PACKAGE_LISTS / list_name).split("\n")
            if line.strip() and not line.strip().startswith("#")]


def all_listed_packages():
    return {name: packages_of(name) for name in sorted(p.name for p in PACKAGE_LISTS.glob("*.list.chroot"))}


class PackagesTheToolsNeedTests(unittest.TestCase):
    def always_installed(self):
        """What the patch and a default build always install (os-config.env: parity core)."""
        return packages_of("spectranox-default.list.chroot") + packages_of("parrot-compat-core.list.chroot")

    def test_the_cover_switch_has_its_firewall_and_tor_by_name(self):
        """The switch closes the machine with iptables and sends its traffic through tor. Both
        are named, not left to come in because another package happens to need them."""
        for package in ("iptables", "tor"):
            with self.subTest(package=package):
                self.assertIn(package, self.always_installed())
        self.assertIn("iptables", packages_of("spectranox-default.list.chroot"))

    def test_no_list_brings_a_vpn_program(self):
        """The owner's decision (size): the cover switch uses a VPN the user has set up; the
        image installs none by name."""
        for name, packages in all_listed_packages().items():
            for package in packages:
                with self.subTest(list=name, package=package):
                    self.assertNotRegex(package, r"^(wireguard|wireguard-tools|openvpn|network-manager-openvpn.*|strongswan.*|openconnect.*)$")

    def test_timed_scans_keep_their_service(self):
        """A timed scan is a line for cron. Nothing the build runs may switch cron.service off."""
        optimizations = read_lf(SCRIPTS / "apply-os-optimizations.sh")
        units = re.search(r"^DISABLE_UNITS=\((.*?)^\)", optimizations, re.S | re.M).group(1).split()
        self.assertIn("tor.service", units, "the list of units a build switches off was read")
        self.assertNotIn("cron.service", units)
        self.assertNotIn("cron.service", re.findall(r"^\s*off_at_boot (\S+)", read_lf(ON_DEMAND), re.M))

    @unittest.skipUnless(ON_LINUX and have("bash"), "runs the script on a scratch root")
    def test_cron_is_switched_on_where_it_is_installed_and_was_left_off(self):
        tmp = Path(tempfile.mkdtemp(prefix="cron-on-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        script = tmp / "apply-on-demand-services.sh"
        script.write_text(read_lf(ON_DEMAND), encoding="utf-8", newline="\n")
        link = "etc/systemd/system/multi-user.target.wants/cron.service"

        def root_with(unit_at=None, masked=False):
            root = Path(tempfile.mkdtemp(prefix="root-", dir=tmp))
            (root / "etc/systemd/system").mkdir(parents=True)
            if unit_at:
                (root / unit_at).parent.mkdir(parents=True, exist_ok=True)
                (root / unit_at).write_text("[Unit]\nDescription=cron\n[Install]\nWantedBy=multi-user.target\n", encoding="utf-8")
            if masked:
                os.symlink("/dev/null", root / "etc/systemd/system/cron.service")
            return root

        for unit_at in ("usr/lib/systemd/system/cron.service", "lib/systemd/system/cron.service"):
            with self.subTest(unit=unit_at):
                root = root_with(unit_at)
                res = run(["bash", script.as_posix(), root.as_posix()])
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertTrue((root / link).is_symlink(), res.stdout)
                self.assertEqual(os.readlink(root / link), "/" + unit_at)
                self.assertIn("timed scans", res.stdout)
                again = run(["bash", script.as_posix(), root.as_posix()])       # a second run changes nothing
                self.assertEqual(again.returncode, 0, again.stderr)
                self.assertTrue((root / link).is_symlink())
                self.assertNotIn("switched on", again.stdout)
        with self.subTest("no cron in the system: nothing is made"):
            root = root_with()
            res = run(["bash", script.as_posix(), root.as_posix()])
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertFalse(os.path.lexists(root / link))
        with self.subTest("cron switched off for good by a mask stays off"):
            root = root_with("usr/lib/systemd/system/cron.service", masked=True)
            res = run(["bash", script.as_posix(), root.as_posix()])
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertFalse(os.path.lexists(root / link))


if __name__ == "__main__":
    unittest.main()
