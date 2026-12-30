"""The owner's screen changes of 2026-12-25 really ship and are protected (build-pack).

The owner reviewed the running OS and wrote one change per screen. This test is for the
build side of three of them:

  * change 22 and 27 -- the AI's rules (the guardrails and the ethics/legal policy) are
    not editable by an ordinary user: they install owned by root and writable only by
    root, in a folder only root can write, and they sit where the signed update bundle
    replaces them, so the cloud updates them with the image. The AI's knowledge base and
    its training data are not baked into the image at all (they are served from the cloud
    / the AI engine), so a user cannot reach them; there is no such file to guard.
  * change 28 -- the Skills Uprise LMS portal is a new launcher. It must be installed by
    both build paths and named in the image check, like every other launcher.

It checks the two build paths (patch-iso-packages.sh and build-iso.sh) and the image
checks (image-checks.sh: product_files, protected_files), and it proves the mode/owner
check really flags a file a user could edit.

Run from llm/:  python3 -m unittest test_excel_ships
"""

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
HOME_UI = LB / "home-ui"
LAUNCHERS = HOME_UI / "launchers"
PATCH = SCRIPTS / "patch-iso-packages.sh"
BUILD_ISO = SCRIPTS / "build-iso.sh"
IMAGE_CHECKS = SCRIPTS / "image-checks.sh"
VERIFY_ISO = SCRIPTS / "verify-iso.sh"
ON_LINUX = sys.platform.startswith("linux")

# The AI's rules baked into the image today, by their path inside it. The knowledge base
# and the training data are not in the image (served from the cloud), so they are not here.
RULE_FILES = ("etc/spectranox/guardrails.json", "etc/spectranox/ethics-legal-policy.json")
# New files the other packages add that this package must make sure ship and are checked.
# name -> (source in the project, path inside the image). A source that is not there yet
# (another package still writing it) is reported as pending, not a silent pass.
NEW_FILES = {
    "Skills Uprise LMS portal (change 28)": (
        LAUNCHERS / "skillsuprise-lms-portal.desktop",
        "usr/share/applications/skillsuprise-lms-portal.desktop",
    ),
}


def read_lf(path):
    return Path(path).read_bytes().replace(b"\r\n", b"\n").decode("utf-8")


def have(cmd):
    return shutil.which(cmd) is not None


def image_checks_func(func, *args):
    """Run a function of image-checks.sh and return its stdout, raising on a crash."""
    res = subprocess.run(
        ["bash", "-c", 'source <(sed \'s/\\r$//\' "$1"); shift; "$@"', "checks",
         IMAGE_CHECKS.as_posix(), func, *args],
        capture_output=True, text=True, timeout=120)
    return res


def product_files(*args):
    res = image_checks_func("product_files", *args)
    assert res.returncode == 0, "product_files failed: " + res.stderr
    return [line for line in res.stdout.split("\n") if line]


def protected_files():
    res = image_checks_func("protected_files")
    assert res.returncode == 0, "protected_files failed: " + res.stderr
    return [line for line in res.stdout.split("\n") if line]


# --------------------------------------------------------------------------
# 1. The AI's rules install so a user cannot edit them (changes 22 and 27)
# --------------------------------------------------------------------------
class AiRulesInstallProtectedTests(unittest.TestCase):
    def test_the_patch_makes_the_rules_root_owned_and_only_root_writable(self):
        text = read_lf(PATCH)
        self.assertIn('chown 0:0 "${SQ}/etc/spectranox"', text,
                      "the patch does not make /etc/spectranox root-owned")
        self.assertIn('chmod 0755 "${SQ}/etc/spectranox"', text,
                      "the patch does not make /etc/spectranox writable only by root")
        # The loop names both rule files and makes each root-owned and 0644.
        self.assertIn("etc/spectranox/guardrails.json etc/spectranox/ethics-legal-policy.json", text,
                      "the patch's protect loop does not name both rule files")
        self.assertIn('chown 0:0 "${SQ}/${prot}"', text,
                      "the patch does not make the rule files root-owned")
        self.assertIn('chmod 0644 "${SQ}/${prot}"', text,
                      "the patch does not make the rule files writable only by root")
        # A missing rule file stops the build with a clear message.
        self.assertIn("was not installed, so it cannot be protected", text)

    def test_the_full_build_makes_the_rules_root_owned_and_only_root_writable(self):
        text = read_lf(BUILD_ISO)
        self.assertIn('chmod 0755 "$VARIANT_DIR/includes.chroot/etc/spectranox"', text,
                      "the full build does not make /etc/spectranox writable only by root")
        self.assertIn("chown 0:0 \"$VARIANT_DIR/includes.chroot/etc/spectranox\"", text,
                      "the full build does not make /etc/spectranox root-owned")
        self.assertIn("includes.chroot/etc/spectranox/guardrails.json", text)
        self.assertIn("includes.chroot/etc/spectranox/ethics-legal-policy.json", text)
        chmod644 = re.search(r'chmod 0644 "\$VARIANT_DIR/includes\.chroot/etc/spectranox/guardrails\.json"',
                             text)
        self.assertIsNotNone(chmod644, "the full build does not chmod 0644 the guardrails")

    def test_the_image_check_lists_the_rules_as_protected(self):
        listed = protected_files()
        self.assertIn("etc/spectranox/", listed, "the folder itself is not guarded")
        for rel in RULE_FILES:
            with self.subTest(rule=rel):
                self.assertIn(rel, listed, f"{rel} is not in image-checks.sh: protected_files")

    def test_the_rules_are_also_named_in_product_files_so_a_finished_image_is_checked_for_them(self):
        own = set(product_files())
        for rel in RULE_FILES:
            with self.subTest(rule=rel):
                self.assertIn(rel, own, f"{rel} is not named by product_files")

    def test_both_build_paths_and_verify_run_the_edit_check(self):
        self.assertIn('protected_files_bad "$NEW_SQ"', read_lf(PATCH),
                      "the patch does not check that a user cannot edit the rules")
        self.assertIn("protected_files_bad_of_iso", read_lf(BUILD_ISO),
                      "the full build does not check that a user cannot edit the rules")
        self.assertIn("protected_files_report", read_lf(VERIFY_ISO),
                      "verify-iso.sh does not report whether a user can edit the rules")

    def test_the_rules_sit_where_the_signed_update_bundle_replaces_them(self):
        """change 22: an OS update replaces the guardrails too. The updater replaces files
        under /etc/spectranox, which is where the rules install."""
        updater = read_lf(HERE / "spectranox_update.py")
        self.assertIn("/etc/spectranox", updater,
                      "the updater does not name /etc/spectranox as a folder it replaces")
        for rel in RULE_FILES:
            self.assertTrue(rel.startswith("etc/spectranox/"),
                            f"{rel} is not under /etc/spectranox, so the updater would not replace it")

    def test_knowledge_and_training_data_are_not_baked_into_the_image(self):
        """change 27: the knowledge base and the training data are not reachable by a user.
        They are served from the cloud and nothing names them as a file in the image."""
        in_image = set(product_files()) | set(product_files("guard"))
        for rel in sorted(in_image):
            with self.subTest(file=rel):
                base = rel.rsplit("/", 1)[-1].lower()
                self.assertNotIn("knowledgebase", base)
                self.assertFalse(base.endswith(".jsonl"),
                                 f"{rel} looks like training data baked into the image")


# --------------------------------------------------------------------------
# 2. The mode/owner check really flags a file a user could edit
# --------------------------------------------------------------------------
@unittest.skipUnless(ON_LINUX and have("mksquashfs") and have("unsquashfs"),
                     "builds tiny squashfs images to prove the edit check works")
class ProtectedPermsCheckWorksTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="excel-ships-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def make_squashfs(self, modes, owner_uid=0):
        """A squashfs with /etc/spectranox and the two rule files, each at the given mode."""
        root = self.tmp / f"root-{len(list(self.tmp.iterdir()))}"
        (root / "etc/spectranox").mkdir(parents=True)
        for rel in RULE_FILES:
            f = root / rel
            f.write_text("{}\n", encoding="utf-8")
            os.chmod(f, modes.get(rel, 0o644))
        os.chmod(root / "etc/spectranox", modes.get("etc/spectranox", 0o755))
        if owner_uid:
            for rel in RULE_FILES:
                os.chown(root / rel, owner_uid, owner_uid)
        sqfs = self.tmp / f"img-{root.name}.squashfs"
        res = subprocess.run(["mksquashfs", root.as_posix(), sqfs.as_posix(), "-noappend"],
                             capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)
        return sqfs

    def run_bad(self, sqfs):
        return image_checks_func("protected_files_bad", sqfs.as_posix())

    def test_a_correct_image_passes(self):
        res = self.run_bad(self.make_squashfs({}))
        self.assertEqual(res.returncode, 0, "a correct image was wrongly flagged:\n" + res.stdout)
        self.assertEqual(res.stdout.strip(), "")

    def test_a_world_writable_rule_is_flagged(self):
        res = self.run_bad(self.make_squashfs({"etc/spectranox/guardrails.json": 0o666}))
        self.assertEqual(res.returncode, 1, "a world-writable rule was not flagged")
        self.assertIn("guardrails.json", res.stdout)
        self.assertIn("any user could edit it", res.stdout)

    def test_a_group_writable_rule_is_flagged(self):
        res = self.run_bad(self.make_squashfs({"etc/spectranox/ethics-legal-policy.json": 0o664}))
        self.assertEqual(res.returncode, 1, "a group-writable rule was not flagged")
        self.assertIn("ethics-legal-policy.json", res.stdout)

    def test_a_world_writable_folder_is_flagged(self):
        res = self.run_bad(self.make_squashfs({"etc/spectranox": 0o777}))
        self.assertEqual(res.returncode, 1, "a world-writable rules folder was not flagged")
        self.assertIn("etc/spectranox", res.stdout)

    @unittest.skipUnless(getattr(os, "geteuid", lambda: -1)() == 0, "only root can give a file to another user")
    def test_a_rule_owned_by_a_user_is_flagged(self):
        res = self.run_bad(self.make_squashfs({}, owner_uid=1000))
        self.assertEqual(res.returncode, 1, "a rule owned by a user was not flagged")
        self.assertIn("not root", res.stdout)

    def test_a_missing_rule_is_flagged(self):
        root = self.tmp / "no-rules"
        (root / "etc/spectranox").mkdir(parents=True)
        sqfs = self.tmp / "no-rules.squashfs"
        subprocess.run(["mksquashfs", root.as_posix(), sqfs.as_posix(), "-noappend"],
                       capture_output=True, text=True)
        res = self.run_bad(sqfs)
        self.assertEqual(res.returncode, 1, "a missing rule was not flagged")
        self.assertIn("is not in the image", res.stdout)


# --------------------------------------------------------------------------
# 3. The new launchers the other packages add really ship (change 28)
# --------------------------------------------------------------------------
class NewLaunchersShipTests(unittest.TestCase):
    def test_every_launcher_in_the_project_is_named_by_the_image_check(self):
        """Both build paths install every file of home-ui/launchers into
        /usr/share/applications (apply-home-ui.sh), so each one must be named by
        product_files or a finished image is not checked for it. This is what makes a
        new launcher such as the Skills Uprise LMS portal ship and be checked."""
        own = set(product_files())
        for launcher in sorted(LAUNCHERS.glob("*.desktop")):
            with self.subTest(launcher=launcher.name):
                self.assertIn(f"usr/share/applications/{launcher.name}", own,
                              f"{launcher.name} is a launcher but product_files does not name it")

    def test_both_paths_install_every_launcher_in_the_project(self):
        """The patch (install_home_screen) and the full build (hook 0200) both run
        apply-home-ui.sh, which installs every file of home-ui/launchers."""
        self.assertIn('for launcher in "$SRC"/launchers/*.desktop; do', read_lf(SCRIPTS / "apply-home-ui.sh"),
                      "apply-home-ui.sh no longer installs every launcher")
        self.assertIn('for launcher in "${HOME_UI}"/launchers/*.desktop; do', read_lf(PATCH),
                      "the patch no longer checks every launcher is installed")
        self.assertIn("cp -r /workspace/live-build/home-ui/launchers", read_lf(BUILD_ISO),
                      "the full build no longer stages the launchers")

    def test_the_skills_uprise_lms_portal_ships_at_the_top_of_its_category(self):
        """change 28: the LMS portal is in the Skills Uprise category so the menu pins it
        above the others, and it ships and is checked like the rest."""
        src, rel = NEW_FILES["Skills Uprise LMS portal (change 28)"]
        if not src.exists():
            self.skipTest(f"the LMS portal launcher is not in the project yet; it belongs at {src}")
        text = read_lf(src)
        self.assertIn("X-SkillsUprise", text, "the LMS portal is not in the Skills Uprise category")
        self.assertRegex(text, r"(?m)^Name=.*LMS", "the LMS portal launcher has no LMS name")
        self.assertIn(rel, set(product_files()), f"{rel} is not named by product_files")

    def test_the_lms_portal_is_pinned_first_in_the_standalone_menu(self):
        """change 28 end to end: the SkillsUprise folder is made by the standalone
        skillsuprise.menu in applications-merged, so the <Layout><Filename> pin goes there and
        reaches the built image. The package-patch build injects it (apply-desktop-branding.sh)
        and the full-build pack writes it (build-desktop-branding-pack.py)."""
        pin = "<Filename>skillsuprise-lms-portal.desktop</Filename>"
        for name in ("apply-desktop-branding.sh", "build-desktop-branding-pack.py"):
            text = read_lf(SCRIPTS / name)
            with self.subTest(generator=name):
                self.assertIn("<Layout>", text, f"{name} does not pin the LMS portal with a <Layout>")
                self.assertIn(pin, text, f"{name} does not pin the LMS portal first")

    def test_the_menu_reconciliation_snippet_has_no_layout(self):
        """The SkillsUprise block that package_settings.py strips to reduce
        kali-applications.menu back to the package original must match what the base image
        actually contains (no <Layout>); otherwise an update of kali-menu would stop and ask.
        The pin lives in the standalone skillsuprise.menu, never in this reconciliation snippet."""
        text = read_lf(SCRIPTS / "package_settings.py")
        start = text.index("MENU_SNIPPETS = (")
        end = text.index("MENU_FOLDER", start)
        block = text[start:end]
        self.assertIn("<Name>SkillsUprise</Name>", block, "the reconciliation snippets moved; recheck this test")
        self.assertNotIn("<Layout>", block,
                         "a menu-reconciliation snippet carries a <Layout>; it will no longer match the "
                         "base image's kali-applications.menu and the build will fail")

    def test_every_named_new_file_of_another_package_is_wired_or_reported_pending(self):
        """Each new file the other packages add is either wired (its source is in the
        project, it is named by product_files, and both paths install launchers so it
        ships) or reported as pending because its source is not there yet."""
        own = set(product_files())
        pending = []
        for name, (src, rel) in sorted(NEW_FILES.items()):
            if not src.exists():
                pending.append(f"{name}: source {src.relative_to(OS_DIR).as_posix()} not in the project yet")
                continue
            with self.subTest(file=name):
                self.assertIn(rel, own, f"{name}: product_files does not name /{rel}")
        if pending:
            self.skipTest("new files still owed by other packages:\n  " + "\n  ".join(pending))


if __name__ == "__main__":
    unittest.main()
