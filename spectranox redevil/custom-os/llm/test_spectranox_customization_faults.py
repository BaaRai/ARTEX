#!/usr/bin/env python3
"""
Regression tests for faults found by reading the Spectranox customization store:
  S1 snapshot ids used as paths, S2 trusted workflow file names, S3 factory workflow
  folder missing in the installed OS, S4 missing fallback folder for a read-only
  knowledge folder, S5 unused import, S6 guardrail default copies drifting apart.
All files are written under temporary folders; HOME and XDG_DATA_HOME point there too.
"""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

LLM_DIR = Path(__file__).resolve().parent


def _load(name: str, filename: str):
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, LLM_DIR / filename)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


defaults = _load("spectranox_defaults", "spectranox_defaults.py")
custom = _load("spectranox_customization", "spectranox_customization.py")

WF_TOPIC = "workflows_and_procedures"


class _TempStoreCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.home = self.tmp / "home"
        self.home.mkdir()
        env = mock.patch.dict(os.environ, {"HOME": str(self.home), "XDG_DATA_HOME": str(self.home / "xdg")})
        env.start()
        self.addCleanup(env.stop)
        self.addCleanup(self._tmp.cleanup)
        self.kdir = self.tmp / "knowledge"
        self.cm = custom.CustomizationManager(self.kdir)


class TestSnapshotIdValidation(_TempStoreCase):
    def test_delete_snapshot_refuses_parent_folder_ids_and_deletes_nothing(self):
        victim = self.tmp / "victim"
        victim.mkdir()
        # Every id here stays inside the temporary folder even on the unfixed code.
        for bad in ("..", "../..", "../../knowledge", str(victim), "", "20260101-000000-x/../..", "a/b"):
            with self.subTest(snapshot_id=bad):
                with self.assertRaisesRegex(ValueError, "not the name of a saved copy"):
                    self.cm.delete_snapshot(bad)
        self.assertTrue(victim.is_dir())
        self.assertTrue(self.cm.custom_dir.is_dir())
        self.assertTrue(self.cm.snapshots_dir.is_dir())
        self.assertTrue(self.kdir.is_dir())

    def test_restore_snapshot_refuses_parent_folder_ids_and_changes_nothing(self):
        before = sorted(p.name for p in self.cm.snapshots_dir.iterdir())
        for bad in ("..", "../..", "../customization", "./"):
            with self.subTest(snapshot_id=bad):
                with self.assertRaisesRegex(ValueError, "not the name of a saved copy"):
                    self.cm.restore_snapshot(bad)
        self.assertEqual(sorted(p.name for p in self.cm.snapshots_dir.iterdir()), before)

    def test_a_well_formed_id_that_is_a_link_to_another_folder_is_refused(self):
        outside = self.tmp / "outside"
        outside.mkdir()
        (outside / "keep.txt").write_text("keep", encoding="utf-8")
        link = self.cm.snapshots_dir / "20260101-000000-evil"
        link.symlink_to(outside, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "not the name of a saved copy"):
            self.cm.delete_snapshot("20260101-000000-evil")
        self.assertTrue((outside / "keep.txt").exists())

    def test_ids_made_by_create_snapshot_still_restore_and_delete(self):
        snap = self.cm.create_snapshot("Manual Label 1")
        again = self.cm.create_snapshot("Manual Label 1")
        self.assertRegex(again["id"], r"-1$")
        res = self.cm.restore_snapshot(snap["id"])
        self.assertEqual(res["restored"], snap["id"])
        self.cm.delete_snapshot(snap["id"])
        self.assertFalse((self.cm.snapshots_dir / snap["id"]).exists())
        with self.assertRaises(FileNotFoundError):
            self.cm.delete_snapshot("20990101-000000-missing")


class TestWorkflowFilenameValidation(_TempStoreCase):
    def _plant_bad_workflow(self, filename: str) -> Path:
        outside = self.kdir / "outside-secret.md"
        outside.write_text("# Outside\n\nOUTSIDE-SECRET-MARKER should never be read into training.\n", encoding="utf-8")
        tpath = self.cm._topic_path(WF_TOPIC)
        data = json.loads(tpath.read_text(encoding="utf-8"))
        data["config"]["workflows"].append({
            "id": "evil", "title": "Evil", "filename": filename, "enabled": True, "weight": 1, "origin": "custom",
        })
        tpath.write_text(json.dumps(data), encoding="utf-8")
        return outside

    def test_the_validator_accepts_plain_markdown_names_and_rejects_everything_else(self):
        for good in ("authorized-web-recon-sop.md", "my_flow-1.md", "A.b.md"):
            with self.subTest(name=good):
                self.assertEqual(custom.validate_workflow_filename(good), good)
        for bad in ("../x.md", "a/b.md", "a\\b.md", ".hidden.md", "x..md", "x.txt", "", "/etc/passwd", "x.md/", None, 5, "a b.md"):
            with self.subTest(name=bad):
                with self.assertRaises(ValueError):
                    custom.validate_workflow_filename(bad)

    def test_update_item_refuses_a_filename_with_a_path_and_keeps_the_old_one(self):
        wf_id = self.cm.get_topic(WF_TOPIC)["config"]["workflows"][0]["id"]
        with self.assertRaises(ValueError):
            self.cm.update_item(WF_TOPIC, wf_id, {"filename": "../../escape.md"})
        _, item = self.cm.find_item(WF_TOPIC, wf_id)
        self.assertEqual(item["filename"], f"{wf_id}.md")
        res = self.cm.update_item(WF_TOPIC, wf_id, {"filename": "renamed_ok-1.md"})
        self.assertEqual(res["item"]["filename"], "renamed_ok-1.md")

    def test_set_config_value_refuses_a_workflow_list_with_a_bad_filename(self):
        before = self.cm.get_topic(WF_TOPIC)["config"]["workflows"]
        bad_list = json.dumps([{"id": "evil", "filename": "../evil.md", "enabled": True}])
        with self.assertRaises(ValueError):
            self.cm.set_config_value(WF_TOPIC, "workflows", bad_list)
        self.assertEqual(self.cm.get_topic(WF_TOPIC)["config"]["workflows"], before)

    def test_delete_item_refuses_to_remove_a_file_outside_the_workflows_folder(self):
        outside = self._plant_bad_workflow("../outside-secret.md")
        with self.assertRaises(ValueError):
            self.cm.delete_item(WF_TOPIC, "evil")
        self.assertTrue(outside.exists())

    def test_training_compile_skips_a_workflow_whose_file_is_outside_the_folder(self):
        self._plant_bad_workflow("../outside-secret.md")
        rows, _ = self.cm.compile_training_dataset(topics=[WF_TOPIC], shuffle=False)
        self.assertNotIn("OUTSIDE-SECRET-MARKER", json.dumps(rows))
        self.assertTrue(rows, "valid factory workflows must still compile")

    def test_training_compile_skips_an_absolute_filename(self):
        outside = self._plant_bad_workflow("placeholder.md")
        tpath = self.cm._topic_path(WF_TOPIC)
        data = json.loads(tpath.read_text(encoding="utf-8"))
        data["config"]["workflows"][-1]["filename"] = str(outside)
        tpath.write_text(json.dumps(data), encoding="utf-8")
        rows, _ = self.cm.compile_training_dataset(topics=[WF_TOPIC], shuffle=False)
        self.assertNotIn("OUTSIDE-SECRET-MARKER", json.dumps(rows))

    def test_read_workflow_refuses_a_stored_filename_outside_the_folder(self):
        self._plant_bad_workflow("../outside-secret.md")
        with self.assertRaises(ValueError):
            self.cm.read_workflow("evil")

    def test_import_bundle_skips_and_reports_a_workflow_with_a_bad_filename(self):
        bundle = self.cm.export_bundle()
        wfs = bundle["topics"][WF_TOPIC]["config"]["workflows"]
        good_count = len(wfs)
        wfs.append({"id": "evil", "title": "Evil", "filename": "../../outside.md", "enabled": True})
        wfs.append({"id": "fine", "title": "Fine", "filename": "fine.md", "enabled": True})
        res = self.cm.import_bundle(bundle, auto_snapshot=False)
        self.assertIn(WF_TOPIC, res["imported_topics"])
        self.assertEqual([s["id"] for s in res["skipped_workflows"]], ["evil"])
        self.assertIn("../../outside.md", res["skipped_workflows"][0]["filename"])
        ids = [w["id"] for w in self.cm.get_topic(WF_TOPIC)["config"]["workflows"]]
        self.assertNotIn("evil", ids)
        self.assertIn("fine", ids)
        self.assertGreaterEqual(len(ids), good_count + 1)
        # The caller's bundle is not changed by the import.
        self.assertEqual(wfs[-2]["id"], "evil")

    def test_a_clean_import_reports_no_skipped_workflows(self):
        res = self.cm.import_bundle(self.cm.export_bundle(), auto_snapshot=False)
        self.assertEqual(res["skipped_workflows"], [])


class TestFactoryWorkflowFolders(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.module_dir = self.tmp / "module-workflows-default"
        self.system_dir = self.tmp / "etc-spectranox-workflows"

    def _write(self, folder: Path, names: list[str]) -> None:
        folder.mkdir(parents=True, exist_ok=True)
        for n in names:
            (folder / f"{n}.md").write_text(f"# {n}\n\nsteps\n", encoding="utf-8")

    def test_the_default_search_order_is_module_folder_then_the_system_folder_the_cli_reads(self):
        dirs = tuple(defaults.FACTORY_WORKFLOW_DIRS)
        self.assertEqual(dirs[0], LLM_DIR / "workflows-default")
        self.assertEqual(dirs[1], Path("/etc/spectranox/workflows"))

    def test_the_system_folder_is_used_when_the_module_folder_is_missing(self):
        self._write(self.system_dir, ["sys-one", "sys-two"])
        with mock.patch.object(defaults, "FACTORY_WORKFLOW_DIRS", (self.module_dir, self.system_dir)):
            self.assertEqual(sorted(defaults.default_workflow_markdowns()), ["sys-one", "sys-two"])
            reg = defaults.default_workflows_and_procedures()["config"]["workflows"]
            self.assertEqual(sorted(w["id"] for w in reg), ["sys-one", "sys-two"])

    def test_the_module_folder_wins_when_it_has_playbooks(self):
        self._write(self.module_dir, ["mod-one"])
        self._write(self.system_dir, ["sys-one"])
        with mock.patch.object(defaults, "FACTORY_WORKFLOW_DIRS", (self.module_dir, self.system_dir)):
            self.assertEqual(list(defaults.default_workflow_markdowns()), ["mod-one"])

    def test_the_built_in_entry_is_the_last_resort(self):
        with mock.patch.object(defaults, "FACTORY_WORKFLOW_DIRS", (self.module_dir, self.system_dir)):
            self.assertEqual(list(defaults.default_workflow_markdowns()), ["authorized-web-recon-sop"])


class TestReadOnlyKnowledgeFallback(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.home = self.tmp / "home"
        self.home.mkdir()
        self.blocker = self.tmp / "a-regular-file"
        self.blocker.write_text("not a folder", encoding="utf-8")
        self.unwritable_kdir = self.blocker / "knowledge"

    def test_an_unwritable_knowledge_folder_falls_back_to_xdg_data_home(self):
        xdg = self.tmp / "xdg"
        with mock.patch.dict(os.environ, {"HOME": str(self.home), "XDG_DATA_HOME": str(xdg)}):
            cm = custom.CustomizationManager(self.unwritable_kdir)
            self.assertTrue(cm.using_fallback_store)
            self.assertTrue(cm.fallback_reason)
            self.assertEqual(cm.custom_dir, xdg / "spectranox" / "customization")
            self.assertEqual(cm.store_dir, cm.custom_dir)
            self.assertEqual(cm.requested_store_dir, self.unwritable_kdir / "customization")
            self.assertTrue((cm.custom_dir / "_manifest.json").exists())
            # The store is fully usable: topic saves, legacy sync files and workflows land in the fallback.
            cm.set_config_value("ethics_and_legalities", "organization.name", "Fallback Org")
            cm.save_workflow("fallback-flow", "1. step one\n2. step two")
            self.assertTrue((xdg / "spectranox" / "workflows" / "fallback-flow.md").exists())
            self.assertTrue((xdg / "spectranox" / "ethics-legal-policy.json").exists())
            snap = cm.create_snapshot("fallback")
            cm.restore_snapshot(snap["id"])
            self.assertFalse(self.unwritable_kdir.exists())

    def test_without_xdg_data_home_the_fallback_is_under_home_local_share(self):
        env = {k: v for k, v in os.environ.items() if k != "XDG_DATA_HOME"}
        env["HOME"] = str(self.home)
        with mock.patch.dict(os.environ, env, clear=True):
            cm = custom.CustomizationManager(self.unwritable_kdir)
        self.assertTrue(cm.using_fallback_store)
        self.assertEqual(cm.custom_dir, self.home / ".local" / "share" / "spectranox" / "customization")

    def test_a_failing_write_probe_also_selects_the_fallback(self):
        kdir = self.tmp / "knowledge"
        real_probe = custom.CustomizationManager._probe_store_dirs

        def probe(self_cm, dirs):
            if any(str(d).startswith(str(kdir)) for d in dirs):
                return "simulated read-only file system"
            return real_probe(self_cm, dirs)

        with mock.patch.dict(os.environ, {"HOME": str(self.home), "XDG_DATA_HOME": str(self.tmp / "xdg")}):
            with mock.patch.object(custom.CustomizationManager, "_probe_store_dirs", probe):
                cm = custom.CustomizationManager(kdir)
        self.assertTrue(cm.using_fallback_store)
        # A code for programs; why the folder cannot be written is for the root-only detail log.
        self.assertEqual(cm.fallback_reason, "not_writable")
        self.assertNotIn("simulated read-only", custom.store_location_sentence(cm))

    def test_a_writable_knowledge_folder_is_used_directly(self):
        with mock.patch.dict(os.environ, {"HOME": str(self.home), "XDG_DATA_HOME": str(self.tmp / "xdg")}):
            cm = custom.CustomizationManager(self.tmp / "knowledge")
        self.assertFalse(cm.using_fallback_store)
        self.assertEqual(cm.fallback_reason, "")
        self.assertEqual(cm.custom_dir, self.tmp / "knowledge" / "customization")
        self.assertEqual(cm.workflows_dir, self.tmp / "knowledge" / "workflows")
        self.assertFalse((self.tmp / "xdg").exists())


class TestImportsAndGuardrailCopies(unittest.TestCase):
    def test_every_name_imported_from_spectranox_defaults_is_used(self):
        src = (LLM_DIR / "spectranox_customization.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        imported: list[str] = []
        for node in tree.body:
            if isinstance(node, ast.ImportFrom) and node.module == "spectranox_defaults":
                imported += [a.asname or a.name for a in node.names]
        used = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
        self.assertEqual([n for n in imported if n not in used], [])

    def test_the_shipped_guardrails_json_has_the_same_tools_and_modes_as_the_built_in_defaults(self):
        shipped = json.loads((LLM_DIR / "guardrails.default.json").read_text(encoding="utf-8"))
        built_in = defaults.default_guardrails_policy_dict()
        self.assertEqual(sorted(shipped["tools"]), sorted(built_in["tools"]))
        for name, spec in built_in["tools"].items():
            with self.subTest(tool=name):
                self.assertEqual(shipped["tools"][name], spec)


if __name__ == "__main__":
    unittest.main(verbosity=2)
