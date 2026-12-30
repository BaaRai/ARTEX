"""The remote feature is gated by edition: paid editions carry it, free does not.

le_remote() in the website backend keeps a licence only when its published record has
features/remote, so published_record() is where the gate lives. These tests pin that a
paid edition's record always carries remote, the free (student) edition never does, and a
per-licence switch still wins over the edition default.
"""
import importlib.util
import pathlib
import unittest

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("spx_admin", HERE / "spectranox-admin.py")
admin = importlib.util.module_from_spec(spec)
spec.loader.exec_module(admin)


def _rec(edition, features=None):
    rec = {"key": "AAAA-BBBB-CCCC-DDDD", "created": "2026-12-24T00:00:00Z", "edition": edition,
           "max_devices": 1, "credits": {"balance": 0, "granted": 0, "used": 0}}
    if features is not None:
        rec["features"] = features
    return rec


class EditionRemoteGate(unittest.TestCase):
    def test_security_carries_remote(self):
        out = admin.published_record(_rec("security"))
        self.assertIs(out.get("features", {}).get("remote"), True)

    def test_enterprise_carries_remote(self):
        out = admin.published_record(_rec("enterprise"))
        self.assertIs(out.get("features", {}).get("remote"), True)

    def test_student_remote_is_explicit_false(self):
        out = admin.published_record(_rec("student"))
        # explicit false, so the OS reads a concrete value and shows the upgrade screen
        self.assertIs(out.get("features", {}).get("remote"), False)

    def test_per_licence_switch_can_turn_a_paid_feature_off(self):
        out = admin.published_record(_rec("security", {"remote": False}))
        self.assertIs(out["features"]["remote"], False)

    def test_per_licence_switch_can_turn_remote_on_for_free(self):
        out = admin.published_record(_rec("student", {"remote": True}))
        self.assertIs(out["features"]["remote"], True)

    def test_other_features_untouched(self):
        out = admin.published_record(_rec("enterprise", {"ai.cloud": False}))
        self.assertIs(out["features"]["remote"], True)          # edition default still applied
        self.assertIs(out["features"]["ai"]["cloud"], False)    # licence feature still nested


if __name__ == "__main__":
    unittest.main()
