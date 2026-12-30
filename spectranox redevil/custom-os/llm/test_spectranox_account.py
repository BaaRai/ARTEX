#!/usr/bin/env python3
"""The machine's side of the user account, run against the real account service.

The Admin Center (live-build/security/admin-center) is started in this process on a loopback
port with a stand-in licence database and a throwaway signing key. Its address reaches the
"device" the way it does in the field: inside the signed configuration, which the device's own
code verifies. Then the device module registers a user and resets a forgotten password.

Nothing here touches the real database, an outside host, or this machine's own passwords.
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
ADMIN_TESTS = HERE.parent / "live-build" / "security" / "admin-center" / "tests"
sys.path.insert(0, str(ADMIN_TESTS))

import harness                                            # noqa: E402
from harness import MACHINE_A, MACHINE_B, Case            # noqa: E402

acct = harness.load("spectranox_account", HERE / "spectranox_account.py")
cli = harness.load("spectranox_account_cli", HERE / "spectranox-account.py")

EMAIL, PHONE, PASSWORD = "asha.rao@example.com", "+919876543210", "Lab-Machine-Pass-7"


class DeviceCase(Case):
    """A licence, a machine that activated it, and that machine's view of the signed configuration."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        for status, body in (cls.root.elevate(), cls.root.post("/api/settings/init")):
            assert status == 200, body
        cls.backend.console("config", "set", "endpoints.account=" + json.dumps([cls.base]))

    def setUp(self):
        for throttle in (self.app.accounts.by_ip, self.app.accounts.by_device, self.app.accounts.by_account,
                         self.app.accounts.wrong_proof):
            throttle._hits.clear()
        for path in self.outbox.glob("*.json") if self.outbox.exists() else []:
            path.unlink()
        self.key, self.key_hash = None, None
        self.boot(MACHINE_A)

    def boot(self, machine: str, key: str | None = None):
        """A machine that holds a verified licence and has read the vendor's signed configuration."""
        if key is None:
            made = self.issue(1, "security")[0]
            key = made["key"]
        self.key, self.key_hash = key, self.m.key_hash(key)
        self.activate(self.key_hash, machine)
        hub = self.m.hub()
        guard = hub.guard
        tmp = tempfile.TemporaryDirectory(prefix="spx-account-device-")
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        for sub in ("control", "settings", "run", "etc", "lib", "guard", "account"):
            (root / sub).mkdir()
        sp = hub._SPath
        patches = [(hub, name, sp(str(root / rel))) for name, rel in (
            ("ETC_DIR", "etc"), ("LIB_DIR", "lib"), ("CONTROL_DIR", "control"), ("SETTINGS_DIR", "settings"),
            ("RUN_DIR", "run"), ("BAKED_CONFIG_PATH", "lib/control.json"), ("PUBLIC_CACHE", "control/public.json"),
            ("LICENSE_CACHE", "control/license.json"), ("STATE_PATH", "control/state.json"),
            ("REVS_PATH", "control/revs.json"), ("READ_PATH", "control/notices-read.json"),
            ("ACTIONS_DONE_PATH", "control/actions-done.json"), ("AI_SETTINGS_PATH", "settings/ai.json"),
            ("SECRETS_PATH", "settings/secrets.json"))]
        patches += [(guard, name, root / rel) for name, rel in (
            ("ETC_DIR", "etc"), ("VAR_DIR", "guard"), ("RUN_DIR", "run"), ("CONFIG_PATH", "etc/guard.json"),
            ("OS_VERSION_PATH", "etc/version"), ("LICENSE_STATE_PATH", "guard/license.json"),
            ("PUBLIC_KEY_PATH", self.keydir / "guard-public.pem"))]
        key_hash = self.key_hash
        patches += [
            (guard, "license_status", lambda cfg=None: {"status": "active", "activated": True, "reason": ""}),
            (guard, "load_license_state", lambda: {"key_hash": key_hash, "expires": None,
                                                   "activated": "2026-01-01T00:00:00Z"}),
            (guard, "machine_id", lambda: machine), (guard, "report_event", mock.Mock()),
            (hub, "_is_root", lambda: True),
            (acct, "STATE_DIR", root / "account"), (acct, "STATE_PATH", root / "account" / "state.json"),
            (acct, "TOKEN_PATH", root / "account" / "token"), (acct, "DEFER_PATH", root / "run" / "account-later")]
        self.device_root = root
        (root / "etc" / "version").write_text("1.0.0\n", encoding="utf-8")
        env = mock.patch.dict(os.environ, {"SPECTRANOX_GUARD_CONFIG": str(root / "none.json")})
        env.start()
        self.addCleanup(env.stop)
        for obj, name, value in patches:
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)
        hub.apply_public(self.db.read(self.m.PUBLIC))
        hub.apply_license(self.record(self.key_hash))
        state, _ = hub.rebuild_state()
        self.assertTrue(state["docs"]["config"]["ok"], state["docs"]["config"])
        self.machine = machine

    def chpasswd(self):
        """Stands in for the system's chpasswd: records what it was given, changes nothing."""
        calls = []

        def run(line):
            calls.append(line)
            return 0
        patcher = mock.patch.object(acct, "_chpasswd", run)
        patcher.start()
        self.addCleanup(patcher.stop)
        return calls


class Registration(DeviceCase):
    def test_the_service_address_comes_from_the_signed_configuration_only(self):
        self.assertEqual(acct.service_urls(), [self.base])
        self.assertTrue(acct.configured())
        hub = self.m.hub()
        for bad in (["http://evil.example/collect"], ["ftp://x"], "not a list", [7], []):
            with mock.patch.object(hub, "endpoints", return_value={"account": bad}):
                self.assertEqual(acct.service_urls(), [], bad)
        with mock.patch.object(hub, "endpoints", return_value={"account": ["https://accounts.spectranox.example/"]}):
            self.assertEqual(acct.service_urls(), ["https://accounts.spectranox.example"])

    def test_a_person_registers_after_the_licence_is_verified(self):
        self.assertTrue(acct.registration_needed())
        before = acct.status()
        self.assertEqual((before["configured"], before["reachable"], before["registered"]), (True, True, False))
        self.assertTrue(acct.remember_key(self.key))
        self.assertRegex(acct.stored_token(), r"^[0-9a-f]{64}$")
        self.assertNotIn(self.key.replace("-", ""), acct.TOKEN_PATH.read_text())     # the proof, never the key
        result = acct.register(" Asha.Rao@Example.com ", "+91 98765 43210", PASSWORD, "Asha Rao")
        self.assertEqual(result, {"ok": True, "created": True, "email": EMAIL})
        self.assertFalse(acct.registration_needed())
        after = acct.status()
        self.assertTrue(after["registered"])
        self.assertTrue(after["email_hint"].endswith("@example.com"))
        self.assertNotIn(PASSWORD, json.dumps(acct.local_state()))
        user = self.store.user_by_email(EMAIL)
        self.assertEqual((user["name"], user["phone"], user["source"]), ("Asha Rao", PHONE, "device"))
        self.assertEqual(self.store.device_link(self.key_hash, self.machine)["user_id"], user["id"])
        row = next(u for u in self.ok(self.root.get("/api/users"))["users"] if u["email"] == EMAIL)
        self.assertTrue(row["registered"])

    def test_the_key_can_be_typed_instead_of_the_stored_proof(self):
        with self.assertRaises(acct.AccountError) as ctx:
            acct.register("one@example.com", PHONE, PASSWORD)
        self.assertEqual(ctx.exception.code, "need_key")
        self.assertTrue(acct.register("one@example.com", PHONE, PASSWORD, license_key=self.key)["created"])
        with self.assertRaises(acct.AccountError) as ctx:
            acct.register("two@example.com", PHONE, PASSWORD, license_key="AAAAA-BBBBB-CCCCC-DDDDD-EEEEE")
        self.assertEqual(ctx.exception.code, "proof_failed")

    def test_what_was_typed_is_checked_here_before_anything_is_sent(self):
        acct.remember_key(self.key)
        with mock.patch.object(acct, "_post", side_effect=AssertionError("something was sent")):
            for email, phone, password, code in (
                    ("not an address", PHONE, PASSWORD, "bad_email"), (EMAIL, "98765 43210", PASSWORD, "bad_phone"),
                    (EMAIL, PHONE, "short", "weak_password"), (EMAIL, PHONE, "aaaaaaaaaaaa", "weak_password"),
                    (EMAIL, PHONE, "asha.rao-2026", "weak_password"), (EMAIL, PHONE, "two\nlines-of-text", "weak_password")):
                with self.assertRaises(acct.AccountError) as ctx:
                    acct.register(email, phone, password)
                self.assertEqual(ctx.exception.code, code, (email, phone, password))
        self.assertEqual(acct.password_problem(PASSWORD, PASSWORD + "x"), "The two passwords are not the same.")
        self.assertIsNone(acct.password_problem(PASSWORD, PASSWORD, EMAIL))

    def test_a_second_machine_joins_the_account_with_its_password(self):
        acct.remember_key(self.key)
        acct.register("pair@example.com", PHONE, PASSWORD)
        self.boot(MACHINE_B)
        acct.remember_key(self.key)
        with self.assertRaises(acct.AccountError) as ctx:
            acct.register("pair@example.com", PHONE, "Some-Other-Password-9")
        self.assertEqual(ctx.exception.code, "wrong_password")
        self.assertIn("already has an account", ctx.exception.message)
        self.assertNotIn("reset", ctx.exception.message)      # a new machine cannot reset it: do not offer that
        self.assertFalse(acct.register("pair@example.com", PHONE, PASSWORD)["created"])
        user = self.store.user_by_email("pair@example.com")
        self.assertEqual(len(self.store.devices_of_user(user["id"])), 2)

    def test_no_service_and_a_service_that_does_not_answer(self):
        hub = self.m.hub()
        with mock.patch.object(hub, "endpoints", return_value={}):
            self.assertFalse(acct.registration_needed())
            self.assertEqual(acct.status()["configured"], False)
            with self.assertRaises(acct.AccountError) as ctx:
                acct.register(EMAIL, PHONE, PASSWORD, license_key=self.key)
            self.assertEqual(ctx.exception.code, "not_configured")
        with mock.patch.object(hub, "endpoints", return_value={"account": ["http://127.0.0.1:9"]}):
            st = acct.status()
            self.assertEqual((st["configured"], st["reachable"]), (True, False))
            self.assertEqual(st["problem"], acct.MSG_OFFLINE)
            with self.assertRaises(acct.AccountError) as ctx:
                acct.register(EMAIL, PHONE, PASSWORD, license_key=self.key)
            self.assertEqual(ctx.exception.code, "offline")


class StartUp(DeviceCase):
    """What the start-up gate and the licence screen ask before they show the account page."""

    def test_the_question_comes_until_the_machine_is_registered(self):
        self.assertTrue(acct.registration_needed())                 # what this machine remembers
        self.assertTrue(acct.registration_needed(ask=True))         # what the account service says
        acct.remember_key(self.key)
        acct.register("start@example.com", PHONE, PASSWORD)
        self.assertFalse(acct.registration_needed())
        self.assertFalse(acct.registration_needed(ask=True))
        # the machine forgot (a live system without persistence): the service still knows
        acct.STATE_PATH.unlink()
        self.assertTrue(acct.registration_needed())
        self.assertFalse(acct.registration_needed(ask=True))
        self.assertTrue(acct.local_state()["registered"])           # and now the machine knows again

    def test_nothing_is_asked_once_people_register_on_the_website(self):
        site = self.app.site
        self.addCleanup(self.store.set_json_meta, "site", {})
        self.assertTrue(acct.registration_needed(ask=True))
        site.save_settings({"device_signup": "off"})                # an administrator: "never ask on the device"
        self.assertTrue(acct.registration_needed())                 # the machine has not heard yet
        self.assertFalse(acct.registration_needed(ask=True))        # now it has
        self.assertFalse(acct.registration_needed())                # and it remembers, also without a network
        self.assertEqual((acct.status()["ask"], acct.local_state()["ask"]), (False, False))
        acct.remember_key(self.key)
        with self.assertRaises(acct.AccountError) as ctx:           # the page of an old screen is told why
            acct.register("site@example.com", PHONE, PASSWORD)
        self.assertEqual(ctx.exception.code, "signup_on_website")
        self.assertIn("website", ctx.exception.message)
        site.save_settings({"device_signup": "ask"})
        self.assertTrue(acct.registration_needed(ask=True))
        self.assertTrue(acct.registration_needed())
        # "auto": the device asks only while the website is not connected
        site.save_settings({"device_signup": "auto", "project_id": "spectranox-test", "enabled": True})
        self.assertFalse(acct.registration_needed(ask=True))
        site.save_settings({"enabled": False})
        self.assertTrue(acct.registration_needed(ask=True))

    def test_do_this_later_holds_until_the_next_start(self):
        self.assertFalse(acct.deferred())
        self.assertTrue(acct.defer())
        self.assertTrue(acct.deferred())
        self.assertFalse(acct.registration_needed())
        self.assertFalse(acct.registration_needed(ask=True))
        acct.DEFER_PATH.unlink()                                    # /run is empty again after a restart
        self.assertTrue(acct.registration_needed())

    def test_a_service_that_does_not_answer_never_holds_the_start_up(self):
        hub = self.m.hub()
        with mock.patch.object(hub, "endpoints", return_value={"account": ["http://127.0.0.1:9"]}):
            self.assertTrue(acct.registration_needed())             # by memory it is still missing
            self.assertFalse(acct.registration_needed(ask=True))    # asked: no answer means "not now"
        with mock.patch.object(hub, "endpoints", return_value={}), \
                mock.patch.object(acct, "refresh_settings", return_value=True):
            self.assertFalse(acct.registration_needed(ask=True))    # no account service at all

    def test_a_machine_without_a_licence_is_not_asked(self):
        guard = self.m.hub().guard
        with mock.patch.object(guard, "load_license_state", lambda: None):
            self.assertFalse(acct.registration_needed())
            self.assertFalse(acct.registration_needed(ask=True))
            self.assertFalse(acct.key_matches(self.key))

    def test_the_settings_are_fetched_when_the_machine_does_not_have_them_yet(self):
        hub = self.m.hub()
        root = self.device_root
        # a machine that was activated a moment ago: it has no copy of the vendor's settings yet
        for name in ("control/public.json", "control/state.json"):
            (root / name).unlink(missing_ok=True)
        hub.rebuild_state()
        self.assertFalse(acct.configured())
        plain = acct.status()
        self.assertEqual((plain["configured"], plain["reachable"], plain["problem"]),
                         (False, False, acct.MSG_NOT_SET_UP))
        # nothing can be fetched without a database address: that is "offline", not "not set up"
        self.assertEqual(acct.status(refresh=True)["problem"], acct.MSG_OFFLINE)
        (root / "etc" / "guard.json").write_text(json.dumps({"firebase_db_url": self.db_url, "update_url": "",
                                                             "site_url": ""}), encoding="utf-8")
        fetched = acct.status(refresh=True)
        self.assertEqual((fetched["configured"], fetched["reachable"], fetched["registered"]), (True, True, False))
        self.assertEqual(acct.service_urls(), [self.base])          # and it came through the signature check

    def test_the_key_asked_for_again_is_compared_on_the_machine(self):
        other = self.issue(1, "security")[0]["key"]
        with mock.patch.object(acct, "_post", side_effect=AssertionError("something was sent")):
            self.assertTrue(acct.key_matches(self.key))
            self.assertTrue(acct.key_matches(self.key.lower().replace("-", " ")))
            self.assertFalse(acct.key_matches(other))
            self.assertFalse(acct.key_matches("not a key"))
            self.assertFalse(acct.key_matches(""))


class Recovery(DeviceCase):
    def registered(self, email=EMAIL):
        acct.remember_key(self.key)
        acct.register(email, PHONE, PASSWORD, "Asha Rao")

    def test_a_forgotten_password_is_reset_with_the_code_that_was_sent(self):
        self.registered("reset@example.com")
        calls = self.chpasswd()
        started = acct.recovery_start("reset@example.com", "+91 98765 43210")
        self.assertIn("code is on its way", started["message"])
        self.assertEqual(started["channels"], ["email", "sms"])
        with self.assertRaises(acct.AccountError) as ctx:
            acct.recovery_verify("000000" if self.last_code() != "000000" else "111111")
        self.assertEqual(ctx.exception.code, "wrong_code")
        granted = acct.recovery_verify(" " + self.last_code() + " ")
        self.assertEqual(granted["email"], "reset@example.com")
        done = acct.recovery_complete(granted["grant"], granted["email"], "A-New-System-Pass-3", user="asha")
        self.assertTrue(done["system_password"])
        self.assertEqual(calls, [b"asha:A-New-System-Pass-3\n"])
        # the account now answers to the new password: it is what adds another machine
        self.boot(MACHINE_B)
        acct.remember_key(self.key)
        with self.assertRaises(acct.AccountError):
            acct.register("reset@example.com", PHONE, PASSWORD)
        self.assertFalse(acct.register("reset@example.com", PHONE, "A-New-System-Pass-3")["created"])

    def test_the_system_password_is_left_alone_when_the_service_refuses(self):
        self.registered("stay@example.com")
        calls = self.chpasswd()
        with self.assertRaises(acct.AccountError) as ctx:
            acct.recovery_complete("a-grant-nobody-gave", "stay@example.com", "A-New-System-Pass-3", user="asha")
        self.assertEqual(ctx.exception.code, "grant_expired")
        with self.assertRaises(acct.AccountError):
            acct.recovery_complete("x", "stay@example.com", "weak", user="asha")
        self.assertEqual(calls, [])

    def test_a_code_from_the_helpdesk_works_when_nothing_can_be_sent(self):
        self.registered("desk@example.com")
        calls = self.chpasswd()
        issued = self.ok(self.root.post(f"/api/devices/{self.key_hash}/{self.machine}/recovery-code"))
        granted = acct.recovery_verify(issued["code"])
        acct.recovery_complete(granted["grant"], granted["email"], "Support-Reset-Pass-5", user="asha")
        self.assertEqual(calls, [b"asha:Support-Reset-Pass-5\n"])

    def test_wrong_details_learn_nothing_and_send_nothing(self):
        self.registered("quiet@example.com")
        good = acct.recovery_start("quiet@example.com", PHONE)
        sent = len(list(self.outbox.glob("*.json")))
        self.assertEqual(acct.recovery_start("quiet@example.com", "+911111111111"), good)
        self.assertEqual(acct.recovery_start("someone.else@example.com", PHONE), good)
        self.assertEqual(len(list(self.outbox.glob("*.json"))), sent)
        for email, phone, code in (("nope", PHONE, "bad_email"), ("quiet@example.com", "12345", "bad_phone")):
            with self.assertRaises(acct.AccountError) as ctx:
                acct.recovery_start(email, phone)
            self.assertEqual(ctx.exception.code, code)


class SystemPassword(unittest.TestCase):
    def test_the_desktop_user_is_the_first_ordinary_login(self):
        with tempfile.TemporaryDirectory() as td:
            passwd = Path(td) / "passwd"
            passwd.write_text("root:x:0:0:root:/root:/bin/bash\n"
                              "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
                              "svc:x:1500:1500::/srv:/usr/sbin/nologin\n"
                              "student:x:1001:1001:Student:/home/student:/bin/zsh\n"
                              "kali:x:1000:1000:Kali:/home/kali:/usr/bin/zsh\n"
                              "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n", encoding="utf-8")
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("SPECTRANOX_DESKTOP_USER", None)
                self.assertEqual(acct.desktop_user(str(passwd)), "kali")
                self.assertEqual(acct.desktop_user(str(Path(td) / "missing")), "")
                os.environ["SPECTRANOX_DESKTOP_USER"] = "lab"
                self.assertEqual(acct.desktop_user(str(passwd)), "lab")

    def test_chpasswd_gets_one_line_and_a_failure_is_said_plainly(self):
        seen = []

        def run(line):
            seen.append(line)
            return 1 if b"deny" in line else 0
        with mock.patch.object(acct, "_chpasswd", run):
            self.assertEqual(acct.set_system_password("Good-Password-1", "kali"), (True, "The password of kali was changed."))
            self.assertFalse(acct.set_system_password("deny-Password-1", "kali")[0])
            self.assertFalse(acct.set_system_password("Good-Password-1", "bad user; rm -rf /")[0])
            self.assertFalse(acct.set_system_password("two\nlines-pass-1", "kali")[0])
            self.assertFalse(acct.set_system_password("short", "kali")[0])
        self.assertEqual(seen, [b"kali:Good-Password-1\n", b"kali:deny-Password-1\n"])
        with mock.patch.object(acct, "_chpasswd", side_effect=OSError("no such program")):
            self.assertFalse(acct.set_system_password("Good-Password-1", "kali")[0])
        with mock.patch.dict(os.environ, {"SPECTRANOX_CHPASSWD": os.path.join(tempfile.gettempdir(), "no-such-chpasswd")}):
            self.assertFalse(acct.set_system_password("Good-Password-1", "kali")[0])     # the real call, a missing program

    def test_a_live_system_that_keeps_nothing_is_told_apart(self):
        with tempfile.TemporaryDirectory() as td:
            mounts, cmdline = Path(td) / "mounts", Path(td) / "cmdline"

            def lasts(root_line, cmd="BOOT_IMAGE=/live/vmlinuz boot=live components quiet splash"):
                mounts.write_text("proc /proc proc rw 0 0\n" + root_line + "tmpfs /run tmpfs rw 0 0\n", encoding="utf-8")
                cmdline.write_text(cmd + "\n", encoding="utf-8")
                return acct.password_lasts(str(mounts), str(cmdline))

            plain = "overlay / overlay rw,noatime,lowerdir=/run/live/rootfs/filesystem.squashfs/," \
                    "upperdir=/run/live/overlay/rw,workdir=/run/live/overlay/work 0 0\n"
            kept = "overlay / overlay rw,noatime,lowerdir=/run/live/rootfs/filesystem.squashfs/," \
                   "upperdir=/run/live/persistence/sdb3/rw,workdir=/run/live/persistence/sdb3/work 0 0\n"
            self.assertFalse(lasts(plain))                           # a live system: back to its standard password
            self.assertTrue(lasts(kept))                             # a live system with persistence keeps it
            self.assertTrue(lasts("/dev/sda2 / ext4 rw,relatime 0 0\n", "BOOT_IMAGE=/vmlinuz root=/dev/sda2 ro quiet"))
            self.assertTrue(lasts("/dev/sda2 / ext4 rw,relatime 0 0\n"))    # cannot tell: nothing is claimed
            self.assertTrue(acct.password_lasts(str(Path(td) / "none"), str(Path(td) / "none")))

    def test_a_connection_attempt_gives_up_on_time(self):
        import time

        def stuck(*_args, **_kw):
            time.sleep(5)
            raise OSError("never answered")
        started = time.monotonic()
        with mock.patch.object(acct.socket, "create_connection", stuck):
            self.assertFalse(acct._can_connect("accounts.invalid", 443, deadline=0.3))
        self.assertLess(time.monotonic() - started, 2.0)
        self.assertFalse(acct._can_connect("127.0.0.1", 9, deadline=1.0))        # nothing listens there

    def test_the_verifier_and_the_proof_match_what_the_service_computes(self):
        from acenter import accounts as server_side
        self.assertEqual(acct.verifier("Same-Password-1", " A@Example.com "),
                         server_side.password_verifier("Same-Password-1", "a@example.com"))
        self.assertEqual(acct.VERIFIER_ROUNDS, server_side.VERIFIER_ROUNDS)
        self.assertEqual(acct.ACCOUNT_TOKEN_MESSAGE, server_side.ACCOUNT_TOKEN_MESSAGE)
        for good, bad in (("+91 98765-43210", "9876543210"), ("0044 20 7946 0958", "+0123")):
            self.assertEqual(acct.clean_phone(good), server_side.clean_phone(good))
            self.assertIsNone(acct.clean_phone(bad))


class Command(DeviceCase):
    def test_status_and_needed_from_the_command_line(self):
        with mock.patch("builtins.print") as out:
            self.assertEqual(cli.main(["needed"]), 0)
            self.assertEqual(cli.main(["status"]), 0)
        self.assertIn("not registered", " ".join(str(c.args[0]) for c in out.call_args_list))
        acct.remember_key(self.key)
        acct.register("cli@example.com", PHONE, PASSWORD)
        with mock.patch("builtins.print") as out:
            self.assertEqual(cli.main(["needed"]), 1)
            self.assertEqual(cli.main(["needed", "--ask"]), 1)
            self.assertEqual(cli.main(["status"]), 0)
        self.assertIn("registered to the account", " ".join(str(c.args[0]) for c in out.call_args_list))

    def test_needed_can_ask_the_account_service(self):
        self.assertEqual(cli.main(["needed", "--ask"]), 0)          # activated, no account, the service answers
        with mock.patch.object(self.m.hub(), "endpoints", return_value={"account": ["http://127.0.0.1:9"]}):
            self.assertEqual(cli.main(["needed"]), 0)
            self.assertEqual(cli.main(["needed", "--ask"]), 1)      # it does not answer: not now

    def test_register_and_recover_as_a_person_would_type_them(self):
        calls = self.chpasswd()
        acct.remember_key(self.key)
        answers = iter(["typed@example.com", PHONE, "Typed Person"])
        passwords = iter([PASSWORD, PASSWORD])
        with mock.patch.object(cli, "need_root"), mock.patch("builtins.print"), \
                mock.patch("builtins.input", lambda _p: next(answers)), \
                mock.patch.object(cli.getpass, "getpass", lambda _p: next(passwords)), \
                mock.patch.dict(os.environ, {"SPECTRANOX_DESKTOP_USER": "typed"}):
            self.assertEqual(cli.main(["register"]), 0)
        self.assertEqual(calls[-1], f"typed:{PASSWORD}\n".encode())
        self.assertIsNotNone(self.store.user_by_email("typed@example.com"))
        typed = []

        def answer(prompt):
            typed.append(prompt)
            if prompt.startswith("Do you already"):
                return "n"
            if prompt.startswith("E-mail"):
                return "typed@example.com"
            if prompt.startswith("Phone"):
                return PHONE
            return self.last_code()
        passwords = iter(["Recovered-Pass-11", "Recovered-Pass-11"])
        with mock.patch.object(cli, "need_root"), mock.patch("builtins.print"), \
                mock.patch("builtins.input", answer), \
                mock.patch.object(cli.getpass, "getpass", lambda _p: next(passwords)), \
                mock.patch.dict(os.environ, {"SPECTRANOX_DESKTOP_USER": "typed"}):
            self.assertEqual(cli.main(["recover"]), 0)
        self.assertEqual(calls[-1], b"typed:Recovered-Pass-11\n")


if __name__ == "__main__":
    unittest.main()
