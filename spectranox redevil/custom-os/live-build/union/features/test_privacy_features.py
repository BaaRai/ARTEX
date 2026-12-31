#!/usr/bin/env python3
"""Tests of the privacy programs in this folder. They change nothing outside a temporary folder: no network
card, no disk, no service is touched. Run: python3 test_privacy_features.py  (or with pytest)"""
import importlib.machinery
import importlib.util
import io
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
import types
import unittest
from contextlib import redirect_stdout
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
PROGRAMS = ["clean-file", "copy-stick", "erase", "harden", "health", "mac", "more-software", "privacy", "share",
            "stick-watch", "storage", "time", "tor", "unsafe-browser", "usb-lock", "wipe-memory", "lock"]


def load(name):
    loader = importlib.machinery.SourceFileLoader("sx_" + name.replace("-", "_"), f"{HERE}/spectranox-{name}")
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    sys.dont_write_bytecode = True
    loader.exec_module(module)
    return module


def done(out="", code=0, err=""):
    return subprocess.CompletedProcess([], code, out, err)


class Every(unittest.TestCase):
    def test_help_and_words(self):
        for name in PROGRAMS:
            out = subprocess.run([sys.executable, f"{HERE}/spectranox-{name}", "--help"], capture_output=True, text=True)
            self.assertEqual(out.returncode, 0, name)
            with open(f"{HERE}/spectranox-{name}", encoding="utf-8") as fh:
                text = fh.read()
            self.assertIsNone(re.search(r"\btails\b|\bkali\b|parrot", text, re.I), name)
            for said in re.findall(r"""(?:say|Stop)\(\s*f?["'](.*?)["']""", text):
                self.assertNotRegex(said, r"/etc/|/run/|/usr/|Error|Exception|Errno", name)

    def test_a_fault_shows_no_details(self):
        tool = load("time")

        def broken():
            raise ValueError("/etc/secret [Errno 5]")

        with mock.patch.object(tool, "keep_detail") as kept, mock.patch("sys.stderr", io.StringIO()) as err:
            with self.assertRaises(SystemExit) as end:
                tool.guarded(broken)
        self.assertEqual(end.exception.code, 1)
        self.assertNotIn("Errno", err.getvalue())
        self.assertNotIn("/etc", err.getvalue())
        self.assertIn("Errno", kept.call_args[0][1])

    def test_private_start_turns_protections_on(self):
        tool = load("mac")
        with mock.patch.object(tool, "choices", return_value={"mac": False}):
            with mock.patch.object(tool, "boot_options", return_value=["spectranox.private"]):
                self.assertTrue(tool.chosen("mac"))
            with mock.patch.object(tool, "boot_options", return_value=[]):
                self.assertFalse(tool.chosen("mac"))


class Mac(unittest.TestCase):
    def test_made_up_address(self):
        tool = load("mac")
        old = "8c:16:45:aa:bb:cc"
        for _ in range(200):
            new = tool.made_up(old)
            self.assertRegex(new, r"^8c:16:45(:[0-9a-f]{2}){3}$")
            self.assertNotEqual(new, old)

    def test_card_that_cannot_change_is_kept_off(self):
        tool = load("mac")
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(tool, "DONE", folder), \
                mock.patch.object(tool, "chosen", return_value=True), \
                mock.patch("socket.if_indextoname", return_value="wlan0"), \
                mock.patch.object(tool, "real_cards", return_value=["wlan0"]), \
                mock.patch.object(tool, "address", return_value="8c:16:45:aa:bb:cc"), \
                mock.patch.object(tool, "run", return_value=done(code=1)), \
                mock.patch.object(tool, "keep_detail"), mock.patch.object(tool, "keep_off") as off:
            self.assertEqual(tool.from_system(3), 1)
            off.assert_called_once_with("wlan0")

    def test_nothing_happens_when_not_chosen(self):
        tool = load("mac")
        with mock.patch.object(tool, "chosen", return_value=False), mock.patch.object(tool, "change") as change:
            self.assertEqual(tool.from_system(3), 0)
            change.assert_not_called()


class UnsafeBrowser(unittest.TestCase):
    def setUp(self):
        self.tool = load("unsafe-browser")

    def test_way_out_is_never_a_vpn(self):
        routes = "default via 10.8.0.1 dev tun0 metric 50\ndefault via 192.168.1.1 dev wlan0 proto dhcp metric 600\n"
        self.assertEqual(self.tool.find_way(routes), ("wlan0", "192.168.1.1"))
        self.assertEqual(self.tool.find_way("default via 10.8.0.1 dev wg0\n"), ("", ""))

    def test_look_up_server_is_the_one_of_the_network(self):
        with mock.patch.object(self.tool, "run", return_value=done("127.0.0.1 | 192.168.1.53\n")):
            self.assertEqual(self.tool.find_dns("wlan0", "192.168.1.1"), "192.168.1.53")
        with mock.patch.object(self.tool, "run", return_value=done("", 1)):
            self.assertEqual(self.tool.find_dns("wlan0", "192.168.1.1"), "192.168.1.1")

    def test_rules_open_only_its_own_cable(self):
        for table, chain, rule in self.tool.rules("wlan0", "192.168.1.1"):
            self.assertTrue(self.tool.OUTER in rule or self.tool.NET in rule)
            self.assertNotIn(chain, ("OUTPUT", "PREROUTING"))

    def test_browser_runs_as_the_person_without_rights(self):
        who = types.SimpleNamespace(pw_uid=1000, pw_gid=1000)
        cmd = " ".join(self.tool.browser_command("/dev/shm/x", who, "firefox-esr"))
        for part in ("netns exec sx-open", "--reuid=1000", "--bounding-set=-all", "--tmpfs /home", "--tmpfs /run/user",
                     "--clearenv", "--no-remote"):
            self.assertIn(part, cmd)

    def test_never_as_root(self):
        with mock.patch.dict(os.environ, {"SUDO_UID": "0"}, clear=True):
            with self.assertRaises(self.tool.Stop):
                self.tool.person()


class Tor(unittest.TestCase):
    def setUp(self):
        self.tool = load("tor")

    def test_bridges(self):
        good = "obfs4 192.0.2.10:443 " + "A" * 40 + " cert=abc/+ iat-mode=0"
        self.assertEqual(self.tool.parse_bridges("Bridge " + good), [("obfs4", good)])
        self.assertEqual(self.tool.parse_bridges("192.0.2.3:9001")[0][0], "")
        self.assertEqual(len(self.tool.parse_bridges("\n".join(self.tool.SNOWFLAKE))), len(self.tool.SNOWFLAKE))
        for bad in ("hello", "", "obfs4 192.0.2.10:443\"; DisableNetwork 1", "evil 192.0.2.1:1",
                    "obfs4 192.0.2.10:443 cert=a#b"):
            with self.assertRaises(self.tool.Stop):
                self.tool.parse_bridges(bad)

    def test_bridge_file_does_not_mislead_the_cover(self):
        # The cover reads any mention of torrc.d in Tor's settings as "my settings are read already".
        self.assertNotIn("/etc/tor/torrc.d", self.tool.INCLUDE)

    def test_clock(self):
        control = types.SimpleNamespace(ask=lambda key: "2027-01-01 03:00:00" if "after" in key else "2027-01-01 06:00:00")
        noon = 1798772400                           # 2027-01-01 03:00:00
        self.assertEqual(self.tool.clock_fault(control, noon + 60), "")
        self.assertEqual(self.tool.clock_fault(control, noon - 90000), "behind")
        self.assertEqual(self.tool.clock_fault(control, noon + 200000), "ahead")

    def test_progress_line(self):
        control = types.SimpleNamespace(ask=lambda _: 'WARN BOOTSTRAP PROGRESS=10 TAG=conn_done SUMMARY="x" WARNING="No route"')
        self.assertEqual(self.tool.phase(control), (10, "conn_done", "No route"))


class Time(unittest.TestCase):
    def test_middle(self):
        tool = load("time")
        self.assertEqual(tool.middle([10.0, 11.0, 5000.0]), 11.0)      # one wrong website changes nothing
        self.assertEqual(tool.middle([-90000.0, 11.0, 12.0]), 11.0)
        with self.assertRaises(tool.Stop):
            tool.middle([0.0, 500.0, 9000.0])
        self.assertIn("2 hours behind", tool.words(7200))
        self.assertIn("ahead", tool.words(-86400 * 3))


class Storage(unittest.TestCase):
    def setUp(self):
        self.tool = load("storage")

    def test_short_passphrase_is_refused(self):
        with mock.patch("sys.stdin", io.StringIO("short\n")), self.assertRaises(self.tool.Stop):
            self.tool.new_passphrase()

    def test_storage_is_known_by_its_own_head(self):
        with tempfile.TemporaryDirectory() as folder:
            for name, head, want in (("a", b"LUKS\xba\xbe\0\2" + bytes(16) + b"persistence", "persistence"),
                                     ("b", b"LUKS\xba\xbe\0\2" + bytes(16) + b"other", "other"), ("c", b"nothing", "")):
                with open(f"{folder}/{name}", "wb") as fh:
                    fh.write(head + bytes(200))
                self.assertEqual(self.tool.storage_label(f"{folder}/{name}"), want)

    def test_new_part_starts_behind_the_disc_image(self):
        said = []

        def fake(cmd, *_, **more):
            said.append(more.get("input", ""))
            return done("   Start      End  Sectors       Size\n   90000  9999999  9910000 5073920000\n")

        with mock.patch.object(self.tool, "run", side_effect=fake), mock.patch("time.sleep"), \
                mock.patch.object(self.tool, "rows", return_value=[]), \
                mock.patch.object(self.tool, "image_end", return_value=100000), self.assertRaises(self.tool.Stop):
            self.tool.add_part("/dev/sdz")
        start = int(re.search(r"start=(\d+)", "".join(said)).group(1))
        self.assertGreaterEqual(start, 100000)
        self.assertEqual(start % 2048, 0)

    def test_part_in_use_is_refused(self):
        args = types.SimpleNamespace(part="/dev/sdz1", disk="", yes=True, keep="everything")
        part = {"name": "/dev/sdz1", "type": "part", "size": 10**9, "mountpoint": "/home"}
        with mock.patch.object(self.tool, "need_root"), mock.patch.object(self.tool, "nothing_left_open"), \
                mock.patch.object(self.tool, "is_block", return_value=True), \
                mock.patch.object(self.tool, "rows", return_value=[part]), mock.patch.object(self.tool, "run") as ran:
            with self.assertRaises(self.tool.Stop):
                self.tool.create(args)
            ran.assert_not_called()

    def test_whole_disk_with_parts_is_refused_as_part(self):
        args = types.SimpleNamespace(part="/dev/sdz", disk="", yes=True, keep="everything")
        rows = [{"name": "/dev/sdz", "type": "disk"}, {"name": "/dev/sdz1", "type": "part"}]
        with mock.patch.object(self.tool, "need_root"), mock.patch.object(self.tool, "nothing_left_open"), \
                mock.patch.object(self.tool, "is_block", return_value=True), \
                mock.patch.object(self.tool, "rows", return_value=rows), self.assertRaises(self.tool.Stop):
            self.tool.create(args)


class CopyStick(unittest.TestCase):
    def setUp(self):
        self.tool = load("copy-stick")

    def test_only_sticks_are_offered(self):
        found = [{"name": "/dev/nvme0n1", "type": "disk", "size": 1, "tran": "nvme", "rm": False, "hotplug": False},
                 {"name": "/dev/sda", "type": "disk", "size": 1, "tran": "usb", "rm": True, "hotplug": True},
                 {"name": "/dev/sdb", "type": "disk", "size": 1, "tran": "usb", "rm": True, "hotplug": True}]
        with mock.patch.object(self.tool, "disks", return_value=found):
            self.assertEqual([d["name"] for d in self.tool.targets("/dev/sda")], ["/dev/sdb"])

    def test_size_leaves_the_storage_out(self):
        with tempfile.TemporaryDirectory() as folder:
            path = folder + "/stick"
            head = bytearray(512)
            head[510:512] = b"\x55\xaa"
            for number, (start, count) in enumerate([(64, 1936), (2000, 100), (4096, 9000)]):
                head[450 + 16 * number] = (0x17, 0x01, 0x83)[number]
                head[454 + 16 * number:462 + 16 * number] = struct.pack("<II", start, count)
            with open(path, "wb") as fh:
                fh.write(head)
                fh.seek(32768)
                fh.write(b"\x01CD001" + bytes(74) + struct.pack("<I", 500) + bytes(2000))
                fh.truncate(7 * 2**20)
            self.assertEqual(self.tool.system_size(path), 2100 * 512)
            self.tool.forget_other_parts(path, 2100 * 512)
            with open(path, "rb") as fh:
                kept = fh.read(512)
            self.assertEqual(kept[478:494], bytes(16))          # the third line, the storage, is gone
            self.assertEqual(struct.unpack("<II", kept[470:478]), (2000, 100))


class Erase(unittest.TestCase):
    def setUp(self):
        self.tool = load("erase")

    def test_never_the_system(self):
        for path in ("/", "/etc", "/etc/x", "/usr/bin/x", "/home", "/home/me", "/boot/x", "/root", "/proc"):
            self.assertTrue(self.tool.refuse(path), path)
        self.assertEqual(self.tool.refuse("/home/me/letter.txt"), "")

    def test_links_are_not_followed(self):
        with tempfile.TemporaryDirectory() as folder:
            with open(folder + "/stay", "w") as fh:
                fh.write("stay")
            os.symlink(folder + "/stay", folder + "/link")
            files, _, skipped = self.tool.gather([folder + "/link"], True)
            self.assertEqual(files, [])
            self.assertEqual(len(skipped), 1)

    def test_second_name(self):
        with tempfile.TemporaryDirectory() as folder:
            open(folder + "/a", "w").close()
            os.link(folder + "/a", folder + "/b")
            with self.assertRaises(self.tool.Stop):
                self.tool.overwrite(folder + "/a")
            self.assertTrue(os.path.exists(folder + "/a"))


class Software(unittest.TestCase):
    def setUp(self):
        self.tool = load("more-software")
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        for key, end in (("KEEP", ""), ("LIST", "/list"), ("CACHE", "/packages")):
            change = mock.patch.object(self.tool, key, self.folder.name + end)
            change.start()
            self.addCleanup(change.stop)
        change = mock.patch.object(self.tool, "need_root")
        change.start()
        self.addCleanup(change.stop)

    def quiet(self, call, *args):
        with redirect_stdout(io.StringIO()):
            return call(*args)

    def test_add_forget_and_apply(self):
        with mock.patch.object(self.tool, "run", return_value=done("Package: gimp")), \
                mock.patch.object(self.tool, "apt", return_value=(True, "")):
            self.quiet(self.tool.add, ["gimp", "inkscape"])
            self.assertEqual(self.tool.remembered(), ["gimp", "inkscape"])
            self.quiet(self.tool.forget, ["inkscape"])
        self.assertEqual(self.tool.remembered(), ["gimp"])
        with mock.patch.object(self.tool, "installed", return_value=False), \
                mock.patch.object(self.tool, "apt", return_value=(True, "")) as apt:
            self.quiet(self.tool.apply)
            self.assertIn("--no-download", apt.call_args_list[0][0][0])       # first without the internet

    def test_failed_install_is_not_remembered(self):
        with mock.patch.object(self.tool, "run", return_value=done("Package: gimp")), \
                mock.patch.object(self.tool, "apt", return_value=(False, "")), self.assertRaises(self.tool.Stop):
            self.quiet(self.tool.add, ["gimp"])
        self.assertEqual(self.tool.remembered(), [])

    def test_removals_and_bad_names_are_refused(self):
        with mock.patch.object(self.tool, "run", return_value=done("Remv spectranox-core\n")), \
                mock.patch.object(self.tool, "apt") as apt:
            with self.assertRaises(self.tool.Stop):
                self.tool.add(["gimp"])
            for bad in ("-o", "a b", "x;y", "../x"):
                with self.assertRaises(self.tool.Stop):
                    self.tool.add([bad])
            apt.assert_not_called()


class Share(unittest.TestCase):
    def test_reader_shows_address_and_key_only(self):
        tool = load("share")
        out = io.StringIO()
        with redirect_stdout(out):
            reader = tool.Reader("send")
            for row in ("Connecting to the Tor network: 45% - Loading", "http://" + "a" * 56 + ".onion",
                        "Private key: " + "A" * 52, "Traceback (most recent call last):", "Press Ctrl+C to stop the server"):
                reader.line(row)
        self.assertIn("a" * 56 + ".onion", out.getvalue())
        self.assertIn("A" * 52, out.getvalue())
        self.assertNotIn("Traceback", out.getvalue())


class Health(unittest.TestCase):
    def test_disk_errors(self):
        tool = load("health")
        log = ("SQUASHFS error: Unable to read page\nI/O error, dev sdb, sector 100 op 0x0\n"
               "I/O error, dev sdc, sector 100 op 0x0\nusb 1-1: new device\nBuffer I/O error on dev sdb1, logical block 0\n")
        self.assertEqual(tool.disk_errors(log, ("sdb1", "sdb")), 3)
        self.assertEqual(tool.disk_errors("usb 1-1: new device\n", ("sdb",)), 0)

    def test_secure_boot(self):
        tool = load("health")
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(tool, "EFI", folder):
            for name, body in (("SecureBoot-1", b"\6\0\0\0\1"), ("db-d719b2cb-1", b"...Microsoft Corporation UEFI CA 2011...")):
                with open(f"{folder}/{name}", "wb") as fh:
                    fh.write(body)
            self.assertEqual(tool.secure_boot(), "old")
            with open(folder + "/db-d719b2cb-1", "ab") as fh:
                fh.write(b"Microsoft UEFI CA 2023")
            self.assertEqual(tool.secure_boot(), "ready")


class StickWatch(unittest.TestCase):
    def setUp(self):
        self.tool = load("stick-watch")

    def test_only_the_start_stick_counts(self):
        gone = self.tool.parse(b"remove@/devices/x/block/sdb\0ACTION=remove\0SUBSYSTEM=block\0DEVNAME=sdb\0")
        self.assertTrue(self.tool.pulled(gone, ("sdb1", "sdb")))
        self.assertFalse(self.tool.pulled(gone, ("sdc",)))
        self.assertFalse(self.tool.pulled(dict(gone, SYNTH_UUID="0"), ("sdb",)))
        self.assertFalse(self.tool.pulled(dict(gone, ACTION="add"), ("sdb",)))

    def test_disc_taken_out(self):
        disc = {"SUBSYSTEM": "block", "ACTION": "change", "DEVNAME": "sr0", "DISK_MEDIA_CHANGE": "1"}
        self.assertTrue(self.tool.pulled(disc, ("sr0",), lambda _: "0"))
        self.assertFalse(self.tool.pulled(disc, ("sr0",), lambda _: "900"))


class UsbLock(unittest.TestCase):
    def test_locked_and_unlocked(self):
        tool = load("usb-lock")
        rows = ["signal time=1 sender=:1.5 -> path=/ ; member=ActiveChanged\n", "   boolean true\n", "   boolean false\n",
                "signal time=2 member=ActiveChanged\n", "   boolean false\n"]
        self.assertEqual(list(tool.answers(rows)), [True, False])
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(tool, "BUS", folder), \
                mock.patch.object(tool, "STATE", folder + "/state"):
            os.makedirs(folder + "/usb1")
            os.makedirs(folder + "/1-2")
            for name, text in (("usb1/authorized_default", "1"), ("usb1/authorized", "1"), ("1-2/authorized", "0")):
                with open(f"{folder}/{name}", "w") as fh:
                    fh.write(text)
            tool.refuse_new(True)
            self.assertEqual(tool.read(folder + "/usb1/authorized_default"), "0")
            self.assertEqual(tool.read(folder + "/1-2/authorized"), "0")
            self.assertEqual(tool.refuse_new(False), 1)
            self.assertEqual(tool.read(folder + "/usb1/authorized_default"), "1")
            self.assertEqual(tool.read(folder + "/1-2/authorized"), "1")


class Privacy(unittest.TestCase):
    def test_choices_are_put_in_force(self):
        tool = load("privacy")
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(tool, "CHOICES", folder + "/etc/privacy.json"), \
                mock.patch.object(tool, "RUN", folder + "/run"), mock.patch.object(tool, "OFFLINE", folder + "/run/offline"), \
                mock.patch.object(tool, "NM_CONF", folder + "/nm/90.conf"), mock.patch("os.listdir", return_value=[]), \
                mock.patch.object(tool, "run", return_value=done()) as ran:
            tool.save({"hide_name": True, "offline": True, "radios": False})
            tool.in_force(False)
            with open(folder + "/nm/90.conf") as fh:
                self.assertIn("ipv4.dhcp-send-hostname=0", fh.read())
            self.assertTrue(os.path.exists(folder + "/run/offline"))
            said = [" ".join(c[0][0]) for c in ran.call_args_list]
            self.assertIn("rfkill block all", said)
            self.assertIn("rfkill block bluetooth", said)
            tool.save(tool.NORMAL)
            tool.in_force(True)
            self.assertFalse(os.path.exists(folder + "/run/offline"))
            self.assertFalse(os.path.exists(folder + "/nm/90.conf"))
            self.assertNotIn("mac", [k for k, v in tool.choices().items() if v])


class Wipe(unittest.TestCase):
    def test_last_script_deletes_nothing(self):
        tool = load("wipe-memory")
        self.assertNotRegex(tool.SCRIPT, r"\b(rm|unlink|mkfs\S*|shred|find)\b")
        for row in tool.SCRIPT.splitlines():
            if re.search(r"\bdd\b", row):
                self.assertIn(">> /fill/zero", row)          # zeros go into memory only
                self.assertNotIn("of=", row)
        self.assertEqual(subprocess.run(["sh", "-n"], input=tool.SCRIPT, text=True).returncode, 0)


if __name__ == "__main__":
    unittest.main()
