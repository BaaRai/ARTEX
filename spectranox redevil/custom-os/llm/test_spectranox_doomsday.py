#!/usr/bin/env python3
"""Tests for the Spectranox doomsday / lockdown engine and the `protocol` command.

Every test runs the REAL engine logic but against a fake command runner and a
temporary filesystem (all paths are redirected through the engine's environment
overrides). Nothing here touches real networking, kernel modules, systemd or the
real /lib/modules — running the suite can never cut the test machine's network.

The fake runner behaves like a machine, not like a yes-man: units that are not
installed answer 5, a service that is not running is not "active", nft keeps a
table, `ip link set down` really clears the up flag in the fake sysfs, and any
command can be told to fail or to interrupt the run. A fault that only shows when
a command says no therefore shows here.
"""

import contextlib
import hashlib
import importlib.util
import io
import json
import os
import re
import shutil
import tempfile
import unittest
import uuid
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
ENGINE_FILE = os.path.join(HERE, "spectranox_doomsday.py")
CLI_FILE = os.path.join(HERE, "spectranox-protocol.py")
INSTALLER = os.path.join(HERE, "..", "live-build", "scripts", "apply-doomsday.sh")
SIGN_MANIFEST = os.path.join(HERE, "..", "live-build", "scripts", "sign-manifest.sh")

ENV_NAMES = {
    "SPECTRANOX_ETC": ("etc", "spectranox"),
    "SPECTRANOX_DOOMSDAY_VAR": ("var", "doomsday"),
    "SPECTRANOX_DOOMSDAY_RUN": ("run", "spectranox"),
    "SPECTRANOX_GUARD_VAR": ("var", "guard"),
    "SPECTRANOX_GUARD_RUN_LOCK": ("run", "spectranox-guard-locked"),
    "SPECTRANOX_MODPROBE_D": ("etc", "modprobe.d"),
    "SPECTRANOX_LIB_MODULES": ("lib", "modules"),
    "SPECTRANOX_SYS_CLASS_NET": ("sys", "class", "net"),
    "SPECTRANOX_SYS_CLASS_RFKILL": ("sys", "class", "rfkill"),
    "SPECTRANOX_PROC_MODULES": ("proc", "modules"),
    "SPECTRANOX_PROC_CMDLINE": ("proc", "cmdline"),
    "SPECTRANOX_PROC_MOUNTS": ("proc", "mounts"),
    "SPECTRANOX_OS_RELEASE": ("etc", "os-release"),
    "SPECTRANOX_SYSTEMD_ETC": ("etc", "systemd", "system"),
    "SPECTRANOX_NM_STATE": ("var", "NetworkManager.state"),
}


def _load_engine(tmp: Path):
    """Load spectranox_doomsday fresh with EVERY path redirected under `tmp`.
    (A path left at its default would let a test write into the real system.)"""
    for name, parts in ENV_NAMES.items():
        os.environ[name] = str(tmp.joinpath(*parts))
    name = "spectranox_doomsday_t_" + uuid.uuid4().hex[:8]
    spec = importlib.util.spec_from_file_location(name, ENGINE_FILE)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    for attr in ("ETC_DIR", "VAR_DIR", "RUN_DIR", "GUARD_VAR", "MODPROBE_D", "LIB_MODULES",
                 "SYS_CLASS_NET", "SYS_CLASS_RFKILL", "SYSTEMD_ETC", "NM_STATE", "PROC_CMDLINE",
                 "PROC_MOUNTS", "GUARD_RUN_LOCK"):
        assert str(getattr(mod, attr)).startswith(str(tmp)), f"{attr} is not redirected"
    return mod


class Machine:
    """The fake command runner: a small model of a Kali machine."""

    ABSENT = ("connman.service", "dnsmasq.service", "sshd.service", "networking.service",
              "ModemManager.service", "ssh.socket", "systemd-networkd.socket",
              "avahi-daemon.socket", "avahi-daemon.service")

    def __init__(self, tmp: Path, *, active=("NetworkManager.service", "wpa_supplicant.service",
                                             "ollama.service", "spectranox-control.service"),
                 missing=(), fail=None, interrupt=None, stuck_links=(), depends=None):
        self.tmp = tmp
        self.calls: list[list[str]] = []
        self.active = set(active)
        self.absent = set(self.ABSENT)
        self.missing = set(missing)             # programs that are not installed
        self.fail = fail or (lambda argv: None)  # argv -> rc to return, or None
        self.interrupt = interrupt              # argv -> True to interrupt the run there
        self.stuck_links = set(stuck_links)     # interfaces that refuse to go down
        self.depends = depends or {}            # module file name -> "a,b"
        self.table = False                      # is the nft table loaded
        self.before = []                        # callbacks run before each command

    # -- the fake sysfs the commands act on
    def _flags(self, name: str) -> Path:
        return self.tmp / "sys" / "class" / "net" / name / "flags"

    def _set_link(self, name: str, up: bool) -> bool:
        path = self._flags(name)
        if not path.parent.is_dir():
            return False
        path.write_text("0x1003\n" if up else "0x1002\n", encoding="ascii")
        return True

    def _radios(self, kind: str | None, soft: str) -> None:
        base = self.tmp / "sys" / "class" / "rfkill"
        if not base.is_dir():
            return
        for entry in base.iterdir():
            if kind in (None, "all") or (entry / "type").read_text(encoding="ascii").strip() == kind:
                (entry / "soft").write_text(soft + "\n", encoding="ascii")

    def __call__(self, argv, timeout):
        argv = list(argv)
        for hook in self.before:
            hook(argv)
        self.calls.append(argv)
        if self.interrupt and self.interrupt(argv):
            raise KeyboardInterrupt()
        prog = os.path.basename(argv[0])
        if prog in self.missing:
            return 127, "", "not found"
        forced = self.fail(argv)
        if forced is not None:
            return forced, "", "refused"
        if prog == "systemctl":
            verb, unit = argv[1], argv[-1]
            if verb == "is-active":
                return (0 if unit in self.active else 3), "", ""
            if verb == "stop":
                if unit in self.absent:
                    return 5, "", f"Unit {unit} not loaded."
                self.active.discard(unit)
                return 0, "", ""
            if verb == "start":
                if unit in self.absent:
                    return 5, "", f"Unit {unit} not found."
                self.active.add(unit)
                return 0, "", ""
            if verb == "mask":
                return 1, "", "File already exists"
            return 0, "", ""
        if prog == "nft":
            if argv[1] == "-f":
                self.table = True
                return 0, "", ""
            if argv[1:3] == ["list", "table"]:
                return (0 if self.table else 1), "", ""
            if argv[1:3] == ["delete", "table"]:
                if not self.table:
                    return 1, "", "No such file or directory"
                self.table = False
                return 0, "", ""
        if prog == "ip" and argv[1:4] == ["link", "set", "dev"]:
            name, state = argv[4], argv[5]
            if state == "down" and name in self.stuck_links:
                return 0, "", ""                # says yes, does nothing
            return (0 if self._set_link(name, state == "up") else 1), "", ""
        if prog == "rfkill":
            self._radios(argv[2], "1" if argv[1] == "block" else "0")
            return 0, "", ""
        if prog == "nmcli":
            if "NetworkManager.service" not in self.active:
                return 8, "", "NetworkManager is not running."
            return 0, "", ""
        if prog == "modinfo":
            return 0, self.depends.get(os.path.basename(argv[-1]), ""), ""
        if prog in ("iptables-save", "ip6tables-save"):
            return 0, "*filter\n:INPUT DROP [0:0]\nCOMMIT\n", ""
        return 0, "", ""

    # -- helpers for assertions
    def ran(self, *tokens) -> bool:
        return self.index(*tokens) >= 0

    def index(self, *tokens) -> int:
        want = list(tokens)
        for i, call in enumerate(self.calls):
            if any(call[j:j + len(want)] == want for j in range(len(call) - len(want) + 1)):
                return i
        return -1

    def count(self, *tokens) -> int:
        want = list(tokens)
        return sum(1 for call in self.calls
                   if any(call[j:j + len(want)] == want for j in range(len(call) - len(want) + 1)))

    def changed(self) -> list[list[str]]:
        """Every command that changes something (questions left out)."""
        asks = (["systemctl", "is-active"], ["nft", "list"], ["modinfo"], ["iptables-save"],
                ["ip6tables-save"])
        return [c for c in self.calls if not any(c[:len(a)] == a for a in asks)]


class Base(unittest.TestCase):
    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmpdir.name)
        self.addCleanup(self._tmpdir.cleanup)
        self.D = _load_engine(self.tmp)
        self.sysnet = self.tmp / "sys" / "class" / "net"
        # Two physical cards and one virtual bridge, all up.
        self.ifaces = []
        for i, (name, drv) in enumerate((("eth0", "e1000e"), ("wlan0", "iwlwifi"))):
            dev = self.tmp / "sys" / "devices" / f"card{i}"   # (a real id has colons; not on every test system)
            (dev / "driver").mkdir(parents=True)
            (self.sysnet / name / "device" / "driver").mkdir(parents=True)
            (self.sysnet / name / "flags").write_text("0x1003\n", encoding="ascii")
            self.ifaces.append({"name": name, "driver": drv, "device_id": dev.name,
                                "bus": "pci", "device_path": str(dev)})
        (self.sysnet / "docker0").mkdir(parents=True)
        (self.sysnet / "docker0" / "flags").write_text("0x1003\n", encoding="ascii")
        self.ifaces.append({"name": "docker0", "driver": "", "device_id": "", "bus": "",
                            "device_path": ""})
        self.probe = {"ifaces": self.ifaces, "drivers": {"e1000e", "iwlwifi"},
                      "loaded": {"e1000e", "iwlwifi", "cfg80211", "mac80211", "btusb"}}
        # Radios: Wi-Fi on, Bluetooth switched off by the user.
        for i, (kind, soft) in enumerate((("wlan", "0"), ("bluetooth", "1"))):
            entry = self.tmp / "sys" / "class" / "rfkill" / f"rfkill{i}"
            entry.mkdir(parents=True)
            (entry / "type").write_text(kind + "\n", encoding="ascii")
            (entry / "soft").write_text(soft + "\n", encoding="ascii")
        # NetworkManager: networking and Wi-Fi on, mobile broadband switched off by the user.
        self.D.NM_STATE.parent.mkdir(parents=True, exist_ok=True)
        self.D.NM_STATE.write_text("[main]\nNetworkingEnabled=true\nWirelessEnabled=true\n"
                                   "WWANEnabled=false\n", encoding="utf-8")
        # One kernel: driver trees, two network drivers outside them, one unrelated module.
        self.kver = "6.8.0-spectranox"
        kdir = self.tmp / "lib" / "modules" / self.kver
        for rel in ("kernel/drivers/net", "kernel/net/wireless"):
            (kdir / rel).mkdir(parents=True)
            (kdir / rel / "foo.ko").write_text("module " + rel, encoding="utf-8")
        (kdir / "updates" / "dkms").mkdir(parents=True)
        (kdir / "updates" / "dkms" / "88XXau.ko.xz").write_text("usb wifi", encoding="utf-8")
        (kdir / "updates" / "dkms" / "nvidia.ko").write_text("graphics", encoding="utf-8")
        (kdir / "extra").mkdir()
        (kdir / "extra" / "fastnic.ko").write_text("wired", encoding="utf-8")
        self.depends = {"fastnic.ko": "mii,libphy", "nvidia.ko": "drm,video"}
        (self.D.GUARD_VAR).mkdir(parents=True, exist_ok=True)
        (self.D.GUARD_VAR / "license.json").write_text('{"activated": true}', encoding="utf-8")
        self.D.PROC_CMDLINE.parent.mkdir(parents=True, exist_ok=True)
        self.D.PROC_CMDLINE.write_text("BOOT_IMAGE=/vmlinuz root=/dev/sda1 quiet\n", encoding="utf-8")
        self.D.PROC_MOUNTS.write_text("/dev/sda1 / ext4 rw 0 0\n", encoding="utf-8")

    def machine(self, **kw):
        kw.setdefault("depends", self.depends)
        return Machine(self.tmp, **kw)

    def eng(self, machine=None, **kw):
        kw.setdefault("runner", machine or self.machine())
        kw.setdefault("probe", self.probe)
        kw.setdefault("sleep", lambda _s: None)
        return self.D.Doomsday(**kw)

    def restart(self, machine):
        """What a restart does on a system installed to disk: /run is empty, the
        firewall table is gone, the enabled services run again and every link is
        up. What NetworkManager and the radio switches remember stays."""
        shutil.rmtree(self.D.RUN_DIR, ignore_errors=True)
        machine.table = False
        machine.active |= {"NetworkManager.service", "wpa_supplicant.service"}
        for iface in self.ifaces:
            machine._set_link(iface["name"], True)
        machine.calls.clear()

    def dropin(self, svc):
        return self.D.SYSTEMD_ETC / f"{svc}.d" / self.D.DROPIN_NAME

    def kfile(self, rel):
        return self.tmp / "lib" / "modules" / self.kver / rel


class StateDirModes(Base):
    @unittest.skipUnless(os.name == "posix", "POSIX file modes only (chmod is a no-op elsewhere)")
    def test_state_dir_0711_and_records_0600(self):
        # The state folder is enterable but not listable (0711), so the desktop user
        # can see that a flag exists without reading the private records inside it
        # (0600); the driver backup stays fully private (0700). Checked after both
        # lockdown and doomsday, since the folder is (re)set on each.
        self.eng().lockdown()
        self.assertEqual(os.stat(self.D.VAR_DIR).st_mode & 0o777, 0o711)
        self.assertEqual(os.stat(self.D.LOCKDOWN_RECORD).st_mode & 0o777, 0o600)
        self.eng().doomsday()
        self.assertEqual(os.stat(self.D.VAR_DIR).st_mode & 0o777, 0o711)
        self.assertEqual(os.stat(self.D.ARMED_PATH).st_mode & 0o777, 0o600)
        if self.D.DRIVER_BACKUP_DIR.is_dir():
            self.assertEqual(os.stat(self.D.DRIVER_BACKUP_DIR).st_mode & 0o777, 0o700)


# --------------------------------------------------------------------------- #
class TestDryRun(Base):
    def test_dry_run_runs_nothing_and_writes_nothing(self):
        for action in ("doomsday", "lockdown", "lockdown_stop"):
            m = self.machine()
            e = self.eng(m, dry_run=True)
            out = getattr(e, action)()
            self.assertEqual(m.calls, [], f"{action}: a dry run must not execute a single command")
            self.assertFalse(self.D.ARMED_PATH.exists())
            self.assertFalse(self.D.MODPROBE_CONF.exists())
            self.assertFalse(self.D.LOCKED_PATH.exists())
            self.assertFalse(self.D.LOCKDOWN_RECORD.exists())
            self.assertFalse(self.dropin("ollama.service").exists())
            self.assertTrue((self.D.GUARD_VAR / "license.json").exists())
            self.assertTrue(self.kfile("kernel/drivers/net/foo.ko").exists())
            self.assertTrue(all(not s["ran"] for s in e.steps))
            self.assertTrue(out["ok"])
        plan = self.eng(dry_run=True)
        out = plan.doomsday()
        text = plan.render_plan()
        for needle in ("nft -f", "rfkill block all", "modprobe -r", "update-initramfs", "write "):
            self.assertIn(needle, text)
        self.assertTrue(out.get("recovery_code"))


class TestLockdown(Base):
    def test_lockdown_cuts_everything(self):
        m = self.machine()
        out = self.eng(m).lockdown()
        self.assertTrue(out["ok"], out["problems"])
        self.assertEqual(out["firewall"], "nft")
        # the firewall goes in before anything else is touched
        self.assertLess(m.index("nft", "-f"), m.index("systemctl", "stop", "NetworkManager.service"))
        self.assertLess(m.index("nft", "-f"), m.index("ip", "link", "set", "dev", "eth0", "down"))
        self.assertTrue(m.ran("nmcli", "networking", "off"))
        self.assertTrue(m.ran("nmcli", "radio", "all", "off"))
        self.assertTrue(m.ran("rfkill", "block", "all"))
        for name in ("eth0", "wlan0", "docker0"):
            self.assertTrue(m.ran("ip", "link", "set", "dev", name, "down"))
        # a lockdown keeps the addresses, so that it can be undone
        self.assertFalse(m.ran("ip", "addr", "flush"))
        # only what was running is stopped; a unit that is not installed is left alone
        self.assertTrue(m.ran("systemctl", "stop", "NetworkManager.service"))
        self.assertTrue(m.ran("systemctl", "stop", "wpa_supplicant.service"))
        self.assertFalse(m.ran("systemctl", "stop", "connman.service"))
        self.assertFalse(m.ran("systemctl", "stop", "ssh.service"))
        self.assertFalse(m.ran("systemctl", "stop", "ollama.service"), "lockdown leaves the local AI alone")
        # the light layer: nothing held off, unloaded, deleted or de-licensed
        self.assertFalse(m.ran("systemctl", "mask"))
        self.assertFalse(m.ran("modprobe", "-r"))
        self.assertFalse(self.dropin("NetworkManager.service").exists())
        self.assertTrue(self.D.LOCKED_PATH.exists())
        self.assertFalse(self.D.ARMED_PATH.exists())
        self.assertFalse(self.D.MODPROBE_CONF.exists())
        self.assertTrue((self.D.GUARD_VAR / "license.json").exists())
        rec = json.loads(self.D.LOCKDOWN_RECORD.read_text(encoding="utf-8"))
        self.assertEqual(rec["firewall"], "nft")
        self.assertEqual(rec["snapshot"]["services_active"],
                         ["NetworkManager.service", "wpa_supplicant.service", "ollama.service",
                          "spectranox-control.service"])
        self.assertEqual(rec["snapshot"]["radios"], {"wlan": True, "bluetooth": False})
        self.assertEqual(rec["snapshot"]["links_up"], ["eth0", "wlan0", "docker0"])

    def test_stop_puts_back_exactly_what_was_on(self):
        m = self.machine()
        self.eng(m).lockdown()
        m.calls.clear()
        out = self.eng(m).lockdown_stop()
        self.assertTrue(out["ok"], out["problems"])
        self.assertTrue(out["was_locked"])
        self.assertTrue(m.ran("nft", "delete", "table", "inet", self.D.NFT_TABLE))
        started = sorted(c[-1] for c in m.calls if c[:2] == ["systemctl", "start"])
        self.assertEqual(started, ["NetworkManager.service", "wpa_supplicant.service"])
        # nothing that was off before is switched on
        for unit in ("ssh.service", "sshd.service", "bluetooth.service", "systemd-networkd.service"):
            self.assertFalse(m.ran("systemctl", "start", unit), unit)
        self.assertTrue(m.ran("rfkill", "unblock", "wlan"))
        self.assertFalse(m.ran("rfkill", "unblock", "bluetooth"), "Bluetooth was off before")
        self.assertFalse(m.ran("rfkill", "unblock", "all"))
        self.assertTrue(m.ran("nmcli", "networking", "on"))
        self.assertTrue(m.ran("nmcli", "radio", "wifi", "on"))
        self.assertFalse(m.ran("nmcli", "radio", "wwan", "on"), "mobile broadband was off before")
        self.assertFalse(m.ran("nmcli", "radio", "all", "on"))
        for name in ("eth0", "wlan0", "docker0"):
            self.assertTrue(m.ran("ip", "link", "set", "dev", name, "up"))
        # the machine's own firewall is not touched
        self.assertFalse(any(os.path.basename(c[0]).startswith(("iptables", "ip6tables")) for c in m.calls))
        self.assertFalse(self.D.LOCKED_PATH.exists())
        self.assertFalse(self.D.LOCKDOWN_RECORD.exists())
        self.assertEqual(m.active, {"NetworkManager.service", "wpa_supplicant.service",
                                    "ollama.service", "spectranox-control.service"})

    def test_stop_with_nothing_in_force_changes_nothing(self):
        m = self.machine()
        out = self.eng(m).lockdown_stop()
        self.assertTrue(out["ok"])
        self.assertFalse(out["was_locked"])
        self.assertEqual(m.changed(), [])

    def test_second_lockdown_keeps_the_first_picture_of_before(self):
        m = self.machine()
        self.eng(m).lockdown()
        self.eng(m).lockdown()          # now everything is already off
        m.calls.clear()
        self.eng(m).lockdown_stop()
        self.assertTrue(m.ran("systemctl", "start", "NetworkManager.service"))
        self.assertTrue(m.ran("rfkill", "unblock", "wlan"))

    def test_missing_units_and_tools_do_not_make_a_good_lockdown_fail(self):
        m = self.machine(active=("NetworkManager.service", "connman.service"), missing=("nmcli",))
        out = self.eng(m).lockdown()
        self.assertTrue(out["ok"], out["problems"])
        self.assertEqual(out["problems"], [])
        self.assertTrue(any("nmcli" in w for w in out["warnings"]))

    def test_firewall_falls_back_to_iptables_and_undoes_only_that(self):
        m = self.machine(missing=("nft",))
        out = self.eng(m).lockdown()
        self.assertTrue(out["ok"], out["problems"])
        self.assertEqual(out["firewall"], "iptables")
        self.assertTrue(m.ran("iptables", "-P", "INPUT", "DROP"))
        self.assertTrue(m.ran("ip6tables", "-P", "OUTPUT", "DROP"))
        self.assertTrue(m.ran("iptables", "-I", "INPUT", "1", "-i", "lo", "-j", "ACCEPT"))
        self.assertTrue(self.D.IPTABLES_BEFORE.exists(), "the earlier rules are kept for undo")
        m.calls.clear()
        self.eng(m).lockdown_stop()
        self.assertTrue(m.ran("iptables-restore", str(self.D.IPTABLES_BEFORE)))
        self.assertTrue(m.ran("ip6tables-restore", str(self.D.IP6TABLES_BEFORE)))
        self.assertFalse(m.ran("iptables", "-P", "INPUT", "ACCEPT"))

    def test_no_firewall_at_all_is_reported_as_a_failure(self):
        m = self.machine(missing=("iptables", "ip6tables"),
                         fail=lambda argv: 1 if argv[:2] == ["nft", "-f"] else None)
        out = self.eng(m).lockdown()
        self.assertFalse(out["ok"])
        self.assertIsNone(out["firewall"])
        self.assertTrue(any("NOT blocked" in p for p in out["problems"]), out["problems"])

    def test_a_link_that_stays_up_is_reported(self):
        m = self.machine(stuck_links=("wlan0",))
        out = self.eng(m).lockdown()
        self.assertFalse(out["ok"])
        self.assertTrue(any("wlan0" in p for p in out["problems"]), out["problems"])

    def test_stop_is_refused_while_doomsday_is_armed(self):
        m = self.machine()
        self.eng(m).doomsday()
        m.calls.clear()
        out = self.eng(m).lockdown_stop()
        self.assertFalse(out["ok"])
        self.assertTrue(out["refused"])
        self.assertEqual(m.calls, [], "a refused stop must not touch anything")
        self.assertTrue(m.table, "the firewall stays")
        self.assertTrue(self.D.ARMED_PATH.exists())


class TestRestartDuringLockdown(Base):
    def test_start_up_puts_back_what_the_system_remembered(self):
        m = self.machine()
        self.eng(m).lockdown()
        self.restart(m)
        st = self.eng(m).status()
        self.assertFalse(st["locked"])
        self.assertTrue(st["carried_over"], "the lockdown is still known after the restart")
        out = self.eng(m).lockdown_clear()
        self.assertTrue(out["acted"])
        self.assertTrue(m.ran("rfkill", "unblock", "wlan"))
        self.assertFalse(m.ran("rfkill", "unblock", "bluetooth"))
        self.assertTrue(m.ran("nmcli", "networking", "on"))
        self.assertTrue(m.ran("nmcli", "radio", "wifi", "on"))
        self.assertFalse(m.ran("nmcli", "radio", "wwan", "on"))
        self.assertFalse(m.ran("systemctl", "start"), "services come back by themselves")
        self.assertFalse(self.D.LOCKDOWN_RECORD.exists())
        self.assertFalse(self.eng(m).status()["carried_over"])

    def test_clear_does_nothing_without_a_record_or_during_a_lockdown(self):
        m = self.machine()
        self.assertFalse(self.eng(m).lockdown_clear()["acted"])
        self.assertEqual(m.calls, [])
        self.eng(m).lockdown()
        m.calls.clear()
        self.assertFalse(self.eng(m).lockdown_clear()["acted"])
        self.assertEqual(m.calls, [])
        self.assertTrue(self.D.LOCKDOWN_RECORD.exists())


class TestDoomsday(Base):
    def test_the_arming_record_is_written_before_anything_is_changed(self):
        m = self.machine()
        seen = {}

        def first_change(argv):
            if "first" not in seen and argv[:2] != ["systemctl", "is-active"]:
                seen["first"] = list(argv)
                seen["record"] = json.loads(self.D.ARMED_PATH.read_text(encoding="utf-8")) \
                    if self.D.ARMED_PATH.exists() else None
        m.before.append(first_change)
        out = self.eng(m).doomsday()
        self.assertIsNotNone(seen.get("record"), f"no arming record before {seen.get('first')}")
        self.assertEqual(seen["record"]["stage"], "arming")
        self.assertTrue(seen["record"]["recovery"]["sha256"])
        self.assertTrue(out["armed"])

    def test_full_teardown(self):
        m = self.machine()
        e = self.eng(m)
        out = e.doomsday()
        self.assertTrue(out["ok"], out["problems"])
        self.assertTrue(out["persistent"])
        # devices are detached before their drivers are unloaded
        unbind = self.tmp / "sys" / "devices" / "card0" / "driver" / "unbind"
        self.assertEqual(unbind.read_text(encoding="ascii"), "card0")
        self.assertLess(next(i for i, s in enumerate(e.steps) if "unbind" in s["action"]),
                        next(i for i, s in enumerate(e.steps) if s["action"].startswith("modprobe -r")))
        self.assertTrue(m.ran("modprobe", "-r", "iwlwifi"))
        self.assertTrue(m.ran("modprobe", "-r", "cfg80211"))
        self.assertTrue(m.ran("ip", "addr", "flush", "dev", "eth0"))
        # nothing loads a network driver again
        conf = self.D.MODPROBE_CONF.read_text(encoding="utf-8")
        for name in ("iwlwifi", "e1000e", "fastnic"):
            self.assertIn(f"install {name} /bin/false", conf)
            self.assertIn(f"blacklist {name}", conf)
        self.assertNotIn("nvidia", conf)
        # the files are gone, with a backup; the unrelated module stays
        self.assertFalse(self.kfile("kernel/drivers/net").exists())
        self.assertFalse(self.kfile("kernel/net/wireless").exists())
        self.assertFalse(self.kfile("updates/dkms/88XXau.ko.xz").exists())
        self.assertFalse(self.kfile("extra/fastnic.ko").exists())
        self.assertTrue(self.kfile("updates/dkms/nvidia.ko").exists())
        backup = self.D.DRIVER_BACKUP_DIR / self.kver
        for rel in ("kernel/drivers/net/foo.ko", "kernel/net/wireless/foo.ko",
                    "updates/dkms/88XXau.ko.xz", "extra/fastnic.ko"):
            self.assertTrue((backup / rel).exists(), rel)
        self.assertTrue(m.ran("depmod", "-a", self.kver))
        self.assertTrue(m.ran("update-initramfs", "-u", "-k", "all"))
        # every service is held off by a drop-in; nothing is masked
        for svc in self.D.NET_SERVICES + self.D.AI_SERVICES:
            text = self.dropin(svc).read_text(encoding="utf-8")
            self.assertIn(f"ConditionPathExists=!{self.D.ARMED_PATH}", text)
        self.assertFalse(m.ran("systemctl", "mask"))
        self.assertTrue(m.ran("systemctl", "daemon-reload"))
        self.assertTrue(m.ran("systemctl", "stop", "ollama.service"))
        self.assertTrue(m.ran("systemctl", "stop", "spectranox-control.service"))
        # the license is set aside; the guard's own tamper flag is not touched
        self.assertFalse((self.D.GUARD_VAR / "license.json").exists())
        self.assertTrue((self.D.GUARD_VAR / "license.json.doomsday-revoked").exists())
        self.assertFalse(self.D.GUARD_RUN_LOCK.exists())
        # the record
        rec = json.loads(self.D.ARMED_PATH.read_text(encoding="utf-8"))
        self.assertEqual(rec["stage"], "armed")
        self.assertEqual(rec["deleted_driver_kernels"], [self.kver])
        self.assertEqual(rec["drivers_kept"], [])
        self.assertTrue(rec["license_neutralized"])
        self.assertIn("ollama.service", rec["held"])
        self.assertTrue(m.ran("systemctl", "enable", self.D.ENFORCE_UNIT))
        code = out["recovery_code"]
        self.assertRegex(code, r"^[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}$")
        self.assertTrue(self.eng().verify_recovery(code))
        self.assertTrue(self.eng().verify_recovery(code.lower().replace("-", " - ")))
        self.assertFalse(self.eng().verify_recovery("WRON-GWRO-NGWR-ONGW"))
        self.assertFalse(self.eng().verify_recovery(""))

    def test_an_interrupted_run_can_still_be_recovered(self):
        m = self.machine(interrupt=lambda argv: argv[:2] == ["modprobe", "-r"])
        with self.assertRaises(KeyboardInterrupt):
            self.eng(m).doomsday(recovery_code="INTERRUPTED-1234")
        rec = json.loads(self.D.ARMED_PATH.read_text(encoding="utf-8"))
        self.assertEqual(rec["stage"], "arming")
        m2 = self.machine()
        m2.table, m2.active = m.table, set(m.active)
        out = self.eng(m2).doomsday_stop(recovery_code="interrupted-1234")
        self.assertTrue(out["ok"], out)
        self.assertFalse(self.D.ARMED_PATH.exists())
        self.assertFalse(self.dropin("NetworkManager.service").exists())
        self.assertTrue(m2.ran("systemctl", "start", "NetworkManager.service"))

    def test_the_next_start_finishes_an_interrupted_run(self):
        m = self.machine(interrupt=lambda argv: argv[:2] == ["modprobe", "-r"])
        with self.assertRaises(KeyboardInterrupt):
            self.eng(m).doomsday()
        self.assertTrue(self.kfile("kernel/drivers/net/foo.ko").exists(), "not deleted yet")
        m2 = self.machine()
        out = self.eng(m2).enforce()
        self.assertTrue(out["completed"])
        self.assertFalse(self.kfile("kernel/drivers/net").exists())
        self.assertTrue(self.D.MODPROBE_CONF.exists())
        self.assertEqual(json.loads(self.D.ARMED_PATH.read_text(encoding="utf-8"))["stage"], "armed")

    def test_a_driver_tree_whose_backup_failed_is_kept(self):
        real = self.D.shutil.copytree

        def broken(src, dst, **kw):
            if str(src).replace("\\", "/").endswith("kernel/drivers/net"):
                raise OSError(28, "No space left on device")
            return real(src, dst, **kw)
        self.D.shutil.copytree = broken
        self.addCleanup(setattr, self.D.shutil, "copytree", real)
        out = self.eng().doomsday()
        self.assertTrue(self.kfile("kernel/drivers/net/foo.ko").exists(), "kept: it has no backup")
        self.assertFalse(self.kfile("kernel/net/wireless").exists(), "the others are deleted")
        self.assertEqual(len(out["drivers_kept"]), 1)
        self.assertIn("install e1000e /bin/false", self.D.MODPROBE_CONF.read_text(encoding="utf-8"))

    def test_own_code_is_normalised_and_a_short_one_is_refused(self):
        m = self.machine()
        bad = self.eng(m).doomsday(recovery_code="short1")
        self.assertFalse(bad["armed"])
        self.assertFalse(bad["ok"] and bad.get("recovery_code"))
        self.assertEqual(m.calls, [], "a refused code changes nothing")
        self.assertFalse(self.D.ARMED_PATH.exists())
        out = self.eng(m).doomsday(recovery_code=" my own long code 42 ")
        self.assertEqual(out["recovery_code"], "MYOWNLONGCODE42")
        self.assertTrue(self.eng().verify_recovery("my own long code 42"))
        self.assertTrue(self.eng().verify_recovery("MYOWNLONGCODE42"))

    def test_live_system_without_persistence_says_so(self):
        self.D.PROC_CMDLINE.write_text("boot=live components quiet\n", encoding="utf-8")
        self.D.PROC_MOUNTS.write_text("overlay / overlay rw 0 0\n", encoding="utf-8")
        self.assertFalse(self.D.changes_persist())
        m = self.machine()
        out = self.eng(m).doomsday()
        self.assertFalse(out["persistent"])
        self.assertFalse(m.ran("update-initramfs"), "a live system has no start-up image to rebuild")
        self.assertFalse(self.eng().status()["persistent"])
        self.D.PROC_MOUNTS.write_text("/dev/sdb3 /run/live/persistence/sdb3 ext4 rw 0 0\n", encoding="utf-8")
        self.assertTrue(self.D.changes_persist())


class TestRecovery(Base):
    CODE = "TEST-TEST-TEST-TEST"

    def arm(self, machine=None):
        m = machine or self.machine()
        out = self.eng(m).doomsday(recovery_code=self.CODE)
        self.assertTrue(out["ok"], out["problems"])
        m.calls.clear()
        return m

    def test_a_wrong_code_changes_nothing(self):
        m = self.arm()
        bad = self.eng(m).doomsday_stop(recovery_code="NOPE-NOPE-NOPE-NOPE")
        self.assertFalse(bad["ok"])
        self.assertTrue(bad.get("bad_code"))
        self.assertEqual(m.calls, [])
        self.assertEqual(json.loads(self.D.ARMED_PATH.read_text(encoding="utf-8"))["stage"], "armed")

    def test_the_right_code_puts_everything_back(self):
        m = self.arm()
        seen = {}

        def on_start(argv):
            if argv[:2] == ["systemctl", "start"] and "armed" not in seen:
                seen["armed"] = self.D.ARMED_PATH.exists()
                seen["dropin"] = self.dropin("NetworkManager.service").exists()
        m.before.append(on_start)
        good = self.eng(m).doomsday_stop(recovery_code=self.CODE)
        self.assertTrue(good["ok"], good.get("problems"))
        self.assertTrue(good["disarmed"])
        self.assertTrue(good["reboot_recommended"])
        self.assertTrue(seen["armed"], "the record stays until the way back is finished")
        self.assertFalse(seen["dropin"], "the hold is lifted before a service is started")
        self.assertFalse(self.D.ARMED_PATH.exists())
        self.assertFalse(self.D.LOCKED_PATH.exists())
        self.assertFalse(self.D.MODPROBE_CONF.exists())
        for svc in self.D.NET_SERVICES + self.D.AI_SERVICES:
            self.assertFalse(self.dropin(svc).exists(), svc)
            self.assertFalse(self.dropin(svc).parent.exists(), svc)
        for rel in ("kernel/drivers/net/foo.ko", "kernel/net/wireless/foo.ko",
                    "updates/dkms/88XXau.ko.xz", "extra/fastnic.ko", "updates/dkms/nvidia.ko"):
            self.assertTrue(self.kfile(rel).exists(), rel)
        self.assertEqual(self.kfile("kernel/drivers/net/foo.ko").read_text(encoding="utf-8"),
                         "module kernel/drivers/net")
        self.assertFalse(self.D.DRIVER_BACKUP_DIR.exists(), "the backup goes once it is restored")
        self.assertTrue((self.D.GUARD_VAR / "license.json").exists())
        self.assertFalse((self.D.GUARD_VAR / "license.json.doomsday-revoked").exists())
        started = sorted(c[-1] for c in m.calls if c[:2] == ["systemctl", "start"])
        self.assertEqual(started, ["NetworkManager.service", "ollama.service",
                                   "spectranox-control.service", "wpa_supplicant.service"])
        self.assertFalse(m.ran("systemctl", "unmask"))
        self.assertFalse(m.ran("systemctl", "disable"))
        self.assertTrue(m.ran("rfkill", "unblock", "wlan"))
        self.assertFalse(m.ran("rfkill", "unblock", "bluetooth"))
        self.assertFalse(any(os.path.basename(c[0]).startswith("iptables") for c in m.calls))
        self.assertTrue(m.ran("update-initramfs", "-u", "-k", "all"))
        self.assertFalse(m.table)

    def test_an_interrupted_recovery_is_left_alone_and_can_be_finished(self):
        m = self.arm()
        m.interrupt = lambda argv: argv[:2] == ["systemctl", "start"]
        with self.assertRaises(KeyboardInterrupt):
            self.eng(m).doomsday_stop(recovery_code=self.CODE)
        self.assertEqual(json.loads(self.D.ARMED_PATH.read_text(encoding="utf-8"))["stage"], "disarming")
        # the next start must not lock the half-restored machine down again
        m2 = self.machine()
        self.assertTrue(self.eng(m2).enforce()["disarming"])
        self.assertEqual(m2.calls, [])
        self.assertFalse(self.eng(m2).netdown("eth0")["acted"])
        self.assertEqual(m2.changed(), [])
        again = self.eng(m2).doomsday_stop(recovery_code=self.CODE)
        self.assertTrue(again["ok"], again.get("problems"))
        self.assertFalse(self.D.ARMED_PATH.exists())
        self.assertTrue(self.kfile("kernel/drivers/net/foo.ko").exists())

    def test_a_failed_step_keeps_the_record_and_says_run_again(self):
        m = self.arm()
        m.fail = lambda argv: 1 if argv[:3] == ["nft", "delete", "table"] else None
        out = self.eng(m).doomsday_stop(recovery_code=self.CODE)
        self.assertFalse(out["ok"])
        self.assertFalse(out["disarmed"])
        self.assertIn("again", out["error"])
        self.assertTrue(any("nft delete table" in p for p in out["problems"]))
        self.assertEqual(json.loads(self.D.ARMED_PATH.read_text(encoding="utf-8"))["stage"], "disarming")
        m.fail = lambda argv: None
        self.assertTrue(self.eng(m).doomsday_stop(recovery_code=self.CODE)["ok"])
        self.assertFalse(self.D.ARMED_PATH.exists())

    def test_a_damaged_record_is_never_reported_as_not_armed(self):
        self.arm()
        self.D.ARMED_PATH.write_text("", encoding="utf-8")       # what a power cut can leave
        out = self.eng().doomsday_stop(recovery_code=self.CODE)
        self.assertFalse(out["ok"])
        self.assertTrue(out["unreadable"])
        self.assertNotIn("not under doomsday", out["error"])
        self.assertTrue(self.eng().status()["armed"])
        self.assertFalse(self.eng().status()["details"])
        cfg = self.D.load_config()
        cfg["vendor_recovery_sha256"] = hashlib.sha256(b"VENDORMASTERCODEVERYLONG").hexdigest()
        ok = self.D.Doomsday(runner=self.machine(), probe=self.probe, config=cfg,
                             sleep=lambda _s: None).doomsday_stop(recovery_code="vendor master code very long")
        self.assertTrue(ok["ok"], ok.get("problems"))
        self.assertFalse(self.D.ARMED_PATH.exists())
        self.assertTrue(self.kfile("kernel/drivers/net/foo.ko").exists())

    def test_one_way_mode_has_no_recovery(self):
        cfg = self.D.load_config()
        cfg["recovery"] = False
        out = self.D.Doomsday(runner=self.machine(), probe=self.probe, config=cfg).doomsday()
        self.assertIsNone(out["recovery_code"])
        self.assertFalse(out["recoverable"])
        stop = self.D.Doomsday(runner=self.machine(), probe=self.probe, config=cfg).doomsday_stop(recovery_code="x")
        self.assertFalse(stop["ok"])
        self.assertTrue(stop.get("one_way"))
        self.assertTrue(self.D.ARMED_PATH.exists())

    def test_vendor_master_code_recovers(self):
        cfg = self.D.load_config()
        cfg["vendor_recovery_sha256"] = hashlib.sha256("VENDOR-MASTER".encode()).hexdigest()
        self.D.Doomsday(runner=self.machine(), probe=self.probe, config=cfg).doomsday()
        stop = self.D.Doomsday(runner=self.machine(), probe=self.probe, config=cfg,
                               sleep=lambda _s: None).doomsday_stop(recovery_code="vendor-master")
        self.assertTrue(stop["ok"], stop.get("problems"))
        self.assertFalse(self.D.ARMED_PATH.exists())

    def test_not_armed(self):
        out = self.eng().doomsday_stop(recovery_code=self.CODE)
        self.assertFalse(out["ok"])
        self.assertIn("not under doomsday", out["error"])


class TestEnforceAndUdev(Base):
    def test_enforce_is_noop_until_armed(self):
        m = self.machine()
        res = self.eng(m).enforce()
        self.assertFalse(res["armed"])
        self.assertEqual(m.calls, [])

    def test_enforce_reapplies_after_a_restart(self):
        m = self.machine()
        self.eng(m).doomsday()
        self.restart(m)
        os.remove(self.dropin("ollama.service"))                 # somebody removed a hold
        m.fail = lambda argv: 1 if argv[:2] == ["modprobe", "-r"] else None
        res = self.eng(m).enforce()
        self.assertTrue(res["armed"])
        self.assertTrue(res["ok"], res["problems"])
        self.assertTrue(m.table)
        self.assertTrue(m.ran("rfkill", "block", "all"))
        self.assertTrue(m.ran("ip", "link", "set", "dev", "eth0", "down"))
        self.assertTrue(m.ran("systemctl", "stop", "NetworkManager.service"))
        self.assertTrue(self.dropin("ollama.service").exists(), "a missing hold is put back")
        self.assertTrue(m.ran("rmmod", "iwlwifi"), "a driver without its file is still unloaded")
        self.assertFalse(m.ran("nmcli"), "NetworkManager is not running this early")
        self.assertFalse(m.ran("systemctl", "mask"))

    def test_enforce_deletes_the_drivers_of_a_kernel_installed_later(self):
        m = self.machine()
        self.eng(m).doomsday()
        new = self.tmp / "lib" / "modules" / "6.9.0-new" / "kernel" / "drivers" / "net"
        new.mkdir(parents=True)
        (new / "bar.ko").write_text("new kernel", encoding="utf-8")
        self.restart(m)
        self.eng(m).enforce()
        self.assertFalse(new.exists())
        self.assertTrue((self.D.DRIVER_BACKUP_DIR / "6.9.0-new" / "kernel/drivers/net/bar.ko").exists())
        rec = json.loads(self.D.ARMED_PATH.read_text(encoding="utf-8"))
        self.assertEqual(rec["deleted_driver_kernels"], ["6.8.0-spectranox", "6.9.0-new"])
        self.assertTrue(m.ran("depmod", "-a", "6.9.0-new"))

    def test_netdown_only_acts_while_something_is_in_force(self):
        m = self.machine()
        res = self.eng(m).netdown("eth0")
        self.assertFalse(res["acted"])
        self.assertEqual(m.calls, [])
        self.eng(m).lockdown()
        m._set_link("eth0", True)
        m.calls.clear()
        res = self.eng(m).netdown("eth0")
        self.assertTrue(res["acted"])
        self.assertTrue(m.ran("ip", "link", "set", "dev", "eth0", "down"))
        self.assertFalse(m.ran("ip", "addr", "flush"), "a lockdown keeps the addresses")
        self.assertFalse((self.sysnet / "eth0" / "device" / "driver" / "unbind").exists())

    def test_netdown_takes_the_name_from_a_sysfs_path(self):
        m = self.machine()
        self.eng(m).doomsday()
        m.calls.clear()
        res = self.eng(m).netdown("/sys/devices/pci0000:00/0000:00:19.0/net/eth0")
        self.assertTrue(res["acted"])
        self.assertEqual(res["iface"], "eth0")
        self.assertTrue(m.ran("ip", "link", "set", "dev", "eth0", "down"))
        self.assertTrue((self.sysnet / "eth0" / "device" / "driver" / "unbind").exists())

    def test_netdown_on_a_virtual_interface_has_nothing_to_detach(self):
        m = self.machine()
        self.eng(m).doomsday()
        m.calls.clear()
        e = self.eng(m)
        res = e.netdown("docker0")
        self.assertTrue(res["ok"])
        self.assertTrue(res["acted"])
        self.assertFalse(any("unbind" in s["action"] for s in e.steps))

    def test_netdown_uses_a_name_as_given_or_not_at_all(self):
        m = self.machine()
        self.eng(m).lockdown()
        m.calls.clear()
        for bad in ("evil; rm -rf /", "eth0 eth1", "", "a" * 16, ".."):
            res = self.eng(m).netdown(bad)
            self.assertFalse(res["acted"], bad)
        self.assertFalse(self.eng(m).netdown("eth9")["acted"], "an interface that is not there")
        self.assertEqual(m.calls, [], "nothing may be run for a refused name")


class TestStatus(Base):
    def test_status_tracks_state(self):
        self.assertFalse(self.eng().status()["armed"])
        self.assertFalse(self.eng().status()["locked"])
        m = self.machine()
        self.eng(m).lockdown()
        self.assertTrue(self.eng().status()["locked"])
        self.assertFalse(self.eng().status()["armed"])
        self.eng(m).doomsday()          # arming supersedes, and folds the lockdown in
        st = self.eng().status()
        self.assertTrue(st["armed"])
        self.assertEqual(st["stage"], "armed")
        self.assertTrue(st["recoverable"])
        self.assertTrue(st["details"])
        self.assertFalse(self.D.LOCKDOWN_RECORD.exists())

    def test_doomsday_after_a_lockdown_remembers_the_state_before_both(self):
        m = self.machine()
        self.eng(m).lockdown()
        self.eng(m).doomsday(recovery_code="AFTER-LOCKDOWN-1")
        rec = json.loads(self.D.ARMED_PATH.read_text(encoding="utf-8"))
        self.assertIn("NetworkManager.service", rec["snapshot"]["services_active"])
        self.assertEqual(rec["snapshot"]["radios"], {"wlan": True, "bluetooth": False})


class TestDetection(Base):
    def test_real_detection_reads_sysfs(self):
        net = self.tmp / "sys2" / "class" / "net"
        dev = self.tmp / "sys2" / "devices" / "pci0000" / "card19"
        dev2 = self.tmp / "sys2" / "devices" / "pci0000" / "card20"
        drv = self.tmp / "sys2" / "bus" / "pci" / "drivers" / "rtw_8822ce"
        drv2 = self.tmp / "sys2" / "bus" / "pci" / "drivers" / "builtnic"
        mod = self.tmp / "sys2" / "module" / "rtw88_8822ce"
        for path in (dev, dev2, drv, drv2, mod, net / "wlan0", net / "eth1", net / "veth1", net / "lo"):
            path.mkdir(parents=True)
        try:
            os.symlink(mod, drv / "module", target_is_directory=True)   # a loadable driver
            os.symlink(drv, dev / "driver", target_is_directory=True)
            os.symlink(dev, net / "wlan0" / "device", target_is_directory=True)
            os.symlink(drv2, dev2 / "driver", target_is_directory=True)  # built in: no module
            os.symlink(dev2, net / "eth1" / "device", target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("this system cannot make symbolic links")
        self.D.SYS_CLASS_NET = net
        found = self.D.Doomsday(runner=self.machine()).detect_network()
        by_name = {i["name"]: i for i in found["ifaces"]}
        self.assertEqual(sorted(by_name), ["eth1", "veth1", "wlan0"])
        # the module's name is what can be unloaded and blacklisted, not the driver's
        self.assertEqual(by_name["wlan0"]["driver"], "rtw88_8822ce")
        self.assertEqual(by_name["wlan0"]["device_id"], "card19")
        self.assertEqual(by_name["wlan0"]["bus"], "pci")
        self.assertEqual(os.path.realpath(by_name["wlan0"]["device_path"]), os.path.realpath(dev))
        self.assertEqual(by_name["veth1"]["device_path"], "")
        self.assertEqual(found["drivers"], {"rtw88_8822ce"})
        self.assertEqual(found["builtin"], {"builtnic"})

    def test_a_built_in_driver_is_reported_not_claimed_removed(self):
        probe = dict(self.probe)
        probe["builtin"] = {"builtnic"}
        m = self.machine()
        out = self.eng(m, probe=probe).doomsday()
        self.assertEqual(out["builtin_drivers"], ["builtnic"])
        self.assertFalse(m.ran("modprobe", "-r", "builtnic"))
        self.assertEqual(self.eng().status()["builtin_drivers"], ["builtnic"])
        self.assertEqual(self.D.Doomsday(runner=self.machine(), probe=self.probe).status()["builtin_drivers"],
                         ["builtnic"])

    def test_target_os_and_container(self):
        self.assertFalse(self.D.looks_like_target_os())
        self.D.OS_RELEASE.parent.mkdir(parents=True, exist_ok=True)
        for text, want in (('ID=kali\nID_LIKE=debian\n', True), ('ID="spectranox"\n', True),
                           ('ID=ubuntu\nID_LIKE=debian\n', False), ('ID=debian\n', False)):
            self.D.OS_RELEASE.write_text(text, encoding="utf-8")
            self.assertEqual(self.D.looks_like_target_os(), want, text)
        self.D.OS_RELEASE.write_text("ID=debian\n", encoding="utf-8")
        (self.D.ETC_DIR).mkdir(parents=True, exist_ok=True)
        (self.D.ETC_DIR / "guard.json").write_text("{}", encoding="utf-8")
        self.assertTrue(self.D.looks_like_target_os())


# --------------------------------------------------------------------------- #
class TestCommand(Base):
    """The `protocol` command itself: what it prints and what it returns."""

    def setUp(self):
        super().setUp()
        import sys
        self.m = self.machine()
        self.D._default_runner = self.m
        self._old_engine = sys.modules.get("spectranox_doomsday")
        sys.modules["spectranox_doomsday"] = self.D
        spec = importlib.util.spec_from_file_location("protocol_cli_" + uuid.uuid4().hex[:8], CLI_FILE)
        self.cli = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.cli)
        self.cli._is_root = lambda: True
        self.D.looks_like_target_os = lambda: True
        self.D.in_container = lambda: False
        real = self.D.Doomsday
        probe = self.probe

        class Wired(real):
            def __init__(self, **kw):
                kw.setdefault("probe", probe)
                kw.setdefault("sleep", lambda _s: None)
                super().__init__(**kw)
        self.D.Doomsday = Wired

        def restore():
            if self._old_engine is None:
                sys.modules.pop("spectranox_doomsday", None)
            else:
                sys.modules["spectranox_doomsday"] = self._old_engine
        self.addCleanup(restore)

    def run_cli(self, *argv):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            try:
                rc = self.cli.main(list(argv))
            except SystemExit as exc:
                rc = exc.code
        return rc, buf.getvalue()

    def test_lockdown_says_active_only_when_it_is(self):
        rc, text = self.run_cli("lockdown", "-y")
        self.assertEqual(rc, 0, text)
        self.assertIn("Lockdown active", text)
        rc, text = self.run_cli("status")
        self.assertIn("LOCKDOWN active", text)
        rc, text = self.run_cli("lockdown", "stop")
        self.assertEqual(rc, 0, text)
        self.assertIn("Lockdown lifted", text)
        rc, text = self.run_cli("lockdown", "stop")
        self.assertEqual(rc, 0)
        self.assertIn("No lockdown is in force", text)

    def test_lockdown_without_a_firewall_says_incomplete_and_fails(self):
        self.m.missing = {"iptables", "ip6tables"}
        self.m.fail = lambda argv: 1 if argv[:2] == ["nft", "-f"] else None
        rc, text = self.run_cli("lockdown", "-y")
        self.assertEqual(rc, 1)
        self.assertIn("LOCKDOWN INCOMPLETE", text)
        self.assertNotIn("Lockdown active", text)
        self.assertIn("NOT blocked", text)

    def test_doomsday_shows_the_code_first_and_how_to_get_back_in(self):
        seen = {}
        buf = io.StringIO()

        def first_change(argv):
            if "text" not in seen and argv[:2] != ["systemctl", "is-active"]:
                seen["text"] = buf.getvalue()
        self.m.before.append(first_change)
        with contextlib.redirect_stdout(buf):
            rc = self.cli.main(["doomsday", "-y"])
        text = buf.getvalue()
        self.assertEqual(rc, 0, text)
        code = re.search(r"\b([A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4})\b", text).group(1)
        self.assertIn(code, seen["text"], "the code must be on screen before the first change")
        self.assertIn("PERMANENTLY", text)
        self.assertIn("Doomsday armed", text)
        self.assertIn("spectranox-noactivate", text)
        self.assertIn("sudo protocol doomsday stop", text)
        rc, text = self.run_cli("lockdown", "stop")
        self.assertEqual(rc, 1)
        self.assertIn("doomsday", text)
        self.assertTrue(self.m.table)
        rc, text = self.run_cli("doomsday", "stop", "--recovery-pass", "WRON-GWRO-NGWR-ONGW")
        self.assertEqual(rc, 1)
        self.assertIn("wrong", text)
        rc, text = self.run_cli("doomsday", "stop", "--recovery-pass", code.lower())
        self.assertEqual(rc, 0, text)
        self.assertIn("Doomsday disarmed", text)
        self.assertIn("Restart now", text)
        rc, text = self.run_cli("status")
        self.assertIn("normal", text)

    def test_doomsday_on_a_live_system_does_not_say_permanently(self):
        self.D.PROC_CMDLINE.write_text("boot=live components\n", encoding="utf-8")
        self.D.PROC_MOUNTS.write_text("overlay / overlay rw 0 0\n", encoding="utf-8")
        rc, text = self.run_cli("doomsday", "-y")
        self.assertEqual(rc, 0, text)
        self.assertNotIn("PERMANENTLY", text)
        self.assertIn("WITHOUT persistence", text)
        self.assertIn("only until this computer restarts", " ".join(text.split()))   # the screen wraps the sentence

    def test_a_short_own_code_is_refused_before_anything_happens(self):
        rc, text = self.run_cli("doomsday", "-y", "--recovery-pass", "abc")
        self.assertEqual(rc, 2)
        self.assertEqual(self.m.calls, [])
        self.assertFalse(self.D.ARMED_PATH.exists())

    def test_dry_run_runs_nothing_wherever_the_option_is_written(self):
        # Before the command, after it, and with -y: `--dry-run` written BEFORE the
        # command was once ignored, and the command ran for real.
        for argv in (("lockdown", "--dry-run"), ("--dry-run", "lockdown"),
                     ("--dry-run", "lockdown", "-y"), ("-y", "--dry-run", "lockdown"),
                     ("doomsday", "--dry-run"), ("--dry-run", "doomsday"),
                     ("--dry-run", "doomsday", "-y"), ("doomsday", "-y", "--dry-run"),
                     ("lockdown", "stop", "--dry-run"), ("--dry-run", "lockdown", "stop"),
                     ("--dry-run", "doomsday", "stop"), ("doomsday", "stop", "--dry-run")):
            rc, text = self.run_cli(*argv)
            self.assertEqual(self.m.calls, [], argv)
            self.assertIn("dry run", text, argv)
            self.assertEqual(rc, 0, argv)
            self.assertFalse(self.D.ARMED_PATH.exists(), argv)
            self.assertFalse(self.D.LOCKED_PATH.exists(), argv)
            self.assertFalse(self.D.LOCKDOWN_RECORD.exists(), argv)

    def test_options_before_the_command_count(self):
        args = self.cli.build_parser().parse_args(["--dry-run", "-y", "--force", "-v",
                                                   "--recovery-pass", "X", "doomsday", "stop"])
        self.assertEqual((args.dry_run, args.yes, args.force, args.verbose, args.recovery_pass),
                         (True, True, True, True, "X"))
        args = self.cli.build_parser().parse_args(["doomsday", "stop", "--dry-run", "-y", "--force",
                                                   "-v", "--recovery-pass", "Y"])
        self.assertEqual((args.dry_run, args.yes, args.force, args.verbose, args.recovery_pass),
                         (True, True, True, True, "Y"))
        args = self.cli.build_parser().parse_args(["lockdown"])
        self.assertEqual((args.dry_run, args.yes, args.force, args.verbose, args.recovery_pass),
                         (False, False, False, False, None))
        args = self.cli.build_parser().parse_args(["--recovery-pass", "A", "doomsday", "--recovery-pass", "B"])
        self.assertEqual(args.recovery_pass, "B", "the one written last wins")

    def test_refuses_a_container_and_a_foreign_system(self):
        self.D.in_container = lambda: True
        rc, text = self.run_cli("lockdown", "-y")
        self.assertEqual(rc, 3)
        self.assertIn("container", text)
        self.assertEqual(self.m.calls, [])
        self.D.in_container = lambda: False
        self.D.looks_like_target_os = lambda: False
        rc, text = self.run_cli("doomsday", "-y")
        self.assertEqual(rc, 3)
        self.assertEqual(self.m.calls, [])

    def test_status_without_details_says_so(self):
        self.run_cli("doomsday", "-y")
        self.D.ARMED_PATH.write_text("", encoding="utf-8")
        rc, text = self.run_cli("status")
        self.assertIn("DOOMSDAY ARMED", text)
        self.assertIn("sudo protocol status", text)
        self.assertNotIn("one-way", text)

    def test_needs_root(self):
        self.cli._is_root = lambda: False
        rc, text = self.run_cli("lockdown", "-y")
        self.assertEqual(rc, 2)
        self.assertEqual(self.m.calls, [])


# --------------------------------------------------------------------------- #
class TestInstaller(unittest.TestCase):
    """The unit files and the device rule, read from the installer itself."""

    @classmethod
    def setUpClass(cls):
        if not os.path.isfile(INSTALLER):
            raise unittest.SkipTest("the installer is not next to this source tree")
        cls.text = Path(INSTALLER).read_text(encoding="utf-8")

    def block(self, name: str) -> str:
        found = re.search(re.escape(name) + r"\" <<'EOF'\n(.*?)\nEOF\n", self.text, re.S)
        self.assertIsNotNone(found, name)
        return found.group(1)

    def test_enforce_unit(self):
        unit = self.block("spectranox-doomsday-enforce.service")
        self.assertIn("DefaultDependencies=no", unit)
        self.assertIn("ConditionPathExists=/etc/spectranox/doomsday.armed", unit)
        before = re.search(r"^Before=(.*)$", unit, re.M).group(1).split()
        for name in ("network-pre.target", "NetworkManager.service", "networking.service",
                     "systemd-networkd.service", "wpa_supplicant.service", "bluetooth.service"):
            self.assertIn(name, before)
        after = re.search(r"^After=(.*)$", unit, re.M).group(1).split()
        for name in ("local-fs.target", "nftables.service", "ufw.service", "firewalld.service"):
            self.assertIn(name, after)
        self.assertIn("ExecStart=/usr/local/bin/protocol enforce", unit)

    def test_netdown_unit_and_rule(self):
        unit = self.block("spectranox-doomsday-netdown@.service")
        self.assertIn("ExecStart=/usr/local/bin/protocol netdown %f", unit)
        self.assertIn("ConditionPathExists=|/etc/spectranox/doomsday.armed", unit)
        self.assertIn("ConditionPathExists=|/run/spectranox/doomsday.locked", unit)
        rule = self.block("90-spectranox-doomsday.rules")
        self.assertIn('ENV{SYSTEMD_WANTS}+="spectranox-doomsday-netdown@.service"', rule)
        self.assertNotIn("$name", rule, "systemd fills in the instance; a raw name need not be a unit name")
        self.assertIn('KERNEL!="lo"', rule)

    def test_lockdown_clear_unit(self):
        unit = self.block("spectranox-lockdown-clear.service")
        self.assertIn("ConditionPathExists=/var/lib/spectranox/doomsday/lockdown.json", unit)
        self.assertIn("After=NetworkManager.service", unit)
        self.assertIn("ExecStart=/usr/local/bin/protocol lockdown-clear", unit)
        self.assertIn("multi-user.target.wants/spectranox-lockdown-clear.service", self.text)

    def test_paths_in_the_units_are_the_engines_defaults(self):
        engine = Path(ENGINE_FILE).read_text(encoding="utf-8")
        for path in ('"/etc/spectranox"', '"/var/lib/spectranox/doomsday"', '"/run/spectranox"'):
            self.assertIn(path, engine)
        self.assertIn('ARMED_PATH = ETC_DIR / "doomsday.armed"', engine)
        self.assertIn('LOCKED_PATH = RUN_DIR / "doomsday.locked"', engine)
        self.assertIn('LOCKDOWN_RECORD = VAR_DIR / "lockdown.json"', engine)

    def test_the_command_and_the_rule_are_in_the_signed_file_list(self):
        if not os.path.isfile(SIGN_MANIFEST):
            self.skipTest("sign-manifest.sh is not next to this source tree")
        text = Path(SIGN_MANIFEST).read_text(encoding="utf-8")
        self.assertRegex(text, r"list usr/local/bin .*-name 'protocol'")
        self.assertRegex(text, r"list etc/udev/rules\.d .*spectranox")


if __name__ == "__main__":
    unittest.main(verbosity=2)
