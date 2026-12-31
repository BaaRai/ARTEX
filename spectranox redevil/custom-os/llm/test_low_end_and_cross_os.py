#!/usr/bin/env python3
"""Verification tests for Spectranox OS low-end hardware optimization and universal cross-OS compatibility."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

LLM_DIR = Path(__file__).resolve().parent
OS_DIR = LLM_DIR.parent
SCRIPTS = OS_DIR / "live-build" / "scripts"
HOME_UI = OS_DIR / "live-build" / "home-ui"


def read_lf(path: Path) -> str:
    return path.read_text(encoding="utf-8").replace("\r\n", "\n")


def have(cmd: str) -> bool:
    return shutil.which(cmd) is not None


@unittest.skipUnless(have("bash") and os.name == "posix", "needs bash on Linux")
class AdaptiveHardwareTuneTests(unittest.TestCase):
    """Tests spectranox-hw-tune across low-RAM, mid-RAM, high-RAM, VM, laptop, and Bluetooth profiles."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="sx-hw-tune-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.root = self.tmp / "root"
        (self.root / "etc/initramfs-tools/conf.d").mkdir(parents=True)
        (self.root / "usr/lib/systemd/system").mkdir(parents=True)
        (self.root / "usr/lib/systemd/system/earlyoom.service").write_text("[Unit]\n", encoding="utf-8")
        (self.root / "usr/lib/systemd/system/systemd-oomd.service").write_text("[Unit]\n", encoding="utf-8")
        (self.root / "usr/lib/systemd/system/irqbalance.service").write_text("[Unit]\n", encoding="utf-8")
        (self.root / "usr/lib/systemd/system/virtualbox-guest-utils.service").write_text("[Unit]\n", encoding="utf-8")
        (self.root / "usr/lib/systemd/system/networking.service").write_text("[Unit]\n", encoding="utf-8")
        (self.root / "etc/xdg/autostart").mkdir(parents=True)
        (self.root / "etc/xdg/autostart/kali-vboxclient.desktop").write_text("[Desktop Entry]\n", encoding="utf-8")
        (self.root / "usr/local/share/spectranox-shell").mkdir(parents=True)
        (self.root / "usr/local/share/spectranox-shell/shell.py").write_text("# shell\n", encoding="utf-8")
        shutil.copyfile(SCRIPTS / "hw-thresholds.env", self.tmp / "hw-thresholds.env")
        # Run apply-os-optimizations.sh into scratch root (skip chroot cache commands by overriding run_in_root)
        opt_src = read_lf(SCRIPTS / "apply-os-optimizations.sh")
        patched = opt_src.replace('chroot "$ROOT" bash -c "$1"', "true")
        script = self.tmp / "apply-os-optimizations.sh"
        script.write_text(patched, encoding="utf-8", newline="\n")
        res = subprocess.run(["bash", script.as_posix(), self.root.as_posix()], capture_output=True, text=True, timeout=60)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.tuner = self.root / "usr/local/libexec/spectranox-hw-tune"

    def run_tuner(self, ram_mb: int, virt: str = "oracle", bt: bool = False, battery: bool = False,
                  software_display: bool = True, shell_present: bool = True, cmdline: str = "quiet splash"):
        case = Path(tempfile.mkdtemp(prefix="case-", dir=self.tmp))
        state = case / "state"
        state.mkdir()
        if software_display:
            (state / "software-display").write_text("", encoding="utf-8")
        rtsd = case / "systemd"
        mem = case / "meminfo"
        mem.write_text(f"MemTotal:       {ram_mb * 1024} kB\n", encoding="utf-8")
        cmd = case / "cmdline"
        cmd.write_text(cmdline + "\n", encoding="utf-8")
        bt_dir = case / "bt"
        bt_dir.mkdir()
        if bt:
            (bt_dir / "hci0").mkdir()
        ps_dir = case / "ps"
        ps_dir.mkdir()
        if battery:
            (ps_dir / "BAT0").mkdir()
            (ps_dir / "BAT0/type").write_text("Battery\n", encoding="utf-8")
        shell_file = (self.root / "usr/local/share/spectranox-shell/shell.py") if shell_present else (case / "no-shell.py")
        env = dict(
            os.environ,
            SPECTRANOX_STATE_DIR=state.as_posix(),
            SPECTRANOX_MEMINFO=mem.as_posix(),
            SPECTRANOX_CMDLINE=cmd.as_posix(),
            SPECTRANOX_THRESHOLDS_FILE=(self.root / "etc/spectranox/hw-thresholds.env").as_posix(),
            SPECTRANOX_SYS_BT=bt_dir.as_posix(),
            SPECTRANOX_SYS_PS=ps_dir.as_posix(),
            SPECTRANOX_SYS_AUTOSTART=(self.root / "etc/xdg/autostart").as_posix(),
            SPECTRANOX_SYS_XDG=(self.root / "etc/xdg").as_posix(),
            SPECTRANOX_SHELL_FILE=shell_file.as_posix(),
            SPECTRANOX_RUNTIME_SYSTEMD=rtsd.as_posix(),
            SPECTRANOX_VIRT_OVERRIDE=virt,
            SPECTRANOX_APPLY_SYSCTL="0",
        )
        res = subprocess.run(["sh", self.tuner.as_posix()], env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual(res.returncode, 0, res.stderr)
        return state, rtsd

    def test_low_ram_vm_disables_compositing_single_ollama_source_and_hides_unused_tray_applets(self):
        state, rtsd = self.run_tuner(ram_mb=2048, virt="oracle", bt=False, battery=False, software_display=True)
        self.assertTrue((state / "low-ram").is_file())
        self.assertTrue((state / "no-compositor").is_file())
        profile = (state / "hw-profile.env").read_text(encoding="utf-8")
        self.assertIn("SPECTRANOX_HW_TIER=low\n", profile)
        self.assertIn("SPECTRANOX_USE_COMPOSITING=false\n", profile)
        xfwm = (state / "xdg/xfce4/xfconf/xfce-perchannel-xml/xfwm4.xml").read_text(encoding="utf-8")
        self.assertIn('name="use_compositing" type="bool" value="false"', xfwm)
        # Defect #2: spectranox-hw-tune no longer writes an inert duplicate runtime ollama drop-in
        self.assertFalse((rtsd / "ollama.service.d/30-spectranox-hw.conf").exists())
        hidden = {p.name for p in (state / "xdg/autostart").glob("*.desktop")}
        for expected in ("nm-applet.desktop", "print-applet.desktop", "xfce4-screensaver.desktop",
                         "blueman.desktop", "xfce4-power-manager.desktop", "xiccd.desktop", "vmware-user.desktop"):
            self.assertIn(expected, hidden)
        self.assertNotIn("spectranox-vbox-display.desktop", hidden)
        self.assertNotIn("kali-vboxclient.desktop", hidden)

    def test_bare_metal_laptop_with_gpu_keeps_compositing_on_bluetooth_power_color_and_restores_nm_applet_without_shell(self):
        state, rtsd = self.run_tuner(ram_mb=16384, virt="none", bt=True, battery=True, software_display=False)
        self.assertFalse((state / "low-ram").exists())
        self.assertFalse((state / "no-compositor").exists())
        self.assertFalse((state / "xdg/xfce4/xfconf/xfce-perchannel-xml/xfwm4.xml").exists())
        profile = (state / "hw-profile.env").read_text(encoding="utf-8")
        self.assertIn("SPECTRANOX_USE_COMPOSITING=true\n", profile)
        self.assertFalse((rtsd / "ollama.service.d/30-spectranox-hw.conf").exists())
        hidden = {p.name for p in (state / "xdg/autostart").glob("*.desktop")}
        for kept in ("blueman.desktop", "xfce4-power-manager.desktop", "xiccd.desktop"):
            self.assertNotIn(kept, hidden)
        for vm_only in ("spectranox-vbox-display.desktop", "kali-vboxclient.desktop", "vmware-user.desktop"):
            self.assertIn(vm_only, hidden)
        # If spectranox-shell is absent, nm-applet is restored automatically
        state_noshell, _ = self.run_tuner(ram_mb=2048, virt="none", bt=False, battery=True,
                                          software_display=False, shell_present=False)
        hidden_noshell = {p.name for p in (state_noshell / "xdg/autostart").glob("*.desktop")}
        self.assertNotIn("nm-applet.desktop", hidden_noshell)

    def test_thresholds_come_from_single_sourced_constant_with_no_duplicates(self):
        thresh = read_lf(SCRIPTS / "hw-thresholds.env")
        self.assertIn("SPECTRANOX_LOW_RAM_MAX_MB=2560", thresh)
        self.assertIn("SPECTRANOX_MID_RAM_MAX_MB=4608", thresh)
        opt = read_lf(SCRIPTS / "apply-os-optimizations.sh")
        self.assertNotIn("2560", opt)
        self.assertNotIn("4608", opt)
        self.assertNotIn("LZ4 zram", opt)

    def test_vm_with_emulated_battery_still_hides_power_manager(self):
        state, _ = self.run_tuner(ram_mb=2048, virt="oracle", bt=False, battery=True)
        hidden = {p.name for p in (state / "xdg/autostart").glob("*.desktop")}
        self.assertIn("xfce4-power-manager.desktop", hidden)

    def test_pid1_hw_generator_enforces_ollama_cap_on_low_ram_only(self):
        gen = self.root / "etc/systemd/system-generators/spectranox-hw-generator"
        self.assertTrue(gen.is_file())
        # Low RAM (2048 MiB) -> writes generator drop-in
        low_out = self.tmp / "gen-low"
        low_out.mkdir()
        low_mem = self.tmp / "mem-low"
        low_mem.write_text("MemTotal:       2097152 kB\n", encoding="utf-8")
        r = subprocess.run(
            ["sh", gen.as_posix(), low_out.as_posix()],
            env=dict(os.environ, SPECTRANOX_MEMINFO=low_mem.as_posix(),
                     SPECTRANOX_THRESHOLDS_FILE=(self.root / "etc/spectranox/hw-thresholds.env").as_posix()),
            capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        dropin = (low_out / "ollama.service.d/30-spectranox-hw.conf").read_text(encoding="utf-8")
        self.assertIn("MemoryHigh=55%", dropin)
        self.assertIn("MemoryMax=70%", dropin)
        self.assertIn("OLLAMA_MAX_LOADED_MODELS=1", dropin)

        # Standard/High RAM (8192 MiB) -> writes nothing
        hi_out = self.tmp / "gen-hi"
        hi_out.mkdir()
        hi_mem = self.tmp / "mem-hi"
        hi_mem.write_text("MemTotal:       8388608 kB\n", encoding="utf-8")
        r2 = subprocess.run(
            ["sh", gen.as_posix(), hi_out.as_posix()],
            env=dict(os.environ, SPECTRANOX_MEMINFO=hi_mem.as_posix(),
                     SPECTRANOX_THRESHOLDS_FILE=(self.root / "etc/spectranox/hw-thresholds.env").as_posix()),
            capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(r2.returncode, 0, r2.stderr)
        self.assertFalse((hi_out / "ollama.service.d/30-spectranox-hw.conf").exists())

    # ---- light mode by itself on a computer with about 1 GB (2026-12-30) ----

    def run_generator(self, ram_mb: int, cmdline: str = "quiet splash"):
        gen = self.root / "etc/systemd/system-generators/spectranox-hw-generator"
        case = Path(tempfile.mkdtemp(prefix="gen-", dir=self.tmp))
        dirs = [case / n for n in ("normal", "early", "late")]
        for d in dirs:
            d.mkdir()
        (case / "meminfo").write_text(f"MemTotal:       {ram_mb * 1024} kB\n", encoding="utf-8")
        (case / "cmdline").write_text(cmdline + "\n", encoding="utf-8")
        r = subprocess.run(
            ["sh", gen.as_posix()] + [d.as_posix() for d in dirs],
            env=dict(os.environ, SPECTRANOX_MEMINFO=(case / "meminfo").as_posix(),
                     SPECTRANOX_CMDLINE=(case / "cmdline").as_posix(),
                     SPECTRANOX_THRESHOLDS_FILE=(self.root / "etc/spectranox/hw-thresholds.env").as_posix()),
            capture_output=True, text=True, timeout=15)
        self.assertEqual(r.returncode, 0, r.stderr)
        return dirs

    def light_units(self):
        import re
        thresh = read_lf(SCRIPTS / "hw-thresholds.env")
        m = re.search(r'^SPECTRANOX_LIGHT_MASK_UNITS="([^"]+)"$', thresh, re.M)
        self.assertTrue(m, "hw-thresholds.env names no services for light mode")
        return m.group(1).split()

    def test_one_gigabyte_gets_light_mode_by_itself_from_any_menu_entry(self):
        units = self.light_units()
        normal, early, late = self.run_generator(963)
        held = sorted(p.name for p in early.iterdir())
        self.assertEqual(held, sorted(units))
        for p in early.iterdir():
            self.assertEqual(os.readlink(p), "/dev/null")
        self.assertEqual(list(late.iterdir()), [])
        state, _ = self.run_tuner(ram_mb=963)
        self.assertTrue((state / "light-mode").is_file())
        self.assertTrue((state / "no-compositor").is_file())
        env = (state / "hw-profile.env").read_text(encoding="utf-8")
        self.assertIn("SPECTRANOX_LIGHT_BOOT=1", env)
        self.assertIn("SPECTRANOX_AI_DEFAULT_ROUTE=cloud", env)

    def test_light_mode_by_itself_stops_above_its_limit_and_can_be_switched_off(self):
        for ram in (1465, 1969, 7943):
            _n, early, _l = self.run_generator(ram)
            self.assertEqual(list(early.iterdir()), [], ram)
            state, _ = self.run_tuner(ram_mb=ram)
            self.assertFalse((state / "light-mode").exists(), ram)
        _n, early, _l = self.run_generator(963, "quiet splash spectranox-full")
        self.assertEqual(list(early.iterdir()), [])
        state, _ = self.run_tuner(ram_mb=963, cmdline="quiet splash spectranox-full")
        self.assertFalse((state / "light-mode").exists())
        self.assertTrue((state / "low-ram").is_file())      # still the low tier, only not light

    def test_light_mode_services_are_one_list(self):
        import re
        iso = read_lf(SCRIPTS / "debrand_iso.py")
        block = re.search(r"LIGHT_MASK_UNITS = \((.*?)\n\)", iso, re.S)
        self.assertTrue(block)
        self.assertEqual(re.findall(r'"([^"]+)"', block.group(1)), self.light_units())
        thresh = read_lf(SCRIPTS / "hw-thresholds.env")
        self.assertIn("SPECTRANOX_LIGHT_RAM_MAX_MB=1280", thresh)

    # ---- the screen never stays black after login (2026-12-30) ----

    def run_guard(self, screen: str, accept):
        """One look of spectranox-display-guard at a stand-in display. `screen` is what
        xrandr --current prints while the screen is off; `accept` names the sizes the
        display takes. Returns the xrandr calls it made."""
        guard = self.root / "usr/local/libexec/spectranox-display-guard"
        case = Path(tempfile.mkdtemp(prefix="guard-", dir=self.tmp))
        bindir = case / "bin"
        bindir.mkdir()
        (case / "off.txt").write_text(screen, encoding="utf-8")
        fake = bindir / "xrandr"
        fake.write_text(f"""#!/bin/sh
D={case.as_posix()}
echo "$*" >> $D/calls
case "$*" in
  --current)
    if [ -f $D/on ]; then sed "s/ connected primary (/ connected primary $(cat $D/on)+0+0 (/" $D/off.txt; else cat $D/off.txt; fi ;;
  *--auto) exit 1 ;;
  *--mode*) m="$4"; for ok in {" ".join(accept)}; do if [ "$m" = "$ok" ]; then echo "${{m%%_*}}" > $D/on; exit 0; fi; done; exit 1 ;;
esac
""", encoding="utf-8", newline="\n")
        fake.chmod(0o755)
        for name in ("notify-send", "sleep"):
            (bindir / name).write_text("#!/bin/sh\nexit 0\n", encoding="utf-8", newline="\n")
            (bindir / name).chmod(0o755)
        r = subprocess.run(["sh", guard.as_posix()],
                           env=dict(os.environ, PATH=bindir.as_posix() + ":" + os.environ["PATH"], DISPLAY=":99",
                                    XDG_RUNTIME_DIR=case.as_posix(), SPECTRANOX_DISPLAY_GUARD_ONCE="1"),
                           capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        return (case / "calls").read_text(encoding="utf-8").splitlines(), case

    SCREEN_OFF = (
        "Screen 0: minimum 320 x 200, current 1920 x 1080, maximum 16384 x 16384\n"
        "VGA-1 connected primary (normal left inverted right x axis y axis)\n"
        "   1280x800      59.81    59.91  \n"
        "   1024x768      60.00  \n"
        "   800x600       60.32    56.25  \n"
        "   1920x1080_vbox  59.93  \n")

    def test_display_guard_switches_a_dark_screen_on_at_the_largest_size_it_takes(self):
        self.assertTrue((self.root / "etc/xdg/autostart/spectranox-display-guard.desktop").is_file())
        calls, case = self.run_guard(self.SCREEN_OFF, ["1280x800", "1024x768"])
        tries = [c for c in calls if c != "--current"]
        # first what the display prefers; then never the size that was refused, largest first
        self.assertEqual(tries, ["--output VGA-1 --auto", "--output VGA-1 --mode 1280x800"])
        self.assertIn("switched on at 1280x800", (case / "spectranox-display-guard.log").read_text(encoding="utf-8"))
        calls, _ = self.run_guard(self.SCREEN_OFF, ["800x600"])
        self.assertEqual([c for c in calls if "--mode" in c][-1], "--output VGA-1 --mode 800x600")

    def test_display_guard_leaves_a_working_screen_alone(self):
        on = self.SCREEN_OFF.replace("connected primary (", "connected primary 1280x800+0+0 (")
        calls, _ = self.run_guard(on, ["1280x800"])
        self.assertEqual(set(calls), {"--current"})
        none = "Screen 0: minimum 320 x 200, current 1024 x 768, maximum 16384 x 16384\nVGA-1 disconnected (normal left inverted right x axis y axis)\n"
        calls, _ = self.run_guard(none, [])
        self.assertEqual(set(calls), {"--current"})

    # ---- no tool fills the disk behind the user's back (2026-12-30) ----

    def run_postal(self, args, **env):
        guard = self.root / "usr/local/sbin/libpostal_data"
        self.assertTrue(guard.is_file())
        case = Path(tempfile.mkdtemp(prefix="postal-", dir=self.tmp))
        real = case / "real"
        real.write_text(f"#!/bin/sh\necho \"$*\" > {case.as_posix()}/ran\n", encoding="utf-8", newline="\n")
        real.chmod(0o755)
        r = subprocess.run(["sh", guard.as_posix()] + args, capture_output=True, text=True, timeout=20, stdin=subprocess.DEVNULL,
                           env=dict(os.environ, SPECTRANOX_LIBPOSTAL_REAL=real.as_posix(), **env))
        self.assertEqual(r.returncode, 0, r.stderr)
        ran = (case / "ran").read_text(encoding="utf-8").strip() if (case / "ran").exists() else None
        return ran, r.stderr

    def test_the_two_gigabyte_download_never_starts_unasked_or_without_room(self):
        dl = ["download", "all", "/var/lib/libpostal"]
        ran, said = self.run_postal(dl, SPECTRANOX_LIBPOSTAL_IN_MEMORY="yes", SPECTRANOX_LIBPOSTAL_FREE_MB="900000")
        self.assertIsNone(ran)                                     # a live system: never
        self.assertIn("keeps its", said)
        ran, said = self.run_postal(dl, SPECTRANOX_LIBPOSTAL_IN_MEMORY="no", SPECTRANOX_LIBPOSTAL_FREE_MB="482")
        self.assertIsNone(ran)                                     # no room: never
        self.assertIn("482 MB", said)
        ran, said = self.run_postal(dl, SPECTRANOX_LIBPOSTAL_IN_MEMORY="no", SPECTRANOX_LIBPOSTAL_FREE_MB="90000")
        self.assertIsNone(ran)                                     # room, but nobody at a terminal to ask
        self.assertIn("sudo libpostal_data download all /var/lib/libpostal", said)
        ran, _ = self.run_postal(dl, SPECTRANOX_LIBPOSTAL_IN_MEMORY="no", SPECTRANOX_LIBPOSTAL_FREE_MB="90000",
                                 SPECTRANOX_LIBPOSTAL_ANSWER="yes")
        self.assertEqual(ran, "download all /var/lib/libpostal")   # room and a yes: the packaged program runs
        ran, _ = self.run_postal(["upload", "x"], SPECTRANOX_LIBPOSTAL_IN_MEMORY="yes")
        self.assertEqual(ran, "upload x")                          # anything but a download is passed on
        for said_text in (said,):
            self.assertNotRegex(said_text, r"(?i)kali|traceback|/usr/bin")

    def test_virtualbox_resize_helper_is_started_only_for_the_display_it_is_made_for(self):
        entry = (self.root / "etc/xdg/autostart/spectranox-vbox-display.desktop").read_text(encoding="utf-8")
        self.assertIn("/sys/bus/pci/drivers/vmwgfx/", entry)
        self.assertNotIn("VBoxClient --display", entry)

    def test_ifupdown_skip_helper_skips_loopback_only_and_runs_for_real_interfaces(self):
        helper = self.root / "usr/local/libexec/spectranox-has-ifupdown-ifaces"
        self.assertTrue(helper.is_file())
        net_drop = (self.root / "etc/systemd/system/networking.service.d/10-spectranox-skip-empty.conf").read_text(encoding="utf-8")
        self.assertIn("ExecCondition=/usr/local/libexec/spectranox-has-ifupdown-ifaces", net_drop)

        d = self.tmp / "ifaces"
        ifd = d / "interfaces.d"
        ifd.mkdir(parents=True)
        iff = d / "interfaces"
        iff.write_text("# default\nsource /etc/network/interfaces.d/*\nauto lo\niface lo inet loopback\n", encoding="utf-8")
        env = dict(os.environ, SPECTRANOX_IFACES_FILE=iff.as_posix(), SPECTRANOX_IFACES_DIR=ifd.as_posix())
        self.assertEqual(subprocess.run(["sh", helper.as_posix()], env=env).returncode, 1)

        # Adding a non-lo interface on an auto line triggers rc=0
        iff.write_text("auto lo eth0\niface lo inet loopback\n", encoding="utf-8")
        self.assertEqual(subprocess.run(["sh", helper.as_posix()], env=env).returncode, 0)

        # Loopback-only main file + static config in interfaces.d/ triggers rc=0
        iff.write_text("source /etc/network/interfaces.d/*\nauto lo\niface lo inet loopback\n", encoding="utf-8")
        (ifd / "eth0").write_text("iface eth0 inet dhcp\n", encoding="utf-8")
        self.assertEqual(subprocess.run(["sh", helper.as_posix()], env=env).returncode, 0)

    def test_optimization_files_zram_earlyoom_chromium_zstd_and_vm_dropins(self):
        zram = (self.root / "etc/systemd/zram-generator.conf").read_text(encoding="utf-8")
        self.assertIn("zram-size = min(ram, 8192)", zram)
        self.assertIn("compression-algorithm = zstd", zram)

        earlyoom = (self.root / "etc/default/earlyoom").read_text(encoding="utf-8")
        self.assertIn('EARLYOOM_ARGS="-r 3600 -m 5 -s 10 ', earlyoom)
        self.assertIn("-N /usr/local/libexec/spectranox-oom-notice", earlyoom)
        for protected in ("spectranox-shel", "NetworkManager", "vmtoolsd", "qemu-ga", "hv_kvp_daemon"):
            self.assertIn(protected, earlyoom)

        oomd = (self.root / "etc/systemd/oomd.conf.d/99-spectranox.conf").read_text(encoding="utf-8")
        self.assertIn("DefaultMemoryPressureLimit=75%", oomd)
        hslice = (self.root / "etc/systemd/user/spectranox-heavy.slice").read_text(encoding="utf-8")
        self.assertIn("MemoryHigh=70%", hslice)
        self.assertIn("MemoryMax=82%", hslice)
        self.assertIn("ManagedOOMMemoryPressure=kill", hslice)
        for htool in ("ghidra", "burpsuite", "zaproxy", "msfconsole"):
            self.assertTrue((self.root / f"usr/local/bin/{htool}").is_symlink())

    def test_oom_notice_and_heavy_tool_low_ram_governance(self):
        notice_bin = self.root / "usr/local/libexec/spectranox-oom-notice"
        heavy_bin = self.root / "usr/local/libexec/spectranox-heavy-tool"
        self.assertTrue(notice_bin.is_file())
        self.assertTrue(heavy_bin.is_file())

        # 1. Plain-language OOM notice emission + 5-second deduplication + zero internals
        nfile = self.tmp / "local-notices.json"
        env = dict(os.environ, SPECTRANOX_LOCAL_NOTICES=nfile.as_posix(),
                   EARLYOOM_NAME="python3", EARLYOOM_PID="9999")
        r1 = subprocess.run([sys.executable, notice_bin.as_posix()], env=env, capture_output=True, text=True, timeout=10)
        self.assertEqual(r1.returncode, 0, r1.stderr)
        import json as _json
        data = _json.loads(nfile.read_text(encoding="utf-8"))
        self.assertEqual(len(data["notices"]), 1)
        n0 = data["notices"][0]
        self.assertNotIn("9999", n0["body"])
        self.assertNotIn("/", n0["body"])
        self.assertEqual(n0["severity"], "warning")
        # Immediate second call deduplicates within 5s
        subprocess.run([sys.executable, notice_bin.as_posix()], env=env, check=True, timeout=10)
        self.assertEqual(len(_json.loads(nfile.read_text(encoding="utf-8"))["notices"]), 1)

        # 2. Heavy tool low-RAM cancel vs confirm + --version fast pass-through
        fake_tool = self.tmp / "fake-ghidra"
        fake_tool.write_text("#!/bin/sh\necho RAN:$*\n", encoding="utf-8")
        fake_tool.chmod(0o755)
        mem = self.tmp / "mem2g"
        mem.write_text("MemTotal:       2048000 kB\n", encoding="utf-8")
        prof = self.tmp / "prof-low"
        prof.write_text("SPECTRANOX_HW_TIER=low\n", encoding="utf-8")
        henv = dict(
            os.environ,
            DISPLAY=":0",
            SPECTRANOX_MEMINFO=mem.as_posix(),
            SPECTRANOX_HW_PROFILE=prof.as_posix(),
            SPECTRANOX_HEAVY_REAL_BIN=fake_tool.as_posix(),
            SPECTRANOX_HEAVY_NO_SLICE="1",
            SPECTRANOX_HEAVY_CONFIRM="no",
        )
        # Declined on low-RAM GUI prompt -> exits 0 without running binary
        r_no = subprocess.run([sys.executable, heavy_bin.as_posix(), "ghidra"], env=henv, capture_output=True, text=True, timeout=10)
        self.assertEqual(r_no.returncode, 0)
        self.assertEqual(r_no.stdout.strip(), "")
        # --version bypasses prompt even when confirm=no
        r_ver = subprocess.run([sys.executable, heavy_bin.as_posix(), "ghidra", "--version"], env=henv, capture_output=True, text=True, timeout=10)
        self.assertEqual(r_ver.returncode, 0)
        self.assertIn("RAN:--version", r_ver.stdout)
        # Confirmed -> launches binary
        henv["SPECTRANOX_HEAVY_CONFIRM"] = "yes"
        r_yes = subprocess.run([sys.executable, heavy_bin.as_posix(), "ghidra"], env=henv, capture_output=True, text=True, timeout=10)
        self.assertEqual(r_yes.returncode, 0)
        self.assertIn("RAN:", r_yes.stdout)

        chrom = (self.root / "etc/chromium.d/99-spectranox-compat").read_text(encoding="utf-8")
        self.assertIn("/run/spectranox/software-display", chrom)
        self.assertIn("--disable-gpu-rasterization", chrom)
        self.assertIn("--renderer-process-limit=4", chrom)

        vb_drop = (self.root / "etc/systemd/system/virtualbox-guest-utils.service.d/10-spectranox-virt.conf").read_text(encoding="utf-8")
        self.assertIn("ConditionVirtualization=oracle", vb_drop)
        irq_drop = (self.root / "etc/systemd/system/irqbalance.service.d/10-spectranox-cpus.conf").read_text(encoding="utf-8")
        self.assertIn("ConditionCPUs=>1", irq_drop)

        zstd_initrd = (self.root / "etc/initramfs-tools/conf.d/spectranox-zstd").read_text(encoding="utf-8")
        self.assertIn("COMPRESS=zstd", zstd_initrd)
        self.assertIn("COMPRESSLEVEL=19", zstd_initrd)

        sess = (self.root / "etc/X11/Xsession.d/85spectranox-session-tune").read_text(encoding="utf-8")
        prof = (self.root / "etc/profile.d/99-spectranox-compat.sh").read_text(encoding="utf-8")
        self.assertIn("GHIDRA_MAXMEM", sess)
        self.assertIn("GHIDRA_MAXMEM", prof)
        self.assertTrue((self.root / "usr/local/libexec/spectranox-virt-resize").is_file())

    def test_rtlsdr_dialogs_file_patch_is_idempotent_and_self_healing(self):
        rtlsdr = self.root / "usr/lib/python3/dist-packages/rtlsdr_scanner"
        rtlsdr.mkdir(parents=True, exist_ok=True)
        df = rtlsdr / "dialogs_file.py"
        df.write_text(
            "x = 'Longitude ($^\\circ$)'\ny = rrrr'Latitude ($^\\circ$)'\n",
            encoding="utf-8",
        )
        opt_src = read_lf(SCRIPTS / "apply-os-optimizations.sh").replace('chroot "$ROOT" bash -c "$1"', "true")
        script = self.tmp / "apply-opt-idem.sh"
        script.write_text(opt_src, encoding="utf-8", newline="\n")
        for _ in range(3):
            res = subprocess.run(["bash", script.as_posix(), self.root.as_posix()], capture_output=True, text=True, timeout=60)
            self.assertEqual(res.returncode, 0, res.stderr)
        out = df.read_text(encoding="utf-8")
        self.assertIn("x = r'Longitude ($^\\circ$)'", out)
        self.assertIn("y = r'Latitude ($^\\circ$)'", out)
        self.assertNotIn("rr'", out)
        compile(out, "dialogs_file.py", "exec")


@unittest.skipUnless(have("bash") and os.name == "posix", "needs bash on Linux")
class DisplayAccelCrossOsTests(unittest.TestCase):
    """Tests spectranox-display-accel for virtio_gpu no-3D, Parallels, and /run/spectranox/display.env."""

    def test_virtio_no_virgl_and_display_env_lifecycle(self):
        tmp = Path(tempfile.mkdtemp(prefix="sx-disp-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        root = tmp / "root"
        root.mkdir()
        script = tmp / "install-plymouth-boot-sync.sh"
        script.write_text(read_lf(SCRIPTS / "install-plymouth-boot-sync.sh"), encoding="utf-8", newline="\n")
        res = subprocess.run(["bash", script.as_posix(), root.as_posix()], capture_output=True, text=True, timeout=30)
        self.assertEqual(res.returncode, 0, res.stderr)

        check = root / "usr/local/libexec/spectranox-display-accel"
        rule = tmp / "20-spectranox-software-display.conf"
        state = tmp / "state"
        fake_bin = tmp / "bin"
        fake_bin.mkdir()

        def run_check(driver: str, dmesg_out: str = ""):
            drm = tmp / "drm"
            shutil.rmtree(drm, ignore_errors=True)
            target = tmp / "drivers" / driver
            target.mkdir(parents=True, exist_ok=True)
            (drm / "card0/device").mkdir(parents=True)
            (drm / "card0/device/driver").symlink_to(target)
            dmesg = fake_bin / "dmesg"
            dmesg.write_text(f"#!/bin/sh\necho '{dmesg_out}'\n", encoding="utf-8")
            dmesg.chmod(0o755)
            lvp = tmp / "lvp_icd.json"
            lvp.write_text("{}\n", encoding="utf-8")
            env = dict(
                os.environ,
                SPECTRANOX_ACCEL_RULE=rule.as_posix(),
                SPECTRANOX_DRM_DIR=drm.as_posix(),
                SPECTRANOX_STATE_DIR=state.as_posix(),
                SPECTRANOX_DMESG=dmesg.as_posix(),
                SPECTRANOX_LVP_ICD=lvp.as_posix(),
            )
            r = subprocess.run(["sh", check.as_posix()], env=env, capture_output=True, text=True, timeout=15)
            self.assertEqual(r.returncode, 0, r.stderr)
            return rule.exists(), (state / "software-display").exists(), (state / "display.env").exists()

        # QEMU/UTM virtio_gpu with virgl disabled -> software mode + display.env written
        self.assertEqual(
            run_check("virtio_gpu", "[drm] virtio_gpu: features: -virgl,edid (virgl 3d acceleration not available)"),
            (True, True, True),
        )
        denv = (state / "display.env").read_text(encoding="utf-8")
        self.assertIn("WEBKIT_DISABLE_DMABUF_RENDERER=1", denv)
        self.assertIn("LIBGL_ALWAYS_SOFTWARE=1", denv)
        self.assertIn("ELECTRON_DISABLE_GPU=1", denv)
        self.assertIn("ZED_ALLOW_EMULATED_GPU=1", denv)
        self.assertIn("VK_DRIVER_FILES=", denv)

        # Switching to real Intel GPU removes rule, software-display flag, and display.env
        self.assertEqual(run_check("i915"), (False, False, False))

        # Parallels prlvid -> software mode
        self.assertEqual(run_check("prlvid"), (True, True, True))


class ShellVoiceAndLaunchersTests(unittest.TestCase):
    def test_spectranox_voice_runs_from_isolated_bin_with_lib_dir(self):
        """Regression test: /usr/local/bin/spectranox-voice must import spectranox_voice from /usr/local/lib/spectranox."""
        tmp = Path(tempfile.mkdtemp(prefix="sx-voice-bin-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        bin_copy = tmp / "spectranox-voice"
        bin_copy.write_text(read_lf(LLM_DIR / "spectranox-voice.py"), encoding="utf-8", newline="\n")
        env = dict(os.environ, SPECTRANOX_LIB_DIR=LLM_DIR.as_posix())
        env.pop("PYTHONPATH", None)
        res = subprocess.run([sys.executable, bin_copy.as_posix(), "--help"], env=env, capture_output=True, text=True, timeout=15)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("spectranox-voice", res.stdout)

    def test_shell_has_low_cpu_and_earlyoom_optimizations(self):
        src = read_lf(HOME_UI / "spectranox-shell.py")
        self.assertIn('_set_process_name("spectranox-shel")', src)
        self.assertIn("_svg_surf_cache", src)
        self.assertIn("_pix_surf_cache", src)
        self.assertIn('["pactl", "subscribe"]', src)
        self.assertIn("self._dock_timer = None", src)
        self.assertIn("min_scale = 0.6 if (geo.width >= 1024 and geo.height >= 648) else 0.45", src)
        self.assertIn("def connect_wifi_ap(self, nm, ssid, secured):", src)
        self.assertIn("Rescan Wi-Fi Networks", src)
        self.assertIn("def wallpaper_surface(self):", src)
        # Ensure SystemState initializes _dnd_xml, _bat_check_ticks, _has_battery BEFORE calling sample_fast()
        init_idx = src.index("class SystemState:")
        sample_call = src.index("self.sample_fast()", init_idx)
        for attr in ("self._audio_backend = None", "self._dnd_xml =", "self._dnd_mtime = None",
                     "self._bat_check_ticks = 0", "self._has_battery = None"):
            pos = src.index(attr, init_idx)
            self.assertLess(pos, sample_call, f"{attr} must be initialized before self.sample_fast()")

    def test_daemons_set_earlyoom_comm_and_owasp_has_no_bom(self):
        self.assertIn('_set_process_name("spectranox-noti")', read_lf(HOME_UI / "spectranox-notifier.py"))
        self.assertIn('_set_process_name("spectranox-cont")', read_lf(LLM_DIR / "spectranox-control.py"))
        owasp_bytes = (LLM_DIR / "spectranox_owasp.py").read_bytes()
        self.assertFalse(owasp_bytes.startswith(b"\xef\xbb\xbf"), "spectranox_owasp.py must not start with UTF-8 BOM")
        compile(owasp_bytes.decode("utf-8"), "spectranox_owasp.py", "exec")

    def test_cross_platform_host_launchers_exist_and_have_valid_syntax(self):
        if not (OS_DIR / "manage.ps1").is_file():
            self.skipTest("host repo root not mounted in builder container")
        ps1 = OS_DIR / "launch-spectranox.ps1"
        sh = OS_DIR / "launch-spectranox.sh"
        self.assertTrue(ps1.is_file())
        self.assertTrue(sh.is_file())
        ps1_txt = read_lf(ps1)
        self.assertIn("low-end", ps1_txt)
        self.assertIn("HypervisorPresent", ps1_txt)
        sh_txt = read_lf(sh)
        self.assertIn("low-end", sh_txt)
        self.assertIn("qemu-system-x86_64", sh_txt)
        if os.name == "posix" and have("bash"):
            res = subprocess.run(["bash", "-n", sh.as_posix()], capture_output=True, text=True, timeout=15)
            self.assertEqual(res.returncode, 0, res.stderr)

    def test_universal_ova_ovf10_patcher_makes_cross_os_compliant_appliance(self):
        import importlib.util
        import tarfile

        spec = importlib.util.spec_from_file_location("patch_ova_ovf10", SCRIPTS / "patch-ova-ovf10.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        sample_ovf = """<?xml version="1.0"?>
<Envelope ovf:version="1.0" xml:lang="en-US" xmlns="http://schemas.dmtf.org/ovf/envelope/1" xmlns:ovf="http://schemas.dmtf.org/ovf/envelope/1" xmlns:rasd="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_ResourceAllocationSettingData" xmlns:vssd="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_VirtualSystemSettingData" xmlns:vbox="http://www.virtualbox.org/ovf/machine">
  <References>
    <File ovf:id="file1" ovf:href="Spectranox Security OS 1.0 (export)-disk001.vmdk"/>
  </References>
  <VirtualSystem ovf:id="Spectranox Security OS 1.0">
    <VirtualHardwareSection>
      <Item><rasd:Caption>2 virtual CPUs</rasd:Caption><rasd:ResourceType>3</rasd:ResourceType><rasd:VirtualQuantity>2</rasd:VirtualQuantity></Item>
      <Item><rasd:Caption>4096 MB of memory</rasd:Caption><rasd:ResourceType>4</rasd:ResourceType><rasd:VirtualQuantity>4096</rasd:VirtualQuantity></Item>
      <Item><rasd:AutomaticAllocation>false</rasd:AutomaticAllocation><rasd:Caption>sound</rasd:Caption><rasd:ResourceType>35</rasd:ResourceType></Item>
    </VirtualHardwareSection>
    <vbox:Machine ovf:required="false" name="Spectranox Security OS 1.0">
      <Hardware>
        <Memory RAMSize="4096"/>
        <Firmware type="EFI"/>
        <AudioAdapter useDefault="true" driver="WAS" enabled="true"/>
        <Clipboard/>
        <CPU count="2"/>
      </Hardware>
    </vbox:Machine>
  </VirtualSystem>
</Envelope>
"""
        tmp = Path(tempfile.mkdtemp(prefix="sx-ova-test-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        in_ova = tmp / "in.ova"
        out_ova = tmp / "out.ova"
        ovf_src = tmp / "test.ovf"
        vmdk_src = tmp / "Spectranox Security OS 1.0 (export)-disk001.vmdk"
        ovf_src.write_text(sample_ovf, encoding="utf-8")
        vmdk_src.write_bytes(b"VMDK-DUMMY-DATA")
        with tarfile.open(in_ova, "w") as tf:
            tf.add(ovf_src, arcname=ovf_src.name)
            tf.add(vmdk_src, arcname=vmdk_src.name)

        mod.repack_universal_ova(in_ova, out_ova, ram_mb=2048, cpus=1, vram_mb=64, efi=True)
        with tarfile.open(out_ova, "r") as tf:
            names = tf.getnames()
            self.assertEqual(names, [
                "Spectranox-Security-OS-1.0.ovf",
                "Spectranox-Security-OS-1.0.mf",
                "Spectranox-Security-OS-1.0-disk001.vmdk",
            ])
            ovf_out = tf.extractfile("Spectranox-Security-OS-1.0.ovf").read().decode("utf-8")
            mf_out = tf.extractfile("Spectranox-Security-OS-1.0.mf").read().decode("utf-8")

        self.assertIn('ovf:version="1.0"', ovf_out)
        self.assertNotIn('driver="WAS"', ovf_out)
        self.assertIn('driver="Default"', ovf_out)
        self.assertIn('enabledOut="true"', ovf_out)
        self.assertIn('<rasd:AutomaticAllocation>true</rasd:AutomaticAllocation><rasd:Caption>sound</rasd:Caption>', ovf_out)
        self.assertIn('<Memory RAMSize="2048"/>', ovf_out)
        self.assertIn('<CPU count="1"', ovf_out)
        self.assertIn('<Display controller="VMSVGA" VRAMSize="64"/>', ovf_out)
        self.assertIn('<HID Pointing="USBTablet"/>', ovf_out)
        self.assertIn('<Clipboard mode="Bidirectional"/>', ovf_out)
        self.assertIn('vmw:key="firmware" vmw:value="efi"', ovf_out)
        self.assertIn("SHA256(Spectranox-Security-OS-1.0.ovf)=", mf_out)
        self.assertIn("SHA256(Spectranox-Security-OS-1.0-disk001.vmdk)=", mf_out)

    def test_light_boot_entry_and_initrd_builder_wiring(self):
        import importlib.util

        builder = SCRIPTS / "build-light-initrd.sh"
        self.assertTrue(builder.is_file())
        b_txt = read_lf(builder)
        self.assertIn("light-initrd-trim.sh", b_txt)        # one list, shared with installed systems
        b_txt += read_lf(SCRIPTS / "light-initrd-trim.sh")
        for kept in ("drivers/gpu/drm/i915", "drivers/gpu/drm/amd/amdgpu", "drivers/gpu/drm/radeon",
                     "cryptsetup", "dm-crypt", "spectranox\\.script", "SPECTRANOX_INITRD_LEVEL"):
            self.assertIn(kept, b_txt)
        for trimmed in ("drivers/gpu/drm/nouveau", "$FWDIR/nvidia", "$FWDIR/netronome", "depmod -a -b"):
            self.assertIn(trimmed, b_txt)
        if os.name == "posix" and have("bash"):
            res = subprocess.run(["bash", "-n", builder.as_posix()], capture_output=True, text=True, timeout=15)
            self.assertEqual(res.returncode, 0, res.stderr)

        spec = importlib.util.spec_from_file_location("debrand_iso_light", SCRIPTS / "debrand_iso.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        sample_grub = (
            'menuentry "Spectranox Security OS 1.0 Live (amd64)" --hotkey=l {\n'
            '\tlinux\t/live/vmlinuz boot=live components username=spectranox hostname=spectranox quiet splash\n'
            '\tinitrd\t/live/initrd.img\n'
            '}\n'
        )
        sample_isolinux = (
            "label live-amd64\n"
            "        menu label ^Spectranox Security OS 1.0 Live (amd64)\n"
            "        menu default\n"
            "        linux /live/vmlinuz\n"
            "        initrd /live/initrd.img\n"
            "        append boot=live components username=spectranox hostname=spectranox quiet splash\n\n"
            "label live-amd64-failsafe\n"
            "        menu label Spectranox Security OS 1.0 Live (amd64 fail-safe mode)\n"
            "        linux /live/vmlinuz\n"
            "        initrd /live/initrd.img\n"
            "        append boot=live components\n"
        )
        grub_light = mod.with_light_entry("boot/grub/grub.cfg", sample_grub)
        self.assertIn('menuentry "Spectranox (Light)"', grub_light)
        self.assertIn("spectranox-light", grub_light)
        self.assertIn("systemd.mask=ollama.service", grub_light)
        self.assertIn("/live/initrd-light.img", grub_light)
        self.assertEqual(mod.with_light_entry("boot/grub/grub.cfg", grub_light), grub_light)

        iso_light = mod.with_light_entry("isolinux/live.cfg", sample_isolinux)
        self.assertIn("menu label Spectranox (^Light)", iso_light)
        self.assertIn("initrd /live/initrd-light.img", iso_light)
        self.assertIn("spectranox-light", iso_light)
        self.assertEqual(mod.with_light_entry("isolinux/live.cfg", iso_light), iso_light)

        # Every live entry starts the light file (a 1 GB computer stops in the kernel on the full
        # one), and one added entry starts the full file with the first entry's own line.
        for rel, menu, title in (("boot/grub/grub.cfg", grub_light, 'menuentry "Spectranox (all drivers at start)"'),
                                 ("isolinux/live.cfg", iso_light, "label live-amd64-alldrivers")):
            out = mod.with_light_default(rel, menu)
            self.assertEqual(mod.with_light_default(rel, out), out, rel)
            self.assertEqual(out.count(title), 1, rel)
            starts = re.findall(r"(?m)^[ \t]*initrd[ \t]+(\S+)", out)
            self.assertEqual(starts.count("/live/initrd.img"), 1, rel)
            self.assertEqual(starts[0], "/live/initrd-light.img", rel)
            self.assertEqual(set(starts), {"/live/initrd.img", "/live/initrd-light.img"}, rel)
            full = out[out.index(title):]
            self.assertIn("/live/initrd.img", full[:full.index("initrd.img") + 12])
            self.assertNotIn("spectranox-light", full.split("\n")[1] + full.split("\n")[4])
        # a menu that already has the Light entry (an image patched again) gets the same
        again = mod.with_light_default("boot/grub/grub.cfg", mod.with_light_entry("boot/grub/grub.cfg", grub_light))
        self.assertEqual(again, mod.with_light_default("boot/grub/grub.cfg", grub_light))

    def test_on_demand_blackarch_pack_cli_and_os_actions(self):
        import importlib.util
        import json

        spec = importlib.util.spec_from_file_location("sx_os_actions_pack", LLM_DIR / "spectranox_os_actions.py")
        osa = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(osa)

        st = osa.manage_os_packages("stats", pack="blackarch")
        self.assertTrue(st.get("ok"), st)
        self.assertGreater(int(st.get("total_blackarch_tools") or 0), 2500)

        srch = osa.manage_os_packages("search", "nmap", pack="blackarch")
        self.assertTrue(srch.get("ok"), srch)
        self.assertGreater(len(srch.get("matches") or []), 0)
        first_name = srch["matches"][0]["name"]

        inf = osa.manage_os_packages("info", first_name, pack="blackarch")
        self.assertTrue(inf.get("ok"), inf)
        self.assertIn("method", inf.get("info") or {})

        cli = subprocess.run(
            [sys.executable, (LLM_DIR / "spectranox-cli.py").as_posix(), "pack", "stats", "--json"],
            capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(cli.returncode, 0, cli.stderr)
        doc = json.loads(cli.stdout)
        self.assertTrue(doc.get("ok"))
        self.assertEqual(doc.get("total_blackarch_tools"), st.get("total_blackarch_tools"))

    def test_ai_auto_route_three_routes_and_budget_cap(self):
        import importlib.util
        import json
        from unittest import mock

        tmp = Path(tempfile.mkdtemp(prefix="sx-ai-route-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        env_over = {
            "SPECTRANOX_GUARD_ETC": str(tmp / "getc"),
            "SPECTRANOX_GUARD_VAR": str(tmp / "gvar"),
            "SPECTRANOX_GUARD_RUN": str(tmp / "grun"),
            "SPECTRANOX_CONTROL_ETC": str(tmp / "etc"),
            "SPECTRANOX_CONTROL_LIB": str(tmp / "lib"),
            "SPECTRANOX_CONTROL_VAR": str(tmp / "var"),
            "SPECTRANOX_CONTROL_RUN": str(tmp / "run"),
            "SPECTRANOX_BUDGET_VAR": str(tmp / "budget"),
        }
        for p in env_over.values():
            Path(p).mkdir(parents=True, exist_ok=True)

        def load_mod(name, fname):
            sys.modules.pop(name, None)
            spec = importlib.util.spec_from_file_location(name, LLM_DIR / fname)
            m = importlib.util.module_from_spec(spec)
            sys.modules[name] = m
            spec.loader.exec_module(m)
            return m

        with mock.patch.dict(os.environ, env_over, clear=False):
            os.environ.pop("SPECTRANOX_AI_LEGACY", None)
            os.environ.pop("SPECTRANOX_LIGHT_MODE", None)
            load_mod("spectranox_guard", "spectranox_guard.py")
            hub = load_mod("spectranox_control", "spectranox_control.py")
            load_mod("spectranox_hardware", "spectranox_hardware.py")
            bud = load_mod("spectranox_budget", "spectranox_budget.py")
            S = load_mod("spectranox_ai_settings", "spectranox_ai_settings.py")

            ent = hub._static_entitlements()
            ent.update({"licensed": True, "status": "active", "edition": "security",
                        "edition_label": "Security Edition", "max_tier": "8b", "max_params_b": 8.0,
                        "features": dict(hub._EDITION_FEATURES)})
            cat = {
                "m2": {"tier": "2b", "title": "Spectranox 2B", "version": "1.0.0",
                       "ollama_name": "spectranox-security-ai:2b",
                       "cloud": {"available": True, "id": "spectranox-2b"}},
                "m8": {"tier": "8b", "title": "Spectranox 8B", "version": "1.0.0",
                       "ollama_name": "spectranox-security-ai:8b",
                       "cloud": {"available": True, "id": "spectranox-8b"}},
            }
            state = {
                "license": {"present": True, "status": "active", "edition": "security", "key_hash": "a" * 64},
                "entitlements": ent,
                "catalog": {"rev": 1, "models": cat},
                "links": {},
                "config": {},
            }
            hub.write_json(hub.STATE_PATH, state)

            hw_2gb_nogpu = {
                "accelerated_vram_mb": 0, "ram_mb": 1969, "ram_available_mb": 1400,
                "cpu": {"model": "Intel i5", "threads": 2, "avx2": True},
                "gpus": [], "vm": {"virtual": True, "kind": "virtualbox"},
                "storage": {"free_mb": 20000, "live": True, "persistent": False},
            }
            hw_8gb = {
                "accelerated_vram_mb": 0, "ram_mb": 7943, "ram_available_mb": 6900,
                "cpu": {"model": "Intel i7", "threads": 8, "avx2": True},
                "gpus": [], "vm": {"virtual": True, "kind": "virtualbox"},
                "storage": {"free_mb": 40000, "live": True, "persistent": False},
            }

            # Route 1: 2 GB no-GPU offline -> graceful plain message (no stack trace, no internal paths/URLs)
            r_off = S.auto_route(hw=hw_2gb_nogpu, state=state, installed_map={}, net=False)
            self.assertFalse(r_off["ok"])
            self.assertEqual(r_off["where"], "cloud")
            self.assertEqual(r_off["code"], "low_memory_offline")
            self.assertIn("internet connection", r_off["error"])
            self.assertIn("memory", r_off["reason"])
            self.assertNotIn("Traceback", r_off["error"] + r_off["fix"])
            self.assertNotIn("127.0.0.1", r_off["error"] + r_off["fix"])

            # Route 2: 2 GB no-GPU online (with saved OpenAI key) -> automatically routes to Cloud + plain reason
            S.set_secret("openai", "sk-proj-testkey1234567890")
            r_cloud = S.auto_route(hw=hw_2gb_nogpu, state=state, installed_map={}, net=True, with_secrets=True)
            self.assertTrue(r_cloud["ok"], r_cloud)
            self.assertEqual(r_cloud["where"], "cloud")
            self.assertEqual(r_cloud["provider"], "openai")
            self.assertTrue(r_cloud["auto_routed"])
            self.assertIn("cloud", r_cloud["reason"].lower())

            # Budget cap check: when paid cloud spend reaches limit, auto_route honours the cap gracefully
            bud.set_limit(5.0)
            bud.record(r_cloud["backend"], {"prompt_tokens": 2_000_000, "completion_tokens": 1_000_000}, model="gpt-4o")
            r_capped = S.auto_route(hw=hw_2gb_nogpu, state=state, installed_map={}, net=True, with_secrets=True)
            self.assertFalse(r_capped["ok"])
            self.assertEqual(r_capped["code"], "budget")
            self.assertIn("spending limit", r_capped["error"])
            bud.reset(100.0)

            # Route 3: 8 GB capable machine -> automatically routes to Local with plain reason from recommend()
            inst_8gb = {"m2": {"tier": "2b", "version": "1.0.0", "ollama_name": "spectranox-security-ai:2b"}}
            r_local = S.auto_route(hw=hw_8gb, state=state, installed_map=inst_8gb, net=True)
            self.assertTrue(r_local["ok"], r_local)
            self.assertEqual(r_local["where"], "local")
            self.assertEqual(r_local["tier"], "2b")
            self.assertIn("processor", r_local["reason"].lower())

    def test_single_sourced_build_params_with_zero_duplicated_mksquashfs_levels(self):
        params_path = OS_DIR / "live-build" / "scripts" / "build-params.sh"
        self.assertTrue(params_path.is_file(), "build-params.sh must exist")
        params_txt = params_path.read_text(encoding="utf-8")
        for sym in (
            "SPECTRANOX_SQUASHFS_COMP",
            "SPECTRANOX_SQUASHFS_LEVEL",
            "SPECTRANOX_SQUASHFS_BLOCK",
            "SPECTRANOX_INITRD_COMP",
            "SPECTRANOX_INITRD_LEVEL",
            "spectranox_mksquashfs()",
        ):
            self.assertIn(sym, params_txt)

        live_build = OS_DIR / "live-build"
        offenders = []
        for sh in sorted(live_build.rglob("*.sh")):
            if sh.resolve() == params_path.resolve():
                continue
            txt = sh.read_text(encoding="utf-8", errors="replace")
            for idx, line in enumerate(txt.splitlines(), 1):
                stripped = line.lstrip()
                if stripped.startswith("#"):
                    continue
                if "-Xcompression-level" in stripped or "-b 262144" in stripped:
                    offenders.append(f"{sh.relative_to(OS_DIR)}:{idx}: {stripped}")
        self.assertEqual(offenders, [], f"Duplicated mksquashfs level/block found outside build-params.sh: {offenders}")

    def test_guard_sign_manifest_covers_all_new_low_spec_files(self):
        sign_sh = OS_DIR / "live-build" / "scripts" / "sign-manifest.sh"
        txt = sign_sh.read_text(encoding="utf-8")
        for required_rule in (
            "hw-thresholds.env",
            "etc/systemd/system-generators",
            "etc/systemd/user",
            "etc/systemd/oomd.conf.d",
            "etc/sysctl.d",
            "etc/X11/Xsession.d",
            "etc/profile.d",
            "etc/chromium.d",
            "etc/firefox-esr",
            "etc/initramfs-tools/conf.d",
        ):
            self.assertIn(required_rule, txt)
        self.assertNotIn("'os-config.env'", txt, "os-config.env must remain excluded from integrity-manifest.json")

        if shutil.which("bash"):
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                created = [
                    "etc/spectranox/guard.json",
                    "etc/spectranox/hw-thresholds.env",
                    "etc/spectranox/os-config.env",
                    "etc/systemd/system-generators/spectranox-hw-generator",
                    "etc/systemd/user/spectranox-heavy.slice",
                    "etc/systemd/oomd.conf.d/99-spectranox.conf",
                    "etc/sysctl.d/99-spectranox-perf.conf",
                    "etc/X11/Xsession.d/40spectranox-compat",
                    "etc/profile.d/spectranox-compat.sh",
                    "etc/chromium.d/99-spectranox-compat",
                    "etc/firefox-esr/spectranox-perf.js",
                    "etc/initramfs-tools/conf.d/spectranox-zstd",
                    "usr/local/bin/spectranox-heavy-tool",
                    "usr/local/bin/spectranox-oom-notice",
                    "usr/local/bin/spectranox-oom-watch",
                    "usr/local/bin/spectranox-hw-tune",
                ]
                for rel in created:
                    fp = root / rel
                    fp.parent.mkdir(parents=True, exist_ok=True)
                    fp.write_text("x\n", encoding="utf-8")
                lf_sign = Path(td) / "sign-manifest-lf.sh"
                lf_sign.write_text(txt.replace("\r\n", "\n"), encoding="utf-8", newline="\n")
                out = subprocess.check_output(["bash", str(lf_sign), "--list", str(root)], text=True)
                covered = set(out.splitlines())
                for rel in created:
                    if rel.endswith("os-config.env"):
                        self.assertNotIn("/" + rel, covered)
                    else:
                        self.assertIn("/" + rel, covered)

    def test_both_build_paths_and_ci_low_ram_gate_present(self):
        build_iso = (OS_DIR / "live-build" / "scripts" / "build-iso.sh").read_text(encoding="utf-8")
        patch_pkg = (OS_DIR / "live-build" / "scripts" / "patch-iso-packages.sh").read_text(encoding="utf-8")
        hook_0600 = (OS_DIR / "live-build" / "overlay" / "hooks" / "live" / "0600-spectranox-optimize.hook.chroot").read_text(encoding="utf-8")
        hook_0405 = (OS_DIR / "live-build" / "overlay" / "hooks" / "live" / "0405-light-initrd.hook.binary").read_text(encoding="utf-8")

        for item in ("build-params.sh", "hw-thresholds.env", "apply-os-optimizations.sh"):
            self.assertIn(item, build_iso)
        self.assertIn("apply-os-optimizations.sh", hook_0600)
        self.assertIn("build-light-initrd.sh", hook_0405)
        for item in ("build-params.sh", "apply-os-optimizations.sh", "build-light-initrd.sh", "spectranox_mksquashfs"):
            self.assertIn(item, patch_pkg)

        gate_ps1 = OS_DIR / "live-build" / "scripts" / "ci-low-ram-gate.ps1"
        gate_sh = OS_DIR / "live-build" / "scripts" / "ci-low-ram-gate.sh"
        self.assertTrue(gate_ps1.is_file())
        self.assertTrue(gate_sh.is_file())
        for gate_txt in (gate_ps1.read_text(encoding="utf-8"), gate_sh.read_text(encoding="utf-8")):
            self.assertIn("1536", gate_txt)
            self.assertIn("2048", gate_txt)
            self.assertIn("1024", gate_txt)


if __name__ == "__main__":
    unittest.main(verbosity=2)
