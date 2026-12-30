#!/usr/bin/env python3
"""
Spectranox Security OS — Network Lockdown & Doomsday engine
===========================================================
Shared runtime library behind the ``protocol`` superuser command
(``/usr/local/bin/protocol``). It implements two operator actions on the LOCAL
machine only; it never touches any other device or any network beyond cutting
this machine off from all of them.

  * ``lockdown``  — a **reversible** kill of every network and every port, wired
                    and wireless alike. An nftables drop-all (loopback excepted)
                    goes in first, then NetworkManager is told to switch
                    networking off, the network services that are running are
                    stopped, the radios are blocked and every interface is
                    brought down. ``lockdown stop`` puts back exactly what was on
                    before: nothing that was off is switched on. Nothing is
                    deleted or made to outlive a restart; what the system itself
                    remembers across a restart (blocked radios, NetworkManager's
                    "networking off") is put back at the next start by
                    ``lockdown-clear``.

  * ``doomsday``  — a **permanent, boot-enforced** lockdown. The arming record
                    and the recovery code are written FIRST, so a run that is
                    interrupted is finished at the next start and can still be
                    recovered. Then everything lockdown does, and: the network
                    and local-AI services are held off (a drop-in that refuses to
                    start them while the machine is armed), every network device
                    is unbound, the driver modules are unloaded and blacklisted,
                    the driver files are deleted from /lib/modules (only after a
                    checked root-only backup, so the owner can recover) and the
                    Spectranox Guard license on this machine is neutralised. A
                    boot-time unit and a udev rule re-apply it on every start and
                    bring down any *newly installed* network device.
                    It is **owner-recoverable**: ``doomsday stop --recovery-pass
                    CODE`` restores the drivers from the backup and puts back
                    what was on before; it can be repeated if it is interrupted.

                    On a live system that runs without persistence nothing
                    written to the system survives a restart, so doomsday holds
                    there only until the machine restarts (``persistent`` in the
                    result says which case applies).

What this is, and is not. It is a switch for the owner of the machine: it cuts
the machine off fast, keeps it cut off, and reports honestly what it did. The
recovery code is an interlock against a mistaken or casual undo; it is not a
barrier against someone who has administrator rights on the machine or who
starts it from another disk. And the firewall filters IP traffic: a program that
writes raw frames to a link that somebody brought back up is not filtered, which
is why the links are taken down and the services that manage them are stopped.

Design constraints (so this runs inside the shipped Kali-based OS and is testable):
  * **Python standard library only.**
  * **No real work is ever done unless asked.** Every step goes through ``_run``
    / ``_ask`` / ``_write`` / ``_remove`` / ``_rmtree``; in dry-run mode they
    only record what *would* happen and not one command is executed. Tests pass
    an injectable ``runner`` and point every path at a temporary directory, so
    the suite never touches real networking, modules or services.
  * **Never raises.** Detection and every step degrade to a recorded failure and a
    plain sentence; a half-finished lockdown is still reported, never a crash.
  * **The result says what happened.** A step that the cut depends on (the
    firewall, a link that would not go down, a record that could not be written)
    is *essential*: when one fails, ``ok`` is false and ``problems`` names it. A
    step that merely does not apply on this machine (a service that is not
    installed, NetworkManager not running) is a ``warning`` and does not turn a
    working lockdown into a reported failure.

Paths are read from the environment so tests can redirect them:
  SPECTRANOX_ETC, SPECTRANOX_DOOMSDAY_VAR, SPECTRANOX_DOOMSDAY_RUN,
  SPECTRANOX_GUARD_VAR, SPECTRANOX_GUARD_RUN_LOCK, SPECTRANOX_MODPROBE_D,
  SPECTRANOX_LIB_MODULES, SPECTRANOX_SYS_CLASS_NET, SPECTRANOX_SYS_CLASS_RFKILL,
  SPECTRANOX_PROC_MODULES, SPECTRANOX_PROC_CMDLINE, SPECTRANOX_PROC_MOUNTS,
  SPECTRANOX_OS_RELEASE, SPECTRANOX_SYSTEMD_ETC, SPECTRANOX_NM_STATE.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any, Callable


# --------------------------------------------------------------------------- #
# Paths & configuration (env-overridable for tests)
# --------------------------------------------------------------------------- #

def _path(env: str, default: str) -> Path:
    return Path(os.environ.get(env, default))


ETC_DIR = _path("SPECTRANOX_ETC", "/etc/spectranox")
VAR_DIR = _path("SPECTRANOX_DOOMSDAY_VAR", "/var/lib/spectranox/doomsday")
RUN_DIR = _path("SPECTRANOX_DOOMSDAY_RUN", "/run/spectranox")
GUARD_VAR = _path("SPECTRANOX_GUARD_VAR", "/var/lib/spectranox/guard")
MODPROBE_D = _path("SPECTRANOX_MODPROBE_D", "/etc/modprobe.d")
LIB_MODULES = _path("SPECTRANOX_LIB_MODULES", "/lib/modules")
SYS_CLASS_NET = _path("SPECTRANOX_SYS_CLASS_NET", "/sys/class/net")
SYS_CLASS_RFKILL = _path("SPECTRANOX_SYS_CLASS_RFKILL", "/sys/class/rfkill")
PROC_MODULES = _path("SPECTRANOX_PROC_MODULES", "/proc/modules")
PROC_CMDLINE = _path("SPECTRANOX_PROC_CMDLINE", "/proc/cmdline")
PROC_MOUNTS = _path("SPECTRANOX_PROC_MOUNTS", "/proc/mounts")
OS_RELEASE = _path("SPECTRANOX_OS_RELEASE", "/etc/os-release")
SYSTEMD_ETC = _path("SPECTRANOX_SYSTEMD_ETC", "/etc/systemd/system")
NM_STATE = _path("SPECTRANOX_NM_STATE", "/var/lib/NetworkManager/NetworkManager.state")

CONFIG_PATH = ETC_DIR / "doomsday.json"
ARMED_PATH = ETC_DIR / "doomsday.armed"               # persistent: doomsday is armed
LOCKED_PATH = RUN_DIR / "doomsday.locked"             # runtime: a lockdown is in force in this session
LOCKDOWN_RECORD = VAR_DIR / "lockdown.json"           # what was on before the lockdown (kept over a restart)
NFT_RULESET = VAR_DIR / "doomsday.nft"
IPTABLES_BEFORE = VAR_DIR / "iptables.before"         # only when nftables is missing: the rules as they were
IP6TABLES_BEFORE = VAR_DIR / "ip6tables.before"
MODPROBE_CONF = MODPROBE_D / "spectranox-doomsday.conf"
DRIVER_BACKUP_DIR = VAR_DIR / "driver-backup"
LICENSE_STATE = GUARD_VAR / "license.json"
LICENSE_REVOKED = GUARD_VAR / "license.json.doomsday-revoked"
# The guard's own tamper flag. Doomsday no longer writes it (it is the guard's
# message for a failed integrity check, and removing it on recovery would also
# clear a real one); the name stays so that a flag an earlier version wrote can
# still be taken away.
GUARD_RUN_LOCK = _path("SPECTRANOX_GUARD_RUN_LOCK", "/run/spectranox-guard-locked")

NFT_TABLE = "spectranox_doomsday"
DROPIN_NAME = "90-spectranox-doomsday.conf"
ENFORCE_UNIT = "spectranox-doomsday-enforce.service"
MIN_SUPPLIED_CODE = 12                                # characters, for a code the owner chooses
# The state folder can be entered but not listed by other users, and every file
# in it is readable by root only (the driver backup is closed altogether). So a
# program without administrator rights can tell THAT a lockdown record is there
# (the Settings page shows "a lockdown was on at the last shutdown"), exactly as
# it can for the two flags in /etc and /run, and can read nothing.
STATE_DIR_MODE = 0o711

# Network services we stop (lockdown) or stop + hold off (doomsday). lo is never
# touched. A socket comes before the service it starts, so that nothing can start
# the service again between the two stops.
NET_SERVICES = [
    "NetworkManager-wait-online.service", "NetworkManager.service", "networking.service",
    "wpa_supplicant.service", "ModemManager.service",
    "systemd-networkd.socket", "systemd-networkd.service",
    "bluetooth.service", "avahi-daemon.socket", "avahi-daemon.service",
    "connman.service", "dnsmasq.service", "ssh.socket", "ssh.service", "sshd.service",
]
# Local AI runtimes cut by doomsday ("disconnect to local AIs").
AI_SERVICES = ["ollama.service", "spectranox-control.service"]

# Radio + wired module directories under /lib/modules/<ver>/kernel/ that doomsday
# deletes (and backs up). Removing these takes out every network driver and the
# wifi / bluetooth / wwan / nfc stacks, so a reinstalled card has nothing to load.
NET_MODULE_DIRS = [
    "kernel/drivers/net",
    "kernel/drivers/bluetooth",
    "kernel/drivers/nfc",
    "kernel/net/wireless",
    "kernel/net/mac80211",
    "kernel/net/bluetooth",
    "kernel/net/nfc",
    "kernel/net/wwan",
]
# Drivers installed outside the kernel's own folders (DKMS and the like) live
# here. They are deleted one by one when they are network drivers: their name is
# on the blacklist, or they are built on one of the network stacks below.
OUTSIDE_MODULE_DIRS = ["updates", "extra"]
NET_STACK_MODULES = ["cfg80211", "mac80211", "usbnet", "mii", "libphy", "phylink",
                     "bluetooth", "wwan", "nfc", "mdio", "mdio_devres"]
# Module names doomsday blacklists even when no such device is present now, so a
# later-installed NIC / USB-wifi / bluetooth dongle still cannot load a driver.
DEFAULT_BLACKLIST = [
    # 802.11 stack
    "cfg80211", "mac80211",
    # common wifi drivers
    "iwlwifi", "iwlmvm", "iwldvm", "ath9k", "ath10k_pci", "ath11k", "ath11k_pci",
    "rtw88_pci", "rtw89_pci", "rtl8188ee", "rtl8192ce", "rtl8821ce", "rtl8xxxu",
    "brcmfmac", "brcmsmac", "b43", "mt76", "mt7601u", "mt7921e", "rt2800usb", "rt2800pci",
    # usb wifi helpers
    "r8188eu", "8188eu", "8812au", "88XXau", "rtl8xxxu",
    # wired drivers
    "r8169", "r8168", "e1000", "e1000e", "igb", "igc", "ixgbe", "tg3", "bnx2",
    "alx", "atlantic", "forcedeth", "sky2", "via_rhine", "8139too", "8139cp",
    # usb ethernet / tethering
    "r8152", "ax88179_178a", "asix", "cdc_ether", "cdc_ncm", "cdc_mbim",
    "rndis_host", "cdc_eem", "usbnet", "ipheth",
    # bluetooth
    "btusb", "btintel", "btrtl", "btbcm", "bluetooth", "rfcomm", "bnep", "hci_uart",
    # wwan / nfc
    "cdc_wdm", "qmi_wwan", "option", "nfc", "pn533",
]

_SERVICE_RE = re.compile(r"[A-Za-z0-9@_.:\\-]{1,200}\.(?:service|socket)")
_RADIO_TYPE_RE = re.compile(r"[a-z]{1,16}")
_MODULE_FILE_RE = re.compile(r"^(?P<name>[A-Za-z0-9_+.-]+?)\.ko(?:\.(?:xz|zst|gz))?$")


def _utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def load_config() -> dict[str, Any]:
    """Defaults merged with /etc/spectranox/doomsday.json if present."""
    cfg: dict[str, Any] = {
        # Owner-recoverable by default (owner's choice 2026-12-22). Set false to make
        # doomsday one-way (then `doomsday stop` is refused).
        "recovery": True,
        # Optional vendor master: sha256 hex of a recovery code the vendor keeps, so
        # support can always disarm a student's machine offline. Empty = none.
        # This file is the same in every copy of the OS and anyone can read it, so
        # the code behind this hash must be long and random (24 characters or
        # more): a short one could be guessed from the hash and would then open
        # every machine.
        "vendor_recovery_sha256": "",
        # doomsday deletes the driver files (owner's choice). Set false to only
        # unload + blacklist them (still unusable, but files stay on disk).
        "delete_driver_files": True,
        # Keep a root-only backup of the deleted drivers so recovery can restore them.
        "backup_driver_files": True,
        # Rebuild the initramfs on arm/disarm so the module blacklist also applies in
        # early boot: an initramfs built with MODULES=most keeps its own copy of the
        # wired drivers, which could otherwise load before the re-enforcer runs.
        "rebuild_initramfs": True,
        "net_services": NET_SERVICES,
        "ai_services": AI_SERVICES,
        "blacklist_modules": DEFAULT_BLACKLIST,
        "net_module_dirs": NET_MODULE_DIRS,
    }
    try:
        if CONFIG_PATH.is_file():
            user = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
            if isinstance(user, dict):
                cfg.update(user)
    except Exception:
        pass
    return cfg


# --------------------------------------------------------------------------- #
# Default command runner (replaced by a fake in tests / by a recorder in dry-run)
# --------------------------------------------------------------------------- #

def _default_runner(argv: list[str], timeout: float) -> tuple[int, str, str]:
    """Run a program, return (rc, stdout, stderr). 127 when it is not installed."""
    try:
        proc = subprocess.run(list(argv), capture_output=True, text=True,
                              timeout=timeout, check=False)
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    except FileNotFoundError:
        return 127, "", "not found"
    except Exception as exc:  # pragma: no cover - defensive
        return 1, "", str(exc)


def normalize_code(code: str | None) -> str:
    """One spelling for a recovery code wherever it is hashed: no spaces, upper
    case. The code that is stored and the code that is checked both pass here."""
    return "".join(str(code or "").split()).upper()


def _hash_code(code: str, salt: str) -> str:
    return hashlib.sha256(f"{salt}:{code}".encode("utf-8")).hexdigest()


def _plain_hash(code: str) -> str:
    return hashlib.sha256(code.encode("utf-8")).hexdigest()


def generate_recovery_code() -> str:
    """A readable one-time recovery code, e.g. 4X7K-9QW2-M3TD-8ZPA."""
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # no look-alikes
    groups = ["".join(secrets.choice(alphabet) for _ in range(4)) for _ in range(4)]
    return "-".join(groups)


def looks_like_target_os() -> bool:
    """True when this really is Spectranox OS or Kali (so a real run is sensible).
    Any other system, other Debian relatives included, needs --force."""
    try:
        if (ETC_DIR / "version").exists() or (ETC_DIR / "guard.json").exists():
            return True
        text = OS_RELEASE.read_text(encoding="utf-8", errors="ignore") if OS_RELEASE.exists() else ""
        found = re.search(r"^ID=\"?([A-Za-z0-9._-]+)\"?\s*$", text, re.M)
        return bool(found and found.group(1).lower() in ("kali", "spectranox"))
    except Exception:
        return False


def in_container() -> bool:
    """True inside a container (the build container, for one). A real run there
    would cut the container's own network, never a user's machine, so the command
    refuses it unless forced."""
    try:
        if os.path.exists("/.dockerenv") or os.path.exists("/run/.containerenv"):
            return True
        if os.environ.get("container"):
            return True
    except Exception:
        pass
    return False


def live_boot() -> bool:
    """True when the system was started from a live medium."""
    try:
        return "boot=live" in PROC_CMDLINE.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return False


def changes_persist() -> bool:
    """False on a live system without persistence: there /etc, /var and
    /lib/modules live in memory and are gone after a restart, so nothing this
    module writes can outlive one. True on an installed system and on a live
    system whose persistence volume is mounted."""
    if not live_boot():
        return True
    try:
        for line in PROC_MOUNTS.read_text(encoding="utf-8", errors="ignore").splitlines():
            parts = line.split()
            if len(parts) >= 2 and (parts[1].startswith("/run/live/persistence/")
                                    or parts[1].startswith("/lib/live/mount/persistence/")):
                return True
    except OSError:
        pass
    return False


def _module_name(filename: str) -> str:
    found = _MODULE_FILE_RE.match(filename)
    return found.group("name").replace("-", "_") if found else ""


# --------------------------------------------------------------------------- #
# Engine
# --------------------------------------------------------------------------- #

# One fixed everyday sentence for each kind of step that can fail: what protocol prints without
# -v. The step itself (its command line, its file, the system's error text) stays in `steps`,
# for root with -v and for the root-only detail log.
PLAIN_STEP_PROBLEM = {
    "state": "The record of what was on before could not be saved or removed (the disk may be full).",
    "firewall": "The firewall block could not be switched.",
    "radios": "The wireless radios (Wi-Fi, Bluetooth, mobile) could not be switched.",
    "interfaces": "A network connection could not be taken down or brought back.",
    "services": "A network service could not be stopped or started.",
    "check": "A check at the end found a part of the network that is still on.",
    "devices": "A network device could not be detached.",
    "modules": "A network driver could not be unloaded or blocked.",
    "drivers": "The network driver files could not be removed, backed up or put back.",
    "license": "The license on this computer could not be switched off or back on.",
    "persistence": "The lock could not be set up to hold after a restart.",
}
PLAIN_STEP_PROBLEM_OTHER = "A step did not work."
# The parts of the computer a run touches, for the plan a user without root rights is shown.
PLAIN_PLAN_PART = {
    "state": "the record of what was on before",
    "firewall": "the firewall block for all traffic",
    "radios": "the wireless radios (Wi-Fi, Bluetooth, mobile)",
    "interfaces": "every network connection",
    "services": "the network services",
    "check": "a check at the end",
    "devices": "the network devices",
    "modules": "the network drivers in memory",
    "drivers": "the network driver files on the disk",
    "license": "the license on this computer",
    "persistence": "the lock that holds after a restart",
}


class Doomsday:
    """Builds and (optionally) executes the lockdown / doomsday plan."""

    def __init__(
        self,
        *,
        dry_run: bool = False,
        runner: Callable[[list[str], float], tuple[int, str, str]] | None = None,
        probe: dict[str, Any] | None = None,
        config: dict[str, Any] | None = None,
        log_fn: Callable[[str], None] | None = None,
        sleep: Callable[[float], None] | None = None,
    ) -> None:
        self.dry_run = bool(dry_run)
        self._runner = runner or _default_runner
        self._probe = probe
        self.config = config if config is not None else load_config()
        self._log_fn = log_fn
        self._sleep = sleep or time.sleep
        self.steps: list[dict[str, Any]] = []

    # -- primitives ---------------------------------------------------------- #

    def _record(self, category: str, action: str, *, ran: bool, ok: bool = True,
                detail: str = "", essential: bool = False, plain: str = "") -> None:
        # *plain*: the everyday sentence for this step when it fails, where the sentence of its
        # category (PLAIN_STEP_PROBLEM) would say too little.
        self.steps.append({"category": category, "action": action, "ran": ran,
                           "ok": ok, "detail": detail, "essential": bool(essential), "plain": plain})
        if self._log_fn:
            mark = "WOULD" if not ran else ("OK" if ok else ("!!" if essential else "--"))
            self._log_fn(f"[{category}] {mark} {action}" + (f" — {detail}" if detail else ""))

    def _run(self, argv: list[str], *, category: str, timeout: float = 20.0,
             essential: bool = False, ok_codes: tuple[int, ...] = (0,),
             note: str = "") -> tuple[int, str, str]:
        """Run one command (or, in dry-run, only record it)."""
        action = " ".join(argv)
        if self.dry_run:
            self._record(category, action, ran=False, detail=note)
            return 0, "", ""
        rc, out, err = self._runner(argv, timeout)
        good = rc in ok_codes
        self._record(category, action, ran=True, ok=good, essential=essential,
                     detail="" if good else f"rc={rc} {str(err).strip()[:120]}".strip())
        return rc, out, err

    def _ask(self, argv: list[str], *, timeout: float = 10.0) -> tuple[int | None, str]:
        """A question that changes nothing (is this unit running, is the table
        loaded). Never recorded as a step. In dry-run nothing is executed and the
        answer is None, "not known"."""
        if self.dry_run:
            return None, ""
        try:
            rc, out, _err = self._runner(argv, timeout)
        except Exception:
            return None, ""
        return rc, out or ""

    def _run_retry(self, argv: list[str], *, category: str, tries: int = 5,
                   wait: float = 1.0) -> int:
        """A command for a service that may only just have started."""
        if self.dry_run:
            self._record(category, " ".join(argv), ran=False)
            return 0
        rc, err = 1, ""
        for attempt in range(max(1, tries)):
            rc, _out, err = self._runner(argv, 20.0)
            if rc == 0 or rc == 127:
                break
            if attempt + 1 < tries:
                try:
                    self._sleep(wait)
                except Exception:
                    pass
        self._record(category, " ".join(argv), ran=True, ok=(rc == 0),
                     detail="" if rc == 0 else f"rc={rc} {str(err).strip()[:120]}".strip())
        return rc

    def _write(self, path: Path, content: str, *, category: str, mode: int = 0o644,
               essential: bool = False, durable: bool = False) -> bool:
        """Write a file in one step (a temporary file, then a rename), so a reader
        or a power cut never finds half of it. ``durable`` also forces it to disk
        before returning; the state records are written that way."""
        action = f"write {path}"
        if self.dry_run:
            self._record(category, action, ran=False, detail=f"{len(content)} bytes")
            return True
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_name(path.name + ".tmp")
            with open(tmp, "w", encoding="utf-8") as handle:
                handle.write(content)
                if durable:
                    handle.flush()
                    os.fsync(handle.fileno())
            try:
                os.chmod(tmp, mode)
            except OSError:
                pass
            os.replace(tmp, path)
            if durable:
                self._sync_dir(path.parent)
            self._record(category, action, ran=True, detail=f"{len(content)} bytes")
            return True
        except Exception as exc:
            self._record(category, action, ran=True, ok=False, essential=essential,
                         detail=str(exc)[:120])
            return False

    @staticmethod
    def _sync_dir(path: Path) -> None:
        try:
            fd = os.open(str(path), os.O_RDONLY)
        except OSError:
            return
        try:
            os.fsync(fd)
        except OSError:
            pass
        finally:
            os.close(fd)

    def _remove(self, path: Path, *, category: str, essential: bool = False) -> bool:
        action = f"remove {path}"
        if self.dry_run:
            self._record(category, action, ran=False)
            return True
        try:
            if path.exists() or path.is_symlink():
                path.unlink()
            self._record(category, action, ran=True)
            return True
        except Exception as exc:
            self._record(category, action, ran=True, ok=False, essential=essential,
                         detail=str(exc)[:120])
            return False

    def _rename(self, src: Path, dst: Path, *, category: str) -> None:
        action = f"move {src} -> {dst}"
        if self.dry_run:
            self._record(category, action, ran=False)
            return
        try:
            if src.exists():
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.move(str(src), str(dst))
            self._record(category, action, ran=True)
        except Exception as exc:
            self._record(category, action, ran=True, ok=False, detail=str(exc)[:120])

    def _mkdir(self, path: Path, *, category: str, mode: int = 0o700) -> None:
        if self.dry_run:
            self._record(category, f"mkdir {path}", ran=False)
            return
        try:
            path.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(path, mode)
            except OSError:
                pass
        except Exception as exc:
            self._record(category, f"mkdir {path}", ran=True, ok=False, detail=str(exc)[:120])

    def _read_json(self, path: Path) -> dict[str, Any]:
        try:
            data = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    # -- detection ----------------------------------------------------------- #

    def detect_network(self) -> dict[str, Any]:
        """Enumerate real network interfaces, their drivers and sysfs device paths.

        Returns {"ifaces": [...], "drivers": set, "loaded": set, "builtin": set}.
        ``device_path`` is the device's own folder in sysfs (not the link under
        /sys/class/net, which disappears with the interface); it is empty for a
        virtual interface. ``drivers`` holds the name of the kernel module behind
        each driver (the two can differ). A driver with no module behind it is
        built into the kernel: it is listed in ``builtin`` and cannot be unloaded,
        deleted or blacklisted. Overridable with the ``probe`` constructor
        argument so tests need no fake /sys tree."""
        if self._probe is not None:
            return self._probe
        ifaces: list[dict[str, Any]] = []
        drivers: set[str] = set()
        builtin: set[str] = set()
        try:
            names = sorted(os.listdir(SYS_CLASS_NET)) if SYS_CLASS_NET.is_dir() else []
        except OSError:
            names = []
        for name in names:
            if name == "lo":
                continue
            dev = SYS_CLASS_NET / name / "device"
            driver = device_id = bus = device_path = ""
            try:
                if dev.exists():
                    real = os.path.realpath(dev)
                    device_path = real
                    device_id = os.path.basename(real)
                    low = real.lower()
                    bus = "usb" if "/usb" in low else ("pci" if "/pci" in low or ":" in device_id else "")
                    try:
                        driver = os.path.basename(os.readlink(os.path.join(real, "driver")))
                    except OSError:
                        driver = ""
                    if driver:
                        try:
                            module = os.path.basename(
                                os.readlink(os.path.join(real, "driver", "module")))
                        except OSError:
                            module = ""
                        if module:
                            driver = module
                        else:
                            builtin.add(driver)
            except OSError:
                pass
            if driver and driver not in builtin:
                drivers.add(driver)
            ifaces.append({"name": name, "driver": driver, "device_id": device_id,
                           "bus": bus, "device_path": device_path})
        loaded: set[str] = set()
        try:
            if PROC_MODULES.is_file():
                for line in PROC_MODULES.read_text(encoding="utf-8", errors="ignore").splitlines():
                    mod = line.split(" ", 1)[0].strip()
                    if mod:
                        loaded.add(mod)
        except Exception:
            pass
        return {"ifaces": ifaces, "drivers": drivers, "loaded": loaded, "builtin": builtin}

    def _link_is_up(self, name: str) -> bool | None:
        """Is the interface administratively up (IFF_UP)? None when it cannot be told."""
        try:
            flags = int((SYS_CLASS_NET / name / "flags").read_text(encoding="ascii").strip(), 16)
            return bool(flags & 0x1)
        except (OSError, ValueError):
            return None

    def _radio_types(self) -> dict[str, bool] | None:
        """For each kind of radio (wlan, bluetooth, wwan, ...): was at least one
        device of that kind NOT blocked. None when the machine has no radio switch
        at all."""
        try:
            entries = sorted(p for p in SYS_CLASS_RFKILL.iterdir() if p.name.startswith("rfkill"))
        except OSError:
            return None
        out: dict[str, bool] = {}
        for entry in entries:
            try:
                kind = (entry / "type").read_text(encoding="ascii").strip()
                soft = (entry / "soft").read_text(encoding="ascii").strip()
            except OSError:
                continue
            if not _RADIO_TYPE_RE.fullmatch(kind):
                continue
            out[kind] = out.get(kind, False) or soft == "0"
        return out or None

    def _nm_remembered(self) -> dict[str, bool | None]:
        """What NetworkManager remembers across restarts (its own state file)."""
        out: dict[str, bool | None] = {"networking": None, "wifi": None, "wwan": None}
        try:
            text = NM_STATE.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return out
        for key, name in (("NetworkingEnabled", "networking"), ("WirelessEnabled", "wifi"),
                          ("WWANEnabled", "wwan")):
            found = re.search(rf"^\s*{key}\s*=\s*(true|false)\s*$", text, re.M | re.I)
            if found:
                out[name] = found.group(1).lower() == "true"
        return out

    def _all_services(self) -> list[str]:
        names = list(self.config.get("net_services", NET_SERVICES)) + \
            list(self.config.get("ai_services", AI_SERVICES))
        seen: list[str] = []
        for name in names:
            if isinstance(name, str) and _SERVICE_RE.fullmatch(name) and name not in seen:
                seen.append(name)
        return seen

    def _net_services(self) -> list[str]:
        mine = [s for s in self.config.get("net_services", NET_SERVICES) if isinstance(s, str)]
        return [s for s in self._all_services() if s in mine]

    def snapshot(self, net: dict[str, Any]) -> dict[str, Any]:
        """What is on right now, so that undo puts back exactly this and nothing
        more. ``services_active`` is None in dry-run (nothing may be asked)."""
        active: list[str] | None
        if self.dry_run:
            active = None
        else:
            active = []
            for svc in self._all_services():
                rc, _out = self._ask(["systemctl", "is-active", "--quiet", svc])
                if rc == 0:
                    active.append(svc)
        links_up = [i["name"] for i in net.get("ifaces", []) if self._link_is_up(i["name"]) is True]
        return {"taken": _utc_now(), "services_active": active,
                "radios": self._radio_types(), "nm": self._nm_remembered(),
                "links_up": links_up}

    # -- the cut (shared by lockdown and doomsday) --------------------------- #

    def _nft_ruleset(self) -> str:
        # The first two lines make loading this file repeatable: whatever an earlier
        # run left in the table is replaced in one step, never added to.
        return (
            f"table inet {NFT_TABLE}\n"
            f"delete table inet {NFT_TABLE}\n"
            f"table inet {NFT_TABLE} {{\n"
            "  chain input {\n"
            "    type filter hook input priority -300; policy drop;\n"
            "    iif \"lo\" accept\n"
            "  }\n"
            "  chain output {\n"
            "    type filter hook output priority -300; policy drop;\n"
            "    oif \"lo\" accept\n"
            "  }\n"
            "  chain forward {\n"
            "    type filter hook forward priority -300; policy drop;\n"
            "  }\n"
            "}\n"
        )

    def firewall_drop(self) -> str | None:
        """Install the drop-all. Returns "nft" or "iptables" (what holds the
        block), or None when no firewall could be installed: that is an essential
        failure and is recorded as one."""
        self._write(NFT_RULESET, self._nft_ruleset(), category="firewall", mode=0o600)
        rc, _, _ = self._run(["nft", "-f", str(NFT_RULESET)], category="firewall")
        if rc == 0:
            if self.dry_run:
                return "nft"
            loaded, _out = self._ask(["nft", "list", "table", "inet", NFT_TABLE])
            if loaded == 0:
                return "nft"
            self._record("firewall", f"nft list table inet {NFT_TABLE}", ran=True, ok=False,
                         detail="the rule set was accepted but the table is not there")
        # nftables is missing or refused the rule set: fall back to iptables, after
        # keeping the rules as they are now so that undo can put them back exactly.
        good = True
        for ipt, keep in (("iptables", IPTABLES_BEFORE), ("ip6tables", IP6TABLES_BEFORE)):
            if not self.dry_run and not keep.exists():
                src, out = self._ask([f"{ipt}-save"])
                if src == 0:
                    self._write(keep, out, category="firewall", mode=0o600)
            for args in (["-P", "INPUT", "DROP"], ["-P", "OUTPUT", "DROP"], ["-P", "FORWARD", "DROP"],
                         ["-I", "INPUT", "1", "-i", "lo", "-j", "ACCEPT"],
                         ["-I", "OUTPUT", "1", "-o", "lo", "-j", "ACCEPT"]):
                rc2, _, _ = self._run([ipt] + args, category="firewall")
                if rc2 != 0 and args[0] == "-P":
                    good = False
        if good:
            return "iptables"
        self._record("firewall", "install a drop-all firewall", ran=True, ok=False, essential=True,
                     detail="neither nftables nor iptables accepted it: traffic is NOT blocked at the firewall",
                     plain="No firewall block could be set up: network traffic is NOT blocked at the firewall.")
        return None

    def firewall_flush(self, mode: str | None = None) -> None:
        """Take out what firewall_drop put in, and nothing else. The machine's own
        firewall rules are never reset: iptables is touched only when the iptables
        fallback was what held the block."""
        present, _out = self._ask(["nft", "list", "table", "inet", NFT_TABLE])
        if self.dry_run or present == 0:
            self._run(["nft", "delete", "table", "inet", NFT_TABLE], category="firewall",
                      essential=True)
        self._remove(NFT_RULESET, category="firewall")
        if mode != "iptables":
            return
        for ipt, keep in (("iptables", IPTABLES_BEFORE), ("ip6tables", IP6TABLES_BEFORE)):
            if self.dry_run or keep.exists():
                self._run([f"{ipt}-restore", str(keep)], category="firewall", essential=True)
                self._remove(keep, category="firewall")
            else:
                # No copy of the earlier rules: undo our own five changes only.
                for args in (["-D", "INPUT", "-i", "lo", "-j", "ACCEPT"],
                             ["-D", "OUTPUT", "-o", "lo", "-j", "ACCEPT"],
                             ["-P", "INPUT", "ACCEPT"], ["-P", "OUTPUT", "ACCEPT"],
                             ["-P", "FORWARD", "ACCEPT"]):
                    self._run([ipt] + args, category="firewall",
                              essential=(args[0] == "-P"))

    def nm_off(self, snap: dict[str, Any]) -> None:
        """Tell NetworkManager to keep everything off. It remembers this, also if
        something starts it again during the lockdown."""
        active = snap.get("services_active")
        if active is not None and "NetworkManager.service" not in active:
            return
        self._run(["nmcli", "networking", "off"], category="radios")
        self._run(["nmcli", "radio", "all", "off"], category="radios")

    def radios_off(self) -> None:
        have = self._radio_types()
        if have is None and not self.dry_run:
            return                      # this machine has no radio switch at all
        self._run(["rfkill", "block", "all"], category="radios", essential=True)

    def radios_restore(self, snap: dict[str, Any]) -> None:
        """Unblock the kinds of radio that were on before; leave the others blocked."""
        before = snap.get("radios")
        if not isinstance(before, dict):
            return
        for kind in sorted(before):
            if before[kind] is True and _RADIO_TYPE_RE.fullmatch(str(kind)):
                self._run(["rfkill", "unblock", str(kind)], category="radios")

    def nm_restore(self, snap: dict[str, Any]) -> None:
        """Put NetworkManager's remembered switches back to what they were."""
        active = snap.get("services_active")
        if active is not None and "NetworkManager.service" not in active:
            return
        nm = snap.get("nm") if isinstance(snap.get("nm"), dict) else {}
        if nm.get("networking") is not False:
            self._run_retry(["nmcli", "networking", "on"], category="radios")
        if nm.get("wifi") is not False:
            self._run_retry(["nmcli", "radio", "wifi", "on"], category="radios", tries=2)
        if nm.get("wwan") is not False:
            self._run_retry(["nmcli", "radio", "wwan", "on"], category="radios", tries=2)

    def interfaces_down(self, net: dict[str, Any], *, flush: bool) -> None:
        """Bring every interface down. The addresses are removed only under
        doomsday: a lockdown keeps them, so that undo can bring back links that
        nothing else manages (containers, virtual machines, fixed addresses)."""
        for iface in net.get("ifaces", []):
            name = iface["name"]
            self._run(["ip", "link", "set", "dev", name, "down"], category="interfaces",
                      essential=True)
            if flush:
                self._run(["ip", "addr", "flush", "dev", name], category="interfaces")

    def links_restore(self, snap: dict[str, Any]) -> None:
        """Bring back up the links that were up before. NetworkManager does this
        for the links it manages; the others (bridges, containers, tunnels) have
        nobody else to do it."""
        for name in snap.get("links_up") or []:
            name = str(name)
            if self._valid_iface(name):
                self._run(["ip", "link", "set", "dev", name, "up"], category="interfaces")

    def services_stop(self, services: list[str], snap: dict[str, Any]) -> None:
        """Stop the services that are running. One that is not running (or not
        installed) needs nothing and is left alone."""
        active = snap.get("services_active")
        for svc in services:
            if active is None:
                self._run(["systemctl", "stop", svc], category="services",
                          note="if it is running")
            elif svc in active:
                self._run(["systemctl", "stop", svc], category="services")

    def services_restore(self, snap: dict[str, Any], services: list[str]) -> None:
        """Start again the services that this action stopped and that were running
        before, and only those."""
        active = snap.get("services_active")
        if active is None:
            if self.dry_run:
                self._record("services", "systemctl start <each service that was running before>",
                             ran=False)
            return
        for svc in services:
            if svc in active:
                self._run(["systemctl", "start", svc], category="services")

    def _dropin_path(self, svc: str) -> Path:
        return SYSTEMD_ETC / f"{svc}.d" / DROPIN_NAME

    def services_hold(self, services: list[str]) -> list[str]:
        """Keep these services from being started while the machine is armed.

        A drop-in with a condition on the arming flag is used instead of
        ``systemctl mask``: masking fails for a unit whose file is in
        /etc/systemd/system (ollama.service and spectranox-control.service are),
        and un-masking on recovery would also un-mask what the user had masked
        themselves. The condition applies wherever the unit file lives, on every
        start, and stops applying by itself once the flag is gone."""
        text = ("# Written by `protocol doomsday`. While this machine is armed the unit\n"
                "# is not started, by anyone or anything. Removed by `protocol doomsday stop`.\n"
                "[Unit]\n"
                f"ConditionPathExists=!{ARMED_PATH}\n")
        held: list[str] = []
        for svc in services:
            if not _SERVICE_RE.fullmatch(svc):
                continue
            if self._write(self._dropin_path(svc), text, category="services"):
                held.append(svc)
        self._run(["systemctl", "daemon-reload"], category="services")
        return held

    def services_release(self, services: list[str]) -> None:
        for svc in services:
            if not _SERVICE_RE.fullmatch(svc):
                continue
            path = self._dropin_path(svc)
            self._remove(path, category="services", essential=True)
            if not self.dry_run:
                try:
                    path.parent.rmdir()          # only when it is empty
                except OSError:
                    pass
        self._run(["systemctl", "daemon-reload"], category="services")

    def _cut(self, net: dict[str, Any], snap: dict[str, Any], services: list[str],
             *, flush: bool) -> str | None:
        """The order matters: the firewall first (one step, and from then on
        nothing passes), then whatever could bring a link back, then the radios
        and the links themselves."""
        mode = self.firewall_drop()
        self.nm_off(snap)
        self.services_stop(services, snap)
        self.radios_off()
        self.interfaces_down(net, flush=flush)
        return mode

    def _check_cut(self, net: dict[str, Any], mode: str | None) -> None:
        """Look at the result instead of trusting the return codes."""
        if self.dry_run:
            return
        for iface in net.get("ifaces", []):
            if self._link_is_up(iface["name"]) is True:
                self._record("check", f"{iface['name']} is down", ran=True, ok=False,
                             essential=True, detail="the interface is still up",
                             plain=f"The network connection {iface['name']} is still up.")
        if mode == "nft":
            present, _out = self._ask(["nft", "list", "table", "inet", NFT_TABLE])
            if present != 0:
                self._record("check", "the firewall table is loaded", ran=True, ok=False,
                             essential=True, detail="the drop-all table is not there",
                             plain="The firewall block is not in place.")

    # -- doomsday-only layers ------------------------------------------------ #

    def devices_unbind(self, net: dict[str, Any]) -> None:
        """Detach each network device from its driver and, for USB, de-authorize
        it. Done BEFORE the drivers are unloaded: afterwards the device's driver
        link is gone and there is nothing left to write to."""
        for iface in net.get("ifaces", []):
            device_path = iface.get("device_path") or ""
            device_id = iface.get("device_id") or ""
            if not device_path or not device_id:
                continue                # a virtual interface has no device behind it
            dev = Path(device_path)
            if iface.get("bus") == "pci" and iface.get("driver") and (dev / "driver").exists():
                self._write_sysfs(dev / "driver" / "unbind", device_id, category="devices")
            if iface.get("bus") == "usb" and (self.dry_run or (dev / "authorized").exists()):
                self._write_sysfs(dev / "authorized", "0", category="devices")

    def _write_sysfs(self, path: Path, value: str, *, category: str) -> None:
        action = f"echo {value} > {path}"
        if self.dry_run:
            self._record(category, action, ran=False)
            return
        try:
            with open(path, "w", encoding="ascii") as handle:
                handle.write(value)
            self._record(category, action, ran=True)
        except Exception as exc:
            self._record(category, action, ran=True, ok=False, detail=str(exc)[:120])

    def modules_unload(self, net: dict[str, Any]) -> None:
        mods = set(net.get("drivers", set()))
        loaded = set(net.get("loaded", set()))
        mods |= (loaded & set(self.config.get("blacklist_modules", DEFAULT_BLACKLIST)))
        # Unload leaf drivers before the stacks they sit on.
        order = sorted(mods, key=lambda m: m in ("cfg80211", "mac80211", "bluetooth", "usbnet"))
        for mod in order:
            rc, _, _ = self._run(["modprobe", "-r", mod], category="modules")
            if rc not in (0, 127):
                # modprobe needs the module index; a module whose file is already
                # deleted (or that came from the start-up image) is not in it.
                self._run(["rmmod", mod], category="modules")

    def modules_blacklist(self, net: dict[str, Any], extra: list[str] | None = None) -> list[str]:
        mods = sorted(set(self.config.get("blacklist_modules", DEFAULT_BLACKLIST))
                      | set(net.get("drivers", set())) | set(extra or []))
        lines = [
            "# Spectranox doomsday: block every network driver from loading by any",
            "# means (alias, dependency or manual modprobe). Written by `protocol doomsday`.",
            "",
        ]
        for mod in mods:
            if not re.fullmatch(r"[A-Za-z0-9_+.-]{1,64}", str(mod)):
                continue
            lines.append(f"blacklist {mod}")
            lines.append(f"install {mod} /bin/false")
        self._write(MODPROBE_CONF, "\n".join(lines) + "\n", category="modules", essential=True)
        return mods

    def modules_unblacklist(self) -> None:
        self._remove(MODPROBE_CONF, category="modules", essential=True)

    def _kernels(self, base: Path) -> list[str]:
        try:
            return sorted(d.name for d in base.iterdir() if d.is_dir()) if base.is_dir() else []
        except OSError:
            return []

    def _depmod(self, kernels: list[str]) -> None:
        """Rebuild the module index of each kernel (plain `depmod -a` only does
        the running one)."""
        if self.dry_run and not kernels:
            self._run(["depmod", "-a"], category="drivers")
            return
        for kver in kernels:
            if (LIB_MODULES / kver).is_dir() or self.dry_run:
                self._run(["depmod", "-a", kver], category="drivers")

    def _initramfs_refresh(self) -> None:
        """On a system installed to disk the start-up image keeps its own copy of
        the wired drivers and of the modprobe settings. Rebuild it, so that the
        copy follows what was just deleted (or restored). A live system starts
        from the image on its medium, which cannot be changed."""
        if live_boot() and not self.dry_run:
            return
        self._run(["update-initramfs", "-u", "-k", "all"], category="drivers", timeout=900.0,
                  ok_codes=(0, 127), note="on a system installed to disk")

    @staticmethod
    def _tree_stats(path: Path) -> tuple[int, int]:
        """(number of files and links, total bytes) under a path."""
        if path.is_symlink() or path.is_file():
            try:
                return 1, path.lstat().st_size
            except OSError:
                return 1, 0
        count = size = 0
        for base, _dirs, files in os.walk(path):
            for name in files:
                count += 1
                try:
                    size += os.lstat(os.path.join(base, name)).st_size
                except OSError:
                    pass
        return count, size

    def _copytree(self, src: Path, dst: Path, *, category: str) -> bool:
        """Copy a tree (links stay links) and check the copy. True only when the
        copy holds as many files and bytes as the original."""
        action = f"copy {src} -> {dst}"
        if self.dry_run:
            self._record(category, action, ran=False)
            return True
        try:
            if not (src.exists() or src.is_symlink()):
                self._record(category, action, ran=True, detail="nothing to copy")
                return True
            dst.parent.mkdir(parents=True, exist_ok=True)
            if src.is_dir() and not src.is_symlink():
                shutil.copytree(src, dst, symlinks=True, dirs_exist_ok=True)
            else:
                shutil.copy2(src, dst, follow_symlinks=False)
            want, got = self._tree_stats(src), self._tree_stats(dst)
            if got[0] < want[0] or got[1] < want[1]:
                self._record(category, action, ran=True, ok=False,
                             detail=f"the copy is incomplete ({got[0]} of {want[0]} files)")
                return False
            self._record(category, action, ran=True, detail=f"{want[0]} files")
            return True
        except Exception as exc:
            self._record(category, action, ran=True, ok=False, detail=str(exc)[:120])
            return False

    def _rmtree(self, path: Path, *, category: str) -> bool:
        action = f"delete {path}"
        if self.dry_run:
            self._record(category, action, ran=False)
            return True
        try:
            if path.is_dir() and not path.is_symlink():
                shutil.rmtree(path)
            elif path.exists() or path.is_symlink():
                path.unlink()
            self._record(category, action, ran=True)
            return True
        except Exception as exc:
            self._record(category, action, ran=True, ok=False, detail=str(exc)[:120])
            return False

    def outside_drivers(self) -> list[tuple[str, str, str]]:
        """Network drivers installed outside the kernel's own folders (DKMS and the
        like): (kernel version, path below it, module name). A module counts when
        its name is on the blacklist or when it is built on a network stack.
        Nothing can be asked in dry-run, so the list is empty there."""
        if self.dry_run:
            return []
        listed = {str(m).replace("-", "_") for m in self.config.get("blacklist_modules", DEFAULT_BLACKLIST)}
        stacks = set(NET_STACK_MODULES)
        found: list[tuple[str, str, str]] = []
        for kver in self._kernels(LIB_MODULES):
            for sub in OUTSIDE_MODULE_DIRS:
                top = LIB_MODULES / kver / sub
                if not top.is_dir():
                    continue
                for base, _dirs, files in os.walk(top):
                    for fname in sorted(files):
                        name = _module_name(fname)
                        if not name:
                            continue
                        full = os.path.join(base, fname)
                        hit = name in listed
                        if not hit:
                            rc, out = self._ask(["modinfo", "-F", "depends", full])
                            deps = {d.strip().replace("-", "_") for d in out.replace("\n", ",").split(",")}
                            hit = rc == 0 and bool(deps & stacks)
                        if hit:
                            found.append((kver, os.path.relpath(full, LIB_MODULES / kver), name))
        return found

    def driver_files_delete(self, outside: list[tuple[str, str, str]] | None = None
                            ) -> tuple[list[str], list[str], int]:
        """Back up, then delete, the network driver trees of every kernel in
        /lib/modules, and the single network drivers found outside them. A tree
        whose backup could not be made or checked is KEPT: the blacklist still
        stops it loading, and recovery stays possible.
        Returns (kernel versions touched, what was kept, how many were deleted)."""
        backup = bool(self.config.get("backup_driver_files", True))
        touched: list[str] = []
        kept: list[str] = []
        deleted = 0
        kernels = self._kernels(LIB_MODULES)
        if self.dry_run and not kernels:
            kernels = ["<each installed kernel>"]
        if backup:
            self._mkdir(DRIVER_BACKUP_DIR, category="drivers", mode=0o700)
        wanted: list[tuple[str, str]] = []
        for kver in kernels:
            for rel in self.config.get("net_module_dirs", NET_MODULE_DIRS):
                wanted.append((kver, str(rel)))
        for kver, rel, _name in outside or []:
            wanted.append((kver, rel))
        ready: list[Path] = []
        for kver, rel in wanted:
            src = LIB_MODULES / kver / rel
            if not self.dry_run and not (src.exists() or src.is_symlink()):
                continue
            if kver not in touched:
                touched.append(kver)
            if backup and not self._copytree(src, DRIVER_BACKUP_DIR / kver / rel, category="drivers"):
                kept.append(str(src))
                self._record("drivers", f"keep {src}", ran=True, ok=False,
                             detail="its backup failed, so the original was not deleted")
                continue
            ready.append(src)
        if ready and backup and not self.dry_run:
            try:
                os.sync()               # the backup is on disk before anything is deleted
            except (AttributeError, OSError):
                pass
        for src in ready:
            if self._rmtree(src, category="drivers"):
                deleted += 1
        if deleted or self.dry_run:
            self._depmod(touched if not self.dry_run else [])
        return touched, kept, deleted

    def driver_files_restore(self) -> bool:
        """Put back everything that is in the backup (owner recovery), whatever
        the settings say today. The backup is removed only once every kernel's
        drivers have been copied back and checked."""
        kernels = self._kernels(DRIVER_BACKUP_DIR)
        if self.dry_run and not kernels:
            self._record("drivers", f"copy {DRIVER_BACKUP_DIR}/<kernel> -> {LIB_MODULES}/<kernel>",
                         ran=False)
            self._run(["depmod", "-a"], category="drivers")
            return True
        good = True
        for kver in kernels:
            if not self._copytree(DRIVER_BACKUP_DIR / kver, LIB_MODULES / kver, category="drivers"):
                good = False
        self._depmod(kernels)
        if good and kernels and not self.dry_run:
            self._rmtree(DRIVER_BACKUP_DIR, category="drivers")
        elif not good:
            self._record("drivers", "restore the network drivers", ran=True, ok=False,
                         essential=True,
                         detail=f"not every driver could be copied back; the backup is kept in {DRIVER_BACKUP_DIR}")
        return good

    def deactivate_license(self) -> bool:
        """Local de-licensing: set the activated record aside, so that this
        machine reads as not activated (the activation gate returns at the next
        start). With no network a vendor-side revoke is impossible, and the
        license server is not told. Returns whether there was a record."""
        had = self.dry_run or LICENSE_STATE.exists()
        if had:
            self._rename(LICENSE_STATE, LICENSE_REVOKED, category="license")
        return bool(had)

    def reactivate_license(self) -> None:
        if not self.dry_run and LICENSE_STATE.exists():
            # A newer license record is in place: keep it, drop the set-aside copy.
            self._remove(LICENSE_REVOKED, category="license")
        else:
            self._rename(LICENSE_REVOKED, LICENSE_STATE, category="license")
        try:
            # Only a flag that doomsday itself wrote (an earlier version did).
            if not self.dry_run and GUARD_RUN_LOCK.is_file() and \
                    GUARD_RUN_LOCK.read_text(encoding="utf-8", errors="ignore").strip().endswith("doomsday"):
                self._remove(GUARD_RUN_LOCK, category="license")
        except OSError:
            pass

    def udev_reload(self) -> None:
        self._run(["udevadm", "control", "--reload"], category="persistence", ok_codes=(0, 127))
        self._run(["udevadm", "trigger", "--subsystem-match=net", "--action=add"],
                  category="persistence", ok_codes=(0, 127))

    # -- state --------------------------------------------------------------- #

    def is_armed(self) -> bool:
        return ARMED_PATH.exists()

    def is_locked(self) -> bool:
        return LOCKED_PATH.exists()

    def _problems(self) -> list[str]:
        """The failed steps the result depends on, as they are: command lines, files and the
        system's own error text. For root with -v, for the detail log and for tests; what a
        user reads without -v is plain_problems()."""
        return [f"{s['action']}: {s['detail']}".rstrip(": ") for s in self.steps
                if s["ran"] and not s["ok"] and s.get("essential")]

    def _plain(self, essential: bool) -> list[str]:
        seen: list[str] = []
        for s in self.steps:
            if not s["ran"] or s["ok"] or bool(s.get("essential")) != essential:
                continue
            line = s.get("plain") or PLAIN_STEP_PROBLEM.get(s["category"], PLAIN_STEP_PROBLEM_OTHER)
            if line not in seen:
                seen.append(line)
        return seen

    def plain_problems(self) -> list[str]:
        """What did not work, one fixed everyday sentence for each kind of step: no command
        line, no file of the OS, no error text of the system (docs/ERROR-MESSAGES.md)."""
        return self._plain(True)

    def plain_warnings(self) -> list[str]:
        """The same for the steps that did not apply on this machine."""
        return self._plain(False)

    def plain_plan(self) -> str:
        """What a dry run would touch, in words, for a user without root rights: the parts of
        the computer and how many steps each takes, not the commands and files."""
        counts: dict[str, int] = {}
        for s in self.steps:
            counts[s["category"]] = counts.get(s["category"], 0) + 1
        lines = [f"  - {PLAIN_PLAN_PART.get(cat, 'other settings of this computer')} "
                 f"({n} step{'s' if n != 1 else ''})" for cat, n in counts.items()]
        return "\n".join(lines)

    def _warnings(self) -> list[str]:
        return [f"{s['action']}: {s['detail']}".rstrip(": ") for s in self.steps
                if s["ran"] and not s["ok"] and not s.get("essential")]

    def _all_ok(self) -> bool:
        """True when no step the result depends on has failed. A step that only
        does not apply on this machine is a warning, not a failure."""
        return not self._problems()

    def _result(self, mode: str, **extra: Any) -> dict[str, Any]:
        out = {"ok": self._all_ok(), "mode": mode, "steps": self.steps,
               "problems": self._problems(), "warnings": self._warnings()}
        out.update(extra)
        return out

    def _save_armed(self, armed: dict[str, Any], *, essential: bool = True) -> bool:
        return self._write(ARMED_PATH, json.dumps(armed, indent=2) + "\n", category="state",
                           mode=0o600, essential=essential, durable=True)

    @staticmethod
    def _valid_iface(name: str) -> bool:
        """A name the kernel could have given an interface: 1 to 15 characters,
        no slash, no blank, not a path component."""
        return bool(name) and len(name) <= 15 and name not in (".", "..") and \
            not any(c in "/\x00" or c.isspace() for c in name)

    # -- public actions ------------------------------------------------------ #

    def lockdown(self) -> dict[str, Any]:
        """Reversible: cut every network and port on this machine."""
        net = self.detect_network()
        earlier = self._read_json(LOCKDOWN_RECORD)
        if isinstance(earlier.get("snapshot"), dict) and not self.dry_run:
            # A lockdown is already recorded: keep ITS picture of "before". Taking a
            # new one now would record the cut state, and undo would restore nothing.
            snap = earlier["snapshot"]
        else:
            snap = self.snapshot(net)
        record = {"mode": "lockdown", "at": _utc_now(),
                  "ifaces": [i["name"] for i in net.get("ifaces", [])],
                  "firewall": None, "snapshot": snap}
        if not self.dry_run:
            # The records go in first: if this run is interrupted, undo still knows
            # what to put back and the udev hook already keeps new interfaces down.
            self._mkdir(VAR_DIR, category="state", mode=STATE_DIR_MODE)
            self._write(LOCKDOWN_RECORD, json.dumps(record, indent=2) + "\n", category="state",
                        mode=0o600, essential=True, durable=True)
            self._mkdir(RUN_DIR, category="state", mode=0o755)
            self._write(LOCKED_PATH, json.dumps({"mode": "lockdown", "at": record["at"]}) + "\n",
                        category="state", mode=0o600, essential=True)
        else:
            self._record("state", f"write {LOCKDOWN_RECORD}", ran=False)
            self._record("state", f"write {LOCKED_PATH}", ran=False)
        mode = self._cut(net, snap, self._net_services(), flush=False)
        self._check_cut(net, mode)
        if not self.dry_run:
            record["firewall"] = mode
            self._write(LOCKDOWN_RECORD, json.dumps(record, indent=2) + "\n", category="state",
                        mode=0o600, essential=True, durable=True)
        return self._result("lockdown", ifaces=record["ifaces"], firewall=mode,
                            persistent=changes_persist())

    def lockdown_stop(self) -> dict[str, Any]:
        """Undo a lockdown: put back what was on before it, and only that."""
        if self.is_armed() and not self.dry_run:
            return {"ok": False, "mode": "lockdown-stop", "refused": True, "steps": self.steps,
                    "problems": [], "warnings": [],
                    "error": "This machine is under doomsday lockdown. `lockdown stop` does not lift "
                             "it; use: sudo protocol doomsday stop"}
        record = self._read_json(LOCKDOWN_RECORD)
        if not record and not self.is_locked() and not self.dry_run:
            # Nothing is in force. Clear a table of ours if one is somehow left.
            self.firewall_flush(None)
            return self._result("lockdown-stop", was_locked=False)
        snap = record.get("snapshot") if isinstance(record.get("snapshot"), dict) else {}
        self.firewall_flush(record.get("firewall"))
        self.services_restore(snap, self._net_services())
        self.radios_restore(snap)
        self.nm_restore(snap)
        self.links_restore(snap)
        self._remove(LOCKED_PATH, category="state")
        self._remove(LOCKDOWN_RECORD, category="state")
        return self._result("lockdown-stop", was_locked=True,
                            restored_known=bool(self.dry_run or snap.get("services_active") is not None))

    def lockdown_clear(self) -> dict[str, Any]:
        """Run once at every start (spectranox-lockdown-clear.service).

        A lockdown does not outlive a restart: the firewall table and the stopped
        services come back by themselves. Two things the system itself remembers
        do not: blocked radios and NetworkManager's "networking off". When a
        lockdown was in force at the last shutdown, put those two back to what
        they were before it, then forget the lockdown."""
        if self.is_locked():
            return {"ok": True, "mode": "lockdown-clear", "acted": False}
        if not LOCKDOWN_RECORD.exists():
            return {"ok": True, "mode": "lockdown-clear", "acted": False}
        record = self._read_json(LOCKDOWN_RECORD)
        if not self.is_armed():
            snap = record.get("snapshot") if isinstance(record.get("snapshot"), dict) else {}
            self.radios_restore(snap)
            self.nm_restore(snap)
        self._remove(LOCKDOWN_RECORD, category="state")
        return self._result("lockdown-clear", acted=True)

    def _apply_doomsday(self, net: dict[str, Any], armed: dict[str, Any]) -> dict[str, Any]:
        """Every doomsday step after the arming record is written. Each step can be
        repeated safely, so an interrupted run is simply finished by running this
        again at the next start."""
        snap = armed.get("snapshot") if isinstance(armed.get("snapshot"), dict) else {}
        # 1. everything lockdown does (and the addresses go as well)
        mode = self._cut(net, snap, self._all_services(), flush=True)
        # 2. the services stay off: now, after a restart, and when something asks for them
        held = self.services_hold(self._all_services())
        armed["held"] = sorted(set(held) | {s for s in armed.get("held") or [] if isinstance(s, str)})
        # 3. devices off their drivers, then the drivers out of the kernel
        self.devices_unbind(net)
        self.modules_unload(net)
        # 4. nothing loads a network driver again; the files go (owner's choice)
        outside = self.outside_drivers()
        armed["blacklisted"] = self.modules_blacklist(net, [name for _k, _r, name in outside])
        if self.config.get("delete_driver_files", True):
            touched, kept, _deleted = self.driver_files_delete(outside)
            known = [k for k in armed.get("deleted_driver_kernels") or [] if isinstance(k, str)]
            armed["deleted_driver_kernels"] = sorted(set(known) | set(touched))
            armed["drivers_kept"] = kept
        else:
            self._depmod(self._kernels(LIB_MODULES))
        self._initramfs_refresh()
        # 5. the license
        if self.deactivate_license():
            armed["license_neutralized"] = True
        armed["firewall"] = mode
        self._check_cut(net, mode)
        return armed

    def doomsday(self, *, recovery_code: str | None = None) -> dict[str, Any]:
        """Permanent, boot-enforced lockdown. Returns the one-time recovery code
        (generated if the owner did not supply one and recovery is enabled)."""
        persistent = changes_persist()
        recovery_block: dict[str, Any] | None = None
        issued_code = None
        if self.config.get("recovery", True):
            if recovery_code is not None and str(recovery_code).strip():
                issued_code = normalize_code(recovery_code)
                if len(issued_code) < MIN_SUPPLIED_CODE:
                    return self._result(
                        "doomsday", recovery_code=None, recoverable=False, armed=False,
                        persistent=persistent, deleted_driver_kernels=[], drivers_kept=[],
                        builtin_drivers=[],
                        error=f"A recovery code of your own must have at least {MIN_SUPPLIED_CODE} "
                              "letters and digits. Nothing was changed.")
            else:
                issued_code = generate_recovery_code()
            salt = secrets.token_hex(16)
            recovery_block = {"salt": salt, "sha256": _hash_code(normalize_code(issued_code), salt)}
        net = self.detect_network()
        # A driver with no module behind it is built into the kernel: it cannot be
        # unloaded, deleted or blacklisted. Its interface is still brought down and
        # detached and the firewall still drops its traffic, but the fact is
        # reported so that no one over-claims removal.
        builtin = sorted(str(d) for d in net.get("builtin", set()) if d)
        earlier = self._read_json(LOCKDOWN_RECORD)
        if isinstance(earlier.get("snapshot"), dict) and not self.dry_run:
            snap = earlier["snapshot"]      # the state before the lockdown that is already on
        else:
            snap = self.snapshot(net)
        armed: dict[str, Any] = {
            "mode": "doomsday", "stage": "arming", "at": _utc_now(),
            "ifaces": [i["name"] for i in net.get("ifaces", [])],
            "snapshot": snap,
            "blacklisted": [], "deleted_driver_kernels": [], "drivers_kept": [],
            "driver_backup": str(DRIVER_BACKUP_DIR) if self.config.get("backup_driver_files", True) else "",
            "held": [], "license_neutralized": False, "firewall": None,
            "builtin_drivers": builtin,
            "persistent": persistent,
            "recovery": recovery_block,  # null => one-way
        }
        # 0. Arm FIRST. From here on the machine can be recovered with the code and
        #    the boot unit finishes the job if this run is cut short.
        if not self.dry_run:
            self._mkdir(ETC_DIR, category="state", mode=0o755)
            self._mkdir(VAR_DIR, category="state", mode=STATE_DIR_MODE)
            if not self._save_armed(armed):
                return self._result("doomsday", recovery_code=None, recoverable=False,
                                    armed=False, persistent=persistent,
                                    deleted_driver_kernels=[], drivers_kept=[],
                                    builtin_drivers=[],
                                    error="The arming record could not be written, so nothing "
                                          "was changed.")
            self._mkdir(RUN_DIR, category="state", mode=0o755)
            self._write(LOCKED_PATH, json.dumps({"mode": "doomsday", "at": armed["at"]}) + "\n",
                        category="state", mode=0o600)
        else:
            self._record("state", f"write {ARMED_PATH}", ran=False)
        armed = self._apply_doomsday(net, armed)
        # 6. done: the record now says what was done, and the lockdown record (if a
        #    lockdown was on) is folded into it.
        armed["stage"] = "armed"
        if not self.dry_run:
            self._save_armed(armed)
            self._remove(LOCKDOWN_RECORD, category="state")
        self.udev_reload()
        self._run(["systemctl", "enable", ENFORCE_UNIT], category="persistence")
        return self._result("doomsday", recovery_code=issued_code,
                            recoverable=recovery_block is not None, armed=True,
                            persistent=persistent,
                            deleted_driver_kernels=armed.get("deleted_driver_kernels") or [],
                            drivers_kept=armed.get("drivers_kept") or [],
                            builtin_drivers=armed.get("builtin_drivers") or [])

    def _vendor_code_ok(self, code: str | None) -> bool:
        vendor = (self.config.get("vendor_recovery_sha256") or "").strip().lower()
        norm = normalize_code(code)
        return bool(vendor and norm and hmac.compare_digest(_plain_hash(norm), vendor))

    def verify_recovery(self, code: str) -> bool:
        """True when the code matches the armed machine's recovery hash or the
        vendor master hash. Always False when recovery was disabled (one-way)."""
        armed = self._read_json(ARMED_PATH)
        block = armed.get("recovery") if isinstance(armed, dict) else None
        norm = normalize_code(code)
        if not norm:
            return False
        if isinstance(block, dict) and block.get("salt") and block.get("sha256"):
            if hmac.compare_digest(_hash_code(norm, str(block["salt"])), str(block["sha256"])):
                return True
        return self._vendor_code_ok(norm)

    def _undo_doomsday(self, armed: dict[str, Any]) -> None:
        """Every step of the way back. Each one can be repeated, so a recovery
        that is interrupted is finished by running `doomsday stop` again."""
        snap = armed.get("snapshot") if isinstance(armed.get("snapshot"), dict) else {}
        held = [s for s in armed.get("held") or [] if isinstance(s, str)]
        self.services_release(sorted(set(held) | set(self._all_services())))
        self.modules_unblacklist()
        if DRIVER_BACKUP_DIR.is_dir() or self.dry_run:
            self.driver_files_restore()
        else:
            self._depmod(self._kernels(LIB_MODULES))
        self._initramfs_refresh()
        self.firewall_flush(armed.get("firewall"))
        if LICENSE_REVOKED.exists() or self.dry_run:
            self.reactivate_license()
        self.services_restore(snap, self._all_services())
        self.radios_restore(snap)
        self.nm_restore(snap)
        self.links_restore(snap)
        self.udev_reload()

    def doomsday_stop(self, *, recovery_code: str | None = None) -> dict[str, Any]:
        """Owner recovery: undo doomsday. Needs the recovery code (or the vendor
        master code). The arming record is removed LAST, and only when the way
        back went through: until then it says "disarming", the boot unit leaves
        the machine alone, and the same command can be run again to finish."""
        if self.dry_run:
            # The plan, whatever the state: nothing is asked, checked or changed.
            self._undo_doomsday({"mode": "doomsday", "snapshot": {}, "held": [], "firewall": None})
            self._record("state", f"remove {ARMED_PATH}", ran=False)
            return self._result("doomsday-stop", disarmed=False, reboot_recommended=True)
        if not self.is_armed():
            return {"ok": False, "mode": "doomsday-stop",
                    "error": "This machine is not under doomsday lockdown."}
        armed = self._read_json(ARMED_PATH)
        if not armed:
            # The record is there but cannot be read: this is not root, or the file
            # was damaged (a power cut while it was written). Never answer "not
            # armed" here. The vendor master code still opens it.
            if not self._vendor_code_ok(recovery_code):
                return {"ok": False, "mode": "doomsday-stop", "unreadable": True,
                        "error": "The arming record cannot be read. Run this as root "
                                 "(sudo protocol doomsday stop). If it still cannot be read, "
                                 "the record is damaged and only the vendor master code lifts it."}
            armed = {"mode": "doomsday", "recovery": {}, "snapshot": {}, "held": [],
                     "driver_backup": str(DRIVER_BACKUP_DIR), "firewall": None}
        else:
            if armed.get("recovery") is None:
                return {"ok": False, "mode": "doomsday-stop", "one_way": True,
                        "error": "This doomsday lock was armed one-way (no recovery). "
                                 "Networking can only be restored by reinstalling the OS."}
            if not self.verify_recovery(recovery_code or ""):
                return {"ok": False, "mode": "doomsday-stop", "bad_code": True,
                        "error": "Recovery code is wrong; nothing changed."}
        # The code is accepted. Say so in the record before anything is undone: a
        # restart in the middle must not re-apply the lockdown on a half-restored
        # machine.
        armed["stage"] = "disarming"
        self._save_armed(armed, essential=False)
        self._remove(LOCKED_PATH, category="state")      # the cut is being lifted from here on
        self._undo_doomsday(armed)
        if not self._all_ok():
            return self._result("doomsday-stop", disarmed=False, reboot_recommended=False,
                                error="Not everything could be put back (see the list). The machine "
                                      "is no longer being locked down; run the same command again "
                                      "to finish.")
        self._remove(ARMED_PATH, category="state", essential=True)
        self._remove(LOCKDOWN_RECORD, category="state")
        snap = armed.get("snapshot") if isinstance(armed.get("snapshot"), dict) else {}
        return self._result("doomsday-stop", disarmed=self._all_ok(), reboot_recommended=True,
                            restored_known=bool(self.dry_run or snap.get("services_active") is not None))

    def enforce(self) -> dict[str, Any]:
        """Run at every boot by spectranox-doomsday-enforce.service. Re-applies the
        doomsday lockdown when armed; a no-op otherwise. A run of ``doomsday`` that
        was cut short (stage "arming") is finished here; a recovery that was cut
        short (stage "disarming") is left alone."""
        if not self.is_armed():
            return {"ok": True, "mode": "enforce", "armed": False}
        armed = self._read_json(ARMED_PATH)
        if armed.get("stage") == "disarming":
            return {"ok": True, "mode": "enforce", "armed": True, "disarming": True}
        self._mkdir(VAR_DIR, category="state", mode=STATE_DIR_MODE)
        net = self.detect_network()
        if armed.get("stage") == "arming":
            armed = self._apply_doomsday(net, armed)
            armed["stage"] = "armed"
            self._save_armed(armed, essential=False)
            return self._result("enforce", armed=True, completed=True)
        # At this point of the start-up almost nothing is running yet: a listed
        # service that is running is stopped, and all of them are held off.
        mode = self.firewall_drop()
        self.radios_off()
        self.interfaces_down(net, flush=True)
        missing = [s for s in self._all_services() if not self._dropin_path(s).exists()]
        if missing:
            self.services_hold(missing)
        for svc in self._all_services():
            rc, _out = self._ask(["systemctl", "is-active", "--quiet", svc])
            if rc == 0:
                self._run(["systemctl", "stop", svc], category="services")
        self.devices_unbind(net)
        self.modules_unload(net)
        if not MODPROBE_CONF.exists():
            self.modules_blacklist(net)
        if armed and self.config.get("delete_driver_files", True):
            # A kernel installed after arming brings its drivers along.
            touched, _kept, deleted = self.driver_files_delete(self.outside_drivers())
            if deleted:
                known = [k for k in armed.get("deleted_driver_kernels") or [] if isinstance(k, str)]
                armed["deleted_driver_kernels"] = sorted(set(known) | set(touched))
                self._save_armed(armed, essential=False)
                self._initramfs_refresh()
        self._check_cut(net, mode)
        return self._result("enforce", armed=True, completed=False)

    def netdown(self, iface: str) -> dict[str, Any]:
        """Run by the udev rule when a network interface appears. Downs (and, under
        doomsday, detaches) it while a lockdown or arming is in force; else a
        no-op. The name is used exactly as given or not at all."""
        if not (self.is_armed() or self.is_locked()):
            return {"ok": True, "mode": "netdown", "acted": False, "iface": iface}
        iface = str(iface or "")
        if "/" in iface:
            # The unit hands over the device's sysfs path (…/net/<name>).
            iface = iface.rstrip("/").rsplit("/", 1)[-1]
        if not self._valid_iface(iface):
            return {"ok": False, "mode": "netdown", "acted": False, "refused": True,
                    "error": "not an interface name", "iface": iface}
        if not (SYS_CLASS_NET / iface).exists():
            return {"ok": True, "mode": "netdown", "acted": False, "gone": True, "iface": iface}
        armed = self._read_json(ARMED_PATH) if self.is_armed() else {}
        if armed.get("stage") == "disarming" and not self.is_locked():
            return {"ok": True, "mode": "netdown", "acted": False, "iface": iface}
        self._run(["ip", "link", "set", "dev", iface, "down"], category="interfaces",
                  essential=True)
        if self.is_armed() and armed.get("stage") != "disarming":
            self._run(["ip", "addr", "flush", "dev", iface], category="interfaces")
            dev = SYS_CLASS_NET / iface / "device"
            try:
                # A virtual interface has no device behind it and nothing to detach.
                if dev.exists() and (dev / "driver").exists():
                    real = Path(os.path.realpath(dev))
                    self._write_sysfs(real / "driver" / "unbind", real.name, category="devices")
            except OSError:
                pass
        return {"ok": self._all_ok(), "mode": "netdown", "acted": True, "iface": iface}

    def status(self) -> dict[str, Any]:
        """The state as far as the caller may see it. The records are readable by
        root only; without root the flags are still visible, the details are not
        (``details`` is then False, and nothing is guessed)."""
        is_armed, is_locked = self.is_armed(), self.is_locked()
        armed = self._read_json(ARMED_PATH) if is_armed else None
        locked = self._read_json(LOCKED_PATH) if is_locked else None
        details = not ((is_armed and not armed) or (is_locked and not locked))
        return {
            "armed": is_armed,
            "locked": is_locked,
            "doomsday": armed or None,
            "lockdown": locked or None,
            "details": details,
            "recoverable": (bool(armed.get("recovery")) if armed else None),
            "stage": (armed.get("stage") if armed else None),
            "builtin_drivers": (armed.get("builtin_drivers") if armed else None),
            "carried_over": bool(not is_locked and not is_armed and LOCKDOWN_RECORD.exists()),
            "persistent": changes_persist(),
            "config_recovery": bool(self.config.get("recovery", True)),
        }

    def render_plan(self, only_failed: bool = False) -> str:
        lines = []
        last_cat = None
        for s in self.steps:
            if only_failed and (not s["ran"] or s["ok"]):
                continue
            if s["category"] != last_cat:
                lines.append(f"\n[{s['category']}]")
                last_cat = s["category"]
            mark = "would" if not s["ran"] else ("ok" if s["ok"] else
                                                 ("FAIL" if s.get("essential") else "skip"))
            line = f"  ({mark}) {s['action']}"
            if s["detail"]:
                line += f"  # {s['detail']}"
            lines.append(line)
        return "\n".join(lines).strip()


if __name__ == "__main__":  # a tiny self-check, safe: dry-run only
    import sys
    eng = Doomsday(dry_run=True, probe={"ifaces": [{"name": "eth0", "driver": "e1000e",
                   "device_id": "0000:00:19.0", "bus": "pci",
                   "device_path": "/sys/devices/pci0000:00/0000:00:19.0"}],
                   "drivers": {"e1000e"}, "loaded": {"e1000e", "cfg80211"}})
    mode = sys.argv[1] if len(sys.argv) > 1 else "doomsday"
    out = eng.doomsday() if mode == "doomsday" else eng.lockdown()
    print(eng.render_plan())
    print("\nrecovery_code (sample):", out.get("recovery_code"))
