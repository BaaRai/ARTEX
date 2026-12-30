#!/usr/bin/env python3
"""
spectranox-guard — licensing, integrity & telemetry for Spectranox OS

  boot [--gate]     Start-up checks: unseal, integrity, license (no network).
                    With --gate, a failed integrity check in "enforce" mode
                    locks the desktop.
  activate KEY      Activate a license key on this machine (online only).
  activate-tty      Text-mode activation (used when the graphical screen fails).
  restore           Re-activate a machine the license server already knows.
  recheck           Deliver queued telemetry and re-check the license online.
  status            Show license and system-file status.
  verify            Check the system files against the vendor's signed list
                    (exit 2 unless they are confirmed as original).
  report KIND       Queue and send a telemetry event.
  flush             Deliver queued telemetry.
  is-activated      Exit 0 if this machine is activated.
  gate-needed       Exit 0 if the activation screen must hold the desktop back.
  lock-notice       Show the "access locked" notice on the console.
  console-text      Put a console frozen on a picture back in text mode.
  machine-id        Print this machine's anonymous id.

Standard library only; signature checks use the `openssl` command.

What these commands print is read by users (a terminal, the start-up screen, the system
journal). It is plain words only: no exception text, no file path of the OS, no address, no
key, id or hash (docs/ERROR-MESSAGES.md). The detail of a fault goes to the root-only detail
log; root sees it on the terminal with:  sudo env SPECTRANOX_DEBUG=1 spectranox-guard <command>
"""

from __future__ import annotations

import argparse
import fcntl
import importlib.util
import os
import shutil
import struct
import subprocess
import sys
import traceback
from pathlib import Path

MSG_PART_MISSING = ("spectranox-guard: a part of Spectranox is missing or damaged on this computer. "
                    "Contact support.")
MSG_UNEXPECTED = "Something went wrong. Please try again. If it keeps happening, contact support."
MSG_STOPPED = "Something went wrong and the command stopped. If it keeps happening, contact support."
MSG_SUDO = "Run this command with sudo."
MSG_SUDO_LICENSE = "Run this command with sudo to see the license of this computer."

_CANDIDATES = [
    Path("/usr/local/lib/spectranox/spectranox_guard.py"),
    Path(__file__).resolve().parent / "spectranox_guard.py",
    Path("/workspace/llm/spectranox_guard.py"),
]


# What the command uses of the library before anything else: a library without them is damaged.
_NEEDED = ("RUN_DIR", "VERSION", "load_config", "license_status", "verify_integrity", "detail_log",
           "show_details", "debug_details", "INTEGRITY_CHANGED_CODES", "MSG_NOT_CHECKED")


def _part_missing():
    """One plain line and exit status 3. Nothing can be logged: the detail log is in the
    library that could not be loaded."""
    sys.stderr.write(MSG_PART_MISSING + "\n")
    sys.exit(3)


def _load_guard():
    """The guard library: the first copy that is there. A copy that is there but cannot be used
    (cut off by an update that was interrupted, empty, not readable) is told like a missing
    one, never with the text of the fault: a traceback would show on the start-up console,
    in the system journal and in a terminal."""
    for path in _CANDIDATES:
        try:
            if not path.is_file():
                continue
            spec = importlib.util.spec_from_file_location("spectranox_guard", str(path))
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)  # type: ignore[union-attr]
            for name in _NEEDED:
                getattr(mod, name)
            return mod
        except Exception:
            break
    _part_missing()


g = _load_guard()

try:
    LOCK_FLAG = g.RUN_DIR.parent / "spectranox-guard-locked"      # /run/spectranox-guard-locked
    LOCK_NOTICE = g.RUN_DIR / "lock-notice.txt"
except Exception:
    _part_missing()


def _print(line: str = "") -> None:
    sys.stdout.write(line + "\n")
    sys.stdout.flush()


def _is_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


def _fault(code: str, what: str, exc: BaseException | None = None) -> None:
    """The detail of a fault, for root only (the detail log). Nothing is printed."""
    detail = what if exc is None else f"{what}: {type(exc).__name__}: {exc}"
    g.detail_log("guard", code, detail)


def _files(count: int) -> str:
    return "1 system file does" if count == 1 else f"{count} system files do"


def _integrity_line(integ: dict) -> str:
    """One plain sentence about the system files. Never the name of a file, never a reason
    made from an exception: the number of files and what to do."""
    if integ.get("ok"):
        return "This copy of the system is original and unchanged."
    bad = len(integ.get("mismatches") or []) + len(integ.get("missing") or [])
    if bad:
        return (f"This copy of the system has been changed: {_files(bad)} not match the original copy. "
                "Use a fresh, original copy of Spectranox Security OS.")
    if integ.get("code") in g.INTEGRITY_CHANGED_CODES:
        return ("This copy of the system has been changed: the vendor signature on the list of system "
                "files does not match. Use a fresh, original copy of Spectranox Security OS.")
    # The check could not be done (the vendor's list or its signature is missing or cannot be
    # read, or the checking program is missing): that is not "changed", and it is not said so.
    return str(integ.get("reason") or g.MSG_NOT_CHECKED) + " Contact support."


def _license_line(lic: dict, state: dict) -> str:
    """One plain line about the license: no key, no part of its hash."""
    status = lic.get("status")
    if lic.get("hidden"):
        return MSG_SUDO_LICENSE
    if status == "active":
        since = str(state.get("activated") or "")[:10]
        return "active" + (f" (activated on {since})" if g._parse_day(since) else "")
    if status == "unlicensed":
        return "not activated"
    day = str(state.get("expires") or "")[:10]
    expired = f"expired on {day}" if g._parse_day(day) else "expired"
    if status == "expired":
        return expired
    if status == "stale":
        return "on hold (this computer has been offline for too long; connect to the internet)"
    # No longer valid. Why is chosen by the code alone: the words kept in the license record
    # are never printed, and neither is a setting such as the number of days allowed offline.
    return {"revoked_by_vendor": "no longer valid (revoked by the vendor)",
            "no_longer_exists": "no longer valid (the activation server does not know it any more)",
            "device_limit": "not active (the key is used on as many computers as the plan allows)",
            "device_removed": "not active (this computer was removed from the license)",
            "expired": "no longer valid (" + expired + ")"}.get(str(lic.get("code")), "no longer valid")


def _run(cmd: list[str], timeout: int = 20) -> int:
    try:
        return subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              timeout=timeout).returncode
    except (OSError, subprocess.TimeoutExpired):
        return 1


# --------------------------------------------------------------------------- #
# boot
# --------------------------------------------------------------------------- #

def cmd_boot(args: argparse.Namespace) -> int:
    """Start-up checks. Does no network I/O, so it can never delay the boot:
    anything to report is queued and sent once the machine is online."""
    # These lines go to the system journal, which the desktop user may read: short and plain.
    # What was found (the reason, the names of the files) is in the root-only detail log,
    # written by the check itself.
    cfg = g.load_config()
    _print(f"Spectranox Guard {g.VERSION} - start-up checks")

    if g.mark_unseal_if_first_boot(cfg, defer=True):
        _print("  first start  : this system starts on this computer for the first time (report waiting to be sent)")

    integ = g.verify_integrity()
    if integ["ok"]:
        _print(f"  system files : original ({integ['checked']} files checked)")
    else:
        _print(f"  system files : NOT CONFIRMED - {integ['reason']} "
               f"(changed: {len(integ['mismatches'])}, missing: {len(integ['missing'])})")
        g.report_event("integrity_mismatch", {
            "code": integ.get("code"),
            "reason": integ["reason"],
            "signature_ok": integ["signature_ok"],
            "mismatches": integ["mismatches"][:50],
            "missing": integ["missing"][:50],
        }, cfg, defer=True)

    lic = g.license_status(cfg)
    _print(f"  license      : {_license_line(lic, g.load_license_state() or {})}")

    if args.gate:
        block = cfg.get("tamper_mode") == "enforce" and not integ["ok"]
        try:
            if block:
                g.RUN_DIR.mkdir(parents=True, exist_ok=True)
                LOCK_NOTICE.write_text(_lock_text(integ), encoding="utf-8")
                LOCK_FLAG.write_text("locked\n", encoding="utf-8")
                _print("  start-up     : LOCKED - the desktop will not start, because the system files "
                       "are not confirmed as original")
            elif LOCK_FLAG.exists():
                LOCK_FLAG.unlink()
        except OSError as exc:
            _fault("lock_not_set", f"the lock ({LOCK_FLAG}, {LOCK_NOTICE}) could not be "
                                   f"{'set' if block else 'taken away'}", exc)
            _print("  start-up     : the lock could not be " + ("set" if block else "taken away")
                   + " on this computer")
    return 0 if integ["ok"] else 1


def _lock_text(integ: dict | None = None) -> str:
    """The notice shown instead of the desktop. Fixed words: no reason made from an exception
    and no file name (they are in the root-only detail log). It says "changed" only when the
    check found a change; a check that could not be done is told as that."""
    integ = integ or {}
    changed = bool(integ.get("mismatches") or integ.get("missing")
                   or integ.get("code") in g.INTEGRITY_CHANGED_CODES)
    why = ("    This copy of the system has been changed, so it will not\n"
           "    start.\n\n" if changed else
           "    This copy of the system could not be confirmed as original,\n"
           "    so it will not start.\n\n")
    return (
        "\n"
        "  ============================================================\n"
        "    SPECTRANOX SECURITY OS - ACCESS LOCKED\n"
        "  ============================================================\n"
        + why +
        "    Use a fresh, original copy of Spectranox Security OS.\n"
        f"    Help   : {g.load_config().get('support_url') or 'contact support'}\n"
        "  ============================================================\n\n"
    )


def cmd_lock_notice(_args: argparse.Namespace) -> int:
    """Take the boot animation down and show why the desktop is not starting."""
    if not LOCK_FLAG.exists():
        return 0
    try:
        text = LOCK_NOTICE.read_text(encoding="utf-8")
    except OSError as exc:
        _fault("lock_notice_unreadable", f"the notice {LOCK_NOTICE} could not be read", exc)
        text = _lock_text()
    if shutil.which("plymouth") and _run(["plymouth", "--ping"]) == 0:
        _run(["plymouth", "quit"])
    if shutil.which("chvt"):
        _run(["chvt", "1"])
    for dev in ("/dev/tty1", "/dev/console"):
        try:
            with open(dev, "w", encoding="utf-8") as tty:
                tty.write(text)
        except OSError:
            continue
    return 0


# --------------------------------------------------------------------------- #
# licensing
# --------------------------------------------------------------------------- #

def cmd_activate(args: argparse.Namespace) -> int:
    res = g.activate_license(args.key)
    _print(res["reason"])
    return 0 if res["ok"] else 1


def cmd_restore(_args: argparse.Namespace) -> int:
    res = g.restore_activation()
    _print(res["reason"])
    return 0 if res["ok"] else 1


def cmd_console_text(_args: argparse.Namespace) -> int:
    """Put the console in front back in text mode if no program is in charge of it.

    The kernel ignores every request to switch consoles while the one in front
    is in graphics mode with nobody controlling it: the state a boot animation
    leaves when it keeps its last frame, or an X server that died. A display
    manager started then waits forever for its own console. Does nothing when
    a program (an X server, the animation) is in charge.
    """
    kd_getmode, kd_setmode, kd_text, kd_graphics = 0x4B3B, 0x4B3A, 0, 1
    vt_getmode, vt_auto = 0x5601, 0
    try:
        fd = os.open("/dev/tty0", os.O_RDWR | os.O_NOCTTY)
    except OSError:
        return 0
    try:
        mode = struct.unpack("i", fcntl.ioctl(fd, kd_getmode, bytes(4)))[0]
        owner = fcntl.ioctl(fd, vt_getmode, bytes(8))[0]        # struct vt_mode: first byte is the mode
        if mode == kd_graphics and owner == vt_auto:
            fcntl.ioctl(fd, kd_setmode, kd_text)
    except OSError:
        pass
    finally:
        os.close(fd)
    return 0


def cmd_activate_tty(_args: argparse.Namespace) -> int:
    """Plain-text activation for when the graphical screen cannot be shown."""
    if g.is_activated():
        return 0
    _print("\n  SPECTRANOX SECURITY OS - ACTIVATION\n  " + "=" * 36)
    _print("  The graphical activation screen could not be shown.")
    cfg = g.load_config()
    _print(f"  Where to find your key: {cfg.get('license_url') or '-'}")
    _print(f"  Help: {cfg.get('support_url') or '-'}   Device ID: {g.machine_id()}\n")
    while not g.is_activated():
        # have_network() asks only Spectranox's own two hosts. "Not connected" would be untrue
        # on a network that has internet and blocks them, so the line says what is known.
        online = g.have_network()
        _print("  Internet: connected" if online else
               "  Internet: the activation service cannot be reached from here. Connect to the internet "
               "(choice 2),\n  or try another network, for example a phone hotspot.")
        if online and _restored():
            _print("  This device is already activated.")
            break
        _print("  [1] Enter license key   [2] Network setup   [3] Power off")
        try:
            choice = input("  > ").strip()
        except (EOFError, KeyboardInterrupt):
            return 1
        if choice == "1":
            try:
                key = input(f"  License key ({g.KEY_PATTERN}): ").strip()
            except (EOFError, KeyboardInterrupt):
                return 1
            try:
                res = g.activate_license(key)
            except Exception as exc:              # the prompt must come back, with plain words
                _fault("crashed", "text-mode activation\n" + traceback.format_exc(), exc)
                res = {"ok": False, "reason": MSG_UNEXPECTED}
            _print("  " + str(res.get("reason") or MSG_UNEXPECTED) + "\n")
        elif choice == "2":
            tool = shutil.which("nmtui")
            if tool:
                subprocess.call([tool])
            else:
                _print("  No network tool available; plug in a network cable.\n")
        elif choice == "3":
            subprocess.call(["systemctl", "poweroff"])
            return 1
    _print("  Activated. Starting Spectranox Security OS...")
    return 0


def _restored() -> bool:
    try:
        return bool(g.restore_activation()["ok"])
    except Exception as exc:
        _fault("crashed", "asking whether this device is known\n" + traceback.format_exc(), exc)
        return False


def cmd_is_activated(_args: argparse.Namespace) -> int:
    lic = g.license_status()
    if lic.get("hidden"):                             # not "no": this user may not look
        sys.stderr.write(MSG_SUDO_LICENSE + "\n")
    return 0 if lic["activated"] else 1


def cmd_gate_needed(_args: argparse.Namespace) -> int:
    """Exit 0 when the activation screen must be shown, 1 when it is not needed."""
    return 0 if g.activation_required() else 1


def cmd_recheck(_args: argparse.Namespace) -> int:
    """Run whenever the network comes up: send what is queued, re-check the license."""
    if not _is_root() and g.license_store_hidden():
        # The license and the waiting reports are root's: "not activated, 0 waiting" would be untrue.
        _print(MSG_SUDO)
        return 1
    cfg = g.load_config()
    flushed = g.flush_outbox(cfg)
    res = g.recheck_license(cfg)
    lic = g.license_status(cfg)                       # what the record says now (no network)
    if lic.get("status") != res.get("status"):        # the new verdict could not be saved
        lic = {"status": res.get("status"), "code": res.get("code")}
    _print(f"reports: sent {flushed.get('sent', 0)}, waiting {flushed.get('remaining', 0)}; "
           f"license: {_license_line(lic, g.load_license_state() or {})}"
           + (" (checked online)" if res.get("checked") else ""))
    if res.get("changed") and res["status"] == "revoked":
        g.flush_outbox(cfg)
        if cfg.get("license_mode") == "enforce":
            # End the session now and bring the activation screen back.
            _run(["systemctl", "--no-block", "start", "spectranox-regate.service"])
    return 0


# --------------------------------------------------------------------------- #
# status / verify / telemetry
# --------------------------------------------------------------------------- #

def cmd_status(_args: argparse.Namespace) -> int:
    """What every user may know: the version, whether the license is active, whether the system
    files are original. No address, no key or part of its hash, no device id, no setting that
    says how strict the checks are. Root sees those with the debug switch."""
    cfg = g.load_config()
    lic = g.license_status(cfg)
    state = g.load_license_state() or {}
    integ = g.verify_integrity()
    reachable = g.have_network(cfg)
    _print(f"Spectranox Security OS {g.os_version(cfg)}")
    _print(f"  License            : {_license_line(lic, state)}")
    _print(f"  System files       : {_integrity_line(integ)}")
    _print("  Activation service : " + ("can be reached" if reachable
                                        else "cannot be reached from here right now"))
    if _is_root():
        waiting = g._outbox_count()
        _print(f"  Reports            : {waiting} waiting to be sent")
    _print("  Device ID          : shown by 'spectranox-guard machine-id' (support may ask for it)")
    if g.debug_details():
        for name, value in (
            ("guard version", g.VERSION), ("device id", g.machine_id()),
            ("activation server", cfg.get("firebase_db_url") or "(none)"),
            ("license record", f"{str(state.get('key_hash', ''))[:12]}..., since {state.get('activated')}"
                               if state else "(none)"),
            ("license", f"{lic['status']} ({lic.get('code')})"),
            ("activation", f"{'required' if cfg.get('require_activation', True) else 'not required'}"
                           f", revocation mode: {cfg.get('license_mode')}"),
            ("integrity", f"{integ.get('code')} (mode: {cfg.get('tamper_mode')})"),
        ):
            sys.stderr.write(f"detail: {name}: {value}\n")
    return 0


def cmd_verify(_args: argparse.Namespace) -> int:
    """Says whether this copy is original. Which files differ is not printed: it is in the
    root-only detail log, and root sees it here with the debug switch."""
    integ = g.verify_integrity()
    # The number is said only when the files were really compared with a confirmed or at least
    # readable list and the answer is about them: "2 checked" above "could not be checked"
    # would be two answers.
    if integ.get("ok") or integ.get("mismatches") or integ.get("missing"):
        _print(f"System files checked: {integ['checked']}")
    _print(_integrity_line(integ))
    if g.debug_details():
        for p in integ["mismatches"]:
            sys.stderr.write(f"detail: changed: {p}\n")
        for p in integ["missing"]:
            sys.stderr.write(f"detail: missing: {p}\n")
    return 0 if integ["ok"] else 2


def cmd_report(args: argparse.Namespace) -> int:
    detail = {}
    for kv in args.detail or []:
        if "=" in kv:
            k, v = kv.split("=", 1)
            detail[k] = v
    res = g.report_event(args.kind, detail)
    if res["delivered"]:
        _print(f"The report '{args.kind}' was sent.")
        return 0
    if not res.get("spooled"):                        # not stored at all: "waiting" would be untrue
        _print("The report could not be stored on this computer." + ("" if _is_root() else " " + MSG_SUDO))
        return 1
    _print(f"The report '{args.kind}' is waiting to be sent.")
    return 0


def cmd_flush(_args: argparse.Namespace) -> int:
    if not _is_root() and g.license_store_hidden():   # the waiting reports are root's: "0 waiting" would be untrue
        _print(MSG_SUDO)
        return 1
    res = g.flush_outbox()
    _print(f"Reports sent: {res.get('sent', 0)}. Still waiting: {res.get('remaining', 0)}."
           + (" Another program is sending reports right now." if res.get("busy") else ""))
    return 0


def cmd_unseal(_args: argparse.Namespace) -> int:
    if g._load_state().get("unsealed"):
        _print("The first start of this system was already reported.")
        return 0
    if g.mark_unseal_if_first_boot():
        _print("The first start of this system is noted; the report is waiting to be sent.")
        return 0
    # Nothing was stored (the store is root's, or the disk is full): "already" would be untrue.
    _print("The first start could not be noted on this computer." + ("" if _is_root() else " " + MSG_SUDO))
    return 1


def cmd_machine_id(_args: argparse.Namespace) -> int:
    _print(g.machine_id())
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="spectranox-guard",
                                description="License and system-file checks of Spectranox Security OS")
    sub = p.add_subparsers(dest="cmd", required=True)

    b = sub.add_parser("boot", help="start-up checks of the system files and the license")
    b.add_argument("--gate", action="store_true", help="lock the desktop when configured to")
    b.set_defaults(func=cmd_boot)

    a = sub.add_parser("activate", help="activate a license key on this machine")
    a.add_argument("key")
    a.set_defaults(func=cmd_activate)

    r = sub.add_parser("report", help="send a report to the vendor (kept until it can be sent)")
    r.add_argument("kind")
    r.add_argument("--detail", action="append", metavar="K=V")
    r.set_defaults(func=cmd_report)

    for name, func, text in (
        ("activate-tty", cmd_activate_tty, "text-mode activation"),
        ("restore", cmd_restore, "re-activate a machine the server already knows"),
        ("recheck", cmd_recheck, "send waiting reports and re-check the license online"),
        ("status", cmd_status, "show the license and system-file status"),
        ("verify", cmd_verify, "check that the system files are original"),
        ("flush", cmd_flush, "send waiting reports"),
        ("unseal", cmd_unseal, "note the first start of this system"),
        ("machine-id", cmd_machine_id, "print the anonymous device id"),
        ("is-activated", cmd_is_activated, "exit 0 if activated"),
        ("gate-needed", cmd_gate_needed, "exit 0 if the activation screen must show"),
        ("lock-notice", cmd_lock_notice, "show the access-locked notice"),
        ("console-text", cmd_console_text, "put a console frozen on a picture back in text mode"),
    ):
        sub.add_parser(name, help=text).set_defaults(func=func)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except KeyboardInterrupt:
        return 130
    except Exception as exc:                          # never a traceback on a screen
        _fault("crashed", f"spectranox-guard {args.cmd}\n" + traceback.format_exc(), exc)
        sys.stderr.write(MSG_STOPPED + "\n")
        return 1
    finally:
        g.show_details()                              # root, with the debug switch, on a terminal


if __name__ == "__main__":
    raise SystemExit(main())
