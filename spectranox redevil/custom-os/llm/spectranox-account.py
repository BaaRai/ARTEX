#!/usr/bin/env python3
"""spectranox-account: the user's Spectranox account on this machine.

    spectranox-account status     is this system registered to an account?
    spectranox-account register   create the account (asks for e-mail, phone and a password)
    spectranox-account recover    reset a forgotten system password with a one-time code
    spectranox-account needed     exit 0 when the license screen should ask for an account
                                  (--ask: let the account service decide, not this machine's memory)

`register` and `recover` change the system password, so they need administrator rights. The
license screen runs the same steps on its "Create your account" and "Reset your password" pages.
The password is never sent: see spectranox_account.py for what leaves the machine.

What this command prints is plain words only: no exception text, no file path, no address and
nothing the account service wrote (docs/ERROR-MESSAGES.md). The detail of a fault goes to the
root-only detail log; root sees it with:  sudo env SPECTRANOX_DEBUG=1 spectranox-account <command>
"""
from __future__ import annotations

import argparse
import getpass
import importlib.util
import os
import sys
import traceback

MSG_PART_MISSING = ("spectranox-account: a part of Spectranox is missing or damaged on this computer. "
                    "Contact support.")
MSG_STOPPED = ("Something went wrong and the command stopped. Try again. "
               "If it keeps happening, contact support.")


def _part_missing():
    """One plain line and exit status 3 (a part is missing or damaged), as the other commands."""
    sys.stderr.write(MSG_PART_MISSING + "\n")
    raise SystemExit(3)


# What the command uses of the library: a library without them is damaged.
_NEEDED = ("AccountError", "status", "register", "registration_needed", "configured", "_guard",
           "MSG_NOT_SET_UP", "MSG_OFFLINE")


def _load():
    """The account library: the first copy that is there. A copy that is there but cannot be
    used (cut off by an update that was interrupted, empty, not readable) is told like a
    missing one, never with the text of the fault (a traceback)."""
    name = "spectranox_account"
    if name in sys.modules:
        return sys.modules[name]
    here = os.path.dirname(os.path.abspath(__file__))
    for base in (here, "/usr/local/lib/spectranox"):
        path = os.path.join(base, name + ".py")
        if os.path.isfile(path):
            try:
                spec = importlib.util.spec_from_file_location(name, path)
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)
                sys.modules[name] = mod
                for needed in _NEEDED:
                    getattr(mod, needed)
                return mod
            except Exception:
                sys.modules.pop(name, None)
                break
    _part_missing()


acct = _load()


def ask(prompt: str) -> str:
    try:
        return input(prompt).strip()
    except (EOFError, KeyboardInterrupt):
        print()
        raise SystemExit(130) from None


def ask_password(prompt: str = "Password: ") -> str:
    try:
        return getpass.getpass(prompt)
    except (EOFError, KeyboardInterrupt):
        print()
        raise SystemExit(130) from None


def new_password(email: str) -> str:
    while True:
        first = ask_password("New password: ")
        problem = acct.password_problem(first, ask_password("New password again: "), email)
        if not problem:
            return first
        print(problem)


def refused(exc) -> int:
    """Say why the account service or this machine refused: the sentence that belongs to the
    refusal (chosen on this machine, see spectranox_account.py), and nothing else."""
    print(exc.message)
    return 1


def need_root() -> None:
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        raise SystemExit("This changes the system password: run it with sudo.")


def cmd_status(_ns) -> int:
    st = acct.status()
    if not st["configured"]:
        print(acct.MSG_NOT_SET_UP)
        return 0
    if not st["reachable"]:
        print(st.get("problem") or acct.MSG_OFFLINE)
        print("Last known: " + ("registered" if st["registered"] else "not registered") + ".")
        return 1
    if st["registered"]:
        # The masked address, when the library took one (only a text of that shape, see
        # clean_hint): never whatever else the account service put there.
        hint = acct.clean_hint(st.get("email_hint"))
        print(f"This system is registered to the account {hint}." if hint
              else "This system is registered to an account.")
        if st.get("disabled"):
            print("The account is disabled. Contact support.")
    else:
        print("This system is not registered to an account yet. Run: sudo spectranox-account register")
    return 0


def cmd_needed(ns) -> int:
    return 0 if acct.registration_needed(ask=ns.ask) else 1


def cmd_register(ns) -> int:
    need_root()
    if not acct.configured():
        print(acct.MSG_NOT_SET_UP)
        return 1
    print("Create your Spectranox account. It resets the system password if you forget it.")
    print("Already have an account? Enter its e-mail address and its password.")
    email = ask("E-mail address: ")
    phone = ask("Phone number with country code (for example +919876543210): ")
    name = ask("Your name (optional): ")
    password = new_password(email)
    key = None
    if not acct.stored_token():
        key = ask("License key: ")
    try:
        result = acct.register(email, phone, password, name, key)
    except acct.AccountError as exc:
        return refused(exc)
    print("Account created." if result["created"] else "This system was added to your account.")
    if not ns.keep_system_password:
        done, message = acct.set_system_password(password)
        print(message if done else "Note: " + message)
    return 0


def cmd_recover(_ns) -> int:
    need_root()
    if not acct.configured():
        print(acct.MSG_NOT_SET_UP)
        return 1
    print("Reset the system password with your Spectranox account.")
    if ask("Do you already have a recovery code from support? [y/N] ").lower() not in ("y", "yes"):
        email = ask("E-mail address of your account: ")
        phone = ask("Phone number of your account, with country code: ")
        try:
            started = acct.recovery_start(email, phone)
        except acct.AccountError as exc:
            return refused(exc)
        print(started["message"])
    for _ in range(5):
        code = ask("Code: ")
        try:
            granted = acct.recovery_verify(code)
            break
        except acct.AccountError as exc:
            refused(exc)
            if exc.code not in ("wrong_code", "bad_code"):
                return 1
    else:
        return 1
    password = new_password(granted["email"])
    try:
        result = acct.recovery_complete(granted["grant"], granted["email"], password)
    except acct.AccountError as exc:
        return refused(exc)
    print(result["system_message"])
    return 0 if result["system_password"] else 1


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="spectranox-account", description="The user's Spectranox account on this machine.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status", help="is this system registered to an account?")
    needed = sub.add_parser("needed", help="exit 0 when the license screen should ask for an account")
    needed.add_argument("--ask", action="store_true",
                        help="ask the account service instead of going by what this machine remembers")
    reg = sub.add_parser("register", help="create the account, or add this system to an existing one")
    reg.add_argument("--keep-system-password", action="store_true",
                     help="do not make the account password the system password too")
    sub.add_parser("recover", help="reset a forgotten system password with a one-time code")
    ns = parser.parse_args(argv)
    guard = None
    try:
        guard = acct._guard()                         # the license library; the detail log is in it
        for needed in ("detail_log", "show_details", "load_license_state", "machine_id",
                       "valid_license_format"):
            getattr(guard, needed)                    # an empty or cut-off library has none of them
    except Exception:
        sys.stderr.write(MSG_PART_MISSING + "\n")     # missing or damaged: nothing can be logged
        return 3
    try:
        return {"status": cmd_status, "needed": cmd_needed, "register": cmd_register,
                "recover": cmd_recover}[ns.cmd](ns)
    except KeyboardInterrupt:
        print()
        return 130
    except acct.AccountError as exc:                  # a refusal nobody caught: its sentence is plain
        return refused(exc)
    except Exception as exc:                          # never a traceback on a screen
        if guard is not None:
            guard.detail_log("account", "crashed", f"spectranox-account {ns.cmd}: {type(exc).__name__}: {exc}\n"
                                                   + traceback.format_exc())
        print(MSG_STOPPED, file=sys.stderr)
        return 1
    finally:
        if guard is not None:
            guard.show_details()                      # root, with the debug switch, on a terminal


if __name__ == "__main__":
    raise SystemExit(main())
