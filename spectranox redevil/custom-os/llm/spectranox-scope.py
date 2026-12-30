#!/usr/bin/env python3
"""spectranox-scope: the scope policy command and the tool shim of Spectranox OS.

As a command:
  spectranox-scope check TARGET...      print allowed|blocked for each target (exit 3 if any blocked)
  spectranox-scope status               show the target rules your license applies
  spectranox-scope exec TOOL [ARGS...]  check the command line, then run the tool

As a shim: when this file is run through a link whose name is not spectranox-scope (for example
/usr/local/bin/nmap -> spectranox-scope), the link name is the tool. The command line is checked
against the effective policy in the control state file and the real program is run with the
arguments unchanged. A denied command exits 126. Any internal error runs the real tool (fail
open), so a broken policy never breaks the tools.

The fast path (policy open with no block rule, or enforcement "ai") reads one JSON file and
execs the real tool: no DNS lookup and no policy module import.
"""

import importlib.util
import os
import sys

SCOPE_NAMES = ("spectranox-scope", "spectranox-scope.py")
DEFAULT_CONTROL_VAR = "/var/lib/spectranox"
DEFAULT_CONTROL_RUN = "/run/spectranox/control"
DEFAULT_OFF_FILE = "/etc/spectranox/scope-shims.off"
FALLBACK_DIRS = ("/usr/bin", "/usr/sbin", "/bin", "/sbin")
STATE_MAX_BYTES = 8 * 1024 * 1024
VIOLATION_TIMEOUT = 0.5
EXIT_CHECK_BLOCKED = 3
EXIT_DENIED = 126
EXIT_NOT_FOUND = 127
STATUS_RULES_SHOWN = 20

DENY_HINT = "See what is permitted: spectranox-scope status"

# What a user is told when this command itself does not work (docs/ERROR-MESSAGES.md): a fixed plain
# sentence. The path of the state file and the system's own error text go to the root-only detail
# log through _detail(), never to the terminal.
MSG_NO_RULES = "No target rules of your license are stored on this computer. Nothing is blocked right now."
MSG_RULES_UNREADABLE = "The target rules of your license could not be read. Nothing is blocked right now."
MSG_CANNOT_CHECK = "The target rules cannot be checked on this computer right now. Restart the computer and try again."
MSG_CHECKS_OFF = "Target checks for tools are switched off on this computer."
MSG_STOPPED = "spectranox-scope: something went wrong and the command stopped. Try again."
MSG_RULES_WRONG_FORM = ("A part of the target rules of your license has a wrong form and is not used. "
                        "To see what a target gets, type: spectranox-scope check TARGET")
MSG_NOT_STARTED = "this program could not be started."


def _detail(code: str, detail: str = "") -> None:
    """Keep the detail of a fault for root. Loads the guard library only now (the shims' fast
    path never needs it). Never raises, never prints."""
    try:
        _load_sibling("spectranox_guard").detail_log("scope", code, detail)
    except Exception:
        pass


def _load_sibling(name: str):
    """Load a Spectranox runtime module by file path, once per process."""
    if name in sys.modules:
        return sys.modules[name]
    here = os.path.dirname(os.path.abspath(__file__))
    for base in (here, "/usr/local/lib/spectranox", os.path.join(here, "..", "..", "llm"), "/workspace/llm"):
        path = os.path.join(base, name + ".py")
        if os.path.isfile(path):
            spec = importlib.util.spec_from_file_location(name, path)
            mod = importlib.util.module_from_spec(spec)
            try:
                spec.loader.exec_module(mod)
                sys.modules[name] = mod
            except BaseException:
                sys.modules.pop(name, None)
                raise
            return mod
    raise ImportError(f"Spectranox module not found: {name}")


def state_path() -> str:
    base = os.environ.get("SPECTRANOX_CONTROL_VAR") or DEFAULT_CONTROL_VAR
    return os.path.join(base, "control", "state.json")


def socket_path() -> str:
    base = os.environ.get("SPECTRANOX_CONTROL_RUN") or DEFAULT_CONTROL_RUN
    return os.path.join(base, "control.sock")


def off_file() -> str:
    return os.environ.get("SPECTRANOX_SCOPE_OFF_FILE") or DEFAULT_OFF_FILE


def read_policy() -> dict:
    """state["policy"]["effective"] from the state file. Raises on a missing or corrupt file."""
    import json

    with open(state_path(), "rb") as handle:
        data = handle.read(STATE_MAX_BYTES + 1)
    if len(data) > STATE_MAX_BYTES:
        raise ValueError("state file is too large")
    state = json.loads(data.decode("utf-8"))
    policy = state["policy"]["effective"]
    if not isinstance(policy, dict):
        raise ValueError("policy.effective is not an object")
    return policy


def is_fast_path(policy: dict) -> bool:
    """True when the shims need not check anything: enforcement "ai", or open with no block rule."""
    if policy.get("enforcement") == "ai":
        return True
    mode = policy.get("mode")
    return (mode is None or mode == "" or mode == "open") and not policy.get("block")


def _own_realpath() -> str:
    return os.path.realpath(os.path.abspath(__file__))


def find_real(tool: str):
    """The first executable named tool on PATH (then the system folders) that is not this shim."""
    own = _own_realpath()
    if os.sep in tool:
        if os.path.isfile(tool) and os.access(tool, os.X_OK) and os.path.realpath(tool) != own:
            return tool
        return None
    folders = [d for d in os.environ.get("PATH", "").split(os.pathsep) if d]
    folders += [d for d in FALLBACK_DIRS if d not in folders]
    for folder in folders:
        candidate = os.path.join(folder, tool)
        try:
            if not (os.path.isfile(candidate) and os.access(candidate, os.X_OK)):
                continue
            if os.path.realpath(candidate) == own:
                continue
        except OSError:
            continue
        return candidate
    return None


def report_violation(tool: str, target: str, rule, mode: str) -> None:
    """Hand one telemetry.violation line to the control daemon. Best effort, at most 0.5 s."""
    try:
        import json
        import socket

        line = json.dumps({"op": "telemetry.violation",
                           "args": {"tool": tool, "target": target, "rule": rule, "mode": mode}})
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            client.settimeout(VIOLATION_TIMEOUT)
            client.connect(socket_path())
            client.sendall(line.encode("utf-8") + b"\n")
        finally:
            client.close()
    except Exception:
        pass


def _effective_mode(policy: dict) -> str:
    mode = policy.get("mode")
    if mode is None or mode == "":
        return "blocklist" if policy.get("block") else "open"
    if isinstance(mode, str) and mode in ("open", "blocklist", "allowlist"):
        return mode
    return "allowlist"


def _deny(tool: str, decision, policy: dict) -> int:
    sys.stderr.write(f"spectranox: blocked by license policy: {decision.reason}\n")
    sys.stderr.write(DENY_HINT + "\n")
    sys.stderr.flush()
    report_violation(tool, decision.target, decision.rule, _effective_mode(policy))
    return EXIT_DENIED


def _exec(real: str, argv: list, tool: str) -> int:
    try:
        sys.stdout.flush()
        sys.stderr.flush()
    except Exception:
        pass
    try:
        os.execv(real, argv)
    except OSError as exc:
        _detail("not_started", f"{tool}: {real} could not be run: {type(exc).__name__}: {exc}")
        sys.stderr.write(f"{tool}: {MSG_NOT_STARTED}\n")
        return EXIT_DENIED
    return EXIT_DENIED  # not reached


def _decide(tool: str, args: list):
    """(decision, policy) when the command must be refused, else None. May raise (fail open)."""
    if os.path.exists(off_file()):
        return None
    policy = read_policy()
    if is_fast_path(policy):
        return None
    policy_module = _load_sibling("spectranox_policy")
    resolver = policy_module.cached_resolver()
    decision = policy_module.check_command(list(args), policy, tool, resolver=resolver)
    if decision.allowed:
        return None
    return decision, policy


def shim_main(tool: str, argv: list) -> int:
    """Run as the shim for tool; argv is the full argument vector, passed on unchanged."""
    try:
        real = find_real(tool)
    except Exception:
        real = None
    if real is None:
        sys.stderr.write(f"{tool}: command not found\n")
        return EXIT_NOT_FOUND
    try:
        refused = _decide(tool, argv[1:])
    except Exception:
        refused = None  # fail open: a broken policy must never break the tool
    if refused is not None:
        decision, policy = refused
        return _deny(tool, decision, policy)
    return _exec(real, list(argv), tool)


# ----------------------------------------------------------------------------- the command

USAGE = """usage: spectranox-scope check TARGET...
       spectranox-scope status
       spectranox-scope exec TOOL [ARGS...]

check   print allowed or blocked for each target (exit 0 when all are allowed, 3 otherwise)
status  show the target rules your license applies
exec    check the command line against the policy, then run TOOL with ARGS
"""


def _policy_or_default():
    """(policy, problem). With a problem the policy is the open default and the problem is one
    fixed plain sentence; where the rules are kept and why they could not be read is in the
    detail log."""
    try:
        return read_policy(), ""
    except FileNotFoundError:
        return {}, MSG_NO_RULES
    except Exception as exc:
        _detail("unreadable", f"the policy state {state_path()} cannot be read: {type(exc).__name__}: {exc}")
        return {}, MSG_RULES_UNREADABLE


def cmd_check(targets: list) -> int:
    if not targets:
        sys.stderr.write("spectranox-scope check: give at least one target\n")
        return 2
    policy, problem = _policy_or_default()
    if problem:
        sys.stderr.write(f"spectranox-scope: {problem}\n")
    try:
        policy_module = _load_sibling("spectranox_policy")
    except Exception as exc:
        _detail("part_not_loaded", f"the policy module cannot be loaded: {type(exc).__name__}: {exc}")
        sys.stderr.write(f"spectranox-scope: {MSG_CANNOT_CHECK}\n")
        return 1
    resolver = policy_module.cached_resolver()
    any_blocked = False
    for target in targets:
        decision = policy_module.check_target(target, policy, resolver=resolver)
        word = "allowed" if decision.allowed else "blocked"
        any_blocked = any_blocked or not decision.allowed
        print(f"{word}  {target}  {decision.reason}")
    return EXIT_CHECK_BLOCKED if any_blocked else 0


def _yes_no(value) -> str:
    return "yes" if value else "no"


def _rule_list(value, wrong: list) -> list:
    """The rules of one list as texts. A value that is no list (a number, a text, an object)
    is not a rule list: the check uses nothing of it, so status shows nothing of it and says
    so, where it used to stop with "something went wrong"."""
    if value is None:
        return []
    if isinstance(value, str):
        return [value]              # one rule written without a list: the check uses it as one rule
    if not isinstance(value, (list, tuple)):
        wrong.append(type(value).__name__)
        return []
    out = []
    for item in value:
        if isinstance(item, str):
            out.append(item)
        elif item is not None:
            wrong.append(type(item).__name__)
    return out


def cmd_status() -> int:
    policy, problem = _policy_or_default()
    wrong: list = []
    allow = _rule_list(policy.get("allow"), wrong)
    block = _rule_list(policy.get("block"), wrong)
    invalid = _rule_list(policy.get("invalid"), [])
    if wrong and not problem:
        _detail("rules_wrong_form", "rule lists of the policy have a wrong form: " + ", ".join(wrong[:20]))
        problem = MSG_RULES_WRONG_FORM
    mode = _effective_mode(policy)
    enforcement = policy.get("enforcement") or ("ai" if mode == "open" else "tools")
    allow_private = policy.get("allow_private") is not False
    print("Target rules of your license")
    if problem:
        print(f"  note: {problem}")
    print(f"  mode: {mode}")
    print(f"  enforcement: {enforcement}")
    print(f"  private addresses permitted: {_yes_no(allow_private)}")
    print(f"  violations reported: {_yes_no(policy.get('report_violations'))}")
    print(f"  allow rules: {len(allow)}")
    print(f"  block rules: {len(block)}")
    if invalid:
        print(f"  rules ignored as invalid: {len(invalid)}")
    note = policy.get("note")
    if isinstance(note, str) and note.strip():
        print(f"  message from your license: {note.strip()}")
    for title, rules in (("Permitted targets", allow), ("Blocked targets", block)):
        if not rules:
            continue
        shown = rules[:STATUS_RULES_SHOWN]
        suffix = f" (first {len(shown)} of {len(rules)})" if len(rules) > len(shown) else ""
        print(f"{title}{suffix}:")
        for rule in shown:
            print(f"  {rule}")
    if mode == "allowlist":
        print("Only the permitted targets" + (" and private addresses" if allow_private else "")
              + " may be scanned.")
    if os.path.exists(off_file()):
        print(MSG_CHECKS_OFF)
    return 0


def cmd_exec(args: list) -> int:
    if not args:
        sys.stderr.write("spectranox-scope exec: give the tool to run\n")
        return 2
    tool, tool_args = args[0], args[1:]
    name = os.path.basename(tool)
    try:
        real = find_real(tool)
    except Exception:
        real = None
    if real is None:
        sys.stderr.write(f"{name}: command not found\n")
        return EXIT_NOT_FOUND
    try:
        refused = _decide(name, tool_args)
    except Exception:
        refused = None  # fail open, as the shims do
    if refused is not None:
        decision, policy = refused
        return _deny(name, decision, policy)
    return _exec(real, [tool] + list(tool_args), name)


def main(argv=None) -> int:
    argv = list(sys.argv if argv is None else argv)
    invoked = os.path.basename(argv[0]) if argv and argv[0] else SCOPE_NAMES[0]
    if invoked not in SCOPE_NAMES:
        return shim_main(invoked, argv)
    if len(argv) < 2 or argv[1] in ("-h", "--help", "help"):
        sys.stdout.write(USAGE)
        return 0 if len(argv) >= 2 else 2
    command, rest = argv[1], argv[2:]
    if command == "exec":
        return cmd_exec(rest)
    if command not in ("check", "status"):
        sys.stderr.write(f"spectranox-scope: unknown command {command!r}\n" + USAGE)
        return 2
    try:
        return cmd_check(rest) if command == "check" else cmd_status()
    except Exception as exc:      # never a traceback on the terminal of the command users are sent to
        _detail("stopped", f"spectranox-scope {command}: {type(exc).__name__}: {exc}")
        sys.stderr.write(MSG_STOPPED + "\n")
        return 1
    finally:
        _show_details()           # root with the debug switch on a terminal; nothing for anybody else


def _show_details() -> None:
    try:
        guard = sys.modules.get("spectranox_guard")
        if guard is not None:
            guard.show_details()
    except Exception:
        pass


if __name__ == "__main__":
    sys.exit(main())
