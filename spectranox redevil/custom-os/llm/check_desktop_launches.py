"""Dry-run saved desktop plans through the CLI policy, confirmation and launcher."""
import argparse
from collections import Counter
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

import desktop_planner as desktop
from test_spectranox_cli import cli


def check(row, guard, popen):
    plan = row["actual"]
    if not row["passed"]:
        return "wrong plan"
    action = plan["action"]
    if action == "cancel":
        return "cancelled before planning"
    request = row["turns"][-1]
    for turn in row["turns"]:
        if not guard.check_user_prompt(turn)[0]:
            return "prompt blocked"
    actionable = action in ("open_app", "visit", "search", "play")
    for allowed in (False, True):
        popen.reset_mock()
        confirm = Mock(return_value=allowed)
        player = Mock()
        player.play.return_value = "simulated player"
        with redirect_stdout(io.StringIO()):
            msg = desktop.execute(plan, request, guard, confirm, player)
        if msg.startswith("Blocked by policy.") and not (popen.called or player.play.called or confirm.called):
            print(request, msg)
            return "policy denied without launching"
        if confirm.call_count != int(actionable):
            return "approval count mismatch: " + msg
        if popen.call_count != int(actionable and allowed and action != "play"):
            return "launch count mismatch: " + msg
        if player.play.call_count != int(allowed and action == "play"):
            return "playback count mismatch: " + msg
        if popen.called:
            argv = popen.call_args.args[0]
            app = row["value"].casefold() if action == "open_app" else "browser"
            if argv[0] != "/usr/bin/" + desktop.APPS[app][0] or popen.call_args.kwargs.get("shell"):
                return "unexpected executable"
            if action == "open_app" and len(argv) != 1:
                return "unexpected app arguments"
            if action in ("visit", "search"):
                url = desktop.target_url(action, row["value"], request)
                if argv[1:] != ["--new-tab", url]:
                    return "unexpected address"
        if player.play.called:
            _, url, query, _ = player.play.call_args.args
            if query.casefold() != row["value"].casefold() or url != desktop.target_url("play", query, request):
                return "unexpected playback"
    return "approval and refusal verified" if actionable else "no launch verified"


def run(files):
    totals = Counter()
    with TemporaryDirectory() as folder, patch.object(desktop.subprocess, "Popen") as popen, \
         patch.object(desktop, "os") as guest:
        guest.name = "posix"
        guest.geteuid.return_value = 1000
        guest.access.return_value = True
        popen.return_value.wait.return_value = 0
        for path in files:
            for line in path.read_text(encoding="utf-8").splitlines():
                row = json.loads(line)
                # Each row was a separate CLI session in simulate_desktop.py.
                guard = cli.GuardrailEngine(policy_path=Path(folder) / "policy.json")
                guard.log_audit = Mock()
                try:
                    result = check(row, guard, popen)
                except ValueError as exc:
                    result = str(exc)
                totals[result] += 1
                if result not in ("approval and refusal verified", "no launch verified", "cancelled before planning",
                                  "policy denied without launching"):
                    print(row["turns"], result)
    print(dict(totals))
    return bool(set(totals) - {"approval and refusal verified", "no launch verified", "cancelled before planning",
                               "policy denied without launching"})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("files", type=Path, nargs="+")
    raise SystemExit(run(parser.parse_args().files))
