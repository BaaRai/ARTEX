#!/usr/bin/env python3
"""AstraREx is for the paid plans: the one decision, and the sentences a person reads.

Every user of every plan sees AstraREx (the Applications menu, the commands astrarex and
astrarex-audit). It starts with Security Edition and Ultimate Security Edition; on the Free
Edition, and with no usable license, it stays locked and points at the plans. The launcher
(/usr/local/bin/astrarex) asks astrarex_included() before it starts anything. The rule is the
one of remote control (spectranox_remote.remote_included).

    python3 spectranox_astrarex.py check [--json]     exit 0: included, exit 3: locked
"""
from __future__ import annotations

import json
import os
import shutil
import sys
from typing import Any

FEATURE = "astrarex"                     # the vendor's signed switch: features.astrarex
PAID_MIN_RANK = 2                        # Security Edition is rank 2, Ultimate Security Edition rank 3
EXIT_LOCKED = 3
PLANS_COMMAND = ("spectranox-settings", "--page", "plans")   # the License page of Settings, at the plans
PLANS_COMMAND_DIRS = ("/usr/local/bin", "/usr/bin")

# The sentences a person sees. Fixed: nothing from a reply or a fault is put in.
MSG_INCLUDED = "AstraREx is part of your plan."
MSG_PAID = "AstraREx comes with Security Edition and Ultimate Security Edition."
MSG_ENDED = "Your license is not active right now, so AstraREx cannot be used."
# The plan has it and the vendor switched it off for this license: there is nothing to upgrade
# to, so no plans are pointed at.
MSG_SWITCHED_OFF = "AstraREx is switched off for this license. Contact support."
MSG_SEE_PLANS = "To see the plans, type: spectranox-settings --page plans"
_NOT_INCLUDED = {"plan": MSG_PAID, "license": MSG_SWITCHED_OFF, "ended": MSG_ENDED}


def _sibling(name: str):
    import importlib.util
    if name in sys.modules:
        return sys.modules[name]
    here = os.path.dirname(os.path.abspath(__file__))
    for base in (here, "/usr/local/lib/spectranox"):
        path = os.path.join(base, name + ".py")
        if os.path.isfile(path):
            spec = importlib.util.spec_from_file_location(name, path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            sys.modules[name] = mod
            return mod
    raise ImportError(name)


def _read_entitlements() -> Any:
    """What the license of this computer gives, or None when it cannot be read right now."""
    try:
        return _sibling("spectranox_control").entitlements()
    except Exception:
        return None


def _not_included(code: str, label: str) -> dict[str, Any]:
    return {"included": False, "edition_label": label, "code": code, "reason": _NOT_INCLUDED[code]}


def astrarex_included(entitlements: Any = None) -> dict[str, Any]:
    """{"included": bool, "edition_label": str, "code": str, "reason": str}. code and reason are
    "" when it is included; otherwise code is "plan" (the plan does not have it), "license" (the
    vendor switched it off for this license) or "ended" (the license is not usable right now).

    A license that is not usable includes nothing, and a computer with no license does not have
    it. For a usable license the vendor's signed switch (features.astrarex) decides when it is
    there: only a plain yes turns it on. When the signed config says nothing, it comes with the
    editions of rank PAID_MIN_RANK and higher. Anything that cannot be read counts as "not
    included".

    `entitlements` is what spectranox_control.entitlements() answers (read here when left out)."""
    ent = _read_entitlements() if entitlements is None else entitlements
    if not isinstance(ent, dict):
        return _not_included("plan", "")
    label = str(ent.get("edition_label") or "")[:60]
    status = str(ent.get("status") or "")
    if ent.get("licensed") is not True:
        return _not_included("plan" if status in ("", "unlicensed") else "ended", label)
    feats = ent.get("features") if isinstance(ent.get("features"), dict) else {}
    rank = ent.get("edition_rank")
    paid = isinstance(rank, int) and not isinstance(rank, bool) and rank >= PAID_MIN_RANK
    said = feats.get(FEATURE)
    if said is True or (said is None and paid):
        return {"included": True, "edition_label": label, "code": "", "reason": ""}
    return _not_included("license" if said is not None and paid else "plan", label)


def points_at_plans(decision: dict) -> bool:
    """Whether another plan would help: not when the vendor switched it off for this license."""
    return decision.get("included") is not True and decision.get("code") != "license"


def locked_text(decision: dict) -> str:
    """What a person reads in the terminal when it is locked."""
    lines = [str(decision.get("reason") or MSG_PAID)]
    if points_at_plans(decision):
        lines.append(MSG_SEE_PLANS)
    return "\n".join(lines)


def plans_command() -> list[str] | None:
    """The fixed list of arguments that opens Settings at the plans, or None when Settings is not
    on this computer. Never a shell, nothing from outside in it."""
    for folder in PLANS_COMMAND_DIRS:
        path = os.path.join(folder, PLANS_COMMAND[0])
        if os.access(path, os.X_OK):
            return [path, *PLANS_COMMAND[1:]]
    found = shutil.which(PLANS_COMMAND[0])
    return [found, *PLANS_COMMAND[1:]] if found else None


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    as_json = "--json" in args
    if [a for a in args if a != "--json"] != ["check"]:
        print("Usage: spectranox_astrarex.py check [--json]", file=sys.stderr)
        return 2
    decision = astrarex_included()
    if as_json:
        print(json.dumps(decision, sort_keys=True))
    else:
        print(MSG_INCLUDED if decision["included"] else locked_text(decision))
    return 0 if decision["included"] else EXIT_LOCKED


if __name__ == "__main__":
    raise SystemExit(main())
