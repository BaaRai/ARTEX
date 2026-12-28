#!/usr/bin/env python3
"""Named multi-step automations ("macros / recipes") for Spectranox OS.

Advanced automation that runs several benign OS steps in order DETERMINISTICALLY — so a routine
like "focus mode" or "privacy mode" is reliable and does not depend on the on-device model
chaining tool calls itself. Each macro composes the existing os_actions / tool handlers; the
runner's dependencies are injected so the catalogue and routing are unit-tested without a desktop.

Hard rule: a macro only sets benign OS state, opens apps, or runs DEFENSIVE tools. It never
auto-runs an attack (an offensive tool, if present, is only *launched* — empty command, no args).
"""
from __future__ import annotations

import json
import os
import re
from typing import Any, Callable

# Each macro: user-facing aliases, a plain description, and ordered steps.
# Step kinds: customize_desktop / configure_system / desktop_control (benign OS state),
#             launch_app (open a GUI app by binary), opsec (the defensive traffic-cover switch).
# There is deliberately NO generic "run any tool" step — a macro never auto-runs an attack.
MACROS: dict[str, dict[str, Any]] = {
    "focus_mode": {
        "aliases": ["focus mode", "demo mode", "presentation mode", "deep work", "focus"],
        "desc": "Dark mode on, notifications silenced, and the screen kept awake — for a demo or focused work.",
        "steps": [
            ("customize_desktop", {"setting": "dark_mode", "value": "on"}),
            ("configure_system", {"setting": "do_not_disturb", "value": "on"}),
            ("configure_system", {"setting": "keep_awake", "value": "on"}),
        ],
    },
    "wind_down": {
        "aliases": ["wind down", "end of day", "finish up", "relax mode", "done for the day"],
        "desc": "Light mode, notifications back on, stop keeping the screen awake, and lock the screen.",
        "steps": [
            ("customize_desktop", {"setting": "light_mode", "value": "on"}),
            ("configure_system", {"setting": "do_not_disturb", "value": "off"}),
            ("configure_system", {"setting": "keep_awake", "value": "off"}),
            ("desktop_control", {"action": "lock_screen"}),
        ],
    },
    "privacy_mode": {
        "aliases": ["privacy mode", "go dark", "anonymous mode", "cover me and open tor", "hide me"],
        "desc": "Cover this computer's internet traffic (Tor/VPN/proxy) and open Tor Browser.",
        "steps": [
            ("opsec", {"command": "on"}),
            ("launch_app", {"binary": "torbrowser-launcher", "label": "Tor Browser"}),
        ],
    },
    "pentest_workspace": {
        "aliases": ["pentest workspace", "set up my pentest", "testing workspace",
                    "open my testing tools", "web test workspace"],
        "desc": "Open a terminal, the browser and Burp Suite for an AUTHORIZED assessment (opens tools only).",
        "steps": [
            ("launch_app", {"binary": "xfce4-terminal", "label": "Terminal"}),
            ("launch_app", {"binary": "firefox-esr", "label": "Firefox"}),
            ("launch_app", {"binary": "burpsuite", "label": "Burp Suite"}),   # GUI launch only, no args
        ],
    },
    "security_checkup": {
        "aliases": ["security checkup", "morning security check", "quick security check",
                    "am i secure", "morning routine"],
        "desc": "A quick read-only posture check: am I covered, and the system's status.",
        "steps": [
            ("opsec", {"command": "status"}),
            ("configure_system", {"setting": "status", "value": ""}),
        ],
    },
}

_STEP_KINDS = {"customize_desktop", "configure_system", "desktop_control", "launch_app", "opsec"}


def list_macros() -> dict[str, str]:
    return {name: m["desc"] for name, m in all_macros().items()}


def resolve_macro(query: str) -> str | None:
    """Best macro key (preset or user-saved) for a plain-English request, or None."""
    q = (query or "").strip().lower()
    if not q:
        return None
    macros = all_macros()
    if q in macros:
        return q
    for name, m in macros.items():
        if q == name.replace("_", " ") or q in m.get("aliases", []):
            return name
    qtok = set(re.findall(r"[a-z]+", q))
    best, best_score = None, 0
    for name, m in macros.items():
        toks = set(re.findall(r"[a-z]+", " ".join([name.replace("_", " ")] + m.get("aliases", []))))
        score = len(qtok & toks)
        if score > best_score:
            best, best_score = name, score
    return best if best_score >= 1 else None


def run_macro(name: str, *, osa: Any = None, opsec_fn: Callable[[str], dict] | None = None,
              dry_run: bool = False) -> dict[str, Any]:
    """Run a macro's steps in order (preset or user-saved). Dependencies (os_actions module, the
    opsec cover callable) are injected so this is testable with fakes. dry_run returns the plan."""
    macros = all_macros()
    if name not in macros:
        return {"ok": False, "error": f"There is no saved automation called '{name}'. "
                                      f"Available: {', '.join(sorted(macros))}."}
    entry = macros[name]
    steps = _norm_steps(entry)
    results: list[dict[str, Any]] = []
    for kind, args in steps:
        if dry_run or osa is None:
            results.append({"step": kind, "args": args, "planned": True})
            continue
        try:
            if kind == "customize_desktop":
                r = osa.customize_desktop(args["setting"], args.get("value", ""))
            elif kind == "configure_system":
                r = osa.configure_system(args["setting"], args.get("value", ""))
            elif kind == "desktop_control":
                r = osa.desktop_control_action(args["action"])
            elif kind == "launch_app":
                ok, msg = osa.launch_as_desktop_user_detached([args["binary"]])
                r = {"ok": ok, "message": msg}
            elif kind == "opsec":
                r = opsec_fn(args.get("command", "status")) if opsec_fn else {"ok": False}
            else:
                r = {"ok": False, "error": "unknown step"}
        except Exception as exc:  # a failing step never aborts the whole routine
            r = {"ok": False, "error": repr(exc)}
        results.append({"step": kind, "args": args, "ok": bool(r.get("ok"))})
    done = sum(1 for x in results if x.get("ok"))
    return {"ok": True, "macro": name, "desc": entry["desc"], "steps": results, "user": entry.get("user", False),
            "message": f"{entry['desc']}\nDid {done}/{len(results)} step(s) for '{name.replace('_', ' ')}'."}


# --------------------------------------------------------------------------------------------
# User-defined macros — people can save their own routines. A saved macro is restricted to the
# SAME benign step kinds as the presets and a per-kind allowlist, so it can never embed an
# arbitrary shell command or an offensive tool. Stored as small JSON in the user's config dir.
# --------------------------------------------------------------------------------------------

_ALLOWED_CONFIGURE = {"volume", "mute", "mic_mute", "brightness", "night_light", "keep_awake",
                      "do_not_disturb", "bluetooth", "wifi_toggle", "resolution", "status"}
_ALLOWED_CUSTOMIZE = {"dark_mode", "light_mode", "theme", "icons", "font", "dpi", "terminal_theme",
                      "terminal_opacity", "panel_position", "panel_size", "workspaces", "desktop_icons"}
_ALLOWED_DC_ACTIONS = {"lock_screen", "show_desktop", "suspend", "power_menu", "screenshot",
                       "battery", "open_settings", "open_folder", "switch_workspace"}
_ALLOWED_OPSEC = {"on", "off", "status"}
_BINARY_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._+-]{1,40}$")   # a program name, no args/paths
_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9 _-]{1,40}$")


def _slug(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", (name or "").strip().lower()).strip("_")


def validate_steps(steps: Any) -> tuple[bool, str, list[dict]]:
    """Return (ok, message, clean_steps). Rejects anything outside the benign allowlists — this is
    the safety boundary that keeps a user/AI-defined macro from running an attack or a raw command."""
    if not isinstance(steps, (list, tuple)) or not steps:
        return False, "A macro needs at least one step.", []
    clean: list[dict] = []
    for raw in steps:
        if not isinstance(raw, dict):
            return False, "Each step must be an object.", []
        kind = str(raw.get("do") or raw.get("kind") or "").strip().lower()
        if kind not in _STEP_KINDS:
            return False, f"Step '{kind or '?'}' is not allowed. Use one of: {', '.join(sorted(_STEP_KINDS))}.", []
        if kind == "configure_system":
            s = str(raw.get("setting", "")).lower()
            if s not in _ALLOWED_CONFIGURE:
                return False, f"configure_system '{s}' is not allowed in a macro.", []
            clean.append({"do": kind, "setting": s, "value": str(raw.get("value", ""))})
        elif kind == "customize_desktop":
            s = str(raw.get("setting", "")).lower()
            if s not in _ALLOWED_CUSTOMIZE:
                return False, f"customize_desktop '{s}' is not allowed in a macro.", []
            clean.append({"do": kind, "setting": s, "value": str(raw.get("value", ""))})
        elif kind == "desktop_control":
            a = str(raw.get("action", "")).lower()
            if a not in _ALLOWED_DC_ACTIONS:
                return False, f"desktop_control '{a}' is not allowed in a macro.", []
            clean.append({"do": kind, "action": a, "target": str(raw.get("target", ""))})
        elif kind == "launch_app":
            b = str(raw.get("binary", "")).strip()
            if not _BINARY_RE.match(b):
                return False, f"'{b}' is not a valid program name to open.", []
            clean.append({"do": kind, "binary": b, "label": str(raw.get("label", b))})
        elif kind == "opsec":
            c = str(raw.get("command", "status")).lower()
            if c not in _ALLOWED_OPSEC:
                return False, "opsec step must be on, off or status.", []
            clean.append({"do": kind, "command": c})
    return True, "ok", clean


def _user_macros_path() -> str:
    override = os.environ.get("SPECTRANOX_MACROS_FILE")
    if override:
        return override
    home = os.path.expanduser("~")
    return os.path.join(home, ".config", "spectranox", "macros.json")


def load_user_macros() -> dict[str, dict]:
    try:
        with open(_user_macros_path(), encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_user_macro(name: str, steps: Any, desc: str = "") -> dict[str, Any]:
    key = _slug(name)
    if not _NAME_RE.match(name.strip().lower()) or not key:
        return {"ok": False, "error": "Give the automation a simple name (letters, digits, spaces)."}
    if key in MACROS:
        return {"ok": False, "error": f"'{name}' is a built-in automation and cannot be overwritten."}
    ok, msg, clean = validate_steps(steps)
    if not ok:
        return {"ok": False, "error": msg}
    data = load_user_macros()
    data[key] = {"desc": (desc or name).strip(), "aliases": [name.strip().lower()], "steps": clean, "user": True}
    path = _user_macros_path()
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=1)
    except Exception:
        return {"ok": False, "error": "The automation could not be saved on this computer."}
    return {"ok": True, "macro": key, "steps": len(clean),
            "message": f"Saved your automation '{name}' with {len(clean)} step(s). Run it by saying its name."}


def delete_user_macro(name: str) -> dict[str, Any]:
    key = _slug(name)
    data = load_user_macros()
    if key not in data:
        return {"ok": False, "error": f"There is no saved automation called '{name}'."}
    del data[key]
    try:
        with open(_user_macros_path(), "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=1)
    except Exception:
        return {"ok": False, "error": "The automation could not be removed on this computer."}
    return {"ok": True, "message": f"Removed your automation '{name}'."}


def _norm_steps(entry: dict) -> list[tuple[str, dict]]:
    """Both preset (kind, args) tuples and user {'do':kind,...} dicts -> a common (kind, args) list."""
    out = []
    for st in entry["steps"]:
        if isinstance(st, (list, tuple)):
            out.append((st[0], dict(st[1])))
        else:
            d = dict(st)
            out.append((d.pop("do", d.pop("kind", "")), d))
    return out


def all_macros() -> dict[str, dict]:
    """Built-in presets plus the user's saved macros (user cannot shadow a preset — save blocks it)."""
    combined = {k: {"desc": v["desc"], "aliases": v.get("aliases", []), "steps": v["steps"], "user": False}
                for k, v in MACROS.items()}
    for k, v in load_user_macros().items():
        if k not in combined:
            combined[k] = {"desc": v.get("desc", k), "aliases": v.get("aliases", []),
                           "steps": v.get("steps", []), "user": True}
    return combined


if __name__ == "__main__":
    import sys
    argv = sys.argv[1:]
    cmd = argv[0] if argv else "list"
    if cmd == "list" or not argv:
        print("Saved automations:\n" + "\n".join(f"- {k}: {v}" for k, v in list_macros().items()))
    elif cmd == "define" and len(argv) >= 2:
        print(json.dumps(save_user_macro(argv[1], json.loads(argv[2]) if len(argv) > 2 else []), indent=1))
    elif cmd == "forget" and len(argv) >= 2:
        print(json.dumps(delete_user_macro(argv[1]), indent=1))
    else:
        dry = cmd in ("--dry", "plan", "preview")
        words = argv[1:] if dry else argv
        tgt = resolve_macro(" ".join(words))
        if not tgt:
            print(json.dumps({"ok": False, "error": "no matching automation"}, indent=1))
        elif dry:
            print(json.dumps(run_macro(tgt, dry_run=True), indent=1))
        else:
            # execute for real: load os_actions (desktop/system steps) and the opsec cover handler,
            # so `spectranox-macro <name>` genuinely runs the routine and can be scheduled.
            here = os.path.dirname(os.path.abspath(__file__))

            def _load(n):
                import importlib.util as u
                sp = u.spec_from_file_location(n, os.path.join(here, n + ".py"))
                m = u.module_from_spec(sp)
                sp.loader.exec_module(m)
                return m
            try:
                osa = _load("spectranox_os_actions")
            except Exception:
                osa = None
            opsec_fn = None
            try:
                kt = _load("spectranox_kali_tools")
                opsec_fn = lambda c: kt._opsec_tool("opsec_switch", c)
            except Exception:
                opsec_fn = None
            print(json.dumps(run_macro(tgt, osa=osa, opsec_fn=opsec_fn), indent=1))
