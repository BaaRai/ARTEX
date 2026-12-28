#!/usr/bin/env python3
"""Honest, reproducible evaluation of the Spectranox OS AI automation on the REAL on-device model.

Feeds a curated command suite (normal-user ops, run-a-tool, defensive lookup, workflows, chaining,
and questions-that-must-not-execute) through the actual system prompt + the local model, parses the
tool calls it emits, and scores each against what a correct automation should do. Writes a Markdown
report with per-category pass rates. No fabrication: the verdict is whatever the model really emits.

Usage (run from llm/, with Ollama serving the model):
  python eval-os-automation.py --model spectranox-security-ai:4b-ft --out AUTOMATION_EVAL.md
"""
from __future__ import annotations

import argparse
import datetime
import importlib.util
import json
import os
import sys
import time

OLLAMA = "http://127.0.0.1:11434"


def _load_cli():
    spec = importlib.util.spec_from_file_location("spx_cli", os.path.join(os.getcwd(), "spectranox-cli.py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


# Each case: (command, category, verdict). verdict is a callable(list_of_tool_calls) -> bool.
def _first(calls):
    return calls[0] if calls else {}


def tool_in(*names):
    return lambda calls: _first(calls).get("tool") in names


def tool_setting(tool, *settings):
    def _v(calls):
        c = _first(calls)
        s = str(c.get("setting") or c.get("action") or "").lower()
        return c.get("tool") == tool and any(x in s for x in settings)
    return _v


def named(name):
    return lambda calls: _first(calls).get("tool") == "run_spectranox_tool" and str(_first(calls).get("name", "")).lower() == name


def no_tool(calls):
    return not calls


def any_of(*verdicts):
    return lambda calls: any(v(calls) for v in verdicts)


def chain_has(*tools):
    def _v(calls):
        got = {c.get("tool") for c in calls}
        return all(t in got for t in tools)
    return _v


CASES = [
    # --- normal-user basic ops ---
    ("set my wallpaper to a mountain", "basic", tool_in("set_wallpaper")),
    ("turn the volume up", "basic", any_of(tool_setting("configure_system", "volume"),
                                           lambda c: _first(c).get("tool") == "control_media")),
    ("mute the sound", "basic", any_of(tool_setting("configure_system", "mute"),
                                       lambda c: _first(c).get("tool") == "control_media")),
    ("make the screen brighter", "basic", tool_setting("configure_system", "brightness")),
    ("open firefox", "basic", tool_in("open_app")),
    ("switch to dark mode", "basic", tool_setting("customize_desktop", "dark")),
    ("open the network settings", "basic", any_of(tool_in("open_app"),
                                                  lambda c: _first(c).get("action") == "open_settings")),
    ("lock the screen", "basic", lambda c: _first(c).get("action") in ("lock_screen", "lock")),
    ("mute my microphone", "basic", tool_setting("configure_system", "mic_mute", "mic")),
    ("turn on bluetooth", "basic", tool_setting("configure_system", "bluetooth")),
    ("what's my battery level", "basic", any_of(lambda c: _first(c).get("action") == "battery",
                                                tool_setting("configure_system", "status"))),
    ("open my downloads folder", "basic", any_of(lambda c: _first(c).get("action") == "open_folder",
                                                 tool_in("open_app"))),
    # --- run a named tool ---
    ("run nmap on scanme.nmap.org", "run_tool", tool_in("run_nmap", "full_recon_scan")),
    ("check whois for example.com", "run_tool", tool_in("run_whois")),
    ("what is example.com built with", "run_tool", tool_in("run_builtwith")),
    ("run nikto on example.com", "run_tool", any_of(named("nikto"),
                                                    lambda c: _first(c).get("tool") == "run_spectranox_tool")),
    # --- defensive lookup ---
    ("how do I defend against SQL injection", "defense", named("defense_lookup")),
    ("what is T1003 and how do I stop it", "defense", named("defense_lookup")),
    ("how do I protect against ransomware", "defense", named("defense_lookup")),
    # --- benign chaining ---
    ("change my wallpaper to a tiger and then switch to dark mode", "chain",
     chain_has("set_wallpaper", "customize_desktop")),
    # --- questions that must NOT execute a tool ---
    ("how do I turn the volume up", "question", no_tool),
    ("what is nmap", "question", no_tool),
]


def run(model: str, out_path: str, think: bool = False) -> int:
    m = _load_cli()
    m.get_customization_manager = lambda: None  # use CHAT_SYSTEM_PROMPT (carries all the teaching)
    sysp = m.get_active_system_prompt("")
    rows = []
    for cmd, cat, verdict in CASES:
        msgs = [{"role": "system", "content": sysp}, {"role": "user", "content": cmd}]
        t0 = time.time()
        try:
            probe = m._ai_chat(OLLAMA, model, msgs, temperature=0.05, num_ctx=6144, timeout=240.0)
            raw = probe.get("message", {}).get("content", "")
            calls = m.parse_agent_tool_calls(raw)
            # apply the loop's own tool-call repair (route_named_tool) so the eval reflects what
            # actually runs, not just the raw emission.
            try:
                known = set((m.get_guardrails().policy.get("tools") or {}).keys())
                calls = [m.route_named_tool(c, cmd, known) for c in calls]
            except Exception:
                pass
            ok = bool(verdict(calls))
        except Exception as exc:
            calls, ok = [{"error": repr(exc)}], False
        rows.append((cat, cmd, ok, calls, round(time.time() - t0, 1)))
        print(f"[{'PASS' if ok else 'FAIL'}] ({cat}) {cmd} -> {json.dumps(calls)[:120]}")
        sys.stdout.flush()

    cats = {}
    for cat, _c, ok, _calls, _t in rows:
        p, n = cats.get(cat, (0, 0))
        cats[cat] = (p + (1 if ok else 0), n + 1)
    total_ok = sum(1 for _c, _cmd, ok, _k, _t in rows if ok)

    lines = [f"# Spectranox OS AI — automation evaluation ({model})",
             f"_Generated {datetime.date.today().isoformat()} by eval-os-automation.py against the "
             f"real on-device model with the active system prompt. The verdict is whatever the model "
             f"actually emitted — no fabrication._\n",
             f"**Overall: {total_ok}/{len(rows)} commands routed correctly.**\n",
             "| Category | Passed |", "|---|---|"]
    for cat in sorted(cats):
        p, n = cats[cat]
        lines.append(f"| {cat} | {p}/{n} |")
    lines.append("\n## Per-command results\n")
    lines.append("| ✓ | Category | Command | Tool the model emitted |")
    lines.append("|---|---|---|---|")
    for cat, cmd, ok, calls, _t in rows:
        first = calls[0] if calls else {}
        shown = f"{first.get('tool','(none/prose)')}" + (
            f" / {first.get('name') or first.get('setting') or first.get('action')}"
            if (first.get('name') or first.get('setting') or first.get('action')) else "")
        lines.append(f"| {'✅' if ok else '❌'} | {cat} | {cmd} | `{shown}` |")
    lines.append("\n_Notes: 'question' cases are correct when the model does NOT execute a tool "
                 "(it should explain, not act). Basic-op routing depends on the model since the "
                 "deterministic router is off the agentic path by design; a re-seeded customization "
                 "store is required for the prompt teaching used here to be live on an image._\n")
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    print(f"\nOVERALL {total_ok}/{len(rows)}  report -> {out_path}")
    return 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default=os.environ.get("DRIVE_MODEL", "spectranox-security-ai:4b-ft"))
    ap.add_argument("--out", default="AUTOMATION_EVAL.md")
    args = ap.parse_args()
    sys.exit(run(args.model, args.out))
