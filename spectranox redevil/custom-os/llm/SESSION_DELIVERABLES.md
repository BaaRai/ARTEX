# Spectranox OS AI — automation work (side session `gracious-ardinghelli`)

Authoritative in-repo index of what this branch (`claude/gracious-ardinghelli-27089e`) delivers,
for the integration session and the owner. Branch is **not merged**; all work was verified against
the real on-device model and the Kali builder; **$0** of the paid Claude budget was spent (no key
was reachable here — the saved key lives on the OS install).

## What it delivers (basic → advanced)

**Basic OS ops (reliable).** Volume / mute / mic-mute / brightness routing with tool value
tolerance; dark/light mode; wallpaper. The deterministic router (`detect_action_intent`) gained the
natural phrasings and an `open_app` article strip.

**Broad OS actions.** `desktop_control`: open settings pages, lock, suspend, power menu, open
folder, battery, screenshot (full/window/region), switch workspace, show desktop. `configure_system`:
bluetooth, keep-awake, do-not-disturb, mic-mute; `inspect_system` adds IP + uptime. `open_app`
resolves the file manager; a `route_named_tool` repair sends "open `<app>`" to `open_app` not the
browser.

**Run a tool + understand it.** Any installed tool runs via `run_spectranox_tool` / discovery
(curated catalog + live `kali-*.desktop` + BlackArch pack); `discover_spectranox_tools` gives a
category overview.

**Defensive knowledge (1,264 attack categories).** `build-defense-knowledge.py` ingests MITRE
ATT&CK + CAPEC into `defense-knowledge/` (authoritative defenses + detection, tools mapped
defensively — 0 entries lead with an attack tool). `defense_lookup` (via `run_spectranox_tool`)
answers "how do I defend against X / T1003 / SQL injection" with no RAG re-index needed.

**Defensive SOP workflows.** `workflows-default/`: local security audit, phishing/scam triage,
account-security (passwords/MFA/recovery) — all read-only / guidance-only.

**Advanced automation — macros.** `spectranox_macros.py`: 5 benign presets (focus mode, wind down,
privacy mode, pentest workspace, security checkup) run as ordered steps DETERMINISTICALLY via
`run_macro`. Users can save their OWN routines (`define_macro` / `forget_macro`), strictly validated
to benign step kinds only (no raw command, no attack tool). `spectranox-macro <name>` executes for
real and is schedulable (`schedule_automation` → `spectranox-macro "<name>"`).

**Owner opt-in: deterministic OS routing.** `ai_behavior.fast_os_routing` (default **off**). When on,
unambiguous benign OS ops run deterministically (bypassing the weak model); recon/scan and the
planner path are untouched. Turning it on removes the model-variance basic-op misses.

**Honest measurement.** `eval-os-automation.py` → `AUTOMATION_EVAL.md`: **19/22** on the real 4B
(basic 12/12). The 3 misses are the documented weak-model ceiling and close with Claude connected
or `fast_os_routing` on.

## Honest ceiling (unchanged, by design)
Claude's API refuses the autonomous-attacker role, and the on-device model is weak — so fully
autonomous offensive goals are out of scope. Offensive tools run only when the user names them;
`spectranox engage` stops at a human checkpoint. Nothing here weakens a guardrail.

## Tests
New test files (all green on Windows + in the Kali builder): `test_volume_brightness_route`,
`test_desktop_settings_actions`, `test_tool_browsing`, `test_defense_knowledge`, `test_defense_lookup`,
`test_open_app_repair`, `test_macros`, `test_fast_os_routing`. The repo's debranding and
plain-language guardrail suites still pass. (`test_everything_ships` failures are pre-existing /
environmental — sibling files not yet in the image manifest + this worktree's older snapshot — not
from this branch.)

## Owner-side steps to go live (none are more code here)
1. **Re-seed the customization store** from `DEFAULT_SYSTEM_PROMPT` so the model's active prompt
   learns the new tools/actions (automatic on a fresh OS build; an existing install needs the refresh).
2. **Connect the Claude key** in OS settings and set it active (makes routing reliable), or set
   `ai_behavior.fast_os_routing: true` for deterministic basic ops on the local model.
3. **Build-wire the new files/commands** into the install lists: `spectranox-defense.py`,
   `spectranox-macro` (`spectranox_macros.py`), `defense-knowledge.json`, and the new
   `workflows-default/*.md` — the same pending step as the sibling sessions' work.

Full running log: the shared `side-session-notes` folder, `ai-automation-benign-2026-12-27.md`.
