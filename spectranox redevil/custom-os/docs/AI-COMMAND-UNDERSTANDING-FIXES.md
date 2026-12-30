# Spectranox AI: "new / next / fresh" command understanding + Tor identity (24 December 2026)

Owner (Manoj Koravangi) reported three things the Spectranox AI should do and a new feature. They share one root
cause and one fix shape. Author credit for all of this and every component: **Manoj Koravangi** ([[spectranox-author]]).

## Root cause (common to the three bugs)

The AI treats "new / latest / another / different / change / next / again" the same as the plain command, so each
handler runs its default path:
- **Wallpaper** reuses the already-downloaded image. `llm/spectranox_os_actions.py` `set_wallpaper_workflow`
  (~line 1105): Step 1 "search local PC first" (~1155) finds `~/Pictures/Spectranox-Wallpapers/<subject>-*.jpg`
  from last time and applies it. Only `source="internet"` skips the local search.
- **Video / Song** opens a brand-new browser window instead of changing the playing tab. `play_youtube`
  (~line 2971) always calls `_pick_browser_argv` with a fresh window/tab (chromium `--new-window`, firefox
  `--new-tab`, ~2446). The "change within the open tab" path already exists but is not chosen:
  `control_media_action` `next`/`previous` (~line 3526) drives the open player (playerctl → MPRIS Next → xdotool
  `XF86AudioNext`).
- **Tor identity** has no tool at all; "new identity" / "rotate" is not understood.

## The fix (one idea, three handlers, plus one feature)

### 1. Teach the "freshness / advance" intent
Add, in the AI command layer (`llm/spectranox-cli.py` system prompt + `route_named_tool`), the rule that
new / latest / newest / another / different / change / switch / skip / next / "not this one" / again mean **do not
reuse** — advance or fetch fresh. Add many training phrasings (same style as `desktop_variations.jsonl`: dozens of
ways to say each, mapped to the right call), collected now and folded into weights on the next `train-ai`
([[spectranox-ctf-engine]] cadence).

> Constraints agreed with the main session (24 Dec), apply when wiring: (a) all error text follows
> `docs/ERROR-MESSAGES.md` — no exception text, paths or server addresses shown to the user; details to the
> root-only log. (b) The wallpaper-history file must not be readable in a way that exposes another user's data:
> keep it under the desktop user's own `~/.local/state/spectranox/` with 0600 perms, never a world-readable or
> shared path. The additive wallpaper-history block already in `spectranox_os_actions.py` (~lines 1111-1168) stays
> as-is (default off); the main session will confirm it survived their writer's pass.

### 1a. STATUS — training examples DRAFTED (24 Dec)
`llm/training-ai-command-fixes.json` holds 206 examples in the exact `06_agentic_tools_and_routing.json`
`training_examples` row format (id, enabled, user, assistant=JSON-string, system_mode "spectranox", tags, origin
"custom"); generator kept at `reports/ai-command-fixes-2026-12-24/gen_training.py`. Coverage: tor_new_identity (19),
tor_identity_rotation start/stop/status (29), set_wallpaper fresh `avoid_previous` (80) vs plain (20, to keep the
distinction), control_media next / change-in-place (22), play_youtube `reuse_tab` (24) vs plain fresh play (12). The
assistant shapes match what the handlers/tools will accept. DO NOT merge into the live customization store yet: merge
only after the shapes are wired AND VM-verified to do the right thing (training a command that is not proven would
teach a broken action). When merging, consider trimming the 80 fresh-wallpaper rows so the model does not over-trigger
"fresh".

### 2. Wallpaper — fresh when asked
- The model passes `source:"internet"` (and a new `avoid_previous:true`) when the user says new/latest/etc.
- `set_wallpaper_workflow`: with `avoid_previous`, skip the local-PC step AND do not re-pick a file already saved in
  the wallpaper folder for this subject (remember the last-applied path per subject, or pick the next search result),
  so "latest narendra modi" downloads and applies a different image each time. Plain "set wallpaper X" keeps today's
  reuse (fast, offline-friendly).

### 3. Video / Song — change the tab that is playing
- "next / skip / change / different one" with **no new title** → `control_media` `next` (open player advances;
  for YouTube this is MPRIS Next / the Shift+N shortcut). Verified backend already exists.
- "play a different <title>" / "change to <title>" while a browser/YouTube tab is open → navigate the **existing**
  tab, not a new window. Mechanism to confirm in the VM, cleanest first: focus the running browser
  (`desktop_control` focus_window + xdotool) and drive YouTube's own search/next in that tab; use the Redevil
  browser's control bridge if it exposes one. `play_youtube` only opens a new window when nothing is already
  playing.
- The model checks "is something playing?" (`control_media status` lists players) to choose change-in-place vs open.

### 4. Tor identity rotation (new feature)
- New catalog tools in `llm/spectranox_kali_tools.py` (zero-dependency, stdlib only): `tor_new_identity` (one-shot)
  and `tor_identity_rotation` (start/stop/status of a background timer that signals a new identity every N seconds).
  Rich `keywords` so `route_named_tool` maps "change my identity", "new tor identity", "rotate my IP every 5s",
  "switch identity every 10 seconds", "stop changing identity".
- Mechanism: send NEWNYM to Tor's control port, or Parrot **AnonSurf** (`anonsurf change`) — both ship
  (`live-build/package-lists/parrot-compat-core.list.chroot`: tor, nyx, proxychains; catalog has `anonsurf`). Verify
  in the VM which path actually changes the exit IP before coding, so it works and does not just claim to.
- **Real limit (owner's compare-with-reality rule):** Tor rate-limits NEWNYM (the widely-cited `MAX_SIGNEWNYM_RATE`
  ≈ 10 s; confirmed behaviour that Tor deliberately slows rapid NEWNYM, exact constant to read from Tor source at
  build time). So "every 5 s" cannot give a genuinely new identity each time. OWNER DECISION (24 Dec): **cap the timer to
  Tor's real floor** — when the user asks faster than Tor allows a genuinely new exit (~10 s), rotate as fast as Tor
  really gives a new identity and tell the user plainly (e.g. "Tor gives a fresh identity about every 10 seconds, so
  I'm rotating every 10 seconds"). Any interval is settable; a value above the floor is honoured exactly. A background timer needs a small start/stop daemon (pidfile); any interval settable; "stop" halts it.

### 4a. STATUS — Tor engine BUILT and VERIFIED (24 Dec)
New self-contained module `llm/spectranox_tor_identity.py` (stdlib only), with `llm/test_tor_identity.py` (6 tests,
all pass). Proven against real Tor in the builder container: a one-shot "new identity" changed the live exit IP
(192.42.116.112 -> 185.220.101.183) via cookie-authenticated control-port NEWNYM; `start --interval 5` clamped to 10
with the plain "Tor gives a fresh identity about every 10 seconds" note; start/status/stop are clean (worker is a
detached session, private 0600 pidfile/status/log under `~/.local/state/spectranox/`, stop escalates SIGTERM->SIGKILL
and treats a zombie as stopped). Fallbacks: control port -> `anonsurf change` -> tor reload. The AI calls it through
`run_action("new"|"start"|"stop"|"status", every_seconds)`.
STILL TO WIRE (waits for the main session to free the AI files): two `KALI_TOOL_CATALOG` entries in
`spectranox_kali_tools.py` (`tor_new_identity`, `tor_identity_rotation`) whose runner calls this module, with the
rich keywords from section 4; and the training rows. The new module must be added to the ISO copy lists
(`build-iso.sh`, `patch-iso-terminal-ai.sh`) AND the main session's `patch-iso-packages.sh` PROGRAM_FILES list + test.

## 5. Defect (24 Dec): the AI fabricates scan/recon findings

Seen in the running OS (4B model `spectranox-security-ai:latest`): the user typed "saved scan of instagram.com" and
the model printed a full "Spectranox Recon Dossier: instagram.com" with invented data — an IP (185.60.217.174),
"high-risk subdomains with no authentication" (examadmin/hackinglab/internalapi.skillsuprise.com), an expiry date —
with NO scan tool called and NO `[TOOL_RESULT]` in the turn. It also pulled the PREVIOUS turn's skillsuprise.com scan
data into an instagram.com answer (context bleed across targets).

The anti-fabrication rules already exist (`spectranox-cli.py` ~2017 "never fabricate findings", ~2194 rule 1 "never
claim ... unless [TOOL_RESULT] this turn", ~4884 "based ONLY on observed data"); the small model does not obey them
reliably. This is the local-model ceiling ([[spectranox-local-model-ceiling]]) as much as a prompt gap.

Fix approach (needs the frozen AI files; owner of cli.py is editing it now, asked to fold in the prompt parts):
1. Prompt hardening (cli.py): a sharp rule that the AI must NEVER output scan findings (IPs, subdomains, CVEs,
   headers, expiry) unless a scan `[TOOL_RESULT]` in THIS turn provides them, and must answer ONLY about the target
   just asked — never reuse a different target's earlier results.
2. "saved scan of <X>" routing + a `read_saved_scan` tool (kali_tools, frozen): read `latest-scan.json`; if its
   target matches X, summarise the REAL saved data; else reply honestly "No saved scan for X (the last scan was
   <Y>). Want me to scan it now?" — so this phrase routes to real-or-nothing, never free text.
3. Training rows: "saved scan of X" -> read_saved_scan; reinforce the honest "no saved scan" answer.
4. Robust cure is also a stronger model (owner's known 32B/RunPod item).
Add to my parked work; wire when the AI files are free. Error text per docs/ERROR-MESSAGES.md.

## Files and collision note
- Safe to edit now (NOT on the main session's error-text list): `llm/spectranox_os_actions.py` (wallpaper, media),
  `llm/spectranox_kali_tools.py` (Tor tools), the training/dataset files, and the two ISO copy lists
  (`live-build/scripts/build-iso.sh`, `patch-iso-terminal-ai.sh`) if a new runtime module is added
  ([[spectranox-ai-tool-routing]]: a new `llm/` module must go in BOTH or it won't ship).
- Collides: `llm/spectranox-cli.py` (system prompt + `route_named_tool`) is being rewritten by the main session for
  the "no error shows internals" rule. Do the small prompt/routing touch there only after it reports done, merging
  onto the file as it is then.

## Rules
OS folder has no git history: back up each file to `reports/ai-command-fixes-2026-12-24/backup/<same path>` before its
first change. LF endings. No bake (owner: no ISO until version one is done, [[spectranox-no-iso-until-owner-says]]);
test in the VM against the host model. Plain words for users ([[plain-words-for-users]]). Prove each fix in the VM
before calling it done: a different image, a changed exit IP, and the playing tab advancing — screenshots, not just
logs.
