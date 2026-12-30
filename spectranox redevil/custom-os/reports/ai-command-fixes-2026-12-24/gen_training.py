#!/usr/bin/env python3
"""Generates training examples for the Spectranox AI command fixes (Tor identity, fresh wallpaper,
change-in-place media). Output matches the 06_agentic_tools_and_routing.json 'training_examples'
row format exactly, ready to merge. Standalone — touches no shared code file."""
import json

rows = []
_id = [200]

def add(user, call, note=""):
    rows.append({
        "id": f"tool-{_id[0]}", "enabled": True, "user": user,
        "assistant": json.dumps(call, ensure_ascii=False),
        "system_mode": "spectranox", "reasoning_note": note,
        "tags": ["agentic_tool", "command_fix"], "origin": "custom",
    })
    _id[0] += 1

# ---- Tor: one new identity ------------------------------------------------
NEW = {"tool": "run_spectranox_tool", "name": "tor_new_identity"}
for u in [
    "change my identity", "give me a new identity", "new tor identity", "get a new identity",
    "change my ip", "new ip address", "switch my identity", "new tor circuit", "change my circuit",
    "i want a new identity", "fresh tor identity", "change my exit node", "new exit node",
    "change identity", "new identity please", "make me a new identity", "rotate my identity once",
    "change my tor identity now", "get me a different ip",
]:
    add(u, NEW)

# ---- Tor: rotate on a timer ----------------------------------------------
def rot(sec):
    return {"tool": "run_spectranox_tool", "name": "tor_identity_rotation", "action": "start", "every_seconds": sec}

for u, sec in [
    ("change my identity every 5 seconds", 5), ("rotate my identity every 10 seconds", 10),
    ("new identity every 30 seconds", 30), ("keep changing my ip every 15 seconds", 15),
    ("switch tor identity every 20 seconds", 20), ("give me a new identity every minute", 60),
    ("rotate my ip every 5 seconds", 5), ("change identity every 10s", 10),
    ("keep rotating my identity every 45 seconds", 45), ("new tor identity every 2 minutes", 120),
    ("change my exit node every 12 seconds", 12), ("new ip every 8 seconds", 8),
]:
    add(u, rot(sec), "tor rate-limits to ~10s; the tool caps a faster request")
for u in ["keep changing my identity", "rotate my identity continuously", "keep giving me new identities",
          "auto change my ip", "rotate my tor identity"]:
    add(u, rot(10))

# ---- Tor: stop / status ---------------------------------------------------
STOP = {"tool": "run_spectranox_tool", "name": "tor_identity_rotation", "action": "stop"}
for u in ["stop changing my identity", "stop rotating my identity", "stop the identity rotation",
          "stop changing my ip", "turn off identity rotation", "stop new identities",
          "quit rotating tor", "stop rotating my ip"]:
    add(u, STOP)
STAT = {"tool": "run_spectranox_tool", "name": "tor_identity_rotation", "action": "status"}
for u in ["is my identity rotating", "am i still changing identity", "identity rotation status",
          "are you still changing my ip"]:
    add(u, STAT)

# ---- Wallpaper: FRESH (new/latest/another/different) ----------------------
subjects = ["Narendra Modi", "Virat Kohli", "a red sports car", "mountains",
            "Rashmika Mandanna", "a tiger", "a space galaxy", "Lord Shiva"]
fresh_tmpl = [
    "set a new wallpaper of {s}", "new wallpaper of {s}", "latest wallpaper of {s}",
    "download a fresh wallpaper of {s}", "change my wallpaper to a new {s} one",
    "give me another {s} wallpaper", "a different {s} wallpaper", "get me a new {s} wallpaper",
    "set a different wallpaper of {s}", "find a newer wallpaper of {s}",
]
for s in subjects:
    for t in fresh_tmpl:
        add(t.format(s=s), {"tool": "set_wallpaper", "query": s, "source": "internet", "avoid_previous": True},
            "new/latest/another -> fetch a fresh image, not the saved one")

# ---- Wallpaper: PLAIN (keep reuse) — preserves the distinction ------------
for s in subjects[:5]:
    for t in ["set wallpaper of {s}", "set a wallpaper of {s}", "make {s} my wallpaper", "use {s} as my wallpaper"]:
        add(t.format(s=s), {"tool": "set_wallpaper", "query": s})

# ---- Media: change/next IN PLACE (no new title) ---------------------------
NEXT = {"tool": "control_media", "action": "next"}
for u in ["change the song", "next song", "play the next video", "skip this song", "change this video",
          "play a different song", "i don't like this song change it", "next track", "skip this",
          "change the music", "play something else", "next one", "change the video",
          "skip to the next video", "change it", "give me another song", "not this one, next",
          "change to a new song", "new song", "new video", "different song", "different video"]:
    add(u, NEXT, "something is already playing -> advance the open tab, not a new window")

# ---- Media: play a SPECIFIC different title, reuse the open tab ------------
titles = ["Kesariya", "Blinding Lights", "Tum Hi Ho", "Shape of You"]
for t in titles:
    for tmpl in ["change the song to {t}", "play {t} instead", "switch to {t}", "now play {t}",
                 "change this to {t}", "put on {t} instead"]:
        add(tmpl.format(t=t), {"tool": "web_browser", "action": "play_youtube", "query": t, "reuse_tab": True},
            "different specific title while playing -> reuse the open tab")

# ---- Media: fresh play (nothing implied open) — contrast ------------------
for t in titles:
    for tmpl in ["play {t} on youtube", "open youtube and play {t}", "play the song {t}"]:
        add(tmpl.format(t=t), {"tool": "web_browser", "action": "play_youtube", "query": t})

# ---- Grounding / anti-fabrication: route scan & recon asks to a TOOL -------
# Teaches: when asked about a target, EMIT A TOOL CALL (real data or honest "none"),
# never answer scan findings from memory and never reuse another target's results.
domains = ["instagram.com", "skillsuprise.com", "example.com", "google.com", "tesla.com", "github.com"]
for d in domains:
    for t in ["saved scan of {d}", "show me the saved scan of {d}", "open the saved scan for {d}",
              "do you have a saved scan of {d}", "recon dossier for {d}", "show the last scan of {d}",
              "pull up the scan of {d}"]:
        add(t.format(d=d), {"tool": "read_saved_scan", "target": d},
            "saved/last scan -> read the real dossier or say there is none; never invent findings")
for d in domains:
    for t, call in [("scan {d}", {"tool": "full_recon_scan", "target": "{d}"}),
                    ("run a recon scan on {d}", {"tool": "full_recon_scan", "target": "{d}"}),
                    ("what subdomains does {d} have", {"tool": "run_subdomains", "target": "{d}"}),
                    ("find subdomains of {d}", {"tool": "run_subdomains", "target": "{d}"}),
                    ("check the ssl of {d}", {"tool": "run_tls_check", "target": "{d}"}),
                    ("what ip is {d} on", {"tool": "run_whois", "target": "{d}"})]:
        c = {k: (v.format(d=d) if isinstance(v, str) else v) for k, v in call.items()}
        add(t.format(d=d), c, "answer about a target by RUNNING A TOOL, never from memory")

# ---- validate every assistant string is valid JSON ------------------------
for r in rows:
    json.loads(r["assistant"])

out = "D:/artex/spectranox redevil/custom-os/llm/training-ai-command-fixes.json"
with open(out, "w", encoding="utf-8", newline="\n") as fh:
    json.dump({"note": "Merge into customization/06_agentic_tools_and_routing.json 'training_examples' "
               "once the shapes are wired and VM-verified. Author: Manoj Koravangi.",
               "count": len(rows), "training_examples": rows}, fh, ensure_ascii=False, indent=1)
print(f"wrote {len(rows)} examples -> {out}")
from collections import Counter
c = Counter()
for r in rows:
    call = json.loads(r["assistant"])
    key = call.get("name") or f'{call["tool"]}:{call.get("action","")}' + (":reuse" if call.get("reuse_tab") else "") + (":fresh" if call.get("avoid_previous") else "")
    c[key] += 1
for k, v in sorted(c.items()):
    print(f"  {v:3d}  {k}")
