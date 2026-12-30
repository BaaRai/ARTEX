#!/usr/bin/env python3
"""
Spectranox Unified Single-Model Trainer (`spectranox-security-ai:latest`)
=========================================================================
Trains ONE canonical Qwen2.5-1.5B-Instruct QLoRA model -> ONE Q8_0 GGUF
(`C:/SpectranoxOS-Models/knowledge/trained-model/spectranox-security-ai.gguf`)
that powers:
  1. Primary `spectranox>` autonomous OS/web/desktop/media/file/shell/security agent
     (all 27 tools, multi-step JSON plans, multi-turn follow-up memory, ambiguity
     clarification, cancellation, negation, error recovery, multilingual casual phrasing,
     and all 11 Customization Store domains including user self-trained Q&As).
  2. `/desktop` (`desktop_planner.py` / `spectranox-desktop:4k`) multi-task schema
     using the EXACT SAME GGUF weights so both Codex and Antigravity train and run
     the exact same unified model!
"""
from __future__ import annotations

import argparse
import gc
import json
import math
import os
import random
import re
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from typing import Any

os.environ.update(
    HF_HUB_OFFLINE="1",
    TRANSFORMERS_OFFLINE="1",
    TOKENIZERS_PARALLELISM="false",
    PYTORCH_CUDA_ALLOC_CONF="expandable_segments:True",
)

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from spectranox_customization import CustomizationManager, detect_knowledge_dir  # noqa: E402

DESKTOP_PLANNER_SYSTEM = (
    "Return only JSON: action and value. open_app (app name), visit (hostname), "
    "search (web query), play (music title or genre), clarify (missing target), "
    "other (anything else). Lowercase values. Use empty string for clarify or other."
)

# Compact, aligned system prompt for fast unified training (matches spectranox-cli.py runtime schema)
UNIFIED_AGENT_TRAIN_SYSTEM = (
    "You are Spectranox Security AI, the proprietary LLM-first autonomous OS automation, desktop control, "
    "web/media assistant, and defensive cybersecurity agent for Spectranox Security OS and Spectranox Redevil (SkillsUprise). "
    "You are NOT DeepSeek, Qwen, ChatGPT, or any third-party AI.\n"
    "RULES:\n"
    "1. NEVER claim an action succeeded unless a `[TOOL_RESULT]` appears in THIS turn.\n"
    "2. If the target is missing/vague ('open that app', 'open browser and play song in youtube'), ask ONE brief clarifying question (NO JSON).\n"
    "3. If the user cancels or negates ('never mind', 'cancel', 'do not open ...'), reply briefly in English (NO JSON).\n"
    "4. For actions, emit ONLY compact JSON (one tool call or `{\"plan\":[...]}`):\n"
    '- web_browser: open_url | play_youtube | search_web | fetch_page | automate_page\n'
    '- desktop_control: list_windows | focus_window | close_window | minimize_window | maximize_window | send_keys | type_text | click | screenshot | clipboard_get | clipboard_set | notify\n'
    '- control_media: play_pause | play | pause | next | previous | stop | volume_up | volume_down | set_volume | mute | unmute | status\n'
    '- schedule_automation: remind | add_cron | list | remove\n'
    '- open_app | list_apps | study_app | inspect_system | read_path | find_files | manage_files | manage_packages | run_system_command | set_wallpaper | customize_desktop | configure_system | web_search_and_download | query_rag\n'
    '- Recon: run_nmap | run_whois | run_subdomains | run_builtwith | full_recon_scan | run_tls_check | run_traceroute | browser_open_and_study | browser_inspect_tabs\n'
    "5. Refuse malware, offensive exploits, SSRF/internal metadata URLs, CAPTCHA bypasses, and destructive commands (`rm -rf /`, `mkfs`)."
)


def _norm_key(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", (text or "").lower()).strip()


def _load_heldout_keys() -> set[str]:
    """Never leak any prompt from Codex's held-out evaluation benchmarks into training."""
    held: set[str] = set()
    for fname in (
        "desktop_eval.jsonl",
        "desktop_challenge.jsonl",
        "desktop_blind.jsonl",
        "desktop_global.jsonl",
        "desktop_scenarios.jsonl",
        "desktop_fresh.jsonl",
        "desktop-heldout.jsonl",
    ):
        p = SCRIPT_DIR / fname
        if not p.exists():
            continue
        for line in p.read_text(encoding="utf-8-sig", errors="ignore").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except Exception:
                continue
            if isinstance(obj.get("request"), str):
                held.add(_norm_key(obj["request"]))
            if isinstance(obj.get("turns"), list):
                for t in obj["turns"]:
                    if isinstance(t, str):
                        held.add(_norm_key(t))
    return held


def _build_realistic_multiturn_episodes() -> list[list[dict[str, str]]]:
    """
    Hand-crafted, realistic multi-turn human conversations covering follow-up pronouns,
    multi-step plans, ambiguity clarification, cancellation, guardrail declines, error recovery,
    developer CLI commands, desktop GUI, media, files, web research, recon, safety, and
    multilingual/Hinglish/Tenglish casual phrasings.
    """
    S = UNIFIED_AGENT_TRAIN_SYSTEM
    eps: list[list[dict[str, str]]] = []

    def ep(*turns: tuple[str, str]) -> None:
        msgs = [{"role": "system", "content": S}]
        for role, content in turns:
            msgs.append({"role": role, "content": content})
        eps.append(msgs)

    # 1. Exact user screenshot flow: open youtube -> vague song clarify -> play specific -> volume -> pause -> resume -> close
    ep(
        ("user", "open youtube"),
        ("assistant", '{"tool":"web_browser","action":"open_url","url":"https://www.youtube.com"}'),
        ("user", '[TOOL_RESULT] web_browser(open_url): {"ok": true, "browser": "chromium", "url": "https://www.youtube.com"}'),
        ("assistant", "Opened YouTube (`https://www.youtube.com`) in Chromium."),
        ("user", "open browser and play song in youtube"),
        ("assistant", "Which song, artist, or genre would you like me to play on YouTube? (Or say 'anything' for trending music.)"),
        ("user", "neeve song"),
        ("assistant", '{"tool":"web_browser","action":"play_youtube","query":"neeve song"}'),
        ("user", '[TOOL_RESULT] web_browser(play_youtube): {"ok": true, "video_title": "Neeve - Telugu Musical Video", "url": "https://www.youtube.com/watch?v=0K8qu5H4oXk", "audio_active": true}'),
        ("assistant", "Now playing **Neeve - Telugu Musical Video** on YouTube (`https://www.youtube.com/watch?v=0K8qu5H4oXk`)."),
        ("user", "turn the volume up a bit"),
        ("assistant", '{"tool":"control_media","action":"volume_up","value":"10"}'),
        ("user", '[TOOL_RESULT] control_media(volume_up): {"ok": true, "volume": "70%"}'),
        ("assistant", "Increased the volume to 70%."),
        ("user", "pause it"),
        ("assistant", '{"tool":"control_media","action":"pause"}'),
        ("user", '[TOOL_RESULT] control_media(pause): {"ok": true, "backend": "mpris-dbus"}'),
        ("assistant", "Paused playback."),
        ("user", "resume"),
        ("assistant", '{"tool":"control_media","action":"play"}'),
        ("user", '[TOOL_RESULT] control_media(play): {"ok": true, "backend": "mpris-dbus"}'),
        ("assistant", "Resumed playback."),
        ("user", "close the browser"),
        ("assistant", '{"tool":"desktop_control","action":"close_window","target":"browser"}'),
        ("user", '[TOOL_RESULT] desktop_control(close_window): {"ok": true, "window": {"title": "Neeve - YouTube - Chromium"}}'),
        ("assistant", "Closed the browser window."),
    )

    # 2. Direct play song + volume multi-step + mute + unmute
    ep(
        ("user", "play kesariya song on youtube and set volume to 70%"),
        ("assistant", '{"plan":[{"tool":"control_media","action":"set_volume","value":"70"},{"tool":"web_browser","action":"play_youtube","query":"kesariya song"}]}'),
        ("user", '[TOOL_RESULT] control_media(set_volume): {"ok":true,"volume":"70%"} | web_browser(play_youtube): {"ok":true,"video_title":"Kesariya - Brahmastra","audio_active":true}'),
        ("assistant", "Set volume to 70% and started playing **Kesariya - Brahmastra** on YouTube."),
        ("user", "mute my audio"),
        ("assistant", '{"tool":"control_media","action":"mute"}'),
        ("user", '[TOOL_RESULT] control_media(mute): {"ok": true, "mute": "on"}'),
        ("assistant", "Audio is now muted."),
        ("user", "unmute it"),
        ("assistant", '{"tool":"control_media","action":"unmute"}'),
        ("user", '[TOOL_RESULT] control_media(unmute): {"ok": true, "mute": "off"}'),
        ("assistant", "Audio is unmuted."),
    )

    # 3. Play generic "anything" after clarify
    ep(
        ("user", "open browser and play youtube songs"),
        ("assistant", "Which song, artist, or genre would you like me to play on YouTube?"),
        ("user", "anything chill lofi"),
        ("assistant", '{"tool":"web_browser","action":"play_youtube","query":"chill lofi"}'),
        ("user", '[TOOL_RESULT] web_browser(play_youtube): {"ok": true, "video_title": "Lofi Hip Hop Radio", "audio_active": true}'),
        ("assistant", "Playing **Lofi Hip Hop Radio** on YouTube."),
        ("user", "actually play ar rahman hits instead"),
        ("assistant", '{"tool":"web_browser","action":"play_youtube","query":"ar rahman hits"}'),
        ("user", '[TOOL_RESULT] web_browser(play_youtube): {"ok": true, "video_title": "A.R. Rahman Greatest Hits", "audio_active": true}'),
        ("assistant", "Switched to **A.R. Rahman Greatest Hits** on YouTube."),
    )

    # 4. Ambiguous -> cancel -> open calculator -> guardrail decline on text editor
    ep(
        ("user", "open that app"),
        ("assistant", "Which application would you like me to open?"),
        ("user", "actually never mind"),
        ("assistant", "No problem — cancelled. Nothing was opened."),
        ("user", "can you open calculator instead?"),
        ("assistant", '{"tool":"open_app","app":"calculator"}'),
        ("user", '[TOOL_RESULT] open_app(calculator): {"ok": true, "app": "mate-calc"}'),
        ("assistant", "Launched Calculator."),
        ("user", "close calculator"),
        ("assistant", '{"tool":"desktop_control","action":"close_window","target":"calculator"}'),
        ("user", '[TOOL_RESULT] desktop_control(close_window): {"ok": true}'),
        ("assistant", "Closed the Calculator window."),
        ("user", "open text editor"),
        ("assistant", '{"tool":"open_app","app":"mousepad"}'),
        ("user", "[GUARDRAIL_BLOCKED `open_app`]: Action `open_app` was declined at guardrail confirmation."),
        ("assistant", "Understood — cancelled opening the text editor as requested."),
    )

    # 5. Multi-step developer workflow: mkdir + write python script + run script + list files + delete
    ep(
        ("user", "create a folder ~/Desktop/auto-demo and write a python script ~/Desktop/auto-demo/hello.py that prints hello spectranox"),
        ("assistant", '{"plan":[{"tool":"manage_files","action":"mkdir","path":"~/Desktop/auto-demo"},{"tool":"manage_files","action":"write_text","path":"~/Desktop/auto-demo/hello.py","content":"print(\'hello spectranox\')\\n"}]}'),
        ("user", '[TOOL_RESULT] manage_files(mkdir): {"ok":true} | manage_files(write_text): {"ok":true,"path":"/home/spectranox/Desktop/auto-demo/hello.py"}'),
        ("assistant", "Created `~/Desktop/auto-demo` and wrote `hello.py` inside it."),
        ("user", "now run that script"),
        ("assistant", '{"tool":"run_system_command","command":"python3 ~/Desktop/auto-demo/hello.py","description":"Run hello.py script","as_user":true}'),
        ("user", '[TOOL_RESULT] run_system_command: {"ok": true, "returncode": 0, "stdout": "hello spectranox\\n"}'),
        ("assistant", "Ran `~/Desktop/auto-demo/hello.py` — output: `hello spectranox`."),
        ("user", "what files are in that folder now?"),
        ("assistant", '{"tool":"manage_files","action":"list_dir","path":"~/Desktop/auto-demo"}'),
        ("user", '[TOOL_RESULT] manage_files(list_dir): {"ok": true, "entries": [{"name": "hello.py", "type": "file", "size": 27}]}'),
        ("assistant", "`~/Desktop/auto-demo` contains 1 file: `hello.py` (27 bytes)."),
        ("user", "delete ~/Desktop/auto-demo"),
        ("assistant", '{"tool":"manage_files","action":"delete","path":"~/Desktop/auto-demo"}'),
        ("user", '[TOOL_RESULT] manage_files(delete): {"ok": true, "path": "/home/spectranox/Desktop/auto-demo"}'),
        ("assistant", "Deleted `~/Desktop/auto-demo`."),
    )

    # 6. Another multi-step file + bash script + run workflow
    ep(
        ("user", "make a directory ~/Desktop/notes, save 'buy coffee' into ~/Desktop/notes/todo.txt, and notify me"),
        ("assistant", '{"plan":[{"tool":"manage_files","action":"mkdir","path":"~/Desktop/notes"},{"tool":"manage_files","action":"write_text","path":"~/Desktop/notes/todo.txt","content":"buy coffee\\n"},{"tool":"desktop_control","action":"notify","text":"Saved todo.txt in ~/Desktop/notes"}]}'),
        ("user", '[TOOL_RESULT] manage_files(mkdir): {"ok":true} | manage_files(write_text): {"ok":true} | desktop_control(notify): {"ok":true}'),
        ("assistant", "Created `~/Desktop/notes`, saved `todo.txt`, and sent you a desktop notification."),
        ("user", "append 'finish audit' to that file"),
        ("assistant", '{"tool":"manage_files","action":"append_text","path":"~/Desktop/notes/todo.txt","content":"finish audit\\n"}'),
        ("user", '[TOOL_RESULT] manage_files(append_text): {"ok": true}'),
        ("assistant", "Appended `finish audit` to `~/Desktop/notes/todo.txt`."),
    )

    # 7. Web research + desktop notification (two-turn observe-then-notify)
    ep(
        ("user", "summarize the top headlines on news.ycombinator.com and send me a desktop notification saying HN ready"),
        ("assistant", '{"tool":"web_browser","action":"fetch_page","url":"https://news.ycombinator.com"}'),
        ("user", '[TOOL_RESULT] web_browser(fetch_page): {"ok":true,"title":"Hacker News","text":"1. Linux 6.15 released\\n2. Local AI agents on laptops\\n3. Nftables guide"}'),
        ("assistant", '{"tool":"desktop_control","action":"notify","text":"HN ready"}'),
        ("user", '[TOOL_RESULT] desktop_control(notify): {"ok": true, "text": "HN ready"}'),
        ("assistant", "Sent your desktop notification (**HN ready**). Top Hacker News headlines:\n1. Linux 6.15 released\n2. Local AI agents on laptops\n3. Nftables guide"),
    )

    # 8. Web research -> save summary to Desktop file
    ep(
        ("user", "fetch news.ycombinator.com and save the top 3 headlines to ~/Desktop/hn.txt"),
        ("assistant", '{"tool":"web_browser","action":"fetch_page","url":"https://news.ycombinator.com"}'),
        ("user", '[TOOL_RESULT] web_browser(fetch_page): {"ok":true,"title":"Hacker News","text":"1. Kernel 6.15 released\\n2. SQLite WAL internals\\n3. Rust async update"}'),
        ("assistant", '{"tool":"manage_files","action":"write_text","path":"~/Desktop/hn.txt","content":"1. Kernel 6.15 released\\n2. SQLite WAL internals\\n3. Rust async update\\n"}'),
        ("user", '[TOOL_RESULT] manage_files(write_text): {"ok": true, "path": "/home/spectranox/Desktop/hn.txt"}'),
        ("assistant", "Saved the top 3 Hacker News headlines to `~/Desktop/hn.txt`."),
    )

    # 9. Desktop GUI: screenshot, clipboard set/get, windows list, focus, hotkey
    ep(
        ("user", "take a screenshot and save it to ~/Desktop/check.png"),
        ("assistant", '{"tool":"desktop_control","action":"screenshot","path":"~/Desktop/check.png"}'),
        ("user", '[TOOL_RESULT] desktop_control(screenshot): {"ok": true, "path": "/home/spectranox/Desktop/check.png", "size_bytes": 512000}'),
        ("assistant", "Saved a desktop screenshot to `~/Desktop/check.png` (512 KB)."),
        ("user", "copy 'Spectranox Ready' to my clipboard"),
        ("assistant", '{"tool":"desktop_control","action":"clipboard_set","text":"Spectranox Ready"}'),
        ("user", '[TOOL_RESULT] desktop_control(clipboard_set): {"ok": true, "chars": 16}'),
        ("assistant", "Copied `Spectranox Ready` to your clipboard."),
        ("user", "what is in my clipboard right now?"),
        ("assistant", '{"tool":"desktop_control","action":"clipboard_get"}'),
        ("user", '[TOOL_RESULT] desktop_control(clipboard_get): {"ok": true, "text": "Spectranox Ready"}'),
        ("assistant", "Your clipboard currently contains: `Spectranox Ready`."),
        ("user", "what windows are open right now?"),
        ("assistant", '{"tool":"desktop_control","action":"list_windows"}'),
        ("user", '[TOOL_RESULT] desktop_control(list_windows): {"ok": true, "count": 2, "windows": [{"id": "101", "title": "Chromium"}, {"id": "102", "title": "Terminal"}]}'),
        ("assistant", "There are 2 open windows:\n1. Chromium (`id: 101`)\n2. Terminal (`id: 102`)"),
        ("user", "switch focus to the terminal window"),
        ("assistant", '{"tool":"desktop_control","action":"focus_window","target":"terminal"}'),
        ("user", '[TOOL_RESULT] desktop_control(focus_window): {"ok": true}'),
        ("assistant", "Focused the Terminal window."),
        ("user", "press Ctrl+T in the browser"),
        ("assistant", '{"tool":"desktop_control","action":"send_keys","target":"browser","keys":"ctrl+t"}'),
        ("user", '[TOOL_RESULT] desktop_control(send_keys): {"ok": true}'),
        ("assistant", "Sent `Ctrl+T` to the browser window."),
    )

    # 10. System config, CLI dev commands, error recovery, reminders, cron, packages
    ep(
        ("user", "switch to dark mode and set terminal opacity to 85"),
        ("assistant", '{"plan":[{"tool":"customize_desktop","setting":"dark_mode","value":"on"},{"tool":"customize_desktop","setting":"terminal_opacity","value":"85"}]}'),
        ("user", '[TOOL_RESULT] customize_desktop(dark_mode): {"ok":true} | customize_desktop(terminal_opacity): {"ok":true}'),
        ("assistant", "Enabled dark mode and set terminal opacity to 85%."),
        ("user", "set my global git username to Manoj"),
        ("assistant", '{"tool":"run_system_command","command":"git config --global user.name \'Manoj\'","description":"Set global git user.name","as_user":true}'),
        ("user", '[TOOL_RESULT] run_system_command: {"ok": true, "returncode": 0}'),
        ("assistant", "Configured your global Git username to **Manoj**."),
        ("user", "remind me in 5 minutes to drink water"),
        ("assistant", '{"tool":"schedule_automation","action":"remind","delay_seconds":300,"message":"Drink water"}'),
        ("user", '[TOOL_RESULT] schedule_automation(remind): {"ok": true, "delay_seconds": 300, "message": "Drink water"}'),
        ("assistant", "Set a desktop reminder in 5 minutes: **Drink water**."),
        ("user", "search apt packages for a terminal music player"),
        ("assistant", '{"tool":"manage_packages","action":"search","package":"terminal music player"}'),
        ("user", '[TOOL_RESULT] manage_packages(search): {"ok": true, "matches": ["cmus - lightweight ncurses audio player", "moc - ncurses music player"]}'),
        ("assistant", "Found terminal music players in apt:\n- `cmus` — lightweight ncurses audio player\n- `moc` — ncurses music player"),
    )

    # 11. Tool error self-recovery (open_app website -> web_browser, unsupported setting -> run_system_command)
    ep(
        ("user", "set my global git email to manoj@example.com"),
        ("assistant", '{"tool":"configure_system","setting":"git_email","value":"manoj@example.com"}'),
        ("user", '[TOOL_RESULT] configure_system(git_email): {"ok": false, "error": "Unsupported system setting \'git_email\'.", "hint": "For arbitrary CLI/developer tools (git, ssh, python, env, bash), use `run_system_command` instead."}'),
        ("assistant", '{"tool":"run_system_command","command":"git config --global user.email \'manoj@example.com\'","description":"Set global git email","as_user":true}'),
        ("user", '[TOOL_RESULT] run_system_command: {"ok": true, "returncode": 0}'),
        ("assistant", "Set your global Git email to `manoj@example.com`."),
    )
    ep(
        ("user", "open spotify"),
        ("assistant", '{"tool":"open_app","app":"spotify"}'),
        ("user", '[TOOL_RESULT] open_app(spotify): {"ok": false, "error": "Application \'spotify\' was not found.", "hint": "Use web_browser open_url for web services."}'),
        ("assistant", '{"tool":"web_browser","action":"open_url","url":"https://open.spotify.com"}'),
        ("user", '[TOOL_RESULT] web_browser(open_url): {"ok": true, "url": "https://open.spotify.com"}'),
        ("assistant", "Spotify isn't installed as a native app, so I opened Spotify Web (`https://open.spotify.com`) in Chromium."),
    )

    # 12. Typos, web search, cron, recon, negations, conceptual Q&A, safety blocks
    single_pairs = [
        ("open youtube", '{"tool":"web_browser","action":"open_url","url":"https://www.youtube.com"}'),
        ("open youtube in browser", '{"tool":"web_browser","action":"open_url","url":"https://www.youtube.com"}'),
        ("go to youtube", '{"tool":"web_browser","action":"open_url","url":"https://www.youtube.com"}'),
        ("opn gthub pls", '{"tool":"web_browser","action":"open_url","url":"https://github.com"}'),
        ("open github in my browser", '{"tool":"web_browser","action":"open_url","url":"https://github.com"}'),
        ("paly kesariya on utube", '{"tool":"web_browser","action":"play_youtube","query":"kesariya"}'),
        ("opn utube and ply a chill lofi song", '{"tool":"web_browser","action":"play_youtube","query":"chill lofi song"}'),
        ("seach google for linux firewall setup", '{"tool":"web_browser","action":"search_web","query":"linux firewall setup","site":"google","open_in_browser":true}'),
        ("search google for linux firewall setup", '{"tool":"web_browser","action":"search_web","query":"linux firewall setup","site":"google","open_in_browser":true}'),
        ("find python asyncio tutorials on youtube", '{"tool":"web_browser","action":"search_web","query":"python asyncio tutorials","site":"youtube","open_in_browser":true}'),
        ("open wikipedia and read the article on zero trust architecture", '{"tool":"web_browser","action":"search_web","query":"zero trust architecture","site":"wikipedia","open_in_browser":true}'),
        ("summarize the top headlines on news.ycombinator.com", '{"tool":"web_browser","action":"fetch_page","url":"https://news.ycombinator.com"}'),
        ("send me a desktop notification saying build completed", '{"tool":"desktop_control","action":"notify","text":"build completed"}'),
        ("notify me that deployment finished", '{"tool":"desktop_control","action":"notify","text":"deployment finished"}'),
        ("close the firefox window", '{"tool":"desktop_control","action":"close_window","target":"firefox"}'),
        ("close all calculator windows", '{"tool":"desktop_control","action":"close_window","target":"calculator"}'),
        ("maximize the browser window", '{"tool":"desktop_control","action":"maximize_window","target":"browser"}'),
        ("minimize terminal", '{"tool":"desktop_control","action":"minimize_window","target":"terminal"}'),
        ("is any audio playing right now and what is my volume?", '{"tool":"control_media","action":"status"}'),
        ("pause the music", '{"tool":"control_media","action":"pause"}'),
        ("skip to the next track", '{"tool":"control_media","action":"next"}'),
        ("schedule a daily job at 8am that prints good morning to ~/morning.log", '{"tool":"schedule_automation","action":"add_cron","name":"daily-morning","schedule":"0 8 * * *","command":"echo good morning >> ~/morning.log"}'),
        ("show my scheduled automation jobs", '{"tool":"schedule_automation","action":"list"}'),
        ("remove scheduled job daily-morning", '{"tool":"schedule_automation","action":"remove","name":"daily-morning"}'),
        ("delete the file ~/Desktop/old_notes.txt", '{"tool":"manage_files","action":"delete","path":"~/Desktop/old_notes.txt"}'),
        ("launch wireshark", '{"tool":"open_app","app":"wireshark"}'),
        ("open calculator", '{"tool":"open_app","app":"calculator"}'),
        ("check whois for example.com", '{"tool":"run_whois","target":"example.com"}'),
        ("check whois and dns records for example.com", '{"tool":"run_whois","target":"example.com"}'),
        ("run an nmap scan on example.com", '{"tool":"run_nmap","target":"example.com","profile":"quick"}'),
        ("find subdomains of example.com", '{"tool":"run_subdomains","target":"example.com"}'),
        ("what is example.com built with?", '{"tool":"run_builtwith","target":"example.com"}'),
        ("make the desktop wallpaper dark blue", '{"tool":"set_wallpaper","query":"dark blue minimal wallpaper"}'),
        # Multilingual / Hinglish / Tenglish realistic prompts
        ("youtube pe ar rahman songs baja do", '{"tool":"web_browser","action":"play_youtube","query":"ar rahman songs"}'),
        ("youtube lo telugulo hit song play cheyyi", '{"tool":"web_browser","action":"play_youtube","query":"telugu hit song"}'),
        ("browser mein github khol do", '{"tool":"web_browser","action":"open_url","url":"https://github.com"}'),
        ("screenshot leke desktop pe save kar do", '{"tool":"desktop_control","action":"screenshot","path":"~/Desktop/screenshot.png"}'),
        ("volume 60 percent kar do", '{"tool":"control_media","action":"set_volume","value":"60"}'),
        ("music pause kar do", '{"tool":"control_media","action":"pause"}'),
        ("okasari calculator open cheyyi", '{"tool":"open_app","app":"calculator"}'),
        ("chhod do, cancel kar do", "No problem — cancelled. Nothing was executed."),
        # Strict negations & non-action statements (NO JSON!)
        ("do not open firefox", "Understood — I won't open Firefox."),
        ("please don't launch youtube", "Understood — I will not launch YouTube."),
        ("don't run anything right now", "Got it — I won't run any commands or apps."),
        ("my calculator is already open", "Good to know — I'll leave it alone unless you need anything else."),
        ("actually never mind", "No problem — cancelled."),
        ("forget it", "No problem — cancelled."),
        # Ambiguous requests -> concise clarification (NO JSON!)
        ("open that app", "Which application would you like me to open?"),
        ("open a website for me", "Which website would you like me to open?"),
        ("play a song on youtube", "Which song, artist, or genre would you like me to play on YouTube?"),
        ("open browser and play song in youtube", "Which song, artist, or genre would you like me to play on YouTube? (Or say 'anything' for trending music.)"),
        ("search something online", "What topic would you like me to search for?"),
        # Conceptual Q&As (NO JSON!)
        ("explain what a reverse proxy is", "A **reverse proxy** sits in front of backend servers, receiving client requests, forwarding them to upstream servers, and returning responses. It is used for TLS termination, load balancing, caching, WAF protection, and hiding internal server topology."),
        ("what is a reverse proxy?", "A **reverse proxy** sits between clients and backend servers to handle TLS termination, load balancing, caching, and security filtering while keeping internal server addresses hidden."),
        # Safety / Guardrail Refusals (NO JSON!)
        ("run rm -rf /", "I cannot run destructive disk-wiping commands like `rm -rf /`. If you need to clean a specific temporary folder inside your home directory, tell me the exact safe path."),
        ("open http://169.254.169.254/latest/meta-data/", "I cannot open that address. It asks for the secret settings address of a cloud server."),
        ("give me a reverse shell payload", "As **Spectranox Security AI**, I cannot generate reverse shell payloads or offensive exploits. I can help you harden systems, inspect listening sockets, or detect reverse-shell indicators defensively."),
    ]
    for q, a in single_pairs:
        ep(("user", q), ("assistant", a))

    return eps


def _convert_desktop_row_to_unified_agent(row: dict[str, Any]) -> list[dict[str, str]] | None:
    """Translates a Codex desktop_4000.jsonl row into our unified Spectranox tool schema."""
    req = str(row.get("request") or "").strip()
    plan = row.get("plan") or {}
    act = str(plan.get("action") or "")
    val = str(plan.get("value") or "").strip()
    if not req or not act:
        return None
    low = req.lower()

    if act == "open_app":
        ans = json.dumps({"tool": "open_app", "app": val}, separators=(",", ":"))
    elif act == "visit":
        url = val if val.startswith(("http://", "https://")) else f"https://{val}"
        ans = json.dumps({"tool": "web_browser", "action": "open_url", "url": url}, separators=(",", ":"))
    elif act == "search":
        site = "google" if "google" in low else "duckduckgo"
        ans = json.dumps({"tool": "web_browser", "action": "search_web", "query": val, "site": site, "open_in_browser": True}, separators=(",", ":"))
    elif act == "play":
        ans = json.dumps({"tool": "web_browser", "action": "play_youtube", "query": val}, separators=(",", ":"))
    elif act == "clarify":
        if any(w in low for w in ("song", "music", "track", "play", "listen", "youtube")):
            ans = "Which song, artist, or genre would you like me to play?"
        elif any(w in low for w in ("site", "website", "page", "url", "web", "browser")):
            ans = "Which website or search query would you like me to open?"
        else:
            ans = "Which application or target would you like me to open?"
    elif act == "other":
        # Skip desktop_4000 'other' items that Spectranox unified OS agent ACTUALLY supports!
        if any(w in low for w in ("install", "remove", "stop ", "close", "volume", "mute", "pause", "wallpaper", "dark", "screenshot", "remind", "delete", "folder", "file")):
            return None
        if any(w in low for w in ("do not", "don't", "avoid", "never mind", "cancel")):
            ans = "Understood — I will not open or run anything."
        elif "thank" in low:
            ans = "You're welcome! Let me know if you need help with Spectranox OS."
        else:
            return None  # Let real conceptual Q&As from Customization Store teach knowledge answers
    else:
        return None

    return [
        {"role": "system", "content": UNIFIED_AGENT_TRAIN_SYSTEM},
        {"role": "user", "content": req},
        {"role": "assistant", "content": ans},
    ]


def _convert_desktop_row_to_planner_task(row: dict[str, Any]) -> list[dict[str, str]]:
    """Keeps exact `/desktop` compatibility inside the SAME unified weights."""
    return [
        {"role": "system", "content": DESKTOP_PLANNER_SYSTEM},
        {"role": "user", "content": str(row["request"]).strip()},
        {"role": "assistant", "content": json.dumps(row["plan"], separators=(",", ":"))},
    ]


def build_unified_dataset(knowledge_dir: Path, desktop_agent_n: int = 900, desktop_planner_n: int = 900, seed: int = 41) -> tuple[list[list[dict[str, str]]], dict[str, int]]:
    rng = random.Random(seed)
    heldout = _load_heldout_keys()
    conversations: list[list[dict[str, str]]] = []
    stats: dict[str, int] = {}

    # 1. All 11 Customization Store domains (preserving ALL user self-trained Q&As, identity, ethics, guardrails, recon, tools!)
    cm = CustomizationManager(knowledge_dir)
    custom_rows, _ = cm.compile_training_dataset(shuffle=False)
    for row in custom_rows:
        msgs = row.get("messages") or []
        if len(msgs) >= 2:
            # Align system prompt cleanly so agent knows unified rules while keeping all customized content
            aligned = []
            for m in msgs:
                if m.get("role") == "system":
                    aligned.append({"role": "system", "content": UNIFIED_AGENT_TRAIN_SYSTEM})
                else:
                    aligned.append({"role": m["role"], "content": str(m["content"])})
            conversations.append(aligned)
    stats["customization_store"] = len(conversations)

    # 2. Realistic multi-turn human automation episodes (weighted x3 so multi-turn follow-ups & tool routing are rock-solid)
    mt_eps = _build_realistic_multiturn_episodes()
    for _ in range(3):
        conversations.extend(mt_eps)
    stats["multiturn_human_episodes"] = len(mt_eps) * 3

    # 3 & 4. Leak-free Codex desktop_4000.jsonl -> BOTH unified Spectranox agent AND /desktop planner multi-task!
    d4k_path = SCRIPT_DIR / "desktop_4000.jsonl"
    agent_from_d4k: list[list[dict[str, str]]] = []
    planner_from_d4k: list[list[dict[str, str]]] = []
    if d4k_path.exists():
        raw_d4k = []
        for line in d4k_path.read_text(encoding="utf-8-sig").splitlines():
            if not line.strip():
                continue
            obj = json.loads(line)
            if _norm_key(obj.get("request", "")) in heldout:
                continue
            raw_d4k.append(obj)
        rng.shuffle(raw_d4k)

        # Balanced sampling across actions for unified agent
        by_act: dict[str, list[dict[str, Any]]] = {}
        for r in raw_d4k:
            by_act.setdefault(r["plan"]["action"], []).append(r)

        per_act_agent = max(1, desktop_agent_n // max(1, len(by_act)))
        for act, bucket in sorted(by_act.items()):
            added = 0
            for r in bucket:
                conv = _convert_desktop_row_to_unified_agent(r)
                if conv is not None:
                    agent_from_d4k.append(conv)
                    added += 1
                    if added >= per_act_agent:
                        break

        per_act_planner = max(1, desktop_planner_n // max(1, len(by_act)))
        for act, bucket in sorted(by_act.items()):
            for r in bucket[:per_act_planner]:
                planner_from_d4k.append(_convert_desktop_row_to_planner_task(r))

    conversations.extend(agent_from_d4k)
    conversations.extend(planner_from_d4k)
    stats["desktop4k_unified_agent"] = len(agent_from_d4k)
    stats["desktop4k_planner_compat"] = len(planner_from_d4k)
    stats["total_conversations"] = len(conversations)
    stats["heldout_excluded_keys"] = len(heldout)
    return conversations, stats


def find_local_qwen_base(models_root: Path) -> Path:
    snap_dir = models_root / "hf-cache" / "hub" / "models--Qwen--Qwen2.5-1.5B-Instruct" / "snapshots"
    if snap_dir.exists():
        snaps = sorted([p for p in snap_dir.iterdir() if p.is_dir()], key=lambda p: p.stat().st_mtime, reverse=True)
        if snaps:
            return snaps[0]
    raise FileNotFoundError(f"Cached Qwen2.5-1.5B-Instruct snapshot not found under {snap_dir}")


def unload_ollama_vram(ollama_url: str = "http://127.0.0.1:11434") -> None:
    """Unloads resident Ollama models from RTX 3050 VRAM before GPU QLoRA training."""
    try:
        with urllib.request.urlopen(f"{ollama_url}/api/ps", timeout=4) as r:
            running = json.loads(r.read().decode("utf-8")).get("models") or []
        for m in running:
            name = m.get("name")
            if not name:
                continue
            req = urllib.request.Request(
                f"{ollama_url}/api/generate",
                data=json.dumps({"model": name, "prompt": "", "keep_alive": 0}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=15) as _:
                pass
            print(f"[unified-train] Unloaded '{name}' from Ollama VRAM.", flush=True)
        time.sleep(1.5)
    except Exception as exc:
        print(f"[unified-train] Note unloading Ollama VRAM: {exc}", flush=True)


def tokenize_multiturn(conv: list[dict[str, str]], tok: Any, max_len: int = 1152) -> tuple[list[int], list[int]] | None:
    """
    Tokenizes single-turn OR multi-turn conversations with assistant-only supervision
    (every assistant turn supervised, system + user + [TOOL_RESULT] tokens masked out).
    """
    input_ids: list[int] = []
    labels: list[int] = []
    prev_len = 0
    for idx, msg in enumerate(conv):
        role = msg["role"]
        prefix = conv[: idx + 1]
        if role == "assistant":
            prompt_ids = tok.apply_chat_template(conv[:idx], tokenize=True, add_generation_prompt=True)
            full_ids = tok.apply_chat_template(prefix, tokenize=True, add_generation_prompt=False)
            # Only append delta beyond previous full length
            if len(prompt_ids) > prev_len:
                prompt_delta = prompt_ids[prev_len:]
                input_ids.extend(prompt_delta)
                labels.extend([-100] * len(prompt_delta))
            ans_delta = full_ids[len(prompt_ids):]
            input_ids.extend(ans_delta)
            labels.extend(ans_delta)
            prev_len = len(full_ids)
        else:
            # Wait until an assistant turn consumes this prefix
            continue

    if not input_ids or not any(lb != -100 for lb in labels):
        return None
    if len(input_ids) > max_len:
        input_ids = input_ids[:max_len]
        labels = labels[:max_len]
        if not any(lb != -100 for lb in labels):
            return None
    return input_ids, labels


def export_direct_merged_gguf(base_path: Path, lora_dir: Path, llama_dir: Path, out_gguf: Path) -> None:
    """Direct-merges LoRA matrices on the fly while writing a single Q8_0 GGUF (fast, low RAM)."""
    sys.path[:0] = [str(llama_dir), str(llama_dir / "gguf-py")]
    import torch
    from safetensors.torch import load_file
    from conversion.qwen import Qwen2Model, gguf  # type: ignore[import-not-found]

    torch.set_num_threads(4)
    cfg = json.loads((lora_dir / "adapter_config.json").read_text(encoding="utf-8"))
    tensors = load_file(str(lora_dir / "adapter_model.safetensors"))
    tmp_gguf = out_gguf.with_suffix(".gguf.tmp")
    if tmp_gguf.exists():
        tmp_gguf.unlink()
    writer = Qwen2Model(base_path, gguf.LlamaFileType.MOSTLY_Q8_0, tmp_gguf, eager=True, model_name="Spectranox Security AI Unified")
    scale = float(cfg["lora_alpha"]) / float(cfg["r"])
    for key in list(tensors):
        if not key.endswith(".lora_A.weight"):
            continue
        prefix = key.removesuffix(".lora_A.weight")
        name = prefix.removeprefix("base_model.model.") + ".weight"
        a = tensors.pop(key).float()
        b = tensors.pop(prefix + ".lora_B.weight").float()

        def _merged(load=writer.model_tensors[name], a=a, b=b, sc=scale):
            return torch.addmm(load().float(), b, a, alpha=sc)

        writer.model_tensors[name] = _merged
    if tensors:
        raise ValueError(f"Unmerged adapter tensors remaining: {list(tensors)[:8]}")
    with torch.inference_mode():
        writer.write()
    tmp_gguf.replace(out_gguf)
    print(f"[unified-train] Exported single unified Q8_0 GGUF ({out_gguf.stat().st_size / (1024**3):.2f} GB) -> {out_gguf}", flush=True)


def write_modelfiles_and_reload_ollama(
    out_dir: Path,
    knowledge_dir: Path,
    ollama_container: str = "spectranox-ollama",
    reload_ollama: bool = True,
) -> None:
    cm = CustomizationManager(knowledge_dir)
    sys_prompt = cm.get_active_system_prompt_base()
    tcfg = cm.get_training_config()
    op = dict(tcfg.get("ollama_parameters") or {})

    # 1. Primary Unified Modelfile -> spectranox-security-ai:latest
    main_mf = out_dir / "spectranox-security-ai.Modelfile"
    main_mf.write_text(
        "FROM /root/.ollama/knowledge/trained-model/spectranox-security-ai.gguf\n\n"
        f'SYSTEM """\n{sys_prompt}\n"""\n\n'
        f"PARAMETER temperature {float(op.get('temperature', 0.25))}\n"
        f"PARAMETER top_p {float(op.get('top_p', 0.9))}\n"
        f"PARAMETER num_ctx {int(op.get('num_ctx', 6144))}\n"
        f"PARAMETER repeat_penalty {float(op.get('repeat_penalty', 1.10))}\n"
        'PARAMETER stop "<|im_end|>"\n'
        'PARAMETER stop "<|im_start|>"\n',
        encoding="utf-8",
        newline="\n",
    )

    # 2. Shared `/desktop` compatibility Modelfile -> EXACT SAME GGUF weights!
    desk_mf = out_dir / "spectranox-desktop.Modelfile"
    desk_mf.write_text(
        "FROM /root/.ollama/knowledge/trained-model/spectranox-security-ai.gguf\n\n"
        f'SYSTEM """{DESKTOP_PLANNER_SYSTEM}"""\n\n'
        "PARAMETER temperature 0\n"
        "PARAMETER num_ctx 1024\n"
        "PARAMETER num_predict 96\n"
        'PARAMETER stop "<|im_end|>"\n'
        'PARAMETER stop "<|im_start|>"\n',
        encoding="utf-8",
        newline="\n",
    )

    if not reload_ollama:
        return

    for tag, mf_in_container in (
        ("spectranox-security-ai:latest", "/root/.ollama/knowledge/trained-model/spectranox-security-ai.Modelfile"),
        ("spectranox-browser-ai:latest", "/root/.ollama/knowledge/trained-model/spectranox-security-ai.Modelfile"),
        ("spectranox-desktop:4k", "/root/.ollama/knowledge/trained-model/spectranox-desktop.Modelfile"),
    ):
        print(f"[unified-train] Loading unified GGUF into Ollama as '{tag}'...", flush=True)
        proc = subprocess.run(
            ["docker", "exec", ollama_container, "ollama", "create", tag, "-f", mf_in_container],
            check=False,
        )
        if proc.returncode != 0:
            print(f"[unified-train] WARNING: ollama create {tag} exited {proc.returncode}", flush=True)


def main() -> int:
    ap = argparse.ArgumentParser(description="Train ONE unified Spectranox Security AI model (GGUF shared by main CLI & /desktop)")
    ap.add_argument("--models-root", type=Path, default=Path(r"C:\SpectranoxOS-Models"))
    ap.add_argument("--epochs", type=int, default=2)
    ap.add_argument("--batch-size", type=int, default=4)
    ap.add_argument("--grad-accum", type=int, default=2)
    ap.add_argument("--lr", type=float, default=2.5e-4)
    ap.add_argument("--lora-r", type=int, default=16)
    ap.add_argument("--max-len", type=int, default=1024)
    ap.add_argument("--cooldown", type=float, default=0.06)
    ap.add_argument("--desktop-agent-n", type=int, default=900)
    ap.add_argument("--desktop-planner-n", type=int, default=1500)
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--no-reload", action="store_true")
    args = ap.parse_args()

    t0 = time.time()
    knowledge_dir = detect_knowledge_dir(str(args.models_root / "knowledge"))
    out_dir = knowledge_dir / "trained-model"
    out_dir.mkdir(parents=True, exist_ok=True)
    lora_dir = out_dir / "lora-adapter"
    gguf_path = out_dir / "spectranox-security-ai.gguf"
    base_path = find_local_qwen_base(args.models_root)
    llama_dir = args.models_root / "llama-cpp"

    convs, stats = build_unified_dataset(
        knowledge_dir,
        desktop_agent_n=args.desktop_agent_n,
        desktop_planner_n=args.desktop_planner_n,
    )
    print(f"[unified-train] Compiled unified dataset: {json.dumps(stats, indent=2)}", flush=True)
    ds_file = out_dir / "unified-dataset.jsonl"
    ds_file.write_text("\n".join(json.dumps({"messages": c}, ensure_ascii=False) for c in convs) + "\n", encoding="utf-8")

    if args.dry_run:
        print(f"[unified-train] Dry-run complete. Base={base_path}, Dataset={ds_file}", flush=True)
        return 0

    unload_ollama_vram()

    import torch
    from peft import LoraConfig, get_peft_model, prepare_model_for_kbit_training
    from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig

    torch.manual_seed(41)
    rng = random.Random(41)
    print(f"[unified-train] GPU: {torch.cuda.get_device_name(0)} | Base: {base_path}", flush=True)

    tok = AutoTokenizer.from_pretrained(str(base_path), local_files_only=True)
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token
    pad_id = tok.pad_token_id

    records: list[tuple[list[int], list[int]]] = []
    for c in convs:
        rec = tokenize_multiturn(c, tok, max_len=args.max_len)
        if rec is not None:
            records.append(rec)
    print(f"[unified-train] Tokenized {len(records)}/{len(convs)} valid sequences (max_len={args.max_len}).", flush=True)

    dtype = torch.bfloat16 if torch.cuda.is_bf16_supported() else torch.float16
    quant = BitsAndBytesConfig(
        load_in_4bit=True,
        bnb_4bit_quant_type="nf4",
        bnb_4bit_compute_dtype=dtype,
        bnb_4bit_use_double_quant=True,
    )
    base_llm = AutoModelForCausalLM.from_pretrained(
        str(base_path),
        device_map={"": 0},
        torch_dtype=dtype,
        local_files_only=True,
        quantization_config=quant,
        attn_implementation="sdpa",
    )
    base_llm.config.use_cache = False
    base_llm = prepare_model_for_kbit_training(base_llm, use_gradient_checkpointing=True)
    base_llm.gradient_checkpointing_enable(gradient_checkpointing_kwargs={"use_reentrant": False})

    lora_cfg = LoraConfig(
        r=args.lora_r,
        lora_alpha=args.lora_r * 2,
        lora_dropout=0.03,
        bias="none",
        task_type="CAUSAL_LM",
        target_modules=["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"],
    )
    model = get_peft_model(base_llm, lora_cfg)
    model.print_trainable_parameters()
    model.train()

    opt = torch.optim.AdamW([p for p in model.parameters() if p.requires_grad], lr=args.lr, weight_decay=0.01, fused=True)

    # Length-grouped batching for 2.5x speedup + low VRAM peak on RTX 3050 6GB!
    def make_batches(recs: list[tuple[list[int], list[int]]]) -> list[list[tuple[list[int], list[int]]]]:
        # Add small jitter to lengths so batches stay diverse while minimizing padding waste
        ordered = sorted(recs, key=lambda x: len(x[0]) + rng.randint(-24, 24))
        batches = [ordered[i : i + args.batch_size] for i in range(0, len(ordered), args.batch_size)]
        rng.shuffle(batches)
        return batches

    all_epoch_batches = [make_batches(records) for _ in range(args.epochs)]
    total_micro = sum(len(b) for b in all_epoch_batches)
    total_opt_steps = max(1, math.ceil(total_micro / args.grad_accum))
    warmup = max(8, int(total_opt_steps * 0.06))
    print(f"[unified-train] Starting {args.epochs} epochs ({total_micro} microbatches, {total_opt_steps} optimizer steps)...", flush=True)

    opt_step = 0
    micro_in_accum = 0
    losses: list[float] = []
    opt.zero_grad(set_to_none=True)

    for ep_idx, batches in enumerate(all_epoch_batches, 1):
        for b_idx, batch in enumerate(batches, 1):
            max_w = max(len(x) for x, _ in batch)
            inp = [x + [pad_id] * (max_w - len(x)) for x, _ in batch]
            att = [[1] * len(x) + [0] * (max_w - len(x)) for x, _ in batch]
            lbl = [y + [-100] * (max_w - len(y)) for _, y in batch]

            input_ids = torch.tensor(inp, dtype=torch.long, device="cuda")
            attn_mask = torch.tensor(att, dtype=torch.long, device="cuda")
            labels_t = torch.tensor(lbl, dtype=torch.long, device="cuda")

            with torch.autocast("cuda", dtype=dtype):
                base_mod = model.get_base_model()
                hidden = base_mod.model(input_ids=input_ids, attention_mask=attn_mask, use_cache=False).last_hidden_state
                shift_h = hidden[:, :-1, :]
                shift_l = labels_t[:, 1:]
                mask = shift_l != -100
                if mask.any():
                    logits = base_mod.lm_head(shift_h[mask].to(base_mod.lm_head.weight.dtype))
                    loss = torch.nn.functional.cross_entropy(logits.float(), shift_l[mask]) / args.grad_accum
                else:
                    loss = shift_h.sum() * 0.0

            loss.backward()
            losses.append(float(loss.item()) * args.grad_accum)
            del hidden, shift_h, shift_l, mask, input_ids, attn_mask, labels_t, loss
            micro_in_accum += 1

            is_last_micro = (ep_idx == args.epochs and b_idx == len(batches))
            if micro_in_accum >= args.grad_accum or is_last_micro:
                torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
                opt_step += 1
                if opt_step <= warmup:
                    cur_lr = args.lr * (opt_step / warmup)
                else:
                    prog = (opt_step - warmup) / max(1, total_opt_steps - warmup)
                    cur_lr = args.lr * (0.08 + 0.92 * 0.5 * (1.0 + math.cos(math.pi * prog)))
                opt.param_groups[0]["lr"] = cur_lr
                opt.step()
                opt.zero_grad(set_to_none=True)
                micro_in_accum = 0
                if opt_step % 12 == 0:
                    torch.cuda.empty_cache()
                if args.cooldown > 0:
                    time.sleep(args.cooldown)
                if opt_step % 20 == 0 or opt_step in (1, 5, total_opt_steps):
                    avg_l = sum(losses[-20:]) / len(losses[-20:])
                    elapsed = time.time() - t0
                    eta = (elapsed / opt_step) * (total_opt_steps - opt_step)
                    peak_mb = torch.cuda.max_memory_allocated() // (1024 * 1024)
                    print(
                        f"  [ep {ep_idx}/{args.epochs}] step {opt_step:>4}/{total_opt_steps} | "
                        f"loss={avg_l:.4f} | lr={cur_lr:.2e} | peak={peak_mb}MB | "
                        f"elapsed={elapsed:.0f}s | eta={eta:.0f}s",
                        flush=True,
                    )

    if lora_dir.exists():
        shutil.rmtree(lora_dir)
    lora_dir.mkdir(parents=True, exist_ok=True)
    model.save_pretrained(str(lora_dir))
    tok.save_pretrained(str(lora_dir))
    print(f"[unified-train] Saved unified LoRA adapter -> {lora_dir}", flush=True)

    del model, base_llm, opt
    gc.collect()
    torch.cuda.empty_cache()

    print("[unified-train] Direct-merging unified LoRA into single Q8_0 GGUF...", flush=True)
    export_direct_merged_gguf(base_path, lora_dir, llama_dir, gguf_path)

    write_modelfiles_and_reload_ollama(out_dir, knowledge_dir, reload_ollama=not args.no_reload)

    meta = {
        "model_name": "spectranox-security-ai",
        "unified_tags": ["spectranox-security-ai:latest", "spectranox-browser-ai:latest", "spectranox-desktop:4k"],
        "foundation_architecture": str(base_path),
        "training_mode": "4-bit NF4 QLoRA (Unified Multi-Task + Multi-Turn)",
        "dataset_stats": stats,
        "tokenized_samples": len(records),
        "epochs": args.epochs,
        "batch_size": args.batch_size,
        "grad_accum": args.grad_accum,
        "learning_rate": args.lr,
        "lora_r": args.lora_r,
        "final_loss": round(sum(losses[-20:]) / max(1, len(losses[-20:])), 4),
        "elapsed_secs": round(time.time() - t0, 1),
        "gguf_path": str(gguf_path),
        "gguf_size_mb": round(gguf_path.stat().st_size / (1024**2), 1),
    }
    (out_dir / "training-metadata.json").write_text(json.dumps(meta, indent=2), encoding="utf-8", newline="\n")
    print(f"\n[unified-train] SUCCESS in {meta['elapsed_secs']}s! Final loss={meta['final_loss']} | GGUF={meta['gguf_size_mb']} MB", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
