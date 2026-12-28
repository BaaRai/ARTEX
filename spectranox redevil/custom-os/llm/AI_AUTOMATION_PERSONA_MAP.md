# Spectranox OS AI — what each kind of user does, and what the AI automates

How to read the tags:
- ✅ **Automated** — the OS AI does it directly from a plain-English (or spoken) command, via the
  tool named in brackets. Works today in code; the model learns the newer ones once the
  customization store is re-seeded from the blueprint (`DEFAULT_SYSTEM_PROMPT`).
- ▶ **User-initiated** — the AI runs it when the user explicitly asks for that tool/scan by name
  (e.g. "run nikto on X"), with the normal guardrail check. Not chained on the AI's own initiative.
- ⛔ **Not auto-driven, by design** — an offensive action the AI will NOT perform autonomously.
  Claude's API refuses the autonomous-attacker role, and the on-device guardrails refuse exploit
  payloads / malware / credential brute-force / anti-bot bypass. The *tool* can still be launched
  when the **user** names it on a target they are authorized to test; `spectranox engage` reaches
  candidate findings and then STOPS at a human checkpoint before any proof step.

This file is the honest answer to "automate everything": the benign + authorized-defensive surface
is automated; the offensive-autonomy part is deliberately left to an explicit human command.

---

## 1. Normal user (daily desktop use)

| Action | Status |
|---|---|
| Change wallpaper (local or fresh from the web) | ✅ `set_wallpaper` |
| Dark / light mode, theme, icons, fonts, panel, workspaces count | ✅ `customize_desktop` |
| Volume up/down/set, mute/unmute | ✅ `configure_system volume` / `mute` |
| Mute / unmute the microphone | ✅ `configure_system mic_mute` |
| Brightness up/down/set, night light | ✅ `configure_system brightness` / `night_light` |
| Open / launch an app ("open Firefox", "the file manager") | ✅ `open_app` |
| Open a settings page (display, network, sound, power, …) | ✅ `desktop_control open_settings` |
| Open a folder in the file manager | ✅ `desktop_control open_folder` |
| Lock screen / suspend / log out · restart · shut down (user confirms) | ✅ `desktop_control lock_screen` / `suspend` / `power_menu` |
| Keep awake (caffeine / presentation mode) | ✅ `configure_system keep_awake` |
| Do Not Disturb (silence notifications) | ✅ `configure_system do_not_disturb` |
| Bluetooth on / off / status | ✅ `configure_system bluetooth` |
| Wi-Fi list / on-off / connect to a network | ✅ `configure_system wifi_list` / `wifi_toggle` / `wifi_connect` |
| Screenshot (full / active window / selected region, to a file) | ✅ `desktop_control screenshot` |
| Take / manage windows (focus, close, min, max), switch workspace, show desktop | ✅ `desktop_control` |
| Clipboard copy / read | ✅ `desktop_control clipboard_set` / `clipboard_get` |
| Play / pause / next music or video, change the playing song | ✅ `control_media` |
| Play a song/video on YouTube, search the web, open a website, read a page | ✅ `web_browser` |
| Battery level, disk space, RAM, IP address, uptime, open windows/ports | ✅ `desktop_control battery` / `inspect_system` |
| Find / read / copy / move / rename / zip files & folders | ✅ `find_files` / `read_path` / `manage_files` |
| Install / remove / update a program | ✅ `manage_packages` |
| Set hostname, timezone, resolution, DNS, default browser, a keyboard shortcut | ✅ `configure_system` |
| Run any shell command | ▶ `run_system_command` (guarded) |
| Remind me / schedule something at a time | ✅ `schedule_automation` |
| Send email, post publicly, buy something, move money | ⛔ not an OS-AI action (out of scope) |

**Normal-user verdict: effectively fully automated.**

## 2. Noob (learning Kali / security)

| Action | Status |
|---|---|
| "What can this OS do?" / list the security tools | ✅ `discover_spectranox_tools` (now shows a category overview) |
| "Show me the web / password / wifi / forensics tools" (browse by category) | ✅ `discover_spectranox_tools` (category + keyword search) |
| "What is nmap / wireshark?" — explain / study a tool | ✅ `study_app` |
| List installed applications | ✅ `list_apps` |
| Ask a security / Linux concept question | ✅ plain chat (no tool) |
| Open a safe practice lab in a private browser | ✅ student mode (`spectranox student`) |
| "Scan this website and explain what you find" (a lab / own site) | ▶ `spectranox scan` (recon + plain-English read-out) |
| Update the system / install a learning tool | ✅ `manage_packages` |
| Cover my traffic (Tor/VPN) — "am I anonymous?" | ✅ `spectranox opsec on/off/status` |
| Rotate Tor identity | ✅ `tor_new_identity` |

**Noob verdict: fully automated for learning, browsing and safe practice.**

## 3. Security expert (authorized pentest / defense)

Kali's own tool menu groups map to the catalog categories (counts from the shipped catalog):
web_security (13), dns_osint/OSINT (11), forensics (8), service_enum (7), password_audit (6),
wireless (5), privacy (5), network_discovery (5), packet_capture (4), reverse_engineering (3),
network_diagnostics (3), plus vulnerability_research, tls_crypto, system_audit, sniffing,
security_framework, database_assessment, recon, secret_scanning.

| Workflow step | Status |
|---|---|
| Recon: WHOIS/RDAP, DNS, subdomains, tech fingerprint, traceroute, TLS check | ✅ `run_whois` / `run_subdomains` / `run_builtwith` / `run_tls_check` / `run_traceroute` |
| Port & service scan (nmap), full recon sweep | ✅ `run_nmap` / `full_recon_scan` (`spectranox scan`) |
| Run a specific named tool on an authorized target ("run nikto/whatweb/… on X") | ▶ `run_spectranox_tool` (guarded; user names it) |
| End-to-end engagement: recon → enum → candidate findings → **human checkpoint** → verify | ▶ `spectranox engage` (stops for the operator before any proof step) |
| Black-box CTF solve on a lab you're allowed to use | ▶ `spectranox ctf` |
| Packet capture / traffic analysis of your own machine | ▶ named tool (tcpdump/tshark/wireshark) |
| Read a saved scan report / export an OWASP Top-10 report | ✅ `read_saved_scan` / `owasp` |
| Schedule a scan or a batch of tools for later | ✅ `schedule_automation at` |
| Lock down / emergency wipe posture | ▶ `sudo protocol lockdown` (user types it) |
| **Exploitation, payload/malware generation, password brute-forcing, wireless deauth/crack, anti-bot/CAPTCHA bypass, autonomous "attack until you get in"** | ⛔ **not auto-driven** — Claude's API refuses this role; on-device guardrails refuse it. The individual tools exist and run when the **user** explicitly invokes them on an authorized target; the AI will not chain them toward an intrusion on its own. |

**Expert verdict: the whole *authorized-defensive and recon* surface is automated; the *offensive*
surface is available as explicit, user-initiated tool runs with a human checkpoint — never as
autonomous AI-driven intrusion. This is the deliberate, documented ceiling, not a missing feature.**

---

### Why "automate literally everything" is not the goal
Two hard limits established by testing (carried from the main session, re-confirmed here):
1. **Claude's API refuses the autonomous-attacker role** — so "run attack tools on their own
   until the goal" will not work even with Claude connected.
2. **The on-device model is weak** — fine for 1–2 step benign ops and running a named tool, but it
   is not a reliable autonomous offensive agent.

So the OS AI is built to be a reliable **assistant/operator** for everyday use, learning, and
authorized recon/defense — fast and hands-free — while offensive actions stay a deliberate,
human-initiated choice. That is the safe and honest shape of "do everything."
