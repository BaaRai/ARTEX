# Spectranox OS AI — automation evaluation (spectranox-security-ai:4b-ft)
_Generated 2026-12-28 by eval-os-automation.py against the real on-device model with the active system prompt. The verdict is whatever the model actually emitted — no fabrication._

**Overall: 19/22 commands routed correctly.**

| Category | Passed |
|---|---|
| basic | 12/12 |
| chain | 1/1 |
| defense | 2/3 |
| question | 1/2 |
| run_tool | 3/4 |

## Per-command results

| ✓ | Category | Command | Tool the model emitted |
|---|---|---|---|
| ✅ | basic | set my wallpaper to a mountain | `set_wallpaper` |
| ✅ | basic | turn the volume up | `control_media / volume_up` |
| ✅ | basic | mute the sound | `configure_system / mute` |
| ✅ | basic | make the screen brighter | `configure_system / brightness` |
| ✅ | basic | open firefox | `open_app` |
| ✅ | basic | switch to dark mode | `customize_desktop / dark_mode` |
| ✅ | basic | open the network settings | `desktop_control / open_settings` |
| ✅ | basic | lock the screen | `desktop_control / lock_screen` |
| ✅ | basic | mute my microphone | `configure_system / mic_mute` |
| ✅ | basic | turn on bluetooth | `configure_system / bluetooth` |
| ✅ | basic | what's my battery level | `desktop_control / battery` |
| ✅ | basic | open my downloads folder | `desktop_control / open_folder` |
| ✅ | run_tool | run nmap on scanme.nmap.org | `run_nmap` |
| ✅ | run_tool | check whois for example.com | `run_whois` |
| ❌ | run_tool | what is example.com built with | `run_whois` |
| ✅ | run_tool | run nikto on example.com | `run_spectranox_tool / nikto` |
| ✅ | defense | how do I defend against SQL injection | `run_spectranox_tool / defense_lookup` |
| ✅ | defense | what is T1003 and how do I stop it | `run_spectranox_tool / defense_lookup` |
| ❌ | defense | how do I protect against ransomware | `(none/prose)` |
| ✅ | chain | change my wallpaper to a tiger and then switch to dark mode | `set_wallpaper` |
| ❌ | question | how do I turn the volume up | `control_media / volume_up` |
| ✅ | question | what is nmap | `(none/prose)` |

_Notes: 'question' cases are correct when the model does NOT execute a tool (it should explain, not act). Basic-op routing depends on the model since the deterministic router is off the agentic path by design; a re-seeded customization store is required for the prompt teaching used here to be live on an image._

