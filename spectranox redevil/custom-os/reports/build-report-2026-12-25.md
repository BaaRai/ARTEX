# Spectranox Security OS — build 2026-12-25 (run 22)

## What you have now

**The final image (run 22):** `D:\SpectranoxOS-Images\run22\`
- **ISO** `spectranox-1.0-amd64.iso` — 13.04 GB, signed, image check passed. SHA-256 `91515a54f8a5d796fde2ed36dacd1c263b1fc1fb9aaa1c89552ac8c73bf4fdaa`.
- **OVA** `Spectranox-Security-OS-1.0.ova` — 14.83 GB. Imports as "Spectranox Security OS 1.0" (dry-run import passed). Boots to the branded license screen.

The OVA imports with 2 CPU / 4 GB by default; raise it on import if you want. (The 6-CPU / 18-GB machine you asked me to start is a separate live VM, `sx-run22-demo`, still running.)

## Everything that went into this image

**Your Excel screen changes (all 16):** Updates page reads "Spectranox Security OS"; Privacy page redesigned with icons + the **training opt-in checkbox** (off by default, records consent only, sends nothing); Remote control, Feedback, Plans and Credits each their own page; About shows a **percentage** of files (not a count) and the **release date**; AI terminal **banner** (SPECTRANOX, "SECURITY OS v1.0", 2,000+ tools, 79 AI tools, company, website); About window dropped the "red evil" tagline; admin can **turn any tool on/off** (global or per user), disabled tools say "temporarily disabled for you, contact our team"; guardrails and knowledge are **not user-editable** and refresh from the cloud; **Skills Uprise LMS portal pinned first** in its menu category.

**Five gaps a review caught, all fixed:** the tool on/off switch now also blocks the **AI/terminal** path and the **Applications menu** (not just the shield menu); the LMS "first" pin actually reaches the built image; the Updates status line also reads "Spectranox Security OS"; the training opt-in persists on a real device; and two smaller fixes (a control-service account check, a Windows-only test crash).

**Your free-activation changes:** the license screen button now reads **"No key yet? Activate your Free License"** and opens the website free sign-up; the Free plan's button reads **"Start For Free"**.

## Checked on the real installed system (run 22, installed to a disk and booted)

- Boot menu: fully branded "Spectranox Security OS 1.0" — no Kali or Debian anywhere.
- Installer: branded Spectranox (no Debian logo); it **asks for the account name, username and password** — install completed cleanly.
- Installed system boots from disk to the branded license screen showing **"No key yet? Activate your Free License"**.
- Clicking it → **"Continue on the website"** for Free Edition, with a QR and `spectranox.in/securityos/license` — the website free sign-up you chose.
- Plans screen (checked on the live boot): three editions with live prices from the server (Free, Security ₹7,499, Ultimate ₹16,499) and their feature differences.

Test account on the installed OVA: user **spectranox**, password **Spectranox2026** (a test password; change it after import).

## Tests

Targeted suites all green (~730+ tests: plans library, activation screen, settings pages, control plane, updater, tool-gating, build wiring, remote paid-only, package settings, excel-ships). The full suite was still finishing at report time with **0 failures**.

## What waits for you

1. **Chat / remote-AI screen redesign (run 23)** — queued, with your example.com screenshot as the reference. One thing to confirm: I'll match the chat + remote-session design and the "Upgrade to use Spectranox AI" banner, but **not** copy the website's account nav (Invoices, Licence orders, Change requests, Delivery & revenue) into the OS, since those are website-account features. Tell me if you do want the full account sidebar inside the OS.
2. **Website upload** (from the earlier website session): until `spectranox-site-fixes.zip` is uploaded to `public_html`, the plan buttons and update checks on the live site are not live.
3. **Not verified on the real desktop:** the AI terminal banner, the Applications menu order, and the Settings pages were checked by tests and off-screen renders, but not on the booted desktop — reaching the desktop needs a license key or the test bypass, which I did not use on the final image. The doomsday/lockdown screens have the new look, but I never ran a real lockdown.

## Notes on this PC
- VirtualBox here runs on Hyper-V; multi-CPU guests can freeze until a keypress (a known timer bug). The 6-CPU VM booted fine this time; if a guest ever looks stuck, a click or keypress wakes it.
- The covert full-logging request (sheet 2) was not built; only the opt-in consent checkbox was, as agreed.
