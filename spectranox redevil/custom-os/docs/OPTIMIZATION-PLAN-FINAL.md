# Spectranox OS — FINAL Low-Spec Optimization Plan for Antigravity

**Written:** 2026-12-30 · **This is the single source of truth.** It supersedes `OPTIMIZATION-PLAN-FOR-ANTIGRAVITY.md` (keep that only for the deeper rationale on the physical limits) and `OPTIMIZATION-PLAN-6H-FOR-ANTIGRAVITY.md`.
**Audience:** Antigravity, to execute autonomously for ~6 hours.
**Status:** your current uncommitted work was reviewed, its full test suite run, and your `run35` image **booted all the way to the low-RAM desktop and inspected live**. It works. Build on it; do not restart.

---

## A. Verified state — do not re-derive (checked 2026-12-30)

**Tests (in `spectranox-kali-builder`): 508 pass, 0 fail.** hardware 73/73 · low-end/cross-OS 85 (+1 skip) · build-wiring+home-screen 350 (+1248 subtests).

**Real boot of `run35` (F:\SpectranoxOS-Images\run35) at 2 GB / 1 vCPU / BIOS = tier `low`, booted to the FULL DESKTOP (via `spectranox-noactivate`) and measured live** (`VBoxManage guestcontrol`, user spectranox/spectranox):

| Check | Result |
|-------|--------|
| Boots to desktop | ✅ clean render — top bar + taskbar, dock, shield, clock/CPU/RAM widget. No black screen, no glitch. |
| Tier detection | ✅ `SPECTRANOX_HW_TIER=low` (RAM 1969 MB, 1 CPU) |
| RAM at idle desktop | ✅ **564 MB used, 1405 MB available** (shell widget: RAM 29% / CPU 1%) |
| Per-tier sysctl | ✅ applied (swappiness=140, min_free_kbytes=24576, vfs_cache_pressure=85) |
| zram | ✅ 1.9 G zstd, priority 100 |
| earlyoom | ✅ active |
| Ollama memory cap | ✅ MemoryHigh≈1083 MB / MemoryMax≈1379 MB (55/70% via the generator drop-in) |
| Software display | ✅ Xorg `AccelMethod none` + `LIBGL_ALWAYS_SOFTWARE=1` |
| Autostarts trimmed | ✅ nm-applet, blueman, power-manager, screensaver, VM agents hidden |
| Tools launch | ✅ nmap 7.993 runs; `spectranox` CLI OK |
| Network | ✅ NetworkManager connected (eth0); shell top bar shows network/Wi-Fi — so network is usable without nm-applet (in NAT) |

**So the low-RAM foundation is real and effective.** The 6 hours below fix the specific defects found, add what's missing, attempt 1 GB, and lock it in — each block ending in a **real boot**.

### Defects CONFIRMED / found (fix every one — no "known issue" left behind)
1. **Compositing forced ON on tier `low` / software-display** — CONFIRMED live: `xfwm4 /general/use_compositing = true` on the 2 GB no-GPU desktop. Wasteful on software rendering. → turn compositing OFF when `/run/spectranox/software-display` or tier `low`; keep ON for `standard`/`workstation` with a real GPU.
2. **Inert Ollama drop-in**: `spectranox-hw-tune` writes `/run/systemd/system/ollama.service.d/...` with **no `systemctl daemon-reload`**, so that copy never applies; the PID-1 generator copy is the effective one. → remove the redundant copy (one source of truth) or add the reload.
3. **`nm-applet` hidden unconditionally** — fine in NAT (shell shows network), but on real **Wi-Fi** the user needs a network *picker*. → confirm the Spectranox shell offers Wi-Fi scan/connect on every tier; if it doesn't, stop hiding nm-applet (or hide only when the shell UI is confirmed).
4. **LightDM console-1 VT handover is boot-critical**, validated on this one 2 GB/1 vCPU/BIOS boot only. → test breadth: UEFI, other resolutions, repeat boots, real hardware.
5. Thresholds **2560 / 4608** duplicated across sites → single sourced constant.
6. Only **earlyoom**; no `systemd-oomd` and no per-tool caps for heavy JVM tools.
7. Header comment says "LZ4 zram" but config is zstd (cosmetic).

**FIRST, before any change: `git` commit the current uncommitted tree to a branch** (e.g. `antigravity/low-spec-opt`). Nothing is committed yet — there is no baseline to diff or roll back to.

---

## B. Method & guardrails (apply throughout)
- **Measure on real boots, never estimate.** Use `launch-spectranox.ps1` (it picks safe vCPU counts for the VirtualBox-on-Hyper-V freeze). Boot at **1.5 / 2 / 4 / 8 GB**; record free-RAM-after-desktop, boot time, a screenshot, and `SPECTRANOX_HW_TIER` per tier. Read live state with `VBoxManage guestcontrol <vm> run --username spectranox --password spectranox --exe /bin/sh -- -c '<cmd>'`. To reach the desktop without a licence, add `spectranox-noactivate` to the boot entry (Tab-edit at the isolinux/GRUB menu).
- **Rule out the hypervisor freeze** before calling a stall an OS bug: 1 vCPU, or `maxcpus=2`. A 2-vCPU VBox freeze on this PC is bug #1003, not your target.
- **Remove no tool and no feature.** Optimize = defer / compress / govern / route. Anything removed from the base must be re-addable as a lossless on-demand pack, verified.
- **Fix what you find in the same block.** No "left for later". Only a true blocker stops you — then write `NOT DONE` + the exact blocker.
- **User-facing text: plain words, no internals** (paths/exceptions/addresses go to a root-only log).
- **Storage to D:/F:, not C:.** The patch-bake and `make-dev-disk` write ~2.5 GB to C: via Docker — keep several GB free on C:. For plain verification, **boot the already-baked `run35` from F:** instead of rebuilding where you can. `df` before each bake.
- **Both build paths.** The full build runs the hooks; the **patch path** (`patch-iso-packages.sh`, which made run34/run35) runs only a known set. Every optimization must run on both, and you must **verify it is inside the baked image** before calling it done.
- **Don't bake a public release ISO** until the owner says so. Test images (runNN) on F: are fine.

---

## C. The 6 hours (time-boxed; each block ends in a real boot)

### Block 0 — Baseline across tiers (0:00–0:30)
Boot `run35` at 1.5 / 2 / 4 / 8 GB (use `spectranox-noactivate` to reach the desktop). Record per tier: free-RAM, boot time, screenshot, tier. Confirm the desktop + taskbar render on each.
**Acceptance:** a baseline table (tier → free MB, boot s, screenshot).

### Block 1 — Fix the confirmed defects (0:30–1:30)
Compositing OFF on `software-display`/`low`; remove the inert Ollama drop-in (keep the generator); verify the shell's Wi-Fi UI and stop hiding `nm-applet` unless that UI is confirmed; lift `2560`/`4608` to one constant; fix the "LZ4"→"zstd" comment.
**Acceptance:** patch-rebuild, boot 2 GB: `use_compositing=false` on low, Wi-Fi selectable (or nm-applet restored), Ollama cap still applied. Record.

### Block 2 — Memory governance so nothing freezes (1:30–2:30)
Add `systemd-oomd` alongside earlyoom; put heavy tools (Ghidra, Burp, ZAP, metasploit) in a memory-capped cgroup slice; on a kill show a plain-language `spectranox-notifier` message. On `low`, heavy GUI tools prompt "needs ~N GB, you have M — run anyway?".
**Acceptance:** a scripted memory-pressure test on 2 GB — the offender is killed, desktop/shell/X survive, plain notice shown. Record.

### Block 3 — The 1 GB "Light" boot entry (2:30–3:30)
Add a GRUB/isolinux **"Spectranox (Light)"** entry (mask heaviest services on cmdline, compositing off, AI=cloud, tools on-demand). Build on the zstd-19 initramfs; trim initrd firmware **with its modules** (keep i915/amdgpu/radeon, cryptsetup, splash) to shrink the initrd floor.
**Acceptance:** a **real 1.0 GB boot** of the Light entry — record whether it reaches a usable session. **If it still panics, report the true lowest RAM that boots** (do not claim 1 GB). The 1.5 GB normal boot must still work.

### Block 4 — Tool breadth on low RAM, nothing lost (3:30–4:30)
Wire the on-demand pack path (`spectranox_blackarch.py` / `pack=`) into the tracked `spectranox_os_actions.py` / `spectranox-cli.py` (documented but not yet applied).
**Acceptance:** a **tool-launch sweep** on a 2 GB boot across categories (nmap, sqlmap, nikto, gobuster, hydra, wpscan, metasploit, ghidra, burp): each launches (or, if heavy, warns then launches). **Zero "command not found"** for catalog tools. Record per-tool.

### Block 5 — AI route-by-tier surfaced + no regression on capable HW (4:30–5:30)
Make the OS consume `spectranox_hardware.py`'s `recommend()` and **show the route + reason** in the assistant UI and `spectranox ai status`: no-GPU/low → cloud with a plain reason; offline low-spec → a graceful plain message (never a stack trace); honour the budget cap. Boot **8 GB** (+ a GPU profile if available) to confirm low-spec defaults did **not** regress a capable machine.
**Acceptance:** three-route test (no-GPU 2 GB online→cloud; 8 GB→local; no-GPU offline→graceful) + unregressed 8 GB boot. Record.

### Block 6 — Future-proofing + honest report (5:30–6:00)
One sourced config for build params (incl. the mksquashfs level duplicated across ~7 call sites — change all or none). Confirm every optimization runs on **both** build paths and is **inside the baked image**. Add new shipped files to the **guard manifest** (`sign-manifest.sh`). Add/keep a **CI low-RAM boot gate** (1.5 & 2 GB) that fails on a free-RAM/boot-time regression. Write `reports/optimization-run-NN.md`: measured before/after per tier, the **1 GB result stated honestly**, per-tool RAM floors, printed honest spec (min 1.5 GB; Light targets 1 GB; comfortable 2–3 GB; recommended 8 GB).
**Acceptance:** report with real numbers; guard manifest covers new files; CI gate in place.

---

## D. Definition of done (honest)
1.5 GB boots smoothly and 2 GB is comfortable (already true: ~564 MB used on the 2 GB desktop); every tool still launches; the AI works on every tier (cloud where no GPU/low RAM, with the reason shown); nothing freezes the desktop under pressure; capable hardware is unregressed; a CI gate keeps it true through updates — **all proven by recorded real boots, with the 1 GB (Light) result reported honestly whatever it is**, no tool or feature removed. Commit each block's work to the branch as you go.
