# Spectranox OS — Final 6-Hour Optimization Plan for Antigravity

**Written:** 2026-12-30 · Companion to `OPTIMIZATION-PLAN-FOR-ANTIGRAVITY.md` (read that for the full rationale and the honest physical limits).
**Audience:** Antigravity, to execute autonomously for ~6 hours.
**Starting point verified by the author:** your current uncommitted work was reviewed and **tested on a real boot**. It is in good shape — build on it, don't restart.

---

## A. Where things actually stand (verified 2026-12-30, do not re-derive)

**Your optimization layer works.** Confirmed by running your own tests and by booting your `run35` image at **2 GB / 1 vCPU** (= tier `low`) and reading the live system:

- All tests pass: hardware **73/73**, low-end/cross-OS **85**, build-wiring+home-screen **350 (+1248 subtests)**. 508 total, 0 failures.
- `run35` boots clean to the rendered license screen at 2 GB (no black screen).
- Live, inside the booted OS: `SPECTRANOX_HW_TIER=low`; `/run/spectranox/low-ram` + `software-display` present; **per-tier sysctl applied** (swappiness=140, min_free_kbytes=24576, vfs_cache_pressure=85); **zram** 1.9 G zstd; **earlyoom** active; **Ollama capped** (MemoryHigh≈1083 MB / MemoryMax≈1379 MB via the generator drop-in); Xorg `AccelMethod none`; autostarts trimmed. Only **~421 MB used** at the license screen, 1548 MB free.

**So the foundation is solid.** The 6 hours below are: (1) fix the specific defects found in review, (2) add the missing governance and the 1 GB attempt, (3) prove tool breadth and AI-by-tier, (4) lock it in for future updates — every block ending in a **real boot**, not an assertion.

**Defects found in review + boot (fix these; don't leave any "known issue"):**
1. `spectranox-hw-tune` writes an Ollama drop-in under `/run/systemd/system/ollama.service.d/` **without `systemctl daemon-reload`**, so that copy is inert. The PID-1 generator copy is what actually applies. → remove the redundant/ineffective copy; keep ONE source of truth.
2. **XFCE compositing is forced ON unconditionally** (`use_compositing=true`) regardless of GPU/tier — wrong for no-GPU / `low` / `software-display`, where it costs responsiveness.
3. **`nm-applet` is hidden unconditionally** — only safe if the Spectranox shell genuinely provides network UI on every tier. If it doesn't, users on real Wi-Fi lose network control.
4. The **LightDM console-1 VT handover is boot-critical** and was validated on this one 2 GB/1 vCPU/BIOS boot only — it needs breadth (UEFI, other resolutions, repeat boots, real hardware).
5. Hardcoded thresholds **2560 / 4608** are duplicated across sites → single source.
6. Only **earlyoom**; no `systemd-oomd` and no per-tool memory caps for heavy JVM tools.
7. Header comment says "LZ4 zram" but the config is zstd (cosmetic).

**FIRST, before any change:** `git` commit the current uncommitted tree to a branch (e.g. `antigravity/low-spec-opt`) so there is a baseline to diff and roll back. Right now nothing is committed.

---

## B. Method & guardrails (apply throughout)

- **Measure on real boots, never estimate.** Use `launch-spectranox.ps1` (it already picks safe vCPU counts for the VirtualBox-on-Hyper-V freeze). Boot `run35` (and your rebuilds) at **1.5, 2, 4, 8 GB**; record free-RAM-after-desktop, boot time, and a screenshot per tier. Read live state with `VBoxManage guestcontrol <vm> run --username spectranox --password spectranox --exe /bin/sh -- -c '<cmd>'`.
- **Rule out the hypervisor freeze** before calling any stall an OS bug: 1 vCPU, or `maxcpus=2`. A 2-vCPU VBox freeze on this PC is bug #1003, not your target.
- **Remove no tool and no feature.** Optimize = defer / compress / govern / route. Anything taken out of the base must be re-addable as a lossless on-demand pack, verified.
- **Fix what you find in the same block.** No "left for later". Only a real blocker stops you — then write `NOT DONE` + the exact blocker.
- **User-facing text: plain words, no internals** (no paths/exceptions/addresses; those go to a root-only log).
- **Storage to D:/F:, not C:.** The patch-bake and `make-dev-disk` write ~2.5 GB to C: via Docker — keep several GB free on C:. For plain verification, **boot the already-baked `run35` from F:** instead of rebuilding where you can. Check `df` before each bake.
- **Both build paths.** A full build runs the hooks; the **patch path** (`patch-iso-packages.sh`, which is what made run34/run35) runs only a known set. Any new optimization must run on both, and you must **verify it is inside the baked image** before calling it done.
- **Don't bake a public release ISO** until the owner says so. Test images (runNN) on F: are fine.

---

## C. The 6 hours (time-boxed; each block ends in a real boot)

### Block 0 — Baseline across tiers (0:00–0:30)
Boot `run35` at 1.5 / 2 / 4 / 8 GB. For each: record free-RAM, boot time, screenshot, and `SPECTRANOX_HW_TIER`. **Reach the actual desktop** on the 2 GB boot (use the Free-License flow or add `spectranox-noactivate` to the boot entry) and screenshot the **desktop + taskbar/shell** — this is the view the earlier test could not reach (it stopped at the license screen). Confirm the shell, top-bar taskbar, and menus render on `low`.
**Acceptance:** a baseline table (tier → free MB, boot s, screenshot) + a confirmed low-tier desktop screenshot.

### Block 1 — Fix the review defects (0:30–1:30)
- Compositing **OFF** when `/run/spectranox/software-display` or tier `low` (keep ON for `standard`/`workstation` with a real GPU).
- Remove the inert `/run/systemd/system` Ollama drop-in (or add the missing `daemon-reload`); keep the generator as the single source.
- Verify the shell's network UI on every tier; **stop hiding `nm-applet` unless** the shell UI is confirmed present and working — otherwise hide it only when the shell is detected.
- Lift `2560`/`4608` to one sourced constant; fix the "LZ4"→"zstd" comment.
**Acceptance:** patch-rebuild, boot 2 GB: compositing confirmed off on `low`, network reachable **and** user-controllable, Ollama cap still applied, tiers unchanged. Record.

### Block 2 — Memory governance so nothing freezes (1:30–2:30)
- Add **`systemd-oomd`** as a second layer to earlyoom; put heavy tools (Ghidra, Burp, ZAP, metasploit, big scanners) in a **memory-capped cgroup slice**; on a kill, show a **plain-language** notice via `spectranox-notifier` (no internals). On `low`, heavy GUI tools show "this needs ~N GB, you have M — run anyway?".
**Acceptance:** a scripted memory-pressure test on a 2 GB boot — the **offender** is killed, the desktop/shell/X survive, and a plain notice appears. Record the evidence.

### Block 3 — The 1 GB "Light" boot entry (2:30–3:30)
- Add a GRUB/isolinux **"Spectranox (Light)"** entry: masks the heaviest services on the kernel cmdline, forces compositing off, AI = cloud, tools on-demand. Build on your **zstd-19 initramfs**; trim initrd firmware **with its modules** (keep i915/amdgpu/radeon, cryptsetup, splash) to shrink the initrd floor that blocks 1 GB.
**Acceptance:** a **real 1.0 GB boot** of the Light entry — record whether it reaches a usable session. **If it still panics, report the true lowest RAM that boots** (do not claim 1 GB). The 1.5 GB normal boot must still work.

### Block 4 — Tool breadth on low RAM, nothing lost (3:30–4:30)
- Wire the on-demand pack path (`spectranox_blackarch.py` / `pack=`) into the tracked `spectranox_os_actions.py` / `spectranox-cli.py` (documented but not yet applied). Ensure any catalog tool pages in cleanly on `low`.
**Acceptance:** a **tool-launch sweep** on a 2 GB boot across categories (nmap, sqlmap, nikto, gobuster, hydra, wpscan, metasploit, ghidra, burp): each launches, or (if a known heavy one) shows the RAM-warning then launches when confirmed. **Zero "command not found"** for catalog tools. Record per-tool pass/declined/fail.

### Block 5 — AI route-by-tier surfaced + no regression on capable HW (4:30–5:30)
- Make the OS consume `spectranox_hardware.py`'s `recommend()` and **show the chosen route + reason** in the assistant UI and `spectranox ai status`: no-GPU/low → cloud with a plain reason; offline low-spec → a graceful plain message (never a stack trace). Honour the existing budget cap on paid cloud.
- Boot **8 GB** (and a GPU profile if available) to confirm the low-spec defaults did **not** regress a capable machine (local model still used; compositing/services normal).
**Acceptance:** three-route test (no-GPU 2 GB online → cloud; 8 GB → local; no-GPU offline → graceful message) **and** an unregressed 8 GB boot. Record.

### Block 6 — Future-proofing + honest report (5:30–6:00)
- One sourced config for build params (incl. the mksquashfs level duplicated across ~7 call sites — change all or none). Confirm every optimization runs on **both** build paths and is **inside the baked image**. Add new shipped files to the **guard manifest** (`sign-manifest.sh`). Add/keep a **CI low-RAM boot gate** (1.5 & 2 GB) that fails the build on a free-RAM/boot-time regression.
- Write `reports/optimization-run-NN.md`: measured before/after per tier, the **1 GB result stated honestly**, per-tool RAM floors, and the printed honest spec (min 1.5 GB; Light entry targets 1 GB; comfortable 2–3 GB; recommended 8 GB).
**Acceptance:** the report exists with real numbers; the guard manifest covers new files; the CI gate is in place.

---

## D. Definition of done (honest)
1.5 GB boots smoothly and 2 GB is comfortable; every tool still launches; the AI works on every tier (cloud where no GPU/low RAM, with the reason shown); nothing freezes the desktop under pressure; capable hardware is unregressed; a CI gate keeps it true through updates — **all proven by recorded real boots, with the 1 GB (Light) result reported honestly whatever it is**, and no tool or feature removed. Commit each block's work to the branch as you go.
