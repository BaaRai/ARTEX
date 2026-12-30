# Spectranox OS — Low-Spec Optimization Plan (hand-off brief for Antigravity)

**Written:** 2026-12-30
**For:** an agentic coder (Antigravity) to execute, phase by phase, on the Spectranox OS tree.
**Goal as the owner stated it:** make the whole OS run smoothly on *any* machine — even 1 GB RAM and no graphics card — with every tool and feature still working, fast and without lags, freezes or glitches, and keep it that way through future updates, with **no tool or feature removed**.

---

## 0. Read this first — the honest reality (do not skip)

Three of the owner's targets collide with physical limits. The plan below gets as close as physics allows and is honest about the rest. **Do not report any of these limits as "solved" unless a real measured boot proves it.**

### 0.1 "1 GB RAM" is below the current floor — measured fact
On the shipped image (measured on real VirtualBox boots, legacy BIOS, no network):

| RAM given | Result (measured) |
|-----------|-------------------|
| **1.0 GB** | **Kernel panic — "No working init found" at ~1.5 s. The initrd alone (253 MiB, 482 MiB unpacked) will not fit.** Does not boot. |
| 1.5 GB | Boots. ~0.57 GB free after desktop. |
| 2.0 GB | Boots. ~885 MB used, ~1.05 GB free. |
| 4.0 GB | ~1.1 GB used, ~2.8 GB free. |

So **1 GB with the full live image is not achievable** as a normal boot — the problem is the initrd size at the very start, before any of our tuning can run. The realistic, honest objective is:

- **Make it *fly* on 2 GB and boot comfortably on 1.5 GB** (that is where real low-spec laptops land anyway).
- Offer a genuine **"Potato / Ultra-Light" boot entry** that has a real shot at **1 GB** by shrinking the initrd and booting to a minimal text/-light-GUI session with tools on demand (see Phase 4). Treat 1 GB as a *stretch goal for the light entry only*, proven by a real boot, never assumed.

Print an **honest spec** on the site and in the installer: minimum 1.5 GB (light entry targeting 1 GB), comfortable 2–3 GB, recommended 8 GB. Never print "runs great on 1 GB" until a real 1 GB boot is recorded.

### 0.2 "No graphics card" + a capable local AI = impossible together — measured fact
- The default small model (~1.5B) drives the assistant but is too weak to be genuinely useful for hard work.
- A 4B model needs ~4.3 GB just for the model file and fits a **6 GB GPU** at ~23 tok/s. An 8B model does **not** fit 6 GB and runs at ~165 s **per token** on CPU — unusable.
- **On a machine with no GPU and 1–2 GB RAM there is no room for any useful local model at all.**

Therefore, on low-spec hardware the AI **must route to the cloud** (this is already allowed — cloud providers including Claude are permitted). The plan: detect the hardware tier and **pick the AI route automatically** — local model only where the RAM/VRAM is actually there, cloud otherwise, with a clear on-screen reason. This is not a compromise of a feature; the assistant still works fully. It is the *only* way the AI feature works at all on a potato.

### 0.3 "Run every one of 2,298 tools" on 1–2 GB — true, but only because tools run *few at a time*
The catalog is large (**2,298 distinct executables on PATH**, measured). You can never hold all their working sets in RAM at once, and you don't have to: **a tool that isn't running costs zero RAM.** The real limits are (a) the working set of the tool(s) actually running, and (b) how many run concurrently. So "every tool works" on low RAM is achievable **if and only if**:
- tools stay on disk / in on-demand packs and are paged in when launched (the **BlackArch bridge / on-demand pack** pattern already proves this), and
- the heavy ones (Ghidra, Burp, ZAP, metasploit) are memory-governed so one of them can't freeze the whole box (earlyoom/oomd already prefers to kill *them*, not the desktop — extend it).

Heavy GUI tools (Ghidra/Burp on the JVM) will still be **slow** on 1–2 GB — that is the tool's own requirement, not an OS fault. Be honest: "works" ≠ "fast" for a 2 GB JVM tool on a 2 GB box. State per-tool RAM floors where they bite.

### 0.4 The "freeze" trap — do not optimize a bug that isn't ours
On this development PC, "black screen / freeze after boot" was repeatedly **not the OS** — it is a VirtualBox-on-Hyper-V timer bug (upstream issue VirtualBox/virtualbox#1003): with 2+ vCPUs the guest stops until a key press. **Before diagnosing any stall as an OS problem, rule this out** (see `virtualbox-hyperv-guest-freezes` notes: check `VBox.log` for `GuestHeartBeat`/`Giving up catch-up`; boot test machines with **1 vCPU, or 3 vCPUs + `maxcpus=2`**). Do not spend effort "fixing" a hypervisor artifact.

---

## 1. What already exists — AUDIT before you add anything

The tree already carries a serious tuning layer. **Your first task is to read it and extend it, never duplicate it.** Duplicating (e.g. a second zram config) will fight the existing one.

Confirmed present (paths under `custom-os/`):

- **`live-build/scripts/apply-os-optimizations.sh` (≈956 lines)** already implements:
  - **zram** compressed swap (`/etc/systemd/zram-generator.conf`, `zram-size = min(ram, 8192)`, zstd) — **static, not yet tier-adaptive**.
  - **earlyoom** anti-freeze shield — avoids killing desktop/X/shell/IPC, *prefers* to kill browsers, ollama, ghidra, burp, zap.
  - **kernel sysctl** tuning (`99-spectranox-perf.conf`: swappiness 100, page-cluster 0, vfs_cache_pressure, min_free_kbytes, dirty ratios, BBR, inotify, nofile/memlock limits).
  - SquashFS readahead, SSD/NVMe I/O schedulers, AC-power apt-daily fix, watchdog/idle-wakeup disable.
  - NetworkManager Wi-Fi/DNS tuning, systemd timeouts, bounded journald, generator masks, pre-warmed font/MIME/icon/ldconfig caches.
- **`live-build/scripts/patch-iso-optimize.sh`** — a patch-path entry that applies optimization to an existing ISO.
- **`live-build/scripts/apply-on-demand-services.sh` (≈154 lines)** — already makes the **AI engine, ARTEX and PostgreSQL start on first use, not at boot** (socket activation on 11434 + boot links removed). Measured: none of the three running after start-up; first AI request ~3.1 s then instant.
- **`live-build/scripts/install-plymouth-boot-sync.sh` (≈329 lines)** — boot→desktop hand-over; cut the black gap from ~41/31 s to ~13/12 s; `spectranox-wait-for-desktop` delays ollama/postgres on <4-CPU machines.
- **`llm/spectranox_hardware.py` (≈916 lines)** — hardware detection **already** reads CPU, RAM, GPUs, VM kind, free storage, Ollama cap and compares against a **tier table** (`DESKTOP_RESERVE_MB = 2500`, nvidia-smi parsing, Intel/AMD notes). It recommends an AI model size.
- **`llm/spectranox_blackarch.py` (≈425 lines)** — the on-demand BlackArch pack engine (the proof that tools can be delivered lazily).
- **`live-build/home-ui/spectranox-shell.py` (≈3478 lines)** — the custom GTK shell (replaces xfce4-panel; now has the running-apps taskbar).

**The gap is not "no optimization." The gap is: the optimizations are static and not driven by the detected hardware tier; the AI route is not auto-selected by tier; there is no proven low-RAM "light" boot; there is no enforced measure-before/after discipline; and tool working-set governance is partial.** That is what this plan adds.

---

## 2. Target acceptance criteria (measured, honest)

Every number below must be proven by a **real boot** using the method in §6, recorded before and after, or it does not count. No estimates in the final report.

1. **Boots on 1.5 GB** to a usable desktop; **"light" entry targets 1.0 GB** to a usable minimal session (stretch).
2. **2 GB = smooth**: desktop idle leaves ≥ 1.0 GB free; opening a terminal, the file manager and one scanner (nmap/nikto) does not swap-thrash.
3. **No desktop freeze under memory pressure**: launching a tool that exceeds RAM kills *that tool* with a clear message, never the desktop/X/shell (earlyoom/oomd verified by a real OOM test).
4. **Every tool still launches** on every tier (on-demand packs page in correctly); feature parity with the current image — **nothing removed**. Prove with a tool-launch sweep (§6.4).
5. **AI works on every tier**: local where RAM/VRAM allows, cloud otherwise, auto-selected, with the reason shown. No "offline/unavailable" dead-end on a low-spec box with a network.
6. **Boot time** to desktop no worse than today on each tier; ideally better on low tiers (fewer boot services).
7. **No regression** on capable hardware (8 GB+): it must not get slower or lose the local model because of low-spec defaults.
8. **Survives updates**: a package-patch rebuild (`patch-iso-packages.sh`) and a future full build both keep every optimization (see §5).

---

## 3. The core idea: one adaptive "hardware profile" layer

Everything hangs off **detect the machine once, pick a profile, apply it everywhere.** `spectranox_hardware.py` already detects; it does not yet *drive* the tuning. Build that bridge.

Define **profiles** (tune the exact cut-offs against real boots, these are starting points):

| Profile | Trigger (detected) | Behaviour |
|---------|-------------------|-----------|
| **potato** | RAM < 2 GB **or** no GPU + ≤ 2 CPU | Light session; compositor off; software-GL forced minimal; zram sized aggressively; most daemons masked; **AI = cloud only**; tools strictly on-demand; heavy GUI tools warn before launch. |
| **light** | 2–4 GB | Full desktop, compositor off or minimal; zram on; AI = cloud by default, local only if a fitting GPU is present; on-demand services. |
| **standard** | 4–8 GB | Full desktop; AI local small model if it fits, else cloud; normal services. |
| **workstation** | ≥ 8 GB (+ GPU) | Everything on; local model up to the tier the GPU allows; optional pre-warm. |

Deliverables:
1. A single **`spectranox-profile` selector** (small Python/shell, in `llm/` + a boot service) that calls `spectranox_hardware.py`, decides the profile, and writes it to `/run/spectranox/profile` and a persisted `/etc/spectranox/profile` (admin-overridable). It must **degrade safely**: if detection fails, assume **light** (never potato-lock a capable box, never over-commit a weak one).
2. Make the existing tuning **read the profile** instead of being static:
   - `zram-generator.conf` size and `vm.swappiness`/watermarks chosen per profile (potato: zram up to ~150 % of RAM, swappiness high; workstation: modest).
   - earlyoom/`systemd-oomd` thresholds per profile.
   - Service masking per profile (potato masks the most; see §4.2).
   - Compositor/GL per profile (§4.3).
3. **Admin override**: the Admin Center / a `spectranox profile <name>` command can pin a profile (respect the existing admin-gating model). Never let a web/peer source silently change it.

---

## 4. Work phases

Each phase lists **deliverables** and **acceptance** (how Antigravity proves it, measured). Do them in order; each ends with a real low-RAM boot before moving on.

### Phase 1 — Profile layer + make existing tuning adaptive
- **Do:** build the `spectranox-profile` selector (§3.1); refactor `apply-os-optimizations.sh` to emit profile-aware configs (or a boot-time service that rewrites the knobs from the profile). Keep the static values as the "standard" defaults so nothing regresses.
- **Acceptance:** on 1.5 GB, 2 GB, 4 GB, 8 GB boots, `/run/spectranox/profile` shows the right profile and the zram size / swappiness / masked-services actually match it (read them live in the booted guest). Record the table.

### Phase 2 — Memory governance so nothing freezes
- **Do:** verify earlyoom coverage; add **`systemd-oomd`** with per-cgroup pressure limits as a second layer; put heavy tools (JVM: Ghidra, Burp, ZAP; also metasploit, large scanners) in a **memory-capped cgroup slice** so they get killed (with a friendly notifier message — reuse `spectranox-notifier.py`) instead of taking the desktop down. On **potato**, heavy GUI tools show a "this needs ~N GB, you have M — run anyway?" confirm.
- **Acceptance:** a scripted OOM test (allocate until pressure) on a 2 GB boot: the *offender* dies, the desktop/shell/X survive, and a plain-language notice appears. Record it. (Error text to the user carries **no internals** — path/exception/addresses go to the root-only log, per the house rule.)

### Phase 3 — AI routing by tier (the no-GPU answer)
- **Do:** wire `spectranox_hardware.py`'s recommendation into the AI settings so the **route is auto-selected**: local model only where it genuinely fits (RAM for CPU-inference headroom = model size + `DESKTOP_RESERVE_MB`; or a GPU with enough VRAM), **cloud otherwise**. Show the chosen route and the reason in the assistant UI and `spectranox ai status`. Keep manual override. Honour the existing budget cap on paid cloud calls.
- **Acceptance:** on a no-GPU 2 GB boot with a network, ask the assistant a question — it answers via cloud, and the UI states it's using cloud and why. On an 8 GB + 6 GB-GPU box, it uses the local model. On a no-GPU box **offline**, it fails *gracefully* with a plain message ("AI needs a connection on this hardware"), never a stack trace. Record all three.

### Phase 4 — The "light / potato" boot entry (the 1 GB attempt)
- **Do:** add a GRUB/isolinux **"Spectranox (Light)"** entry = same image, kernel command line masks the heaviest services, starts a minimal session (no compositor, minimal panel, AI=cloud, tools on-demand). Attack the **initrd floor** that blocks 1 GB: trim initrd firmware that no present device needs **together with its modules** (nouveau/NIC firmware only leaves with its driver — see the study's initrd-diet caveat; keep i915/amdgpu/radeon, cryptsetup, splash). Consider moving `/boot/initrd` out of the squashfs only with a **real install test** (nothing currently rebuilds it; hook 0450 keeps live-boot).
- **Acceptance:** record a **real 1.0 GB boot** of the light entry. If it boots to a usable session, document exactly what's trimmed and what's deferred. **If 1 GB still panics, say so plainly and report the lowest RAM that boots** — do not claim 1 GB. Either way the 1.5 GB normal boot must still work.

### Phase 5 — Tool working-set & on-demand delivery
- **Do:** confirm the on-demand pack path (`spectranox_blackarch.py` + manage_packages `pack=`) is wired into the shipped `spectranox_os_actions.py` / `spectranox-cli.py` (the note says the `pack="blackarch"` wiring was documented but **not yet applied to the tracked files** — apply and test it). Ensure launching any tool pages it in cleanly on potato. Keep the big offline capabilities (seclists, texlive, llvm-dev, dotnet, CUDA folders) as **optional packs**, not resident — but **only remove from the base image what can be re-added as a pack losslessly** (CUDA folders are only safe to move if the pack carries every NVIDIA install path and matches the Ollama version — see the study). Nothing becomes unavailable; it becomes *on demand*.
- **Acceptance:** a **tool-launch sweep** on a 2 GB potato boot: launch a representative set across categories (nmap, sqlmap, nikto, gobuster, hydra, wpscan, metasploit, ghidra, burp) — each either launches or, if it's a known heavy one, shows the RAM-warning and then launches when confirmed. Record pass/fail per tool. Zero "command not found" for catalog tools.

### Phase 6 — Boot & graphics on no-GPU
- **Do:** on potato/light, disable the xfwm4 compositor, force software-GL to the cheap path (the `spectranox-display-accel.service` already writes `AccelMethod none` for KMS-only/vmwgfx — extend to no-GPU bare metal), and shave boot services (build on `apply-on-demand-services.sh`). Re-check the boot→desktop hand-over black gap on low tiers.
- **Acceptance:** desktop appears and is responsive (drag a window, open a menu) on a 2 GB no-accel boot; boot-to-desktop time recorded per tier, no worse than today.

---

## 5. Future-proofing — so updates don't silently undo this

The single biggest regression risk is **the build has more than one source of truth.** Concrete rules (from hard-won lessons in the study):

1. **One source of truth for build parameters.** Example trap: **seven `mksquashfs` call sites hard-code compression level 6 / 262144** (in `apply-guard-to-iso.sh` and six `patch-iso-*.sh`). If you tune compression, change **all of them or none**, or the next patch reverts it. Better: lift such values into one included config that every script sources.
2. **The optimization must run on BOTH build paths.** A full build runs the hooks; the **package-patch** path (`patch-iso-packages.sh`) does **not** run overlay hooks — it only runs a known set (`apply-image-rules.sh`, `apply-home-ui.sh`, `apply-os-optimizations.sh` where wired, `debrand_image.py`, `package_settings.py`). Any new optimization script must be invoked from the patch path too, or patched images lose it. **Verify the change is actually inside the baked image**, every time, before calling it done (a change put only in a hook that the patch path skips never ships — this has bitten the project before).
3. **The tamper-guard manifest must cover new files.** `sign-manifest.sh` (in `live-build/scripts/`, **not** `security/`) covers specific paths. New shipped scripts/configs that matter must be added to the manifest or the guard won't protect them (and `__pycache__` is *not* covered — handle byte-code via checked-hash or add it).
4. **A boot-measurement gate in CI.** Add an automated low-RAM boot (1.5 GB and 2 GB) that records free-RAM-after-desktop and boot time and **fails the build if they regress** past a threshold. This is what keeps "smooth on 2 GB" true across future updates. Use the method in §6 (headless VBox with the probe disc, or qemu).
5. **The profile persists across updates.** `/etc/spectranox/profile` and admin overrides must survive an update; a new image must re-detect only if asked.
6. **Don't regress capable hardware.** Every low-spec default must be gated behind the profile so an 8 GB workstation is untouched. Add a workstation-tier boot to the CI gate too.

---

## 6. Measurement method (how to prove each gain — use this, don't estimate)

This is the project's proven method; reuse it so numbers are comparable.

**6.1 Inspect the image without a full boot (cheap, no C: usage):**
Throwaway container from the builder image (never the shared builder). The squashfs sits inside the ISO; `unsquashfs -o $((LBA*2048))` lists (`-lln`) and extracts (`-ef list`) straight from the ISO. Intersect dpkg `.list` files with the regular-file list (they contain directories). After heavy reads over the Windows share, **drop caches** (`echo 1 > /proc/sys/vm/drop_caches`) — reading the ISO over the share otherwise starves the host.

**6.2 Low-RAM real boots (the numbers that count):**
New VirtualBox machine, `--firmware bios --nic1 none`, a serial port to a host file, the ISO on SATA 0 and a small **probe disc** (volume `SXPROBE`) on SATA 1. **Use 1 vCPU, or 3 vCPUs + `maxcpus=2`** to avoid the Hyper-V timer freeze (§0.4). In the guest: `sudo mount -L SXPROBE /mnt; sudo bash /mnt/c.sh TAG`. Read state without a keyboard via `VBoxManage guestcontrol` (a key press wakes a frozen guest and spoils the observation — screenshot first). Record: does it boot, free RAM after desktop (`free -m`), PSS of the top processes, boot time to desktop.

**6.3 Boot/graphics timing:** record the Plymouth→desktop black gap and desktop-ready time per tier (the study has baselines: ~13/12 s black gap after the hand-over fix; idle PSS ~721 MB on 2 GB with Xorg 87, postgres×15 72, artex 60 MB etc. — compare against these).

**6.4 Tool-launch sweep:** scripted launch of the representative tool set per §5 Phase 5, on a 2 GB potato boot, recording launch/declined-with-warning/fail per tool.

**6.5 OOM test:** a controlled memory hog on a 2 GB boot; confirm earlyoom/oomd kills the hog, not the desktop.

Record every result in `custom-os/reports/optimization-run-NN.md` with the exact RAM/CPU/profile and before/after. **No ISO is baked until the owner says** — test on top of the current run with a changes disk + small boot disc (the project's standing rule).

---

## 7. Hard guardrails for Antigravity (do not violate)

- **Remove no tool and no feature.** "Optimize" here means *defer, compress, govern, and route* — never delete a capability. Anything taken out of the base image must be re-addable as a lossless on-demand pack, verified.
- **Never fabricate a measured number.** Every performance/size/RAM claim in the final report must come from a real run recorded per §6. Mark clearly what was *measured* vs *estimated* vs *not tested*. If a target (1 GB, a tok/s, a boot time) isn't reached, **say so plainly and give the real number** — do not round a failure up to the target.
- **Fix what you find; don't log-and-leave.** If a change exposes a fault, fix it in the same work, or report it as a blocker with exactly what blocks it. No "known issue, left for later."
- **Rule out the hypervisor before blaming the OS** (§0.4). A 2-vCPU VBox "freeze" is probably bug #1003, not your target.
- **User-facing text: plain words, no internals.** Errors a user sees carry no paths, exceptions, server addresses or raw output — those go to a root-only log.
- **Respect admin-gating and the budget cap.** Profile pinning and AI-route overrides are admin actions; paid cloud AI stays under the existing hard budget cap. A web/peer source must never silently change a security-relevant setting.
- **Storage to D:/F:, not C:.** All build scratch, images, caches and test VMs go on D: or F: (Docker's disk counts as C: — use bind mounts to D:/F:). Check free space first.
- **Verify the change is in the baked image** (both build paths) before calling anything done (§5.2).
- **Don't bake an ISO until the owner says so.** Develop and test on top of the current run with a changes disk.

---

## 8. Suggested order for Antigravity
1. **Audit** §1 files; write `reports/optimization-baseline.md` with current measured numbers per §6 (re-measure, don't trust this doc's figures — they are 6–7 days old).
2. Phase 1 (profile layer) → boot-test → record.
3. Phase 2 (memory governance) → OOM-test → record.
4. Phase 3 (AI by tier) → three-route test → record.
5. Phase 5 (on-demand tools) → launch sweep → record.
6. Phase 6 (graphics/boot on no-GPU) → timing → record.
7. Phase 4 (light/1 GB entry) → real 1 GB boot → record the honest result.
8. Phase 5/§5 future-proofing: lift build params to one source, wire the patch path, extend the guard manifest, add the CI low-RAM boot gate.
9. Final report: measured before/after per tier, what was reached, what was not, per-tool RAM floors, and the honest printed spec.

**Definition of done:** 1.5 GB boots smoothly and 2 GB is comfortable, every tool still launches, the AI works on every tier, nothing freezes the desktop under pressure, capable hardware is unregressed, and a CI gate keeps it true through updates — **all proven by recorded real boots, with the 1 GB result reported honestly whatever it is.**
