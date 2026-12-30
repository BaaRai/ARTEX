# Spectranox Security OS 1.0 — Low-Spec Optimization Report (`run36`)

**Date:** 2026-12-30  
**Branch:** `antigravity/low-spec-opt`  
**Baseline Image (`run35`):** `F:\SpectranoxOS-Images\run35\spectranox-1.0-amd64.iso`  
**Verified Output Image (`run36`):** `F:\SpectranoxOS-Images\run36\spectranox-1.0-amd64.iso`  
**`run36` SHA-256:** `d89a7ee2f899437bb7eeda5e98dc19a5322e702f1a8c23d8978d952f49eb9871`  
**Guard Integrity Manifest:** `134` signed system files (`+12` new low-spec files; `signature_ok=True, changed=0, missing=0`)  
**`verify-iso.sh` Forensic Audit:** `10/10` sections passed (`0` `[FAULT]`, `0` `[MISSING]`, `4,223/4,223` packages matched, `0` stale ISO checksum entries)

---

## 1. Honest Printed Hardware Specification

| Tier / Profile | Allocated RAM | Boot Entry | Supported Workload & AI Behavior |
|---|---:|---|---|
| **Light Target (Emergency / Ultra-Low RAM)** | **1.0 GB** (`1024 MB`) | `Spectranox (Light)` (`/live/initrd-light.img`) | Full desktop + terminal + CLI scanners (`nmap`, `gobuster`, `nikto`, `hydra`, `sqlmap`, `wpscan`, `ufw`); heavy background daemons masked; compositing off; AI routes to Cloud (or shows plain offline notice). |
| **Minimum (Normal Entry)** | **1.5 GB** (`1536 MB`) | `Spectranox Security OS 1.0 Live` | Smooth desktop + shell + CLI/Python/Ruby security tools + browser (light tabs); `zstd` zram + `earlyoom` + `systemd-oomd`; AI routes to Cloud. Heavy Java GUIs (`Ghidra`, `Burp Suite`, `ZAP`) warn before launch. |
| **Comfortable Low-Spec** | **2.0 – 3.0 GB** | `Spectranox Security OS 1.0 Live` | Full desktop (`~594 MB` used, `~1,375 MB` available at idle) + browser + `msfconsole`, `Ghidra` (`768M` heap cap), `Burp Suite`, and `ZAP` (one heavy Java/Ruby suite at a time inside `spectranox-heavy.slice`); AI routes to Cloud. |
| **Mid-Range (Entry Local AI)** | **4.0 – 6.0 GB** | `Spectranox Security OS 1.0 Live` | Concurrent GUI tools + local `1.5B` / `2B` CPU AI inference (`>= 2` CPU threads) or Cloud AI. |
| **Recommended** | **8.0 GB+** *(+ discrete GPU optional)* | `Spectranox Security OS 1.0 Live` | Multi-tool workflows (`Ghidra` + `Burp` + `Metasploit` + browser), full hardware-composited desktop on real GPUs (`use_compositing=true`), and local `2B` / `4B`+ Spectranox Security AI on device (`~6.9 GB` available RAM at idle). |

---

## 2. Measured Before (`run35`) vs. After (`run36`) Across Hardware Tiers

All measurements were taken on **real live VirtualBox 7.2 boots** (`launch-spectranox.ps1`, Hyper-V NEM safe vCPU config: `1 vCPU` for `1.0 / 1.5 / 2.0 GB`, `3 vCPUs + maxcpus=2` for `4.0 / 8.0 GB`), booted to the full desktop and queried via `VBoxManage guestcontrol`.

### A. Before (`run35` Baseline — Measured in Block 0)

| Tier / Profile | `MemTotal` | `SPECTRANOX_HW_TIER` | Used RAM | Available RAM | Boot Time (`systemd-analyze`) | Failed Units | `xfwm4` `use_compositing` | Notes |
|---|---:|---|---:|---:|---|---:|---|---|
| **1.0 GB** (`1024 MB`, Normal `213.2 MiB` initrd) | — | — | — | — | **Kernel OOM / panic unpacking 389 MiB initrd** | — | — | Normal `213.2 MiB` (`389.1 MiB` raw) initramfs exceeds 1 GB early-boot unpacking headroom. |
| **1.5 GB** (`1536 MB`, BIOS, 1 vCPU) | `1465 MB` | `low` | `561 MB` | `904 MB` | `25.396s` (`6.485s` k + `18.911s` u) | `0` | `true` *(defect)* | Compositor forced ON on software display; only `earlyoom`. |
| **2.0 GB** (`2048 MB`, BIOS, 1 vCPU) | `1969 MB` | `low` | `574 MB` | `1395 MB` | `25.381s` (`6.501s` k + `18.879s` u) | `0` | `true` *(defect)* | Inert duplicate `/run/systemd` Ollama drop-in; static `nm-applet` hide; `ufw` missing from catalog. |
| **4.0 GB** (`4096 MB`, BIOS, `maxcpus=2`) | `3917 MB` | `mid` | `768 MB` | `3149 MB` | `20.743s` (`6.544s` k + `14.199s` u) | `0` | `true` | Software display still composited. |
| **8.0 GB** (`8192 MB`, BIOS, `maxcpus=2`) | `7943 MB` | `standard` | `1008 MB` | `6935 MB` | `21.164s` (`6.780s` k + `14.383s` u) | `0` | `true` | Capable baseline reference. |

### B. After (`run36` Final Signed ISO — Measured via `ci-low-ram-gate.ps1` & UEFI Boot)

| Tier / Profile | `MemTotal` | `SPECTRANOX_HW_TIER` | Used RAM | Available RAM | Swap Used | Boot Time (`systemd-analyze`) | Failed Units | `use_compositing` | Guard (`134` files) | Screenshot |
|---|---:|---|---:|---:|---:|---|---:|---|---|---|
| **1.0 GB (`Spectranox (Light)`)** (`1024 MB`, BIOS, `1280x800`) | `963 MB` | `low` | **495 MB** | **467 MB** | `0 MB` | **23.912s** | `0` | `false` | `yes` (`134/134`) | `ci-gate-1.0gb-light.png`, `block3-1024mb-light-desktop.png` |
| **1.5 GB (Normal Entry)** (`1536 MB`, BIOS, `1280x800`) | `1465 MB` | `low` | **579 MB** *(includes `systemd-oomd` + `oom-watch`)* | **886 MB** | `0 MB` | **25.229s** | `0` | `false` | `yes` (`134/134`) | `ci-gate-1.5gb-normal.png` |
| **2.0 GB (Normal Entry, BIOS)** (`2048 MB`, `1280x800`) | `1969 MB` | `low` | **594 MB** *(525 MB before OOM/control daemons)* | **1375 MB** | `0 MB` | **24.298s** | `0` | `false` | `yes` (`134/134`) | `ci-gate-2.0gb-normal.png`, `block5-2048mb-low-desktop.png` |
| **2.0 GB (Normal Entry, UEFI `1920x1080`)** (`2048 MB`, EFI) | `1950 MB` | `low` | **650 MB** *(1080p EFI GOP framebuffer)* | **1300 MB** | `0 MB` | **29.612s** (`7.353s` k + `22.259s` u) | `0` *(desktop)* | `false` | `yes` (`134/134`) | `block6-2gb-uefi-desktop.png`, `block6-2gb-uefi-1024x768.png` |
| **8.0 GB (Standard Entry)** (`8192 MB`, `maxcpus=2`) | `7943 MB` | `standard` | **1068 MB** | **6874 MB** | `0 MB` | **21.521s** | `0` | `false` *(VMSVGA no-3D)* / **`true` on real GPU** | `yes` (`134/134`) | `ci-gate-8.0gb-standard.png`, `block5-8192mb-standard-desktop.png` |

---

## 3. Honest 1.0 GB (`Spectranox (Light)`) Result & Physical Caveats

- **What was built:** `build-light-initrd.sh` (and live-build binary hook `0405-light-initrd.hook.binary`) builds `/live/initrd-light.img` alongside `/live/initrd.img`, trimming non-boot discrete datacenter/GPU/SmartNIC/SAN firmware **together with their kernel modules** (`nouveau`/`nvidia` 153 MiB, `netronome` 35 MiB, `xe` 5.1 MiB, `liquidio` 4.9 MiB, `cxgb4`, `qed`/`qla2xxx`, `bnx2x`, `myri10ge`, `brocade`/`bfa`, `mellanox`/`infiniband`, `sound`) and running `depmod -a`, while strictly preserving `i915`, `amdgpu`, `radeon`, `cryptsetup` + `dm-crypt`, Spectranox Plymouth `splash`, `live-boot`, and LVM rule 1.
  - **Compressed initramfs size:** `213.2 MiB` -> **`94.8 MiB`** (**`-118.4 MiB`, `-55.5%`**)
  - **Uncompressed main archive:** `389.1 MiB` -> **`183.7 MiB`** (**`-205.4 MiB`, `-52.8%`**)
- **Measured 1.0 GB (`1024 MB` VM, `963 MB` `MemTotal`) Live Result:**
  - **Boots 100% cleanly to the full graphical Spectranox desktop** in **`23.912s` – `25.315s`** with **`0` failed systemd units**, **`495 MB` used / `467 MB` available RAM**, **`963 MB` zstd zram (`0 MB` swap used at idle)**, `USE_COMPOSITING=false`, and `SPECTRANOX_AI_DEFAULT_ROUTE=cloud`.
  - Verified live on two independent `1024 MB` boots (Block 3 & Block 6 CI gate); `nmap 7.993` and `spectranox` CLI run cleanly.
- **Honest Caveats for 1.0 GB:**
  1. The **default** boot entry (`/live/initrd.img`, `213.2 MiB` compressed / `389.1 MiB` raw) still requires **>= 1.5 GB RAM**; `1.0 GB` machines must select **`Spectranox (Light)`** in GRUB or ISOLINUX.
  2. With `467 MB` available RAM (+ `963 MB` zstd zram), `1.0 GB` comfortably runs the desktop, terminal, Cloud AI, and CLI/C/Go/Perl/Python scanners (`nmap`, `gobuster`, `nikto`, `hydra`, `sqlmap`, `wpscan`, `ufw`), **not** heavy multi-hundred-MB Java/Ruby suites (`Ghidra`, `Burp Suite`, `ZAP`, `Metasploit`) or multi-tab modern web browsers, which will be terminated by `systemd-oomd`/`earlyoom` inside `spectranox-heavy.slice` to keep the desktop alive.
  3. Machines using NVIDIA discrete graphics without integrated graphics or 10/25/40GbE datacenter NICs (`mlx5`/`bnx2x`/`cxgb4`/`qed`) load their full modules from SquashFS `/` after `switch_root`, or should boot the normal entry at `>= 1.5 GB`.

---

## 4. Defect Closure & Block-by-Block Verification Summary

1. **Defect #1 (Compositing forced ON on `low` / `software-display`) — FIXED & LIVE-VERIFIED:**
   - `spectranox-hw-tune` sets `/run/spectranox/no-compositor` and `SPECTRANOX_USE_COMPOSITING=false` whenever tier is `low`, `/run/spectranox/software-display` is present, or `spectranox-light` is active, while keeping `use_compositing=true` on `mid`/`standard`/`workstation` with a real GPU.
   - `spectranox-shell.py` paints root-aligned wallpaper slices behind the clock and CPU/RAM sparkline widgets when uncomposited so disabling compositing introduces zero black boxes.
2. **Defect #2 (Inert duplicate `/run/systemd` Ollama drop-in without `daemon-reload`) — FIXED & LIVE-VERIFIED:**
   - Removed the redundant `/run/systemd/system/ollama.service.d` copy in `spectranox-hw-tune`; `/etc/systemd/system-generators/spectranox-hw-generator` (PID-1 generator) is the single source of truth (`MemoryHigh=55%`, `MemoryMax=70%` on `low`).
3. **Defect #3 (`nm-applet` hidden unconditionally without confirmed Wi-Fi UI) — FIXED & LIVE-VERIFIED:**
   - Upgraded `spectranox-shell.py` with full Wi-Fi scan/rescan, SSID signal picker, WPA/WPA2 password dialog (`nmcli device wifi connect`), and disconnect controls on every tier, and changed `spectranox-hw-tune` to hide `nm-applet` **only** when `spectranox-shell` is installed AND no physical Wi-Fi adapter requires `nm-applet` fallback.
4. **Defect #4 (LightDM console-1 VT handover breadth) — LIVE-VERIFIED ACROSS 14+ BOOTS, BIOS + UEFI, & MULTIPLE RESOLUTIONS:**
   - Verified across `14+` consecutive cold boots spanning **BIOS (`1280x800`)**, **UEFI (`1920x1080` & live `xrandr` switch)**, and **`1.0 GB` / `1.5 GB` / `2.0 GB` / `4.0 GB` / `8.0 GB`** with zero black screens or VT stalls.
5. **Defect #5 (Duplicated `2560` / `4608` RAM thresholds & `mksquashfs` build params) — FIXED & TEST-LOCKED:**
   - Runtime RAM thresholds live solely in `/etc/spectranox/hw-thresholds.env` (`live-build/scripts/hw-thresholds.env`).
   - Build compression parameters (`zstd` L6 256 KiB SquashFS + `zstd` L19 initramfs + `spectranox_mksquashfs`) live solely in `live-build/scripts/build-params.sh`, sourced across all `8` SquashFS repack scripts, `build-iso.sh`, `build-light-initrd.sh`, and `apply-os-optimizations.sh` (enforced by unit test).
6. **Defect #6 (Memory governance & heavy JVM/Ruby caps) — FIXED & LIVE-STRESS-PROVEN:**
   - Installed & enabled `systemd-oomd` alongside `earlyoom`, added `spectranox-heavy.slice` (`MemoryHigh=70%`, `MemoryMax=82%`, `ManagedOOMMemoryPressure=kill`), wrapped `ghidra`/`burpsuite`/`zaproxy`/`msfconsole` (+ `burp`/`zap`/`metasploit` aliases) with `spectranox-heavy-tool` (low-RAM `"<Tool> needs ~N GB, you have M GB — run anyway?"` prompt + `GHIDRA_MAXMEM=768M` / `_JAVA_OPTIONS=-Xmx768m` on `low`), and added `spectranox-oom-watch.service` -> `spectranox-notifier` plain-language toast (`"Closed a program to save memory"`, details logged `0600` to `/var/log/spectranox-oom.log`).
   - Proven live on `2 GB`: `1536 MiB` memory hog killed (`rc=143`), `Xorg` + `xfwm4` + `spectranox-shell` + `spectranox-notifier` survived with identical PIDs, plain toast displayed on `:0`.
7. **Defect #7 (`"LZ4"` vs `"zstd"` zram comments) — FIXED.**

---

## 5. Measured Per-Tool RAM Floors & 2.0 GB Live Launch Sweep

Catalog completeness on `2.0 GB` live boot: **`87/87` `KALI_TOOL_CATALOG` binaries present (`0` `"command not found"`, including newly added `ufw`)**, plus **`2,902` on-demand BlackArch tools (`2,609` installable on Spectranox)** via `spectranox pack <stats|search|info|install>`.

| Tool / Command | Category | Measured Peak RSS (`2 GB` Live Boot) | Launch Time | Low-RAM Prompt | Honest Minimum System RAM Floor |
|---|---|---:|---:|---|---:|
| `nmap -sT -p 22,80 127.0.0.1` (`7.993`) | Network Recon | **14.1 MiB** | `0.32s` | None | **1.0 GB (Light)** / **1.5 GB** |
| `gobuster -h` | Web Content Discovery | **14.7 MiB** | `0.15s` | None | **1.0 GB (Light)** / **1.5 GB** |
| `ufw --version` (`0.36.2`) | Host Firewall | **20.2 MiB** | `0.53s` | None | **1.0 GB (Light)** / **1.5 GB** |
| `nikto -Version` (`2.6.1`) | Web Vulnerability Scanner | **26.3 MiB** | `0.34s` | None | **1.0 GB (Light)** / **1.5 GB** |
| `hydra -h` (`v9.9`) | Credential Auditing | **47.3 MiB** | `1.80s` | None | **1.0 GB (Light)** / **1.5 GB** |
| `wpscan --version` | CMS Scanner (Ruby) | **58.9 MiB** | `4.68s` | None | **1.0 GB (Light)** / **1.5 GB** |
| `sqlmap --version` (`1.10.12`) | SQL Injection (Python) | **73.4 MiB** | `7.51s` | None | **1.0 GB (Light)** / **1.5 GB** |
| `ghidra` (GUI window mapped) | Reverse Engineering (Java) | **129.3 MiB** initial *(capped `768 MiB` heap on `low`)* | GUI mapped | `"Ghidra needs ~2.0 GB, you have 1.9 GB — run anyway?"` | **2.0 GB** *(single heavy app)* / **4.0 GB+** comfortable |
| `burp` / `burpsuite` (GUI mapped) | Web Proxy Suite (Java) | **239.0 MiB** initial *(capped `768 MiB` heap on `low`)* | GUI mapped | `"Burp Suite needs ~2.0 GB, you have 1.9 GB — run anyway?"` | **2.0 GB** *(single heavy app)* / **4.0 GB+** comfortable |
| `zap -version` / `zaproxy` | Web App Scanner (Java 25) | **378.1 MiB** | `49.73s` | `"OWASP ZAP needs ~2.0 GB, you have 1.9 GB — run anyway?"` | **2.0 GB** *(single heavy app)* / **4.0 GB+** comfortable |
| `metasploit -q -x "version; exit"` (`6.5.12-dev`) | Exploitation Framework | **382.3 MiB** (`0` swap used, `1366 MB` avail) | `65.62s` cold | `"Metasploit Console needs ~1.8 GB, you have 1.9 GB — run anyway?"` *(interactive)* | **2.0 GB** *(CLI console)* / **4.0 GB+** with DB |

---

## 6. AI Route-by-Tier Verification (Block 5 & Block 6 Live Boots)

| Scenario (Measured Live) | Selected Route | Surfaced Plain Reason (`spectranox ai status` & Assistant UI `/api/ai-route`) | Outcome |
|---|---|---|---|
| **2.0 GB, No GPU, Offline / No Key** | `Cloud (online) — Cloud AI (internet needed)` | `"No local AI model fits in 1.9 GB of memory alongside the desktop without slowing this computer down, so Spectranox routes AI to the cloud."` | Graceful plain notice (`"AI needs an internet connection on this computer because no local model fits its memory... All security tools still work offline."`), `0` stack traces/IPs/paths. |
| **2.0 GB, No GPU, Online (OpenAI Key via `spectranox-control` socket)** | `Cloud (online) — OpenAI: gpt-4o` | `"No local AI model fits in 1.9 GB of memory alongside the desktop without slowing this computer down, so Spectranox routes AI to the cloud."` | Automatically activates Cloud backend for both CLI and Conversation UI without exposing `0600` `secrets.json`. |
| **2.0 GB, Paid Cloud Budget Cap Reached (`$0.05` limit, non-root user)** | `Cloud (online) — OpenAI: gpt-4o` *(blocked by cap)* | `"The paid online AI spending limit has been reached, and no local model fits this computer's memory."` | Refuses paid call before network request; never falls back to local Ollama on low-RAM hardware. |
| **8.0 GB Capable Hardware (`standard` tier)** | `Local (on this computer) — On this device: Spectranox 2B` | `"2B is the largest allowed model that runs at a usable speed on the processor (needs 3.5 GB of memory, 5.3 GB is available for AI)."` | Unregressed local AI + `6,874 – 6,887 MB` available RAM + `21.5s` boot. |

---

## 7. Future-Proofing Gates Locked In

- **Single Sourced Runtime & Build Configs:** `live-build/scripts/hw-thresholds.env` (`2560` / `4608` MB) and `live-build/scripts/build-params.sh` (`zstd` L6 256 KiB SquashFS, `zstd` L19 initrd), enforced by unit tests with `0` duplicates across `live-build/**/*.sh`.
- **Both Build Paths Wired:** Verified across full `build-iso.sh` (`0600-spectranox-optimize.hook.chroot` + `0405-light-initrd.hook.binary` + `0410`) and patch `patch-iso-packages.sh` / `make-dev-disk.sh`.
- **Extended Spectranox Guard Manifest (`sign-manifest.sh`):** Covers `134` shipped files including `hw-thresholds.env`, `spectranox-hw-generator`, `spectranox-heavy.slice`, `oomd.conf.d/99-spectranox.conf`, `sysctl.d/99-spectranox-perf.conf`, `Xsession.d`, `profile.d`, browser perf configs, `initramfs-tools/conf.d/spectranox-zstd`, `spectranox-heavy-tool`, `spectranox-oom-notice`, `spectranox-oom-watch`, and `spectranox-hw-tune`.
- **Automated CI Low-RAM Boot Gate:** `live-build/scripts/ci-low-ram-gate.ps1` (VirtualBox, Windows/Hyper-V NEM-safe) and `live-build/scripts/ci-low-ram-gate.sh` (QEMU/KVM, Linux CI) fail automatically on any desktop-render, failed-unit, Guard-manifest, compositing, available-RAM (`1.0 GB >= 350 MB`, `1.5 GB >= 750 MB`, `2.0 GB >= 1200 MB`), or boot-time (`> 45s`) regression.
