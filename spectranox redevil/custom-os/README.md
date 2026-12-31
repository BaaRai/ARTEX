# Spectranox OS — Custom Kali + Parrot Unified OS & Multi-Tier DeepSeek-R1 Stack

This directory contains a complete Docker-based **Kali Linux Rolling (`2026.4`) + Parrot OS 7 (`echo`) Unified** customization workspace and **`live-build`** pipeline for building your own rebranded, standalone BIOS/UEFI bootable Linux OS (**`Spectranox OS 1.0`**) with:

- **Live session account**: Username **`spectranox`**, Password **`spectranox`**, Hostname **`spectranox`**, Shell `/bin/zsh` (Docker, ISOLINUX/GRUB live boot parameters, `/etc/live/config.conf.d/99-spectranox-user.conf`, `0031-kali-user-setup`, `9990-spectranox-password`). **Installed systems**: the installer asks for the account's full name, user name and password (since 2026-12-23; no two installations share a password); root stays locked and the new account gets sudo, and a user name a system service already uses is refused.
- **Super-Fast Performance & Broad Hardware/Hypervisor Compatibility**: Cold-boots in **`11.55s`** (UEFI) / **`16.36s`** (Legacy BIOS) with **zero failed units**:
  - Kernel & memory tuning: `nowatchdog nmi_watchdog=0 zswap.enabled=0`, dynamic LZ4 **`zram0`** (`min(ram/2, 8192)` — verified compressing `1.5 GB -> 108.5 MB` under `8.6 GB` overflow on `7.7 GB` RAM with zero freezes), **`earlyoom`** protecting desktop/audio/guest services, **`dbus-broker`**, **`irqbalance`**, **`thermald`**, `65536/524288` file descriptor limits, `2048 KB` SquashFS readahead, SSD/NVMe I/O schedulers, and TCP `fq` + `BBR`.
  - Hardware & hypervisor compatibility: Intel/AMD CPU microcode, Wi-Fi/BT firmware, Mesa Vulkan + `mesa-va-drivers` VA-API, PipeWire `1.6` + `pipewire-alsa`, `btrfs-progs`/`xfsprogs`/`ntfs-3g`/`exfatprogs`/`unrar-free`, `nvme-cli`, `ethtool`, plus VirtualBox, VMware, QEMU/KVM, and Hyper-V guest agents.
- **Custom Visual Identity & Hacker Terminal**: Zero-overlap BIOS (`640×480`) & UEFI (`1920×1080`) boot menus with 5s auto-boot, edge-to-edge Matrix Blink loading animation drawn from a few sharp pieces (3 MB instead of 360 pictures), 4K Spectranox Security OS wallpaper, SkillsUprise pinned above Favorites in Whisker Menu, Spectranox Shield branding, and sleek Kali-style pure-black (`#000000`) + hacker-green (`#00ff41`) `qterminal` / `xfce4-terminal` defaults.
- **Local GPU DeepSeek-R1 + Docs/PDF/Workflow RAG + Browser AI**: Official **DeepSeek-R1** tiers strictly capped to your **NVIDIA RTX 3050 6 GB VRAM** ceiling (`1.5b`, `7b`, and `8b` — `14b` excluded) with auto-bridging from inside the VirtualBox VM (`http://10.0.2.2:11434`), local SQLite vector RAG (`spectranox-rag`, `nomic-embed-text`, shared `/mnt/spectranox-knowledge`), and closed-loop Browser AI (`spectranox-browser-ai`) wired to `spectranox-redevil`.
- **Verified Parrot OS Tool Parity**: All **19/19** Parrot-exclusive packages (SHA-256 verified directly from official `https://deb.parrot.sh/parrot`: `anonsurf`, `anonsurf-cli`, `anonsurf-gui`, `dnstool`, `zulucrypt-cli`, `zulucrypt-gui`, `zulumount-cli`, `zulumount-gui`, `zulupolkit`, `encryptpad`, `bluez-hcidump`, `s3backer`, `rtlsdr-scanner`, `rocket`, `logseq`, `codium`, `zed`, plus Kali modern equivalents `afl++`, `readpe`, `apktool`) + **32/32** Parrot tools in Kali APT outside `kali-tools-*` + **125+** Parrot security/forensics/reversing/cloud/web/AI/developer tools (`ghidra`, `zaproxy`, `caido`, `rizin`, `rizin-cutter`, `eyewitness`, `firmware-mod-kit`, `lynis`, `nuclei`, `trufflehog`, `syft`, `bettercap`, `airgeddon`, `hexstrike-ai`, etc.) + unified Kali Default core toolset (`nmap`, `wireshark`, `burpsuite`, `autopsy`, `binwalk`, `sleuthkit`, `ffuf`, `gobuster`, `nikto`, `sqlmap`, `hydra`, `hashcat`, `mitmproxy`, `impacket`, `netexec`, `wpscan`, `theharvester`, etc.).
- **Storage Layout**: Lightweight configs stay here on `D:`, heavy ISO outputs & cached `.deb`s live in `C:\SpectranoxOS-Build\`, Ollama DeepSeek weights live in `C:\SpectranoxOS-Models\`, and `live-build` runs on a native Linux `ext4` Docker volume (`spectranox_lb_work:/lb-work`).

## Quick Start

```powershell
cd "d:\artex\spectranox redevil\custom-os"

# 1. Start Kali+Parrot Rolling + Ollama (RTX 3050 GPU) stack
.\manage.ps1 up

# 2. Check container health, GPU VRAM, and DeepSeek tiers
.\manage.ps1 status

# 3. Switch official DeepSeek-R1 tiers (1.5b / 7b / 8b) or chat inside Kali
.\manage.ps1 ai list
.\manage.ps1 ai use 7b
.\manage.ps1 ai chat

# 4. Open an interactive Kali+Parrot shell as user 'spectranox' (password: spectranox)
.\manage.ps1 shell
# Or root shell:
.\manage.ps1 shell-root

# 5. Index local PDFs/docs/workflows into RAG & query with DeepSeek-R1
.\manage.ps1 rag index
.\manage.ps1 rag ask "Summarize my quickstart workflow"

# 6. Run unified Spectranox AI & Recon Terminal (`sudo spectranox` in OS/Docker, or Windows host)
.\manage.ps1 spectranox
# Or one-shot scan (BuiltWith + Subdomains + WHOIS + Nmap + AI analysis):
.\manage.ps1 spectranox scan skillsuprise.com

# 7. Run closed-loop Browser AI (opens spectranox-redevil, gathers tabs, indexes into RAG)
.\manage.ps1 browser-ai chat

# 8. Fast-patch spectranox CLI & AI updates into existing ISO (no full rebuild needed)
.\manage.ps1 patch-iso

# 9. Launch Spectranox OS 1.0 in fullscreen VirtualBox (auto-mounts shared knowledge + RTX 3050 GPU bridge)
.\manage.ps1 start-os

# 10. Rebuild the standalone bootable OS ISO -> C:\SpectranoxOS-Build\output\spectranox-1.0-amd64.iso
.\manage.ps1 build-iso
```

## Booting Your Built Standalone OS (`C:\SpectranoxOS-Build\output\spectranox-1.0-amd64.iso`)

- **VirtualBox (One Command)**: Run `.\manage.ps1 start-os`. It enforces `1920×1080` UEFI fullscreen, suppresses modal dialogs, mounts `C:\SpectranoxOS-Models\knowledge` at `/mnt/spectranox-knowledge`, enables host audio (`--audio-out on`), and keeps `--accelerate3d off` to prevent AMD Radeon 780M (`amdxx64.dll`) D3D11 VMSVGA host crashes while delivering fast AVX2 software rendering (bare-metal Linux automatically uses native hardware Vulkan/VA-API/Mesa).
- **VMware / QEMU-KVM / Hyper-V**: Attach `C:\SpectranoxOS-Build\output\spectranox-1.0-amd64.iso` to a Linux (Debian 64-bit) VM with `4–8 GB` RAM and `4+` vCPUs (verified in both UEFI and Legacy BIOS modes).
- **Bootable USB**: Flash with **Ventoy** or **Rufus** (DD / ISO hybrid mode) onto a `16 GB+` USB drive.
- **Login Credentials**: the live session: Username **`spectranox`** / Password **`spectranox`**; an installed system: the account made during installation.
- **Built-in AI & RAG Inside Booted OS**: `deepseek-ctl`, `spectranox`, and `spectranox-rag` automatically detect and bridge to your Windows host RTX 3050 GPU (`http://10.0.2.2:11434`) when running in VirtualBox NAT, and seamlessly fall back to local `ollama.service` (`http://127.0.0.1:11434`) on bare metal.

### What a computer or virtual machine needs (measured on real starts, 2026-12-31)

| | Least | Comfortable |
|---|---|---|
| Memory | **1 GB** (light mode switches on by itself; the desktop, terminal, browser and command-line tools work; online AI only) | 4 GB, or 8 GB for the AI on the device |
| Graphics | none needed (runs on a plain display without acceleration) | any |
| Disk to **install** on | **40 GB** (the installed system takes 30 GB; the installer says so when the disk is smaller) | 50 GB or more |
| Live from USB | 16 GB stick | 32 GB with saved changes |

In **VirtualBox**, set Display > Graphics Controller to **VMSVGA** and Video Memory to **128 MB**
(the machine image comes with these). With the old "VBoxVGA" setting and little video memory a
large window cannot be shown; the OS then lowers the screen size by itself and says so.

The installer needs no internet. It asks for the language, the keyboard, a name, a user name
and a password, the time zone and the disk, and nothing about the network or the boot loader.

### VirtualBox on a Windows PC with Hyper-V: give the VM 1 processor, or 3 or more, never 2

On a Windows host where Hyper-V is active (Hyper-V, WSL 2, Docker Desktop, Windows Sandbox or **Memory integrity** switch it on), VirtualBox runs on the Windows Hypervisor Platform. You can tell: the CPU icon in the VM window's status bar shows a green turtle, and the VM's `Logs\VBox.log` contains `Attempting fall back to NEM` and `Snail execution mode is active`. In that mode a VirtualBox bug ([VirtualBox/virtualbox#1003](https://github.com/VirtualBox/virtualbox/issues/1003), not fixed in VirtualBox 7.2.24) can stop the whole VM when it has 2 or more processors: a black screen after the boot animation, or a desktop and clock that stand still, until you press a key or move the mouse. Spectranox OS is not at fault. Measured on such a PC with 2 processors: about 1 start-up in 4 froze, and every start-up with CPU-heavy work running froze (7 of 7).

- **1 processor** (simplest): *Settings → System → Processor → Number of CPUs* = `1`, or `VBoxManage modifyvm "<VM name>" --cpus 1` while the VM is off. 0 of 12 test boots froze; the desktop appears 10–30 s later and tools get one CPU.
- **3 or more processors, with the last one left unused** (full speed): set *Number of CPUs* to one more than the guest should use and put `maxcpus=` with the guest's count on the kernel line, for example 3 processors with `maxcpus=2` (the tested setup: 0 of 22 test boots froze), or `maxcpus=5` for the 6-processor `Spectranox OS 1.0` VM (same rule, not tested at 6).
  - UEFI boot menu: press `E`, go to the end of the line that starts with `linux`, type a space and `maxcpus=2`, then press `Ctrl+X` or `F10`.
  - BIOS boot menu: press `Tab`, type a space and `maxcpus=2` at the end of the line, then press `Enter`.
  - This lasts for one boot. On an installed system the kernel line comes from `/etc/default/grub.d/99-spectranox.cfg`: add `maxcpus=2` inside the quotes of `GRUB_CMDLINE_LINUX_DEFAULT`, then run `sudo update-grub`.
- **Or turn the Windows hypervisor off**, so that VirtualBox uses its own engine: untick *Hyper-V*, *Virtual Machine Platform* and *Windows Hypervisor Platform* in *Turn Windows features on or off*, turn off *Memory integrity* in *Windows Security → Device security → Core isolation details*, and restart; the turtle should be gone. This also stops WSL 2, Docker Desktop and Windows Sandbox. Other VirtualBox users report that this cures it; it was not tested on the build PC.
- **Avoid**: 2 processors (freezes), and 2 processors with `maxcpus=1` (the guest's only processor then gets its timer ticks many seconds late under load). VirtualBox's *Paravirtualization Interface* setting does not help.

## Spectranox A-to-Z Customization, Reasoning, Guardrails & Scratch-Retraining Studio

Every single aspect of **Spectranox Security AI** — identity, system prompt, reasoning/triage deduction rules, ethics & legal frameworks (India IT Act 2000 / CERT-In 2022, US CFAA, EU GDPR/NIS2, UK CMA 1990, ISO 29147), defensive refusal/redaction regexes, A-to-Z guardrails, 15 agentic tools & Nmap profiles, recon templates & dossiers, workflow SOPs, training hyperparameters, and GPU self-tests — lives in editable files under `C:\SpectranoxOS-Models\knowledge\customization\` (shared at `/mnt/spectranox-knowledge/customization/` in VM and `/knowledge/customization/` in Docker).

### Interactive Web Customization Studio (loopback, port 17425)
```powershell
.\manage.ps1 studio
# Or inside Spectranox OS / Kali container:
sudo spectranox customize studio
```
Open the Studio only with the link it prints when it starts (and opens in the browser): that link carries a one-time token, and the bare address without it answers 403.
Includes structured editors for all **11 domains**, inline editing/toggling/deleting of every already-trained Q&A/law/reasoning rule, **Diff vs Factory Defaults**, **Bulk JSONL Q&A Import**, **1-Click Guardrail Presets**, **Live AI Test Playground**, **Safety Snapshots & Rollback**, **JSON Bundle Export/Import**, **Per-Topic Wipe (Start From Scratch)**, **Global Wipe + Purge Weights**, and **Live Streaming RTX 3050 GPU Retraining**.

### CLI Customization & Scratch-Reset Commands
```bash
sudo spectranox customize status
sudo spectranox customize list ethics                  # Inspect all trained ethics/legal laws, rules & Q&As
sudo spectranox customize list reasoning               # Inspect deduction logic, triage matrix & reasoning Q&As
sudo spectranox customize diff reasoning               # Diff against factory defaults
sudo spectranox customize add-qa ethics "Q?" "A."      # Add custom Q&A
sudo spectranox customize delete-item ethics el-005    # Delete a specific trained item or law
sudo spectranox customize import-qas ethics my.jsonl   # Bulk-import Q&As from JSONL
sudo spectranox customize wipe-topic ethics --yes      # Wipe ONLY ethics to 100% blank slate (auto-snapshot saved!)
sudo spectranox customize reset-topic ethics --yes     # Restore ONLY ethics to factory defaults
sudo spectranox customize wipe-all --yes --purge-weights  # Wipe EVERYTHING + delete prior LoRA/GGUF weights
sudo spectranox customize reset-all --yes              # Factory reset all 11 domains
sudo spectranox customize snapshots                    # List automatic & manual safety snapshots
sudo spectranox customize restore <snapshot_id>        # Roll back to any snapshot
sudo spectranox customize preview-dataset              # Preview compiled training counts before GPU training
```

### Selective or From-Scratch GPU Retraining
```powershell
# Retrain on all enabled customized topics:
.\manage.ps1 train-ai

# Retrain ONLY specific topics:
.\manage.ps1 train-ai --topics ethics_and_legalities,reasoning_and_logic

# Retrain 100% from scratch (purges prior LoRA/merged/GGUF weights first):
.\manage.ps1 train-ai --from-scratch --epochs 4 --lr 2e-4
```
## Local Linux security reports

In the Spectranox terminal, type `Generate a local security report` or
`/security-report [kernel|filesystem|all]`. For a single shell invocation use
`spectranox ask "Generate a local security report"`.

The workflow reads five runtime settings with fixed sysctl commands. It checks
address space randomization and protections for links, FIFOs and regular files.
Each command goes through the system inspection policy. A denial stops the plan.
Review findings allow a successful exit. Incomplete checks or export errors
return a nonzero exit code. Reports print in the terminal and, when
`save_scan_dossiers` is enabled, save as Markdown and JSON under
`~/.local/state/spectranox/reports/`.

With the Kali builder image available, run `docker compose run --rm local-report`
from this directory. The container uses Docker bridge networking with no
published ports. The checks require no network requests or model access.
The report reflects the Linux kernel visible inside Docker. It does not assess
the Windows host. Files appear under `./reports/` unless you set `REPORT_DIR`.

## Tool tiers and packs

What a full build installs is set in `os-config.env` and comes only from Kali's own
repositories (plus the staged Parrot packages):

- `OS_PACKAGE_TIER="default"` installs Kali's complete default tool set (`kali-linux-default`);
  `large` adds `kali-linux-large`.
- `OS_PARROT_PARITY` adds the Parrot tool set.
- `OS_PACKS="features forensics"` adds extra lists, one file each:
  `live-build/package-lists/pack-<name>.list.chroot`. An empty value means no pack.
  - `features`: tools that features borrowed from other security systems rely on (LUKS nuke
    password, MAC changer, Tor bridges and circuit viewer, firejail, wiping tools, KeePassXC,
    distrobox). Nothing in it starts by itself. Packages that would (usbguard, ferm, memlockd,
    clamav and others) are named at the end of the list with the reason, and
    `llm/test_build_wiring.py` keeps them out of every list that is always installed.
    The pack also holds what podman needs to run a container at all in a live boot
    (`fuse-overlayfs`, `passt`, `catatonit`, `aardvark-dns`, `slirp4netns`). The image's podman
    had come in without them, and on the real image neither the user nor root could start a
    container or a distrobox box: in a live system the home folder lies on an overlay, where the
    kernel's own overlay driver cannot store containers. Containers of a live boot are kept in
    memory unless the stick has a persistence volume.
  - `forensics`: the members of `kali-tools-forensics` plus the CAINE and REMnux tools that are
    Kali packages. Three members are left out, with the reason in the list: `ollydbg` (needs
    Wine, about 1.2 GB, and is a 32-bit Windows program the image's Wine cannot start), and
    `chkrootkit` and `rkhunter` (both "recommend" a mail server: installed on the real image
    they brought exim4, a daily timer and cron jobs).
- `live-build/apt/*.pref` holds APT rules for packages that must never be installed, not even
  as another package's "recommended" extra. Today: `geoclue-2.0`, a location service that
  Kali's default set would bring in together with an agent that starts with the desktop. The
  rule is in force during the build and stays in the system
  (`/etc/apt/preferences.d/spectranox-never.pref`).

The lists take effect at the next full build, or in the existing ISO with

```powershell
.\manage.ps1 patch-packages
```

(`live-build/scripts/patch-iso-packages.sh`, about an hour). It unpacks the image and installs
every package the lists name, with the same APT rules in force and under the conditions a build
gives its packages: no service is started, the machine is called `localhost.localdomain`, and
the install may remove no package (the run stops if it would). An upgrade can leave a package
installed that nothing needs any more: a library that the newer version of another package
replaced by one with a new name. A build never has such a package, `apt` names it as "no longer
required" at every run, and the installer on the ISO takes it out of a system it has installed,
so that a live system and an installed one would differ by it. What the install left that way is
therefore taken out again, that and nothing else; what nothing needed before the run already is
left as found and named in the record. Then the patch does what a build does after its packages
are in:

- what the build changed in packaged files (the OS name, the boot theme, icons) is put back
  where an upgrade wrote over it, and a boot theme a new package brings is taken out;
- the units the build switches off (`apply-os-optimizations.sh`, `DISABLE_UNITS`) are switched
  off again if a new package enabled one;
- SSH host keys, a machine identity or a self-signed certificate made by a package's install
  script do not stay in the image, logs and temporary files are as before, the compiled Python
  files the install made are deleted (a build deletes them all), and the `locate` database is
  made again;
- the rules every image meets (`live-build/scripts/apply-image-rules.sh`, which hook 0600 runs
  in a full build) are applied: on a live boot, in every boot entry, no LVM volume group of the
  machine is switched on by itself (`sudo vgchange -ay` does it when wanted), a file of unknown
  type still asks which program to open it with, and the boot theme is writable by root only.
  The LVM rule holds for a live boot only (`boot=live` on the kernel line): the ISO's installer
  copies this system to a disk, and a system installed on LVM must switch its own volume group
  on to start. So nothing is set in `/etc/lvm`; an initramfs hook puts the condition into the
  initramfs copy of lvm2's udev rule, and a boot script hands that rule to the running live
  system through `/run/udev/rules.d`. The hook only warns, so that it can never stop an
  initramfs from being made on an installed system; whether the rule reached the image is
  checked afterwards (`live-build/scripts/image-checks.sh`): by this patch on the initramfs it
  built, by a full build on the ISO it built before that ISO goes to the output folder, and by
  `verify-iso.sh` (section 8). The check stops on anything it does not know: an LVM rule under
  another name, a rule in `/etc/udev/rules.d`, the condition in another place.
  The fourth rule: the kernel's files in `/boot` are files of their own. The kernel package ships
  its image and its config under `/usr/lib/modules/<version>`, and a hook of `linux-base` puts
  them into `/boot` as hard links to those files wherever it can, which in a build is always. The
  installer copies the system to the disk with `tar`, and `tar` cannot make a link from one file
  system to another: with `/boot` on its own partition (every installation on LVM or on an
  encrypted disk) the installed system came out without `/usr/lib/modules/<version>/vmlinuz` and
  `config`, and the hook that takes a removed kernel out of `/boot` looks for exactly those two
  files. As copies, which is what the hook makes where it cannot link, they all reach the disk;
- the home screen (`live-build/home-ui`, installed as `apply-home-ui.sh` does it) and the
  project's own programs (the AI command `spectranox` with its files from `llm/`, and the
  `protocol` command) are installed from the project as they are at that moment, so that the
  image carries their latest versions; each file is compared with its source afterwards, and
  the guard's signed manifest must name the home screen and the AI command as they are in the
  image;
- the name rules run (see "Nothing a user sees names the base system" below), and then
  `package_settings.py` (see "Updates do not stop or fail" below); the run stops on anything
  either `--check` still lists;
- the initramfs is rebuilt for the kernel the ISO boots and checked: it must hold everything
  the ISO's own initramfs boots with, the boot animation, and `cryptsetup` when the boot menu
  offers encrypted persistence.

It then signs the guard's manifest, and writes and checks a new ISO before the old one is
replaced. The ISO in the output folder is not touched before that last step. The replace is the
one every ISO job uses (`live-build/security/space-guard.sh`): with room on drive C: for a
second image, the ISO that is replaced is kept as `<ISO>.previous`, and an older
`<ISO>.previous` is dropped first (one earlier image is kept, not two); without room the ISO is
written over in place and no earlier image is kept. The kernel is not changed. A record of the run is left beside
the ISO (`<ISO>.packages-patch.txt`): the packages that came in and those that got a newer
version, what they switched on, what was put back or cleared, and which files of `/etc` read
differently afterwards.

**Nothing a user sees names the base system** (the owner, 2026-12-23: "everything users see").
The system is built from Kali's packages; Kali's name stays only where the package system and
the logs look (package names and versions, the package source, file names under `/etc`, the
kernel's own version string) and in licence notices. `live-build/scripts/debrand_image.py`
does the rest in the unpacked system (step 5 of `patch-packages`, hook
`0610-nothing-a-user-sees-names-the-base.hook.chroot` of a full build, and the other
`patch-iso-*.sh` commands before the guard signs):

- the Applications menu: the base system's own entries (its websites, Kali Tweaks, Undercover,
  HiDPI and Halloween modes, BackTrack mode) are hidden by overrides in
  `/usr/local/share/applications`; a description that names it loses that line; a menu folder
  that names it is renamed (never hidden, so that Exploit Database and VulnHub stay);
- autostart entries, themes and colour schemes (GTK, xfwm4, editors, terminals, Qt) carry
  Spectranox names; every setting that names them follows, links between them follow, and the
  faint dragon that the GTK themes draw at the left of every header bar is Spectranox's mark
  (`home-ui/theme/`, made by `scripts/make-headerbar-logo.py`);
- Firefox and Chromium open Spectranox's start page (`/usr/share/spectranox/web`) with Spectranox
  bookmarks; terminal messages of the base system's programs ("Message from Kali developers",
  links to its site) name Spectranox and its documentation;
- the login message (an SSH or text login) shows the kernel as "7.2.15-amd64", without the base
  system's build line; the home screen's About window says "Kernel 7.2.15-amd64"; the menu
  favourites (Whisker menu, KDE) lose the entries the menu hides; the AI command lists
  installed apps as the menu shows them (hidden entries stay hidden) and its own texts,
  prompts and examples name no other system (the AI model learns the new texts at its next
  training);
- an installed system's boot menu is the ISO's themed menu; its entries say "Spectranox Security
  OS" and the kernel number without the base system's suffix (through links in `/boot`), and
  GRUB's version text shows `2.14-5`, not `2.14-5+kali1`. The theme keeps its picture in its own
  folder (`/boot/grub/themes/spectranox/splash.png`): GRUB cannot follow `../../splash.png` (it
  drops both `..` and looks in the theme's folder), and a theme whose picture it cannot open
  falls back to GRUB's plain text menu with the version line on top (seen on a real
  installation of run 14, 2026-12-23).

The image keeps it so through updates: an apt hook (`/etc/apt/apt.conf.d/99spectranox-names`)
runs the same file after every package change, reading only what changed, and dpkg's own hooks
(`/etc/dpkg/dpkg.cfg.d/spectranox-before-dpkg`) run before every dpkg run and after one that apt
does not run (`dpkg -i`, or the `dpkg --configure -a` that apt asks for after an interrupted
update). A package's configuration
file is changed where it lies, and only over the package's own version or the version these
rules wrote; dpkg is then told that the changed version is the one it installed, so an update
neither stops to ask nor keeps an old version: it puts its new version there and the hook names
the themes in it again. A file the owner changed or deleted is the owner's: before dpkg runs,
the dpkg hook gives dpkg the package's own record of it back, so dpkg treats it exactly as it
would without these rules (and purging a package, or a configuration file a package drops, work
as dpkg does them); if the owner puts the rules' text back, it is the rules' again. When the
rules change a file a second time, dpkg's record of the package's own version is kept, and for
a package installed for two architectures only the record that held the rules' version changes. dpkg's database is changed only under dpkg's own lock, never while dpkg runs
or while an interrupted dpkg run's journal waits; what the hooks could not do is noted in
`/var/log/spectranox-names.log`. The files that say which system this is (`/etc/os-release`,
`/usr/lib/os-release`, `/etc/issue`, `/etc/issue.net`) stay Spectranox's; base-files puts its
versions under `/usr/lib/spectranox-os/package-versions`. A theme renamed from a package goes
when the package no longer ships it (a theme the owner added keeps its name), logos that an
icon theme's update writes back are put back, and wallpapers named after the base system are
removed again. `live-build/scripts/debrand_iso.py` does the ISO's own files: the boot menus
start `/live/vmlinuz` and `/live/initrd.img` (the versioned copies, whose names carry the
suffix, are left out), GRUB's version text in the EFI loader, in `efi.img`, in the partition a
USB stick boots from and in the modules, the graphical installer's banner, and the medium's
label. Both files have a `--check` mode; the patch stops on anything it reports, and
`verify-iso.sh` (section 9) reports it for any ISO. Tests: `python3 -m unittest test_debranding`
(from `llm/`, in the builder), with real dpkg in a scratch system (updates with stdin closed,
purge and reinstall, the owner's edits, deletions and undone edits, a file a package drops, a
second rewrite, a held lock, an interrupted run and an interrupted rewrite, a plain dpkg run, a
German-language system) and a small USB-bootable ISO.

**Updates do not stop or fail.** dpkg asks "keep your version or install the package
maintainer's?" when a configuration file of a package differs from the version it installed and
an update brings a new one; an update that no one watches ends there with an error. The image of
2026-12-23 (run 15) had eleven such files: the build changed ten and deleted one without telling
dpkg. `live-build/scripts/package_settings.py` settles them (step 5 of `patch-packages`, after the
name rules; in a full build the hook `spectranox-package-settings.hook.chroot`, whose name sorts
after the base system's own hooks): seven are Spectranox's from then on (the package's own
version goes to `/usr/lib/spectranox-os/package-versions`, where updates write their new versions
without asking; the file that is read stays as the build made it, and a change the owner makes
to it is the owner's), the deleted `kali-themes.cfg` stays out of `/etc/default/grub.d` the same
way (GRUB would read it after Spectranox's own files and show the base system's boot theme), and
three get the package's own text back because the build's change has no effect or is made by
another file (`CRYPTSETUP=y` in cryptsetup's conf-hook, the two folders added to the base
system's menu files). A hook after every dpkg run (`/etc/apt/apt.conf.d/99spectranox-package-settings`
and `/etc/dpkg/dpkg.cfg.d/spectranox-package-settings`, log `/var/log/spectranox-package-settings.log`)
takes the package's version out of package-versions once the package is purged, so that
installing it again asks nothing. Three more things made updates fail, or made every computer
share a secret:

- the base system's three desktop artwork packages (`kali-desktop-base`, `kali-themes`,
  `kali-themes-common`) are held (the owner's decision, 2026-12-23): their install script names
  the base system's pictures as the default ones, the build deletes those pictures, and every
  update of the three failed. apt leaves them out and updates everything else (`apt upgrade`
  lists them under "Not upgrading", `apt-get` as "kept back"); asking apt to install one of them
  by name fails while it is on hold (`sudo apt-mark unhold <package>` lifts the hold). The
  installer takes every hold off when it installs a system, so `spectranox-hold-artwork.service`
  holds the three again at an installed system's first start, once, before any automatic
  package tool runs; an owner who lifts a hold later keeps that choice (the hook never holds
  anything);
- xrdp's remote desktop key (`/etc/xrdp/rsakeys.ini`) was made when the image was built, so every
  computer made from the image shared it. It is taken out of the image, and
  `spectranox-xrdp-key.service` makes each computer's own key at its first start, before xrdp
  starts, with the commands, owner, group and mode of xrdp's install script, and notes the
  computer's machine-id beside it (`/var/lib/spectranox-os/xrdp-key-made-here`), so that
  `--check` on that computer tells its own key from one an image carries;
- the image carries no self-signed certificate (so that no two computers share its key), and
  xrdp's links to it (`/etc/xrdp/cert.pem`, `key.pem`) pointed at nothing, which made every xrdp
  update fail. The links are taken out. Each computer gets its own certificate (PostgreSQL uses
  it too): live-config makes it at a live start, and the installer's `ssl-cert` step makes it in
  a system it installs. `spectranox-xrdp-certificate.service` makes xrdp's two links to it at a
  start that finds none, before xrdp starts (and the certificate itself, only when none was
  made).

`package_settings.py --check` lists every configuration file an update would stop at, every other
thing an update would fail on, an artwork package not on hold, a shared xrdp key and a missing
unit, one a line; the patch stops on any, and `verify-iso.sh` (section 10) reports them for any
ISO. Tests: `llm/test_package_settings.py` (real dpkg and apt in scratch systems) and
`live-build/scripts/test-package-settings-update.sh ISO` (the real image, its packages and apt
with the input closed; `SETTLED=1` for an image made after this change).

**A system installed from the ISO keeps its tools.** The installer on the ISO ("Start
installer") copies the live system to the disk and then purges every package named in
`/live/filesystem.packages-remove`, followed by `apt-get autoremove`. live-build fills that
list with whatever the build's hooks installed: 140 packages on 2026-12-22, among them
anonsurf, VS Codium, Logseq, Zed, podman, EncryptPad and zuluCrypt; in a simulation the purge
took 153 packages, including the metapackage of the tool set. The list now goes out empty:
`patch-packages` writes it so, hook `0450-installed-system-keeps-its-tools.hook.binary` does it
in a full build, and `verify-iso.sh` reports a list that would purge installed packages.

Tried with real installations on 2026-12-22: the ISO's own installer (its text-mode files, with
an answer file), unattended, in a virtual machine without a network card, onto an empty 60 GB
disk with LVM (`/boot` and the EFI partition outside, root and swap as volumes). The first
installation found two faults that no live boot shows. Both are fixed, and the installation was
made again, twice, the last time from the image as it is now.

- The installed system had two packages fewer than the live one. The patch's install had
  upgraded `libnode137`, which from then on needed `libada-url0-4` and `libsimdjson36`; the older
  `libada-url0-3` and `libsimdjson33` stayed installed with nothing needing them, and the
  installer's `apt-get autoremove` took them out. The patch now takes out what its own install
  leaves that way, and `verify-iso.sh` (section 7) asks apt, with the image's own package
  database and settings, what an installer would take out.
- The installed system lacked `/usr/lib/modules/<version>/vmlinuz` and `config`. The installer's
  log said `tar: ... Cannot hard link to './boot/vmlinuz-...': Invalid cross-device link`, and
  `dpkg --verify` reported both files missing. Rule 4 above is the fix: in the later
  installations the log has no line from `tar`, all four files are there, and `dpkg --verify` of
  the kernel packages reports nothing.

What the system installed from the image as it is now showed when it was started from its own
disk:

- it starts with its root on the volume group. The live-boot condition of rule 1 is in its
  initramfs too (the installer rebuilds it) and does nothing there: the volume group is switched
  on as on any installed system, and nothing is handed to `/run/udev/rules.d`;
- 4,226 packages: the image's 4,212 and the 14 of the boot loader that the installer adds (GRUB
  for EFI, shim, efibootmgr, os-prober). None is half installed, and `apt-get autoremove` would
  take nothing out. anonsurf, VS Codium, Logseq, Zed, podman, zuluCrypt, EncryptPad, the tool
  set's metapackage and the packages of this patch are all there;
- the packages of the live system stay installed as well (`live-boot`,
  `live-boot-initramfs-tools`, `live-config`, `live-config-systemd`, `live-tools`): that is the
  price of the empty list. They act only with `boot=live` on the kernel line
  (`live-config.service` reported its condition as not met), and
  `apt-get purge live-boot live-boot-initramfs-tools live-config live-config-systemd live-tools`
  takes out exactly those five, by a simulation on the installed system;
- no unit failed; with the desktop session running, the same services run and the same five
  loopback addresses listen as in a live boot; the guard verifies its files; the desktop of the
  new account is the Spectranox shell, item for item as in the live session;
- the account of the live session is not there, nobody is logged in automatically, root is
  locked, and `sudo` asks the installed account for its password;
- the installer takes the kernel holds off (its own step `live-installer.d/unhold`) and leaves
  Kali's package source as the only one, so the tools that came from the build's hooks stay at
  the version they were installed with until a source for them is added;
- a container runs for the installed account, stored on the disk's own file system (the
  kernel's overlay, no helper needed there).

A machine that was never activated shows the activation screen on its first start, about a
minute after power-on, and its consoles offer no login before that (the guard's design); the
tests went past it with the switch `spectranox-noactivate` on the kernel line. Not tried: the
menu's "Start installer" entry driven by hand (the graphical form of the same installer), an
installation with the encrypted-disk choice of the installer, one beside another operating
system, and one on real hardware. The initramfs is 266 MB (260 MB before this patch; firmware is
315 MB of its 422 MB when unpacked, the boot animation 37 MB): a `/boot` partition of 1 GB, as
the installer makes it, holds two kernels with theirs and not a third.

**How a patched image is held against the one it was made from.** Beyond the checks the run
makes itself, the image of 2026-12-22 was compared with the original file by file: every path of
both squashfs images with type, mode, owner and size, each difference sorted by the package that
owns the path (the dpkg file lists of both images) or by the place it lies in, and then the
content of all 542,521 files that both hold with the same size (24 GB on each side). What
differs is the 636 new packages' files, the 39 upgraded ones, the two libraries that were taken
out, dpkg's and apt's own databases, caches that package triggers rebuild, the accounts new
packages made, the rules above, the guard's files, and the bytecode of Python's own library,
which was upgraded. That comparison found one file the first runs had left wrong: apt's plan of
a removal it had only tried out stood in `/var/log/apt/eipp.log.xz` in place of the build's own
(a simulated `apt-get purge` writes that file). Every question the patch asks of apt now leaves
that log alone, and the run stops if any log of the image reads differently at its end than
before the install.

The image the run wrote and checked is noted as checked on the work volume
(`/lb-work/pkg-patch/new.iso.checked`: its size and SHA-256, the ISO it was built to replace,
the keys). If the last step cannot be done, that image stays there and a new run refuses to
start while it does. An ISO that is open in a virtual machine is found before anything is copied
or dropped, and nothing in the output folder changes. If the copy to drive C: cannot be
confirmed, it is made again, up to three times; with room for a second image the ISO stays as
it was until the copy beside it is confirmed, and without room the ISO has been written over
and must not be used until the step has gone through (the run says which of the two happened).
Where drive C: has room for the new image without dropping the older `<ISO>.previous` first,
that older image is put aside for the time of the replace and comes back if the replace does
not go through; without that room the replace drops it before it copies, and the run says so.

```powershell
docker exec spectranox-kali-builder bash /workspace/live-build/scripts/patch-iso-packages.sh --finish
```

holds the kept image against its note, puts it in place and signs it once the cause is gone. It
takes the ISO and the keys from the note, refuses an image that is not the one that was checked,
and refuses an ISO that was written again since (`SPECTRANOX_PATCH_OVER_CHANGED=1` if that is
wanted). `--sign` signs an ISO that was put in place when signing did not finish.
`SPECTRANOX_PATCH_KEEP=1` asks for everything but the last step from the start.
`SPECTRANOX_PATCH_BASE=<iso>` builds on another ISO than the one that is replaced; it may be
`<ISO>.previous` only together with `SPECTRANOX_PATCH_KEEP=1`, because the last step drops that
file before it copies anything.

**A persistence volume belongs to the image it was made with.** The boot entries with USB
persistence lay the stick's volume over the image. The overlay remembers a file it has changed
by the number that file had inside the image; in another image (a newer ISO written to the same
stick) those numbers belong to other files. Seen on a real boot on 2026-12-22: a volume that
had been used with one image was started with the next one, and `/opt/artex/artex` then read as
a text file of the same number, so the ARTEX service restarted in a loop. With a fresh volume
the same image started clean and kept files, a container image and its services across a
reboot. So after writing a new ISO to a stick, make the persistence volume again (copy what is
to be kept off it first); do not carry a used volume over to another image.

To look at the result before the ISO is written, start it with a hold:

```powershell
docker exec -e SPECTRANOX_PATCH_HOLD=1 spectranox-kali-builder bash /workspace/live-build/scripts/patch-iso-packages.sh
```

It then waits after the install with the unpacked system and the record in `/lb-work/pkg-patch`;
`touch /lb-work/pkg-patch/go` continues, `touch /lb-work/pkg-patch/stop` ends with the ISO
unchanged.

In the builder container, `python3 -m unittest test_build_wiring` (from `llm/`) checks these
lists against today's Kali archive before a build is started: every name can still be
installed, the forensic pack still matches Kali's metapackage, and the whole dependency
closure of the lists brings in no mail server and nothing else that starts by itself.

## Testing without building an ISO

An ISO is baked only when the owner says so (the owner, 2026-12-24). Until then every change is tried in
a test machine that starts from the last image with the project as it is now laid over it. A bake takes
about an hour and writes 13 GB; this takes about five minutes and writes two small files.

```powershell
docker exec spectranox-kali-builder bash /workspace/live-build/scripts/make-dev-disk.sh /lb-work/run15-ref/new.iso /lb-work/dev-out
```

The first name is the last image (it is only read, never written; today that is the image of run 15,
the same file as `D:\SpectranoxOS-Images\run15\spectranox-1.0-amd64.iso`), the second the folder for
the result (`live-build/scripts/make-dev-disk.sh LAST_IMAGE FOLDER`). The folder then holds:

- `changes.img`: a disk with everything the run changed in the system: new files, changed files, and a
  mark for each file it took away. The live system lays it over the image when it starts. It is the same
  kind of disk the boot entry "Live with USB persistence" uses, so it is labelled `persistence`. It is
  about 1.4 GB long: some 300 MB of changes and 1 GB of free room for the running system (`--room MB`
  gives more or less).
- `boot.iso` (about 600 MB): a small boot disc with the image's kernel, the start-up files (initramfs)
  this run built, the image's own start-up files, the installer's start files as a bake would write
  them, and a menu.
- `manifest.txt`: which image it was made on, what each step printed, every file on the changes disk
  (new, changed, the same as before, taken away) and the SHA-256 of every project file the run read.

What is tested is what a bake would make. The run uses the package patch's own code
(`patch-iso-packages.sh`, read as a library) in the patch's own order: the loading animation, the image
rules, the initramfs rebuilt inside the system and checked, the home screen and the project's programs,
the name rules, `package_settings.py`, the guard and its signature, the files a finished image must
hold, and the installer's start files. The project is read once at the start, so an edit made while the
run works cannot give a disk that is half old and half new.

It installs no package: that is the hour of a bake. If the build lists ask for a package the last image
does not have, the run stops and names it, because a test on that image would not show the real system.
(`SPECTRANOX_DEV_WITHOUT_PACKAGES=1` makes the files all the same; `manifest.txt` and the check then say
what is missing.)

**The licence screen.** A test system never reaches the real licence database: its settings point at a
stand-in server on this PC (`http://10.0.2.2:18081`; see "Testing" in `live-build/security/README.md`
for `mock-license-server.py`), and its files are signed with a test key, never with the vendor key. The
last entry of the boot menu starts without the licence screen. For a machine the owner activates with a
real key, add `--real-guard` before the image's name: the real settings, signed with the vendor key in
`C:\SpectranoxOS-Build\keys`.

**Check the result** before a machine is started with it:

```powershell
docker exec spectranox-kali-builder bash /workspace/live-build/scripts/make-dev-disk.sh --check /lb-work/dev-out /lb-work/run15-ref/new.iso
```

It lays the changes over the image without writing anything and prints one line for each check, `OK` or
`FAULT`: the checks a bake makes on a finished system (nothing a user sees names the base system, no
update would stop or fail, every file a finished image must hold is there, the initramfs passes the
patch's checks, the guard's signature verifies), the loading animation, the home screen and the AI
command are the project's files, the changes disk holds exactly what `manifest.txt` lists, and the boot
disc starts the right files. When the project has changed since the files were made, it names the files
that are older on the disk, and in a note at the end the scripts that have changed: make the files
again.

**Start a VirtualBox machine with them.** A machine's files belong on drive D:, so copy the result there
first, then turn the changes disk into a VirtualBox disk:

```powershell
docker cp spectranox-kali-builder:/lb-work/dev-out/. D:\SpectranoxOS-Images\dev-test
& "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe" convertfromraw D:\SpectranoxOS-Images\dev-test\changes.img D:\SpectranoxOS-Images\dev-test\changes.vdi --format VDI
```

(Until the next run writes over it, the result also takes about 0.9 GB on the builder's work volume,
which lies inside Docker's disk on drive C:.) Attach three things to the machine (Settings, Storage):

1. `boot.iso` in the first optical drive: the machine starts from it;
2. the last image, the big ISO the files were made on, in the second optical drive: the system is read
   from it;
3. `changes.vdi` as a hard disk.

The menu of the boot disc (the first entry starts by itself after five seconds):

| Entry | What it starts |
| --- | --- |
| Spectranox OS (test) | the system with the changes |
| Spectranox OS (test, no changes disk) | the last image as it is, with its own start-up files, to compare |
| Forensic mode | the system with the changes, in forensic mode |
| Installer | the graphical installer |
| Installer (text) | the text installer |
| Spectranox OS (test, without the licence screen) | the first entry, without the licence screen |

Every entry uses the kernel line of the image's own menu for that mode. `--append "maxcpus=2"` (before
the image's name) adds options to every entry, for the three-processor setup described under
"VirtualBox on a Windows PC with Hyper-V" above.

**The running system writes to the changes disk.** Everything a session changes is kept on
`changes.vdi`, as on a USB stick with persistence, and is there again at the next start. To start clean:
switch the machine off, take the disk off the machine, remove it from VirtualBox together with its file
(`VBoxManage closemedium disk D:\SpectranoxOS-Images\dev-test\changes.vdi --delete`, or "Remove" in the
Virtual Media Manager), make it again from `changes.img` with the convert command above, and attach it
again. The machine never touches `changes.img`. A changes disk belongs to the image it was made on;
after a bake, make the files again on the new image.

**What this does not cover.** Only a baked ISO shows these:

- the ISO's own boot menus (the themed menu, the BIOS menu) and the partition a USB stick boots from:
  the test disc has a plain menu of its own;
- an installation: the installer on the test disc copies the system from the last image, so a system
  INSTALLED from these files gets the last image's files, not the changes (the installer's own screens
  and questions are the new ones);
- new or newer packages, and the ISO file itself: its size, its checksum lists, its signature.

Tests: `python3 -m unittest test_dev_machine` (from `llm/`, in the builder): the menu of the boot disc,
the layout of the changes disk and that a file the run took away stays taken away, the stop on a missing
package, that `--check` finds a changed file, and that a run that fails leaves nothing mounted.

## Home screen (top bar, clock widget, dock)

The desktop does not use `xfce4-panel`. `live-build/home-ui/spectranox-shell.py` draws the top bar
(Spectranox OS menu, Applications, Places, workspace dots, security, network, volume, battery,
notifications, power), the clock widget with CPU and RAM, and the dock (applications, Files, Terminal,
Firefox, code editor, Wireshark, Burp Suite, Spectranox AI with superuser rights, Trash). It scales with the
screen from a 1672x941 design. The wallpaper setting is not touched.

- `live-build/scripts/apply-home-ui.sh ROOT` installs it into a rootfs (used by hook 0200 and the ISO patchers).
- `.\manage.ps1 patch-home-ui` patches it into the existing ISO; the previous ISO is kept in the builder's
  `/lb-work/iso-backup/`.
- `live-build/scripts/test-home-ui.sh` boots the XFCE session of an unpacked rootfs in Xvfb for screenshots.
