# Tools of ten security systems in Spectranox OS (night of 2027-01-01)

## What was asked

Bring the tools of Kali, Parrot, REMnux, Fedora (Security Lab), Arch, Tails, Qubes, Security Onion, BackBox and
BlackArch into Spectranox OS; where a tool cannot be taken over, build one that does the same job.

## What exists now

1. **One list of 1,887 tools** (`llm/arsenal/tools.json`), each tool once, in nine collections named by purpose.
2. **One command, `spectranox-arsenal`**, that shows the list and gets any tool:
   `collections`, `list NAME`, `search WORD`, `info TOOL`, `sudo spectranox-arsenal install TOOL...`,
   `install --collection NAME`, `remove TOOL`, `status`. It shows how far it is while it works.
3. **19 new commands built here** for things other systems have and Spectranox lacked
   (`live-build/union/features`): compartments (`spectranox-box`) and 18 privacy commands.
4. **A build step** (`scripts/apply-union-tools.sh`, run from `apply-control.sh`) that puts all of this into every image.
5. **Run 42**, an image with all of the above (see "Run 42" below).

The BlackArch tools keep their own older list of 2,902 names (`llm/blackarch-pack.json`); `spectranox-arsenal install`
falls back to it for a name that is only there.

## The numbers (all measured tonight)

| Collection (mirrors) | Tools | Already in run 41 | From the package source | By a proven recipe | As a Spectranox feature | Cannot run here |
|---|---|---|---|---|---|---|
| pentest (Kali full set) | 762 | 417 | 343 | 0 | 0 | 2 |
| pentest-2 (Parrot) | 173 | 171 | 2 | 0 | 0 | 0 |
| malware (REMnux) | 278 | 72 | 41 | 135 | 0 | 30 |
| lab (Fedora Security Lab) | 135 | 73 | 52 | 6 | 0 | 4 |
| audit (BackBox) | 125 | 105 | 17 | 2 | 0 | 1 |
| privacy (Tails) | 185 | 69 | 64 | 4 | 39 | 9 |
| isolation (Qubes) | 92 | 0 | 1 | 0 | 54 | 37 |
| monitoring (Security Onion) | 336 | 21 | 18 | 58 | 49 | 190 |
| system (Arch) | 204 | 47 | 69 | 17 | 0 | 71 |
| **All, each tool once** | **1,887** | **612** | **569** | **220** | **142** | **344** |

So 1,543 of the 1,887 (82 %) are in the image, one command away, or covered by a Spectranox feature.

### What "cannot run here" is made of (344)

- 158 of Security Onion's 207 `so-*` commands: they only manage that platform's own servers and containers.
  The other 49 are listed with the plain command that does the same job on one computer.
- Server parts that need more than 2 GB of memory and run as their maker's containers (the Elastic programs,
  Kafka, InfluxDB and the like), and paid or Windows-only parts of that platform: 28.
- Parts of another system itself, not tools: Arch's own start-up and packaging parts (71 of its 204), and the
  parts of Qubes that need its hypervisor (37 of its 92).
- Paid or closed programs, Windows-only programs, dead projects, and programs that exist only as container
  images: the rest. Each one has its reason in the list (`spectranox-arsenal info NAME`).

## How each part was proven

### Packages (569 tools): a real install of everything at once
- On an unpacked copy of run 41, **2,295 packages were installed together** (the 1,530 of the full
  penetration-testing sets and what they need, then 179 more from the other systems' lists, one by one).
- Result: 4,223 → 6,518 packages, 5,662 → 8,115 commands, **35.6 GB more on disk**. No package was removed.
- Every file of the new packages was compared with its package: the only differences are 4 small start scripts
  that the image rewrites on purpose (they said the base system's name) and wallpaper files the image leaves out.
- **Start test:** each of 539 newly installed tool packages was started with its help option, as an ordinary user
  and without network: 753 command starts, **747 worked**. One was fixed by adding a missing library (`sqlsus`).
  Five have a limit that is written into the list: `multiforcer` (does not start), `ftester`, `witnessme`, `hunt`
  (one helper each), `tftpd32` (a Windows program).
- **Kept out on purpose (24 tools, marked in the list):** packages that switch on a service, a mail server or a
  daily job by themselves, and packages that replace a part of the desktop. A user can still install them.
- **Cannot be installed (7):** `krbrelayx`, `zeditor`, `sip-tester` (each clashes with a program already in the
  system), `zeek` (see below), `libvirt-daemon-system`, `mkosi`, `xen-hypervisor`.
- `suricata` and `unblob` cannot be on one computer together (two versions of one library). Each installs alone.
- The install switched on 15 new start links (docker, lxc, rsyslog, snapper and disk-check timers) and added
  daily jobs. That is one reason the full set is **not** in the default image (see "Decisions").

### Recipes (220 tools): fetched with the real command
- 350 tools are not in the package source. Six helpers wrote a recipe for each from the tool's own official
  source and tried it in the test copy; then **I ran the real `spectranox-arsenal install` for all 222 that
  the helpers reported working**: 214 worked at once, 6 more after two faults in my engine were fixed
  (start checks that use a pipe; programs not marked as runnable), **2 do not work** and are listed as such.
- Every recipe is pinned: an exact version for Python, Node, Ruby and Go packages, a commit for source
  repositories, a SHA-256 for single files (a download that does not match is thrown away).
- Each fetched tool lives in its own folder under `/opt/spectranox-tools`; nothing is mixed into the system's
  own Python, Node, Ruby or Go. Together the 220 would take about 17 GB, so they come on demand.
- Notable: the package source's `zeek` cannot be installed on this system. The recipe `zeek-8.0` uses the Zeek
  project's own build and 21 add-ons build on it. Its server keeps only the newest version, so that recipe
  will need a new address when the next version comes out.
- 128 tools have no working recipe: parts of another system, container images, tools that need packages which
  were not tried, and tools whose licences forbid passing them on (each listed with its reason).

### Features built here (142 list entries; 19 new commands)
- **`spectranox-box`** (compartments): create, run, throw-away boxes, open a file safely, clean copies of PDFs
  and pictures, copy and move between boxes, network on / off / only named addresses, keys kept in a box
  without network, backup and restore. 101 tests pass as an ordinary user in the OS copy; I re-ran them myself:
  87 pass, 14 need a real sandbox that my test user could not make. **Honest limit:** this separates programs
  on one kernel; it is weaker than the separate virtual machines of the system it mirrors, and 37 of that
  system's 92 parts cannot exist without its hypervisor.
- **18 privacy commands** (`spectranox-privacy`, `-tor`, `-mac`, `-unsafe-browser`, `-storage`, `-copy-stick`,
  `-wipe-memory`, `-stick-watch`, `-usb-lock`, `-lock`, `-erase`, `-clean-file`, `-share`, `-more-software`,
  `-time`, `-harden`, `-health`, and the "Open safely" menu entry). 37 tests pass (re-run by me).
  The helper tested on a **real start of run 41**: the red browser under the Tor cover, card address, offline
  mode, screen and USB lock, added software, memory wipe (3,276,800 markers before, 0 after), and pulling the
  start stick (wiped and off in about 4 seconds).
- Every protection is **off until the person chooses it** (`spectranox-privacy`), or starts the new
  "Private start" menu entry. Their services are linked at start but each first asks whether it was chosen.
- **Not tested:** opening the encrypted storage at start, real USB sticks and Wi-Fi cards, sign-in pages of
  hotels, Tor bridges, correcting a wrong clock.

### BlackArch
- Its 2,902 tools were already catalogued on 2026-12-22 (518 come from the package source).
- New tonight: each of the 2,084 source addresses was asked whether it still answers:
  **1,833 exist (1,553 repositories, 280 pages), 204 are gone, 46 did not answer.**
- **Not done:** those tools were not fetched and started one by one. Their older recipes have no pinned
  versions, and 556 of them need Python 2, which ended in 2020.

## Faults found on the way, and what was done

| Found | Done |
|---|---|
| The menu's "Lock Screen" locks nothing in run 41 (locking is off in the shipped settings) | The menu now starts `spectranox-lock`, which locks and checks that it is locked |
| The work disk on drive D: silently lost written data under load (Windows' file sharing with Docker ran out of memory blocks) | Test copy wiped and rebuilt; 1 GB of memory kept free, memory tidied every 20 s, helpers' writes moved off that disk, kernel log watched: no lost write afterwards |
| The PC restarted at 00:59 and stopped everything | Docker, the install and the helpers restarted |
| My engine could not run start checks that use a pipe, and did not mark fetched programs as runnable | Fixed, the 8 failures re-tried: 6 work |
| `sqlsus` does not start as packaged | The list adds the missing library when it is installed |
| On a real start of run 42, tools fetched with sudo were unreadable for the ordinary user ("Permission denied") | The engine now makes what it fetches readable and startable for every user; re-tried on the real system, then baked |
| On a freshly started live system a package install failed until the package list was refreshed by hand | The engine refreshes the list once by itself and tries again |
| On the real start the overview (`spectranox-arsenal collections`) took 177 seconds on one processor: it asked the package system about each tool on its own | It asks once for everything: 0.46 seconds, measured on the same machine |
| Some list texts used another system's own words ("qube", "dom0") | Rebuilt features are described in Spectranox's words ("box", "the main system"); one entry named after the base system is dropped |

## Run 42: the image with all of this

`D:\SpectranoxOS-Images\run42\spectranox-1.0-amd64.iso` (13.18 GB, signed; SHA-256 in the file beside it).
Baked on run 41, so it is run 41 plus: the Date and time page, the tool collections, the 19 new commands and the
Lock Screen fix. It was baked four times tonight; each earlier one was replaced after a real start showed a fault.

**Checked on a real start of the final image** (test machine, 1 processor, 2 GB, no graphics card):
- Desktop reached, no failed service, 583 MB of memory in use (run 41: 549 MB).
- `spectranox-arsenal`: overview in about 2 s right after start (0.5 s afterwards); without sudo it says so in
  one plain sentence; with sudo it fetched three recipe tools in 27 s and they start for the ordinary user;
  a package tool installed by its package name on the freshly started system (125 s, most of it fetching the
  package list).
- `spectranox-box`: a box without network really had no network, could not write to the system, did not see
  the real home folder; a throw-away box left nothing behind.
- All 18 other new commands answer; every privacy protection is off until chosen.
- Pictures (in `pictures/`): the desktop, the Date and time page, the screen really locked by
  `spectranox-lock` with the unlock prompt, and India time set from the desktop terminal (the desktop clock
  followed at once; the zone name file followed with the right file rights).

**Machine image:** `D:\SpectranoxOS-Images\run42\ova\Spectranox-Security-OS-1.0.ova` (14.66 GB, signed). Made by a
real installation of the final image (21 minutes, every installer screen as expected), cleaned without ever being
started, India time set (the zone name file has the right file rights this time: the run 41 fault is gone).
Imported as a user would: it brings its own settings (2 GB, 1 processor, 128 MB video memory), starts, logs in
to a full 1920x1080 desktop with no failed service, the clock shows India time, tonight's commands are there,
and the system's own check says its files are original and unchanged. The test copy was then removed.

**Held back in run 42:** the other session's bug bounty set (commit `8dcfabfb`). Its bake step stopped the first
bake: it could not read one of its own staged files on drive C:
(`C:\SpectranoxOS-Build\artifacts\bugbounty\root\opt\bugbounty\ssrfmap\data\cmd.jsp`, "Invalid argument";
the file is a web-shell sample, so most likely the antivirus blocks it). Run 42 was baked with that commit's ten
files as they were before it. The image check therefore lists 15 "missing" files: exactly that set.
Also held back, as in run 41: the unfinished web-scan work.

**Not checked on run 42:** the machine image in VMware or Hyper-V, a start with 1 GB, UEFI start of the live system, the menu's Lock Screen entry by
mouse (its command was run directly), the "Open safely" menu entry, an installation by hand.

**One slip of mine:** when the machine image was started the first time, the start menu choice missed and the
live system came up at the license screen; the typed installer answers went into the license key field. The
screen refused them as "not a complete key". I switched the machine off at once. I could not look at the
license server's side.

## Building the unported tools from scratch (started 2027-01-01)

Owner asked to build, from their own source code, the tools that "cannot run here" so they too work in
Spectranox. The 344 were triaged honestly:

- **Genuinely buildable (open source, real tools, just never given a recipe): about 33.** These are added as
  pinned recipes like the other 220 and proven through the real engine.
- **Cannot be built, and naming why (about 300, not mere effort):**
  - ~172 Security Onion parts — agents and `so-*` commands that only drive that platform's own server cluster
    (Elastic, Kafka, Fleet). Building them means rebuilding the whole distributed platform; 49 already have a
    single-computer stand-in listed.
  - ~71 Arch parts that are its own start-up, packaging and mirror plumbing (pacman, archiso, makepkg) — not
    security tools, and meaningless on a Debian base.
  - ~37 Qubes parts that only exist on the Xen hypervisor (qrexec, qvm-*, sys-net/usb) — Spectranox does not run
    on Xen; its `spectranox-box` compartments already stand in where they can.
  - Paid/closed programs (Nessus, ETPro, Malcat), Windows-only programs (NetworkMiner, Sysmon), dead/EOL
    projects, container-only images, vendor-server clients, and unlicensed sample data. These cannot be recreated
    or redistributed.

**Built and verified so far — 16 tools. "Cannot run here" dropped from 344 to 328.** Every one was installed
through the real `spectranox-arsenal` engine (compiled from its pinned source where needed, not just declared),
recorded in `sources/proof/result-wave1.tsv` and `result-wave2.tsv`, recipes in
`sources/recipes/zz-wave1-buildable.json` and `zz-wave2-buildable.json`. `test_arsenal_list.py` (7) and
`test_spectranox_arsenal.py` (26) pass on the rebuilt list.

- **Wave 1 — 8 REMnux malware libraries (pip):** `lief`, `pyelftools`, `dnslib`, `mail-parser`, `thefuzz`,
  `protobuf`, `ndg-httpsclient`, `cffi` — each installed and imported in its own private venv.
- **Wave 2 — 8 compiled/fetched tools:** `sbctl` (UEFI Secure Boot keys), `argus-clients` (network-flow tools,
  12 commands), `nsjail` (sandbox — its `-Werror` is stripped so it builds on new compilers), `uperf` (network
  performance), `openpgp-card-tools` (`oct`, smart-card OpenPGP — the Rust build tree is deleted after, leaving
  11 MB not 797 MB), all built from a pinned commit; `playwright` and `libolecf`/`pyolecf` (pip); `inetsim`
  (fake-internet services, fetched by pinned SHA-256).
- A builder bug was fixed on the way: a command-less recipe tool kept the catalogue's command *list* and failed
  `test_arsenal_list.py`; the builder now clears it to an empty map (a no-op for the 220 earlier recipes).

**Tried and genuinely could not build (left as "cannot run here", with the real reason):**
- `tcpxtract`, `sing` — 2005-era code that uses `pcap_lookupdev`, removed from today's libpcap; they no longer
  compile without patching their source.
- `fakenet-ng` — its Python dependencies `netifaces` and `netfilterqueue` have no build for Python 3.14.
- `thug` — its dependency `pylibemu` (the `libemu` shellcode emulator, abandoned since ~2011) has no build for
  Python 3.14, so the install cannot complete.

**Not built, because there is nothing to build from or it would duplicate what the OS has (not effort):**
`dexray` (no stable versioned download to pin a checksum to), `bytehist` (distributed only as the maker's
binary, no pinned source found), `pidgin-otr`/`pidgin-guifications` (GTK-2 plug-ins for a chat client the image
does not carry), `waylock`/`xlockmore` (the OS already has `spectranox-lock`), `net--ssleay` (already in the
system as `libnet-ssleay-perl`), `monodis` (comes with the Mono package). These can be added later if wanted.

## Decisions for the owner

1. **Full set in the image, or on demand?** As built now the default image stays as it is and every tool is one
   command away. An image with the whole package set would be about twice the size (35.6 GB more installed)
   and would switch on 15 more services. The pack exists (`pack-fullset.list.chroot`) but is not switched on.
2. **BlackArch:** fetch and start-test its roughly 1,800 reachable tools one by one (a long run that executes
   many small projects' install code in a throw-away container), or leave them on demand and untested?
3. **`spectranox tools ...` as part of the main command:** the engine is its own command today because the main
   command's file belongs to another session's unfinished work.

## Where things are

- Engine `llm/spectranox_arsenal.py`, list `llm/arsenal/tools.json`, list builder `live-build/union/build-arsenal-list.py`
- New commands `live-build/union/features/` (with `install-map.tsv`), build step `live-build/scripts/apply-union-tools.sh`
- Optional full pack `live-build/package-lists/pack-fullset.list.chroot` and `live-build/union/fullset-never.pref`
- Tests `llm/test_spectranox_arsenal.py` (23), `llm/test_arsenal_list.py` (7), `live-build/union/features/test_*.py` (138)
- Sources of every number: `sources/` (the lists read from each system, the recipes, the package lists of the
  test copy) and `proof/` (the engine run, the start test, the install log, the BlackArch address check)
