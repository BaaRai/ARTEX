# Spectranox OS compared with Kali Linux and Parrot OS (31 December 2026)

All three systems were run in the **same test machine on the same computer, one at a time**, and measured by the
**same script**. Every number below was measured here today; nothing is taken from the makers' websites except
where it says so.

## What was compared

| | Spectranox | Kali Linux | Parrot OS |
|---|---|---|---|
| Version | Security OS 1.0, run 41 | 2026.4 (live image and installer image) | Security 7.5 |
| Source | our own image on D: | cdimage.kali.org, checksum matched | deb.parrot.sh, checksum matched |
| Image size | 13.2 GB | 5.9 GB live (4.9 GB installer) | 7.8 GB |
| Desktop | Xfce with Spectranox's own top bar and dock | Xfce | KDE Plasma (Wayland) |

**Test machine:** VirtualBox, 1 processor, 2 GB of memory (1 GB for the low-memory test), no graphics card
(drawing done by the processor), 50 GB disk, network cable unplugged. Host: this PC.

## Headline results (live session, 2 GB, three runs each, middle value)

| Measure | Spectranox | Kali | Parrot |
|---|---|---|---|
| Desktop ready after switching on | **25 s** | 50 s | about 55 s (48 s to a login screen, then 6 to 7 s after clicking "Log In") |
| Memory used at rest | **549 MB** | 751 MB | 1,227 MB |
| Memory left for programs | **1,420 MB** | 1,217 MB | 740 MB |
| Firefox opens, first time | **5.5 s** | 11.6 s | 25.9 s |
| Firefox opens, again | **1.8 s** | 2.9 s | 32.1 s |
| Terminal opens, first time / again | 0.87 s / **0.33 s** | 1.39 s / 0.74 s | **0.77 s** / 0.81 s |
| File manager opens | **0.46 s** | 0.66 s | 11.4 s |
| Services that failed to start | 0 | 0 | 3 |
| Commands available / packages | **5,656** / 4,223 | 4,351 / 2,933 | 3,894 / 3,579 |
| Spare memory when full (swap) | 2 GB, compressed in memory | none | none |

The spread between runs was small (for example desktop ready: 25 to 26 s, 49 to 52 s, 113 to 115 s).

## Low memory: 1 GB

| | Spectranox | Kali | Parrot |
|---|---|---|---|
| Starts with 1 GB | **Yes**: desktop in 25 s, 472 MB used, Firefox opens in 7.6 s, all 25 tools started (the hashcat speed self-test did not have enough memory at 1 GB) | **No**: stops at start with a kernel error (2 of 2 tries) | **No**: stops at start with a kernel error (2 of 2 tries) |
| Starts with 1.25 GB | not run separately (it starts with 1 GB) | yes | yes (to its login screen) |

Pictures: `pictures/kali-1gb-crash.png`, `pictures/parrot-1gb-crash.png`, `pictures/spectranox-1gb-desktop.png`.
(Kali's own documents ask for "at least 2 GB of RAM and 20 GB of disk space" for its desktop install; Parrot's
installer says "At least 4 GiB is required".)

## Installation (2 GB machine, 50 GB disk, no network)

| | Spectranox | Kali | Parrot |
|---|---|---|---|
| Result | **Completed** | Completed | **Failed with 2 GB**: ran out of memory about 52 minutes in; the desktop was killed and the installation was lost |
| Copying time | **18 min 21 s**, one stretch with no questions | 25 min 35 s, in three stretches (2:23 + 20:11 + 3:01) with questions between | with 4 GB: 22 min 52 s, one stretch |
| Answers the user must give | **12** | 19 | about 11 clicks and fields (after starting the live session and logging in) |
| Network and boot-loader questions | none (answered for the user) | 2 network screens, 2 boot-loader screens; the boot-loader disk question has "Enter device manually" preselected | none |
| Space used on disk after install | 30 GB | 15 GB | 20 GB (the 4 GB install) |

Pictures: `pictures/parrot-installer-needs-4gb.png`, `pictures/parrot-install-out-of-memory-at-2gb.png`,
`pictures/kali-installer-boot-loader-question.png`, `pictures/kali-install-complete.png`,
`pictures/spectranox-install-complete.png`.

## Installed systems (2 GB, one run each)

| Measure | Spectranox | Kali | Parrot (installed with 4 GB, then run with 2 GB) |
|---|---|---|---|
| Login screen ready after switching on | 14 s | **12 s** | 22 s |
| System fully started (its own figure) | 22.5 s | **12.2 s** | 28.7 s |
| Desktop ready after typing the password | 5 s | **3 s** | **3 s** |
| Memory used at rest | **531 MB** | 618 MB | 1,530 MB |
| Memory left for programs | **1,437 MB** | 1,351 MB | 437 MB |
| Firefox opens, first time / again | **6.8 s / 2.7 s** | 7.3 s / 3.2 s | 14.0 s / 11.9 s |
| Terminal opens, first time / again | **1.01 s** / 0.49 s | 1.20 s / **0.49 s** | 1.12 s / 0.96 s |
| File manager opens | **0.74 s** | 0.99 s | 3.3 s |
| Failed services | 0 | 0 | 3 |
| Space used on disk | 30 GB | **15 GB** | 20 GB |

Parrot's figure at rest includes its first-login welcome window ("Parrot Discovery"), which opens by itself.

## The 25 tools (live session, 2 GB, three runs each)

Each tool was started twice (first time, then again), and its time, processor time, peak memory and result were
recorded. Tools with a built-in self-test, or a harmless job on the test machine itself, also ran that.
Nothing outside the test machine was touched.

Time to start again, in milliseconds (lower is better), and peak memory:

| Tool | Spectranox | Kali | Parrot | Peak memory MB (S / K / P) | Note |
|---|---|---|---|---|---|
| nmap | 76 | 101 | 117 | 13 / 11 / 10 | |
| Metasploit console | 2,752 (first time 21 s) | fails | not found | 164 / - / - | Kali: stops with a permission error for the normal user, live and installed |
| sqlmap | 1,863 | 2,130 | **1,552** | 73 / 72 / 64 | |
| John the Ripper | 158 | **49** | 724 | 12 / 11 / 11 | |
| hashcat | 21 | **18** | 34 | 19 / 19 / 11 | |
| hydra | **504** | 2,129 | 3,285 | 47 / 46 / 30 | |
| aircrack-ng | **14** | 35 | 62 | 12 / 11 / 11 | |
| nikto | **165** | 295 | 381 | 25 / 25 / 24 | |
| gobuster | 48 | **13** | 266 | 13 / 11 / 12 | |
| dirb | 48 | **24** | 298 | 12 / 11 / 11 | |
| wpscan | **995** | 1,222 | 1,812 | 58 / 58 / 61 | |
| Wireshark (tshark) | **600** | 1,508 | 2,519 | 170 / 170 / 149 | |
| Burp Suite (version check) | **1,286** | 2,515 | 6,571 | 81 / 80 / 85 | |
| searchsploit | 32 | 32 | not found | 12 / 11 / - | |
| whatweb | 347 | **336** | 603 | 38 / 38 / 36 | |
| ffuf | 42 | **10** | 265 | 13 / 12 / 12 | |
| enum4linux | 65 | **55** | 178 | 12 / 11 / 11 | |
| netexec | **1,512** | 1,716 | 3,459 | 66 / 66 / 60 | |
| tcpdump | **6** | 22 | 157 | 12 / 11 / 11 | |
| masscan | 39 | **7** | 22 | 13 / 11 / 11 | |
| amass | **141** | 6,191 | not found | 65 / - / - | Kali: tries to download from the internet at first use (cable was unplugged) |
| theHarvester | **1,854** | 1,938 | not found | 95 / 94 / - | |
| recon-ng | **615** | 814 | 2,063 | 45 / 44 / 42 | |
| binwalk | 1,427 | 1,492 | **1,331** | 111 / 110 / 48 | |
| radare2 | 56 | **27** | not found | 27 / 27 / - | |

Jobs on the test machine itself:

| Job | Spectranox | Kali | Parrot |
|---|---|---|---|
| nmap: scan own machine, 1,000 ports | 108 ms | 95 ms | 444 ms |
| John the Ripper speed self-test | about 20 million tries a second | about 20 million | about 19 million |
| aircrack-ng speed self-test | about 2,900 keys a second | about 2,900 | about 2,950 |
| hashcat speed self-test | completed, 3 of 3 runs | stopped: "not enough ... memory" in the runs (worked once on a fresh start) | killed for lack of memory |
| radare2: analyse a program | 100 ms | 261 ms | not found |
| binwalk: look into a program | 3.4 s | 4.5 s | 3.3 s |
| tshark: list network cards | 0.8 s | 2.0 s | 4.2 s |

### Conclusions on the tools

- **Raw speed is the same on all three.** The password and Wi-Fi self-tests give the same figures, as they should on
  the same processor. A tool does not compute faster because of the system it runs on.
- **What differs is how quickly a tool is ready and whether it runs at all.** Of the 20 tools found on all three,
  Spectranox was the quickest to start for 10, Kali for 8, Parrot for 2. Starting all 20 once took 9.8 s on
  Spectranox, 14.5 s on Kali and 25.7 s on Parrot.
- **Kali is quicker for several small tools** (John, gobuster, dirb, ffuf, masscan, radare2, hashcat). The gaps are
  a few hundredths of a second.
- **Spectranox is quicker for the heavier ones** (Wireshark, Burp Suite, hydra, wpscan, netexec, recon-ng, nikto).
- **Memory per tool is the same** on Spectranox and Kali (same programs); Parrot's are a little lower for some.
- **Things that did not work elsewhere:** Metasploit's console for the normal user on Kali (permission error);
  the hashcat self-test on Kali and Parrot in a 2 GB machine; five of the 25 tools are not on Parrot's command
  path in its live image (Metasploit console, searchsploit, amass, theHarvester, radare2).
- **Why Spectranox holds up when memory is tight:** it uses less memory at rest and has compressed spare memory;
  the other two have none in their live sessions, which is why Parrot slows sharply once Firefox is open.

## Where Spectranox is not ahead

- **Image size:** 13.2 GB against Kali's 5.9 GB and Parrot's 7.8 GB.
- **Space after installing:** 30 GB against Kali's 15 GB.
- **Installed start-up:** Kali reaches its login screen in 12 s and is fully started in 12.2 s; Spectranox takes
  14 s and 22.5 s.
- **Metasploit's first start** on Spectranox takes 21 s (2.8 s after that).
- **Several small tools start faster on Kali** (see above).
- The installed Spectranox needed the license step skipped by a test switch for this measurement.

## What can be said in marketing, and what cannot

Supported by these measurements, if the conditions are named (same 2 GB, one-processor virtual machine, no
graphics card, versions as above):

- "Desktop ready in 25 seconds from a live start; Kali Linux 2026.4 took 50."
- "Uses about 200 MB less memory at rest than Kali Linux and less than half of Parrot OS 7.5."
- "Firefox opens in about half the time of Kali Linux on a 2 GB machine."
- "Starts and runs its tools with 1 GB of memory; Kali Linux 2026.4 and Parrot OS 7.5 live images did not start
  with 1 GB in our test."
- "Installs in 18 minutes with 12 answers; Kali's installer took 25 minutes and 19 answers on the same machine."
- "5,656 commands available out of the box" (measured count; Kali live 4,351, Parrot live 3,894).

Not supported, do not say:

- "Tools run faster" as a general claim: raw tool speed is identical, and Kali starts several tools quicker.
- Anything about real laptops, other virtual machine programs, or machines with a graphics card: not tested.
- "Smaller" or "lighter download": it is the largest of the three.
- "Starts faster once installed": Kali was faster there.

## How it was measured, and limits

- One computer, VirtualBox, 1 processor. Results on real hardware will differ in size, though the order is likely
  to hold for memory use.
- Live runs: 3 per system at 2 GB, 1 at 1 GB (plus start checks for Kali and Parrot: 2 each at 1 GB, 1 each at
  1.25 GB and 1.5 GB). Installed runs and installations: 1 each (Parrot's installation: once with 2 GB, which
  failed, and once with 4 GB).
- Measured 240 s after start, with nothing else running. "Desktop ready" is when the desktop's panel program
  started. Window times are from starting the program until its window exists.
- **Parrot was measured a different way in:** its live image has no helper for running commands from outside, so
  the same script was started from Parrot's own terminal and reported through a serial port. Its programs were
  drawn through the X compatibility layer so the timer could see their windows. Its desktop is a different, heavier
  one (KDE). Its file-manager time was taken after Firefox, with memory nearly full.
- Kali's text installer was used; Spectranox's installer is the same kind with a graphical skin. Installation
  times are copying time only (from confirming the disk to the last screen change), so my own reading time is not
  counted.
- Firefox opened a blank page with no network.
- Not tested: real hardware, VMware, Hyper-V, graphics cards, several processors, network speed, battery use,
  UEFI installs, encrypted installs, Parrot's "Home" edition, Kali's other desktops.

Raw results, the measuring scripts and the installation logs are in `raw/`. The work files (images, test disks)
are on D: under `D:\SpectranoxOS-Images\bench`.
