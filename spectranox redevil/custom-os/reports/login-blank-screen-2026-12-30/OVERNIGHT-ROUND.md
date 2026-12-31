# Overnight optimization round — night of 30 to 31 December 2026

Everything here was measured on real starts of the baked images. Test files and pictures:
`D:\SpectranoxOS-Images\opt38\` (logs `matrix.log`, `round2.log`, `round38.log`, `qemu\`).

## Images made tonight

| Run | What it is | Where |
|---|---|---|
| 37 | run 36 + blank-screen fix, AstraREx, new browser, 1 GB work | `D:\SpectranoxOS-Images\run37` (verified, signed) |
| 38 | run 37 + three changes below | `D:\SpectranoxOS-Images\run38` (verified, signed; superseded by 39) |
| 39 | run 38 + certificate fix found while making the machine image | `D:\SpectranoxOS-Images\run39` (verified, signed) |
| 39 machine image | installed from run 39, cleaned, exported | `D:\SpectranoxOS-Images\run39\ova\Spectranox-Security-OS-1.0.ova` (14.7 GB, signed) |
| **40** | run 39 + two installer fixes (below). **The image to use.** | `D:\SpectranoxOS-Images\run40` (verified 0 faults, signed, SHA-256 162170c8...dd62) |

The run 38 image file was deleted again (superseded the same night). The run 39 machine image is
the one to hand out: the installer fixes of run 40 do not change an installed system.

The other session's web-scan work (committed at 22:39–22:44, not yet in the shipping lists)
is NOT in these images: the bake's copy of the project had its files as they were before.

## What changed after run 37

1. **Remote desktop key is made when remote desktop is started, not at every start.**
   Every live start made a key and a certificate for a service that is off: 4.7 s of an
   18.5 s start on one processor. 1 GB start: 24.7 s (run 37) -> 23.1 s (run 38).
   Remote desktop still works: started by hand it came up in 1.4 s with its key and
   certificate made.
   The certificate part was put back to "every start, but only when there is none": the
   database reads the same certificate, and a machine image is shipped without one (found
   while making the run 38 machine image, fixed for run 39).
2. **No tool fills the disk unasked.** The packaged start script of `amass` downloads about
   2 GB on its first run, even for `amass --version`, without asking. On a live system that
   lands in memory: on the 1 GB machine it filled the whole disk (482 MB) and the next
   tools failed. A small guard now stands in front of that download: never on a live
   system, never without room, and only after a yes at a terminal.
   `amass --version`: 20 s and 450 MB before, 0.5 s and nothing written after.
3. **`spectranox-defense` is a command now** (the tool list named it, the command was missing).

## Tested on real starts

**Display types and firmware (run 37, all with a full-HD window size sent):**

| Machine | Result |
|---|---|
| VirtualBox, old graphics 8 MB, BIOS, 1 GB | desktop; went dark twice, guard brought it back, notice shown |
| VirtualBox, old graphics 8 MB, UEFI, 1 GB | same |
| VirtualBox, VBoxSVGA 16 MB, BIOS, 1 GB | desktop (stays 1024x768) |
| VirtualBox, VMSVGA 16 MB, BIOS, 1.5 GB | desktop at 1920x1080 |
| VirtualBox, VMSVGA 128 MB, UEFI, 2 GB | desktop at 1920x1080 |
| VirtualBox, 3 processors (2 used), 4 GB | desktop at 1920x1080 |
| QEMU, standard VGA, BIOS, 1 GB and 2 GB | licence screen; desktop |
| QEMU, VirtIO display, BIOS, 1 GB | licence screen; desktop |
| QEMU, Cirrus display, UEFI, 2 GB (800x600) | licence screen |

QEMU ran without any hardware help (processor and display fully emulated), so those starts
also show the OS needs no graphics card.

**Tools (run 38, 1 GB):** 93 commands looked for, 93 found and answering, 0 faults, nothing
over 8 MB written to disk, nothing left running, 597 MB free afterwards. The 4 names the
list has without a command are actions inside the AI, not programs.

**Low memory (run 37, 1 GB):** with a program taking 350 MB more than was free, the desktop
answered in about 0.15 s on average (worst 0.5 s) and nothing was closed. A kernel setting
that protects the working set (lru_gen min_ttl) was tried: it closed the program and did not
answer faster, so it was left as it is.

**Run 38 numbers:** 1 GB: 465 MB used, 498 MB free, start 23.1 s, no failed service.
8 GB: 1032 MB used, 6911 MB free, no failed service.

## The machine image (from run 39)

Made by a real installation that never started, cleaned (no shared keys, certificate or
machine identity inside), exported with VMSVGA graphics, 128 MB video memory, 1 processor,
2 GB memory, UEFI. Imported with VirtualBox's defaults it kept those settings; first start
reached the licence screen; login at a full-HD window gave the desktop at 1920x1080; no failed
service; its own keys, certificate and identity were made at that first start and the
database came up (picture `t-02-desktop.png`). Account: spectranox / spectranox.

## Installations that failed (asked for during the night)

Two causes were reproduced on real installations and fixed in run 40:

1. **Disk too small.** On a 25 GB disk the installer copied for 13 minutes and then only said
   "An installation step failed" (`installer-failed-before.png`). The installed system takes
   30 GB. Run 40 says so before the disk is touched: "This disk is too small ... needs a disk
   of at least 40 GB" (`installer-disk-too-small.png`). It tells, it does not block.
2. **Internet connected.** The installer asked for a domain name, offered the router's own
   ("hgu_lan") and then refused it as invalid (`installer-domain-refused-before.png`); the
   person is stuck there. Run 40's installer does not set up the network at all (it needs
   none); the installed system finds its network by itself. An installation with the network
   card present went through, with the right computer name and account.

Also seen and fine: installation without a network card (three times, 13 to 17 minutes each).
Not tried: BIOS-mode installation, 1 GB of memory during installation, encrypted disk,
installing next to another system.

## Not done, and why

- **The main `spectranox` command takes about 1.3 s to start on a slow machine, 1.2 s of it
  preparing its own 690 kB program text at every call.** Run from a prepared copy it starts
  in about 0.13 s (measured). Doing that means changing how the command is installed and
  checked in four places, in the file another session was changing tonight. Not done;
  it is the next thing worth doing.
- AstraREx's own pages still say "Kali" in about 140 places and show sample data (see
  REPORT.md). Needs the owner's word and changes in AstraREx's own source.
- Not tried: VMware, Hyper-V's own machines, a real laptop, a real paid licence in AstraREx.
- The whole test folder run in one go shows failures in the control, remote and website
  suites that pass when each file is run alone (they disturb each other), and 5 older
  failures in files not touched tonight (`test_remote_paid_only` 1,
  `test_spectranox_control` 2, `test_terminal_review_fixes` 1 from the web-scan work,
  `test_terminal_parts_show_no_internals` 1).
