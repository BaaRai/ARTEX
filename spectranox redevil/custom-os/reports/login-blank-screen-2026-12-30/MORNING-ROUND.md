# Morning round, 31 December 2026 (05:40 to about 09:40)

Follows [OVERNIGHT-ROUND.md](OVERNIGHT-ROUND.md). The result is **run 41**: run 40 plus four
changes, baked, verified, signed and checked on real starts, with its own machine image.

## Where the files are (all on drive D:)

| What | File | Size |
|---|---|---|
| Image | `D:\SpectranoxOS-Images\run41\spectranox-1.0-amd64.iso` | 13.1 GB |
| Its fingerprint | sha256 `4cefc2ae94fbefe60719f9810ecacdb068fb07bbbe41ec3e65c3d47e1d4d815a` | |
| Machine image | `D:\SpectranoxOS-Images\run41\ova\Spectranox-Security-OS-1.0.ova` | 14.8 GB |

The bake's own check found 0 faults. Both files are signed with the vendor key.

## What changed since run 40

1. **The `spectranox` command starts faster.** It now starts from a prepared copy of its own
   program text and falls back to the ordinary way when that copy is missing, old, or not
   owned by the system. A timer renews the copy after an update.
   - 1 GB machine, live: `spectranox --help` 0.73 s (ordinary way 1.50 s); `ai status` 1.1 s
     (2.9 s); with `sudo` 0.74 s.
   - Machine image, 2 GB: 0.4 to 0.7 s (ordinary way 1.0 to 1.5 s), nine readings.
   - Five commands gave exactly the same output both ways.
2. **Opening the AI chat page a second time no longer fails.** It shows the page that is
   already running and says so.
3. **A BIOS installation no longer asks the two boot-loader questions.** One of them had
   "Enter device manually" preselected, an easy way to end with a system that does not start.
4. **The image no longer carries the build machine's name-server file.**

Also: the README now has a plain table of what a computer needs (1 GB, no graphics card,
40 GB disk to install), and there is a test runner that runs every test file on its own
(`llm/run-all-tests.sh`).

## What was checked on run 41, on real starts

| Check | Result |
|---|---|
| 1 GB start to desktop (BIOS) | desktop up (picture looked at); failed services were read at 2 GB and in the machine image only: none |
| Every Spectranox command (20) at 2 GB | all answer |
| Every app window (16 launchers) | all open; chat page window in 5 to 7 s |
| Tool sweep at 1 GB | 93 tools found, 0 faults, nothing left running |
| System files check | "original and unchanged" |
| Installation, BIOS, 1 GB memory, 50 GB disk, network card present | no network or boot-loader questions; "Installation complete"; installed system starts to the license screen |
| Installation, UEFI, 2 GB (for the machine image) | complete |
| Old graphics setting, 8 MB video memory, 1920x1080 window, 1 GB, BIOS and UEFI (the blank-screen case) | display was off, switched on by itself at 1280x800 with the notice; start 22 to 24 s; no failed service |
| Machine image imported with its own settings | VMSVGA, 128 MB video memory, 1 processor, 2 GB, UEFI |
| Machine image first start | first-start screen at 1920x1080 |
| Machine image login at a 1920x1080 window | desktop shown, display on, no failed service, start 19.3 s |
| Machine image: fresh identity | new machine-id, 4 host keys, certificate made, database online |

Pictures looked at: `pictures/run41-bios-install-complete.png`,
`run41-bios-installed-first-start.png`, `run41-ova-first-start.png`,
`run41-ova-desktop-after-login.png`, `run41-old-graphics-8mb-uefi-1gb.png`.

**Not repeated on run 41** (checked on run 40, and the parts are unchanged): the "disk is too
small" message on a 25 GB disk (on run 41 I only confirmed its answer is in the installer's
file), the low-memory pressure test, the other graphics types and QEMU.

One false alarm: my smoke test once reported the chat page as not opening. The page had
opened; the test counted windows while the previous one was still closing. The test is fixed
and the repeat run was clean.

## Tests

Every test file run on its own: **4,631 passed, 16 failed, 21 skipped, in 110 files.**

- Fixed since that run (mine): `test_errors_leftovers` (1). Four build tests were fixed before it.
- Still failing, all from the other session's unfinished work on the AI command
  (its new teaching and web-scan tools), which is **not in run 41**:
  `test_everything_ships` 6 then, 4 now, `test_user_texts_name_no_base` 3 (its new text uses the
  "Kali" name), `test_dev_machine` 3 (it counts the program files, and that work added one), `test_spectranox_cli` 1, `test_spectranox_cli_faults` 1,
  `test_terminal_review_fixes` 1. I did not touch those files.

## Found and not fixed

- **The clock of the live session shows UTC, not local time,** and the OS has no place in
  Settings to pick a time zone; a user has to type a command. Every earlier image has the
  same gap. Fixing it means a time-zone choice in Settings or on the first-start screen and
  a new image. Needs the owner's choice of where it goes.
  The **machine image is corrected**: it showed US Eastern time (the installer's default);
  I exported it again from a clean, never-started copy with India time. Checked after
  import: clock 09:22 IST when the PC showed 09:22, zone Asia/Kolkata, and all the checks in
  the table above passed again on this file (the picture is of this one).
- **Drive F: is gone from Windows.** Only the one disk with C: and D: is detected. I did not
  write to F: this session. The run 30 files that were kept there cannot be reached until
  the drive is back.
- `spectranox ai status` takes about 6.5 s the first time after a start (1.1 s afterwards).
- AstraREx's pages still say "Kali" in about 140 places and show sample data.
- Not tried: VMware, Hyper-V's own machines, a real laptop, a real paid license in AstraREx.

## Git

- `433fb36e` holds this round. The other session's commit `7833b04c` (07:27) had swept my
  open edits in three build scripts along with its own, but not the two new files those
  edits call; `433fb36e` adds them, so the branch is whole again.
- Nothing is pushed.

## Disk

D: went from 88 GB free to 62 GB free (run 41 image and machine image, 28 GB). At one point during the exports it was down to 3 GB free for about a minute. The bake's
work disk, the install disks and my test machines are deleted. Run 37, run 39 and run 40
image files are still there (39 GB together); deleting them needs the owner's yes.
