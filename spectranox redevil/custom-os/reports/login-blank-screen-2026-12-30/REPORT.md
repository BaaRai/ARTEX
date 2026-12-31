# Blank screen after login, AstraREx, browser, 1 GB work — 2026-12-30

Nothing was baked and nothing was committed. Everything below was tried on test machines
on top of run 36 (test disk in `D:\SpectranoxOS-Images\dev37\final`).

## 1. Blank screen after login

**Cause (seen on a real start of the published run 33 machine image):**
the image file describes the machine without any display setting, so VirtualBox imports it
with the old "VBoxVGA" graphics and 8 MB of video memory (and 2 processors). The licence
screen and the login screen show at 1024x768. After login, VirtualBox's helper asks for the
size of the host window. A full-HD window needs more than 8 MB, the display refuses it, and
the helper leaves the only screen switched off. The desktop is running; the user sees black.
With a small window (1280x800) the same machine logs in fine, which is why only some users
have it. The run 34/35 machine images already carry the right settings (checked: run 35 logs
in at 1920x1080 and with a 2560x1440 window).

**What users of the published image can do today (tested, desktop came up at 1920x1080):**
shut the machine down, VirtualBox > Settings > Display: Graphics Controller **VMSVGA**,
Video Memory **128 MB**.

**Fix in the OS** (`apply-os-optimizations.sh`, section 12d): a small session helper,
`spectranox-display-guard`. Whenever a screen is connected and none is switched on, it
switches one on, at the largest size the display accepts, and shows one plain notice with
the two settings above. Tried on the faulty machine: black screen came back by itself in
about 5 s at login, in 1 s later on. It waits on the display's own notices (no processor
use while idle). The OS's own second start of that VirtualBox helper now only happens on
the display it is made for.

Pictures: `r33-05-greeter.png` (login screen), `r33-guard-live.png` (recovered, with the
notice), `r33-vmsvga-1920-3-after-login-45s.png` (after the settings change).

Not checked: a VirtualBox window on screen (the tests sent the window size by command),
VMware, Hyper-V, real hardware. The guard is written for all of them but was only run on
VirtualBox.

## 2. AstraREx in the OS

- Everyone sees it: menu entry "AstraREx", commands `astrarex` and `astrarex-audit`.
- Free Edition, no licence, or a licence that is not usable: a "locked" message with a
  "See the plans" button, nothing starts. Security and Ultimate: it starts on demand
  (nothing runs at start-up), `astrarex status` / `astrarex stop`.
- The vendor's signed switch `features.astrarex` wins when it is set (same rule as remote
  control).
- Seen on the 1 GB test machine: locked window and locked terminal message (exit 3).
  The paid path was run in a container with the image's own licence library, not on a real
  start with a real paid licence.
- AstraREx only runs tools for real on a system it knows by name; the installed copy is
  told this OS's name (the source in `astrarex/` is not touched).
- New: `llm/spectranox_astrarex.py`, `live-build/home-ui/astrarex/`,
  `scripts/apply-astrarex.sh`, `scripts/stage-astrarex.sh`; wired into all image paths.
  Staged program: `C:\SpectranoxOS-Build\artifacts\astrarex` (4.9 MB).

**Open, the owner's call:** AstraREx's own pages say "Kali" in about 140 places (tab title,
"Kali Red Team Studio", "Kali Command Lab", "Live Kali" ...). The OS rule is that the base
system's name is not shown. Lists: `D:\SpectranoxOS-Images\astrarex-stage\kali-ui-mentions.txt`
and `kali-server-mentions.txt`. Also: it shows sample data (user "Manoj Kumar"), opens a
practice site on 127.0.0.1:7475 while it runs, and its page may wake the AI engine. A person
with admin rights can start the program without the launcher; the lock is at the launcher.

## 3. Browser

The browser in the images was built on 21 December; the source changed after that. Built
again for Linux from the current source (SHA-256 095efb31…, 10.8 MB), put where the image
scripts read it, and the main image script (`patch-iso-packages.sh`) now installs it (it did
not before). Seen running on the 1 GB machine (`t1-redevil.png`). Earlier file kept in
`D:\SpectranoxOS-Images\redevil-build\previous`.

## 4. 1 GB and no graphics card

| Measured on real starts | Before (run 36) | Now |
|---|---|---|
| 1 GB, normal menu entry | stops in the kernel ("No working init found", `t2-1gb-full-b-120s.png`) | reaches the licence screen, BIOS and UEFI (`menu-bios-1-after.png`) |
| 1 GB, desktop | only via the "Light" entry: 495 MB used, 467 MB free | any entry: 437 MB used, 526 MB free, no failed service |
| 8 GB | 1068 MB used | 989 MB used, 6954 MB free, normal mode, no failed service |
| Installed system, 1 GB | starts (523 used, 420 free) | unchanged |
| Start-up file rebuild on an installed system | 142 s on one fast processor (about 10 min on the 1 GB machine) | 8 s, file 9 MB larger |

What changed:
- Every live menu entry starts the light start-up file; one added entry, "Spectranox (all
  drivers at start)", starts the full one (`debrand_iso.py`).
- Light mode switches itself on at about 1 GB (limit 1280 MB in `hw-thresholds.env`),
  from any entry and on installed systems; `spectranox-full` on the kernel line switches it off.
- Installed systems compress their start-up file at a faster level.

Tried and taken out again: a step that would make installed systems build the light
start-up file. It did not shrink the file, and installed systems start with 1 GB anyway.

Not done: memory use of single desktop parts, and a thrash-protection setting, were looked
at but not changed (no measurement yet that shows a gain). Start times on the test rig
(about 30 s) are not comparable with the run 36 report (24 s): the rig reads a changes disk.

## Checks

- Six test suites on the final code (build wiring, test disk, AstraREx, low memory,
  wording, hardware): 489 passed, 5 skipped, 0 failed.
- The test-disk tool's own 20 checks on the final disk: all OK.
- Test machines made for this were deleted again, except `sx-dev37` (test disk, 14.8 GB on D:).
- Drive C: free space went from 36 GB to 21.7 GB during the tests: Windows enlarged its
  paging file while an 8 GB test machine ran. Docker's disk did not grow.
