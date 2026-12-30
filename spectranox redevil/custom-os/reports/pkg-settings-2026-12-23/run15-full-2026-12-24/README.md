# The update test on the real image (run 15), run to the end: 2026-12-24

`live-build/scripts/test-package-settings-update.sh` on `/lb-work/run15-ref/new.iso` (the run 15 image, as it
was before the update rules existed: `SETTLED=0`), in the builder, from a frozen copy of the scripts
(`scripts-used.sha256.txt`). The image's own packages, apt and dpkg; every update with its input closed.

Result: **194 checks OK, 0 FAULT** (`results.txt`), all rounds 0a to 6:

- 0a / 0b: the image as it is stops at dpkg's question, and names the files and the failing updates;
- 1: `package_settings.py` as the package patch runs it; the artwork packages on hold, xrdp's key out of the image,
  the first start's key (with the note of the computer's machine-id) and certificate, the update;
- 2: a second update; 3: the owner's own edit and deletion; 4: apt purge and reinstall; 5: dpkg purge and reinstall;
- 6: an installed system's first start: the installer's unhold step, the hold unit's own command, a hold the owner
  lifts stays lifted.

Not covered here: a real boot (systemd running the units), and `SETTLED=1` on an image that already carries the
changes (there is none: the owner decided on 2026-12-24 that no ISO is built until version one is done).
