# No Kali name where users look: pictures from the final image (23 December 2026)

What the owner asked for: Spectranox OS should look like a system of its own, with no
"Kali" anywhere a user looks.

The final image is run 15 (see the end of this file). The pictures below were taken in a
virtual machine from run 14. Run 15 changes one thing from run 14: the installed
system's boot menu theme (folder `installed`). Everything else is the same.

## Before (run 8, the image before this work)

- `before/2-settings-menu-kali-tweaks-hidpi.png`: Settings had "Kali HiDPI Mode" and "Kali Tweaks".
- `before/3-other-menu-kali-modes.png`: Other had "BackTrack Mode", "Kali Halloween Mode" and
  "Kali Undercover Mode".
- `before/4-theme-list-kali.png`: the themes were called Kali-Dark, Kali-Light and so on.

## After

- `after-live/`: the menus, the theme lists, the startup list, the browser start page, a
  window title bar, the text editor and the system check. None of them shows "Kali". The
  "Links" folder still holds Exploit Database and VulnHub.
- `after-live/13-package-installed-by-hand.png`: a package installed by hand (with `dpkg -i`)
  and the names checked again straight after it.
- `boot-menus/`: the ISO's boot menus (UEFI and BIOS). Every entry says "Spectranox Security
  OS", and the boot console shows "GNU GRUB version 2.14-5" with no "+kali1".
- `installed/`: the installed system.
  1. Run 14's boot menu: the theme failed, so the plain menu showed instead.
  2. The error behind it: the boot loader could not follow the picture path "../../splash.png".
  3. The same menu with the fix applied by hand.
  4–7. The boot entry, the login screen and the checks inside the installed system.
  8–11. Run 15 (final), installed again: the themed boot menu, its Advanced options, the
  boot console, and the checks inside it.
- `licence/`: the licence screen, tested against a stand-in licence server on this PC (never
  the real database). The test key is hidden in picture 3. The edition names change from
  Free to Security to Ultimate Security Edition. The control service and `spectranox ctf` work.
- `start-modes/`: forensic mode touches no disk. Encrypted persistence asks for its passphrase
  and keeps files across a restart. The BIOS start reaches the licence screen.

## Still named Kali, as agreed

The kernel's version line (for example in `uname` and in system logs), package names, the
package source address, file names under `/etc`, and licence notices.

## Run 15 (final)

See `run15.txt` in this folder: where the image is, its checksum, and what was checked.
