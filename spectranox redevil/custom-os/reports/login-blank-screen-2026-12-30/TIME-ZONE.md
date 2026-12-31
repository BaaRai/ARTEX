# Time-zone choice in Settings (31 December 2026)

Built and tried on real starts of run 41. **Not in any image yet**: it reaches users with the next image.

## What was built

- **A new page "Date and time" in Spectranox Settings** (side list, above About).
  - Shows the time now and the time zone in use.
  - A search box ("Type a country or a city") and a list of every country and place the system knows (about 500
    rows, read from the system's own table, so it grows with system updates).
  - The best match comes first: typing "india" puts India at the top.
  - A button "Use this time zone". The clock on the desktop follows within a second; no restart, no password.
  - Nothing is asked from the internet. The place is picked by hand, so the computer's location is not sent anywhere.
- **A permission rule** so the person sitting at the computer may change the time zone without a password. It covers
  only the time zone. Setting the time itself, and everything else, still asks for the password. It does not apply
  to remote sessions.
- **A small helper** that keeps an older name file (`/etc/timezone`) the same as the clock, on every change and once
  at every start. Some programs read that file and a few stop when the two disagree.
- **The desktop clock** now picks up a change at once (before, it would have needed a new login).

## Checked on real starts

| Check | Result |
|---|---|
| Live start of run 41, 1 GB: open the page from the desktop, pick India | Clock file, name file and date all India time; desktop clock changed at once (picture) |
| Same, pick Japan, then India again | Both followed; helper ran once per change, no loop |
| Small screen 1024x768 | Page and the whole side list fit (picture) |
| Installed system (run 41 machine image), **without** the rule | Refused; clock unchanged; window says "The time zone could not be changed. The clock is as it was." (picture) |
| Installed system, **with** the rule | Changed to Japan and back to India from the window (picture) |
| Installed system, restart after choosing Japan | Still Japan after the restart; no failed service |
| A background (not at-the-screen) session, with the rule | Still refused, as intended |

Pictures looked at: `timezone-live-india.png`, `timezone-desktop-clock-follows.png`, `timezone-small-screen-1024.png`,
`timezone-installed-refused-without-rule.png`, `timezone-installed-india.png`.

## Faults the real try found, all fixed

1. Typing "india" listed "British Indian Ocean Territory" first, and the first pick set the wrong zone. Best match
   now comes first.
2. Japan's zone was shown as "Australia: Tokyo" (the system's table lists a second country for it). A zone is now
   named after its own country; another country with the same clock reads "Angola: Lagos time".
3. The older name file did not follow the change. The helper above fixes that (a first version that watched the
   clock file itself did not notice the change; it now watches the folder).
4. The image check now names the new files, so a finished image is refused if one is missing.

## Found in the run 41 machine image (my mistake from this morning)

When I set India time in the machine image this morning, the name file `/etc/timezone` was written readable by
root only. The clock is right and the programs I tried still read the zone correctly, but a program that insists on
that file cannot read it. **The run 41 machine image file itself is not corrected.** The new helper repairs the
file's rights at the next start of any system that has it, so the next image and machine image will be right.

## Things to know

- On a system started without installing, the choice lasts until the computer is switched off (the page says so).
  The live system still starts in world time (UTC) until someone picks a zone.
- On the live system the user could already change system settings without a password (a rule that comes with the
  base system for the live user only). It is not on installed systems, which is where the new rule matters.

## Tests

- New: `llm/test_settings_time_zone.py`, 23 tests, all pass.
- Full run, each file on its own: the only failures left are the 12 from the other session's unfinished
  teaching and web-scan work (same files as this morning). The 4 that my change caused are fixed.

## Not checked

- The page inside a baked image (files were copied into running systems; the exact files the build writes were used).
- An installation done with the new build, VMware, Hyper-V, a real laptop.
