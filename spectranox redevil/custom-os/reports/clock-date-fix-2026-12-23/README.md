# Clock widget: the whole date fits now (23 December 2026)

## What was wrong

On the desktop, the date under the clock was cut off on the right when the weekday and the month
have long names. On 23 December 2026 it showed "Wednesday, 23 Decembe". The clock widget's
invisible area was too narrow: it ends 306 design pixels after the start of the date, but
"Wednesday, 23 December" needs 314 and "Wednesday, 30 September" needs 322. The fault was
already in the image before the name-removal work (run 8 shows it too).

## What changed

One file: `live-build/home-ui/spectranox-shell.py`, the clock widget (`ClockWidget`).

- When the home screen starts, the widget measures every weekday, day number and month name
  of the user's language, at the size it draws them, and makes its area wide enough for the
  longest date plus 8 design pixels of room.
- The time, the date, the short line and the CPU and RAM rows stay exactly where they were, at
  the same size. The owner asked for exactly this ("that's the position I want them to be").
- The area is see-through and lets clicks through to the desktop, so making it wider changes
  nothing else on the screen.

Backup of the file before the change: `backup/spectranox-shell.py.before-2026-12-23`.

The change is **not in an image yet** (not baked: that waits for the owner's yes).

## Pictures (`pictures/`)

Taken in the test harness from the run 15 image itself
(`D:\SpectranoxOS-Images\run15\spectranox-1.0-amd64.iso`, read only, changes kept in memory).
"before" is the image's own home screen, "after" is the fixed one, installed with
`apply-home-ui.sh`, the same step the bake uses.

| Picture | What it shows |
|---|---|
| `before-` / `after-SIZE-today-real-start.png` | the home screen as the session starts it, with the real date (Wednesday, 23 December) |
| `before-` / `after-SIZE-30-september.png` | Wednesday, 30 September 2026, the longest English date (fixed clock) |
| `before-` / `after-SIZE-today-fixed.png` | Wednesday, 23 December with a fixed clock, for exact comparison |
| `before-` / `after-SIZE-demo.png` | the reference picture's values (`SPECTRANOX_SHELL_DEMO=1`) |
| `after-SIZE-greek-20-february.png`, `after-SIZE-polish-30-october.png` | the two longest dates of 30 languages measured |
| `after-2560x1600-scale2-30-september.png`, `after-3840x2160-scale1-30-september.png` | a 2x (HiDPI) screen and a 4K screen |
| `compare-SIZE-30-september.png`, `compare-SIZE-today-fixed.png` | close-ups: before on top (old edge in yellow), after below (new edge in blue) |
| `compare-1280x800-greek-and-polish.png` | close-up of the Greek and Polish dates |
| `compare-1672x941-reference-vs-fix.png` | the owner's picture, the fixed widget, and the fixed widget with the longest date |

SIZE is 1280x800, 1920x1080 and 1672x941 (the owner's reference size).

## What was checked, and how

Looked at (pictures) and measured (pixel counts):

- **The reference look is unchanged.** With the reference values, the before and after pictures
  are identical to the last pixel at 1280x800, 1920x1080 and 1672x941.
- **Nothing moved.** With the long dates, the only pixels that change are the end of the date,
  to the right of the old edge. The start of the date and its height are the same.
- **The whole date fits.** After the last letter there are 6 to 20 pixels of room, at every size,
  in English, Greek and Polish, on the 2x screen and on 4K.
- **Against the owner's reference picture** (`C:\SpectranoxOS-Build\artifacts\home-ui\ref.png`): the
  date starts and ends at the same columns (86 to 347); all rows sit 1 to 2 pixels lower than in
  the picture, as they did before this change. The picture approved when the home screen was
  built (`reports/home-screen-reference-values-1672x941.png`) matches the fixed widget exactly.
  Left as it is, because the owner wants the date and time where they are.
- **Widths in 30 languages** (design pixels; the old area held 306): English 322, German 320,
  Spanish 301, Russian 333, Polish 356, Greek 359; the others are shorter.
- The final file compiles with the image's Python 3.14 and gives the same pixels as the tested one.

Not checked: a real boot of a baked image (nothing is baked); a screen size change while the
desktop runs (the same code runs as at start).

Not part of this fix, and not changed by it: the widget is see-through only while the window
manager's compositing is on. The OS ships with it on and nothing turns it off. If someone turns it
off by hand, the top bar, the clock and the dock draw on black, as before; the clock's black area
is now a little wider.

## How to put it into an image

`.\manage.ps1 patch-home-ui` bakes the home screen into `/build/output/spectranox-1.0-amd64.iso`,
which is `C:\SpectranoxOS-Build\output\spectranox-1.0-amd64.iso`. On 23 December 2026 that file was
an **older image** (22 December, 13,152,485,376 bytes), not run 15. The package patch
(`patch-iso-packages.sh`) does not reinstall the home screen. So the bake has to run on the newest
image, with `BASE_ISO` and `OUT_ISO` pointing at it, and the builder container must be able to see
that file. Check free space on C: first: the builder's work area is inside Docker's disk on C:.

## Test tools (`test-tools/`, test only, never shipped)

- `run_shell.py`: starts the shell with a fixed clock; with `fixed`, CPU, RAM, battery and volume
  take the reference values, so two runs can be compared pixel by pixel.
- `shots.sh before|after SIZE` and `hidpi.sh`: the pictures above, in a test container.
- `measure_dates.py`: date widths per language with the shell's own text code.
- `compare.py`: the pixel checks above.

The run 15 image has no `squashfuse`; the test container used a copy of the one in
`spectranox-kali-builder`.
