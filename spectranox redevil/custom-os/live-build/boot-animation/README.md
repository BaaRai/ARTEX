> **Update, 24 December 2026.** The loading animation has been rebuilt from a few sharp pieces
> (folder `theme` next to this file: 55 pictures, 2.9 MB, instead of 360 pictures and 38 MB). The pieces
> were cut from the existing 4K logo picture and the old face frames by
> `live-build/scripts/build-boot-animation.py`. This page still applies if you want to send new
> vector artwork: it would replace those pieces.

# Loading animation: vector artwork goes here

Put your vector files into the `source` folder next to this file (or attach them in the chat).

## Why vector pieces

The boot screen can only show PNG pictures. Today's animation is 360 full-screen pictures: 37 MB,
stored small (1280 x 720, 256 colours) and stretched while they play. That is why it is big,
blurry and hangs.

With vector pieces, the build makes a few small sharp pictures from your SVG, at the right size
for the screen, and the boot screen moves and fades them itself.

## What to send

**Best: one SVG file of the finished screen**, 16:9 (1920 x 1080 is fine), where every part that
appears or moves on its own is its own named layer or group. Use these names where they fit
(`template.svg` in this folder has them ready):

| Name            | What it is                                        |
|-----------------|---------------------------------------------------|
| `background`    | anything that is always there (may be left out: the screen is black) |
| `circuit-left`  | the circuit lines on the left                     |
| `circuit-right` | the circuit lines on the right                    |
| `ring`          | the ring around the logo                          |
| `shield`        | the shield logo                                   |
| `name`          | the word SPECTRANOX                               |
| `tagline`       | SECURITY OS                                       |
| `loading-track` | the faint line the loading line runs on           |
| `loading-fill`  | the loading line at 100 %                         |

Add more layers with your own names for anything else that moves. Separate SVG files, one per
part, also work, if all have the same page size and each part sits at its final place.

## Four rules for the files

1. **Turn text into shapes** ("convert to outlines" or "object to path"). The boot screen does
   not have your fonts.
2. **No photos or pasted pictures inside the SVG.** Only shapes, lines and colour gradients.
   Glow and blur effects are fine: they are baked into the pictures when the OS is built.
3. **Black or see-through background.** The boot screen is black.
4. **Lines that should draw themselves stay lines** (a stroke with a thickness), not filled
   outlines.

## Tell me how it should move

A few lines of text are enough, or a rough video or GIF. For each part: when it appears, and
whether it fades, slides, grows, spins or draws itself.

The animation needs two parts:

- **an opening** of fixed length (about 2 to 4 seconds);
- **a part that can last as long as the start-up takes**, such as the loading line or something
  that repeats. Start-up takes a different time on every computer.

## What the boot screen can and cannot do

- **Can:** show and hide, fade, move, grow and shrink, rotate, reveal bit by bit (a line that
  draws itself), a loading line that follows the real start-up, simple falling digits.
- **Cannot:** play a video, change a glow or blur while it plays, 3D, turn one shape smoothly
  into another (only with a handful of in-between pictures, which adds size).

An animated SVG, a Lottie file or an After Effects export cannot be played by the boot screen
directly. Send it anyway: it shows exactly how the pieces should move.

## If the face should stay

A drawn (vector) face works like every other piece. A photo-like face can only be one still
picture: send the best original you have (PNG, 3840 x 2160 if possible, at least 1920 x 1080).
The original files of today's face are gone; only the small blurry copies are left.

`today-last-frame.png` in this folder is the last picture of today's animation, to show where
the parts sit now.
