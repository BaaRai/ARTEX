#!/usr/bin/env python3
"""Pictures of the screens of `protocol`, for the report.

Run in the builder (the screens come from the pretend machine of llm/test_protocol_screens.py;
nothing is locked down anywhere):

    python3 render-terminal-pictures.py OUT_FOLDER FONT_REGULAR.ttf FONT_BOLD.ttf

The font is JetBrains Mono, the font of the OS terminal. A character the font does not have is
drawn by the picture library as an empty box, so a missing symbol shows in the picture.
"""
import re
import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

sys.path.insert(0, "/workspace/llm")
import test_protocol_screens as T  # noqa: E402

OUT, REGULAR, BOLD = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
SIZE = 20
BG, FG, DIMMED, BAR = (0, 2, 14), (214, 221, 232), (158, 179, 199), (2, 7, 22)
SGR = re.compile(r"\x1b\[([0-9;]*)m")
BASIC = {"31": (255, 85, 102), "32": (77, 235, 158), "33": (255, 200, 87), "34": (29, 143, 255)}


def cells(line):
    """[(character, colour, bold)] of one line with colour codes."""
    out, colour, bold, pos = [], FG, False, 0
    for m in SGR.finditer(line):
        out += [(ch, colour, bold) for ch in line[pos:m.start()]]
        pos = m.end()
        parts = m.group(1).split(";") if m.group(1) else ["0"]
        i = 0
        while i < len(parts):
            p = parts[i]
            if p == "0":
                colour, bold = FG, False
            elif p == "1":
                bold = True
            elif p == "2":
                colour = DIMMED
            elif p == "38" and parts[i + 1:i + 2] == ["2"]:
                colour = tuple(int(x) for x in parts[i + 2:i + 5])
                i += 4
            elif p in BASIC:
                colour = BASIC[p]
            i += 1
    out += [(ch, colour, bold) for ch in line[pos:]]
    return out


def picture(name, title, text, columns=80):
    regular, bold = ImageFont.truetype(REGULAR, SIZE), ImageFont.truetype(BOLD, SIZE)
    cw = int(round(regular.getlength("M")))
    lh = int(SIZE * 1.42)
    lines = [f"\x1b[38;2;158;179;199mroot@spectranox:~# \x1b[0m{title}"] + text.rstrip("\n").split("\n")
    pad, bar = 26, 38
    width = pad * 2 + cw * columns
    height = bar + pad * 2 + lh * len(lines)
    img = Image.new("RGB", (width, height), BG)
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, width, bar], fill=BAR)
    for i, c in enumerate(((255, 95, 86), (255, 189, 46), (39, 201, 63))):
        d.ellipse([16 + i * 22, 13, 28 + i * 22, 25], fill=c)
    d.text((width // 2, bar // 2), "Spectranox Root Terminal", font=ImageFont.truetype(REGULAR, 15), fill=DIMMED,
           anchor="mm")
    for row, line in enumerate(lines):
        y = bar + pad + row * lh
        for col, (ch, colour, is_bold) in enumerate(cells(line)):
            if ch != " ":
                d.text((pad + col * cw, y), ch, font=bold if is_bold else regular, fill=colour)
    OUT.mkdir(parents=True, exist_ok=True)
    img.save(OUT / f"terminal-{name}.png")
    print(f"terminal-{name}.png  {width}x{height}  {len(lines)} lines")


def shots(mode="colour", columns=80):
    t = T.Screens()
    t.echo = True
    try:
        return t.capture(mode, columns)
    finally:
        t.doCleanups()


s = shots()
text = lambda *names: "\n".join(s[n][1] for n in names)   # noqa: E731
picture("01-help", "protocol --help", text("help"))
picture("02-status", "protocol status   (the three states, one after the other)",
        text("status_normal", "status_lockdown", "status_doomsday"))
picture("03-lockdown", "protocol lockdown", text("lockdown_ask_and_done"))
picture("04-lockdown-stop", "protocol lockdown stop", text("lockdown_stop_done"))
whole = s["doomsday_ask_code_and_armed"][1]
cut = whole.index("\x1b", whole.index("confirm you have it:"))
cut = whole.index("\n\n", whole.index("confirm you have it:")) + 1
picture("05-doomsday-warning-and-code", "protocol doomsday", whole[:cut])
picture("06-doomsday-armed", "protocol doomsday   (after the code was typed back)", whole[cut:].lstrip("\n"))
picture("07-doomsday-stop", "protocol doomsday stop", text("doomsday_stop_asks_and_done"))
picture("08-doomsday-live-system", "protocol doomsday   (a live system without persistence)", text("doomsday_live_system"))
picture("09-refusals", "(what the command says when it does not go on)",
        text("refused_not_root", "refused_container", "refused_other_system", "refused_already_armed",
             "refused_lockdown_stop_while_armed", "doomsday_stop_wrong_code", "stopped_by_an_error"))
picture("10-not-every-step", "protocol lockdown -y   (the firewall could not be set)", text("lockdown_incomplete"))
picture("11-dry-run", "protocol doomsday --dry-run   (without root rights)", text("doomsday_dry_run_user"))
picture("12-status-other", "protocol status   (the other states)",
        text("status_carried_over", "status_doomsday_arming", "status_doomsday_recovery_not_finished",
             "status_doomsday_without_details", "status_doomsday_live_system"))
picture("13-one-way", "protocol doomsday   (recovery switched off: one-way)", text("doomsday_one_way"))
n = shots("colour", 48)
picture("14-narrow-terminal", "protocol lockdown", n["lockdown_ask_and_done"][1], columns=48)
a = shots("console")
picture("15-text-console-ascii", "protocol doomsday   (text console: ASCII characters)",
        a["doomsday_ask_code_and_armed"][1][:a["doomsday_ask_code_and_armed"][1].index("confirm you have it:") + 60].rsplit("\n", 1)[0])
picture("16-text-console-ascii-lockdown", "protocol lockdown   (text console: ASCII characters)",
        a["lockdown_ask_and_done"][1])
picture("17-text-console-ascii-status", "protocol status   (text console: ASCII characters)",
        "\n".join(a[n][1] for n in ("status_normal", "status_lockdown", "status_doomsday")))
picture("18-seldom", "(what seldom happens)",
        text("lockdown_stop_services_not_recorded", "lockdown_stop_not_lifted", "doomsday_stop_services_not_recorded",
             "doomsday_stop_not_complete", "refused_doomsday_unknown_action"))
picture("19-live-system-one-way", "protocol doomsday   (a live system, recovery switched off)",
        text("doomsday_live_system_one_way"))
armed = a["doomsday_ask_code_and_armed"][1]
picture("20-text-console-ascii-armed", "protocol doomsday   (text console: after arming; a refusal)",
        armed[armed.rindex("\n", 0, armed.rindex("\n", 0, armed.index("Doomsday armed"))) + 1:]
        + "\n" + a["refused_container"][1])
p = shots("plain")
(OUT / "screens-plain.txt").write_text(
    "".join(f"\n######## {name}  (exit code {rc})\n{body}" for name, (rc, body) in p.items()), encoding="utf-8")
