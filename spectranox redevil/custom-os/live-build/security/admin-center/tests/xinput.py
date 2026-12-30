#!/usr/bin/env python3
"""Real mouse and keyboard input for a test, through the X server's own test extension (XTEST).

    DISPLAY=:79 python3 xinput.py [--design WxH] step [step ...]

    click X Y        move there and press the left button (screen pixels)
    dclick X Y       the same, at a position given in the licence screen's design pixels
                     (1671 x 941, as in spectranox-activation.py); needs --design SCREEN_WxH
    type TEXT        type the characters (US layout)
    key NAME         one key by its X name: Return, Tab, Escape, BackSpace, ISO_Left_Tab ...
    wait SECONDS

Used where xdotool is not installed. It only talks to the display named in DISPLAY.
"""
from __future__ import annotations

import ctypes
import ctypes.util
import sys
import time

DESIGN_W, DESIGN_H = 1671.0, 941.0


class X:
    def __init__(self):
        self.x11 = ctypes.CDLL(ctypes.util.find_library("X11") or "libX11.so.6")
        self.xtst = ctypes.CDLL(ctypes.util.find_library("Xtst") or "libXtst.so.6")
        self.x11.XOpenDisplay.restype = ctypes.c_void_p
        self.x11.XOpenDisplay.argtypes = [ctypes.c_char_p]
        self.x11.XStringToKeysym.restype = ctypes.c_ulong
        self.x11.XStringToKeysym.argtypes = [ctypes.c_char_p]
        self.x11.XKeysymToKeycode.restype = ctypes.c_ubyte
        self.x11.XKeysymToKeycode.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
        self.x11.XkbKeycodeToKeysym.restype = ctypes.c_ulong
        self.x11.XkbKeycodeToKeysym.argtypes = [ctypes.c_void_p, ctypes.c_ubyte, ctypes.c_uint, ctypes.c_uint]
        self.x11.XFlush.argtypes = [ctypes.c_void_p]
        self.x11.XSync.argtypes = [ctypes.c_void_p, ctypes.c_int]
        for fn in (self.xtst.XTestFakeKeyEvent, self.xtst.XTestFakeButtonEvent):
            fn.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_int, ctypes.c_ulong]
        self.xtst.XTestFakeMotionEvent.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                                                   ctypes.c_ulong]
        self.d = self.x11.XOpenDisplay(None)
        if not self.d:
            raise SystemExit("xinput: cannot open the display named in DISPLAY")
        self.shift = self.x11.XKeysymToKeycode(self.d, self.x11.XStringToKeysym(b"Shift_L"))

    def sync(self):
        self.x11.XSync(self.d, 0)

    def move(self, x, y):
        self.xtst.XTestFakeMotionEvent(self.d, -1, int(round(x)), int(round(y)), 0)
        self.sync()

    def click(self, x, y):
        self.move(x, y)
        time.sleep(0.12)                        # the control under the pointer sees it arrive first
        self.xtst.XTestFakeButtonEvent(self.d, 1, 1, 0)
        self.sync()
        time.sleep(0.06)
        self.xtst.XTestFakeButtonEvent(self.d, 1, 0, 0)
        self.sync()

    def press(self, keysym):
        code = self.x11.XKeysymToKeycode(self.d, keysym)
        if not code:
            raise SystemExit(f"xinput: no key gives the symbol {keysym:#x}")
        shifted = (self.x11.XkbKeycodeToKeysym(self.d, code, 0, 0) != keysym
                   and self.x11.XkbKeycodeToKeysym(self.d, code, 0, 1) == keysym)
        if shifted:
            self.xtst.XTestFakeKeyEvent(self.d, self.shift, 1, 0)
        self.xtst.XTestFakeKeyEvent(self.d, code, 1, 0)
        self.xtst.XTestFakeKeyEvent(self.d, code, 0, 0)
        if shifted:
            self.xtst.XTestFakeKeyEvent(self.d, self.shift, 0, 0)
        self.sync()

    def key(self, name):
        keysym = self.x11.XStringToKeysym(name.encode("ascii"))
        if not keysym:
            raise SystemExit(f"xinput: unknown key {name}")
        self.press(keysym)

    def type(self, text):
        for ch in text:
            if not 0x20 <= ord(ch) <= 0xff:
                raise SystemExit(f"xinput: cannot type {ch!r}")
            self.press(ord(ch))                 # for Latin-1 the key symbol is the character's number
            time.sleep(0.012)


def main(argv) -> int:
    scale = None
    if argv[:1] == ["--design"]:
        w, h = (int(v) for v in argv[1].lower().split("x"))
        scale = min(h / DESIGN_H, w / 900.0)    # the licence screen's own rule
        argv = argv[2:]
    x = X()
    i = 0
    while i < len(argv):
        step = argv[i]
        if step in ("click", "dclick"):
            px, py = float(argv[i + 1]), float(argv[i + 2])
            if step == "dclick":
                if scale is None:
                    raise SystemExit("xinput: dclick needs --design WxH")
                px, py = px * scale, py * scale
            x.click(px, py)
            i += 3
        elif step == "type":
            x.type(argv[i + 1])
            i += 2
        elif step == "key":
            x.key(argv[i + 1])
            i += 2
        elif step == "wait":
            time.sleep(float(argv[i + 1]))
            i += 2
        else:
            raise SystemExit(f"xinput: unknown step {step}")
        time.sleep(0.05)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
