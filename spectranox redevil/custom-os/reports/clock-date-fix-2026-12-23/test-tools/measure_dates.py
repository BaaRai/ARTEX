#!/usr/bin/env python3
"""Measures the clock widget's date line with the shell's own text code (test only).

Run inside the test session (DISPLAY set). Prints, per language, the widest weekday, month and
date in design pixels (font size 25.2, as the widget draws it), and the window width they need.
"""
import datetime
import importlib.util
import locale
import sys

import cairo

SHELL = sys.argv[1] if len(sys.argv) > 1 else "/usr/local/share/spectranox-shell/shell.py"
spec = importlib.util.spec_from_file_location("shell", SHELL)
shell = importlib.util.module_from_spec(spec)
spec.loader.exec_module(shell)
from gi.repository import Pango  # noqa: E402

cr = cairo.Context(cairo.ImageSurface(cairo.FORMAT_ARGB32, 1, 1))


def width(text):
    layout = shell.make_layout(cr, text, shell.UI_FONT, 25.2)
    return layout.get_size()[0] / Pango.SCALE


def fmt(d):
    return "%s, %d %s" % (d.strftime("%A"), d.day, d.strftime("%B"))


LOCALES = ["C.UTF-8", "en_US.UTF-8", "en_GB.UTF-8", "de_DE.UTF-8", "fr_FR.UTF-8", "es_ES.UTF-8",
           "pt_PT.UTF-8", "pt_BR.UTF-8", "it_IT.UTF-8", "nl_NL.UTF-8", "pl_PL.UTF-8", "cs_CZ.UTF-8",
           "ru_RU.UTF-8", "uk_UA.UTF-8", "el_GR.UTF-8", "tr_TR.UTF-8", "fi_FI.UTF-8", "hu_HU.UTF-8",
           "sv_SE.UTF-8", "ro_RO.UTF-8", "vi_VN", "id_ID.UTF-8", "hi_IN", "ta_IN", "ar_SA.UTF-8",
           "he_IL.UTF-8", "ja_JP.UTF-8", "zh_CN.UTF-8", "ko_KR.UTF-8", "th_TH.UTF-8"]

print("reference 'Monday, 21 December': %.1f" % width("Monday, 21 December"))
print("today 'Wednesday, 23 December': %.1f" % width("Wednesday, 23 December"))
for loc in LOCALES:
    try:
        locale.setlocale(locale.LC_ALL, loc)
    except locale.Error as exc:
        print("%-12s not available (%s)" % (loc, exc))
        continue
    days = [datetime.date(2026, 6, 1 + i) for i in range(7)]          # Monday 1 June .. Sunday 7 June
    wd = max((d.strftime("%A") for d in days), key=width)
    mo = max((datetime.date(2026, m, 1).strftime("%B") for m in range(1, 13)), key=width)
    dn = max((str(n) for n in range(1, 32)), key=width)
    composed = "%s, %s %s" % (wd, dn, mo)
    # every real date from 2026 to 2035
    best, best_w = None, 0.0
    d = datetime.date(2026, 1, 1)
    while d.year < 2036:
        w = width(fmt(d))
        if w > best_w:
            best, best_w = d, w
        d += datetime.timedelta(days=1)
    need = 84 - 60 + width(composed)
    print("%-12s widest parts %-40r %6.1f | widest real date %s %-40r %6.1f | window needs %6.1f (now 330)"
          % (loc, composed, width(composed), best.isoformat(), fmt(best), best_w, need))
