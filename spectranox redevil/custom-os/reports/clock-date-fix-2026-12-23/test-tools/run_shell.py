#!/usr/bin/env python3
"""Starts the Spectranox shell with a fixed clock (test only, never shipped).

usage: run_shell.py SHELL.py 'YYYY-MM-DD HH:MM' [fixed]
  fixed: CPU, RAM, battery and volume take the reference picture's values (as with
  SPECTRANOX_SHELL_DEMO=1), so two runs can be compared pixel by pixel; the time and the
  date still come from the fixed clock and the shell's own code.
"""
import importlib.util
import sys
import time

path, when = sys.argv[1], sys.argv[2]
fixed = len(sys.argv) > 3 and sys.argv[3] == "fixed"
start = time.mktime(time.strptime(when, "%Y-%m-%d %H:%M"))
_real_localtime = time.localtime
time.localtime = lambda secs=None: _real_localtime(start if secs is None else secs)

spec = importlib.util.spec_from_file_location("shell", path)
mod = importlib.util.module_from_spec(spec)
sys.argv = [path]
spec.loader.exec_module(mod)
if fixed:
    _init = mod.SystemState.__init__

    def init(self, on_change):
        mod.DEMO = True
        try:
            _init(self, on_change)
        finally:
            mod.DEMO = False

    mod.SystemState.__init__ = init
mod.main()
