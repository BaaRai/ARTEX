"""Proof for test_protocol_screens: every designed part of every screen, put back to plain lines
on a copy of the command, makes the layout check fail at 80 columns. Runs in the builder only;
the copy is in a temporary folder, the pretend machine of the tests is used, nothing is locked."""
import ast, io, sys, unittest, tempfile, shutil, json
from pathlib import Path
sys.path.insert(0, "/workspace/llm")
SRC = Path("/workspace/llm/spectranox-protocol.py").read_text(encoding="utf-8")
HELPERS = ("_panel", "_heading", "_items", "_pairs", "_steps", "_note", "_refuse", "_cancelled", "_code_box")
PLAIN = '''

def _plain_panel(kind, title, body=(), tag=""):
    _put(title, lead="")
    for para in body:
        _put(para, lead="")
def _plain_heading(text):
    _out()
    _out(text)
def _plain_items(rows, symbol="x", colour=RED):
    for row in rows:
        _put((row[0] + ": " if row[0] else "") + row[1], lead="")
def _plain_pairs(rows):
    for row in rows:
        _put(f"{row[0]} {row[1]}", lead="")
def _plain_steps(texts, indent=""):
    for n, text in enumerate(texts, 1):
        _put(f"{n}. {text}", lead="")
def _plain_note(colour, text, symbol="", indent="  "):
    _put(text, lead="")
def _plain_refuse(headline, *more):
    for text in (headline,) + more:
        _put(text, lead="")
def _plain_cancelled(text):
    _put(text, lead="")
def _plain_code_box(code, title="RECOVERY CODE"):
    _out(title + ": " + code)
'''
lines = SRC.split("\n")
mutants = []          # (label, source)

def with_plain(src):
    mark = '\nRECOVERY_BOOT_WORD = "spectranox-noactivate"\n'
    assert src.count(mark) == 1
    return src.replace(mark, mark + PLAIN, 1)

tree = ast.parse(SRC)
sites = []
for fn in ast.walk(tree):
    if isinstance(fn, (ast.FunctionDef,)) and fn.name not in HELPERS:
        for node in ast.walk(fn):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in HELPERS:
                sites.append((node.lineno, node.func.col_offset, node.func.id, fn.name))
sites = sorted(set(sites))
for lineno, col, name, where in sites:
    row = lines[lineno - 1]
    assert row.encode("utf-8")[col:col + len(name)].decode() == name, (lineno, row)
    b = row.encode("utf-8")
    new = (b[:col] + ("_plain" + name).encode() + b[col + len(name):]).decode("utf-8")
    src = "\n".join(lines[:lineno - 1] + [new] + lines[lineno:])
    mutants.append((f"line {lineno} in {where}: {name}(...) -> plain lines   [{row.strip()[:70]}]", with_plain(src)))

def nth(old, new, n=0, label=None):
    at = -1
    for _ in range(n + 1):
        at = SRC.index(old, at + 1)
    mutants.append((label or f"text: {old[:60]!r} #{n + 1} -> {new[:40]!r}", SRC[:at] + new + SRC[at + len(old):]))

arrow = 'lead="    → ", shown="    " + _c(CYN, "→") + " ")'
nth(arrow, 'lead="")', 0); nth(arrow, 'lead="")', 1)
bullet = 'lead="  • ", colour=DIM)'
nth(bullet, 'lead="")', 0); nth(bullet, 'lead="")', 1)
nth('_out("  " + _c(RED, _sym("✗") + " failed: ") + line)', '_out("failed: " + line)')
nth('_out("  " + _c(DIM, "○ skipped: " + line))', '_out("skipped: " + line)')
nth('_put(line, lead="  " + _sym("✗") + " failed: ", shown="  " + _c(RED, _sym("✗") + " failed: "))', '_put("failed: " + line, lead="")')
nth('_put(line, lead="  ○ skipped: ", shown="  " + _c(DIM, "○ skipped: "), colour=DIM)', '_put("skipped: " + line, lead="")')
nth('lists them)", lead="  ", colour=DIM)', 'lists them)", lead="")')
nth('_out("    " + _c(CYN, "sudo protocol <command> [options]"))', '_out("sudo protocol <command> [options]")')
nth('_out("  " + _c(colour, _sym(symbol) + " " + title))', '_out(title)')
nth('''_put(text, lead="    " + line.ljust(names) + "  ",
                             shown="    " + _c(BOLD, line.ljust(names)) + "  ")''', '_put(line + "  " + text, lead="")')
nth('_put(text, lead="    " + name.ljust(names) + "  ", shown="    " + _c(BOLD, name.ljust(names)) + "  ")', '_put(name + "  " + text, lead="")')
nth('_out("    " + _c(DIM, "Run it with sudo to see each step."))', '_out("Run it with sudo to see each step.")')
nth('shown = question.replace(word, _c(RED, word), 1) if word else question', 'shown = question')
# the two the checker tried
nth('_panel("danger", "Doomsday armed", ["This machine is cut off from all networks and devices."])',
    '_out(_c(RED, "Doomsday armed. This machine is cut off from all networks and devices."))',
    label="checker 1: the red panel of 'Doomsday armed' -> the old red line")
a = SRC.index('    _heading("What is switched off")'); b = SRC.index('    _heading("What stays")')
mutants.append(("checker 2: the 'What is switched off' list of the lockdown screen removed", SRC[:a] + SRC[b:]))
# every screen at once: every part plain
import re
whole = SRC
for name in HELPERS:
    whole = whole.replace("def " + name + "(", "def DESIGNED" + name + "(", 1)
    whole = re.sub(r"(?<![\w.])" + name + r"\(", "_plain" + name + "(", whole)
whole = with_plain(whole)
mutants.append(("EVERY part of EVERY screen plain", whole))

import test_protocol_screens as T
only = sys.argv[1:] and sys.argv[1]
results = []
for label, src in mutants:
    if only and only not in label:
        continue
    try:
        compile(src, "mutant", "exec")
    except SyntaxError as exc:
        results.append((label, "DOES NOT COMPILE: %s" % exc, [])); continue
    folder = Path(tempfile.mkdtemp(prefix="undo-", dir="/tmp/dd-termfix"))
    (folder / "spectranox-protocol.py").write_text(src, encoding="utf-8")
    T.LLM_DIR = folder
    suite = unittest.TestSuite([T.TestScreens("test_every_screen_keeps_its_layout")])
    res = unittest.TextTestRunner(stream=io.StringIO(), verbosity=0).run(suite)
    failed = sorted({str(t).split("screen='")[1].split("'")[0] if "screen='" in str(t) else "(the whole test)"
                     for t, _tb in res.failures})
    errors = [tb.strip().splitlines()[-1][:160] for _t, tb in res.errors]
    if "(the whole test)" in failed:
        print("   WHOLE TEST: " + " / ".join(tb.strip().splitlines()[-1][:300] for t, tb in res.failures if "screen=" not in str(t)))
    if errors:
        failed = []
    results.append((label, "caught" if failed else "NOT CAUGHT", failed, errors))
    everything = failed if label.startswith("EVERY") else None
    shutil.rmtree(folder)
    print(("caught     " if failed else "NOT CAUGHT ") + label + "  -> " + (", ".join(failed) if len(failed) < 44 else "")
          + (f" ({len(failed)} screens)" if failed else "") + (("  ERRORS " + "; ".join(sorted(set(errors)))) if errors else ""), flush=True)
missed = [r for r in results if r[1] != "caught"]
if not only:
    print("screens that fail when every part is plain: %d of %d" % (len(everything), len(T.LAYOUT)),
          sorted(set(T.LAYOUT) - set(everything)))
    reached = sorted({s for r in results[:-1] for s in r[2]})
    print("screens that fail for at least one single part: %d of %d" % (len(reached), len(T.LAYOUT)),
          sorted(set(T.LAYOUT) - set(reached)))
print(f"\n{len(results)} undone, {len(results) - len(missed)} caught, {len(missed)} not caught")
