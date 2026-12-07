"""Reconta também as LINHAS DE EXCEÇÃO documentadas (`pkg.go` (~N ...)) no
ARCHITECTURE.md — o TestGodFileRegisterMatchesReality exige delta <= tolerância."""
import os
import re
import sys

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

APPLY = "--apply" in sys.argv
DOC = "docs/ARCHITECTURE.md"
EXC = re.compile(r"`([A-Za-z0-9_./]+\.go)` \(~(\d+)")

doc = open(DOC, encoding="utf-8").read()


def count(rel):
    for cand in (rel, os.path.join("server", rel.replace("/", os.sep)), os.path.join(".", rel.replace("/", os.sep))):
        if os.path.exists(cand):
            return open(cand, encoding="utf-8", errors="replace").read().count("\n")
    return None


changed = 0
for m in EXC.finditer(doc):
    rel, want = m.group(1), int(m.group(2))
    got = count(rel)
    if got is None:
        print(f"  {rel}: arquivo não encontrado")
        continue
    if got != want:
        print(f"  {rel}: exceção ~{want} -> ~{got}")
        changed += 1

if APPLY and changed:
    def repl(m):
        rel, want = m.group(1), m.group(2)
        got = count(rel)
        return f"`{rel}` (~{got}" if got is not None else m.group(0)

    open(DOC, "w", encoding="utf-8", newline="").write(EXC.sub(repl, doc))
    print("exceções regravadas")