"""Reconta as linhas (semântica wc -l) dos arquivos do registro de god-files em
docs/ARCHITECTURE.md e regrava as linhas que divergem. Mantém o "~" quando o
registro documenta tolerância."""
import os
import re
import sys

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

APPLY = "--apply" in sys.argv
DOC = "docs/ARCHITECTURE.md"
ROW = re.compile(r"(?m)^\| `([^`|]+\.go)` \| (~?)(\d+) \|(.*)$")

doc = open(DOC, encoding="utf-8").read()
rows = list(ROW.finditer(doc))
print(f"linhas no registro: {len(rows)}")
changes = []
for m in rows:
    rel, tilde, want, tail = m.group(1), m.group(2), int(m.group(3)), m.group(4)
    p = rel if os.path.exists(rel) else os.path.join("..", rel.replace("/", os.sep))
    if not os.path.exists(p):
        # o teste lê ../<rel> a partir de server/
        p2 = os.path.join("server", "..", rel.replace("/", os.sep))
        p = p2 if os.path.exists(p2) else None
    if p is None or not os.path.exists(p):
        changes.append((rel, want, None, "arquivo não encontrado"))
        continue
    body = open(p, encoding="utf-8", errors="replace").read()
    got = body.count("\n")
    if got != want:
        changes.append((rel, want, got, tail.strip()[:50]))

for rel, want, got, note in changes:
    print(f"  {rel:<34} registro={want} -> {got if got is not None else note}")

if APPLY and any(c[2] is not None for c in changes):
    def repl(m):
        rel, tilde, want, tail = m.group(1), m.group(2), m.group(3), m.group(4)
        for r, w, g, _ in changes:
            if r == rel and g is not None:
                return f"| `{rel}` | {tilde}{g} |{tail}"
        return m.group(0)

    new = ROW.sub(repl, doc)
    open(DOC, "w", encoding="utf-8", newline="").write(new)
    print("registro regravado")