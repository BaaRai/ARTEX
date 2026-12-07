"""Recounta as linhas de produção por pacote e regrava o register de
docs/ARCHITECTURE.md (medição + budget), com política:
  budget = próximo múltiplo de 500 acima de 1,02 × medido.
Uso: python tmp_rebudget.py          (dry-run, imprime o que muda)
     python tmp_rebudget.py --apply  (grava)
"""
import math
import os
import re
import sys

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

APPLY = "--apply" in sys.argv
DOC = "docs/ARCHITECTURE.md"
PREFIX = "github.com/Autumn-27/artex"


def count_lines(path):
    return sum(1 for l in open(path, encoding="utf-8", errors="replace").read().split("\n") if l.strip())


def measure():
    """{nome_do_register: (prod, test)} usando a mesma regra do teste:
    linha não-vazia em .go; prod = sem _test.go; nome = dir relativo ('(root)' na raiz)."""
    out = {}
    for dirpath, dirs, names in os.walk("."):
        dirs[:] = [d for d in dirs if d not in (".git", "node_modules", "third_party", ".superpowers", "scripts")]
        rel = os.path.relpath(dirpath, ".").replace("\\", "/")
        rel = "" if rel == "." else rel
        gfiles = [n for n in names if n.endswith(".go")]
        if not gfiles:
            continue
        # só pacotes internos do módulo (tem go.mod na raiz; subdirs contam)
        prod = sum(count_lines(os.path.join(dirpath, n)) for n in gfiles if not n.endswith("_test.go"))
        test = sum(count_lines(os.path.join(dirpath, n)) for n in gfiles if n.endswith("_test.go"))
        name = "(root)" if rel == "" else rel
        cur = out.get(name, (0, 0))
        out[name] = (cur[0] + prod, cur[1] + test)
    return out


actual = measure()
doc = open(DOC, encoding="utf-8").read()
start = doc.index("### Package structure register")
sec_end = doc.find("\n## ", start + 1)
section = doc[start:] if sec_end < 0 else doc[start:sec_end + 1]
rowRe = re.compile(r"(?m)^\|\s*`([^`]+)`\s*\|\s*(\d+)\s*\|\s*(\d+)\s*\|")

changes = []
for m in rowRe.finditer(section):
    name, meas, budget = m.group(1), int(m.group(2)), int(m.group(3))
    if name not in actual:
        changes.append((name, meas, budget, None, None, "pacote não encontrado no walk"))
        continue
    prod, test = actual[name]
    new_budget = int(math.ceil(prod * 1.02 / 500.0) * 500)
    if abs(prod - meas) <= 500 and prod <= budget:
        continue
    changes.append((name, meas, budget, prod, max(new_budget, budget if budget >= new_budget else new_budget), ""))

print(f"linhas no register a revisar: {len(changes)}")
for name, meas, budget, prod, nb, note in changes:
    if prod is None:
        print(f"  {name:<28} registro={meas}/{budget} -> {note}")
    else:
        print(f"  {name:<28} registro={meas}/{budget} -> medido={prod} novo_budget={nb}")

if APPLY and any(c[3] is not None for c in changes):
    def repl(m):
        name, meas, budget = m.group(1), int(m.group(2)), int(m.group(3))
        for n2, m2, b2, prod, nb, note in changes:
            if n2 == name and prod is not None:
                return m.group(0).replace(f"| {meas} |", f"| {prod} |", 1).replace(f"| {budget} |", f"| {nb} |", 1)
        return m.group(0)

    new_section = rowRe.sub(repl, section)
    doc = doc[:start] + new_section + doc[start + len(section):]
    marker = "<!-- recontado em 2026-12-07 depois do merge de origin/main -->"
    if marker not in doc:
        anchor = new_section.rstrip("\n").split("\n")[-1]
        doc = doc.replace(anchor, anchor + "\n\n" + marker +
                          " Política de budget: próximo múltiplo de 500 acima de 1,02 × a medição; " +
                          "tolerância de drift do ratchet é 500 linhas.", 1)
    open(DOC, "w", encoding="utf-8", newline="").write(doc)
    print("ARCHITECTURE.md regravado")