"""Poda imports não usados (equivale a goimports -local) nos arquivos Go dados."""
import os
import re
import sys

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass


def prune(path):
    src = open(path, encoding="utf-8").read()
    ls = src.split("\n")
    i = next((k for k, l in enumerate(ls) if l.startswith("import (")), None)
    if i is None:
        m = re.search(r'^import "([^"]+)"$', src, re.M)
        return False
    j = next(k for k in range(i, len(ls)) if ls[k].strip() == ")")
    body = ls[i + 1:j]
    rest = "\n".join(ls[:i] + ls[j:])
    # remove comentários e strings do corpo para o teste de uso
    code = re.sub(r"//[^\n]*", "", rest)
    kept, dropped = [], []
    for l in body:
        t = l.strip()
        if not t:
            kept.append(l)
            continue
        m = re.match(r'^(?:(\w+|\.|_)\s+)?"([^"]+)"$', t)
        if not m:
            kept.append(l)
            continue
        alias, pth = m.group(1), m.group(2)
        if alias in ("_", "."):
            kept.append(l)
            continue
        segs = [x for x in pth.split("/") if x]
        base = segs[-1]
        # path com major version (/v5): o identificador é o nome do pacote, não "v5"
        if re.fullmatch(r"v\d+", base) and len(segs) >= 2:
            base = segs[-2]
        ident = alias or base
        if re.search(r"\b" + re.escape(ident) + r"\.", code):
            kept.append(l)
        else:
            dropped.append(ident)
    if not dropped:
        return False
    # reconstrói o bloco: stdlib | branco | terceiros
    key = lambda s: re.search(r'"([^"]+)"', s).group(1)
    specs = [l.strip() for l in kept if l.strip()]
    std = sorted((s for s in specs if "/" not in key(s)), key=key)
    thr = sorted((s for s in specs if "/" in key(s)), key=key)
    newblock = ["import ("] + ["\t" + s for s in std] + ([""] if thr else []) + ["\t" + s for s in thr] + [")"]
    open(path, "w", encoding="utf-8", newline="").write("\n".join(ls[:i] + newblock + ls[j + 1:]))
    print(f"  {os.path.basename(path)}: poda {dropped}")
    return True


total = 0
for root in sys.argv[1:] or ["server"]:
    for dirpath, _, names in os.walk(root):
        for n in sorted(names):
            if n.endswith(".go") and prune(os.path.join(dirpath, n)):
                total += 1
print(f"arquivos podados: {total}")