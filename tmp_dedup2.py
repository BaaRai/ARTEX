"""Remove duplicatas do pacote server usando faixas exatas do go/parser.

  python tmp_dedup2.py            -> relatorio
  python tmp_dedup2.py --apply    -> remove copias identicas (menor precedencia sai)
Precedencia para FICAR: *_api.go (estrutura extraida do fork) > server_mgmt.go > server.go > resto.
"""
import os
import re
import subprocess
import sys

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

APPLY = "--apply" in sys.argv
PKG = "server"

r = subprocess.run(["go", "run", "tmp_decls.go", PKG], capture_output=True, text=True, encoding="utf-8")
if r.stderr.strip():
    print("[stderr]", "\n".join(l for l in r.stderr.split("\n") if l.strip())[:600])


def prio(f):
    if f.endswith("_api.go"):
        return 0
    if f == "server_mgmt.go":
        return 1
    if f == "server.go":
        return 2
    return 3


srcs = {}
decls = {}   # key -> [(file, kind, recv, name, doc_start, end)]
for line in r.stdout.split("\n"):
    if not line.strip():
        continue
    f, kind, recv, name, s, e = line.split("\t")
    s, e = int(s), int(e)
    if f not in srcs:
        srcs[f] = open(os.path.join(PKG, f), encoding="utf-8").read().split("\n")
    ls = srcs[f]
    doc = s - 1                      # 1-based -> 0-based idx
    while doc > 0 and ls[doc - 1].lstrip().startswith("//"):
        doc -= 1
    key = (kind, recv.strip(), name)
    txt = "\n".join(ls[doc:e]).strip()
    decls.setdefault(key, []).append((f, kind, recv, name, doc + 1, e, txt))

dups = {k: v for k, v in decls.items() if len(v) > 1}


def norm(t):
    t = re.sub(r"//.*", "", t)
    return re.sub(r"\s+", " ", t).strip()


identical, different = [], []
for k, v in dups.items():
    (identical if len({norm(x[6]) for x in v}) == 1 else different).append((k, v))

print(f"duplicatas: total={len(dups)} identicas={len(identical)} diferentes={len(different)}")

removals = {}
for k, v in identical:
    keep = min(v, key=lambda x: (prio(x[0]), x[4]))
    for x in v:
        if x[0] != keep[0] or x[4] != keep[4]:
            removals.setdefault(x[0], []).append((x[4], x[5], k[2], norm(x[6])[:60]))

tot = 0
for f in sorted(removals):
    items = sorted(set(removals[f]), reverse=True)
    tot += len(items)
    print(f"  {f}: remove {len(items)} blocos")
    for s, e, nm, _ in items[:70]:
        print(f"     {nm:<34} linhas {s}-{e}")
print(f"total de blocos a remover: {tot}")

print("\n== DIFERENTES (ficam; juizo manual se quebrar) ==")
for k, v in different[:45]:
    print(f"  {k[2]:<32} " + ", ".join(f"{x[0]}:{x[4]}-{x[5]}" for x in v))

if APPLY:
    for f, items in removals.items():
        p = os.path.join(PKG, f)
        ls = open(p, encoding="utf-8").read().split("\n")
        drop = set()
        for s, e, _, _ in items:
            for n in range(s - 1, e):
                drop.add(n)
            # limpa linha em branco dupla na coleira do bloco removido
            q = s - 1
            while q >= 1 and ls[q - 1].strip() == "" and q in drop:
                q -= 1
        kept = [l for n, l in enumerate(ls) if n not in drop]
        txt = "\n".join(kept)
        while "\n\n\n\n" in txt:
            txt = txt.replace("\n\n\n\n", "\n\n\n")
        open(p, "w", encoding="utf-8", newline="").write(txt)
        print(f"aplicado: {p} (-{len(drop)} linhas)")