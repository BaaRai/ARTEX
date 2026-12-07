"""Remove declaracoes duplicadas no pacote server.

Chave = linha de declaracao normalizada (receiver/tipo incluidos), entao metodos
homonimos de tipos diferentes deixam de colidir. Regra:
  - copias IDENTICAS -> fica a do arquivo *_api.go (estrutura extraida do fork);
    senao o arquivo com menor precedencia (api > mgmt > server).
  - copias DIFERENTES -> ficam ambas e o caso entra no relatorio manual.
Uso: python tmp_dedup.py            (relatorio)
     python tmp_dedup.py --apply    (remove as copias identicas)
"""
import os
import re
import sys

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

APPLY = "--apply" in sys.argv
PKG = "server"


def decl_key(line):
    m = re.match(r"^func\s+(\([^)]*\)\s*)?([A-Za-z_]\w*)", line)
    if m:
        return ("func", (m.group(1) or "").strip(), m.group(2))
    m = re.match(r"^type\s+([A-Za-z_]\w*)", line)
    if m:
        return ("type", "", m.group(1))
    m = re.match(r"^(?:var|const)\s+(?:\(\s*)?([A-Za-z_]\w*)", line)
    if m:
        return ("var", "", m.group(1))
    m = re.match(r"^(?:var|const)\s+\(", line)
    if m:
        return None
    return None


def scan(path):
    """devolve [(chave, inicio_doc, fim, texto)] para declaracoes top-level."""
    ls = open(path, encoding="utf-8").read().split("\n")
    out = []
    i = 0
    while i < len(ls):
        k = decl_key(ls[i])
        if k is None:
            i += 1
            continue
        s = i
        while s > 0 and ls[s - 1].startswith("//"):
            s -= 1
        j, depth, started = i, 0, False
        while j < len(ls):
            depth += ls[j].count("{") - ls[j].count("}")
            if "{" in ls[j]:
                started = True
            if started and depth <= 0 and j > i:
                break
            if not started:
                # var/const/type de linha unica ou bloco entre parenteses
                if ls[j].strip() == ")" and j > i:
                    break
                if "{" not in ls[j] and j > i + 1:
                    break
            j += 1
        out.append((k, s, j, "\n".join(ls[s:j + 1])))
        i = j + 1
    return out


files = sorted(f for f in os.listdir(PKG) if f.endswith(".go") and not f.endswith("_test.go"))
occ = {}
for f in files:
    for k, s, e, txt in scan(os.path.join(PKG, f)):
        occ.setdefault(k, []).append((f, s, e, txt))

dups = {k: v for k, v in occ.items() if len(v) > 1}


def norm(t):
    t = re.sub(r"//.*", "", t)
    return re.sub(r"\s+", " ", t).strip()


def prio(f):
    if f.endswith("_api.go"):
        return 0
    if f == "server_mgmt.go":
        return 1
    if f == "server.go":
        return 2
    return 3


identical, different = [], []
for k, v in dups.items():
    bodies = {norm(x[3]) for x in v}
    (identical if len(bodies) == 1 else different).append((k, v))

print(f"duplicatas: total={len(dups)} identicas={len(identical)} diferentes={len(different)}")
removing = {}
for k, v in identical:
    keep = min(v, key=lambda x: (prio(x[0]), x[1]))
    for x in v:
        if x is not keep:
            removing.setdefault(x[0], []).append((x[1], x[2], k[2]))
print("\n==remocoes planejadas==")
for f in sorted(removing):
    items = sorted(removing[f], reverse=True)
    print(f"  {f}: {len(items)} blocos")
    for s, e, nm in items[:60]:
        print(f"     {nm}  linhas {s}-{e}")
if len([1 for k, v in different]) <= 40:
    print("\n== DIFERENTES (juizo manual) ==")
    for k, v in different:
        print(f"  {k[2]}: " + ", ".join(f"{x[0]}:{x[1]}-{x[2]}({len(norm(x[3]))}B)" for x in v))

if APPLY:
    for f, items in removing.items():
        p = os.path.join(PKG, f)
        ls = open(p, encoding="utf-8").read().split("\n")
        drop = set()
        for s, e, _ in items:
            for n in range(s - 1, e):
                drop.add(n)
            # apaga linhas em branco que ficarem duplas na coleira
            while s - 2 >= 0 and ls[s - 2].strip() == "" and (s - 3) in drop:
                s -= 1
        kept = [l for n, l in enumerate(ls) if n not in drop]
        txt = "\n".join(kept)
        while "\n\n\n\n" in txt:
            txt = txt.replace("\n\n\n\n", "\n\n\n")
        open(p, "w", encoding="utf-8", newline="").write(txt)
        print(f"aplicado: {p} (-{len(drop)} linhas)")