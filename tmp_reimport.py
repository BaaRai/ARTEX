"""Re-insere imports que o pruner cortou por engano.

Loop: roda `go build ./...` e `go vet ./...`, coleta os "undefined: X" por arquivo
e readiciona o import cujo último segmento do caminho é X (o mapeamento caminho->
identificador vem de todos os arquivos do repo que já importam aquele caminho).
"""
import os
import re
import subprocess
import sys

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

ROOT = "."


def all_go_files():
    out = []
    for dirpath, dirs, names in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in (".git", "node_modules", "third_party")]
        for n in names:
            if n.endswith(".go"):
                out.append(os.path.join(dirpath, n))
    return out


def build_ident_map():
    """identificador -> caminho de import mais comum no repo."""
    counts = {}
    for f in all_go_files():
        try:
            src = open(f, encoding="utf-8").read()
        except Exception:
            continue
        for m in re.finditer(r'^\t(?:(\w+)\s+)?"([^"]+)"$', src, re.M):
            alias, pth = m.group(1), m.group(2)
            ident = alias or pth.rsplit("/", 1)[-1]
            if ident.startswith(("v2", "v3")) and "/" in pth:
                ident = pth.rsplit("/", 1)[-1]
            counts.setdefault(ident, {}).setdefault(pth, 0)
            counts[ident][pth] += 1
    return {k: max(v.items(), key=lambda x: x[1])[0] for k, v in counts.items()}


IDENT = build_ident_map()


def errors():
    r = subprocess.run(["go", "vet", "./..."], capture_output=True, text=True, encoding="utf-8")
    txt = (r.stdout or "") + (r.stderr or "")
    r2 = subprocess.run(["go", "build", "./..."], capture_output=True, text=True, encoding="utf-8")
    txt += (r2.stdout or "") + (r2.stderr or "")
    per_file = {}
    for line in txt.split("\n"):
        m = re.match(r"^([^\s:]+\.go):(\d+):\d+: undefined: (\w+)$", line.strip())
        if m:
            per_file.setdefault(m.group(1), set()).add(m.group(3))
    return per_file


def add_import(path, imp):
    ls = open(path, encoding="utf-8").read().split("\n")
    i = next((k for k, l in enumerate(ls) if l.startswith("import (")), None)
    if i is None:
        return False
    j = next(k for k in range(i, len(ls)) if ls[k].strip() == ")")
    body = [l.strip() for l in ls[i + 1:j] if l.strip()]
    if f'"{imp}"' in body:
        return False
    key = lambda s: re.search(r'"([^"]+)"', s).group(1)
    std = sorted([b for b in body if "/" not in b] + ['"' + imp + '"'] if "/" not in imp else body, key=key)
    thr = sorted(([b for b in body if "/" in b] + ['"' + imp + '"']) if "/" in imp else [], key=key)
    newb = ["import ("] + ["\t" + s for s in std] + ([""] if thr else []) + ["\t" + s for s in thr] + [")"]
    open(path, "w", encoding="utf-8", newline="").write("\n".join(ls[:i] + newb + ls[j + 1:]))
    return True


for it in range(6):
    errs = errors()
    if not errs:
        print(f"iteração {it + 1}: sem 'undefined' de import")
        break
    fixed = 0
    for f, syms in sorted(errs.items()):
        norm = f.replace("\\", "/").lstrip("./")
        for s in sorted(syms):
            imp = IDENT.get(s)
            if imp and add_import(norm, imp):
                print(f"  {norm}: +{imp} (para {s})")
                fixed += 1
    print(f"iteração {it + 1}: {fixed} import(s) readicionado(s); restante={ {k: sorted(v) for k, v in errs.items()} }")
    if fixed == 0:
        break