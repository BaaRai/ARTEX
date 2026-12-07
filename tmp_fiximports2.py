"""Normaliza o bloco de imports de todo .go do repo (dedup + grupo correto + ordenação)
e aplica dois consertos pontuais do merge."""
import os
import re
import sys

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

SKIP_DIRS = {".git", "node_modules", "third_party", ".superpowers"}


def is_std(path):
    first = path.split("/")[0]
    return "." not in first and first != ""


def normalize(path):
    src = open(path, encoding="utf-8").read()
    ls = src.split("\n")
    i = next((k for k, l in enumerate(ls) if l.startswith("import (")), None)
    if i is None:
        return False
    j = next(k for k in range(i, len(ls)) if ls[k].strip() == ")")
    body = ls[i + 1:j]
    seen, specs = set(), []
    for l in body:
        t = l.strip()
        if not t:
            continue
        m = re.match(r'^(?:(\w+)\s+)?"([^"]+)"$', t)
        if not m:
            specs.append(t)
            continue
        alias, pth = m.group(1), m.group(2)
        if pth in seen:
            continue
        seen.add(pth)
        line = ('\t' + alias + ' "' + pth + '"') if alias else ('\t"' + pth + '"')
        specs.append(line)
    key = lambda s: re.search(r'"([^"]+)"', s).group(1)
    real = [s for s in specs if '"' in s]
    other = [s for s in specs if '"' not in s]
    std = sorted([s for s in real if is_std(key(s))], key=key)
    thr = sorted([s for s in real if not is_std(key(s))], key=key)
    newb = ["import ("] + std + ([""] if thr or other else []) + thr + other + [")"]
    out = ls[:i] + newb + ls[j + 1:]
    txt = "\n".join(out)
    if txt == src:
        return False
    open(path, "w", encoding="utf-8", newline="").write(txt)
    return True


changed = 0
for dirpath, dirs, names in os.walk("."):
    dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
    for n in sorted(names):
        if n.endswith(".go") and normalize(os.path.join(dirpath, n)):
            changed += 1
print(f"imports normalizados: {changed} arquivo(s)")

# ---- pgx em db/db.go --------------------------------------------------------
p = "db/db.go"
src = open(p, encoding="utf-8").read()
if "github.com/jackc/pgx/v5" not in src:
    ls = src.split("\n")
    i = next(k for k, l in enumerate(ls) if l.startswith("import ("))
    j = next(k for k in range(i, len(ls)) if ls[k].strip() == ")")
    body = [l for l in ls[i + 1:j] if l.strip()]
    body.append('\t"github.com/jackc/pgx/v5"')
    thr = sorted([b for b in body if not is_std(re.search(r'"([^"]+)"', b).group(1))], key=lambda s: re.search(r'"([^"]+)"', s).group(1))
    std = sorted([b for b in body if is_std(re.search(r'"([^"]+)"', b).group(1))], key=lambda s: re.search(r'"([^"]+)"', s).group(1))
    newb = ["import ("] + std + [""] + thr + [")"]
    open(p, "w", encoding="utf-8", newline="").write("\n".join(ls[:i] + newb + ls[j + 1:]))
    print("db/db.go: pgx/v5 readicionado")

# ---- math/rand (não crypto/rand) em company_scope_test.go -------------------
p = "db/company_scope_test.go"
src = open(p, encoding="utf-8").read()
if '"crypto/rand"' in src:
    src = src.replace('"crypto/rand"', '"math/rand"')
    open(p, "w", encoding="utf-8", newline="").write(src)
    print("db/company_scope_test.go: crypto/rand -> math/rand")