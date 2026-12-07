"""Fecha o ciclo de imports: coleta os 'undefined: X' do build+vet e readiciona o
import certo até zerar (máx. 8 rodadas)."""
import os
import re
import subprocess
import sys

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

SKIP_DIRS = {".git", "node_modules", "third_party", ".superpowers"}


def go_files():
    out = []
    for dirpath, dirs, names in os.walk("."):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for n in names:
            if n.endswith(".go"):
                out.append(os.path.join(dirpath, n))
    return out


def ident_map():
    counts = {}
    for f in go_files():
        try:
            src = open(f, encoding="utf-8").read()
        except Exception:
            continue
        for m in re.finditer(r'^\t(?:(\w+)\s+)?"([^"]+)"$', src, re.M):
            alias, pth = m.group(1), m.group(2)
            segs = [s for s in pth.split("/") if s]
            base = segs[-1]
            if re.fullmatch(r"v\d+", base) and len(segs) >= 2:
                base = segs[-2]
            ident = alias or base
            counts.setdefault(ident, {}).setdefault(pth, 0)
            counts[ident][pth] += 1
    return {k: max(v.items(), key=lambda x: x[1])[0] for k, v in counts.items()}


def is_std(path):
    first = path.split("/")[0]
    return "." not in first


def add_import(path, imp):
    ls = open(path, encoding="utf-8").read().split("\n")
    i = next((k for k, l in enumerate(ls) if l.startswith("import (")), None)
    if i is None:
        return False
    j = next(k for k in range(i, len(ls)) if ls[k].strip() == ")")
    body = [l.strip() for l in ls[i + 1:j] if l.strip()]
    if any(f'"{imp}"' in b for b in body):
        return False
    seen = set()
    specs = []
    for b in body:
        m = re.match(r'^(?:(\w+)\s+)?"([^"]+)"$', b)
        if not m:
            continue
        pth = m.group(2)
        if pth in seen:
            continue
        seen.add(pth)
        specs.append(('\t' + m.group(1) + ' "' + pth + '"') if m.group(1) else ('\t"' + pth + '"'))
    specs.append('\t"' + imp + '"')
    seen.add(imp)
    key = lambda s: re.search(r'"([^"]+)"', s).group(1)
    std = sorted([s for s in specs if is_std(key(s))], key=key)
    thr = sorted([s for s in specs if not is_std(key(s))], key=key)
    newb = ["import ("] + std + ([""] if thr else []) + thr + [")"]
    open(path, "w", encoding="utf-8", newline="").write("\n".join(ls[:i] + newb + ls[j + 1:]))
    return True


IDENT = ident_map()

# fallbacks para identificadores que nenhum arquivo do repo importa sem alias
FALLBACK = {
    "jwt": "github.com/golang-jwt/jwt/v5",
    "pgx": "github.com/jackc/pgx/v5",
    "yaml": "gopkg.in/yaml.v3",
    "rand": "math/rand",
    "randv2": "math/rand/v2",
}


def resolve(sym, src=""):
    if sym in IDENT:
        return IDENT[sym]
    if sym in FALLBACK:
        return FALLBACK[sym]
    if sym == "rand" and "NewPCG" in src:
        return "math/rand/v2"
    return None


def errors():
    outs = []
    for cmd in (["go", "build", "./..."], ["go", "vet", "./..."]):
        r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8")
        outs.append((r.stdout or "") + (r.stderr or ""))
    per = {}
    for txt in outs:
        for line in txt.split("\n"):
            m = re.match(r"^(?:vet\.exe: )?([^\s:]+\.go):(\d+):\d+: undefined: (\w+)$", line.strip())
            if m:
                per.setdefault(m.group(1).replace("\\", "/"), set()).add(m.group(3))
    return per


for it in range(40):
    errs = errors()
    if not errs:
        print(f"rodada {it + 1}: sem 'undefined'")
        break
    added = []
    for f, syms in sorted(errs.items()):
        path = f.lstrip("./")
        try:
            src = open(path, encoding="utf-8").read()
        except Exception:
            src = ""
        for s in sorted(syms):
            imp = resolve(s, src)
            if imp and add_import(path, imp):
                added.append(f"{os.path.basename(path)}+{imp}")
    print(f"rodada {it + 1}: +{len(added)} -> {added[:14]}")
    if not added:
        print("  estacionou; restante:", {k.replace('./', ''): sorted(v) for k, v in errs.items()})
        break

subprocess.run(["gofmt", "-w", "."], capture_output=True, text=True)
print("gofmt aplicado")
