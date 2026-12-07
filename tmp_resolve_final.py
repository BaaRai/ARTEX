import re
import subprocess
import sys

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass


def resolve(p, fn):
    """fn(k, ours, theirs) -> linhas. Substitui todos os blocos de conflito."""
    s = open(p, encoding="utf-8").read()
    ls = s.split("\n")
    out, pos, k, i = [], 0, 0, 0
    while i < len(ls):
        if ls[i].startswith("<<<<<<<"):
            mid = next(j for j in range(i, len(ls)) if ls[j].startswith("======="))
            end = next(j for j in range(mid, len(ls)) if ls[j].startswith(">>>>>>>"))
            out.extend(ls[pos:i])
            out.extend(fn(k, ls[i + 1:mid], ls[mid + 1:end]))
            pos = end + 1
            k += 1
            i = end + 1
        else:
            i += 1
    out.extend(ls[pos:])
    open(p, "w", encoding="utf-8", newline="").write("\n".join(out))
    return k


# ---- server_mgmt.go: o base trouxe 2.759 linhas que eu não tenho (bloco único)
n = resolve("server/server_mgmt.go", lambda k, o, t: t)
print(f"server/server_mgmt.go: {n} hunk(s) -> lado do base")


# ---- CHANGELOG: entradas das duas colunas convivem -------------------------
def dedup(ours, theirs):
    seen, res = set(), []
    for l in ours + theirs:
        t = l.strip()
        if t and t in seen:
            continue
        res.append(l)
        if t:
            seen.add(t)
    return res


n = resolve("CHANGELOG.md", lambda k, o, t: dedup(o, t))
print(f"CHANGELOG.md: {n} hunk(s) -> união deduplicada")

# ---- README: texto do registry/release é o do base (estado atual) -----------
n = resolve("README.md", lambda k, o, t: t)
print(f"README.md: {n} hunk(s) -> lado do base")

# ---- ARCHITECTURE: minha tabela de pacotes é a completa/medida --------------
n = resolve("docs/ARCHITECTURE.md", lambda k, o, t: o)
print(f"docs/ARCHITECTURE.md: {n} hunk(s) -> lado meu (tabela medida)")

# ---- reference.md: conteúdo idêntico nos dois lados ------------------------
n = resolve("skills/api-recon/reference.md", lambda k, o, t: t)
print(f"skills/api-recon/reference.md: {n} hunk(s) -> lado do base")


# ---- cost_ledger_test.go: junta as funções dos dois lados -------------------
P = "server/cost_ledger_test.go"


def stage(path, n):
    r = subprocess.run(["git", "show", f"{n}:{path}"], capture_output=True, text=True, encoding="utf-8")
    assert r.returncode == 0, (path, n, r.stderr[:120])
    return r.stdout


def funcs_of(src):
    ls = src.split("\n")
    res, i = {}, 0
    while i < len(ls):
        m = re.match(r"^func (?:\([^)]*\) )?([A-Za-z_]\w*)", ls[i])
        if not m:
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
            if started and depth <= 0:
                break
            j += 1
        res[m.group(1)] = "\n".join(ls[s:j + 1])
        i = j + 1
    return res


def imports_of(src):
    ls = src.split("\n")
    specs, i = [], 0
    while i < len(ls):
        if ls[i].startswith("import ("):
            j = next(k for k in range(i, len(ls)) if ls[k].strip() == ")")
            specs += [x.strip() for x in ls[i + 1:j] if x.strip()]
            i = j + 1
        else:
            i += 1
    return specs


tf, of = funcs_of(stage(P, "MERGE_HEAD")), funcs_of(stage(P, "HEAD"))
specs, seen = [], set()
for s in imports_of(tf_src := stage(P, "MERGE_HEAD")) + imports_of(stage(P, "HEAD")):
    key = re.search(r'"([^"]+)"', s).group(1)
    if key in seen:
        continue
    seen.add(key)
    specs.append(s)
thr = sorted((s for s in specs if "/" in re.search(r'"([^"]+)"', s).group(1)), key=lambda s: re.search(r'"([^"]+)"', s).group(1))
std = sorted((s for s in specs if "/" not in re.search(r'"([^"]+)"', s).group(1)), key=lambda s: re.search(r'"([^"]+)"', s).group(1))
block = ["import ("] + ["\t" + s for s in std] + ([""] + ["\t" + s for s in thr] if thr else []) + [")"]
body = [tf[nm] for nm in tf] + [of[nm] for nm in of if nm not in tf]
open(P, "w", encoding="utf-8", newline="").write("package server\n\n" + "\n".join(block) + "\n\n" + "\n\n".join(body) + "\n")
print(f"{P}: base={sorted(tf)} + minhas={sorted(n for n in of if n not in tf)}")