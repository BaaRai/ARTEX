"""Conserta o bloco de imports: adiciona os que faltam, deduplica e ordena
(grupo stdlib, linha em branco, grupo de terceiros)."""
import re
import subprocess
import sys

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

WANTED = {
    "server/server.go": ["io", "github.com/Autumn-27/artex/llmrec", "github.com/Autumn-27/norma/transcript"],
    "server/server_mgmt.go": ["path/filepath", "net/url", "github.com/Autumn-27/norma/llm"],
}


def fix(path, wanted):
    ls = open(path, encoding="utf-8").read().split("\n")
    i = next(k for k, l in enumerate(ls) if l.startswith("import ("))
    j = next(k for k in range(i, len(ls)) if ls[k].strip() == ")")
    specs = []
    seen = set()
    for l in ls[i + 1:j]:
        t = l.strip()
        if not t:
            continue
        m = re.match(r'^(\w+\s+)?"([^"]+)"$', t)
        if not m:
            specs.append(t)          # coisa estranha: preserva
            continue
        if m.group(2) in seen:
            continue
        seen.add(m.group(2))
        specs.append(('\t' + m.group(1) + '"' + m.group(2) + '"') if m.group(1) else ('\t"' + m.group(2) + '"'))
    for w in wanted:
        if w not in seen:
            specs.append('\t"' + w + '"')
            seen.add(w)
    key = lambda s: re.search(r'"([^"]+)"', s).group(1)
    std = sorted((s for s in specs if re.search(r'"([^"]+)"', s) and "/" not in key(s)), key=key)
    thr = sorted((s for s in specs if re.search(r'"([^"]+)"', s) and "/" in key(s)), key=key)
    other = [s for s in specs if not re.search(r'"([^"]+)"', s)]
    newblock = ["import ("] + std + ([""] if thr or other else []) + thr + other + [")"]
    out = ls[:i] + newblock + ls[j + 1:]
    open(path, "w", encoding="utf-8", newline="").write("\n".join(out))
    print(f"{path}: std={len(std)} third={len(thr)} (+{len([w for w in wanted if w not in seen - set(w)])} garantidos)")


for p, w in WANTED.items():
    fix(p, w)

# ---- duplicatas tardias no server_mgmt.go (o restore anexou cópias no fim) ----
p = "server/server_mgmt.go"
ls = open(p, encoding="utf-8").read().split("\n")
DUPES = ("withGlobalVars", "validateTemplate", "renderPrompt", "templateFields")
first_seen = {}
drop = set()
i = 0
while i < len(ls):
    m = re.match(r"^func (?:\([^)]*\) )?(" + "|".join(DUPES) + r")\(", ls[i])
    if m:
        nm = m.group(1)
        s = i
        while s > 0 and ls[s - 1].lstrip().startswith("//"):
            s -= 1
        j = i + 1
        while j < len(ls) and ls[j] != "}":
            j += 1
        if nm in first_seen:
            for k in range(s, j + 1):
                drop.add(k)
        else:
            first_seen[nm] = True
        i = j + 1
        continue
    i += 1
kept = [l for n, l in enumerate(ls) if n not in drop]
txt = "\n".join(kept)
while "\n\n\n\n" in txt:
    txt = txt.replace("\n\n\n\n", "\n\n\n")
open(p, "w", encoding="utf-8", newline="").write(txt)
print(f"{p}: removidas {len(drop)} linhas de {len(DUPES)} funções duplicadas tardias")

# ---- globalProxyTestURL: definition no base --------------------------------
r = subprocess.run(["git", "grep", "-n", "-E", "globalProxyTestURL\\s*=", "MERGE_HEAD", "--", "server/"], capture_output=True, text=True, encoding="utf-8")
print("defs encontradas:", (r.stdout or "").strip()[:300] or "(nenhuma)")