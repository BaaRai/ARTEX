import re
import sys

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

# ---- provider_proxy_test.go: um bloco de import só, com a união dos dois lados
p = "agent/provider_proxy_test.go"
s = open(p, encoding="utf-8").read()
lines = s.split("\n")
# acha o cabeçalho quebrado (import ( duplicado) e substitui pelo bloco correto
start = next(i for i, l in enumerate(lines) if l.strip() == "import (")
end = next(i for i in range(start, len(lines)) if lines[i].strip() == ")" and i > start + 1)
# coleta specs já presentes no corpo (as que ficaram soltas) + as que faltam
body_specs = []
for l in lines[start:end + 1]:
    m = re.match(r'^\t(?:(\w+\s+)?"([^"]+)")$', l.rstrip())
    if m:
        body_specs.append(m.group(2))
for extra in ("net/http", "net/url", "strings", "testing", "github.com/Autumn-27/norma/llm"):
    if extra not in body_specs:
        body_specs.append(extra)
stdlib = sorted(x for x in body_specs if "/" not in x)
third = sorted(x for x in body_specs if "/" in x)
new_block = ["import ("] + ["\t\"" + x + "\"" for x in stdlib] + ([""] + ["\t\"" + x + "\"" for x in third] if third else []) + [")"]
lines = lines[:start] + new_block + lines[end + 1:]
open(p, "w", encoding="utf-8", newline="").write("\n".join(lines))
print("provider_proxy_test.go: imports unificados ->", ", ".join(stdlib + third))

# ---- go.sum: fica o lado meu na linha do Norma (go.mod feito replace para v0.4.14);
#      o resto é resolvido por `go mod tidy` no container.
p = "go.sum"
s = open(p, encoding="utf-8").read()
ls = s.split("\n")
out, i, k = [], 0, 0
while i < len(ls):
    if ls[i].startswith("<<<<<<<"):
        mid = next(j for j in range(i, len(ls)) if ls[j].startswith("======="))
        end = next(j for j in range(mid, len(ls)) if ls[j].startswith(">>>>>>>"))
        ours, theirs = ls[i + 1:mid], ls[mid + 1:end]
        if any("BaaRai/Norma v0.4.14" in l for l in ours):
            out.extend(ours)          # meu lado tem o replace do go.mod
        else:
            # união deduplicada: o tidy remove o que sobrar
            seen = {l.strip() for l in ours}
            out.extend(ours + [l for l in theirs if l.strip() not in seen])
        k += 1
        i = end + 1
    else:
        out.append(ls[i])
        i += 1
open(p, "w", encoding="utf-8", newline="").write("\n".join(out))
print(f"go.sum: {k} hunks, união com prioridade ao lado do replace")