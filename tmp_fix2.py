import re
import sys

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

# ---- readiciona "net" onde o pruner cortou por engano -----------------------
for p in ("config/task_user_agents.go", "mcphttp/client.go"):
    ls = open(p, encoding="utf-8").read().split("\n")
    i = next(k for k, l in enumerate(ls) if l.startswith("import ("))
    j = next(k for k in range(i, len(ls)) if ls[k].strip() == ")")
    body = [l.strip() for l in ls[i + 1:j] if l.strip()]
    key = lambda s: re.search(r'"([^"]+)"', s).group(1)
    if '"net"' not in body:
        std = sorted([b for b in body if "/" not in b] + ['"net"'], key=key)
        thr = sorted([b for b in body if "/" in b], key=key)
        newb = ["import ("] + ["\t" + s for s in std] + ([""] if thr else []) + ["\t" + s for s in thr] + [")"]
        open(p, "w", encoding="utf-8", newline="").write("\n".join(ls[:i] + newb + ls[j + 1:]))
        print(f"{p}: net readicionado")
    else:
        print(f"{p}: ja tem net")

# ---- corrige o pruner: não apaga raw strings antes do teste de uso ----------
p = "tmp_prune_imports.py"
s = open(p, encoding="utf-8").read()
before = s
s = s.replace('    code = re.sub(r"`[^`]*`", " ", code)\n', "")
open(p, "w", encoding="utf-8", newline="").write(s)
print("pruner corrigido:", before != s)