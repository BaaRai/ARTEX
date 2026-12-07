import os
import re
import sys

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

REN = [
    ("0027_intercept_pending_summary.sql", "0034_intercept_pending_summary.sql"),
    ("0028_proxy_pool.sql", "0035_proxy_pool.sql"),
    ("0029_users.sql", "0036_users.sql"),
]

SKIP = {".git", "node_modules", "third_party"}
changed = []
for dirpath, dirs, names in os.walk("."):
    dirs[:] = [d for d in dirs if d not in SKIP]
    for n in names:
        if not (n.endswith(".go") or n.endswith(".md") or n.endswith(".sql") or n.endswith(".yml") or n.endswith(".yaml")):
            continue
        p = os.path.join(dirpath, n)
        src = open(p, encoding="utf-8").read()
        orig = src
        for old, new in REN:
            src = src.replace(old, new)
        # menções soltas ao número da versão em texto ("migration 0028") só onde é claro
        if src != orig:
            open(p, "w", encoding="utf-8", newline="").write(src)
            changed.append((p, sum(1 for o, _ in REN if o in orig)))

print(f"arquivos com referência atualizada: {len(changed)}")
for p, c in changed:
    print(f"  {p}")

# verificação: nenhuma referência velha sobrou
stale = []
for dirpath, dirs, names in os.walk("."):
    dirs[:] = [d for d in dirs if d not in SKIP]
    for n in names:
        if not (n.endswith(".go") or n.endswith(".md") or n.endswith(".sql")):
            continue
        p = os.path.join(dirpath, n)
        src = open(p, encoding="utf-8", errors="replace").read()
        for old, _ in REN:
            if old in src and "docs/superpowers" not in p.replace("\\", "/"):
                stale.append((p, old))
print("referências velhas restantes:", stale or "(nenhuma)")

# colisão de numeração restante?
nums = {}
for n in sorted(os.listdir("db/migrations")):
    m = re.match(r"^(\d{4})_", n)
    if m:
        nums.setdefault(int(m.group(1)), []).append(n)
dupes = {k: v for k, v in nums.items() if len(v) > 1}
print(f"migracoes: {len(nums)} versões, colisões: {dupes or '(nenhuma)'}")