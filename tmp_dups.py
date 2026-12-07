import os
import re
import sys

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

# ---- coleta todas as declaracoes top-level de cada arquivo do pacote server ---
DECL = re.compile(r"^(?:func|type|var|const)\s+(?:\([^)]*\)\s*)?(?:\(\s*)?[A-Za-z_]\w*")


def decls(path):
    ls = open(path, encoding="utf-8").read().split("\n")
    out = {}
    i = 0
    while i < len(ls):
        m = DECL.match(ls[i])
        if not m:
            i += 1
            continue
        s = i
        while s > 0 and (ls[s - 1].startswith("//") or ls[s - 1].strip() == ""):
            if ls[s - 1].strip() == "" and (s < i or not ls[s - 2:s - 1][0].startswith("//")):
                break
            s -= 1
        nm = re.search(r"([A-Za-z_]\w*)\s*(?:\(|$|\[)", ls[i])
        # nome real do simbolo
        mm = re.match(r"^(?:func|type|var|const)\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)", ls[i])
        name = mm.group(1) if mm else None
        if not name:
            i += 1
            continue
        j, depth, started = i, 0, False
        while j < len(ls):
            depth += ls[j].count("{") - ls[j].count("}") + (ls[j].count("(") - ls[j].count(")") if not ls[j].rstrip().endswith("{") else 0)
            if "{" in ls[j]:
                started = True
            if started and depth <= 0 and j > i:
                break
            if not started and ls[j] == "" and j > i:
                break
            j += 1
        body = "\n".join(ls[s:j + 1]).strip()
        out.setdefault(name, []).append((path, s + 1, j + 1, body))
        i = j + 1
    return out


pkg = "server"
files = [f for f in os.listdir(pkg) if f.endswith(".go")]
alld = {}
for f in files:
    for name, occ in decls(os.path.join(pkg, f)).items():
        alld.setdefault(name, []).extend(occ)

dups = {n: o for n, o in alld.items() if len(o) > 1}
print(f"simbolos duplicados: {len(dups)}")


def norm(b):
    b = re.sub(r"//.*", "", b)
    b = re.sub(r"\s+", " ", b)
    return b.strip()


equal, different = [], []
for n, occ in sorted(dups.items()):
    bodies = {norm(x[3]) for x in occ}
    where = ", ".join(f"{x[0]}:{x[1]}-{x[2]}" for x in occ)
    (equal if len(bodies) == 1 else different).append((n, where, [len(x[3]) for x in occ]))

print(f"\n== IDENTICOS ({len(equal)}) ==")
for n, w, sizes in equal:
    print(f"  {n:<34} {w}  bytes={sizes}")
print(f"\n== DIFERENTES ({len(different)}) ==")
for n, w, sizes in different:
    print(f"  {n:<34} {w}  bytes={sizes}")