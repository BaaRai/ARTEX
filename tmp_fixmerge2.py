import re
import sys

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass


def read(p):
    return open(p, encoding="utf-8").read()


def write(p, s):
    open(p, "w", encoding="utf-8", newline="").write(s)


def ensure(path, imp):
    ls = read(path).split("\n")
    i = next(k for k, l in enumerate(ls) if l.startswith("import ("))
    j = next(k for k in range(i, len(ls)) if ls[k].strip() == ")")
    body = [l.strip() for l in ls[i + 1:j] if l.strip()]
    if any(f'"{imp}"' in b for b in body):
        print(f"  [skip] {path}: já tem {imp}")
        return
    is_std = lambda p: "." not in p.split("/")[0]
    key = lambda s: re.search(r'"([^"]+)"', s).group(1)
    seen, specs = set(), []
    for b in body:
        m = re.match(r'^(?:(\w+)\s+)?"([^"]+)"$', b)
        if not m or m.group(2) in seen:
            continue
        seen.add(m.group(2))
        specs.append(('\t' + m.group(1) + ' "' + m.group(2) + '"') if m.group(1) else ('\t"' + m.group(2) + '"'))
    specs.append('\t"' + imp + '"')
    std = sorted([x for x in specs if is_std(key(x))], key=key)
    thr = sorted([x for x in specs if not is_std(key(x))], key=key)
    newb = ["import ("] + std + ([""] if thr else []) + thr + [")"]
    write(path, "\n".join(ls[:i] + newb + ls[j + 1:]))
    print(f"  [ok] {path}: +{imp}")


# jwt do golang-jwt v5 (o mapa de identificadores não resolveu por causa do /v5)
ensure("server/auth.go", "github.com/golang-jwt/jwt/v5")

# math/rand/v2: NewPCG só existe na v2
p = "intercept/property_invariants_test.go"
s = read(p)
if '"math/rand/v2"' not in s and '"crypto/rand"' in s:
    write(p, s.replace('"crypto/rand"', '"math/rand/v2"', 1))
    print("  [ok] intercept/property_invariants_test.go: crypto/rand -> math/rand/v2")
elif '"math/rand"' in s and '"math/rand/v2"' not in s:
    write(p, s.replace('"math/rand"', '"math/rand/v2"', 1))
    print("  [ok] intercept/property_invariants_test.go: math/rand -> math/rand/v2")
else:
    print("  [skip] intercept/property_invariants_test.go:", [l.strip() for l in s.split("\n")[:30] if "rand" in l])