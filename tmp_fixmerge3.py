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


for p in ("config/property_invariants_test.go", "sandbox/property_invariants_test.go"):
    src = read(p)
    want = "math/rand/v2" if "NewPCG" in src or ".IntN(" in src else "math/rand"
    for bad in ('"crypto/rand"', '"math/rand"'):
        if bad != '"' + want + '"' and bad in src:
            src = src.replace(bad, '"' + want + '"', 1)
            print(f"{p}: {bad} -> \"{want}\"")
            break
    write(p, src)

# os em finding_traffic_test.go
p = "server/finding_traffic_test.go"
src = read(p)
ls = src.split("\n")
i = next(k for k, l in enumerate(ls) if l.startswith("import ("))
j = next(k for k in range(i, len(ls)) if ls[k].strip() == ")")
body = [l.strip() for l in ls[i + 1:j] if l.strip()]
if '"os"' not in body:
    is_std = lambda x: "." not in x.split("/")[0]
    key = lambda s: re.search(r'"([^"]+)"', s).group(1)
    specs = ['"' + re.match(r'^(?:(\w+)\s+)?"([^"]+)"$', b.strip()).group(2) + '"' for b in body if re.match(r'^(?:(\w+)\s+)?"([^"]+)"$', b.strip())]
    specs.append('"os"')
    std = sorted([x for x in specs if is_std(key(x))], key=key)
    thr = sorted([x for x in specs if not is_std(key(x))], key=key)
    newb = ["import ("] + ["\t" + s for s in std] + ([""] if thr else []) + ["\t" + s for s in thr] + [")"]
    write(p, "\n".join(ls[:i] + newb + ls[j + 1:]))
    print("server/finding_traffic_test.go: +os")