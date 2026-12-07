import sys

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

P = "db/db.go"
s = open(P, encoding="utf-8").read()
ls = s.split("\n")
out, pos, k, i = [], 0, 0, 0


def fn(k, ours, theirs):
    if k == 0:
        # call sites: as DUAS seeds rodam (money rule minha + widen de deny do base)
        return ours + ["\t}"] + theirs
    if k in (1, 2):
        # V5 do base = regra "pipe into a shell"; a regra money fica em
        # syncBuiltInMoneyRule (função própria mais abaixo) -> fica o lado do base
        return theirs
    # k == 3: corpo do V6 do base DEPOIS da minha syncBuiltInMoneyRule completa
    return ours + ["}"] + [""] + theirs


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
open(P, "w", encoding="utf-8", newline="").write("\n".join(out))
print(f"{P}: {k} hunks")