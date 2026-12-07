import re
import sys

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

P = "server/server.go"
ls = open(P, encoding="utf-8").read().split("\n")
out, pos, k, i = [], 0, 0, 0

ROUTE_OURS = re.compile(r'^mux\.HandleFunc\("(?P<m>GET|POST|PATCH|PUT|DELETE) (?P<p>[^"]+)",\s*(?P<h>s\.[A-Za-z0-9_]+)\)\s*(?P<c>//.*)?$')
ROUTE_THEIRS = re.compile(r'^s\.handle\(mux, "(?P<m>GET|POST|PATCH|PUT|DELETE) (?P<p>[^"]+)",\s*perm\.[A-Za-z]+,\s*(?P<h>s\.[A-Za-z0-9_]+)\)')


def key_of(line, rx):
    m = rx.match(line.strip())
    if not m:
        return None
    return (m.group("m"), m.group("p"))


def convert(line):
    """mux.HandleFunc("M /p", s.h) // c  ->  s.handle(mux, "M /p", perm.Authenticated, s.h) // c"""
    st = line.strip()
    m = ROUTE_OURS.match(st)
    if not m:
        return None
    cmt = (" " + m.group("c")) if m.group("c") else ""
    return f'\t\ts.handle(mux, "{m.group("m")} {m.group("p")}", perm.Authenticated, {m.group("h")}){cmt}'


def union_imports(ours, theirs):
    seen, res = set(), []
    for l in ours + theirs:
        t = l.strip()
        if not t or t in seen:
            continue
        seen.add(t)
        res.append(l)
    return res


stats = {}
while i < len(ls):
    if ls[i].startswith("<<<<<<<"):
        mid = next(j for j in range(i, len(ls)) if ls[j].startswith("======="))
        end = next(j for j in range(mid, len(ls)) if ls[j].startswith(">>>>>>>"))
        ours, theirs = ls[i + 1:mid], ls[mid + 1:end]
        out.extend(ls[pos:i])
        if k in (0, 1):
            res = union_imports(ours, theirs)
            stats[k] = f"import union ({len(res)})"
        elif k in (4, 5, 6, 7):
            theirs_keys = {key_of(l, ROUTE_THEIRS) for l in theirs}
            theirs_keys.discard(None)
            mine = [l for l in ours if key_of(l, ROUTE_OURS) and key_of(l, ROUTE_OURS) not in theirs_keys]
            extra = [convert(l) for l in mine]
            extra = [e for e in extra if e]
            res = theirs + ["\t\t// rotas do fork preservadas na forma perm-aware do base:"] + extra if extra else theirs
            stats[k] = f"theirs {len(theirs)} + minhas {len(extra)}"
        else:
            res = theirs
            stats[k] = f"theirs ({len(theirs)} linhas)"
        out.extend(res)
        pos = end + 1
        k += 1
        i = end + 1
    else:
        i += 1
out.extend(ls[pos:])
open(P, "w", encoding="utf-8", newline="").write("\n".join(out))
print(f"{P}: {k} hunks")
for kk in sorted(stats):
    print(f"  h{kk}: {stats[kk]}")