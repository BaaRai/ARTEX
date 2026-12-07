import re
import sys

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass


def blocks(s):
    ls = s.split("\n")
    out, i = [], 0
    while i < len(ls):
        if ls[i].startswith("<<<<<<<"):
            mid = next(j for j in range(i, len(ls)) if ls[j].startswith("======="))
            end = next(j for j in range(mid, len(ls)) if ls[j].startswith(">>>>>>>"))
            out.append((i, mid, end, ls[i + 1:mid], ls[mid + 1:end]))
            i = end + 1
        else:
            i += 1
    return ls, out


def resolve(p, fn):
    s = open(p, encoding="utf-8").read()
    ls, bl = blocks(s)
    seg, k, pos = [], 0, 0
    for b in bl:
        if b is None:
            continue
        start, mid, end, ours, theirs = b
        seg.extend(ls[pos:start])
        seg.extend(fn(k, ours, theirs))
        pos = end + 1
        k += 1
    seg.extend(ls[pos:])
    open(p, "w", encoding="utf-8", newline="").write("\n".join(seg))
    left = sum(1 for l in seg if l.startswith(("<<<<<<<", ">>>>>>>")))
    print(f"{p}: {k} hunks, marcadores={left}")


def split_imports(body):
    """devolve (specs_raw, resto_do_corpo) — specs são as linhas de import cruas."""
    txt = "\n".join(body)
    m = re.search(r"(?ms)^import \(\n(.*?)^\)\n?", txt)
    if not m:
        m2 = re.search(r"(?m)^import ([^\n(]+)\n", txt)
        if m2:
            return [m2.group(1)], txt[: m2.start()] + txt[m2.end():]
        return [], txt
    specs = [l for l in m.group(1).split("\n") if l.strip()]
    rest = (txt[: m.start()] + txt[m.end():]).strip("\n")
    return specs, rest


def merge_import_test(p):
    def fn(k, ours, theirs):
        so, ro = split_imports(ours)
        st, rt = split_imports(theirs)
        seen, merged = set(), []
        for spec in so + st:
            key = spec.strip()
            path = re.search(r'"([^"]+)"', key)
            key2 = path.group(1) if path else key
            if key2 in seen:
                continue
            seen.add(key2)
            merged.append(spec)
        # agrupa: stdlib primeiro, resto depois (gofmt vai arrumar a ordem)
        merged.sort(key=lambda s: (0 if '"' + re.search(r'"([^"]+)"', s).group(1).split("/")[0] == '""' else 1,
                                   re.search(r'"([^"]+)"', s).group(1)))
        head = ["import ("] + merged + [")"]
        body = (ro.rstrip("\n") + "\n\n" + rt.lstrip("\n")).strip("\n")
        return head + [""] + body.split("\n")

    resolve(p, fn)


merge_import_test("agent/provider_proxy_test.go")


# ---- worker.go: mesma união do planner (proxy+CA+identidade E o task id) -----
def worker(k, ours, theirs):
    line = ours[0]
    assert "bashToolEnv(" in line, line
    return [line.replace("bashToolEnv(ctx, w.proxyAddr, w.proxyCACert)",
                         "append(bashToolEnv(ctx, w.proxyAddr, w.proxyCACert), taskEnv(taskID))")]


resolve("agent/worker.go", worker)


# ---- provider_quota_test.go: o lado meu era vazio → fica o do base -----------
resolve("agent/provider_quota_test.go", lambda k, o, t: t)

# ---- agent/tools.go: o split sobrevive (funções vivem em tools_overview.go) --
resolve("agent/tools.go", lambda k, o, t: o)

# ---- tools_overview.go: importa as duas modernizações do base (min builtin) --
p = "agent/tools_overview.go"
s = open(p, encoding="utf-8").read()
before = s
s = s.replace("""	perSource := relatedOverviewTotalTextRunes / sourceCount
	if perSource > relatedOverviewMaxTextPerSource {
		perSource = relatedOverviewMaxTextPerSource
	}""", "	perSource := min(relatedOverviewTotalTextRunes/sourceCount, relatedOverviewMaxTextPerSource)")
s = s.replace("""	limit := fieldLimit
	if limit > b.remaining {
		limit = b.remaining
	}""", "	limit := min(fieldLimit, b.remaining)")
open(p, "w", encoding="utf-8", newline="").write(s)
print("tools_overview.go: modernizacoes min() aplicadas =", s != before)