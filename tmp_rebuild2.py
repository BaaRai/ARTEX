import re
import subprocess
import sys

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass


def stage(path, n):
    r = subprocess.run(["git", "show", f":{n}:{path}"], capture_output=True, text=True, encoding="utf-8")
    assert r.returncode == 0, (path, n, r.stderr[:150])
    return r.stdout


def funcs_of(src):
    """devolve {nome: texto_do_bloco} para funcs top-level de um arquivo Go."""
    ls = src.split("\n")
    res = {}
    i = 0
    while i < len(ls):
        m = re.match(r"^func (?:\([^)]*\) )?([A-Za-z_]\w*)", ls[i])
        if not m:
            i += 1
            continue
        s = i
        while s > 0 and ls[s - 1].startswith("//"):
            s -= 1
        j = i
        depth = 0
        seen_any = False
        while j < len(ls):
            depth += ls[j].count("{") - ls[j].count("}")
            if "{" in ls[j]:
                seen_any = True
            if seen_any and depth <= 0:
                break
            j += 1
        res[m.group(1)] = "\n".join(ls[s:j + 1])
        i = j + 1
    return res


def imports_of(src):
    ls = src.split("\n")
    specs = []
    i = 0
    while i < len(ls):
        if ls[i].startswith("import ("):
            j = next(k for k in range(i, len(ls)) if ls[k].strip() == ")")
            specs += [x.strip() for x in ls[i + 1:j] if x.strip()]
            i = j + 1
        elif re.match(r'^import\s+"', ls[i]):
            specs.append(ls[i].strip())
            i += 1
        else:
            i += 1
    return specs


for P, keep_theirs, append_mine in (
    ("server/cost_ledger_test.go", True, True),
    ("agent/provider_proxy_test.go", True, True),
):
    tf, of = funcs_of(stage(P, 3)), funcs_of(stage(P, 2))
    specs, seen = [], set()
    for s in imports_of(stage(P, 3)) + imports_of(stage(P, 2)):
        key = re.search(r'"([^"]+)"', s).group(1)
        if key in seen:
            continue
        seen.add(key)
        specs.append(s)
    std = sorted((s for s in specs if "/" not in re.search(r'"([^"]+)"', s).group(1)),
                 key=lambda s: re.search(r'"([^"]+)"', s).group(1))
    thr = sorted((s for s in specs if "/" in re.search(r'"([^"]+)"', s).group(1)),
                 key=lambda s: re.search(r'"([^"]+)"', s).group(1))
    block = ["import ("] + ["\t" + s for s in std] + ([""] + ["\t" + s for s in thr] if thr else []) + [")"]
    body = []
    if keep_theirs:
        body += [tf[n] for n in tf]
    if append_mine:
        body += [of[n] for n in of if n not in tf]
    open(P, "w", encoding="utf-8", newline="").write("package " + P.split("/")[1] + "\n\n" + "\n".join(block) + "\n\n" + "\n\n".join(body) + "\n")
    print(f"{P}: base={len(tf)} funcs, minhas novas={[n for n in of if n not in tf]}")