import re
import subprocess
import sys

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

P = "agent/provider_proxy_test.go"


def stage(n):
    r = subprocess.run(["git", "show", f":{n}:{P}"], capture_output=True, text=True, encoding="utf-8")
    assert r.returncode == 0, r.stderr[:200]
    return r.stdout


def parse(src):
    """devolve (specs_import, [blocos_top_level]) — blocos = (nome, texto)."""
    ls = src.split("\n")
    imp_specs, funcs = [], []
    i = 0
    while i < len(ls):
        l = ls[i]
        if l.startswith("import ("):
            j = next(k for k in range(i, len(ls)) if ls[k].strip() == ")")
            imp_specs += [x.strip() for x in ls[i + 1:j] if x.strip()]
            i = j + 1
            continue
        m = re.match(r"^import\s+\"([^\"]+)\"", l)
        if m:
            imp_specs.append('"%s"' % m.group(1))
            i += 1
            continue
        if re.match(r"^(func|type|var|const)\b", l):
            # sobe comentários que documentam o bloco
            s = i
            while s > 0 and ls[s - 1].startswith("//"):
                s -= 1
            j = i
            depth = 0
            started = False
            while j < len(ls):
                depth += ls[j].count("{") - ls[j].count("}")
                if "{" in ls[j]:
                    started = True
                if started and depth <= 0 and not ls[j].endswith("{"):
                    break
                if not started and j > i and ls[j] == "" :
                    break
                j += 1
            name_m = re.search(r"^(?:func|type|var|const)\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)", l)
            funcs.append((name_m.group(1) if name_m else f"anon{i}", "\n".join(ls[s:j + 1])))
            i = j + 1
            continue
        i += 1
    return imp_specs, funcs


ours_specs, ours_funcs = parse(stage(2))
theirs_specs, theirs_funcs = parse(stage(3))

seen = set()
merged_specs, merged_funcs = [], []
for spec in ours_specs + theirs_specs:
    path = re.search(r'"([^"]+)"', spec)
    key = path.group(1) if path else spec
    if key in seen:
        continue
    seen.add(key)
    merged_specs.append(spec)

names_seen = set()
for name, body in ours_funcs + theirs_funcs:
    if name in names_seen:
        continue
    names_seen.add(name)
    merged_funcs.append((name, body))

stdlib = sorted(s for s in merged_specs if "/" not in re.search(r'"([^"]+)"', s).group(1))
third = sorted(s for s in merged_specs if "/" in re.search(r'"([^"]+)"', s).group(1))
block = ["import ("] + ["\t" + s for s in stdlib]
if third:
    block += [""] + ["\t" + s for s in third]
block.append(")")

out = "package agent\n\n" + "\n".join(block) + "\n\n" + "\n\n".join(b for _, b in merged_funcs) + "\n"
open(P, "w", encoding="utf-8", newline="").write(out)
print(f"{P}: {len(merged_funcs)} funções (ours={len(ours_funcs)} theirs={len(theirs_funcs)}), imports={len(stdlib)+len(third)}")
print("funções:", ", ".join(sorted(n for n, _ in merged_funcs)))