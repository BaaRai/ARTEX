"""Restaura símbolos que o dedup removeu a mais e completa imports/campos do merge."""
import re
import subprocess
import sys

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass


def show(rev, path):
    r = subprocess.run(["git", "show", f"{rev}:{path}"], capture_output=True, text=True, encoding="utf-8")
    assert r.returncode == 0, (rev, path, r.stderr[:120])
    return r.stdout.split("\n")


def func_block(ls, needle):
    """bloco top-level: da linha de def (com doc colado em cima) até '}' na coluna 0."""
    i = next((k for k, l in enumerate(ls) if re.match(needle, l)), None)
    if i is None:
        return None
    s = i
    while s > 0 and ls[s - 1].lstrip().startswith("//"):
        s -= 1
    j = i + 1
    while j < len(ls) and ls[j] != "}":
        j += 1
    return "\n".join(ls[s:j + 1])


def var_block(ls, needle, closer=")"):
    i = next((k for k, l in enumerate(ls) if l.startswith(needle)), None)
    if i is None:
        return None
    s = i
    while s > 0 and ls[s - 1].lstrip().startswith("//"):
        s -= 1
    j = i + 1
    while j < len(ls) and ls[j] != closer:
        j += 1
    return "\n".join(ls[s:j + 1])


def append_block(path, block, anchor=None):
    ls = open(path, encoding="utf-8").read().split("\n")
    text = "\n\n" + block
    if anchor:
        idx = next((k for k, l in enumerate(ls) if anchor in l), None)
        if idx is not None:
            ls = ls[:idx] + text.split("\n") + ls[idx:]
            open(path, "w", encoding="utf-8", newline="").write("\n".join(ls))
            return "inserido antes de âncora"
    txt = "\n".join(ls).rstrip("\n") + "\n" + text + "\n"
    open(path, "w", encoding="utf-8", newline="").write(txt)
    return "anexado ao fim"


def ensure_import(path, imp):
    ls = open(path, encoding="utf-8").read().split("\n")
    body_start = next(k for k, l in enumerate(ls) if l.startswith("import ("))
    body_end = next(k for k in range(body_start, len(ls)) if ls[k].strip() == ")")
    body = ls[body_start + 1:body_end]
    if any(f'"{imp}"' in l for l in body):
        return False
    std = [l for l in body if "/" not in l.strip()]
    thr = [l for l in body if "/" in l.strip()]
    key = lambda l: re.search(r'"([^"]+)"', l).group(1) if '"' in l else l
    new = sorted(std + ['\t"' + imp + '"'] if "/" not in imp else std, key=key)
    thr = sorted(thr, key=key)
    ls = ls[:body_start + 1] + new + ([""] if thr else []) + thr + ls[body_end:]
    open(path, "w", encoding="utf-8", newline="").write("\n".join(ls))
    return True


report = []

# ---- effectiveProfileForAgent: veio do MEU llm_config.go --------------------
b = func_block(show("HEAD", "server/llm_config.go"), r"^func \(s \*Server\) effectiveProfileForAgent\(")
if b:
    report.append(("effectiveProfileForAgent -> server/llm_config.go", append_block("server/llm_config.go", b)))

# ---- checkModelRoute + isDefaultOllama: só existem no base ------------------
mh_mgmt = show("MERGE_HEAD", "server/server_mgmt.go")
for name, needle in (("checkModelRoute", r"^func \(s \*Server\) checkModelRoute\("),
                     ("isDefaultOllama", r"^func isDefaultOllama\(")):
    b = func_block(mh_mgmt, needle)
    if b:
        report.append((f"{name} -> server/server_mgmt.go", append_block("server/server_mgmt.go", b)))

# ---- globalPromptVars: o maior dos dois lados -------------------------------
cands = []
for rev in ("HEAD", "MERGE_HEAD"):
    b = var_block(show(rev, "server/server_mgmt.go"), "var globalPromptVars = ")
    if b:
        cands.append((len(b), rev, b))
if cands:
    cands.sort(reverse=True)
    biggest = cands[0][2]
    if not any(l.startswith("var globalPromptVars") for l in open("server/server_mgmt.go", encoding="utf-8")):
        report.append((f"globalPromptVars ({cands[0][1]}, {cands[0][0]}B; alternativa {[c[1] for c in cands[1:]]})",
                       append_block("server/server_mgmt.go", biggest)))

# ---- testGlobalProxy: só existe no base -------------------------------------
b = func_block(show("MERGE_HEAD", "server/server.go"), r"^func \(s \*Server\) testGlobalProxy\(")
if b:
    report.append(("testGlobalProxy -> server/server.go", append_block("server/server.go", b)))

# ---- campos do Server struct que o base introduziu --------------------------
mh_srv = show("MERGE_HEAD", "server/server.go")
fields = []
for k, l in enumerate(mh_srv):
    if re.match(r"^\t(provCacheMu|provByProfile|provCacheGen)\s", l):
        # leva o comentário logo acima, se houver
        s = k
        while s > 0 and mh_srv[s - 1].lstrip().startswith("//"):
            s -= 1
        blk = "\n".join(mh_srv[s:k + 1])
        if blk not in fields:
            fields.append(blk)
if fields:
    cur = open("server/server.go", encoding="utf-8").read().split("\n")
    st = next(k for k, l in enumerate(cur) if l.startswith("type Server struct {"))
    en = next(k for k in range(st, len(cur)) if cur[k] == "}")
    existing = "\n".join(cur[st:en + 1])
    to_add = [f for f in fields if f.split("\n")[-1].strip() not in existing]
    if to_add:
        cur = cur[:en] + ["\t\t// --- campos do merge (base) ---"] + [f for blk in to_add for f in blk.split("\n")] + cur[en:]
        open("server/server.go", "w", encoding="utf-8", newline="").write("\n".join(cur))
        report.append((f"campos Server struct (+{len(to_add)})", "inseridos"))

# ---- imports perdidos -------------------------------------------------------
for path, imps in (("server/server.go", ["github.com/Autumn-27/artex/llmrec", "github.com/Autumn-27/norma/transcript"]),
                   ("server/server_mgmt.go", ["path/filepath", "net/url", "github.com/Autumn-27/norma/llm"])):
    for imp in imps:
        if ensure_import(path, imp):
            report.append((f"import {imp} -> {path}", "adicionado"))

for what, how in report:
    print(f"  {what:<58} {how}")
print(f"total de restaurações: {len(report)}")