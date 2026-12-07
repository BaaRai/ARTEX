import re
import subprocess
import sys

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass


def show(rev, path):
    r = subprocess.run(["git", "show", f"{rev}:{path}"], capture_output=True, text=True, encoding="utf-8")
    return r.stdout.split("\n") if r.returncode == 0 else None


def add_import(path, imp):
    ls = open(path, encoding="utf-8").read().split("\n")
    i = next(k for k, l in enumerate(ls) if l.startswith("import ("))
    j = next(k for k in range(i, len(ls)) if ls[k].strip() == ")")
    body = [l.strip() for l in ls[i + 1:j] if l.strip()]
    paths = []
    for b in body:
        m = re.match(r'^(?:(\w+)\s+)?"([^"]+)"$', b)
        if m:
            paths.append(m.group(2))
    if imp in paths:
        print(f"  [skip] {path}: já tem {imp}")
        return
    is_std = lambda p: "." not in p.split("/")[0]
    std = sorted([p for p in paths if is_std(p)] + ([imp] if is_std(imp) else []), key=lambda s: s)
    thr = sorted([p for p in paths if not is_std(p)] + ([imp] if not is_std(imp) else []), key=lambda s: s)
    newb = ["import ("] + ['\t"' + s + '"' for s in std] + ([""] if thr else []) + ['\t"' + s + '"' for s in thr] + [")"]
    open(path, "w", encoding="utf-8", newline="").write("\n".join(ls[:i] + newb + ls[j + 1:]))
    print(f"  [ok] {path}: +{imp}")


# ---- setNoNewPrivsFn (só o lado linux) --------------------------------------
ls = show("HEAD", "server/execpriv_linux.go")
cur = open("server/execpriv_linux.go", encoding="utf-8").read()
if ls and "var setNoNewPrivsFn" not in cur:
    i = next((k for k, l in enumerate(ls) if l.startswith("var setNoNewPrivsFn")), None)
    if i is not None:
        s = i
        while s > 0 and ls[s - 1].lstrip().startswith("//"):
            s -= 1
        blk = ls[s:i + 1]
        curl = cur.split("\n")
        last_var = max((k for k, l in enumerate(curl) if l.startswith("var ")), default=None)
        at = (last_var + 1) if last_var is not None else next(k for k, l in enumerate(curl) if l.startswith("func "))
        curl = curl[:at] + blk + [""] + curl[at:]
        open("server/execpriv_linux.go", "w", encoding="utf-8", newline="").write("\n".join(curl))
        print(f"  [ok] execpriv_linux.go: setNoNewPrivsFn restaurado ({len(blk)} linhas)")
elif "var setNoNewPrivsFn" in cur:
    print("  [skip] execpriv_linux.go: já tem setNoNewPrivsFn")
else:
    print("  [!] HEAD não tem a declaração em execpriv_linux.go")

add_import("server/isolation_unix.go", "github.com/jackc/pgx/v5")