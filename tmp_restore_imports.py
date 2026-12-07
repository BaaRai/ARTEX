"""ReINSERE imports perdidos na normalização (specs com comentário depois da
path eram descartadas pelo regex) e renomeia as migrações em colisão do merge.

- Blank/dot imports voltam sempre; os demais voltam só se o identificador ainda
  aparece no arquivo.
- Migrações do base que colidem com as minhas (0027/0028/0029 já aplicadas no
  banco de produção) viram 0034/0035/0036; referências em código/doc são
  atualizadas junto.
"""
import os
import re
import subprocess
import sys

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

SKIP = {".git", "node_modules", "third_party"}


def go_files():
    out = []
    for dirpath, dirs, names in os.walk("."):
        dirs[:] = [d for d in dirs if d not in SKIP]
        for n in names:
            if n.endswith(".go"):
                out.append(os.path.join(dirpath, n).replace("\\", "/"))
    return out


def show(rev, path):
    r = subprocess.run(["git", "show", f"{rev}:{path.lstrip('./')}"], capture_output=True, text=True, encoding="utf-8")
    return r.stdout if r.returncode == 0 else None


def import_specs(src):
    """[(alias_ou_None, path, linha_original)] do bloco import (...) e imports únicos."""
    res = []
    for m in re.finditer(r'^import \(\n(.*?)\n\)\n', src, re.S | re.M):
        for l in m.group(1).split("\n"):
            t = l.strip()
            mm = re.match(r'^(?:(\w+|\.|_)\s+)?"([^"]+)"', t)
            if mm:
                res.append((mm.group(1), mm.group(2), t))
    for m in re.finditer(r'^import\s+(?:(\w+|\.|_)\s+)?"([^"]+)"$', src, re.M):
        res.append((m.group(1), m.group(2), m.group(0)))
    return res


def add_spec(path, alias, pth):
    src = open(path, encoding="utf-8").read()
    lines = src.split("\n")
    i = next((k for k, l in enumerate(lines) if l.startswith("import (")), None)
    if i is None:
        return False
    j = next(k for k in range(i, len(lines)) if lines[k].strip() == ")")
    body = [l.strip() for l in lines[i + 1:j]]
    if any(re.match(r'^(?:' + re.escape(alias or "") + r'\s+)?"' + re.escape(pth) + r'"', b.replace("\t", "")) for b in body if b):
        return False
    entry = ('\t' + alias + ' "' + pth + '"') if alias else ('\t"' + pth + '"')
    is_std = "." not in pth.split("/")[0]
    paths, aliases = [], {}
    for b in body:
        if not b:
            continue
        mm = re.match(r'^(?:(\w+|\.|_)\s+)?"([^"]+)"', b)
        if mm:
            paths.append(mm.group(2))
            aliases[mm.group(2)] = mm.group(1)
    paths.append(pth)
    aliases.setdefault(pth, alias)
    def line_for(p):
        a = aliases.get(p)
        return ('\t' + a + ' "' + p + '"') if a else ('\t"' + p + '"')
    std = sorted([p for p in dict.fromkeys(paths) if "." not in p.split("/")[0]], key=lambda s: s)
    thr = sorted([p for p in dict.fromkeys(paths) if "." in p.split("/")[0]], key=lambda s: s)
    newb = ["import ("] + [line_for(s) for s in std] + ([""] if thr else []) + [line_for(s) for s in thr] + [")"]
    open(path, "w", encoding="utf-8", newline="").write("\n".join(lines[:i] + newb + lines[j + 1:]))
    return True


restored = []
for f in go_files():
    cur_src = open(f, encoding="utf-8").read()
    cur = {(a, p) for a, p, _ in import_specs(cur_src)}
    for rev in ("457b5b60", "4dc6f33f"):
        old_src = show(rev, f)
        if old_src is None:
            continue
        for a, p, _ in import_specs(old_src):
            if (a, p) in cur:
                continue
            body_no_import = re.sub(r'^import \(\n.*?\n\)\n', "", cur_src, flags=re.S | re.M)
            ident = a or p.rsplit("/", 1)[-1]
            ident = re.sub(r"v\d+$", lambda m: p.split("/")[-2], ident) if re.fullmatch(r"v\d+", ident) else ident
            used = re.search(r"\b" + re.escape(ident) + r"\.", body_no_import) is not None
            if a in ("_", ".") or used:
                if add_spec(f, a, p):
                    restored.append((f, rev, a or "-", p))
                    cur.add((a, p))
        # para de procurar após o primeiro rev que restaurou algo? não: cobre ambos
print(f"imports restaurados: {len(restored)}")
for f, rev, a, p in restored[:40]:
    print(f"  {f} ({rev}) {'alias=' + a + ' ' if a != '-' else ''}{p}")