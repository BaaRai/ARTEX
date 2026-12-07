import os
import sys

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass


def blocks(s):
    ls = s.split("\n")
    out = []
    i = 0
    while i < len(ls):
        if ls[i].startswith("<<<<<<<"):
            mid = next(j for j in range(i, len(ls)) if ls[j].startswith("======="))
            end = next(j for j in range(mid, len(ls)) if ls[j].startswith(">>>>>>>"))
            out.append((i, mid, end, ls[i + 1:mid], ls[mid + 1:end]))
            i = end + 1
        else:
            out.append(None)
            i += 1
    return ls, out


def rebuild(p, chooser):
    """chooser(idx, ours, theirs) -> list of lines (or None to keep markers)."""
    s = open(p, encoding="utf-8").read()
    ls, bl = blocks(s)
    res = []
    k = -1
    i = 0
    while i < len(ls):
        b = bl[i] if i < len(bl) else None
        if b is None or b is False:
            res.append(ls[i])
            i += 1
            continue
        start, mid, end, ours, theirs = b
        k += 1
        res.extend(chooser(k, ours, theirs))
        i = end + 1
    # reconstrói preservando as linhas fora dos hunks
    out = []
    i = 0
    k = -1
    # refazer de forma simples: percorre e emite
    idx = 0
    seg_start = 0
    for b in bl:
        if b is None:
            continue
        start, mid, end, ours, theirs = b
        k += 1
        out.extend(ls[seg_start:start])
        out.extend(chooser(k, ours, theirs))
        seg_start = end + 1
    out.extend(ls[seg_start:])
    open(p, "w", encoding="utf-8", newline="").write("\n".join(out))
    print(f"{p}: resolvido ({k+1} hunks)")


# ---- db/secrets.go: as duas colunas novas convivem --------------------------
def secrets(k, ours, theirs):
    # ours = [comentário, decl colTaskAssessCreds, append(... colTaskAssessCreds ...)]
    # theirs = [append(... colProxyPoolAddress ...)]
    mine_append = ours[-1]
    # insere a coluna do base antes da minha na mesma lista
    assert "colProxyPoolAddress" in theirs[0] and "colTaskAssessCreds" in mine_append
    merged = theirs[0].replace(", colTaskAssessCreds}", ", colProxyPoolAddress, colTaskAssessCreds}") \
        if ", colTaskAssessCreds}" in theirs[0] else \
        theirs[0].replace("colProxyPoolAddress}", "colProxyPoolAddress, colTaskAssessCreds}")
    return ours[:-1] + [merged]


rebuild("db/secrets.go", secrets)


# ---- sandbox/types.go: constantes aditivas dos dois lados -------------------
def consts(k, ours, theirs):
    return ours + [""] + theirs


rebuild("sandbox/types.go", consts)


# ---- traffic/hookvm/vm_test.go: fica o teto escalado (mede em vez de pular) --
def hookvm(k, ours, theirs):
    return ours


rebuild("traffic/hookvm/vm_test.go", hookvm)

for f in ("traffic/hookvm/race_on_test.go", "traffic/hookvm/race_off_test.go"):
    if os.path.exists(f):
        os.remove(f)
        print("removido (ficou sem uso):", f)