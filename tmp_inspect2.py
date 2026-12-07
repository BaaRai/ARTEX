import sys

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass


def hunks(path):
    ls = open(path, encoding="utf-8").read().split("\n")
    res, i = [], 0
    while i < len(ls):
        if ls[i].startswith("<<<<<<<"):
            mid = next(k for k in range(i, len(ls)) if ls[k].startswith("======="))
            end = next(k for k in range(mid, len(ls)) if ls[k].startswith(">>>>>>>"))
            ctx_before = ls[max(0, i - 5):i]
            res.append((i + 1, ctx_before, ls[i + 1:mid], ls[mid + 1:end]))
            i = end + 1
        else:
            i += 1
    return res


for path, idxs in (("server/cost_ledger_test.go", ()), (".github/workflows/ci.yml", ()), ("server/server.go", (0, 1, 2)), ("skills/api-recon/reference.md", ()), ("docs/ARCHITECTURE.md", ())):
    hs = hunks(path)
    for n, (ln, before, ours, theirs) in enumerate(hs):
        if idxs and n not in idxs:
            continue
        print(f"===== {path} h{n} @linha {ln} (ours={len(ours)} theirs={len(theirs)})")
        for l in before:
            print(f"  ctx| {l}")
        if len(ours) <= 26:
            print("  -- OURS")
            for l in ours:
                print(f"  O| {l}")
        else:
            print("  -- OURS (truncado)")
            for l in ours[:13]:
                print(f"  O| {l}")
        if len(theirs) <= 26:
            print("  -- THEIRS")
            for l in theirs:
                print(f"  T| {l}")
        else:
            print(f"  -- THEIRS ({len(theirs)} linhas, só cabeça/cauda)")
            for l in theirs[:8]:
                print(f"  T| {l}")
            for l in theirs[-4:]:
                print(f"  T~| {l}")