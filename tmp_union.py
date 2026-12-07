import sys

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass


def union(path):
    s = open(path, encoding="utf-8").read()
    out, i, lines = [], 0, s.split("\n")
    n_uni = 0
    while i < len(lines):
        if lines[i].startswith("<<<<<<<"):
            mid = next(j for j in range(i, len(lines)) if lines[j].startswith("======="))
            end = next(j for j in range(mid, len(lines)) if lines[j].startswith(">>>>>>>"))
            ours = lines[i + 1:mid]
            theirs = lines[mid + 1:end]
            # união: lados primeiros, preservando a ordem de cada um
            out.extend(ours)
            out.extend(theirs)
            n_uni += 1
            i = end + 1
        else:
            out.append(lines[i])
            i += 1
    open(path, "w", encoding="utf-8", newline="").write("\n".join(out))
    print(f"{path}: {n_uni} hunks unidos")


for p in sys.argv[1:]:
    union(p)