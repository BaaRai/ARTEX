import sys

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

LIMIT = int(sys.argv[1])
for p in sys.argv[2:]:
    s = open(p, encoding="utf-8", errors="replace").read().split("\n")
    print("=" * 12, p)
    i = 0
    h = 0
    while i < len(s):
        if s[i].startswith("<<<<<<<"):
            mid = next(j for j in range(i, len(s)) if s[j].startswith("======="))
            end = next(j for j in range(mid, len(s)) if s[j].startswith(">>>>>>>"))
            h += 1
            print(f"-- hunk{h} @{i+1} ours={mid-i-1} theirs={end-mid-1}")
            for tag, body in (("O", s[i + 1:mid]), ("T", s[mid + 1:end])):
                for ln in body[:LIMIT]:
                    print(f" {tag}| {ln[:132]}")
                if len(body) > LIMIT:
                    print(f" {tag}|   …+{len(body)-LIMIT}")
            i = end + 1
        else:
            i += 1