import sys

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

path = sys.argv[1]
which = sys.argv[2] if len(sys.argv) > 2 else "O"   # O=ours, T=theirs
limit = int(sys.argv[3]) if len(sys.argv) > 3 else 25

s = open(path, encoding="utf-8", errors="replace").read().split("\n")
i = 0
h = 0
while i < len(s):
    if s[i].startswith("<<<<<<<"):
        mid = next(j for j in range(i, len(s)) if s[j].startswith("======="))
        end = next(j for j in range(mid, len(s)) if s[j].startswith(">>>>>>>"))
        h += 1
        body = s[i + 1:mid] if which == "O" else s[mid + 1:end]
        print(f"--- hunk {h} @@{i+1} {which} ({len(body)} linhas) ---")
        for ln in body[:limit]:
            print("  | " + ln[:150])
        if len(body) > limit:
            print(f"  … +{len(body)-limit}")
        i = end + 1
    else:
        i += 1