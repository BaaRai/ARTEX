import sys

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

for p in sys.argv[1:]:
    s = open(p, encoding="utf-8", errors="replace").read()
    lines = s.split("\n")
    print("=" * 20, p)
    i = 0
    while i < len(lines):
        if lines[i].startswith("<<<<<<<"):
            start = i
            mid = next(j for j in range(i, len(lines)) if lines[j].startswith("======="))
            end = next(j for j in range(mid, len(lines)) if lines[j].startswith(">>>>>>>"))
            print(f"--- hunk @@{start+1}: OURS({mid-start-1}) / THEIRS({end-mid-1})")
            for ln in lines[start + 1:mid]:
                print("  O| " + ln[:140])
            for ln in lines[mid + 1:end]:
                print("  T| " + ln[:140])
            i = end + 1
        else:
            i += 1