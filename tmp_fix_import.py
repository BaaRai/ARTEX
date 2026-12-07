import re
import sys

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

p = "agent/provider.go"
s = open(p, encoding="utf-8").read()
m = re.search(r"import \(\n(.*?)\n\)\n", s, re.S)
block = m.group(1)
if '"regexp"' in block:
    print("ja tem regexp")
else:
    lines = [l for l in block.split("\n") if l.strip()]
    std = [l for l in lines if "/" not in l]
    thr = [l for l in lines if "/" in l]
    std.append('\t"regexp"')
    key = lambda x: re.search(r'"([^"]+)"', x).group(1)
    std.sort(key=key)
    thr.sort(key=key)
    new = "\n".join(std + ([""] if thr else []) + thr)
    s = s[:m.start(1)] + new + s[m.end(1):]
    open(p, "w", encoding="utf-8", newline="").write(s)
    print("regexp adicionado ao import de agent/provider.go")