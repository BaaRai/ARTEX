import re
import subprocess
import sys

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

SYMS = ["effectiveProfileForAgent", "checkModelRoute", "isDefaultOllama", "globalPromptVars",
        "testGlobalProxy", "provCacheMu", "provByProfile", "provCacheGen"]


def grep(rev, pat):
    r = subprocess.run(["git", "grep", "-n", pat, rev, "--", "server/"], capture_output=True, text=True, encoding="utf-8")
    return [l for l in (r.stdout or "").split("\n") if l.strip()]


for s in SYMS:
    hits = {}
    for rev in ("HEAD", "MERGE_HEAD"):
        lines = grep(rev, rf"(func (\(s \*Server\) )?{s}\b|(var|const)\s+{s}\b|^\s*{s}\s)")
        hits[rev] = [re.sub(rf"^{rev}:server/", "", l)[:120] for l in lines][:4]
    print(f"== {s}")
    for rev, ls in hits.items():
        print(f"   {rev}: " + ("; ".join(ls) if ls else "(nenhum)"))

print("\n== pacotes transcript / llmrec ==")
r = subprocess.run(["git", "grep", "-n", "artex/transcript\"", "HEAD", "--", "server/server.go"], capture_output=True, text=True, encoding="utf-8")
print("HEAD server.go:", r.stdout.strip()[:200])
r = subprocess.run(["git", "grep", "-n", "artex/llmrec\"", "MERGE_HEAD", "--", "server/server.go"], capture_output=True, text=True, encoding="utf-8")
print("MERGE_HEAD server.go:", r.stdout.strip()[:200])