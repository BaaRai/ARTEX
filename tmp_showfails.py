import sys

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

TARGETS = ("TestPromptHygieneHashGuard", "TestMoneyWriteAskRuleSeeded", "TestMoneyWriteRuleBootSync")
path = sys.argv[1] if len(sys.argv) > 1 else r"C:\Users\Administrator\AppData\Local\Temp\opencode\gate16b_firsthalf.log"
ls = open(path, encoding="utf-8", errors="replace").read().split("\n")
for i, l in enumerate(ls):
    t = l.strip()
    if not (t.startswith("--- FAIL") or t.startswith("FAIL")):
        continue
    if any(x in t for x in TARGETS):
        print("==", t[:100])
        shown = 0
        for j in range(i + 1, min(len(ls), i + 40)):
            s = ls[j].rstrip()
            if not s.strip():
                continue
            if s.strip().startswith("--- ") and ("FAIL" in s or "PASS" in s) and s.strip() != t:
                break
            if s.startswith(("ok ", "FAIL\t", "FAIL ")):
                break
            print("   ", s.strip()[:200])
            shown += 1
            if shown >= 8:
                break
        print()