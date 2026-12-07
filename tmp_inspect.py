import re
import sys

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

# ---- cutUTF8 duplicada: fica a de task_assessments.go (tem guarda maxBytes<=0)
p = "db/users.go"
ls = open(p, encoding="utf-8").read().split("\n")
start = next(i for i, l in enumerate(ls) if l.startswith("func cutUTF8("))
doc = start
while doc > 0 and ls[doc - 1].startswith("//"):
    doc -= 1
end = next(j for j in range(start, len(ls)) if ls[j] == "}")
del ls[doc:end + 1]
# apaga linha em branco dupla que sobrou
while "\n\n\n" in "\n".join(ls):
    txt = "\n".join(ls)
    txt = txt.replace("\n\n\n", "\n\n")
    ls = txt.split("\n")
open(p, "w", encoding="utf-8", newline="").write("\n".join(ls))
print(f"{p}: cutUTF8 local removida (fica a de task_assessments.go)")


def show(path, idx, nctx=0):
    ls = open(path, encoding="utf-8").read().split("\n")
    i = 0
    n = 0
    while i < len(ls):
        if ls[i].startswith("<<<<<<<"):
            mid = next(k for k in range(i, len(ls)) if ls[k].startswith("======="))
            end = next(k for k in range(mid, len(ls)) if ls[k].startswith(">>>>>>>"))
            if n == idx:
                print(f"===== {path} h{n} @linha {i+1}")
                for l in ls[max(0, i - nctx):i]:
                    print(f"  ctx| {l}")
                print("  -- OURS")
                for l in ls[i + 1:mid]:
                    print(f"  O| {l}")
                print("  -- THEIRS")
                for l in ls[mid + 1:end]:
                    print(f"  T| {l}")
                return
            n += 1
            i = end + 1
        else:
            i += 1


show("server/cost_ledger_test.go", 0)
show("server/cost_ledger_test.go", 1)
show("server/task_llm_rotation_test.go", 0)
show("server/customtool.go", 0, 2)
show(".github/workflows/ci.yml", 0, 2)