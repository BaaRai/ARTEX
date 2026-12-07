import re
import sys

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

P = "sandbox/docker.go"
s = open(P, encoding="utf-8").read()
ls = s.split("\n")
out, pos, k, i = [], 0, 0, 0


def fn(k, ours, theirs):
    if k == 0:      # campos de DockerConfig: união aditiva
        return ours + theirs
    if k == 1:      # proxyNeverList do base PRIMEIRO, cadeia de captura minha depois
        return theirs + ours
    if k == 2:      # as duas env do proxy
        return ours + theirs
    return ours     # hunk3: workerEnv (refactor meu) + as 3 vars python portadas abaixo


while i < len(ls):
    if ls[i].startswith("<<<<<<<"):
        mid = next(j for j in range(i, len(ls)) if ls[j].startswith("======="))
        end = next(j for j in range(mid, len(ls)) if ls[j].startswith(">>>>>>>"))
        out.extend(ls[pos:i])
        out.extend(fn(k, ls[i + 1:mid], ls[mid + 1:end]))
        pos = end + 1
        k += 1
        i = end + 1
    else:
        i += 1
out.extend(ls[pos:])
open(P, "w", encoding="utf-8", newline="").write("\n".join(out))
print(f"{P}: {k} hunks")

# ---- porta as env de Python do base para o workerEnv (refactor extraído) ------
s = open(P, encoding="utf-8").read()
anchor = '\t\t\t"TERM=xterm",\n'
assert anchor in s, "ancora TERM ausente"
if "PYTHONPYCACHEPREFIX=" not in s.split("workerSpec")[0]:
    s = s.replace(anchor, anchor +
                  '\t\t\t"PYTHONPYCACHEPREFIX=" + WorkerPycachePrefix,\n'
                  '\t\t\t"PYTHONDONTWRITEBYTECODE=1",\n'
                  '\t\t\t"PYTHONNOUSERSITE=1",\n', 1)
    open(P, "w", encoding="utf-8", newline="").write(s)
    print("sandbox/docker.go: PYTHONPYCACHEPREFIX/PYTHONDONTWRITEBYTECODE/PYTHONNOUSERSITE portados p/ workerEnv")