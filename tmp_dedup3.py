"""Resuelve los 'redeclared' que sobran: para cada par com corpo DIFERENTE escolhe
qual copia fica usando proveniencia (HEAD=meu fork, MERGE_HEAD=base upstream).

Regra:
  - simbolo igual nos dois lados            -> fica o de *_api.go/llm_config.go (estrutura)
  - mudou só no base                        -> fica a copia do base (server.go/_mgmt.go)
  - mudou só no meu fork                    -> fica a do meu arquivo extraido
  - mudou nos dois                          -> fica a maior e o par vai pro relatorio
"""
import os
import re
import subprocess
import sys

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

APPLY = "--apply" in sys.argv
PKG = "server"


def build_errors():
    r = subprocess.run(["go", "build", "-gcflags=-e", "./" + PKG + "/"], capture_output=True, text=True, encoding="utf-8")
    txt = (r.stdout or "") + (r.stderr or "")
    pairs, pending = [], {}
    for line in txt.split("\n"):
        # forma A (duas linhas): "server\x.go:N:C: sym redeclared in this block"
        m = re.match(r"^server[\\/]([\w.]+\.go):(\d+):\d+: ([\w.]+) redeclared in this block$", line.strip())
        if m:
            pending[m.group(3)] = (m.group(1), int(m.group(2)))
            continue
        m = re.match(r"^server[\\/]([\w.]+\.go):(\d+):\d+: other declaration of ([\w.]+)$", line.strip())
        if m:
            sym = m.group(3)
            first = pending.pop(sym, None)
            if first:
                pairs.append((first[0], first[1], sym, m.group(1), int(m.group(2))))
            continue
        # forma B (uma linha): "... method Server.loadLLMConfig already declared at server\llm_config.go:298:18"
        m = re.match(r"^server[\\/]([\w.]+\.go):(\d+):\d+: (?:method [\w*.]+\.)?([\w.]+) already declared at server[\\/]([\w.]+\.go):(\d+)", line.strip())
        if m:
            sym = m.group(3).split(".")[-1]
            pairs.append((m.group(1), int(m.group(2)), sym, m.group(4), int(m.group(5))))
            continue
        m = re.match(r"^server[\\/]([\w.]+\.go):(\d+):\d+: ([\w.]+) redeclared", line.strip())
        if m:
            pending.setdefault(m.group(3), (m.group(1), int(m.group(2))))
    return txt, pairs


def norm(t):
    t = re.sub(r"//.*", "", t)
    return re.sub(r"\s+", " ", t).strip()


def block_of(lines, start_line, sym):
    """extrai o bloco top-level que comeca em start_line (1-based) até a primeira '}' na coluna 0."""
    n = len(lines)
    i = max(0, min(start_line - 1, n - 1))
    steps = 0
    while i < n and not re.match(r"^(func|type|var|const)\b", lines[i]):
        i += 1
        steps += 1
        if steps > 6 or i >= n:
            return None, None
    # sobe comentários de documentação
    s = i
    while s > 0 and lines[s - 1].lstrip().startswith("//"):
        s -= 1
    j = i + 1
    while j < n and lines[j] != "}":
        j += 1
    e = min(j + 1, n - 1)
    if e <= s:
        return None, None
    return s, e


txt, blocks = build_errors()
if not blocks:
    print("nenhum 'declared' parseado; dump do build:")
    print(txt[:800])
    sys.exit(0)

cache = {}


def file_lines(rev, path):
    key = (rev, path)
    if key not in cache:
        r = subprocess.run(["git", "show", f"{rev}:{PKG}/{path}"], capture_output=True, text=True, encoding="utf-8")
        cache[key] = r.stdout.split("\n") if r.returncode == 0 else None
    return cache[key]


work = {}


def work_lines(path):
    if path not in work:
        p = os.path.join(PKG, path)
        work[path] = open(p, encoding="utf-8").read().split("\n") if os.path.exists(p) else None
    return work[path]


decisions = []
for f1, l1, sym, f2, l2 in blocks:
    a_work, b_work = work_lines(f1), work_lines(f2)
    ra = block_of(a_work, int(l1), sym)
    rb = block_of(b_work, int(l2), sym)
    if ra[0] is None or rb[0] is None:
        decisions.append((sym, "?", "?", "bloco não encontrado (linhas fora do arquivo desse lado)"))
        continue
    ta = "\n".join(a_work[ra[0]:ra[1] + 1])
    tb = "\n".join(b_work[rb[0]:rb[1] + 1])
    same_now = norm(ta) == norm(tb)

    def side_lines(rev, fname, start):
        ls = file_lines(rev, fname)
        if ls is None:
            return None
        s, e = block_of(ls, start, sym)
        return None if s is None else "\n".join(ls[s:e + 1])

    a_head = side_lines("HEAD", f1, int(l1))
    b_head = side_lines("HEAD", f2, int(l2))
    a_mh = side_lines("MERGE_HEAD", f1, int(l1))
    b_mh = side_lines("MERGE_HEAD", f2, int(l2))

    a_changed = a_head is not None and a_mh is not None and norm(a_head) != norm(a_mh)
    b_changed = b_head is not None and b_mh is not None and norm(b_head) != norm(b_mh)
    a_only = a_head is not None and b_head is None      # símbolo só existe no meu fork
    b_only = b_head is None and a_head is not None

    if same_now:
        # iguais agora: fica a cópia da estrutura extraída (*_api.go / llm_config.go)
        pref = {f1: (0 if f1.endswith("_api.go") else 1), f2: (0 if f2.endswith("_api.go") else 1)}
        keep = f1 if pref[f1] <= pref[f2] else f2
        why = "idênticas -> fica a estrutura extraída"
    elif b_head is None and a_head is not None:
        keep, why = f1, "símbolo só existe no meu fork (base não tem)"
    elif a_head is None and b_head is not None:
        keep, why = f2, "símbolo só existe no base"
    else:
        # os dois lados evoluíram e os corpos divergem: fica a cópia MAIOR (heurística
        # registrada na auditoria como revisão manual pendente) e, empatando, a da
        # estrutura extraída.
        la, lb = len(norm(ta)), len(norm(tb))
        if la > lb or (la == lb and f1.endswith("_api.go") and not f2.endswith("_api.go")):
            keep, why = f1, f"divergentes -> fica a maior ({la}B vs {lb}B) [REVISAR]"
        elif lb > la or (la == lb and f2.endswith("_api.go") and not f1.endswith("_api.go")):
            keep, why = f2, f"divergentes -> fica a maior ({lb}B vs {la}B) [REVISAR]"
        else:
            keep, why = (f1 if f1.endswith("_api.go") else f2), f"divergentes e empates -> estrutura extraída [REVISAR]"
    drop = f2 if keep == f1 else f1
    dstart = int(l2) if drop == f2 else int(l1)
    decisions.append((sym, keep, drop, why))
    if APPLY:
        tgt = work_lines(drop)
        s, e = block_of(tgt, dstart, sym)
        del tgt[s:e + 1]
        txtout = "\n".join(tgt)
        while "\n\n\n\n" in txtout:
            txtout = txtout.replace("\n\n\n\n", "\n\n\n")
        open(os.path.join(PKG, drop), "w", encoding="utf-8", newline="").write(txtout)
        work[drop] = tgt
        cache.clear()

print(f"pares resolvidos: {len(decisions)}")
for sym, keep, drop, why in decisions:
    print(f"  {sym:<32} fica {keep:<24} sai {drop:<24} {why}")