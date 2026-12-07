import re
import sys

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass


def resolve(p, fn):
    s = open(p, encoding="utf-8").read()
    ls = s.split("\n")
    out = []
    i = 0
    k = 0
    while i < len(ls):
        if ls[i].startswith("<<<<<<<"):
            mid = next(j for j in range(i, len(ls)) if ls[j].startswith("======="))
            end = next(j for j in range(mid, len(ls)) if ls[j].startswith(">>>>>>>"))
            ours, theirs = ls[i + 1:mid], ls[mid + 1:end]
            out.extend(fn(k, ours, theirs))
            k += 1
            i = end + 1
        else:
            out.append(ls[i])
            i += 1
    open(p, "w", encoding="utf-8", newline="").write("\n".join(out))
    left = sum(1 for l in out if l.startswith(("<<<<<<<", ">>>>>>>")))
    print(f"{p}: {k} hunks resolvidos, marcadores restantes={left}")


# ---- planner.go: proxy+CA+identidade (meu) E o ARTEX_TASK_ID (do base) -------
def planner(k, ours, theirs):
    assert len(ours) == 2 and len(theirs) == 2, (len(ours), len(theirs))
    line = ours[0]
    assert "bashToolEnv(" in line, line
    merged = line.replace(
        "bashToolEnv(ctx, p.proxyAddr, p.proxyCACert)",
        "append(bashToolEnv(ctx, p.proxyAddr, p.proxyCACert), taskEnv(taskID))", 1)
    keep_comment = ours[1]
    return [merged, keep_comment]


resolve("agent/planner.go", planner)


# ---- webfetch.go: config do base (checkRedirect dinâmico) + identidade minha --
def webfetch(k, ours, theirs):
    # ours = construct inline + bloco de identidade + NewWebFetch(fetchCfg)
    # theirs = construct com checkRedirect + NewWebFetch
    ident = [l for l in ours if l.strip().startswith("if scoped {")]
    assert ident, "bloco de identidade nao achado"
    start = next(i for i, l in enumerate(ours) if l.strip().startswith("if scoped {"))
    # o bloco termina na linha anterior a 'webFetch := actool.NewWebFetch'
    end = next(i for i, l in enumerate(ours) if l.strip().startswith("webFetch :="))
    block = ours[start:end]
    cfg = [l for l in theirs if "actool.WebFetchConfig{" in l]
    assert cfg, "config do base nao achada"
    newcfg = [cfg[0].replace("CheckRedirect: checkRedirect,", "CheckRedirect: checkRedirect,")]
    tail = [l for l in theirs if l.strip().startswith("webFetch :=")]
    return newcfg + block + tail


resolve("agent/webfetch.go", webfetch)


# ---- provider.go: hunk1 = os dois prelúdios; hunk2 = implementação do base ----
def provider(k, ours, theirs):
    if k == 0:
        # mantém o prelúdiode refusal-fallback (meu) e troca só a construção do
        # cliente pela do base (sessionHeader com opt-in de afinidade).
        idx = next(i for i, l in enumerate(ours) if l.strip().startswith("client, err :="))
        return ours[:idx] + theirs
    return theirs


resolve("agent/provider.go", provider)