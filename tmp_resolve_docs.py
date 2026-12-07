import sys

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass


def walk(path):
    s = open(path, encoding="utf-8").read()
    ls = s.split("\n")
    out, pos, k, i = [], 0, 0, 0
    while i < len(ls):
        if ls[i].startswith("<<<<<<<"):
            mid = next(j for j in range(i, len(ls)) if ls[j].startswith("======="))
            end = next(j for j in range(mid, len(ls)) if ls[j].startswith(">>>>>>>"))
            out.extend(ls[pos:i])
            out.extend(FN(k, ls[i + 1:mid], ls[mid + 1:end]))
            pos = end + 1
            k += 1
            i = end + 1
        else:
            i += 1
    out.extend(ls[pos:])
    open(path, "w", encoding="utf-8", newline="").write("\n".join(out))
    print(f"{path}: {k} hunks")


def seen_dedup(ours, theirs):
    seen, res = set(), []
    for l in ours + theirs:
        t = l.strip()
        if t and t in seen:
            continue
        res.append(l)
        if t:
            seen.add(t)
    return res


# CHANGELOG: as duas colunas de entradas convivem (minhas + do base)
def changelog_fn(k, o, t):
    return seen_dedup(o, t)


walk("CHANGELOG.md")
FN = changelog_fn

# README: o texto do base é o estado atual do registry/release
def readme_fn(k, o, t):
    return t


FN = readme_fn
walk("README.md")

# ARCHITECTURE: minha tabela de pacotes é a completa/medida (onda 15)
def arch_fn(k, o, t):
    return o


FN = arch_fn
walk("docs/ARCHITECTURE.md")

# skills/api-recon/reference.md: conteudo identicos nos dois lados
def ref_fn(k, o, t):
    return t


FN = ref_fn
walk("skills/api-recon/reference.md")