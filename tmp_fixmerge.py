"""Conserta as seis derrubadas do merge: API do sidequestion, rand.IntN, pgx, url, yaml."""
import re
import sys

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass


def read(p):
    return open(p, encoding="utf-8").read()


def write(p, s):
    open(p, "w", encoding="utf-8", newline="").write(s)


def sub(p, old, new, must=True):
    s = read(p)
    if old not in s:
        print(f"  [skip] {p}: âncora não achada -> {old[:60]}")
        return False
    write(p, s.replace(old, new, 1))
    print(f"  [ok] {p}")
    return True


# ---- 1. sidequestion: expõe BuildRequest de volta (era API interna do base) ----
sig = None
for l in read("sidequestion/context.go").split("\n"):
    if l.startswith("func (b *contextBuilder) prepare("):
        sig = l.strip()
        break
print("assinatura de prepare:", (sig or "?")[:120])
helper = '''
// BuildRequest monta o CompletionRequest da side-question para snapshot sem fazer
// nenhuma chamada de LLM. Era API exportada antes do base mover a montagem para
// dentro de contextBuilder.prepare; os testes do fork (inclusive agent/noa_budget_
// alignment_test.go) dependem dela para medir a linha de admissão do contexto.
func BuildRequest(ctx context.Context, snap Snapshot, question string) (llm.CompletionRequest, error) {
	return (&contextBuilder{}).prepare(ctx, snap, question, ContextOptions{}, false)
}
'''
s = read("sidequestion/context.go")
if "func BuildRequest(" not in s:
    write("sidequestion/context.go", s.rstrip("\n") + "\n" + helper)
    print("  [ok] sidequestion/context.go: BuildRequest exportado")

sub("sidequestion/context_test.go",
    'req, err := BuildRequest(snap, nil, "progress?")',
    'req, err := BuildRequest(t.Context(), snap, "progress?")')
sub("agent/noa_budget_alignment_test.go",
    'sidequestion.BuildRequest(snap, nil, "status?")',
    'sidequestion.BuildRequest(t.Context(), snap, "status?")')

# ---- 2. rand.IntN -> rand.Intn (math/rand do toolchain aqui não tem IntN) -----
sub("db/company_scope_test.go", "rand.IntN(512)", "rand.Intn(512)")

# ---- 3..6. imports que faltam ------------------------------------------------
def ensure_import(path, imp):
    ls = read(path).split("\n")
    i = next(k for k, l in enumerate(ls) if l.startswith("import ("))
    j = next(k for k in range(i, len(ls)) if ls[k].strip() == ")")
    body = [l.strip() for l in ls[i + 1:j] if l.strip()]
    if any(f'"{imp}"' in b for b in body):
        print(f"  [skip] {path}: já tem {imp}")
        return
    is_std = lambda pth: "." not in pth.split("/")[0]
    key = lambda s: re.search(r'"([^"]+)"', s).group(1)
    seen = set()
    specs = []
    for b in body:
        m = re.match(r'^(?:(\w+)\s+)?"([^"]+)"$', b)
        if not m or m.group(2) in seen:
            continue
        seen.add(m.group(2))
        specs.append(('\t' + m.group(1) + ' "' + m.group(2) + '"') if m.group(1) else ('\t"' + m.group(2) + '"'))
    specs.append('\t"' + imp + '"')
    std = sorted([x for x in specs if is_std(key(x))], key=key)
    thr = sorted([x for x in specs if not is_std(key(x))], key=key)
    newb = ["import ("] + std + ([""] if thr else []) + thr + [")"]
    write(path, "\n".join(ls[:i] + newb + ls[j + 1:]))
    print(f"  [ok] {path}: +{imp}")


ensure_import("db/db.go", "github.com/jackc/pgx/v5")
ensure_import("config/config_test.go", "net/url")
ensure_import("sandbox/kube_chart_test.go", "gopkg.in/yaml.v3")