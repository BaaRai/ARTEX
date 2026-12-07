import re
import sys

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass


def resolve(p, fn):
    s = open(p, encoding="utf-8").read()
    ls = s.split("\n")
    out, pos, k = [], 0, 0
    i = 0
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
    open(p, "w", encoding="utf-8", newline="").write("\n".join(out))
    left = sum(1 for l in out if l.startswith(("<<<<<<<", ">>>>>>>")))
    print(f"{p}: {k} hunks, marcadores={left}")


# ---- enrich: identidade minha + bloco de política do base --------------------
def enrich(k, ours, theirs):
    ident = [l for l in ours if "ApplyTargetIdentity" in l or "ApplyAssessmentUserAgent" in l][0]
    body = [l for l in theirs if not ("ApplyAssessmentUserAgent" in l or "ApplyTargetIdentity" in l)]
    return [ident] + body


resolve("enrich/enrich.go", enrich)


# ---- llmpool: as DUAS regras de failover valem ------------------------------
def pool(k, ours, theirs):
    if k == 0:
        return [
            "\t// pollute the run's termination diagnosis. Never on a plain 400 either: a",
            "\t// malformed or over-long request fails identically everywhere. Duas exceções",
            "\t// falham over: provedor com saldo esgotado reportando 400 em vez de 402",
            "\t// (quota.IsQuotaExhaustedMessage — esta chave está morta enquanto outra",
            "\t// atende o mesmo pedido) e recusa de conteúdo/segurança do provedor",
            "\t// (isContentPolicyRefusal — outro modelo pode aceitar o mesmo pedido).",
        ]
    return [
        "\t\t// Recusa de conteúdo/segurança (ex.: OpenAI cyber_policy) NÃO é \"idêntica em",
        "\t\t// todo lugar\": um modelo de fallback que não recusa pode bem aceitar o mesmo",
        "\t\t// pedido, então falha over para ele. Saldo esgotado disfarçado de 400 também",
        "\t\t// (esta chave está morta; outra atende). Malformed/over-long 400 continua não.",
        "\t\treturn quota.IsQuotaExhaustedMessage(err.Error()) || isContentPolicyRefusal(err)",
    ]


resolve("llmpool/pool.go", pool)


# ---- sandbox/policy.go: campos de struct aditivas dos dois lados -------------
resolve("sandbox/policy.go", lambda k, o, t: o + t)

# ---- cmd/artex-runner: o base extraiu buildBackend(); meu wiring vai pra lá ---
resolve("cmd/artex-runner/main.go", lambda k, o, t: t)

p = "cmd/artex-runner/main.go"
s = open(p, encoding="utf-8").read()
anchor = '\t\t\tTaskDNS:           parseDNSList(os.Getenv("ARTEX_TASK_DNS")),\n'
assert anchor in s, "ancora TaskDNS ausente"
if "MainNet:" not in s:
    s = s.replace(anchor, anchor +
                  '\t\t\tMainNet:         envOr(sandbox.EnvMainNet, ""),\n'
                  '\t\t\tCaptureUpstream: envOr(sandbox.EnvCaptureUpstream, ""),\n', 1)
    open(p, "w", encoding="utf-8", newline="").write(s)
    print("runner: MainNet/CaptureUpstream portados para buildBackend()")