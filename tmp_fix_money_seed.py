"""Restaura o seed da regra money-write como função própria.

O merge trouxe a V5 do base (= regra "pipe into a shell") e a minha V5 (money
write ask-gate) ficou sem função: nada INSERIA mais a linha "[built-in] money
write". Solução: extrai o INSERT original de 457b5b60 para
seedBuiltInMoneyRule(), com chave de setting própria (a do base já usa
intercept_default_rules_v5), e chama no boot ANTES do syncBuiltInMoneyRule.
Os dois testes passam a chamar a nova função.
"""
import re
import subprocess
import sys

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

src = subprocess.run(["git", "show", "457b5b60:db/db.go"], capture_output=True, text=True, encoding="utf-8").stdout.split("\n")
i = next(k for k, l in enumerate(src) if l.startswith("func (d *DB) seedDefaultInterceptRulesV5()"))
j = i
while j < len(src) and src[j] != "}":
    j += 1
body = src[i:j + 1]
# renomeia + chave de setting própria + doc
body[0] = "func (d *DB) seedBuiltInMoneyRule() error {"
body = [l.replace('"intercept_default_rules_v5"', '"money_write_rule_seeded"') for l in body]
doc = [
    "// seedBuiltInMoneyRule insere o ask-gate de escrita de dinheiro (onda 7 T4) como",
    "// regra [built-in] comum: insert-if-absent POR NOME, prioridade 75 (abaixo dos denies",
    "// destrutivo/exfil 80/100). Era corpo da seedDefaultInterceptRulesV5; o merge trouxe a",
    "// V5 do base (regra \"pipe into a shell\") e esta regra ficou sem seeder, então nenhuma",
    "// instalação nova recebia a linha. Chave de setting própria porque a V5 do base usa",
    "// intercept_default_rules_v5.",
]
new_fn = doc + body

p = "db/db.go"
ls = open(p, encoding="utf-8").read().split("\n")
assert "func (d *DB) seedBuiltInMoneyRule(" not in "\n".join(ls), "já existe"
k = next(n for n, l in enumerate(ls) if l.startswith("func (d *DB) syncBuiltInMoneyRule()"))
s = k
while s > 0 and ls[s - 1].lstrip().startswith("//"):
    s -= 1
ls = ls[:s] + new_fn + [""] + ls[s:]
txt = "\n".join(ls)

# call site: antes do sync no boot
anchor = '\tif err := d.syncBuiltInMoneyRule(); err != nil {\n\t\treturn fmt.Errorf("sync intercept money-write rule: %w", err)\n\t}\n'
assert anchor in txt, "call site do sync não achado"
txt = txt.replace(anchor,
                 '\tif err := d.seedBuiltInMoneyRule(); err != nil {\n\t\treturn fmt.Errorf("seed intercept money-write rule: %w", err)\n\t}\n' + anchor, 1)
open(p, "w", encoding="utf-8", newline="").write(txt)
print("db/db.go: seedBuiltInMoneyRule criada (+doc) e chamada no boot antes do sync")

# ---- testes: usam a função própria ------------------------------------------
p = "db/intercept_rules_v5_test.go"
t = open(p, encoding="utf-8").read()
n1 = t.count("d.seedDefaultInterceptRulesV5()")
t = t.replace("d.seedDefaultInterceptRulesV5()", "d.seedBuiltInMoneyRule()")
t = t.replace("`DELETE FROM settings WHERE key='intercept_default_rules_v5'`",
              "`DELETE FROM settings WHERE key IN ('intercept_default_rules_v5', 'money_write_rule_seeded')`")
t = t.replace("`DELETE FROM settings WHERE key IN ('intercept_default_rules_v5', $1)`",
              "`DELETE FROM settings WHERE key IN ('intercept_default_rules_v5', 'money_write_rule_seeded', $1)`")
open(p, "w", encoding="utf-8", newline="").write(t)
print(f"db/intercept_rules_v5_test.go: {n1} chamadas trocadas + chaves de setting limpas")