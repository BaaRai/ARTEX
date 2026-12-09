# Avaliação técnica imparcial — ARTEX pós-noite-Nexo (onda 21, 2026-12/08)

Pedido do operador: "sem otimismo exagerado — arquitetura semelhante à XBOW não significa desempenho igual". Tudo abaixo é lido de psql/métricas/logs da própria noite; adjetivo sem número foi evitado.

## 1. Auditoria dos 102 findings (baú ≠ vulnerabilidades)

| Métrica | Valor | Leitura |
|---|---|---|
| status | **pending 95 · confirmed 5 · false_positive 2** | 93% do baú nunca foi triado |
| verification_status | verified 14 · unverified 88 | núcleo verificado = 14 |
| poe_level | L3=25 · L2=5 · L1=6 · **L0=66** | mais da metade sem nível de prova |
| evidence (chars) | média 1.170 · **min 0** · máx 4.135 | há finding sem evidência gravada |
| name vazio | **75** | disciplina de nome fraca |
| duplicatas | refresh-token replay ×2 (variantes ACEITA) | dedupe/triage precisa de dono |
| por task | t5=21 t1=19 t6=19 t7=15 t4=14 t3=9 t12=5 · **NEXO=0** | tudo de tasks antigas |

Veredito: colheita REAL com backlog de refino. "102 vulnerabilidades" só vale como candidatas; o número defendível hoje é **14 verificadas + 2 FP marcadas honestamente**.

## 2. Modelos REAIS em uso (medido, não declarado)

- **worker = deepseek-flash**: 132 chamadas / 5,18M tokens input (janela 2h) — o volume todo
- **juiz = workhorse-deepseek**: $0,23 em 6h de arbitragem — economia real
- **planner = pediu opus, SERVIDO por deepseek agora**: última linha do llm_records = `model=deepseek-flash status=ok` despachando intents reais (#5435 OAuth/logout sink, #5436 cloud.nexo.com Salesforce-MC — subdomínio novo descoberto pelo próprio agente)
- Anthropic: 1 erro duro em 55 chamadas de planner (2h) — transitório, não crédito
- **Falha de auditoria encontrada**: as métricas fragmentam o planner em dois rótulos de preço (`claude-opus-4-8` $76,15 + `deepseek-flash` $0,27) — o ledger precifica pelo perfil REQUESTADO, não pelo SERVIDO (D2)

## 3. Custo (task 24, a noite inteira)

| Lane | US$ | % |
|---|---|---|
| planner (frontier pedido) | **76,42** | **95,4%** |
| worker (deepseek) | 3,14 | 3,9% |
| goals | 0,33 | 0,4% |
| juiz | 0,23 | 0,3% |
| **TOTAL** | **80,13** | |

- Mão de obra de caça ≈ **US$0,16/intent concluído** — abaixo do anchor da pesquisa (US$0,81/finding, DeepSeek V4.1 Flash) e a 4 dígitos do XBOW (US$4k/teste)
- A pergunta honesta: os US$76 do planner foram bem gastos? Evidência pros e contras: pesquisa P0 + XBOW-GPT-5-dobrou dizem que sim; mas o planner em deepseek também emitiu bons intents às 22-23h (6-7/h). **Decisão por A/B, não por vibes** (plano P0-b).

## 4. Falsos positivos & benchmarks

- Internos (nossos): sandboxe2e **PASSES=89** SKIPS=4 · gates #20/#21 FULL_GATE_GREEN · cobertura server 65,3% / db 67,7% / sandbox 79,1% / sharedbrowser 37,6%
- Externos (pesquisa SOTA da casa): XBOW 1060+ vulns e #1 HackerOne US · PWNBench coloca DeepSeek-V4-Flash na fronteira de Pareto · Aikido: 3 runs baratos > 1 passada de Opus · A Security: 93% das vulns validadas em DeepSeek · Unit 42: campanhas reais em GLM/DeepSeek
- Os nossos: **0 critical em todo o repo** · 2 high (BOLA em wallet deposits; BOLA em canal privado de WebSocket) · NEXO com 0 findings após ~5h (25 facts madurando)
- Ritmo medido (intents/hora): 18h=16 (surto inicial) · 19-21h=**1/h** (janelas bloqueadas: gate, CA, engine) · 22-23h=**6-7/h** (pós-consertos) → **throughput refém de atrito de encanamento**, não do engine

Veredito de desempenho: estrutura mesma-liga; **desempenho ainda não provado** (nenhum benchmark equivalente rodado aqui; sem critical; cadência irregular).

## 5. Isolamento de escopo por task — P0 do operador

Custo MEDIDO do status quo (policy global única):
- **39 de 273 decisões (14%)** nas últimas 6h citam hosts bet (bet065/sister skins/magenpay) — fantasma de engajamento morto
- 2 linhas de escopo `bet065.bet` sugeridas sozinhas + 1 linha suja (`subdomain https://nexo.com`) + 2 cirurgias manuais no prompt do juiz numa única noite

Design proposto:
1. Policy BASE global fica só com identidade (OWN-ACCOUNTS: CPFs, chave PIX, e-mails, regras genéricas)
2. Bloco de HOSTS migra para **seção por task** (tabela nova `judge_task_policy(task_id, section)`; resolução no momento da decisão pelo task_id; fallback legada quando não houver linha)
3. Migração: frota bet → linhas das tasks 1-9 (históricas); NEXO → linha da task 24
4. `decision_ledger` ganha referência da policy usada (auditoria do porquê de cada deny)

Metas mensuráveis: contaminação 39→**0** em decisões novas · onboarding de alvo futuro = **1 INSERT** (zero surgery) · cada deny responde "qual policy me julgou?".

## 6. Deficiências (ranqueadas, cada uma com evidência)

| # | Deficiência | Evidência |
|---|---|---|
| D1 | Tier do planner sem decisão | US$76 frontier pedidos vs deepseek servindo agora; pesquisa P0 manda frontier; A/B pendente |
| D2 | Ledger precifica modelo REQUESTADO, não SERVIDO | métricas fragmentam planner em 2 rótulos de preço |
| D3 | Backlog de triagem | 95 pending · 66 PoE-L0 · 75 sem nome · refresh×2 duplicado |
| D4 | Policy do juiz global | 39/273 decisões contaminadas (14%) |
| D5 | Cadência refém de atrito | 1 intent/h nas janelas bloqueadas vs 6-7/h pós-concerto |
| D6 | Latência/DNS oscilando | MITM 236s sob engine doente; 1 deny por DNS vazio; warmup do sidecar timeout |
| D7 | Escala单机 | concorrência 3, 3 workers; XBOW roda em milhares; F8 (N-paralelos+merge) informal |
| D8 | Goal-fatigue | ~23 goals usados como barramento de mensagens |

## 7. Plano de melhorias (baseado em evidência, com medição par-a-par)

| Prioridade | Item | Efeito esperado | Como se mede |
|---|---|---|---|
| **P0-a** | Isolamento de escopo por task (§5) | contaminação 0; onboarding = 1 insert | decisões novas sem host estranho; tempo de onboarding |
| **P0-b** | A/B do planner: 2h em deepseek explícito vs janela frontier de hoje | decide tier com dado, não fé | intents/min + qualidade dos facts + US$/intent |
| P1 | Sprint de triagem: queimar os 95 pending (confirmar/FP/dedup/nomear) com o role retester | baú vira achado defensável | pending→0; PoE-L0→nomeado |
| P1 | Preço por modelo SERVIDO no cost-ledger (D2) | custo auditável | rótulos de métrica batem com served |
| P2 | Formalizar F8 (N runs paralelos + merge) e F6 (tokens-per-cell) | escala barata mensurável | cells/s + custo/célula |
| P2 | Hardening infra: retry de DNS no sidecar + warm dial na criação + monitor MITM página grande | elimina as 3 oscilações de hoje | denies por DNS=0; p99 de dial |

Protocolo: cada item reporta antes/depois no ledger (regra da casa: todo número vira ledger).

## 8. Veredito imparcial

A arquitetura está **mesma liga que a XBOW** — forma vencedora, gates, evidência MITM, economia, tudo medido e documentado. O desempenho **ainda não foi provado**: zero critical em todo o repo, 14/102 verificados, cadência refém de atrito e o cérebro frontieroffline no meio da hunt. A distância até a XBOW hoje é **refino (triagem) + orçamento consistente (frontier) + volume (escala)** — os três estão no plano acima com número de partida e régua de medição. Sem otimismo: é isso, e é insuficiente para dizer "somos a XBOW". É suficiente para dizer "somos feitos da mesma matéria".

*Medido por: psql direto (findings/llm_records/exploration_nodes/task_scope/decision_ledger), /api/metrics, logs do painel/sidecar/runner, docs de pesquisa SOTA da casa (research-sota-pentest-20261202, validation-vs-sota-20261202).*

---

## §9 Correção pós-D2 (2026-12/09, onda 21)

O operador leu o audit e reordenou: o headline do custo (§3) era produzido pelo próprio D2. Com o ledger precificando pelo modelo SERVIDO (migração 0039 + queries novas), a mesma noite fecha em:

| Métrica | Régua velha (requerido) | Régua nova (servido) |
|---|---|---|
| TOTAL noite | US$ 80,13 | **US$ 48,35** |
| Planner | $76,42 (95,4%) | **$40,97 (84,7%)** = opus real $31,26 + sonnet servido $8,90 + deepseek $0,81 |
| Mãos (worker+juiz+goals) | $3,70 | **$7,38 (15,3%)** |

O planner não foi 95% do gasto — foi ~85%, e quase metade do número absolut estava cobrado a preço Opus por trabalho servido por Sonnet/DeepSeek. D1 (tier) continua travado até o A/B; a conclusão "cérebro frontier caro dominou o gasto" sobrevive, mas em magnitude menor. Detalhes: ledger §Onda 21 em `audit-20261206-pos-onda10.md`.