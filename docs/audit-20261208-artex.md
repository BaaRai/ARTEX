# Auditoria completa do ARTEX — 2026-12-08 (fechamento da onda 17)

Escopo: a onda 17 inteira (achados A2/A6/A7/A8/A10/A11 da auditoria de 07/12 + runtime
fixes) **e** o fechamento dela — gate canônico, deploy #8, verify, smoke, drill, prune,
cobertura medida e três auditorias paralelas (docs/corpus, código, runtime), todas com
achados foldados em commit ainda na mesma noite. Tom da casa: todo número aqui foi medido
num comando que existe; ausência de achado numa frente é relatada como ausência.

**Veredito- headline**: os três auditores devolveram "sim, porém" / desvios todos
endereçáveis, e nenhum porém sobreviveu ao fechamento — o tree está commitado limpo em
`74fc006d`, o gate #20 foi FULL_GATE_GREEN (sandboxe2e PASSES=89), o deploy #8 passou
verify 12/12 e smoke inteiro em HTTP 200, e a única métrica nova já teve sua primeira
scrape real em produção (19 famílias / 60 amostras). O que ficou aberto é decisão de
operador ou semente de onda 18 (§6).

---

## 1. Auditoria de docs/corpus (F1–F10) — tudo corrigido em `89b7c5b0`

| # | Achado | Sev. | Desfecho |
|---|---|---|---|
| F1 | Onda 16 não existia em NENHUM ledger (grep em todo o corpus = zero hits) | Média-alta | Seção `## Onda 16` escrita no ledger com a tabela dos 6 commits de costura, gates #14–#16c e o deploy #8 morto no export |
| F2 | OPS §10 dizia "PR #1091 fica aberto" contra a própria medição A1 (fechado sem merge) | Média | Linha reescrita: fechado 07/12 10:55Z, unificação = merge direto onda 16 |
| F3 | CHANGELOG carregava off-by-one "2.866→2.506" | Média | Corrigido para 2.865 (wc -l medido em `git show b452dfc6:server/server.go`) |
| F4 | "88 PASS, zero regressão" sem RC — o rerun tinha RC=1 | Média | Bullet qualificado: o FAIL remanescente era da IMAGEM do worker; resolvedo pelo rebuild (e superado: gate #20 = PASSES=89) |
| F5 | Drill de restore rodou mas não virou registro no OPS; cadência não declarada | Média-baixa | OPS §3 ganhou a linha do drill medido (exit 0, 4.715s, contagens conferidas) + cadência mensal declarada |
| F6 | CONTEXT-sessao-Operador.md podre (para na onda 12) | Baixa | Banner "estado congelado 06/12" no topo apontando pro ledger vivo |
| F7 | Handoffs 13/14 sem marca de superseded | Baixa | Header SUPERSEDED nos dois (com o estado vivo referenciado) |
| F8 | `smoke_onda4.ps1`: o nome mente (carrega ondas 4+14+17) | Baixa | Nota de nome histórico no header; rename fica como decisão do operador |
| F9 | Logs de gate/deploy em %TEMP% sem regra de retenção | Baixa | Regra da casa no OPS §7: logs descartáveis, números vivem no ledger |
| F10 | Coluna "Prod lines" tem tolerância ±500 (≠ igualdade do register) | INFO | Sem ação — métricas diferentes, ambas documentadas; registrado pra não confundir em recount futuro |

O auditor também confirmou 1:1 tudo que CONFERE (registers exatos ao bit, budget
42.176/43.000, knobs×defaults, ADR-004×handler, 10 notas da triagem A8 amostradas —
nenhuma mente) edatou os 5 commits da onda (`04:29:52–04:30:16 -0300`).

## 2. Auditoria de código da onda 17 (M/B/C) — foldada em `f7091cae` + `14565524` + `985a740b`

Veredito do auditor: *"sim, porém — a onda 17 entrega o que promete nos cinco commits […]
os achados são todos de honestidade fino da camada de exposição e de precisão documental —
nenhum quebra mecânica nenhuma."* Os peròins, um a um:

| # | Achado | Desfecho |
|---|---|---|
| M1 | `artex_llm_est_cost_usd` emitia **zero mentiroso** p/ grupo não-preçado (contrato do cost_ledger: "unpriced, never a wrong number") | `artex_llm_priced{task,lane,model} 0\|1` + custo = soma só da parcela precificada; teste novo pina as duas fases (partial→0, fully→1) |
| M2 | Label set DUPLICADO quando a task troca de perfil no meio (GROUP BY inclui colunas de preço) | Merge por (lane,model) no handler: tokens somam, série única por label set, ordem determinística (sort); teste conta ocorrências = 1 |
| M3 | "The skip is never silent" valia p/ 7 de 9 famílias (traffic sem log; goals/intents com erro descartado → zero inventado) | Erros capturados, `[metrics]` logado, família pulada; TYPE/amostra com asserção de consistência no teste |
| B1 | TYPE de família ≠ nomes das amostras em 4 famílias + `_total` sem TYPE próprio | Um `# TYPE` por nome emitido; teste cobre a lista garantida + a condicional |
| B2 | Guard life-cycle ignora stub arquivado (sobrevive enquanto o stub viver) | Documentado nos dois lados (retention.go + OPS): arquivada restaura = run retomável; hard-delete destrava via FK CASCADE |
| B3 | `'failed'` vive na retenção mas é terminal no `db.IsTerminal` — leitor futuro "consertaria" e comeria memória de trabalho | Comentário nomeando o revive + **teste pinando o caso** (semente a2-failed sobrevive à poda de 45d) |
| B4 | ANALYZE cego nas 6 tabelas todo tick + condição morta | ANALYZE só das tabelas cujo DELETE rodou (map `pruned`); resíduo morto removido |
| B5 | "88 PASS" seco não reproduz de fora (87+6 skips no host do auditor) | Decomposto no CHANGELOG (RC do rerun nomeado) e superado pela medição do gate #20: **PASSES=89 SKIPS=4 RC=0** |
| C1 | Migration 0037 sem `IF NOT EXISTS` (única fora da convenção dos 12 siblings) | **Vindicada pela estrada**: o gate #19 provou que o replay parcial do migrate.go reexecuta a migração e o ALTER cru morre em "column already exists". Voltou com IF NOT EXISTS + os **9 bancos** unificados no checksum do disco (`ba4465d0…`); a saga EOL/checksum inteira está na observação 0007 e no ledger |
| C2 | Dois idiomatismos de escape convivendo (`promEsc` × `%q`) | `lid()` único para todo label |
| C3 | Asserções frouxas no teste novo (Contains em wsURL; i2-403 alegado sem assert) | Sufixo exato + leak-check do token estrangeiro + assert do i2-403 entre revogação e AgentDone |
| C4 | Janela cosida no nome (`artex_refusals_24h`) | Aceita e documentada no header do metrics.go (mudar a janela renomeia a família) |

Frentes sem achado (audiência de ausência do próprio auditor): promtext base correto
(HELP/TYPE antes das amostras, content-type pinado, 503 idêntico aos irmãos), move A10
**byte-exato re-medido** (356 linhas idênticas + exatamente 1 inserida), fakeSockDir
cobre o caso (limite 107 chars medido, fallback raiz do drive), knobs OPS×defaults×compose
correntes ponta a ponta.

## 3. Auditoria de runtime pós-deploy (A1–A12) — desvios corrigidos na hora

| # | Achado | Desfecho |
|---|---|---|
| A1 | **Três watchdogs de ação `shell` pausados desde 07/12 ~21:15Z** ("the session that authorized this command no longer exists") — safety-net de RAM mudo há ~16 h, justo durante um `go test -cover` de 45 min | Resume nos três; o `ram-watchdog` voltou a paused mesmo após resume ativo → **recriado verbatim** (novo id `aut_255cfa27…`, active, comando copiado). Hipótese registrada: autorização de ação shell morre com a sessão criadora — resume não re-autoriza; recreate vale até ESTA sessão morrer. **Semente de onda 18**: portar os watchdogs p/ ações `code` (sem modelo, sem sessão) |
| A2 | egress-guard com imagem órfã (container segurava imgid sem tag) + tag pré-fix + ponto cego do runbook (verify só comparava runner) | Rebuild + force-recreate: `d8efca53fba0` nos dois lados, healthy, enforce, 69 sufixos. **Checagem 7c** de paridade do guard entra no verify-deploy (`74fc006d`), com SKIP informativo no overlay Linux-only. Nuance: `.Created` herdado de camada em cache não prova staleness — BuildKit endereça por conteúdo |
| A3 | Containers node:24 aleatórios idle há 10 h | **Correção do briefing**: são os MCP filesystem servers do OpenCode (subiram com o daemon às 02:43–02:45Z) — mantidos, não são lixo |
| A4 | 4 famílias saíram SEM amostra na primeira scrape (refusals×3 + intercept_pending) | Zeros estruturais coerentes com os dados (0 refusals em 24h, 0 pendentes) — família declarada e vazia é promtext válido; registrado pra scraper futuro não sustar |
| A5 | Boot limpo: 37 linhas, zero error/panic/migration complaint, restarts=0, ~100 s (walk de 56,62 s em 1450 run-dirs = a pathology documentada, sem hang) | Confirmado — o "crash-loop" da manhã era imagem velha × banco migrado, não o sistema novo |
| A6 | Noise profile `aggressive` no log × `quiet` no env/config | Override via DB/UI documentado (OPS §2) — sem conflito novo |
| A7 | Zeros do boot prune são estruturais | side_question_sessions: as 1.426 linhas têm created_at = instante da migration 0037 (backfill DEFAULT now()) → primeira poda real só mordre ~22/01/2027, exatamente como o OPS promete; próximo tick ~09/12 12:49Z |
| A8 | "~28,5 GB recuperáveis; prune ainda não rodou" | Correção: o prune rodou ANTES da medição dele (16,97 GB; df bateu igual). Os 28,5 GB restantes = imagens velhas **taggeadas** + cache retido pela regra da casa → decisão de onda futura (nota: a próxima 4ª known-good derruba a 20261207, 8,62 GB) |
| A9 | Continuidade banco×docs | tasks=10 (7 vivas; `[manager] reloaded 7 task(s)` ✓), decision_ledger 7.645 (+1 vs drill ✓), llm_records 38.828 ✓, homônimo `artex_intercept` 0×13.470 (OPS verificada ✓), locks >1 h = **0** |
| A10 | Automações desde o deploy | Nenhuma disparou/errou antes da hora ✓; backup semanal `run_count=0` → 1º fire dom 13/12 07:00Z; t9-watch-v6 expira 10/12 (renew armado) |
| A11 | 0037 aplicada 09:36:46Z, `schema_migrations` 1..37 completa | Backfill confirmado: min(created_at) das side-questions coincide com o applied_at da migration |
| A12 | Paridade de imagens | artex/runner/worker/postgres ✓✓✓✓; guard agora ✓; **painel sem healthcheck no compose** (`health=none`) — estabilidade julgada por log/restarts/API. Semente de onda 18 |

## 4. Cobertura medida (08/12, `go test ./... -p 1 -cover`, RC=0, 36 pacotes)

Delta vs a auditoria de 07/12 (mesma métrica, container canônico, DSN real):

| Pacote | 07/12 | 08/12 | Δ | Nota |
|---|---|---|---|---|
| sharedbrowser | 36,3% | **37,6%** | +1,3 | Camada HTTP do proxy CDP coberta (A11); o núcleo CDP/arbitragem segue contando via e2e de sandbox — casos unitários próprios continuam na lista (recomendação #7 da auditor anterior, parcialmente paga) |
| server | 63,2% | **65,3%** | +2,1 | Testes novos de metrics/retention dentro |
| db | 67,2% | **67,7%** | +0,5 | |
| sandbox | 66,3% | **79,1%** | +12,8 | Medição desta vez com o suite docker completo disponível na perna |

Centos mantidos: cvss, quota, traffic/rewrite **100%**. Piano: cmd/artex 14,2%,
cmd/artex-runner 16,7% (mains — estrutural), exec-wrap 38,3%, hookvm 55,3%.
Núcleo: agent 80,8%, traffic 77,7%, mcphttp 78,8%, llmrec 79,7%, evidence 69,1%,
intercept 84,8%, validators 83,2%, knowledge 82,6%. Tabela completa no log da medição
(`%TEMP%\opencode\`, regra da casa: log é descartável, números vivem aqui).

## 5. Números do fechamento (referência rápida — história completa no ledger)

- **Commits**: `b452dfc6`…`74fc006d` (10 na onda: fix sandbox · A2 · A6+A10 · A11+smoke · docs/chore · correções de corpus · pós-auditoria de código · asserções TYPE · 0037+checksums · verify 7c)
- **Gates**: #17 morto de propósito (árvore móvel) · #18 RED (237 cascata de EOL/checksum) · #19 RED (replay parcial + split-brain de checksums) · **#20 FULL_GATE_GREEN** — buildvet OK (667 s), alltests RC=0/SKIPPED=0 (34 pacotes), sandboxe2e **RC=0 PASSES=89 SKIPS=4** (2442 s total)
- **Deploy #8**: DONE_DEPLOY 12:48Z, tag `artex:local-known-good-20261208` (bcacbbb92daf, 7,61 GB); **verify 12/12** (freshness baseline=`985a740b`, money stamp do operador preservado); **smoke inteiro HTTP200** — exports byte-idênticos aos da onda 15, `metrics=HTTP200 families=19 samples=60`, `worker_restart_policy=unless-stopped`
- **Drill de restore (A7)**: exit 0 em 4.715 s, contagens conferidas, registrado no OPS §3 com cadência mensal
- **Housekeeping**: prune 16,97 GB; known-goods = exatamente 3 tags; C: 563 GB livres
- **Observações de método logadas**: 0004 (seção de onda no commit de fechamento), 0005 (banco compartilhado outlives imagem velha), 0006 (verificar atividade antes de matar sessão), 0007 (checksum = bytes do disco)

## 6. O que fica aberto

**Só-do-operador** (inalterado): recarga Anthropic (perfis 1/5 sem crédito — cvss_vectors_scored 0/102 e refusals=0 decorrem disso), alvo da task 12 (CAIXA-6/kingss.bet, pausada de propósito com marcador), WIF+CVP até 15/12 (lembrete armado 13/12 09:00 BRT), push GitHub (base devolve 403; fork carrega a fila via PR).

**Sementes de onda 18** (engineering, prioridade sugerida):
1. Watchdogs shell → ações `code` (quebrar o ciclo morte-com-a-sessão; A1 provou que resume não re-autoriza e recreate só adia)
2. Healthcheck do painel no compose (A12: `health=none`; verify hoje julga por log)
3. Política p/ imagens velhas taggeadas (~20 GB reclaimable sem tocar em known-goods)
4. Renomear `smoke_onda4.ps1` (F8 — decisão do operador sobre a referência viva no ledger)
5. Casos unitários do núcleo do sharedbrowser (restante da recomendação #7 de 07/12)

**Primeiros fogos a conferir no próximo check-in (10:51 BRT)**: os três watchdogs
reativados/recriados devem ter fire registrado sem "session no longer exists" — se o
`ram-watchdog` recriado falhar de novo, a hipótese A1 vira certeza e a semente #1 vira
obrigatória.

---

## Adendo (2026-12/08, posterior): sementes executadas na onda 18

| Item | Status | Prova medida |
|---|---|---|
| S1 watchdogs vivos | **executada** | recreate verbatim ×3; fires reais: ram 11:50 `OK free=4.22 GB`, mailhog 11:46, ollama 11:36 `PROGRESS age=16.2min -> reset`. `resume` provadamente NÃO re-autoriza ação shell (obs 0008); conversão p/ ações `code` fica bloqueada (catálogo Code Mode sem tool shell) |
| S2 healthcheck | **executada** | compose artex (+runner já tinha); `/api/health` sem token/banco, start_period 180s; deploy #9 `(health: starting)` → `(healthy)` |
| S3 política de imagens | **executada** | OPS §7 regras a-d; 5 órfãs podadas (~0,56 GB); reclaimable 19,7 GB reclassificado = profundidade de rollback + cache de gate (não-lixo) |
| S4 rename smoke | **executada** | `smoke_painel.ps1` (git mv, 93%); smoke #9 rodou pelo caminho novo |
| S5 testes arbitragem | **executada** | 3 testes/5 casos c/ `Config.Now` injetável, zero sleep; SB RC=0 `-count=3`; cobertura: server 65,3%, db 67,7%, sandbox 79,1%, SB 37,6% |
| B4/A2 índices | **executada** | migration 0038; decision_ledger 98,96→**0,067 ms**, side_question_sessions 5,45→**0,031 ms** (Index Only Scan); asserção pg_indexes no teste de retenção |
| C1 (watchdog) | **fechada** pela S1 | — |

Números de fechamento: gate #21 FULL_GATE_GREEN (PASSES=89, 3166 s) · deploy #9 tag 20261208b (boot quente 7,9 s vs frio 56,6 s) · verify 9 exit 0 (incl. paridades×2 alinhadas via force-recreate — a 7c se provou no primeiro uso) · smoke tudo HTTP200 (pdf 10.739 B) · known-goods 20261207 podada (regra das 3).

---

*Relatório consolidado pelas três cadeiras (docs, código, runtime) + medições próprias de
fechamento. Ledger da onda: `docs/audit-20261206-pos-onda10.md` §Ondas 17 e 18. Auditorias
anteriores: `audit-20261207-artex.md` (achados A1–A11) e o ledger desde a onda 12.*