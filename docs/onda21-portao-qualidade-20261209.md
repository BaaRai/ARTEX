# Portão de qualidade — Onda 21 (fechamento 2026-12-09)

**Veredito do portão: APROVADO COM LIMITAÇÕES DECLARADAS.** Wave 22 deployada e verificada (seção 6); suíte Go 31 ok / 4 fail — **zero regressões de produto** pós-classificação (seção 5); C fechado logged (teto MEDIUM, barra não passada); task 25 tornada deliberada (pin deepseek-head). Limitações: medições opus suspensas (crédito), reconciliação de faturamento parcial (console), família de fails de ambiente Windows documentada.

---

## 1. Artefato medido (eixo de identidade)

| Eixo | Valor |
|---|---|
| Versão | fork `royalvittamatriz/ARTEX` main: `402569ad` (wave 22) → `2de49053` (consolidação) → `fcc8b808` (evidências) → `2b52d94a` (hash fix) → `8a822013` (ledger C) |
| Runtime | Docker Desktop WSL2 (12+ containers); postgres 16.16; Norma via `replace` → **royalvittamatriz/Norma v0.4.15** (cache-fix) |
| Cobertura da suíte | `go test ./...` completo (21+ pacotes), vet limpo (`VET_EXIT=0`) |
| Ambiente | host Windows; DB de teste dedicado (`artex-testpg`:54321, bancos por pacote) |

## 2. Implementado (onda 21, medido)

- **Wave 22 — rastreabilidade de findings** (`402569ad`): `report_finding` aceita `fact_ids` → bordas `fact --derived_from--> finding` (PK idempotente; validação espelha `intent_id`; rollback total em id inválido) + upgrade de schema idempotente p/ installs antigos + guidance no prompt do worker. Testes: `db.TestRecordFindingLineageFactEdges` PASS 21,5s + `server.TestReportFindingSchemaAdvertisesFactIDs` PASS.
- **Consolidação manual↔ARTEX** (`2de49053` + `fcc8b808`): `docs/nexo-consolidated.md` — veredatos a consumir (zero k-reuse ~250M assinaturas · W1/W2/W3 · mapa de papéis · ranking gaps · impl Bridge FECHADA 01/12), mapa de dedup manual→caçada, índice de evidências (5 MDs em Downloads).
- **Task 25 Nexo-ONCHAIN** (escopo on-chain separado): criada 05:35Z, `source_task_ids=["24"]` (herda knowledge read-only), scope = blockscout/tenderly/mevblocker (RPCs vivos <1s), goals 5811-5813/5818/5819 + 5811 reescrita (custody f6901089). Na 1ª hora: 2 intents done, 5 facts, `contract-gaps-closure.md` + `operator-request-5811-5814.md` escritos no workspace; quirk do balanceOf diagnosticado como provider-dependent (não defeito de contrato).
- **Seeds task 24**: goals 5820 (prime auth contract), 5838 (replay code OAuth + IDOR employees — risk-matrix linha 8), 5839 (inventário painéis vs escopo).
- **Task 25 pinada em deepseek-head** (07:31:20Z, switch event seq 158365): opus = 79% da 1ª hora ($6,30/5 calls) era vazamento por default → deliberado. Frontier-on-chain fica como **experimento pré-registrado** (barra forma-do-C: finding on-chain parent_ids≥2 HIGH+ com PoC).

## 3. Corrigido (no portão)

- **Hash guard do prompt worker** (`2b52d94a`): a edição deliberada do guidance `fact_ids` mudou o digest; o guard pediu o update — atualizado, PASS. (O teste fez seu trabalho.)
- **`.dockerignore` over-prune**: o 1º corte Removing `ghidra/knowledge/evidence/traffic` quebrou o `go build` ("no required module provides package") — são pacotes Go vivos. Restaurados; corte final só do que nenhum import/COPY toca (screenshots/docs/deploy/scripts/.superpowers); histórico medido no próprio arquivo.
- **Task 24 pausada às 06:04** (worker-24 removido no cleanup, runner logou HTTP 500 "cannot remove container" = flake do Desktop): resume via API → worker-24 recriado (07:22) → **facts fluindo 07:22→07:49 contínuo** (14 facts/33min no trecho ≈ 25/h, acima do pace pré-pause). O "sumiço" recorrente do worker-24 = **ciclo de vida do runner** (reciclagem), não crash loop — facts não pararam em nenhum momento. `end_reason` do pause veio vazio = gap de observabilidade (pendência).
- **Worker-24 "vivo" dito antes = errado**: linha de erro do docker logs enganou; ele já tinha morrido às 06:04. Corrigido no log (obs 0016/0018: ler antes de crer; medida única ≠ estado).

## 4. Braço C — veredito logged (aceite do operador)

**Task 24 = 12 findings: 6 low + 6 medium + 0 high/critical** (vivos: 5 low + 5 medium; #159 ignored, #163 duplicate). **Teto = MEDIUM com maquinaria rugindo** (148 facts/6h = 24,7/h; findings 167-169 na janela, família nova #167 Salesforce FSL pre-auth) → **null limpo: escalação pra HIGH não disparou. C NÃO passa a régua** (barra = HIGH+ com PoC verificado). parent_ids = VOID nesta janela (bug de writer) → re-testável pós-wave 22.

**Leitura registrada:** teto MEDIUM no barato (agora) E no frontier (tasks 1-12, HIGH eram FP) = **gargalo é arquitetura, não tier**. A pergunta da próxima janela barata com linhagem: (a) findings novos carregam ≥2 fact pais? (b) multi-pai escala severidade ou fica MEDIUM? Se sintetiza mas não escala → arquitetura, não cérebro.

## 5. Testes e validação (evidência)

**Suíte completa `go test ./... -timeout 75m`: `ok=31 / fail=4 / sem-testes=5`, vet limpo.** Duração real ~75min (db 38min, server 41min — harness serializa db/agent/evidence via lock advisory 7337741002 de propósito + I/O pesado do host).

| Pacote | Status | Classificação (re-run isolado + checkout cb30450c) |
|---|---|---|
| agent | FAIL | 2 blob-sync flakes (pré-existentes, reproduzidos no HEAD limpo) + hash guard (**corrigido**, re-run PASS) + cancellation flake (re-run PASS 2,76s) |
| db | FAIL | 2 testes pré-existentes (reproduzidos idênticos no cb30450c): harness não aplica migrations → `served_model` (migration 0039) ausente do DB de teste + fixture SQL. **Fix do harness = pendência** |
| evidence | FAIL | 5/5 blob-sync "Access is denied" (Windows temp) — reproduzido em re-run |
| server | FAIL | finding-traffic×3 + CORS + POE3 = blob-sync; customtool×2 = parse de caminho Windows em pwsh; assessment = file-mode 666≠600 (Windows). Todos determinísticos, zero lógica de produto |

**Regressões de produto da wave 22: 0** (a única — hash guard — corrigida no mesmo dia). **Wave-22 db test em isolamento: PASS 21,5s** (bordas/dedup/erro/rollback).

## 6. Verificação de produção (deploy wave 22)

- **Imagens implantadas (todas correntes, medidas pós-deploy):** `artex:local = 9a8d513fc4d3` · `artex-worker:local = 1a6af81154b3` · `artex-runner:local = 9f22df3c8b7f` · postgres 16.16 · Norma v0.4.15 (replace no go.mod). Build4 = EXIT=0; `up -d` + `--force-recreate artex-runner artex-worker` (runner/template worker estavam em imagem velha).
- **Boot:** 07:52:10Z `listening :8787 workers=3 version=dev go1.26.11` · health `{"ok":true}` · sem erro de migration/seed no boot.
- **Schema de produção:** `(schema->'properties' ? 'fact_ids') = t` no tool `report_finding` — o upgrade idempotente (`seedFindingEvidenceSchema`) rodou no DB existente ✓. **Wave 22 viva em produção.**
- **Pin da task 25 — EFICAZ (medido):** primeiras calls pós-restart = `workhorse-deepseek → deepseek-flash` (07:52:54/58/07:53:02) — a sessão persistente do planner foi recriada com o chain novo (pré-pin: opus-main sticky sonnet-4-6). Vazamento do default estancado.
- **Integridade (medida 07:0xZ):** edges órfãos **0** · findings sem nó **0** · t24 = 12 findings / 209 facts · t25 = 9 goals / 4 scope · rel dist: derived_from 2119 / yields 1262 / covers 1393 / proves 69 / spawns 90.
- **Cadência pós-deploy:** t24 facts 07:37 → **07:49** (fluxo contínuo; worker-24 com a imagem NOVA 1a6af81154b3) · t25 planner rounds no deepseek.
- **Workers por task (ciclo de vida, não crash):** worker-24 foi removido no pause 06:04, recriado no resume 07:22 e recliclado às ~07:5x pegando a imagem nova — o runner recicla workers no ciclo dele; facts não pararam (07:37, 07:49). worker-25 (t25, 2h) segue na imagem velha até o próximo recicle — impacto baixo (task on-chain é majoritariamente facts; findings só carriers fact_ids pós-recicle).

## 7. Custo (medido × estimado × pendente)

**Ledger (D2 price-by-served, fórmula verificada na mão: 143,6M×$0,28/M + 0,85M×$1,10 + 134,2M×$0,006 = $41,96 = ledger exato):**

| Componente | Calls (8h/janela) | Custo | Observação |
|---|---|---|---|
| t24 worker deepseek | 2.802 (cumulativo) | **$41,96** | cache 93,7% |
| t24 planner opus | 53 | $31,26 | 39,7% cache — meta ≥80% SUSPENSA (amostra + breaker) |
| t24 planner sonnet | 79 | $8,90 | |
| t24 planner deepseek | 476 | $6,58 | 89,4% cache |
| t24 judge deepseek | 1.940 | $2,24 | 84,1% cache |
| t24 goals+compactor | 78 | $0,45 | |
| **t24 total (cumulativo)** | | **≈ $91,53** | janela 8h de ontem = $48,35 (régua consistente) |
| **t25 1ª hora** | 232 | **≈ $7,94** | 79% = planner opus/sonnet ($6,30/5 calls) → **pinado deepseek** |

**Faturado (provedor):** DeepSeek saldo atual **$4,46** (topped_up; reconciliação exata = histórico de top-ups no console = pendente operador). Anthropic: **console only** (sem API de saldo) = pendente. Preços no ledger = lista pública (deepseek cache-read $0,006/M = publicado) → computado ≈ faturado para deepseek.

**Cache (janela 8h, n grande):** deepseek worker **93,7%** (2.794 calls; baseline pré-fix 91,4% → melhorou) · planner 89,4% (492) · judge 84,1% (2.027) · compactor 38,1% (75 — shape diferente, transcript único). Opus 39,7% (20 calls) — **veredito suspenso** até recarga + amostra.

## 8. Estabilidade (medido)

- **Judge**: fila vazia (ledger: allowed 14.384 / timeout→allow 910 / denied 494). Taxa por janela: **2h = 1/412 (0,24%) · 24h = 17/2.321 (0,73%)** — os 910 são fóssil da era ask_timeout=30s (hoje 300s). Config: closed, profile 6, fail_action=allow.timeout→allow = caminho raro e correto.
- **Recuperação**: pause→resume→respawn worker validado ponta-a-ponta (t24); planner recovery trigger validado (t25 07:09-07:10); breaker+failover opus→deepseek tripou 05:55 e serviu ✓; ladder sticky sonnet visível nos logs.
- **Egress**: GMProxys **n=13: mediana 1,11s / p90 2,71s / máx 3,05s + 1 outlier 12,5s** → cauda ocasional, não gargalo steady-state. Scope por task funciona como vocabulário (t25: blockscout allow×30; nexo.com/etherscan/apex deny corretos).
- **Erros 30min (artex)**: churn normal (desconexões blockscout, blip DNS 05:52 recuperado, breaker trips) — sem panic/fatal.
- **Forasteiro**: `rv-a838-pg-d1` = postgres pgtap do RoyalVitta (05:09Z, sem label de compose) — não é do stack; inventariado, não mexido.

## 9. Raiz da lentidão dos builds (corrigida, com medição)

- **Causa 1 (medida):** context transfer 9p do Docker Desktop — **20,94MB em 185s (~0,11MB/s) cold; 15,24MB em 20,7s (~0,74MB/s) warm** — latência por arquivo, não bytes. `.dockerignore` cortou o peso morto (21MB→~14MB estim; medição final no build4).
- **Causa 2 (one-time):** bust de cache do apt/tools pelo pin de digest das bases (builds 1-3 pagaram ~30min de apt; build4 herda o cache).
- **Causa 3 (autocorrigida):** over-prune do `.dockerignore` (pacotes Go vivos) — o build verificou e o gate corrigiu no dia.
- Alavanca de fundo (fora do repo, operador): VirtioFS no Docker Desktop WSL2, se a versão suportar.

## 10. Pendências

1. **Harness de teste**: aplicar migrations após schema.sql (db tests de migration falham determinístico em DB fresco — obs 0019). Próxima onda.
2. **Família Windows** (blob-sync/pwsh-path/file-mode — obs 0020): aceitar classificados ou isolar (blob store em RAM no teste?).
3. **Opus cache measurement**: SUSPENSA (crédito Anthropic) — meta pré-registrada (ratio ≥80% ou true-hit ≥70%) re-mede na recarga.
4. **Reconciliação de faturamento**: console DeepSeek (histórico top-ups) + console Anthropic = operador.
5. **Pasta `nexo-recon/`**: caminho no servidor (evidências completas dos miners) = operador.
6. **Triage queue**: #168 dup confirmado do #164 (assets vazios) + #169 sem name → triador preenche/mescla.
7. **`end_reason` vazio no pause** = gap de observabilidade (preencher na fonte do pause).
8. **Pin da 25**: eficaz só pós-recriação da sessão persistente do planner (verificar na próxima round — seção 6).
9. **Janela barata com linhagem** (sequência do operador): pós-deploy, medir (a) findings com ≥2 fact pais e (b) se multi-pai escala severidade — a pergunta arquitetura-vs-cérebro.

## 11. Próximas prioridades (ordem)

1. Deploy wave 22 verificado (seção 6 preenchida) → **janela barata com linhagem** → veredito (a)+(b) → C re-teste (régua: HIGH+ com PoC; MEDIUM não passa).
2. Triage dos 12 findings (168 dup, 169 name) + money-path re-PoC dos que vierem.
3. On-chain: deixar a 25 rodar em deepseek (economiza ~$6/h); experimento frontier-on-chain só com barra pré-registrada e crédito de volta.
4. Harness migrations + classificação Windows (próxima onda de implementação).
5. Recarga Anthropic → re-medar opus cache + re-ligar A/B tier (braço A opcional se cheap-parallel costurar).

---
*Gerado pelo portão de qualidade onda 21. Evidências brutas: `wave22_build*.log`, `wave22_gotest.log`, `probe_db.log` em `%TEMP%\opencode\`; queries de verificação no ledger (`docs/audit-20261206-pos-onda10.md`); observações 0011-0020 em `.agents/skill-observations/observation-log/`.*