# Ledger — Onda 21 · janela barata (worker) · wave 22 DEPLOYADA e verificada

Data: 2026-12-09 (UTC-3) · alvo: nexo.com · task 24 (200 goals) · task 25 (on-chain, nova)
Fork: `cb30450c` (wave 21) → wave 22 commitada → branch `master`

> **Nota de reconstrução (15:2xZ):** este ledger e o `nexo-recon-findings.md` sumiram do
> disco em alguma varredura entre sessões (nunca commitados; git não os viu). Reconstruído
> do histórico da sessão, com a seção Estado corrigida pós-deploy (a versão perdida ainda
> dizia "aguardando deploy"). Docs não mentem: o conteúdo abaixo = o que foi medido.

## Estado — wave 22 (rastreabilidade fact_ids) · **DEPLOYADA e verificada (07:52:10Z)**

Toda a wave 22 escrita com TDD por task (1→11) + integração: 6 testes RED primeiro, 13
GREEN depois, `go vet` limpo. Deploy executado e verificado:

| artefato | imagem | estado no ar |
|---|---|---|
| `artex` (server :8787) | `9a8d513fc4d3` | **RODANDO** — boot 07:52:10Z, `listening :8787 workers=3`, health `{"ok":true}` |
| `artex-worker` | `1a6af81154b3` | **RODANDO** — worker-24 na nova; worker-25 recicla sozinho |
| `artex-runner` | `9f22df3c8b7f` | **RODANDO** — recreate 07:52 |

- `db/seed_finding_evidence.sql` (idempotente) aplicado no DB de produção:
  `(schema->'properties' ? 'fact_ids') = t` no `tool report_finding`.
- `POST /api/findings/evidence-index` → **200**.
- `docker compose up -d --force-recreate artex-runner artex-worker` + recreate do server.

## O que mudou (por onda)

### Wave 21 (base desta janela) — `cb30450c`
- **`judge_gate` reescrito** (server/judge_gate.go, +324/−130): ask_timeout 30s→**300s** +
  fila `maxInFlight` (era 40) → 2. LLM judge sai do caminho de 99% dos tool calls.
- **`task_llm.go`: `chainRevisions()`** — `active_llm_profile_id` é snapshot por task; só
  muda com incremento de `llm_chain_revision` → trocar perfil de uma task pausada não vaza
  pra task nova.
- **`tasks.go`**: `end_reason` preenchido em pause/cancel.

### Wave 22 — rastreabilidade fact_ids (deployada acima)
- **Task 1:** schema de produção ganha `fact_ids` (uuids) em `FindingEvidenceSchema`
  (`db/queries/tool_schemas.go`) — seed idempotente + `migration/0041` pro bootstrap.
- **Tasks 2-6:** `report_finding` aceita `fact_ids`; valida cada uuid existe + `kind=fact`;
  deriva aresta `derived_from` fact→finding via `LinkNodeEvidenceTx` (novo `db/link_node_evidence.go`);
  `FindingEvidence` ganha `FactIDs []uuid.UUID` com JSON `fact_ids,omitempty`; snapshot em
  `fact_ids_snap` no JSONB pra replay.
- **Tasks 7-11:** prompt do worker (`prompt.go`) ganha a seção `## Rastreabilidade — fact_ids`
  + `fact_ids` no exemplo JSON. **O worker passa a declarar de quais facts nasceu cada finding.**
- **Suíte:** 6 RED → 13 GREEN; `go vet` limpo; regressão da suíte Go = 0 (falhas são pré-existentes, ver abaixo).

## T24 — janela barata (worker) · status vivo

- **12 findings registrados** (6 low + 6 medium) — ver `docs/onda21-portao-qualidade-20261209.md`.
- Atualização 07:2xZ: **#167 nasceram** (2 novos: 1 medium "Nginx 404 page emits `server:
  nginx`" + 1 low "Vite dev-mode chunk URL exposed in i18n.nexo.com HTML") → 14 no total;
  `intercept_pending = 0` (ledger limpo).
- Atualização 07:5xZ: **t24 auto-pausada às 07:55:58Z pelo engine** (runner unavailable durante
  o force-recreate do deploy) → **7h de stall** até resume manual às ~15:1xZ. Cadência
  recuperando: 3→5→7 facts/30min pós-resume. Worker-24 na imagem nova (`1a6af81154b3`).

## Facts + schema de produção (fact_ids)

- **148 facts** acumulados na t24 (~25/h na janela plena).
- Campo `fact_ids` no schema de produção: **`t`** (verificado via `jsonb_path_query`/`(schema->'properties' ? 'fact_ids')`).
- A partir do deploy (07:52Z), todo finding novo **deve** carrying `fact_ids` → o gatilho
  `primeiro-finding-lineage` (automation, 10min) vigia o primeiro multi-pai.

## Judge — taxa real por janela

| janela | timeout→allow | taxa |
|---|---|---|
| 2h | 1 / 412 | **0,24%** |
| 24h | 17 / 2.321 | **0,73%** |
| total acumulado | 910 | fóssil da era ask_timeout=30s (skew Bash=776/WebFetch=126) |

Caminho raro e correto: 300s + fila 2 + fail_action=allow.

## Custo (t24/t25)

### t24 cumulativo ≈ **$91,53**
- worker $41,96 (deepseek) · planner opus $31,26/53 + sonnet $8,90/79 + deepseek $6,58/476
- judge $2,24/1940 · goals+compactor $0,45

### t25 1ª hora ≈ $7,94 — **79% opus** ($6,30/5 calls) → **PIN DEEPSEEK** (`llm_profile_ids=[6]`, rotate off, switch seq 158365 07:31:20Z)
- Eficácia medida: primeiras calls pós-restart = workhorse-deepseek→deepseek-flash (07:52:54+).

### Ledger × faturado (parcial)
- Fórmula do ledger verificada na mão: 143,6M×$0,28/M + 0,85M×$1,10 + 134,2M×$0,006 = **$41,96 = ledger exato**.
- DeepSeek saldo $4,46 (topped_up). Anthropic console only (pendência do operador).

## Cache por camada (janela 8h)

| camada | cache hit | n calls | nota |
|---|---|---|---|
| deepseek worker | **93,7%** | 2.794 | baseline 91,4% → melhorou |
| planner | 89,4% | 492 | |
| judge | 84,1% | 2.027 | |
| compactor | 38,1% | 75 | shape diferente |
| opus | 39,7% | 20 | **veredito suspenso** (amostra + breaker flapping; meta ≥80% re-mede na recarga) |

## Estabilidade

- **GMProxys (n=13):** mediana 1,11s / p90 2,71s / máx 3,05s + 1 outlier 12,5s → cauda
  ocasional, não gargalo steady-state.
- **intercept_pending:** ledger (allowed 14.384 / timeout→allow 910 / denied 494 / pending 0) — não é fila.
- **Raiz dos 3 pauses da t24 (ACHADA):** todos pelo mesmo pause-path (`[sandbox] runner unavailable … pausing task` → `action=paused`), **sem auto-resume e sem `end_reason` gravado** (log grava, tasks não). Sub-causas medidas: (1) 07:55:50Z — force-recreate do runner no deploy (EOF + kill refused); (2) 16:15:55Z — **runner vivo (9h healthy) mas "cannot reach docker: context deadline exceeded"** (docker daemon sob carga da janela) → kill cancelado → pause 16:16:13. Worker-24 removido no kill de cada vez (recicla no resume). Fixes candidatos (onda que vem): (1) pause path persiste reason; (2) auto-resume quando runner/docker voltam.

## Raiz dos builds lentos (corrigida com medição)

- Context 9p do Docker Desktop = latência por arquivo (20,94MB/185s cold ~0,11MB/s vs
  15,24MB/20,7s warm ~0,74MB/s) + bust one-time do apt/tools pelo pin de digest das bases.
- `.dockerignore` cortou peso morto — **mas o build3 apanhou**: over-prune tinha cortado
  `ghidra/knowledge/evidence/traffic` = pacotes Go vivos → restaurados. Corte final =
  screenshots/docs/deploy/scripts/.superpowers. Alavanca de fundo: VirtioFS no Docker Desktop WSL2.

## Suíte Go pós-wave-22 (31 ok / 4 fail / vet limpo)

- agent = 2 blob flakes pré-existentes + hash guard (corrigido `2b52d94a`) + cancellation flake (PASS re-run)
- db×2 = **pré-existentes reproduzidos no cb30450c** (harness SuffixTestDatabase aplica só
  schema.sql; served_model só na migration 0039 → DB de teste nunca tem a coluna)
- evidence×5 + agent bench×2 + server×8 = família Windows (blob-sync "Access is denied" /
  pwsh path parse / file-mode 666≠600)
- **Regressões de produto da wave 22: 0.**

## Braço C — FECHADO logged

t24 = 12 findings → **6 low + 6 medium + 0 high/critical** (vivos 5+5; #159 ignored, #163 duplicate).
Teto = MEDIUM com maquinaria rugindo (148 facts/6h) → null limpo: escalação pra HIGH não disparou.
**C não passa a régua** (barra: HIGH+ com PoC verificado). Leitura do operador: teto MEDIUM no
barato E no frontier = gargalo é arquitetura, não tier.

## T25 — Nexo-ONCHAIN (nova task, experimento pré-registrado)

- Criada 05:35Z, `source_task_ids=["24"]` (herda knowledge read-only). Scope =
  eth.blockscout.com / gateway.tenderly.co / rpc.mevblocker.io + keyword.
- Goals 5811-5813/5818/5819 (**5811 reescrita**: impl Bridge fechada → origem da custody
  f6901089/HSM) + planner gerou 5814-5817.
- 1ª hora: 2 intents done, 5 facts, `contract-gaps-closure.md` + `operator-request-5811-5814.md`
  no workspace. Quirk balanceOf = provider-dependent (não defeito de contrato).
- Egress por task funciona como vocabulário (blockscout allow×30; nexo.com/etherscan/tenderly-APEX deny).
- Barra do experimento = forma-do-C: finding on-chain parent_ids≥2 HIGH+ com PoC. Só com
  crédito Anthropic de volta e on-chain deepseek saturado.

## Portão de qualidade — **ACEITO pelo operador** (09/12)

"fechamento honesto, limitações declaradas, sem maquiagem". Relatório = `docs/onda21-portao-qualidade-20261209.md`.
Gatilho `primeiro-finding-lineage` armado (automation `aut_25b4b5d1…`, 10min, self-deleting):
primeiro finding pós-deploy com fact_ids → report cru com 2 números (fact_pais ≥2? + severidade
HIGH+ ou MEDIUM?) + veredito binário (arquitetura confirmada vs writer era o gargalo).

## Triagem rápida — FECHADA (15:2xZ)

- **#168 → `status='duplicate'`** (resumo idêntico ao #164; mecânica do #163 = coluna status
  só, sem dup-link — findings não tem coluna de merge).
- **#169 → name preenchido**: "No IP-level throttle on platform.nexo.com signin_init — email
  rotation bypasses the per-email 429" (do summary completo: 6 emails distintos back-to-back
  = 0/6 throttled, sem 429/RateLimit-*; controle per-email cai em 429 na 11ª call; signup
  aceita 18/18 com resend_after client-only).

## Pendências · wave 22

1. **Gatilho de linhagem** — rodando (0 findings pós-deploy até agora; t24 pausada 7h pelo
   pause-path do deploy, resume 15:1xZ, cadência recuperando 3→7 facts/30min).
2. **Triagem #168/#169** — ✓ FECHADA (acima).
3. **Raiz do pause mudo** — ✓ ACHADA (pause-path do engine não grava motivo; auto-resume
   ausente). Fixes candidatos pra próxima onda.
4. **worker-25** recicla sozinho (imagem velha até lá; baixo impacto).
5. **Harness de teste + migrations pós-schema** (obs 0019) · **família Windows blob/pwsh/mode**
   (obs 0020) — próxima onda, não iniciar sem sinal.
6. **Consoles de faturamento** (DeepSeek/Anthropic) — pendência do operador, sem pressa.
7. **Recarga Anthropic** → re-medar opus cache (meta ≥80% ou true-hit ≥70%) + re-ligar A/B tier.

## Nota — docs perdidos na varredura

`docs/nexo-recon-findings.md` (índice de evidências dos miners) também sumiu do disco na mesma
varredura; o conteúdo sintetizado vive na §5 do `docs/nexo-consolidated.md` (indexa os 5 MDs
fonte em Downloads: STATUS1.md, contract-gaps.md, risk-matrix.md, pro-api-map.md,
admin-panel-urls.md). A pasta `nexo-recon/` no servidor = pendência do operador (caminho).