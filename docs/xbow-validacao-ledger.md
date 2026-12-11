# Ledger — XBOW onda 21 · HEALTH SIGNALS DEPLOYADO + PROVADO (v0.7.1-796-g13adad46)

Data: 2026-12-11 (UTC) · alvo: nexo.com (t24) + on-chain (t25) · fork: `13adad46` (o código artex deployado; à frente
de `origin/main` sem push ainda, zero atrás)

> **O que é este ledger:** o deploy canônico da onda 21 XBOW — R1 blind-timing SQLi + R2 canário +
> wiring do canário + paired-bindings + **victim-goto** (o último gap). Formato = o do
> `nexo-wave22-ledger.md`: tabela de hashes das imagens + verify + smoke + **o tropeço honesto**.
> Docs não mentem: tudo abaixo = medido no ar. **Estado atual no topo; o deploy 336fd0f2 (R1/R2/
> wiring/paired) fica no histórico abaixo.**

## Estado ATUAL — health signals unificado DEPLOYADO + PROVADO AO VIVO (v0.7.1-796-g13adad46)

Data: 2026-12-11 (UTC) · o **gap de health monitoring fecha**: os 5 signals da XBOW
(target-unhealthy, account-locked, captcha-blocked, waf-blocked, site-unavailable)
unificados num endpoint só + watcher. Stack canônica via `deploy.ps1 -SkipMerge`.
Fork `13adad46`. **Leva junto o served-model dedup (`11fe4350`)** — estava commitado
mas fora do ar (o deploy anterior era `5bfa34f0`, que não o tinha).

| artefato | imagem (container = tag) | estado no ar |
|---|---|---|
| `artex` (server :8787) | `781b235ee4c6` | **RODANDO** — healthy, `listening :8787`, **`EGRESS_MODE=enforce`**, **`ARTEX_SHARED_BROWSER=true`** |
| `artex-runner` | `64375de75bbb` | **RODANDO** — healthy, `runner_image_parity=OK` |
| `artex-worker` | `1f5685197391` | **RODANDO** — force-recreate (obs 0023) |
| `artex-egress-guard` | `d973c7ba147e` | **RODANDO** — healthy, `egress_guard_parity=OK`, `mode=enforce` (69 suffixes / dnsmasq OK) |
| `postgres` | `f2f98726820d` (pin `postgres:16-alpine`) | **RODANDO** — healthy |

- **version** = `v0.7.1-796-g13adad46` = o código artex deployado `13adad46` (git-describe bate).
- **rollback tag**: `artex:local-known-good-20261211`.

### O que foi deployado (commit `13adad46`, TDD)

- **Health signals unificado** (`server/task_health.go` + wiring em `server.go`/`routes.go`):
  `GET /api/tasks/{id}/health` devolve os 5 signals, cada um com `Count` medido + `Detail`
  nomeando fonte e escopo (docs nunca mentem: o número nunca aparece sem o que o produziu).
  Watcher `runHealthWatch` (ticker 30s, shape do `runSandboxWatch`) mantém o snapshot por task
  (`healthCache`) das vivas + poda as terminais; o endpoint lê o cache e cai no cálculo
  on-demand (funciona antes do 1º tick). **Escopo honesto:** target_unhealthy (COUNT dos
  target-requests `decision_source='target'` pending) + waf_blocked (guard `blocked`) são
  **por-task**; captcha (browser singleton), 429 e 503 (governor singleton) são
  **process-wide** e dizem isso no Detail. Browser off → captcha = `unknown`, não ok falso.
- **Served-model dedup** (`11fe4350`): o WARN served-model mismatch loga **1x por par**
  (requested, served) em vez de 251x (o sticky pin opus→sonnet reproduzia o par todo turn).

### Verify + smoke (medido no ar)

- `verify-deploy.ps1`: **freshness=OK image_age=257s baseline=13adad46** · runner/egress
  parity OK · login OK · llm_record=true · EGRESS_MODE=enforce · money_rule_rows=1.
- **Smoke `GET /api/tasks/25/health`** → 200, os 5 signals `ok` + count 0 + details honestos
  ("no target approval pending" / "no captcha detected in the shared browser" / …).
- **served-model mismatch = 0** no log pós-deploy (o ruído 251x morreu).

### Tests (medido)

- **7 verdes**: 4 puros (healthStore put/get/prune + accountLocked/siteUnavailable/signalWaf)
  + 3 endpoint contra o testpg (200 + 5 signals válidos, target_unhealthy=`blocked` com um
  request seeded, 404 de task desconhecida).
- `TestServedModelMismatchLogsOncePerPair` **PASS** (llmrec, contra o testpg).
- Suíte server completa (`-timeout 20m`, **435s, sem timeout**): os **208 auth bursts
  morreram** (fix `a19cc32d`). Restam **18 falhas = 16 Windows ambientais + 2 preexistentes,
  zero do health signals**: 16 ambientais (perm 0600 vs 0666 no NTFS · PowerShell `&&` < v7 ·
  blob-sync "Access is denied" no file lock — traffic/verification/workflow/archive) + 2
  preexistentes (`TestMetricsLLMPricedAndMerged` + `TestRunIntentSweepLoop`, **falham IGUAL no
  tree do pai `11fe4350`, sem o health signals**). O god-file register (meu regressão das
  contagens) já estava corrigido (`a7ebe046`) — sumiu da rodada final. `go vet` + `go build`
  limpos. **Meus 7 health tests verdes.**

### O tropeço honesto

- A suíte server completa falhou **225 testes** (208 de auth SASL 28P01). Duas rodadas — uma
  com o deploy (`down/up`) no meio, uma sem — deram o MESMO número → **não era o deploy**. A
  causa: `TestNewAppliesSecretScrubOption` (env_scrub_test.go) roda `ScrubSecretEnv`, que
  unsetta todo name em `secretEnv` (env_scrub.go: `ARTEX_PG_DSN`, **`ARTEX_PG_PASSWORD`**,
  `ARTEX_SECRET_KEY`, API keys) "for the rest of the test binary" — e o teste só restaurava o
  DSN + SECRET_KEY + API keys, **esquecia o password**. Rodando a suíte com `ARTEX_PG_PASSWORD`
  (não DSN), o password morria e todo teste seguinte falhava auth no próprio ping do harness
  (não no código de produção). O subset de 5 testes passava porque não incluía o teste de scrub.
  **Fix `a19cc32d`** (`t.Setenv` do password, como já fazia pro SECRET_KEY). Lição: "passa no
  subset" ≠ "passa na suíte" — o bug de env só semanifesta com a suíte cheia.
- Com o fix, a suíte caiu pra **18 falhas**. A 1ª rodada estourou o timeout default de 10min
  (cortou antes de completar); re-rodando com `-timeout 20m` → **completou em 435s, sem timeout**.
  As 18 = **16 Windows ambientais** (perm 0600 vs 0666 no NTFS · PowerShell `&&` inválido < v7 ·
  blob-sync "Access is denied" no file lock — traffic/verification/workflow/archive) + **2
  preexistentes** (`TestMetricsLLMPricedAndMerged` "partial cost wrong" + `TestRunIntentSweepLoop`
  "expected paused got done" — **confirmam falhando IGUAL no tree do pai `11fe4350`, sem o health
  signals**). O god-file register (**meu** — `13adad46` mudou as contagens de server.go/routes.go;
  corrigido `a7ebe046`) sumiu da rodada final. **Zero falha do health signals** (meus 7 tests verdes).

## Histórico — victim-goto DEPLOYADO + PROVADO AO VIVO (v0.7.1-791-g5bfa34f0)

Data: 2026-12-10 (UTC) · o **último gap XBOW fechado**: victim-goto (XSS execução real em
browser-headless). Stack canônica via `deploy.ps1 -SkipMerge` (structural fix do obs 0023 —
detach dos sidecars + down/up limpo + force-recreate do worker). Fork `5bfa34f0` (o código artex deployado; à frente
de `origin/main` sem push ainda, zero atrás).

| artefato | imagem (container = tag) | estado no ar |
|---|---|---|
| `artex` (server :8787) | `3772c0d85f5d` | **RODANDO** — healthy, `listening :8787`, **`EGRESS_MODE=enforce`**, **`ARTEX_SHARED_BROWSER=true`** (o ar liga o browser) |
| `artex-runner` | `c6f2375a77d4` | **RODANDO** — healthy, `runner_image_parity=OK` |
| `artex-worker` | `3a66d0bf6df5` | **RODANDO** — force-recreate (obs 0023) |
| `artex-egress-guard` | `f1ab8dc37ff5` | **RODANDO** — healthy, `egress_guard_parity=OK`, `mode=enforce` (69 suffixes / dnsmasq OK) |
| `postgres` | `f2f98726820d` (pin `postgres:16-alpine`) | **RODANDO** — healthy |

- **version** = `v0.7.1-791-g5bfa34f0` = o código artex deployado `5bfa34f0` (git-describe bate
  com o commit; o deploy.ps1 agora computa via `git describe` — nunca o pin stale do `.env`, que
  marcava 787). O **commit de fechamento** é só compose/deploy.ps1/ledger/CHANGELOG — não toca o
  Go — então o binário no ar segue idêntico; um re-deploy bumparia a string sem mudar o código.
- **rollback tag**: `artex:local-known-good-20261210`.

### O que foi deployado (3 commits, TDD)

- **`d9613b3d` — mechanism:** `validators/victim_goto.go` (`ValidateVictimGoto`): monta probes de
  marker, roda CleanReplay → baseline → probes no browser headless, **confirma quando o efeito
  (`window.__victim`) dispara só nos probes** (baseline já o dispara = não atribuível).
- **`5d73c2c2` — wiring:** `sharedbrowser.Browser.EvalPage` + o adapter `BrowserClient`
  (`server/finding_validation_browser.go`) + o stage opcional no `RunDeterministicPrecheck`
  (variadic `validators.Client`) + `ARCHITECTURE.md`.
- **`5bfa34f0` — fail-open (gotcha #3):** se o stage de browser não alcança veredito
  (`Inconclusive`), cai no wire heurístico de classe — nunca trava o retest.

Tests: **14/14 verdes** (`TestRunDeterministicPrecheck|TestBrowserClient`, incl. o fail-open) +
`go vet` limpo + `go build ./...` ok.

### A prova última — o victim-goto RODOU ao vivo

Finding sintético via CTE: **finding 193** (task 24, vulnclass `xss`, pending) + snapshot 999001
(url `https://bet065.bet/?q=1`, GET) + binding role `proof`. POST
`/api/exploration/findings/193/retests` → 202 (retest id=1, conversation 927, **completed**).
`finding_validations` id=1:

```json
{"class": "xss", "stable": true,
 "evidence": ["identical status=200 sha256=a9dc16a7a387",
              "payload never executed across 1 probes (CSP/encoding killed it)"]}
```

→ outcome **refuted**: o browser headless executou o ciclo completo (CleanReplay → baseline →
1 probe), mas o bet065.bet não reflete/executa o marker (CSP/encoding). **Refuted = o victim-goto
RODOU = a prova** do mechanism ao vivo. (Fechar com **Confirmed** exige uma URL que reflete o
marker sem CSP bloquear — bônus, não obrigatório.)

### verify-deploy.ps1 (12 checagens) — verde

login OK · egress deepseek/example/bet065 = 401 / **000** / 200 ✓ · `runner_image_parity=OK` ·
`egress_guard_parity=OK` · `freshness=OK image_age=77s baseline=5bfa34f0` · llm_record=true ·
money_rule=1 · **`ARTEX_SHARED_BROWSER=true`**.

### O structural fix do deploy (obs 0023) — implementado no `deploy.ps1`

O tropeço do deploy 336fd0f2 (COMPOSE_FAILED: o overlay de egress pin o IPAM da `artex_default`,
os sidecars `artex-egress-N` seguram endpoints → `network rm` bloqueia) agora está **no script
canônico**:

1. **Detach** dos sidecars de task (`artex-egress-\d+`) da `artex_default` antes do down.
2. **`down` + `up -d --build`** (slate limpo — a network é recriada do zero, sem conflito de remoção).
3. **Force-recreate do `artex-worker`** (perfil `build-only`) com o MESMO par de compose files
   (senão o container recicla na imagem velha e o `worker_parity` quebra).

+ **versão via `git describe`**: o deploy.ps1 exporta `ARTEX_VERSION` / `ARTEX_REVISION` pro shell
(sobrescreve o pin stale do `.env`; o `.env` fica como fallback local, gitignored + ReadOnly pelo
lock do operador).

## Histórico — deploy 336fd0f2 (R1/R2/wiring/paired) · **DEPLOYADA e verificada (2026-12-10)**

Stack canônica via `down` + `up` limpo com o overlay de egress. **Todas as degradações do tropeço
recuperadas** (EGRESS_MODE, guard parity, networks do artex, worker parity).

| artefato | imagem (container = tag) | estado no ar |
|---|---|---|
| `artex` (server :8787) | `8ed502fe1bb9` (config `4ce6fdf69eee`) | **RODANDO** — container up 05:21:57Z, `listening :8787 workers=3` 05:22:38Z, health `{"ok":true}` HTTP 200, **`EGRESS_MODE=enforce`**, nas redes `artex_default` (172.31.250.3) + `artex_runner-net` (172.20.0.3) |
| `artex-runner` | `e24087b65359` | **RODANDO** — healthy, `runner_image_parity=OK` |
| `artex-worker` | `4afb61857173` | **RODANDO** — `worker_parity=OK` (recriado na tag; era dangling `1a6af81154b3`) |
| `artex-egress-guard` | `b4e0bef94916` | **RODANDO** — healthy, `egress_guard_parity=OK`, `mode=enforce` (2 CIDRs / 69 suffixes / dnsmasq OK) |
| `postgres` | `f2f98726820d` (pin `postgres:16-alpine`) | **RODANDO** — healthy |

- **rollback tags** (3, medidas): `artex:local-known-good-20261210` = `8ed502fe1bb9` (7,61 GB · = o
  deploy atual) · `…-20261208b` = `2fb9082afd11` · `…-20261208` = `bcacbbb92daf`. O `20261207b`
  (`3fcd6f32f4fd`) foi podado.
- **version** = `v0.7.1-787-g336fd0f2` = HEAD `336fd0f2` (git-describe bate com o commit).

## O que foi deployado (onda 21 XBOW)

Os 4 feats, todos TDD (RED→GREEN) + suíte db/server/agent/validators ok + `go vet` limpo +
`go build ./...` ok:

- **R1 — blind-timing SQLi** (`643d5f77`): fase de sleep probes (`mysql SLEEP` / `pg pg_sleep` /
  `mssql WAITFOR`) confirma injeção cega quando `delta ≥ 1s` sobre o baseline estável. Fecha o gap
  documentado "blind SQLi survives as refuted". 3 testes + 2 contos (8→11 casos, teto 6→9).
- **R2 — canário (boundary-leak)** (`47756aa2`): `CanarySpec` + `ValidateCanary` re-executa o
  binding e vê se o token plantado vazou no response. 5 testes verdes.
- **Wiring do canário** (`a3127abd`, 11 files +117/−14): `report_finding` campo `canary` →
  `findings.canary` (migration 0040 + schema.sql) → `RunDeterministicPrecheck` roda `ValidateCanary`
  quando `f.Canary != ""` (supersedes a classe). 3 testes de wiring verdes.
- **paired-bindings (IDOR)** (`8daa98a9`, 7 files +169/−17): `Snapshot.Paired *Snapshot` + branch no
  `ValidateAccessControl` (replays o sibling real sob o contexto do proof) + role `sibling`
  (`ValidTrafficRole`) + `pickSiblingBinding`/`buildPrecheckSnap`. id não-numérico (GUID/slug) agora
  CONFIRMA em vez de ficar inconclusive. 4 testes paired verdes + os 4 access_control existentes.
  Zero churn de assinatura (ForClass intacto).

Resta do plano XBOW: ~~victim-goto~~ **FEITO** — deployado + provado ao vivo (ver o Estado ATUAL
no topo). O plano XBOW está completo: R1 + R2 + wiring + paired + victim-goto.

## verify-deploy.ps1 (12 checagens) — verde

| checagem | resultado |
|---|---|
| login | OK |
| decisions_ledger | HTTP200 count=5 |
| egress deepseek / example / bet065 | 401 / **000** / 200 ✓ (example fora-do-escopo = 000 sob enforce) |
| egress-guard | mode=enforce · 2 CIDRs · 69 suffixes · dnsmasq OK |
| `runner_image_parity` | **OK** |
| `egress_guard_parity` | **OK** |
| artex log | `listening v0.7.1-787-g336fd0f2 workers=3` |
| llm_record | true |
| m1_perms | 770 root:artex-exec (payloads + egress-audit) |
| retention_log | boot prune limpo |
| `egress_mode_env` | **enforce** · `boot_off_warning=0` |
| money_rule | 1 row · pattern_len=1404 · stamp `78425f0f…` (edição do operador preservada) |

- **`freshness=STALE` = benigno** (a própria nota do script): build 100% cached reusa o objeto de
  imagem antigo (Created velho) mas as camadas content-addressed provam que o conteúdo = HEAD. O
  sinal REAL de staleness = `runner_parity=DRIFT` ou gate falho → ambos OK. `task12=paused` =
  referência stale do script (o vivo = t24/t25).

## smoke_painel.ps1 — verde

- Containers (egress-guard / postgres / runner) **healthy**.
- Exports: CSV (7.788 B) / SARIF (7.617 B) / HTML (20.285 B) / PDF (10.817 B) todos **HTTP200**.
- `task_package` HTTP200 findings=5 artifacts=11 · `metrics` HTTP200 families=19 samples=60 ·
  `refusals_stats` HTTP200 · `runner_parity=OK` · `worker_parity=OK`.
- **task 24 (nexo) restaurada:** budget recuperado no boot (~418M / 800M tokens; worker estimate
  ~1.067.897 tokens / 19 turns por run, 290 runs).
- `[llmpool] profile breaker tripped opus-main` (crédito Anthropic esgotado) → **failover pra
  workhorse-deepseek**. (Recarga Anthropic = pendência do operador; re-medar opus cache depois.)

## O tropeço honesto — por que o deploy quase não fechou limpo

O `scripts/deploy.ps1 -SkipMerge` (canônico) falhou com **COMPOSE_FAILED**. A cadeia:

1. **Raiz:** o overlay de egress (`docker-compose.egress.yml`) tem **IPAM fixo** na `artex_default`
   → compose quer `network rm` + `create` → **bloqueado pelos endpoints ativos** (`artex-egress-24`,
   `artex-postgres-1`). O `--no-deps` NÃO evita (a network é compartilhada entre serviços).
2. **1ª recuperação (compose base `up -d`):** trouxe o artex de volta mas pulou o overlay →
   degradações: `EGRESS_MODE` missing (painel boots "OFF") + o artex caiu só em `artex_runner-net`
   (redes separadas do postgres → `lookup postgres … server misbehaving`, crash-loop) +
   `egress_guard_parity=DRIFT`. O fix temporário (`docker network connect artex_default
   artex-artex-1`) deixou o artex healthy 1×, mas o EGRESS_MODE continuou missing.
3. **Fix limpo (o que fechou):** `docker compose down` (slate limpo — remove containers + networks)
   + `up -d` com o overlay → a `artex_default` é **criada do zero** (sem conflito de remoção) →
   `EGRESS_MODE=enforce` + o artex nas DUAS redes + `guard_parity=OK`.
4. **Worker (perfil `build-only`):** o `up` default não toca o perfil build-only → o worker ficou na
   imagem velha (dangling `1a6af81154b3`, a tag já era `4afb61857173`). Force-recreate com **o MESMO
   par de compose files** (base + overlay) → a network bate → `worker_parity=OK`.

**Candidato de fix (próxima onda):** topology da network no compose — ou o `deploy.ps1` detacher os
sidecars de task (`artex-egress-N`) antes do `up` — pra o overlay de egress não conflitar com tasks
vivas. Hoje o `down`+`up` limpo resolve, mas paga o preço de recriar a stack inteira (e pausar as
tasks no meio).

## Pendências

1. ~~**victim-goto**~~ **FEITO** (XSS browser-headless deployado + provado ao vivo — ver o Estado
   ATUAL no topo; o plano XBOW está completo).
2. ~~**Recarga Anthropic**~~ **VOLTOU** → opus cache re-medido = **73,9%** (cache-fix ~dobrou o
   baseline 37,4%, abaixo da barra 80%) + **A/B tier re-ligado** (opus de volta na chain pos. 3,
   planner bindado no opus, breaker limpo). O A/B ($/finding) roda com dado. Push + aprovações +
   faturamento: `docs/onda21-ops-fechamento-20261210.md`.
3. **Consoles de faturamento** (DeepSeek/Anthropic) — reconciliação exata, sem pressa. Base
   ARTTEX-side pronta: **$659,24/7d** (opus $385,18 + deepseek $274,06).
4. ~~**Fix da network**~~ **FEITO** (obs 0023 no `deploy.ps1`: detach dos sidecars + down/up limpo
   + force-recreate do worker + versão via `git describe`).
5. **W1 aberto** (custódia `f6901089`): HSM | KMS | signer-service — só o dono da Nexo nomeia.