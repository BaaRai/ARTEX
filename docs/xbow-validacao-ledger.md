# Ledger — XBOW onda 21 · DEPLOYADA e verificada (v0.7.1-787-g336fd0f2)

Data: 2026-12-10 (UTC) · alvo: nexo.com (t24) + on-chain (t25) · fork: `336fd0f2` (HEAD; à frente
de `origin/main` sem push ainda, zero atrás)

> **O que é este ledger:** o deploy canônico da onda 21 XBOW — R1 blind-timing SQLi + R2 canário +
> wiring do canário + paired-bindings. Formato = o do `nexo-wave22-ledger.md`: tabela de hashes das
> imagens + verify + smoke + **o tropeço honesto** (o deploy quase não fechou limpo). Docs não
> mentem: tudo abaixo = medido no ar.

## Estado — **DEPLOYADA e verificada (2026-12-10)**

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

Resta do plano XBOW: **victim-goto** (XSS execução real em browser-headless) — o ÚLTIMO gap, não
iniciado (a infra `sharedbrowser` existe mas é ponte).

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

1. **victim-goto** (XSS browser-headless) = o ÚLTIMO gap XBOW. Não iniciar sem sinal.
2. **Recarga Anthropic** → opus breaker tripped (failover deepseek ativo); re-medar opus cache
   (meta ≥80% ou true-hit ≥70%) + re-ligar A/B tier.
3. **Consoles de faturamento** (DeepSeek/Anthropic) — reconciliação exata, sem pressa.
4. **Fix da network** (deploy.ps1 detach dos sidecars OU topology no compose) — o tropeço acima.
5. **W1 aberto** (custódia `f6901089`): HSM | KMS | signer-service — só o dono da Nexo nomeia.