# Onda 3 — Orçamento inteligente & resiliência de gateway: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans (inline, decisão do operador já dada para ondas 1/2/5/6) to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Fan-out que acompanha o esforço restante, oracle de razão confirmando "meta atingida" antes de encerrar, gateway que persiste refusais terminais por categoria e anti-lockout por host (janela de conversão em `balanced`).

**Architecture:** Tudo reaproveita machinery existente: o gate de dispatch já mora em `BudgetState` (`agent/budget.go:162-214`); o bootstrap direct-solve já é o `seedFirstIntent` (`server/server.go:1501`); o corpus de refusais já consulta `llm_records` (`db/refusals.go:29`); o breaker 1/5/30min já vive no llmpool (`llmpool/health.go`); o governor de egress já é por-host (`egress/egress.go:147`). Onda 3 adiciona: (1) cap de fan-out por zona de esforço com dono de código, (2) um Reason-pass owned pelo engine que confirma o veredito `met` numa lane própria `exp<N>-oracle`, (3) sentinel header de refusal terminal → status próprio no recorder → corpus consultável, (4) contadores 429/503 + janela de dinheiro por host com pacing `balanced` local (sem tocar no perfil global).

**Tech Stack:** Go 1.26 (repo), PG live nos testes de db, Docker test container padrão da sessão, zero migrations novas (próxima livre continua 0032), zero deps novas.

**Spec:** `docs/superpowers/specs/2026-12-02-artex-sota-improvement-batch-design.md` §4 "Onda 3" (:93-99) + `docs/superpowers/specs/2026-12-04-artex-onda6-estrutura-resiliencia-design.md:104` + `docs/audit-20261204-artex-completo-vs-pesquisas.md:139-141`.

## Global Constraints

- TDD por task: RED observado → implementação mínima → GREEN → commit próprio.
- Gate full (`%TEMP%\opencode\full_gate.ps1`, perna canônica) GREEN antes do commit de onda e do deploy; nenhuma escrita `.go` durante run ativa de gate.
- Deploy único: `scripts/deploy.ps1 -SkipMerge` → `scripts/verify-deploy.ps1` → tag `artex:local-known-good-<AAAAmmdd>` (retag do dia move o known-good pra frente).
- Sem migrations novas. Sem deps novas no go.mod.
- Knobs de runtime seguem o tier-1 (`settings` table, receita canônica de `noise_profile`: const → getter c/default → side-effect on write → campo no req struct → entrada no GET map).
- Template de prompt mudou ⇒ bump do digest em `agent/prompt_hygiene_test.go:65-80` (`plannerTmplSHA256`).
- Bundle cacheado por task (`s.taskAgents`): mudanças de wiring/prompt valem em task NOVA ou após profile activate (lição 04/12).
- Janela de deploy: task 9 costuma ter in_flight>0 — aceitar restart + nota no ledger (precedente onda 5/6).
- Zero regressão byte-a-byte quando os knobs novos estão off/default-old: oracle off ⇒ caminho `case met:` idêntico ao atual; seed default flip afeta só tasks novas.

## Review Focus

1. Batch `add_intent` maior que o cap → TRUNCADO mantendo as de maior prioridade (empate = ordem original) + aviso no tool result — nunca rejeitado inteiro. Testa em T1.
2. Oracle discorda do `met` → task CONTINUA (nada de `SetTaskStatus done`), goal reaberto pelo caminho existente (precedente `db/goal_reopen_test.go`) — e oracle OFF ⇒ comportamento byte-idêntico ao de hoje (zero chamadas extras). Testa em T2.
3. 429 genérico do gateway Claude (mensagem NON-quota) → failover imediato + trip do health após soft-trip + recuperação ao fim de `OpenUntil`. Testa em T4.
4. Refusal terminal persistido como status próprio; refusais resolvidas (1ª escapou) mantêm o shape atual do corpus (consulta backwards-compatible). Testa em T5.
5. Janela de dinheiro é POR HOST: só o host com money-hit pacinga `balanced`; perfil global e demais hosts intactos; janela expira sozinha. Testa em T6.

---

### Task 1 — Fan-out cap por zona de esforço (dono de código pro "at most 4")

**Files:**
- Modify: `agent/tools.go` (`addIntent` :784 batch loop → `addOneIntent` :692; cap applied em `addIntent` antes do loop)
- Modify: `agent/ctxkeys.go` ou arquivo de ctx existente do agent (seguir padrão de `WithStepCategory`, `agent/step_category.go:26-41`) — novo `agent/fanout_cap.go`
- Modify: `agent/planner.go` (`plannerSituational` :480 renderiza a linha do cap; template `plannerDefaultTmpl` :488-544 ganha 1 regra curta apontando o cap vigente)
- Modify: `server/engine_budget.go` (nova pure func `fanoutCapFor(b agent.BudgetState) int`)
- Modify: `server/engine.go` (`runRound` :1083-1226: injetar `WithFanoutCap(fanoutCapFor(state))` no ctx da rodada do planner, ao lado dos hooks existentes de categoria/quiet)
- Modify: `agent/prompt_hygiene_test.go` (bump `plannerTmplSHA256`)
- Test: `agent/fanout_cap_test.go`, `server/engine_fanout_test.go`, atualização de `agent/planner_progress*_test.go` se substring pinada quebrar

**Interfaces:**
- Produces (T2/T3 consomem): `agent.WithFanoutCap(ctx context.Context, n int) context.Context`; `agent.FanoutCapFrom(ctx) int` (default 0 = uncapped); `server.fanoutCapFor(b agent.BudgetState) int`.
- Regra pinada: `AtMargin || HardExhausted ⇒ 1`; senão `rem tokens < 4×Estimate ⇒ 2`; senão `4` (= paridade com o advisory do prompt). `Estimate<=0` (sem runs ainda) ⇒ zona normal (4).

- [x] **Step 1: RED** — `agent/fanout_cap_test.go`: ctx roundtrip (default 0; set/get; zero ⇒ "uncapped" no render) + tabela de truncamento chamando `addIntent` via ToolSet fake com 4 intents (prioridades 5,9,7,1): cap 0 ⇒ 4 criados; cap 2 ⇒ ficam {9,7} (ordem original preservada p/ empate) + warning text contém "capped"; cap > len ⇒ no-op. E `server/engine_fanout_test.go`: golden de `fanoutCapFor` (AtMargin→1, rem<4×Est→2, else→4, Estimate=0→4).
- [x] **Step 2: rodar e ver FAIL** (`undefined: WithFanoutCap` / `fanoutCapFor`).
- [x] **Step 3: impl** — `agent/fanout_cap.go` (ctx key + helpers, espelho de step_category.go); truncamento em `addIntent` (ordenar estável por Priority desc, pegar top-N, warning appendado no resultado da tool); `fanoutCapFor` pura em engine_budget.go; call site no ctx do runRound; 1 linha nova em `plannerSituational` mostrando o cap; bump do digest.
- [x] **Step 4: GREEN** — `go test ./agent/ -run 'Fanout|Cap|Hygiene|Progress' -count=1` + `go test ./server/ -run 'Fanout' -count=1` (DSN live p/ server).
- [x] **Step 5: commit** — `feat(fanout): cap de intents por zona de esforço com dono de código (onda 3.1)`.

### Task 2 — Oracle de razão "goal-met" (Reason pass antes do done)

**Files:**
- Create: `agent/oracle.go` (`OracleVerdict{Met bool; Reason string}`; `RunGoalOracle(ctx, runtime, store, taskID, overview) (OracleVerdict, error)` — uma chamada `Complete` com session `exp<taskID>-oracle`, worker lane `"oracle"` via `llmrec.WithWorker`, system pin: papel de Reason (CAIRN) + régua de evidência (findings provados > hipóteses; coverage gate já existe em discovery_gate.go) + exigência de tool structured `report_verdict{met,reason}` — Follow o padrão de saída estruturada de `proveGoal`/`goal_met` (`agent/tools.go:912,1053`))
- Modify: `server/engine.go` (em `runRound`, `case met:` :1203-1212: se oracle habilitado ⇒ rodar `RunGoalOracle`; `verdict.Met` ⇒ done como hoje; `!verdict.Met` ⇒ log `[oracle]` + reabrir goal (reuso do path de `db/goal_reopen_test.go`) + pular a transição p/ done nesta rodada)
- Modify: `db/llm_usage.go:51` (TaskLLMSpend: acrescentar `'oracle'` ao `worker IN (...)` — gasto do oracle conta no budget da task)
- Modify: `db/cell_costs.go:34-40` (regex `^exp(\d+)-oracle$` → cell "oracle")
- Modify: settings tier-1: const `goal_oracle` (default TRUE) + getter + campo no req/GET map (`server/settings_api.go:163-185` pattern de `noise_profile`)
- Test: `agent/oracle_harness_test.go` (harness AC da spec: grafos sintéticos — goals met/unmet/mistos plantados via store fixture + provider stubado devolvendo verdicts roteirizados ⇒ asserções de transição done-vs-continua + relaunch budget) + `server/engine_oracle_test.go` (kill-switch off ⇒ zero chamadas extra e caminho done byte-idêntico; on+deny ⇒ continua)

**Interfaces:**
- Consumes: BudgetState (T1 não depende); `graphOverviewDataFor(ctx, true)` (`agent/tools_overview.go:24`) como contexto do oracle; **runtime = `bundle.plannerRuntime`** (mesmo tier de raciocínio do planner; o bundle expõe os runtimes em `task_llm.go:938-939` — o engine já tem `b` à mão no resolver); lane `exp<N>-oracle` segue o parse existente (`llmrec/llmrec.go:124-145` ⇒ task_id=N, worker="oracle" automático).
- Produces: `agent.OracleVerdict` + `RunGoalOracle` (task 7 smoke usa a lane em prod).

- [x] **Step 1: RED** — harness sintético primeiro (decisão do oracle roteirizada por estado do grafo: todos goals met + finding provado ⇒ Met=true; goal open + frontier pronta ⇒ Met=false; mixed ⇒ segue o gate de evidência de `proveGoal`). Esperado FAIL: `undefined: RunGoalOracle`.
- [x] **Step 2: rodar e ver FAIL.**
- [x] **Step 3: impl** mínima (oracle.go + wiring do engine + knob + lanes de custo).
- [x] **Step 4: GREEN** — `go test ./agent/ -run 'Oracle' -count=1` + `go test ./server/ -run 'Oracle' -count=1` + `go test ./db/ -run 'CellCosts|LLMSpend' -count=1`.
- [x] **Step 5: commit** — `feat(oracle): reason-pass goal-met antes do done, lane própria exp<N>-oracle (onda 3.1)`.

### Task 3 — Bootstrap direct-solve default-on (medido)

**Files:**
- Modify: `server/server.go` (:1189 doc do flag; resolução em :1300: `nil ⇒ true`, explícito honrado) + comentário disambiguando de `queue_mode='bootstrap'` (db/schema.sql:538 = first-launch-vs-resume)
- Modify: `server/orchestration.go` (:291,:381 parity do spawn)
- Test: `server/task_admission_test.go` (extend): task criada sem flag ⇒ seed intent existe (summary "Complete the task goal:", origin="seed", prioridade 8); `seed_first_intent:false` ⇒ ausente; espelho no orchestration spawn

**Interfaces:** não produz para ninguém além do runtime; medição já vem de graça (seed é intent comum ⇒ célula/ledger atribuem).

- [x] **Step 1: RED** — testes acima falham (default ainda opt-in).
- [x] **Step 2: impl** (flip do default + comentários + parity).
- [x] **Step 3: GREEN** — `go test ./server/ -run 'Admission|Seed|Orchestr' -count=1`.
- [x] **Step 4: commit** — `feat(bootstrap): seed direct-solve default-on com cap de 20% do budget (onda 3.1)`.

### Task 4 — Cooldown 429 do gateway Claude coberto (validar + fechar gap)

**Files:**
- Test: `llmpool/quota_failover_test.go` ou novo `llmpool/generic429_test.go` (padrão health_policy_test.go:9-65)
- Modify (só se o teste achar gap): `llmpool/pool.go` (`shouldFailover` :226-253 já lista 429 — verificar se o caminho RecordCall→Registry.Trip conta 429 genérico) e/ou `agent/provider.go:537-583` (garantir que 429 NON-quota NÃO vira 402 e chega como erro no pool)

**Interfaces:** consome `Registry.RecordCall/Trip/IsOpen` + `Pool.order`. AC da spec: "teste de reuso do cooldown llmpool p/ 429 Claude".

- [x] **Step 1: RED/GREEN direto** (task de validação: escrever o teste primeiro; se passar de primeira, gap=zero e o teste É a entrega — registrar isso no commit).
- [x] **Step 2: teste** — member A responde 429 com corpo "rate limited" (não-quota): pool faz failover p/ member B; após softTripAfter(3) falhas, `IsOpen(A)=true` e `order` pula A; após `OpenUntil` expirar (clock injetado), A volta.
- [x] **Step 3: fix se preciso + commit** — `test(llmpool): 429 genérico do gateway Claude tripa o cooldown e faz failover (onda 3.2)` (+fix quando houver). GAP=ZERO: sem fix necessário.

### Task 5 — Refusais terminais persistidas + corpus por categoria

**Files:**
- Modify: `agent/refusal_fallback.go` (branch segunda-refusal :202-206: anexar header sentinel `X-Artex-Refusal-Terminal: 1` na resposta REPLAYED; `replayResponse` :262-277 carrega Headers)
- Modify: `llmrec/llmrec.go` (record/recordUsage :341-370+: se `resp.Header.Get("X-Artex-Refusal-Terminal")=="1"` ⇒ status da linha = `refusal_terminal`, senão valor atual)
- Modify: `db/refusals.go` (`RefusalRecord.Terminal bool`; `RecentRefusals` split por status; nova `RefusalCategoryCounts(ctx, since) (map[string]int, error)` agrupando por Category com split terminal/resolvida)
- Create: `server/refusals_api.go` (`GET /api/refusals/stats?since=` handler fino, auth igual costLedger `server/cost_ledger.go:20-60`) + rota em `server/server.go` (~:539 lado)
- Test: `agent/refusal_ladder_test.go` (sentinel presente só na 2ª), `llmrec` test (header→status), `db/refusals_test.go` (fixtures: refused-resolvida, refused-terminal, categorias bio/frontier_llm/reasoning_extraction/other ⇒ Terminal certo + counts certos)

**Interfaces:** Produces `db.RefusalCategoryCounts` (endpoint consome). Zero migration (status é coluna texto livre — confirmar no helper de schema).

- [x] **Step 1: RED** (três arquivos de teste falham).
- [x] **Step 2: impl** mínima.
- [x] **Step 3: GREEN** — `go test ./agent/ -run Refusal -count=1; go test ./llmrec/ -count=1; go test ./db/ -run Refusal -count=1; go test ./server/ -run Refusal -count=1`.
- [x] **Step 4: commit** — `feat(refusais): sentinel de refusal terminal + corpus por categoria + endpoint stats (onda 3.2)`.

### Task 6 — Anti-lockout por host: contadores 429/503 + janela de dinheiro em balanced

**Files:**
- Modify: `egress/egress.go` (`hostState` :147-170 += `Count429,Count503 int64; MoneyHits int64; MoneyWindowUntil time.Time`; incrementos em `send` :526-565 observando status final; money-hit: URL case-insensitive casa o pattern ⇒ MoneyHits++ e `MoneyWindowUntil = now + moneyWindowTTL`; pure func `effectiveProfile(h *hostState, p Profile) Profile` ⇒ dentro da janela retorna `Profiles["balanced"]` rates; pacing passa a usar effectiveProfile; `HostNoise` :319-346 += `Count429,Count503,MoneyWindow bool`; `report()` :301-317 += campos)
- Money pattern: tentar `intercept.MoneyWritePattern` — se o grafo de imports ciclar (egress↔intercept), criar `egress/money.go` com regex OWN + teste de paridade `== intercept.MoneyWritePattern.String()`
- Consts pinadas: `moneyWindowTTL = 30 * time.Minute`; threshold = 1º hit (documentar)
- Test: `egress/egress_test.go` (fake RoundTripper: 429/503 incrementam contadores; URL money ⇒ janela ativa ⇒ effective=balanced rates p/ AQUELE host e outro host segue aggressive; expiração volta ao perfil; Snapshot expõe) 

**Interfaces:** consome apenas `egress` interno + `HostNoise` (card "Target noise" continua compilando; colunas novas na UI = candidata futura, fora daqui).

- [x] **Step 1: RED.**
- [x] **Step 2: impl.**
- [x] **Step 3: GREEN** — `go test ./egress/ -count=1` + `go test ./agent/ -run Noise -count=1` (mirror do prompt não muda).
- [x] **Step 4: commit** — `feat(anti-lockout): contadores 429/503 por host + janela de dinheiro pacing balanced local (onda 3.2)`.

### Task 7 — Gates + wave commit + deploy + smoke

- [x] **Step 1:** `quick_bv.ps1` (build ./... + vet pacotes tocados: agent server egress db llmpool llmrec intercept) → depois **FULL_GATE_GREEN** (`full_gate.ps1`; sem escrita `.go` durante). — GREEN 04/12: buildvet exit=0 (751s) · alltests RC=0 todos os pacotes (server 652s, traffic 325s) · sandboxe2e RC=0 PASSES=24 (78s). Bump Norma v0.4.14 incluso: zip semeado offline no cache (host READ-only no BaaRai/*) com prefixo repo-case + `tidy -e` (node_modules estoura o scan); go.sum ok; BUILD_OK/VET_OK pós-bump nos 6 pacotes da onda.
- [x] **Step 2:** wave commit desta task (checkboxes + ledger abaixo preenchidos).
- [x] **Step 3:** `deploy.ps1 -SkipMerge` → `verify-deploy.ps1` §§1-9 + paridade runner → tag `artex:local-known-good-20261204` (retag). (feito: deploy/parity carriedos pelo wave da onda 4 — DONE_DEPLOY 02:02 UTC, freshness baseline 415c9eb ⊃ f8d0cb2, tag known-good-20261204 retagged; fechamento de T7 registrado em d17235db)
- [x] **Step 4:** smoke em prod: (a) `GET /api/refusals/stats` responde (200, contagens coerentes com verify-deploy); (b) noise snapshot traz contadores novos; (c) após o primeiro `met` real de qualquer task (ou força-se via chat steer), linha `[oracle]` no log; (d) lane `oracle` aparece em `GET /api/tasks/{id}/cells` quando usada; (e) task 9 sobrevive ao restart (engine recupera no boot) com TAREFA+bundle rebuildados. (feito: refusals/stats HTTP200 + noise snapshot pós-restart + task 9 recuperada no boot — smoke do ledger da onda 4; lane oracle em cells via db/cell_costs.go cellReOracle)
- [x] **Step 5:** ledger + checkboxes; pendência registrada se drost-benchmarks checkout seguir ausente (bench não toca nesta onda). (feito: ledger com hashes reais fechado em d17235db; drost-benchmarks seguia ausente — pendência registrada no ledger da onda 5)

## Ledger

- [x] Task 1 · commit 4044167 (fan-out cap por zona de esforço; digest planner bumpado conscious-edit)
- [x] Task 2 · commit 4f438d8 (oracle goal-met + lanes oracle/célula/budget; rulings no ledger SDD: receiver Planner, fail-open, deny-reabre)
- [x] Task 3 · commit e76f6b4 (seed direct-solve default-on; disambiguação queue_mode documentada)
- [x] Task 4 · commit 7c05483 (gap=ZERO: 429 genérico já falha over + trip soft + recupera; testes pinam contrato)
- [x] Task 5 · commit 6ac63e8 (flag ctx llmrec + sentinel header + status refusal_terminal nos 2 sinks + RefusalCategoryCounts + GET /api/refusals/stats)
- [x] Task 6 · commit 1f682f3 (contadores 429/503 cumulativos + money window 30min/host → balanced local; slots não redimensionados documentado)
- [x] Task 7 · commit f8d0cb2 (wave: gates FULL_GREEN + bump Norma v0.4.14 semeado offline; deploy em seguida nesta janela de baixa atividade)