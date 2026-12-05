# Onda 7 — Capacidade de Dinheiro · Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Fechar o eixo dinheiro do ARTEx: skills de business logic visíveis por padrão, validators determinísticos `money`+`access_control`, telemetria do modelo SERVIDO e ask-gate em money-writes.

**Architecture:** Quatro fatias independentes sobre esqueleto existente: (T1) estende o map de seed `builtinSkillVisibility` com o bundle dinheiro/negócio; (T2) estende `validators.MatchClass`/`ForClass` com duas classes novas seguindo o contrato `Client/Snapshot/ProbeResult` de onda-2.4 + relaxa o gate de idempotência SOMENTE para `money`; (T3) carimba served-model no ctx a partir do transport (precedente `WithRefusalTerminalFlag`) e persiste coluna nova null-safe; (T4) semeia rule `[built-in] money write` (ask, prioridade 75) derivada da MESMA regex `intercept.MoneyWritePattern`.

**Tech Stack:** Go 1.26, Postgres (migrations 00xx), docker mounts p/ gates (golang:1.26.11-bookworm pinned), PowerShell runners em `%TEMP%\opencode`.

**Spec:** `docs/superpowers/specs/2026-12-05-artex-onda7-capacidade-dinheiro-design.md` (inclui as 4 respostas do builder-check: gate relaxado só p/ money; served-model via transport ctx; access_control single-binding+heurística; T3 data-only).

## Global Constraints

- TDD por task: RED observado → impl mínima → GREEN → commit próprio (mensagem `feat|fix(onda7): ...`).
- Full gate canônico (`scripts/gates/full_gate.ps1`) verde antes do deploy; deploy `-SkipMerge` → `verify-deploy.ps1` (corrigir parity runner se DRIFT) → smoke → ledger.
- Seeds sempre insert-if-absent / ON CONFLICT DO NOTHING (toggle-off nunca ressuscita — `db/db.go:418-426`).
- Probes determinísticos: zero LLM; fail-open do oracle intacto; caps/orçamento espelhando `validators/ssrf.go` (cap probes, timeout 3s, budget total 20s).
- Nada toca `server/engine.go`; nada toca o egress pacing; `MoneyWritePattern` é consumida, não reescrita.
- gofmt nos arquivos tocados (ruling 8 da onda 4); runners PS com `-File` e mount `${repo}:/src` + `artex-gocache:/go`.
- Runner de testes da wave: criar `%TEMP%\opencode\t7_test.ps1` (receita abaixo no Task 1 Step 1) e recriar por task trocando alvos/packages.

## Review Focus

1. Toggle-off de uma das 5 novas skills sobrevive a restart (seed não ressuscita) → teste explícito no Task 1.
2. MatchClass não engole rótulos de injeção: "SQL injection in payment endpoint" cai em `sqli`, não em `money` (ordem dos patterns = prioridade) → teste de ordenação no Task 2.
3. Relaxação do gate é só p/ `money`: binding POST de sqli/xss continua "non-idempotent replay skipped" → teste no Task 2.
4. Chamada sem stamp nunca fica NULL: default served=requested; linhas legadas NULL-safe (preceito `db/migrate_test.go:243`) → teste no Task 3.
5. Denies built-in (80/90/100) continuam vencendo o money-ask (75): URL money com DELETE ainda dá deny → teste de ordem no Task 4.

---

### Task 1: Bundle dinheiro visível por padrão (spec T1)

**Files:**
- Modify: `db/db.go` (map `builtinSkillVisibility`, ~:412)
- Test: `db/skill_visibility_test.go`
- Modify: `docs/ARCHITECTURE.md` (nota do custo ~30KB/~8k tokens do bundle)

**Interfaces:**
- Consumes: `seedBuiltinSkillVisibility()` existente (db.go:427).
- Produces: nada para T2-T4 (task isolada).

- [x] **Step 1: Criar o runner da wave** `%TEMP%\opencode\t7_test.ps1` (receita clonada de `t4o_test.ps1`: docker run golang pinned, `-v ${repo}:/src -v artex-gocache:/go`, network artex_default, DSN, alvos parametrizáveis; default: `go test ./db/ -count=1 -run SkillVisibility`).
- [x] **Step 2: RED** — em `db/skill_visibility_test.go`, novo caso: após `seedBuiltinSkillVisibility()` num DB fresco, cada uma das 5 skills (`payment-logic`,`role-baseline`,`waf-bypass`,`api-security`,`web-auth`) tem row enabled=true para os agents `pentest` E `worker`; segundo seed após toggle-off de uma skill NÃO a ressuscita. Run: `pwsh -NoProfile -File %TEMP%\opencode\t7_test.ps1` → FAIL (map ainda tem só 3).
- [x] **Step 3: GREEN** — adicionar as 5 entradas ao map com `{"pentest", "worker"}`; comentário no map listando o bundle + custo de tokens.
- [x] **Step 4: RED→GREEN completo** — rodar runner: PASS.
- [x] **Step 5: Docs** — linha em ARCHITECTURE.md (seção de skills): bundle dinheiro visível por padrão + ~30KB de prompt quando juntas; toggle continua valendo.
- [x] **Step 6: Commit** — `git add db/db.go db/skill_visibility_test.go docs/ARCHITECTURE.md` → `feat(onda7): bundle dinheiro/negócio visível por padrão (payment-logic, role-baseline, waf-bypass, api-security, web-auth)`.

### Task 2: Validators money + access_control (spec T2)

**Files:**
- Create: `validators/money.go`, `validators/access_control.go`
- Modify: `validators/classes.go` (classPatterns + ForClass)
- Modify: `server/finding_validation_run.go:99-139` (gate: relaxar SOMENTE canonical=="money")
- Test: `validators/money_test.go`, `validators/access_control_test.go`, `validators/classes_test.go` (casos novos + DESPETALAR o pin `ForClass("idor")==nil` em :295-297 → agora access_control), teste de gate em `server/` (estender o suite de finding_validation se existir, senão criar `server/finding_precheck_onda7_test.go`).

**Interfaces:**
- Consumes: `CleanReplay`, `requestFromSnapshot`, `sqliProbe{label,snap}`, `cloneValues`, `sortedKeys`, `formFields` (helpers já usados por ssrf.go); `DirectClient` p/ fixtures.
- Produces: `ValidateMoney(ctx context.Context, c Client, snap Snapshot) ProbeResult`, `ValidateAccessControl(ctx, c, snap) ProbeResult`; canonicals `"money"`, `"access_control"` via `MatchClass`/`ForClass`.

- [x] **Step 1: RED classes** — `classes_test.go`: labels `{"Double-spend on coupon","money",true}`, `{"BOLA on invoice","access_control",true}`, `{"Broken object level authorization","access_control",true}`, `{"IDOR on account 42","access_control",true}`, ordenação `{"SQL injection in payment endpoint","sqli",true}`; `ForClass("money")!=nil`, `ForClass("access_control")!=nil`; trocar o pin idor-nil. Run → FAIL (nil).
- [x] **Step 2: RED probes** — `money_test.go` (fixture DirectClient servindo corpo com número derivado do amount: probe perturba amount→body reflete 2x ⇒ Confirmed; body inerte ⇒ Refuted; transporte explode ⇒ Inconclusive; orçamento/cap como ssrf). `access_control_test.go` (snapshot com último segmento numérico da URL: sibling ID 200+body ⇒ Confirmed "cross-account object served"; 403/404 ⇒ Refuted; 5xx ⇒ Inconclusive; heurística de síntese documentada no cabeçalho — decisão #3 do builder-check).
- [x] **Step 3: RED gate** — teste server: finding VulnClass="Double spend" + snapshot POST ⇒ precheck NÃO grava "non-idempotent replay skipped" (probe roda); VulnClass="SQL Injection" + POST ⇒ continua skipped (pin 2.4 intacto).
- [x] **Step 4: GREEN probes** — `money.go`: regex de params amount-like = mesmo vocabulário de `intercept.MoneyWritePattern` (`amount|value|price|quantity|qty|total|sum|fee|rate|deposit|withdraw|topup|credit|debit`); perturbação ×2 (dobro, zero) cap 4 probes, timeout/budget espelhando ssrf; confirmed = corpo ecoa/deriva o valor perturbado de forma consistente; access_control: swap de dígito no último segmento numérico (+1/−1, cap 2 variantes).
- [x] **Step 5: GREEN classes+gate** — patterns novos em `classPatterns` APÓS os 5 existentes (ordem = prioridade; review-focus #2); casos em `ForClass`; em `RunDeterministicPrecheck` o case `!isIdempotentMethod(snap.Method)` passa a exigir também `canonical != "money"` (comentário citando a decisão #1).
- [x] **Step 6: Run completo** — runner com alvos `./validators/ ./server/` → PASS.
- [x] **Step 7: Commit** — `feat(onda7): validators money+access_control determinísticos + gate relaxado só p/ money`.

### Task 3: Served-model trust log (spec T3)

**Files:**
- Create: `db/migrations/0032_llm_usage_served_model.sql` (`ALTER TABLE llm_usage ADD COLUMN IF NOT EXISTS served_model text`)
- Modify: `db/llm_usage.go` (INSERT :77 + assinatura de recordUsage p/ carried model), `llmrec/llmrec.go` (flag ctx ~:191-194 + finish()/recordUsage), `agent/refusal_fallback.go` (stamp do modelo servido por rung — a ladder já o conhece; happy path carimba requested), `agent/provider.go` se o ponto de wrap-força o ctx.
- Test: `llmrec/*_test.go` (novo `served_model_test.go`), `db/migrate_test.go` (legado NULL-safe, preceito :243).

**Interfaces:**
- Consumes: precedente `WithRefusalTerminalFlag(ctx)` (llmrec.go:194) — mesmo padrão: transport carimba no ctx criado pelo Recorder, finish() lê.
- Produces: coluna `llm_usage.served_model` (NULL só em linhas legadas); log estruturado `[llmrec] served-model mismatch requested=X served=Y` (uma linha por call divergente).

- [x] **Step 1: RED llmrec** — teste: stack fake onde o transport carimba served="rung-model" ⇒ a usage row gravada tem served_model="rung-model"; sem stamp ⇒ served_model==requested (nunca NULL em row nova); mismatch ⇒ linha de log presente (capture por hook de log existente do repo, senão export da func).
- [x] **Step 2: RED db** — migrate_test: coluna existe pós-0032; row legada inspecionável com NULL; recordUsage grava quando preenchido.
- [x] **Step 3: GREEN** — migration + INSERT estendido + flag `withServedModel(ctx)` no llmrec seguindo termFlag + stamp na ladder (promoção/fallback carimba o modelo do rung servido; caminho direto carimba o requested). Data-only: nenhuma query/UI nova (decisão #4).
- [x] **Step 4: Run** — `./llmrec/ ./db/ ./agent/` → PASS.
- [x] **Step 5: Commit** — `feat(onda7): served-model em llm_usage (migration 0032) + stamp via transport ctx + log de mismatch`.

### Task 4: Money-write ask gate (spec T4)

**Files:**
- Modify: `db/db.go` (`seedBuiltins()` :284 — nova rule `[built-in] money write`)
- Test: suite de seed de `db/` (extender o teste de builtins existente) + teste de ordem em `intercept/` (Match: money-URL com método destructive ⇒ deny 80 vence ask 75).

**Interfaces:**
- Consumes: `intercept.MoneyWritePattern` (const, money_write_pattern.go:36) como ÚNICA fonte da regex; convenção `builtinRulePrefix` (intercept.go:746); prioridades: denies 80/90/100.
- Produces: rule seedada `[built-in] money write`, action=ask, priority=75, enabled=true, pattern=MoneyWritePattern.

- [x] **Step 1: RED** — teste db: após seed, rule existe com name/action/priority exatos; re-seed não duplica (ON CONFLICT/replace-by-name como as vizinhas); teste ordem intercept: input JSON de money-path com DELETE ⇒ decisão deny built-in (não ask); money-path POST simples ⇒ ask da rule nova.
- [x] **Step 2: GREEN** — entrada nova em seedBuiltins seguindo a shape das rules vizinhas (regex idêntica àstring de MoneyWritePattern via const Go, não literal duplicado).
- [x] **Step 3: Run** — `./db/ ./intercept/` → PASS.
- [x] **Step 4: Commit** — `feat(onda7): [built-in] money write ask-gate (priority 75) a partir de MoneyWritePattern`.

### Task 5: Fechamento da wave

- [x] **Step 1:** Full gate canônico: `pwsh -NoProfile -File scripts/gates/full_gate.ps1` → FULL_GATE_GREEN.
- [x] **Step 2:** Commit de docs da wave (checkboxes deste plano + ledger com hashes reais).
- [x] **Step 3:** Deploy `scripts/deploy.ps1 -SkipMerge` → DONE_DEPLOY.
- [x] **Step 4:** `scripts/verify-deploy.ps1` → freshness OK; se runner_parity DRIFT → force-recreate runner e reverify.
- [x] **Step 5:** Smoke: `/api/refusals/stats` HTTP200; task 9 viva (nós crescendo ou goals avançando); logs de boot sem identity/config warnings.
- [x] **Step 6:** `.superpowers/sdd/<plano>/progress.md` (criar dir) + ledger final; REVIEWER final da branch (subagente, range desde o commit pré-onda7) → rulings resolvidos ou aceitos.

## Self-review (feito pelo autor do plano)

- Spec coverage: T1→Task1, T2→Task2 (incl. decisões #1/#3), T3→Task3 (#2/#4), T4→Task4; non-goals respeitados (nenhum task toca engine/toolbelt/WS/report); constraints globais repetidas por task. ✓
- Step scan: cada step = um resultado checável; algoritmos dos probes ficam em nível de assinatura+vocabulário (corpo é territory do builder guiado por ssrf.go). ✓
- Type consistency: `ValidateMoney`/`ValidateAccessControl` batem com `ForClass` returns; canonicals idênticos entre classes.go e testes; coluna `served_model` igual na migration e no INSERT; nome da rule idêntico no seed e nos testes. ✓
- Review Focus: 5 falhas mapeadas, cada uma com teste dono (Tasks 1-4 steps citados). ✓
- Proportion: plano ~1.5x o spec — dentro do razoável (steps são decisões, não transcripts). ✓
