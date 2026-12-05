# Onda 4 — Identidade coerente por sessão-alvo (lane stdlib): Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans (inline, decisão do operador já dada para ondas 1/2/3/5/6) to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Toda request da lane stdlib contra um alvo roda com UMA identidade consistente por sessão-alvo (task): mesmo User-Agent decision result, conjunto de headers pinned por engagement quando configurado, sem sobreposição indeterminada entre os três mecanismos de UA.

**Architecture:** Hoje há três origens de UA competindo: (1) `Profile.UserAgent` global via env `ARTEX_TARGET_USER_AGENT` aplicada em `egress.RoundTrip` só quando o request NÃO tem UA (egress/egress.go:473-477); (2) `AssessmentIdentity` por task (config/task_user_agents.go, UA fixo `ARTEX-Assessment/1.0` + engagement ref, apply em `intercept.ApplyAssessmentUserAgent` quando origin permitido, customtool.go:738); (3) UA explícito por tool-spec (customtool headers). A onda 4 consolida numa função única `intercept.ApplyTargetIdentity(req)` com precedência pinada **explícito > assessment identity > profile env**, estende o schema de identidade com `headers` opcionais (conjunto pinned por engagement) e PINNA a consistência com teste entre requests consecutivos da mesma sessão (AC da spec). Ordem de chegada dos headers = writer ordenado do net/http (determinística por conjunto); JA3/TLS e backend DOM (Camoufox/Patchright) ficam documentados como futuras ondas (non-goals do pacote).

**Tech Stack:** Go 1.26 (repo), zero migrations, zero deps novas, testes na convivência (config/*_test, intercept/*_test, server/customtool_*).

**Spec:** `docs/superpowers/specs/2026-12-02-artex-sota-improvement-batch-design.md` §4 onda 4 (:101-104) + `docs/superpowers/specs/2026-12-04-artex-onda6-estrutura-resiliencia-design.md:105` + `docs/audit-20261204-artex-completo-vs-pesquisas.md:142`.

## Global Constraints

- TDD por task (RED observado → impl mínima → GREEN → commit próprio); full gate GREEN antes do wave commit/deploy.
- Deploy: `-SkipMerge` → `verify-deploy.ps1` → tag `artex:local-known-good-<AAAAmmdd>`.
- Precedência pinada (ruling da spec, não negociável por task): **UA explícito (tool-spec/curl) > AssessmentIdentity da task > Profile.UserAgent env**. Em cada camada "só quando vazio" permanece — a consolidação é um PONTO ÚNICO de decisão, não sobrescritos empilhados.
- Compatibilidade byte-a-byte quando nenhuma identidade está configurada (zero-value disabled = comportamento de hoje).
- Bundle cacheado por task: mudanças de wiring valem em task NOVA ou após profile activate (lição 04/12).
- Sem tocar na lane browser (Playwright MCP) nem no egress-guard (allowlist) nesta onda.

## Review Focus

1. Task SEM identity configurada ⇒ nenhum header novo em request alguma (parity byte-a-byte com hoje). Testa em T1.
2. Request com UA explícito numa task COM identity ⇒ explícito vence (identity não pisa). Testa em T1.
3. Origin fora da allowlist da identity ⇒ sem UA de assessment (regra de origem existente preservada). Testa em T1.
4. Requests consecutivos da MESMA sessão-alvo ⇒ mesmo conjunto de identidade; conversas (ConversationID≠0) continuam fora. Testa em T1.
5. Config malformada nova (`headers` com chave inválida/valor com control char) ⇒ erro de load claro, não panic. Testa em T1.
6. Lane WebFetch: origin DENTRO da allowlist ⇒ UA/headers da identidade; origin FORA ⇒ default `norma/0.4` (a regra de origem sobrevive à coerência). Testa em T1.

---

### Task 1 — ApplyTargetIdentity unificado + headers pinned por engagement + lane WebFetch coerente

**Achado de auditoria (pré-read 04/12):** a lane WebFetch NÃO aplica nenhuma identidade hoje — a norma (fork `BaaRai/Norma v0.4.13`, replace no go.mod) hardcode `user-agent: norma/0.4` em todo request (:236, retry direto :242) e o `WebFetchConfig` não tem gancho de headers. Como WebFetch é a lane de recon que mais martela o alvo, a coerência por sessão exige mudar o fork: campos estáticos (`UserAgent`, `Headers`) + funcs por-request (`UAFunc`, `HeadersFunc`) — as funcs preservam a regra de ORIGEM da assessment identity (gate por URL em runtime, algo que config estático não expressa).

**Files:**
- Fork: `BaaRai/Norma` (clone novo em Projetos\Norma; tag `v0.4.14`; push) — `tool/webfetch.go`: WebFetchConfig += `UserAgent string`, `Headers map[string]string`, `UAFunc func(*http.Request) string`, `HeadersFunc func(*http.Request) map[string]string`; runner aplica default `norma/0.4` → UserAgent/Headers → funcs por-request (última palavra); teste no fork cobrindo precedência
- Modify: `artex/go.mod` (replace ⇒ v0.4.14) + go.sum via `go mod tidy` (container na bridge default, precedente gofpdf)
- Modify: `config/task_user_agents.go` (schema `headers` opcional: `map[string]string`, validação = nome token-legítimo + valor sem control chars; accessor `Headers()` cópia defensiva; UA/origins intactos)
- Create: `intercept/target_identity.go` (`ApplyTargetIdentity(req *http.Request) bool` — implementação da precedência pinada; `ApplyAssessmentUserAgent` vira wrapper fino preservado p/ call sites existentes)
- Modify: call sites: `server/customtool.go:738` → unificado; `agent/webfetch.go` withWebFetch passa `UAFunc/HeadersFunc` capturando o `scope` já lido em :27 (decisão por URL em runtime = regra de origem preservada)
- Modify: `config.example.json` (exemplo com `headers`)
- Test: `config/task_user_agents_test.go` (extend: headers válidos/inválidos/cópia defensiva), `intercept/target_identity_test.go` (matrix de precedência + paridade zero-value + consecutividade), `server/assessment_identification_test.go` (regressão do call site), `agent/webfetch_identity_test.go` (UAFunc wiring: origin permitido ⇒ identity; fora ⇒ default)

**Interfaces:**
- Produces: `intercept.ApplyTargetIdentity(req) bool`; `config.AssessmentIdentity.Headers() map[string]string`; norma `WebFetchConfig.{UserAgent,Headers,UAFunc,HeadersFunc}`.
- Headers pinned aplicados APÓS a regra de UA (nomes canônicos; `User-Agent` no map é ignorado — UA tem regra própria de precedência).

- [x] **Step 1: RED** — tests de config (headers roundtrip/validação) + matrix de precedência (explícito>identity>env; origin fora; conversa fora; zero-value parity) + teste de consecutividade (2 requests mesma sessão ⇒ headers idênticos) + teste do wiring webfetch. FAIL esperado: undefined ApplyTargetIdentity/Headers/UAFunc.
- [x] **Step 2: rodar e ver FAIL.**
- [x] **Step 3: impl** mínima — fork Norma v0.4.14 primeiro (campos+funcs+teste próprio+tag+push), bump do replace+tidy, depois schema/intercept/call sites/exemplo.
- [x] **Step 4: GREEN** — `go test ./config/ ./intercept/ -count=1` + `go test ./agent/ -run 'WebFetch' -count=1` + `go test ./server/ -run 'Assessment|CustomTool' -count=1`.
- [x] **Step 5: commit** — `feat(identity): ApplyTargetIdentity unificado + headers pinned por engagement + lane WebFetch coerente via Norma v0.4.14 (onda 4.1)`.

### Task 2 — Gates + wave commit + deploy + smoke

- [x] **Step 1:** `quick_bv.ps1` (build + vet config intercept server agent egress) → **FULL_GATE_GREEN**.
- [x] **Step 2:** wave commit (checkboxes + ledger preenchidos).
- [x] **Step 3:** deploy `-SkipMerge` → verify §§1-9 + paridade runner → tag known-good do dia.
- [x] **Step 4:** smoke: (a) task com identity configurada → requests do alvo carregam o UA pinned (log de tráfego ou node_detail); (b) `/api/refusals/stats` + noise snapshot (onda 3) seguem respondsando pós-restart; (c) task 9 recuperada no boot (engine recovery) sem erro de identidade.
- [x] **Step 5:** ledger final + fechamento do pacote (ondas 6→5→3→4 completas).

## Ledger

- [x] Task 1 · commit 2989a50
- [x] Task 2 · commit 75f0703 (wave) + 351eab7 (mount config.json) + fix rw no mount; deploy DONE_DEPLOY ~00:23 UTC, tag artex:local-known-good-20261204, parity runner/worker OK pós force-recreate; smoke: refusals/stats HTTP200 (cyber 24 / 1,024,815 tok), config carregado 0600 sem warning "ignores entries", tasks 9+11 com planner round ativo pós-recovery
- [x] Reviewer final (range f8d0cb2..HEAD) · SHIP-WITH-FIXES, 8 rulings — todos resolvidos no commit 415c9eb: R1 identidade atômica no hop fora-da-origin (UA+pinned headers caem juntos), R2 colisão de case rejeitada no load, R3 User-Agent filtrado do map do WebFetch, R4 seed normodl no ci.yml/release.yml, R5/R7 docs (frase stale + transport-managed), R6 alias morto removido, R8 gofmt nos 8 arquivos. FULL_GATE_GREEN (buildvet 1204s / alltests RC=0 1194s / sandbox 24/24) → deploy DONE_DEPLOY 02:02 UTC + runner parity corrigida (force-recreate) + freshness OK baseline 415c9eb. Ops bônus: tasks 9/11 destravadas (needs_attention desde 21:31 por cadeia de LLM esgotada) via nudge planner_progress + restart do artex → task 9 'active', nós 4043→4051, 42 chamadas/3min. Pacote ondas 6→5→3→4 FECHADO.