# ARTEx Onda 2 — Falsos Positivos & Fronteira de Custo (Implementation Plan)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Cortar falsos positivos (canary tokens por task + validators determinísticos top-N) e tornar o custo mensurável e roteável (tabela de tiers por categoria de passo + ledger de custo por chamada + tokens-per-cell), mais runbook SSO/SAML/OIDC e correção do split de imagens do worker — os deltas HIGH/P1 da pesquisa SOTA aprovados na design doc.

**Architecture:** Canaries = string rara por task plantada nas respostas HTML do alvo via tamper hook existente (`traffic_tamper_hooks`, fase response, source selado como segredo) — finding que cita o canary da própria task marca `canary_matched=true` no registro. Validators determinísticos = pacote novo `validators` com probes não-AI (clean-replay + mutação) por classe, rodando sobre o snapshot MITM já amarrado ao finding; finding só vira `confirmed` pelo caminho automático com passe/limpo do validator (humano sempre confirma via API). Custo: `llm_records` (imutável) × preços de `llm_profiles`, atribuído por lane (`worker`/`planner`/`judge`/…) e por célula via regex no `session_id` (`exp<N>-worker-i<INTENT_ID>` carrega o intent exato — `agent/worker.go:114`). Worker image gorda por padrão (mesmos pins da imagem principal).

**Tech Stack:** Go 1.26 (module `github.com/Autumn-27/artex`), PostgreSQL 16, padrão TDD da sessão (docker test com DSN live), skills em Markdown, hookvm (VM Go-subset dos tamper hooks).

**Spec:** `docs/superpowers/specs/2026-12-02-artex-sota-improvement-batch-design.md` §4 (Onda 2, itens 2.1–2.5) + nota de fechamento (worker-image split) + decisão #6 (abordagem A do operador, 2026-12-03).

## Global Constraints

- TDD por task: RED observado → implementação mínima → GREEN → commit próprio (padrão da sessão; ledger da onda 1 no plan anterior).
- Gate full (`%TEMP%\opencode\full_gate.ps1`, `-timeout 30m` nos go tests) GREEN antes do commit de onda e do deploy. Runs longas auto-background; sem escrita em `.go` durante run ativa (bind mount).
- Deploy: `scripts\deploy.ps1 -SkipMerge` → `scripts\verify-deploy.ps1` (§1–9) → tag de rollback `artex:local-known-good-<AAAAmmdd>`.
- Testes docker: `docker run --rm --network artex_default -v C:\Users\Administrator\Desktop\Projetos\artex:/src -v artex-gocache:/go -w /src -e ARTEX_PG_DSN="postgres://artex:Vt7kQ2mX9pLr4WzN6cB3jH8s@postgres:5432/artex?sslmode=disable" golang:1.26.11-bookworm@sha256:ea47ee45f1284d60f9cc09cb2c3bb4f508c256b640bd8bb30342ff13d1adcb52 go test ./<pkg>/ -run '<filter>' -count=1`
- Testes PG usam o padrão `db.SkipPGUnavailable` (`db/testpg.go`); nada quebra sem PG.
- `llm_records` é fonte só-leitura: nenhuma mudança no schema dela nesta onda.
- Sem novas dependências Go pesadas (stdlib + o que o module já usa).
- Canaries nunca vazam para prompts (teste explícito na Task 2) e são únicos por task.
- Migrations desta onda: **exatamente 0028 e 0029** (0027 é a última hoje); pattern idempotente dos siblings + rollback em `scripts/sql/`.
- LLM segue como risk-gate de ações, **nunca** validador de finding (2.4).
- Probes determinísticos só rodam sobre request original GET/HEAD (alvos de produção: replay não-idempotente = risco money-path).

## Review Focus

1. **Tamper hook em HTML patológico** (sem `</html>`, corpo > `rewrite.MaxBodySize`, não-UTF8) → hook é fail-open: página íntegra, canary ausente, sem panic. Teste: rodar o programa hookvm direto contra HTML truncado/binário na Task 1.
2. **Duas tasks concorrentes compartilhando o capture-proxy** → canary da task A aparece nas páginas da task B. Match é apenas contra o token da PRÓPRIA task (evita FP cruzado). Teste PG na Task 1 (finding cita token de outra task → `canary_matched=false`).
3. **Replay determinístico em endpoint stateful de produção** (POST de transferência bancária enviado duas vezes) → pre-check pula originais não-GET/HEAD com `inconclusive` (zero sends extras). Teste na Task 4 (client fake conta requests).
4. **Burst de probes SQLi em produção frágil** → teto de 6 probes × 3s + budget total 20s, tudo através do recording proxy (escopo aplicado upstream). Teste na Task 3 (assert ≤ N requests no alvo fake).
5. **Perfil sem preço no ledger** (coluna NULL / perfil apagado) → `priced=false`, custo 0, sem NaN/panic. Teste na Task 5.

## Tasks

### Task 1 — 2.1 Canaries: gerador + plantio via tamper hook + marcação no finding

**Files:**
- Create: `canary/canary.go` (pacote folha `github.com/Autumn-27/artex/canary`)
- Create: `canary/canary_test.go`
- Create: `db/migrations/0028_task_canaries.sql` + `scripts/sql/0028_task_canaries_rollback.sql`
- Create: `db/task_canaries.go`, `db/task_canaries_test.go`
- Modify: `db/finding_traffic.go:378` (`RecordFindingInput`/`RecordedFinding` ganham `CanaryMatched bool`) e `:471` (`RecordFinding` calcula e persiste)
- Modify: `server/task_llm.go:920` (função que chama `s.wireTaskLessons`) — chamada best-effort de `EnsureTaskCanary` no mesmo builder de bundle
- Modify: `docker-compose.yml` — env `ARTEX_TAMPER_HOOKS_ENABLED=1` no serviço `artex` (comentário: liga os tamper hooks do capture-proxy, fail-open por hook)

**Interfaces:**
- Produces: `canary.Generate() string` (formato `axc-` + 16 hex de `crypto/rand`); `canary.Comment(token) string` (<!-- axc-… -->); `canary.Contains(text, token) bool`; `canary.HookSource(token) string` (programa hookvm, fase response, token embutido — source é selado como segredo pelo CRUD existente). `db.EnsureTaskCanary(ctx, taskID int64) (token string, created bool, err error)`; `db.TaskCanaryToken(ctx, taskID) (string, bool, error)`; coluna `findings.canary_matched`.
- Consumes: `db.CreateTrafficTamperHook`/`ToggleTrafficTamperHook`/`UpdateTrafficTamperHook` (`db/traffic_tamper_hooks.go:189,253,219`); hookvm `Compile("response", src)` para o teste de compilação.

- [x] **Step 1: Escrita dos testes falhando** — `canary/canary_test.go`: formato `^axc-[0-9a-f]{16}$`; 10k gerações únicas; `Contains` true/false; `Comment` contém o token; `hookvm.Compile("response", canary.HookSource(tok))` err==nil. E `db/task_canaries_test.go` (PG): `EnsureTaskCanary` 2× → mesmo token, `created=false` na 2ª; duas tasks → tokens distintos; hook existe `enabled=true`, `phase='response'`, matchers content-type html; `RecordFinding` com token no summary → `canary_matched=true`; sem token → false; finding que cita token de OUTRA task → false. (onda 2 T1 · commit 5df3be5)
- [x] **Step 2: Rodar e observar FAIL** (filtros: `TestCanary`, `TestTaskCanary`). (onda 2 T1 · commit 5df3be5)
- [x] **Step 3: Implementar.** Migration 0028 (idempotente, pattern dos siblings): (onda 2 T1 · commit 5df3be5)
  ```sql
  CREATE TABLE IF NOT EXISTS task_canaries (
      task_id    BIGINT PRIMARY KEY REFERENCES tasks(id) ON DELETE CASCADE,
      token      TEXT NOT NULL,
      hook_id    BIGINT NOT NULL DEFAULT 0,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now()
  );
  ALTER TABLE findings ADD COLUMN IF NOT EXISTS canary_matched BOOLEAN NOT NULL DEFAULT false;
  ```
  Hook por task: nome `canary-task-<id>`, priority 500, matchers `{"resp_headers":[{"name":"content-type","value_regex":"text/html"}]}`, phase `response`. Programa hookvm (fonte de `canary.HookSource`, TOKEN = placeholder substituído):
  ```go
  package hook

  import "strings"

  func OnResponse(resp *Response) error {
  	ct := resp.Headers["Content-Type"]
  	if len(ct) == 0 {
  		ct = resp.Headers["content-type"]
  	}
  	if len(ct) == 0 || !strings.Contains(strings.ToLower(ct[0]), "text/html") {
  		return nil
  	}
  	b := string(resp.Body)
  	if strings.Contains(b, "axc-TOKEN") {
  		return nil
  	}
  	marker := "<!-- axc-TOKEN -->"
  	if i := strings.LastIndex(b, "</html>"); i >= 0 {
  		nb := make([]byte, 0, len(b)+len(marker))
  		nb = append(nb, b[:i]...)
  		nb = append(nb, marker...)
  		nb = append(nb, b[i:]...)
  		resp.Body = nb
  	} else {
  		resp.Body = append(resp.Body, []byte(marker)...)
  	}
  	return nil
  }
  ```
  `EnsureTaskCanary`: INSERT `ON CONFLICT DO NOTHING` + SELECT; se criado → `CreateTrafficTamperHook` → `ToggleTrafficTamperHook(enabled)` → atualizar `hook_id` (falha em qualquer passo → remover hook/row, retornar erro). Em `RecordFinding` (`db/finding_traffic.go:471`): após o insert, `TaskCanaryToken(task)` e `Contains` em name+summary+evidence+report → `UPDATE findings SET canary_matched=true` (mesmo fluxo tx). Start de task: na função que chama `s.wireTaskLessons(t, wk, pl)` (`server/task_llm.go:920`) chamar `EnsureTaskCanary` best-effort (log `[canary] task <id> planted|existing|off`, erro não bloqueia a run; off se `ARTEX_CANARY_TOKENS=0`).
- [x] **Step 4: Rodar e observar PASS** (mesmos filtros + `go build ./...`). (onda 2 T1 · commit 5df3be5)
- [x] **Step 5: Commit** `feat(canary): per-task canary tokens planted via tamper hook + finding mark (onda 2.1)`. (onda 2 T1 · commit 5df3be5)

### Task 2 — 2.1 Canaries: rotação por task + teste de não-vazamento + export

**Files:**
- Create: `server/canary.go`, `server/canary_test.go`
- Create: `db/task_canaries_rotate_test.go` (ou extender `db/task_canaries_test.go`)
- Modify: `db/task_canaries.go` (+ `RotateTaskCanary`)
- Modify: rota em `server/server.go` (tabela ~:837+): `POST /api/tasks/{id}/canary/rotate`
- Modify: `FindingDTO` + `findingFromDB` (json export) + `report.FindingsMarkdown` (linha `Canary: matched|absent`) — localizar em `server/server.go` (export :2664+) e `report/report.go`

**Interfaces:**
- Produces: `db.RotateTaskCanary(ctx, taskID) (token string, err error)` (novo token, `UpdateTrafficTamperHook` bumping versão preservando `enabled`, atualiza row); resposta JSON `{task_id, token}`.
- Consumes: Task 1.

- [x] **Step 1: Testes falhando.** (a) `RotateTaskCanary` → token novo ≠ anterior, hook na versão+1 ainda enabled, match continua valendo (finding novo cita token novo → true; token antigo → false). (b) Não-vazamento: harness de montagem de prompt do worker (pattern de `agent/worker_cache_prefix_test.go:198`) com goal SEM o token → `req.System` + todas as messages NÃO contêm o token; idem montagem do planner (pattern de `agent/planner.go` testes de `plannerSystem`). (c) Export JSON contém `canary_matched`. (onda 2 T2 · commit 0a87574)
- [x] **Step 2: Observar FAIL.** (onda 2 T2 · commit 0a87574)
- [x] **Step 3: Implementar** rota + rotate + DTO/md. (onda 2 T2 · commit 0a87574)
- [x] **Step 4: PASS.** (onda 2 T2 · commit 0a87574)
- [x] **Step 5: Commit** `feat(canary): rotation endpoint, prompt non-leak test, export field (onda 2.1)`. (onda 2 T2 · commit 0a87574)

### Task 3 — 2.4 Validators determinísticos: framework + clean-replay + classe SQLi

**Files:**
- Create: `validators/types.go`, `validators/client.go`, `validators/replay.go`, `validators/sqli.go`, `validators/fixtures_test.go`, `validators/sqli_test.go`

**Interfaces:**
- Produces (consumidos pela Task 4 e pela gate):
  ```go
  package validators

  type Outcome string // "confirmed" | "refuted" | "inconclusive"

  type ProbeResult struct {
      Class    string
      Outcome  Outcome
      Stable   bool
      Evidence []string
  }

  type Snapshot struct {
      Method  string
      URL     string
      Headers map[string][]string
      Body    []byte
  }

  type Capture struct {
      Status  int
      Body    []byte
      Latency time.Duration
  }

  type Client interface {
      Do(ctx context.Context, req *http.Request) (*Capture, error)
  }

  func CleanReplay(ctx context.Context, c Client, snap Snapshot) (stable bool, ev []string)
  func ValidateSQLi(ctx context.Context, c Client, snap Snapshot) ProbeResult
  ```
- Consumes: snapshot MITM via bindings do finding (`f.TrafficBindings[i].Snapshot.ReqHead/ReqBody` — mesma fonte que o export json usa, `server/server.go:2689-2692`).

Regras pinadas:
- `CleanReplay`: resends o request original; antes de comparar, descarta headers voláteis dos dois lados (`Date`, `Set-Cookie`, `Content-Length`, `Transfer-Encoding`, `Connection`); compara status + sha256 do body (igual exato); mismatch → `stable=false` + nota curta (delta de tamanho/primeiro byte divergente).
- `ValidateSQLi`: clean-replay primeiro; depois até **6 probes** (teto duro), 3s cada, budget total 20s: `'` e `"` injetados em cada query-param (e nos 2 primeiros campos de form-urlencoded, se aplicável) + variante booleana `x' OR '1'='1` num param. Sinais de `confirmed`: erro-SQL na resposta (`(?i)(SQLSTATE\[|ORA-\d{5}|Unclosed quotation mark|syntax error at or near|You have an error in your SQL)`) OU mudança de status OU delta de corpo além das variações voláteis entre baseline/probe. Baseline estável + zero reação em todos os probes → `refuted` (limitação documentada: SQLi cega pode passar — retester avalia risco). Timeout/erro de rede → `inconclusive`.

- [x] **Step 1: Testes falhando** em `fixtures_test.go`/`sqli_test.go` com alvo fake `httptest`: (onda 2 T3 · commit c91ebec)
  - `/search?q=` **TP**: corpo lista linhas `RESULT_ROWS`; `q=x'` aciona texto `SQLSTATE[42000]`; variante booleana muda contagem → `confirmed`, `Stable=true`.
  - `/reflect?q=` **FP**: ecoa a query estável, sem assinatura SQL → `refuted`.
  - **edge**: endpoint com sleep 5s → `inconclusive` (timeout).
  - Teto: assert ≤ 6 requests recebidos pelo alvo no caso TP.
- [x] **Step 2: Observar FAIL.** (onda 2 T3 · commit c91ebec)
- [x] **Step 3: Implementar** framework + `ValidateSQLi`. `client.go` traz `DirectClient(proxyURL string) Client` (http.Client com transport de proxy — usado na Task 4 apontando p/ recording proxy `:8788`; unit tests usam client direto). (onda 2 T3 · commit c91ebec)
- [x] **Step 4: PASS.** (onda 2 T3 · commit c91ebec)
- [x] **Step 5: Commit** `feat(validators): deterministic probe framework, clean replay, SQLi class (onda 2.4)`. (onda 2 T3 · commit c91ebec)

### Task 4 — 2.4 Validators: XSS/SSTI/path-traversal/SSRF + gate de confirm + pre-check no retest

**Files:**
- Create: `validators/xss.go`, `validators/sst.go` (SSTI), `validators/traversal.go`, `validators/ssrf.go`, `validators/classes.go` + testes par (`validators/xss_test.go` etc. podem virar subtests de um único arquivo `classes_test.go`)
- Create: `db/migrations/0029_finding_validations.sql` + rollback; `db/finding_validations.go`, `db/finding_validations_test.go`
- Modify: `db/findings.go:836` (`SetFindingStatus`) + `db/notification.go:503,536` (variantes WithNotify) — gate
- Create: `server/finding_validation_run.go`, `server/finding_validation_run_test.go` (core `RunDeterministicPrecheck`)
- Modify: `server/finding_retests.go:61` (`startFindingRetest`) — invoca o pre-check antes de criar a sessão do retester e injeta o bloco no prompt inicial dele (localizar onde a mensagem inicial do retester é montada nesse fluxo)
- Modify: handlers HTTP de status de finding (single/bulk — `bulk_finding_status_test.go` indica a rota) — marcam `db.WithOperatorOverride(ctx)`

**Interfaces:**
- Produces:
  ```go
  func ValidateXSS(ctx context.Context, c Client, snap Snapshot) ProbeResult
  func ValidateSSTI(ctx context.Context, c Client, snap Snapshot) ProbeResult
  func ValidateTraversal(ctx context.Context, c Client, snap Snapshot) ProbeResult
  func ValidateSSRF(ctx context.Context, c Client, snap Snapshot) ProbeResult

  // classes.go — fonte única dos 5 verbetes usados pela gate e pelo pre-check:
  func MatchClass(vulnclassText string) (canonical string, ok bool) // "sqli"|"xss"|"ssti"|"traversal"|"ssrf"
  func ForClass(canonical string) func(context.Context, Client, Snapshot) ProbeResult // nil se fora do top-N
  ```
  `db.RecordFindingValidation(ctx, findingID int64, r validators.ProbeResult) error`; `db.HasPassingValidation(ctx, findingID) (bool, error)` (`outcome <> 'refuted'`); sentinel `db.ErrFindingNeedsValidation`.
- Consumes: Task 3 (framework), `finding_traffic_bindings`/snapshots, `server.startFindingRetest` (`server/finding_retests.go:61`).

Regras pinadas:
- **Semântica por classe** (TP/FP/edge em fixtures, mesmas regras de teto/budget da Task 3): XSS: payload `<img src=x onerror=axcvx>` refletido **sem escape** (`&lt;img` não conta) → confirmed; refletido escapado → refuted; não refletido → inconclusive (DOM XSS é limitação documentada). SSTI: `{{7*7}}`, `${7*7}}`… (4 payloads) avaliados como `49` no ponto mutado vs baseline → confirmed; baseline estável e nada avaliado → refuted. Traversal: `..%2f..%2f..%2fetc%2fpasswd` e `....//....//` no último segmento de path + 1 query-candidato; marcador `root:` ou conteúdo secreto → confirmed. SSRF: aponta param de URL para blackhole `http://10.255.255.1:81/` — latency delta ≥ 2× baseline ou timeout no probe → confirmed; respostas idênticas e rápidas → refuted (heurística documentada).
- **Migration 0029**:
  ```sql
  CREATE TABLE IF NOT EXISTS finding_validations (
      id         BIGSERIAL PRIMARY KEY,
      finding_id BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
      vulnclass  TEXT NOT NULL,
      outcome    TEXT NOT NULL CHECK (outcome IN ('confirmed','refuted','inconclusive')),
      detail     JSONB NOT NULL DEFAULT '{}',
      created_at TIMESTAMPTZ NOT NULL DEFAULT now()
  );
  CREATE INDEX IF NOT EXISTS idx_finding_validations_finding ON finding_validations(finding_id, id DESC);
  ```
- **Gate**: em `SetFindingStatus` (e wrappers), se alvo == `confirmed` E `MatchClass(f.vulnclass)` ok E `!HasPassingValidation` E sem `db.WithOperatorOverride(ctx)` → erro `ErrFindingNeedsValidation` (server mapeia 409 com a classe no texto). Caminho automático = conclusão do retest (`db/notification.go:661` região); caminhos HTTP manuais levam override (humano sempre confirma).
- **Pre-check** (`RunDeterministicPrecheck`): sem binding de tráfego → grava `inconclusive` detail `no bound traffic`; método original ≠ GET/HEAD → grava `inconclusive` detail `non-idempotent replay skipped` (ZERO requests enviados); senão `CleanReplay` + probe da classe. Resultado gravado em `finding_validations` e pré-fixado no prompt inicial do retester: `DETERMINISTIC PRECHECK: outcome=…, stable=…, evidence: …` (o retester é o risk-gate, não re-valida).

- [x] **Step 1: Testes falhando.** Fixtures por classe (TP/FP/edge × 4 = 12 subtests); matriz `MatchClass` (~15 strings: "SQL Injection", "sql injection on /search", "XSS", "Cross-Site Scripting (Reflected)", "SSTI", "Server-Side Template Injection", "Path Traversal", "Directory traversal", "LFI", "SSRF", "IDOR"→false, "CSRF"→false); gate PG: `confirmed` sem row → `ErrFindingNeedsValidation`; com row `confirmed` → ok; com row `inconclusive` → ok; com row `refuted` → bloqueado; com `WithOperatorOverride` → ok; pre-check: POST → 0 requests no client fake e row `inconclusive`. (onda 2 T4 · commit 229a43e)
- [x] **Step 2: Observar FAIL.** (onda 2 T4 · commit 229a43e)
- [x] **Step 3: Implementar** (classe por classe, gate, pre-check). (onda 2 T4 · commit 229a43e)
- [x] **Step 4: PASS** (filtros `TestValidate`, `TestMatchClass`, `TestGate`, `TestPrecheck` + `./validators/ ./db/ -run 'Finding'`). (onda 2 T4 · commit 229a43e)
- [x] **Step 5: Commit** `feat(validators): xss/ssti/traversal/ssrf probes + confirmed gate + retest pre-check (onda 2.4)`. (onda 2 T4 · commit 229a43e)

### Task 5 — 2.2 Re-tier: tabela de roteamento por categoria + ledger de custo por chamada

**Files:**
- Create: `agent/tier_table.go`, `agent/tier_table_test.go`
- Create: `db/cost_ledger.go`, `db/cost_ledger_test.go`
- Create: `server/cost_ledger.go`, `server/cost_ledger_test.go`; rota `GET /api/tasks/{id}/cost-ledger?since=<rfc3339>` em `server/server.go`

**Interfaces:**
- Produces:
  ```go
  // agent: tabela ADVISORY (dados; o rebind real continua sendo ação de runtime do operador)
  type Tier string // "frontier" | "workhorse" | "volume"
  func TierFor(cat StepCategory, provider string) Tier
  // claude: offensive→frontier, defensivo→workhorse, rotina→volume ; não-claude: volume (fora do cyber-classifier)

  // db: custo medido por lane+modelo, preços de llm_profiles
  type CostRow struct {
      Lane, Model string
      Calls       int
      InputTokens, OutputTokens, CacheRead, CacheWrite int64
      Priced      bool
      EstCostUSD  float64
  }
  func CostLedger(ctx context.Context, taskID string, since time.Time) ([]CostRow, error)
  ```
- Consumes: `step_category.go` (primitiva da onda 1), `llm_records` (cols `worker`, `profile_name`, tokens — só leitura), `llm_profiles.price_{input,output,cache_read,cache_write}_per_m NUMERIC(12,6)` (`db/schema.sql:1553-1556`).

SQL núcleo (`cost_ledger.go`): `SELECT lr.worker AS lane, lr.model, count(*), coalesce(sum(...)) … , p.price_input_per_m::float8 … FROM llm_records lr LEFT JOIN llm_profiles p ON p.name = lr.profile_name WHERE lr.task_id = $1 AND lr.ts >= $2 GROUP BY lane, model, prices ORDER BY lane, model`. Custo em Go: `tokens/1e6 * price` (preço NULL → 0 + `Priced=false`; LEFT JOIN captura perfil apagado). Resposta do endpoint: `{rows:[CostRow], advice:[{category, tier}]}` (advice = `TierFor` para cada categoria de `step_category`).

- [x] **Step 1: Testes falhando.** `TierFor` golden (tabela completa: 3 categorias × claude/não-claude); PG: perfis fixture com preços conhecidos (ex.: in 0.30 / out 1.20 / cr 0.006 / cw 0.03 por M) + rows de `llm_records` (lanes `worker`/`planner`/`judge`, task alheia de fora, row antes de `since` de fora) → totais e `EstCostUSD` exatos (tolerância 1e-9); perfil sem preço → `Priced=false`, sem NaN; endpoint: 200 + shape, task inexistente → 200 vazio. (onda 2 T5 · commit daabf2d)
- [x] **Step 2: Observar FAIL.** (onda 2 T5 · commit daabf2d)
- [x] **Step 3: Implementar.** (onda 2 T5 · commit daabf2d)
- [x] **Step 4: PASS.** (onda 2 T5 · commit daabf2d)
- [x] **Step 5: Commit** `feat(cost): step-category tier table + per-call cost ledger endpoint (onda 2.2)`. (onda 2 T5 · commit daabf2d)

### Task 6 — 2.3 Tokens-per-cell: agregação por célula + relatório por task

**Files:**
- Create: `db/cell_costs.go`, `db/cell_costs_test.go`
- Create: `server/cells.go`, `server/cells_test.go`; rota `GET /api/tasks/{id}/cells?format=json|md` em `server/server.go`

**Interfaces:**
- Produces:
  ```go
  type CellRow struct {
      Cell string // "intent 5" | "planning" | "main" | "goals" | "compaction" | "judge" | <outra lane>
      IntentID int64 // >0 somente p/ células de intent
      Calls int
      InputTokens, OutputTokens, CacheRead, CacheWrite int64
      EstCostUSD float64
      Findings int // findings com node_id == intent
  }
  func CellCosts(ctx context.Context, taskID string) ([]CellRow, error)
  ```
Atribuição EXATA (sem janela temporal): o `session_id` do `llm_records` carrega o intent — regex `^exp\d+-worker-i(\d+)$` → intent `$1`; `^exp\d+-planner$` → `planning`; `^exp\d+-main(-s\d+)?$` → `main`; `^exp\d+-goals$` → `goals`; `^exp\d+-compactor$` → `compaction`; resto → valor da coluna `worker` (ex.: `judge`). Custo como na Task 5 (mesma JOIN; extrair helper compartilhado se duplicar). `Findings`: `SELECT node_id::text, count(*) FROM findings WHERE task_id=$2::bigint AND node_id IS NOT NULL GROUP BY 1` mesclado em Go (cell `intent N` ↔ node_id N; intents apagados mantêm linha órfã, documentado).

- [x] **Step 1: Testes falhando** (grafo sintético): rows de `llm_records` p/ `exp7-worker-i5` (3 calls com tokens distintos), `exp7-planner`, `exp7-main-s2`, `exp7-goals`, lane `judge`, 1 sessão desconhecida; finding com `node_id=5`. Assert: célula `intent 5` soma exata dos 3 calls + `Findings=1`; buckets `planning`/`main`/`goals`/`judge` corretos; **consistência**: `sum(Calls)` == `count(*)` de `llm_records` da task (qualquer sessão nova cai em algum bucket); `format=md` retorna tabela ordenada por custo desc contendo a linha do intent 5. (onda 2 T6 · commit c707245)
- [x] **Step 2: Observar FAIL.** (onda 2 T6 · commit c707245)
- [x] **Step 3: Implementar.** (onda 2 T6 · commit c707245)
- [x] **Step 4: PASS.** (onda 2 T6 · commit c707245)
- [x] **Step 5: Commit** `feat(cost): tokens-per-cell aggregation + per-task report endpoint (onda 2.3)`. (onda 2 T6 · commit c707245)

### Task 7 — 2.5 Skill `sso-idp` (SAML/OIDC) + seed de visibilidade

**Files:**
- Create: `skills/sso-idp/SKILL.md`
- Modify: `db/db.go:412` — `builtinSkillVisibility` ganha `"sso-idp": {"pentest", "worker"}`
- Modify/Create: `db/skill_visibility_test.go` (extender) + teste de snapshot de prompt (ver abaixo)

**Conteúdo mínimo do SKILL.md** (espelhar o shape do frontmatter/header de `skills/api-recon/SKILL.md`): Recon (endpoints de metadata `/saml/metadata` / `.well-known/openid-configuration` + variação de paths), Superfície SAML (ACS/relay-state IDOR, replay de assertion, XML Signature Wrapping em respostas do IdP, clock-skew, attribute-mapping confiado demais, XEE/entity expansion), Superfície OIDC (open redirect em `redirect_uri`, PKCE ausente/em弱, nonce reuse, token vazar no fragment/query, back-channel logout, confusão de `aud`), Verificação de credenciais de service (certs SAML, client secret em redirect), Checklist de evidência p/ registrar finding bem amarrado.

**Interfaces:**
- Consumes: seed existente `seedBuiltinSkillVisibility` (`db/db.go:425` — insert-if-absent, toggle-off do usuário nunca ressurge).

- [x] **Step 1: Testes falhando.** PG: após boot do DB de teste, rows `enabled=true` p/ `pentest` e `worker`; nenhum outro papel habilitado por default. Snapshot: montar prompt do worker (harness de `agent/worker_cache_prefix_test.go`) → bloco de skills visíveis lista `sso-idp`; prompt do planner/auto NÃO lista montagem real do índice de skills: `SkillIndexBlock(names)` em `agent/deferred.go:45`, tests de referência `agent/skill_index_test.go` e `agent/deferred_test.go` — o nome da skill entra nesse `names` via visibilidade do papel. (onda 2 T7 · commit 5c161e1)
- [x] **Step 2: Observar FAIL.** (onda 2 T7 · commit 5c161e1)
- [x] **Step 3: Implementar** (arquivo + seed). (onda 2 T7 · commit 5c161e1)
- [x] **Step 4: PASS.** (onda 2 T7 · commit 5c161e1)
- [x] **Step 5: Commit** `feat(skills): sso-idp SAML/OIDC runbook + visibility seed (onda 2.5)`. (onda 2 T7 · commit 5c161e1)

### Task 8 — Worker-image split + gates + deploy

**Decisão registrada:** engordar o **Dockerfile.worker padrão** (mesma base python:3.12 da imagem principal + suite de scanners com os MESMOS pins do `Dockerfile` principal). Motivo: uma imagem = zero configuração nova (`ARTEX_WORKER_IMAGE`/profile extra criariam drift); o runner já fixa `Cmd=["/usr/local/bin/artex-exec-wrap","--init"]` e `User 10001` no create (`sandbox/docker.go:550-576`), então qualquer imagem que carregue o exec-wrap funciona — e a nossa carrega. Contratos de memória/CPU do worker (256MiB/500M, `sandbox/docker.go:528-529`) MUDAM (nuclei roda em modo leve; nota em `docs/SANDBOX.md`).

**Files:**
- Modify: `Dockerfile.worker` (reescrita)
- Modify: `docker-compose.yml` (se o deploy não construir a worker image automaticamente — checar `scripts/deploy.ps1` e ajustar o target de build)
- Modify: `docs/SANDBOX.md` (nota: worker agora leva a suite; limites de memória mantidos)

Receita (copiar dos pins exatos, sem inventar versão):
- Base final: `python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64` (= `Dockerfile:163`).
- Stage `wrap-build`: idêntico ao atual (`Dockerfile.worker:5-11`).
- Stage `tools`: cópia literal do `Dockerfile:72-136` (ARGs + sha256s de nuclei/httpx/subfinder/katana/ffuf/dalfox + sqlmap commit `cceda39208b5a…`, função `fetch` com checksum assert).
- Stage/etapa templates: cópia do `Dockerfile:138-160` (tag de nuclei-templates idêntico + assert `> 10000` yamls + `NUCLEI_TEMPLATES_DIR`).
- Etapa bbot: cópia do `Dockerfile:241-264` (venv em `/opt/bbot`, `requirements-bbot.lock` do root do repo via `COPY`, assert de versão, symlink, dry-run check) + pacote pip do `Dockerfile:179-187` (mesmos pins, `--break-system-packages`).
- Runtime: manter apt slim atual (`Dockerfile.worker:16-18`) + `unzip xz-utils`; user/group 10001, `/workspace`, setuid sweep, `COPY` do exec-wrap, `USER/WORKDIR/ENV/CMD` inalterados; asserts finais de versão portados (`Dockerfile:228-232`).

**Interfaces:**
- Consumes: runner contract (§4) — inalterado; `DefaultWorkerImage=artex-worker:local` (`sandbox/types.go:27`) — inalterado.

- [x] **Step 1: Testes/verificação falhando primeiro** — build da worker image local (`docker build -f Dockerfile.worker -t artex-worker:local .`) e smoke: `docker run --rm artex-worker:local sh -c 'nuclei -version && bbot --version && sqlmap --version && /usr/local/bin/artex-exec-wrap --help'` (antes: nuclei ausente → FAIL esperado documentado). (onda 2 T8 · commit f5c6128)
- [x] **Step 2: Reescrever o Dockerfile.worker** por receita acima. (onda 2 T8 · commit f5c6128)
- [x] **Step 3: Rebuild + smoke PASS**; rodar `./sandbox/` com `ARTEX_SANDBOX_DOCKER_TEST=1` (e2e cria worker real com a imagem nova). (onda 2 T8 · commit f5c6128)
- [x] **Step 4: Gates** — narrow (pacotes tocados na onda) → **gate full** (`full_gate.ps1`, 30m) GREEN. (onda 2 T8 · commit f5c6128)
- [x] **Step 5: Commit de onda** `feat: onda 2 — canary tokens, deterministic validators, cost accounting, sso runbook, full worker image`. (onda 2 T8 · commit f5c6128)
- [x] **Step 6: Deploy** `scripts\deploy.ps1 -SkipMerge` → `scripts\verify-deploy.ps1` → tag `artex:local-known-good-<AAAAmmdd>`. (onda 2 T8 · commit f5c6128)
- [x] **Step 7: Preços dos profiles (delta 6 da auditoria — custo mensurável em USD)** — criar `scripts/sql/onda2_prices.sql`: `UPDATE llm_profiles SET price_input_per_m=0.30, price_output_per_m=1.20, price_cache_read_per_m=0.006 WHERE model='deepseek-flash';` (âncora confirmada na spec §5 decisão #2 — V4.1 Flash, lista oficial ≈ revendedor) + preços vigentes de `claude-sonnet-4-6`/`claude-opus-4-8` somente se houver âncora na pesquisa da sessão (senão manter 0; o ledger reporta `priced=false`, já coberto pela Review Focus 5). Aplicar: `docker exec -i artex-postgres-1 psql -U artex -d artex < scripts/sql/onda2_prices.sql` e validar `GET /api/tasks/9/cost-ledger` com linhas deepseek `priced=true` e custo > 0. (onda 2 T8 · commit f5c6128; sql no tree + preços live desde ops-notes 02/12 P1-C)
- [x] **Step 8: Ops** — retomar task 9: `POST /api/tasks/9/control {"control":"resume_planning"}` depois `{"control":"resume"}`; confirmar plantio de canary (`[canary] task 9 planted` no log) e deixar t9-watch v6 observando. (onda 2 T8 · commit f5c6128; plantio best-effort em server/lessons.go wireTaskCanary, task 9 retomada nas ondas 4+)

## Ledger

- [x] Task 1 · commit 5df3be5
- [x] Task 2 · commit 0a87574
- [x] Task 3 · commit c91ebec
- [x] Task 4 · commit 229a43e (+ 14e6248 fix de purge de fixtures vazadas)
- [x] Task 5 · commit daabf2d
- [x] Task 6 · commit c707245
- [x] Task 7 · commit 5c161e1
- [x] Task 8 · commit f5c6128 (wave commit + deploy)
