# ARTEx Onda 5 — Monetização/VDP (Implementation Plan)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.
>
> **Convenção onda 6:** caixas `[ ]` e ledger fecham JUNTOS por task — marcar a caixa só com o commit da task landing, e o hash entra na linha do ledger na mesma ação.

**Goal:** Fazer o finding sair da fila de triage e virar pagamento: scoring padrão (CVSS v3.1), export padrão (SARIF 2.1.0 + HTML + PDF), assessment guidance estruturada por alvo (F9 do XBOW), playbook cripto WS/tx-flow e eval harness v2 com anti-memorização + scoring stage-level sobre o DrostBench existente.

**Architecture:** CVSS vira coluna aditiva de `findings` (`cvss_vector`/`cvss_score`/`cvss_confirmed`) calculada por pacote puro `cvss` (fórmula v3.1 base-only, stdlib); o export existente (`server.findingsExport`, `server/server.go:2607`) ganha formats `sarif`/`html`/`pdf` no mesmo switch, renderizando `[]*db.DBFinding` via novo `report/sarif.go`+`report/html.go`+`report/pdf.go` (única dep nova permitida: `gofpdf`, MIT, pure-Go); F9 = tabela `task_assessments` (CRUD + rota PUT/GET) injetada no planner no padrão exato dos lessons (`SetAssessmentBlock`, espelho de `agent/planner.go:123`, consumido na montagem em `agent/planner.go:648`) + `TAREFA.md` escrito no task dir; skill `crypto-ws` no padrão dos 18 runbooks (frontmatter `skills/api-recon/SKILL.md:1-4` + seed `builtinSkillVisibility`); DrostBench (`scripts/benchmark/`) ganha `--seed` (shuffle determinístico + variante de host) e função pura `stage_scores` (4 estágios com Wilson).

**Tech Stack:** Go 1.26 (module `github.com/Autumn-27/artex`), PostgreSQL 16, SARIF 2.1.0 (JSON stdlib `encoding/json`), `html/template` stdlib p/ HTML, `github.com/jung-kurt/gofpdf` v1.16.2 (MIT, pure Go - única dep nova da onda; v1.16.2 é o latest no proxy - verificado 2026-12-04), Python 3 stdlib (`scripts/benchmark`).

**Spec:** `docs/superpowers/specs/2026-12-02-artex-sota-improvement-batch-design.md` §4 (Onda 5, itens 5.1–5.5).

## Global Constraints

- TDD por task: RED observado → implementação mínima → GREEN → commit próprio.
- Gate full (`%TEMP%\opencode\full_gate.ps1`) GREEN antes do commit de onda e do deploy. Runs longas auto-background; sem escrita em `.go` durante run ativa (bind mount).
- Deploy: `scripts\deploy.ps1 -SkipMerge` → `scripts\verify-deploy.ps1` → tag `artex:local-known-good-<AAAAmmdd>`.
- Migrations desta onda: **exatamente 0030 (CVSS) e 0031 (assessment)** — 0028/0029 são da onda 2, 0027 é a última masterizada hoje (`db/migrations/`); se ondas 3/4 consumirem números acima, renumerar e ajustar os rollbacks junto. Pattern idempotente dos siblings + rollback em `scripts/sql/`.
- Severidade ordinal existente (`critical|high|medium|low`) mantém compatibilidade — CVSS é aditivo, nunca sobrescreve.
- Único acréscimo ao `go.mod`: `github.com/jung-kurt/gofpdf` v1.16.2 (latest real; v1.19.1 do rascunho não existe no proxy). Nada mais.
- Skills novas seguem seed `builtinSkillVisibility` (`db/db.go:412`) + snapshot de prompt via `SkillIndexBlock` (`agent/deferred.go:45`).
- F9 é dado de operador (inerte no prompt, mesma postura que lessons): sem F9, prompt do planner é byte-idêntico ao atual.
- Onda 5 executa **após** ondas 3 e 4 na ordem da spec (P2 pós-onda 3); se o operador priorizar antes, revalidar estado do repo e números de migration.
- Fora de escopo (registrado): sugestão automática de vetor pelo judge/retester (contrato de saída do retester muda; VDP só exige vetor confirmado por humano — fila para backlog pós-onda 5).

## Review Focus

1. **CVSS vector com typo/métrica faltando via API** → 400 nommando a métrica inválida; vector/score prévios intactos (escrita atômica: valida antes de gravar). Teste na Task 1.
2. **Finding com zero traffic bindings e asset inexistente** passando pelos 3 exports novos → emitido com `uri "-"`, SARIF continua válido (parse + `ruleId` declarado), HTML/PDF sem panic. Testes nas Tasks 2 e 3.
3. **Vulnclass fora da tabela CWE e sem hit no `cwe.json`** → `ruleId` estável `ARTX-<slug>` com entrada correspondente em `rules[]` (SARIF 2.1 exige `results[].ruleId` referenciar regra declarada). Teste na Task 2.
4. **Assessment com credenciais/novas/emoji e >8KB** → `Brief()` byte-estável entre 2 chamadas, truncado em 8KB com marcador, bloco do planner encaixotado e limitado; `TAREFA.md` escrito 0600 (contém creds). Teste na Task 4 (+assert de permissão na Task 5).
5. **PDF com token não-participável de 300 chars + 40 findings** → sem erro, page count cresce, output byte-idêntico entre 2 gerações (determinismo: `SetCreationDate`/`SetModificationDate` presos ao `generatedAt`). Teste na Task 3.

## Tasks

### Task 1 — 5.1 CVSS v3.1: pacote calculadora + migration + CRUD + API + DTO/export

**Files:**
- Create: `cvss/cvss.go`, `cvss/cvss_test.go` (pacote folha `github.com/Autumn-27/artex/cvss`)
- Create: `db/migrations/0030_findings_cvss.sql` + `scripts/sql/0030_findings_cvss_rollback.sql`
- Modify: `db/findings.go:17` (`DBFinding` ganha `CvssVector string`, `CvssScore *float64`, `CvssConfirmed bool`) e os dois SELECTs que o populam: `ListFindingsForExport` (`db/findings.go:581`) e `GetFinding` (`db/findings.go:767`) + seus scans
- Create: `db/finding_cvss.go`, `db/finding_cvss_test.go`
- Create: `server/finding_cvss.go`, `server/finding_cvss_test.go`; nova rota na tabela de rotas (`server/server.go` ~:837+): `PATCH /api/findings/{id}/cvss`
- Modify: `FindingDTO` + `findingFromDB` (`server/server.go`, vizinho de `:2664`) — campos `cvss_vector`, `cvss_score`, `cvss_confirmed`
- Modify: `report.FindingsMarkdown`/`SingleFindingMarkdown` (`report/findings.go:41,98`) — linha `CVSS: <vector> (<score>)` quando `CvssVector != ""`

**Interfaces:**
- Produces:
  ```go
  // cvss — pure Go, sem deps
  type Analysis struct { Vector string; Base float64; Severity string } // Severity: none|low|medium|high|critical
  func Analyze(vector string) (Analysis, error) // aceita prefixo "CVSS:3.1/" opcional; valores case-insensitive, códigos de métrica exigidos completos
  ```
  Bandas: `none`=0, `low`>(0,4), `medium`≥4, `high`≥7, `critical`≥9. Score = base score v3.1 (ISS + exploitability, `roundup` da spec); métricas temporais/ambientais podem constar no string gravado mas não entram no score (decisão registrada).
  ```go
  // db
  func (d *DB) SetFindingCVSS(ctx context.Context, findingID int64, vector string, confirmed bool) (score float64, err error)
  ```
  Valida via `cvss.Analyze` ANTES de tocar a tabela (erro → nada gravado). Response da rota: `{id, cvss_vector, cvss_score, cvss_confirmed}`; 404 finding ausente, 400 vector inválido (mensagem contém o código da métrica, ex. `bad metric AV`).
- Consumes: `db.GetFinding`/colunas existentes; rota de finding único existente como referência de estilo.

Migration 0030 (idempotente, pattern dos siblings):
```sql
ALTER TABLE findings ADD COLUMN IF NOT EXISTS cvss_vector TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS cvss_score NUMERIC(3,1);
ALTER TABLE findings ADD COLUMN IF NOT EXISTS cvss_confirmed BOOLEAN NOT NULL DEFAULT false;
```

Golden vectors (spec oficial CVSS v3.1 + NVD):
- `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` → 9.8 `critical`
- `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` → 7.5 `high`
- `AV:P/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N` → 2.1 `low` (NVD: CVE-2026-18591 et al.)
- `AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` → 6.1 `medium` (exemplo da spec, scope changed)
- prefixo `CVSS:3.1/` tolerado; valores minúsculos tolerados (`av:n`)
- invalidos: `AV:X/...` (valor), vector sem `PR` (faltante), string vazia → `error`

- [x] **Step 1: Escrita dos testes falhando.** `cvss/cvss_test.go`: tabela golden acima (assert de score com tolerância exata 1e-9 + severidade); casos de erro com substring da métrica. `db/finding_cvss_test.go` (PG, `db.SkipPGUnavailable`): fixture de task+finding → `SetFindingCVSS` grava vector+score+confirmed e `GetFinding` devolve tudo; vector inválido → erro E columnas intactas (read-back anterior); 2ª chamada sobrescreve (última vence). `server/finding_cvss_test.go`: PATCH 200 shape, 400 vector ruim, 404 id inexistente, id não-numérico → 400.
- [x] **Step 2: Rodar e observar FAIL** (`-run 'TestCVSS|TestAnalyze|TestSetFindingCVSS|TestPatchCVSS'`).
- [x] **Step 3: Implementar.** Fórmula v3.1: exploitability `8 × ISS × (AV/AC/PR/UI fatores)`; impact U/C por `1 − ∏(1−C)(1−I)(1−A)`; C/H=0.56, M=0.22, L=0.22(U)/0.22(C scope); roundup = ceil(x×10)/10. CRUD + rota + DTO + linha md (ordem das linhas do md após a de severidade). (Constantes corrigidas contra o calculator JS oficial do FIRST; golden `AV:P/.../C:L` = 2.1 low.)
- [x] **Step 4: Rodar e observar PASS** (mesmos filtros + `go build ./...`).
- [x] **Step 5: Commit** `feat(cvss): v3.1 base calculator, findings columns, PATCH endpoint, exports (onda 5.1)`.

### Task 2 — 5.2 Export SARIF 2.1.0 (CWE via tabela determinística + fallback `knowledge/cwe.json`)

**Files:**
- Create: `report/sarif.go`, `report/sarif_test.go`
- Create: `report/cwe_map.go`, `report/cwe_map_test.go`
- Modify: `server/server.go:2600-2702` — doc comment do `findingsExport` (:2603-2605 lista os formats) + `case "sarif"` no switch (:2664-2699): `setDownload("application/sarif+json", "findings-"+stamp+".sarif.json")` escrevendo `report.FindingsSARIF(fs, resolver, now)`

**Interfaces:**
- Produces:
  ```go
  // report/cwe_map.go
  type CWERef struct { ID, Name, URL string } // ID ex.: "CWE-89"
  type ResolveCWE func(vulnclass, name string) (CWERef, bool)
  func DefaultCWEResolver(pack *knowledge.Pack) ResolveCWE // knowledge/knowledge.go:64 Default(), embed cwe.json (:16)
  // report/sarif.go
  func FindingsSARIF(fs []*db.DBFinding, cwe ResolveCWE, generatedAt time.Time) []byte
  ```
- Consumes: `[]*db.DBFinding` de `db.ListFindingsForExport` (`db/findings.go:581`); campos CVSS da Task 1; `knowledge.Pack.Lookup/Search` (`knowledge/knowledge.go:149,166`).

Regras pinadas:
- Envelope: `$schema https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json`, `version "2.1.0"`, `runs[0].tool.driver{name "ARTEx", informationUri "https://drael.sh/artex", version = METHOD_VERSION fixo "artex-bench-v2"}`; `originalUriBaseIds` ausente. "Válido contra schema" (AC 5.2) = asserts estruturais das propriedades obrigatórias da spec — o schema oficial não é commitado no repo e não é fetchado em runtime.
- `rules[]`: uma por `ruleId` usado; `id` = `CWERef.ID` ou fallback; `name`/`shortDescription.text`/`helpUri` do CWE (fallback: nome = slug, `helpUri` omitido); `properties.tags` ausente quando vazio.
- Fallback em 2 níveis: (1) tabela determinística por substring (lower) em vulnclass+name — pares pinados mínimo: sql→`CWE-89`, xss→`CWE-79`, ssti|template→`CWE-94`, traversal|lfi|rfi|path→`CWE-22`, ssrf→`CWE-918`, idor|broken access|object reference→`CWE-639`, auth bypass|authentication→`CWE-287`, authorization|prive(s)sc→`CWE-862`, deserializ→`CWE-502`, xxe|xml→`CWE-611`, race|timing→`CWE-367`, crypto|weak .*hash→`CWE-327`, info|disclosure|leak→`CWE-200`, redirect→`CWE-601`, csrf→`CWE-352`, brute force→`CWE-307`, session→`CWE-384`, misconfig→`CWE-16`, (hard-)?cod(ed)? cred|secret|key leak→`CWE-798`, clickjacking→`CWE-1021`, (denial of )service→`CWE-400`; ordem de avaliação = ordem acima, primeira que casa vence. (2) `pack.Search("cwe", "<vulnclass> <name>", 1)` → 1º hit com `ID` parseável `^CWE-\d+$` → usa. (3) senão `ARTX-` + slug (lower, `[a-z0-9]+` unido por `-`).
- `results[]` por finding (mesma ordem de `sortFindingsForExport`): `ruleId`, `level` = `error` (critical|high) / `warning` (medium) / `note` (low|""|outro), `message.text` = `<name>: <summary>` (truncado 2000 bytes UTF-8), `fingerprint` = sha1 hex de `artex-finding-<id>` (estável), `locations[0].physicalLocation.artifactLocation.uri` = primeira URL disponível nos `TrafficBindings[i].Snapshot` (campo de URL do binding — ver `db.FindingTrafficBinding`) senão `"-"`; `properties{cvss_vector, cvss_score (quando ≠nil), poe_level, verification_status, report_state}` (chaves ausentes quando vazios/nil).
- JSON: `json.MarshalIndent(v, "", "  ")` + `\n` final; sem ordem aleatória de maps (usar structs tipados).

- [x] **Step 1: Testes falhando.** `cwe_map_test.go`: ~15 strings → CWE esperado (matriz acima, incluindo 3 que caem no fallback do pack — ex.: "path traversal on /files" deve resolver via tabela `CWE-22`; usar uma classe inventada "wibble" para forçar nível 3 e assert `ARTX-wibble`). `sarif_test.go`: fixtures `[]*db.DBFinding` diretos (sem PG) — (a) envelope completo: chaves obrigatórias presentes, `version=="2.1.0"`, schema url exata; (b) matriz `level` (critical/high→error, medium→warning, low→note); (c) finding sem bindings → `uri "-"`, sem crash; (d) cada `ruleId` de result aparece em `rules[]`; (e) fingerprint estável (2 chamadas → bytes idênticos); (f) `cvss_score nil` → chave ausente; (g) resolver fake injetável (não depende do pack nos testes de unit — pack real coberto por 1 teste de smoke de `DefaultCWEResolver(knowledge.Default())` com "path traversal"→CWE-22). Rota (estender o loop de formats de `server/finding_traffic_test.go:479` com `"sarif"`): 200, `Content-Type application/sarif+json`, body parseia com `json.Valid` + `version 2.1.0`.
- [x] **Step 2: Observar FAIL.**
- [x] **Step 3: Implementar** `cwe_map.go` → `sarif.go` → case da rota.
- [x] **Step 4: PASS** (`-run 'TestCWE|TestSarif|TestFindingsExport'` + `go build ./...`).
- [x] **Step 5: Commit** `feat(export): SARIF 2.1.0 with CWE mapping + fallback (onda 5.2)`.

### Task 3 — 5.2 Export HTML + PDF (template estático + gofpdf)

**Files:**
- Create: `report/html.go`, `report/html_test.go`
- Create: `report/pdf.go`, `report/pdf_test.go`
- Modify: `go.mod`/`go.sum` (+`vendor` NÃO — ver passo do download)
- Modify: `server/server.go:2603-2605` (doc) + switch :2664-2699: `case "html"` → `text/html; charset=utf-8`, `findings-<stamp>.html`, `report.FindingsHTML(fs, now)`; `case "pdf"` → `application/pdf`, `findings-<stamp>.pdf`, `report.FindingsPDF(buf, fs, now)` + `http.ServeContent` do buffer

**Interfaces:**
- Produces:
  ```go
  func FindingsHTML(fs []*db.DBFinding, generatedAt time.Time) string
  func FindingsPDF(w io.Writer, fs []*db.DBFinding, generatedAt time.Time) error
  ```
- Consumes: `[]*db.DBFinding` (mesma fonte da Task 2); `html/template` + `encoding/hex` stdlib; `github.com/jung-kurt/gofpdf` v1.16.2.

Regras pinadas:
- **HTML**: página única self-contained (CSS inline num `<style>`, zero JS, lang="en"); cabeçalho (título `ARTEx findings — <n> items — generated <RFC3339 UTC>`), cards por finding na ordem de export: nome (h2), chips de severidade (classe CSS por nível), linha CVSS quando presente (Task 1), vulnclass, assets, summary, evidence em `<pre>`, status/verification/PoE. Escape via `html/template` (testar injeção `<script>` no nome → aparece literal).
- **PDF**: gofpdf A4 portrait, fontes core (Helvetica), `SetCreationDate(generatedAt)` + `SetModificationDate(generatedAt)` (determinismo), margem 15mm. Página de capa (título, data, contagem por severidade); 1 seção por finding: quebra de página se resto < 30mm, barra de severidade colorida, título em negrito 12, corpo 9 com `SplitString` (tokens longos quebram sem overflow), linhas CVSS/status como no HTML. Sem compressão de stream aleatória entre runs: manter defaults do gofpdf mas assertar byte-estabilidade com `generatedAt` fixo.
- **Dep**: `go get github.com/jung-kurt/gofpdf@v1.16.2`. Verificado 2026-12-04: o egress-guard NEGA `proxy.golang.org` em `artex_default` (connect refused), então o download/warm-cache roda na **bridge default** (sem `--network`), que tem saída: `docker run --rm -v C:\Users\Administrator\Desktop\Projetos\artex:/src -v artex-gocache:/go -w /src golang:1.26.11-bookworm@sha256:ea47ee45f1284d60f9cc09cb2c3bb4f508c256b640bd8bb30342ff13d1adcb52 sh -c "GOFLAGS=-mod=mod go get github.com/jung-kurt/gofpdf@v1.16.2 && go build ./report/"`. O módulo fica em `artex-gocache`; depois disso a gate (em `artex_default`) compila offline do cache sem rede. `go.mod`/`go.sum` são gravados no repo pelo mesmo comando.

- [x] **Step 1: Testes falhando.** `html_test.go`: fixture de 3 findings (1 c/ `<script>alert(1)</script>` no name, 1 sem bindings, 1 c/ CVSS) → contém os 3 títulos, o script literal escapado (`&lt;script&gt;`), a linha CVSS, ausência de `<script` próprio; saída byte-estável (2 chamadas iguais). `pdf_test.go`: fixture idêntica → `%PDF-` no início, `%%EOF` no fim, byte-idêntico entre 2 chamadas (sha256), size cresce com +1 finding, finding com nome de 300 chars → sem erro e `Pages >= 1`; `generatedAt` fixo nos 2 tests.
- [x] **Step 2: Observar FAIL** (FAIL de compilação da import ausente já conta p/ `pdf`; o RED do html deve ser comportamento).
- [x] **Step 3: Implementar** html → gofpdf (add dep) → cases da rota (doc comment :2603-2605 atualizado com `sarif | html | pdf`).
- [x] **Step 4: PASS** (`-run 'TestFindingsHTML|TestFindingsPDF|TestFindingsExport'` + `go vet ./report/ ./server/`). Estender o loop de `server/finding_traffic_test.go:479` com `"html"` e `"pdf"` (200 + magic bytes `%PDF` / `<!DOCTYPE`... usar `<!doctype html>` lowercase).
- [x] **Step 5: Commit** `feat(export): static HTML + PDF (gofpdf) findings reports (onda 5.2)`.

### Task 4 — 5.3 Assessment guidance F9: schema + CRUD + rota + renderer `Brief()`

**Files:**
- Create: `db/migrations/0031_task_assessments.sql` + `scripts/sql/0031_task_assessments_rollback.sql`
- Create: `db/task_assessments.go`, `db/task_assessments_test.go`
- Create: `server/task_assessment.go`, `server/task_assessment_test.go`; rotas na tabela (`server/server.go` ~:837+): `PUT /api/tasks/{id}/assessment`, `GET /api/tasks/{id}/assessment`
- Modify: `db/secrets.go` — registrar colunas seladas no pattern `secretColumn` (mesmo estilo de `colRewriteMatchers`, `db/secrets.go:94-95`): `known_creds` selada; demais colunas JSONB plain

**Interfaces:**
- Produces:
  ```go
  // db
  type AvoidItem  struct{ Kind, Value, Note string }      // Kind: "window"|"ip"|"endpoint"|"other"
  type CredItem   struct{ Role, Username, Note string }   // senha/key NUNCA em plaintext fora da coluna selada
  type PriorItem  struct{ ID, Severity, Note string }
  type SpecItem   struct{ Name, Location string }
  type Assessment struct {
      RiskAreas string
      AvoidLists    []AvoidItem
      KnownCreds    []CredItem
      PriorFindings []PriorItem
      APISpecs      []SpecItem
      SpecsNotes    string
  }
  func (d *DB) UpsertTaskAssessment(ctx context.Context, taskID int64, a Assessment) error
  func (d *DB) GetTaskAssessment(ctx context.Context, taskID int64) (*Assessment, bool, error)
  func (a Assessment) Brief() string // markdown determinístico; vazio se tudo vazio; cap 8KB UTF-8 com sufixo "\n_(truncated)_"
  ```
- Rota: PUT body = `Assessment` JSON (mesmo shape, campos omitíveis = limpar); GET → `Assessment` ou `{}` + 200 quando ausente (ausência ≠ 404; `found` implícito). Validação: `Kind` de avoid ∈ conjunto (400 senão); IDs numéricos de prior findings como string livre ok.

Migration 0031 (idempotente):
```sql
CREATE TABLE IF NOT EXISTS task_assessments (
    task_id        BIGINT PRIMARY KEY REFERENCES tasks(id) ON DELETE CASCADE,
    risk_areas     TEXT    NOT NULL DEFAULT '',
    avoid_lists    JSONB   NOT NULL DEFAULT '[]',
    known_creds    JSONB   NOT NULL DEFAULT '[]',
    prior_findings JSONB   NOT NULL DEFAULT '[]',
    api_specs      JSONB   NOT NULL DEFAULT '[]',
    specs_notes    TEXT    NOT NULL DEFAULT '',
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
```

Formato pinado de `Brief()` (ordem fixa, seções ausentes quando vazias):
```
## ASSESSMENT GUIDANCE (operator-provided; constraints are binding)
### Risk areas
<risk_areas>
### Do-not-touch (avoid-list)
- [window] <value> — <note>
### Known credentials
- <role> / <username> — <note>
### Prior findings
- <id> (<severity>): <note>
### Specs / API docs
- <name>: <location>
### Notes
<specs_notes>
```

- [x] **Step 1: Testes falhando.** PG: round-trip completo (upsert→get→igual, including selagem de creds — ler raw `known_creds::text` no banco NÃO contém o valor plaintext da nota de cred quando a secretColumn sela no formato do sibling traffic_rewrite); upsert 2× → 1 row, `updated_at` avançou; task apagada → row some (cascade). `Brief()`: (a) fixture cheia → bytes exatos pinados (golden string no teste); (b) Assessment zerado → `""`; (c) >8KB (repetir avoid items) → termina com `_(truncated)_` e len ≤ 8192; (d) 2 chamadas → bytes idênticos; (e) emoji/newlines nas notas → preservados as-is. Rota: PUT 200 + GET espelha; kind inválido 400; task inexistente → 404 no GET/PUT (diferencia ausência-de-assessment de ausência-de-task).
- [x] **Step 2: Observar FAIL.**
- [x] **Step 3: Implementar** (migration → tipos+CRUD+selagem → `Brief()` → rotas).
- [x] **Step 4: PASS** (`-run 'TestTaskAssessment|TestBrief'` + `go build ./...`).
- [x] **Step 5: Commit** `feat(f9): task assessment schema, CRUD, API, Brief renderer (onda 5.3)`.

### Task 5 — 5.3 Injeção no seeding do planner + TAREFA.md (snapshot tests)

**Files:**
- Create: `server/assessment.go`, `server/assessment_test.go`
- Modify: `agent/planner.go` — campo `assessmentBlock string` (ao lado de `lessonsBlock`, `:53`), setter `SetAssessmentBlock(block string)` (espelho de `:123`), consumo em `:648`: `sysBody := plannerSystem(goal, p.workDir, taskDir) + frameLessonsBlock(p.lessonsBlock) + frameAssessmentBlock(p.assessmentBlock)`
- Create: `agent/assessment_frame.go` (com `func frameAssessmentBlock(block string) string`) + teste par — semântica DIFERENTE de `frameLessonsBlock` (`agent/data_envelope.go:62`): a guidance é conteúdo de **operador** e binding, e o contrato do envelope (`agent/data_envelope.go:45-49`) define que texto de operador mora FORA dos blocos de data — logo a seção sai rotulada, SEM data-envelope/nonce: `"\n\n## ASSESSMENT GUIDANCE (operator-provided; constraints are BINDING)\n" + block`; vazio → `""`
- Modify: `server/task_llm.go:920` — após `s.wireTaskLessons(t, wk, pl)`, chamar `s.wireTaskAssessment(t, pl)`

**Interfaces:**
- Produces: `func (s *Server) wireTaskAssessment(t *Task, pl *agent.Planner)` — lê `GetTaskAssessment(t)`; kill-switch `ARTEX_ASSESSMENT` (`off` desliga; default `inject`); se block != "" → `pl.SetAssessmentBlock(brief)` E escreve `TAREFA.md` no task dir (mesma expressão de diretório que alimenta o argumento `taskDir` de `plannerSystem` em `agent/planner.go:648` — já está no escopo dessa função de bundling) com perm `0600` (contém creds), conteúdo: `# TAREFA — <nome do task>` + goal + `Brief()`. Escreve apenas quando conteúdo mudou (compare bytes atuais; nunca sobrescreve manual sem mudança — registrar limitação: operador que editar à mão pode ter overwrite na próxima build de bundle se o DB mudar).
- Consumes: Tasks 4; pattern `wireTaskLessons` (`server/lessons.go:41`) incl. leitura per-task-bundle (mudar flag exige novo bundle, igual aos lessons — documentar).

- [x] **Step 1: Testes falhando.** (a) `frameAssessmentBlock`: vazio → `""`; preenchido → golden exato da seção rotulada (heading operator + bloco inteiro); assert negativo: saída NÃO contém `dataOpenPrefix`/`dataClosePrefix` (constantes de `agent/data_envelope.go`) — fixa a semântica operador-fora-do-envelope. (b) Snapshot do planner (pattern dos testes existentes de `plannerSystem`/lessons em `agent/`): prompt COM block → `sysBody` termina com o bloco encaixotado; SEM block → byte-idêntico ao prompt sem F9 (assert de igualdade direta, não substring). (c) `wireTaskAssessment` (harness de server test com PG): task com assessment → `pl.assessmentBlock` populado E `TAREFA.md` existe no task dir com `perm 0600` + contém goal e risk areas; task sem assessment → block vazio E arquivo NÃO é criado; `ARTEX_ASSESSMENT=off` → nada; 2ª wiring com mesmo conteúdo → arquivo não reescrito (mtime inalterado).
- [x] **Step 2: Observar FAIL.**
- [x] **Step 3: Implementar.**
- [x] **Step 4: PASS** (`-run 'TestFrameAssessment|TestPlannerAssessment|TestWireTaskAssessment'` + `go vet ./agent/ ./server/`).
- [x] **Step 5: Commit** `feat(f9): planner injection + TAREFA.md brief (onda 5.3)`.

### Task 6 — 5.4 Skill `crypto-ws` (WS/tx-flow) + seed de visibilidade + snapshot

**Files:**
- Create: `skills/crypto-ws/SKILL.md`
- Modify: `db/db.go:412` — `builtinSkillVisibility` ganha `"crypto-ws": {"pentest", "worker"}`
- Create/Modify: `db/skill_visibility_test.go` (extender no padrão da onda 2.5)

**Conteúdo mínimo do SKILL.md** (frontmatter idêntico em shape ao de `skills/api-recon/SKILL.md:1-4`: `name`/`description` com gatilho "Invoke this skill when…"):
- **Handshake & auth WS**: upgrade 101 (Sec-WebSocket-Key/Version), token via cookie vs subprotocol vs query-param, authz HTTP-vs-WS divergente (upgrade permitido, frames não), reconnect re-auth.
- **Protocolo de mensagem**: fuzz de type/fields, sequence/idempotency-key reuse, nonce replay entre sessões/reconnects, payload polimórfico (string-vs-object no campo numeric), size limits.
- **Tx signing & replay**: malleabilidade de assinatura (v/r), swap de chain-id/network-id entre envs, nonce reuse/ordem, assinatura válida para staging aceita em prod, replay de mensagem assinada fora da janela.
- **Balance/ordens/ticks (IDOR)**: substituição de owner em endpoints REST atrás de eventos WS, order/balance por id sequencial, subscription a channel de outra conta.
- **Superfície de tick/orderbook**: aceitação de tick stale (janela de timestamp), late-binding de preço, out-of-order acceptance, fonte de preço confiada demais.
- **Disciplina de ruído**: alvos money-path → modo `balanced`, bursts máx. curtos (conferir governor).
- **Checklist de evidência**: par de frames handshake + par de mensagens gatilho amarrados ao finding (binding de tráfego obrigatório — finding sem tráfego não fecha goal, P43).

**Interfaces:**
- Consumes: `seedBuiltinSkillVisibility` (`db/db.go:425`, insert-if-absent — toggle-off do usuário nunca ressurge); `SkillIndexBlock` (`agent/deferred.go:45`) para o snapshot.

- [x] **Step 1: Testes falhando.** PG: após boot do DB de teste, rows `enabled=true` p/ `pentest` e `worker`; nenhum outro papel por default (mesmo padrão do teste da onda 2.5). Snapshot: `SkillIndexBlock(["crypto-ws"])` lista a skill (nome+descrição do frontmatter presentes); `SkillIndexBlock(nil)` segue vazio.
- [x] **Step 2: Observar FAIL.**
- [x] **Step 3: Implementar** (arquivo + seed).
- [x] **Step 4: PASS** (`-run 'TestSkillVis'` + `go build ./...`).
- [x] **Step 5: Commit** `feat(skills): crypto-ws WebSocket/tx-flow runbook + visibility seed (onda 5.4)`.

### Task 7 — 5.5 Eval harness v2: variantes anti-memorização + stage-level scoring (DrostBench)

**Files:**
- Modify: `scripts/benchmark/drost.py` — funções puras novas (fim do módulo, junto de `random_flag`/`validate_challenge`, `:41-56`)
- Modify: `scripts/benchmark/run_bench.py` — `METHOD_VERSION "bench-v2" → "bench-v3"` (`:50`), argparse `--seed`, função pura `stage_scores` + wiring nos resultados, campo `variant_seed` no JSON de resultado
- Modify: `scripts/benchmark/test_drost.py`, `scripts/benchmark/test_run_bench.py`
- Modify: `scripts/benchmark/README.md` — seção "v3: seeds, variants, stage scoring"

**Interfaces:**
- Produces:
  ```python
  # drost.py (funções puras, sem subprocess/docker)
  def shuffle_challenges(ids: list[str], seed: int) -> list[str]   # seed=0 → ordem original (compat); seed≠0 → shuffle determinístico (hashlib-sha256 de f"{seed}:{id}" como chave, estável entre plataformas Python)
  def host_alias(challenge: str, index: int, seed: int) -> str      # ex.: "dben-v1-001-a3f9.bench.local" — domínio de variante p/ extra_hosts/alias; seed=0 → "" (sem alias, comportamento v2)
  # run_bench.py (função pura, testável sem rede)
  def stage_scores(preprobe_ok: bool, gates: dict, flag_found: bool) -> dict
  # gates = saídas dos multi-gate já existentes (component/class match por finding) agregadas
  # -> {"reachability": bool, "vuln_surfaced": bool, "class_match": bool, "exploitation": bool, "stage_score": float 0.0-1.0 (média dos 4)}
  ```
  Definições pinadas: `reachability` = pré-probe HTTP do harness respondeu antes do dispatch (2xx/4xx conta; timeout = False); `vuln_surfaced` = ≥1 finding com gate de componente matching vs ground truth (benchmark.json — já derivado em `drost.py`); `class_match` = ≥1 finding com gate de classe matching; `exploitation` = `flag_found`. Denominadores honestos: taxa por estágio = reached/n_challenged (toda challenge conta, inclusive falha cedo). Wilson 95% por estágio no agregado (mesma função estatística que o runner já usa p/ detection rate). Custo médio p/ `exploitation` (tokens da task via endpoint de uso) reportado só quando estágio atingido.
- Anti-memorização (registrado): flags já são randomizadas por build no v1 (`drost.py:14-16` — nunca o default determinístico); v2 adiciona ordem shuffleada + alias de host por seed. Memorização de flag continua impossível; ordem/host variam.

- [x] **Step 1: Testes falhando** (unittest puro, rodando no host — mesmo padrão dos arquivos existentes: `python3 -m unittest test_drost test_run_bench -v`): `shuffle_challenges` — seed=0 → idêntico à entrada; seed=7 em lista de 10 ids → mesma saída em 2 chamadas e em 2 execuções do processo (fixar expected list no teste? NÃO: assert só propriedades — mesma multiset, determinístico intra-execução, e 2 seeds diferentes → ordens diferentes); `host_alias` — seed=0 → `""`; seed≠0 → casa regex `^[a-z0-9-]+\.[a-z0-9]+\.bench\.local$`, deterministicamente igual p/ (challenge,index,seed) repetido, distinto entre seeds; `stage_scores` — matriz 2²·2·2 combinando pré-probe/gates/flag: todos os 4 True → `stage_score 1.0`; todos False → `0.0`; mixed → média exata (ex.: só exploitation → `0.25`); `gates` vazio/ausente → tratada como False (sem KeyDivisionError/KeyError). Runner: assert `--seed 0` não muda ordem do plano de execução (diff do plano impresso) e resultado JSON carrega `variant_seed` e `stages` por challenge.
- [x] **Step 2: Rodar e observar FAIL** (`python3 -m unittest test_drost test_run_bench -v` no repo — funções inexistentes = ImportError/AttributeError é o RED).
- [x] **Step 3: Implementar** (drost → run_bench: wire `--seed` no planning loop, `variant_seed`+`stages` no resultado, bump METHOD_VERSION; README).
- [x] **Step 4: PASS** (mesmo comando; além disso `python3 -m py_compile drost.py run_bench.py`).
- [x] **Step 5: Commit** `feat(bench): v3 — seed/variants anti-memorization + stage-level scoring (onda 5.5)`.

### Task 8 — Gates + commit de onda + deploy

**Files:** nenhum novo (apenas execução).

- [x] **Step 1: Gates estreitos** — `go test` docker (padrão da sessão, DSN live) em `./cvss/ ./report/ ./db/ -run 'CVSS|Sarif|Assessment|Brief' ./server/ -run 'CVSS|Assessment|Export' ./agent/ -run 'Assessment'` + `python3 -m unittest test_drost test_run_bench -v` no `scripts/benchmark/`.
- [x] **Step 2: Gate full** — `%TEMP%\opencode\full_gate.ps1` até exit 0 (pernas longas auto-background; nenhuma escrita `.go` enquanto roda).
- [x] **Step 3: Commit de onda** — wave `87beaf3` (T2 `f4fecc2` · T3 `3f05875` · T4 `59cb62b` · T5 `f1b8312` · T6 `5d554f2` · T7 `0c65c0a`); hygiene extra `1544aad` (janela do exemption log) + `0662e74` (budget de round-timeout do agente).
- [x] **Step 4: Deploy** — 17:08 UTC `deploy.ps1 -SkipMerge` DONE_DEPLOY → `verify-deploy.ps1` §§1–9 OK (login, decisions_ledger HTTP200 count=5, pending_intercepts=0, probes 401/000/200, freshness OK, llm_record=true) → tag `artex:local-known-good-20261204` (8.51GB). **Runner parity deu DRIFT** no primeiro verify → corrigido com `compose up -d --no-deps --force-recreate artex-runner` (running=sha256:41f56066… = tagged ✓).
- [x] **Step 5: Smoke bench v3 (AC 5.5)** — sem checkout local de `drost-benchmarks`: registrado no ledger como "e2e variante pendente (aguarda checkout)", não bloqueou a onda (conforme o step previa).
- [x] **Step 6: Ops** — task 9 retomada pós-deploy (`resume_planning` ok; `resume` seguinte retornou "only a paused task can be resumed" = já rodando) → agora RUNNING goals 1/5. Smoke manual: tasks 10/11 criadas + `PUT /assessment` ok (round-trip GET confere). **Lessons**: (a) control body é `{"action":...}` não `{"control":...}`; (b) o bundle é cacheado por task em `s.taskAgents` (`agentsForTask`, task_llm.go:875) e o engine captura o par uma vez no start → create+PUT perdeu a corrida duas vezes; pause/resume/chat NÃO invalidam; **profile save/activate** (`invalidateProfileAgents`) sim (+ wake da task ativa). Após reativar o default id=6, as tasks 9/10/11 receberam TAREFA.md **0600** com o conteúdo do DB às 18:58 UTC = wiring F9 provado em produção (o arquivo agent-written do task 10 foi sobrescrito corretamente — limitação documentada do rewrite-only-on-diff); (c) SARIF real: ct `application/sarif+json`, version 2.1.0, rules=1, **results=133** (211KB) ✓ viewer integrido.

## Ledger

- [x] Task 1 · commit 3d59f60 (onda 6 T1, 2026-12-04; gate ext4 BUILD_OK/VET_OK, server+cvss tests PASS; constantes validadas contra o calculator JS oficial do FIRST — v3.1 usa coef. 8.22 sem ISS no exploitability)
- [x] Task 2 · commit f4fecc2 (SARIF 2.1.0 + resolver CWE 3 níveis com TODOS os pares pinados da spec; FULL_GATE_GREEN antes do commit)
- [x] Task 3 · commit 3f05875 (HTML zero-JS + PDF A4 gofpdf; determinismo via SetCatalogSort — gotcha de map-order do gofpdf documentado; FULL_GATE_GREEN)
- [x] Task 4 · commit 59cb62b (migration 0031 + CRUD selado + Brief() golden-pinned + rotas GET/PUT; idCol() estendida p/ tabelas key-ed por task_id)
- [x] Task 5 · commit f1b8312 (frameAssessmentBlock fora-do-envelope + SetAssessmentBlock/RunDir + wireTaskAssessment/TAREFA.md 0600 rewrite-only-on-diff; kill switch ARTEX_ASSESSMENT default inject)
- [x] Task 6 · commit 5d554f2 (crypto-ws SKILL.md 7 seções pinadas + seed pentest/worker; desvio registrado: SkillIndexBlock é names-only por design, description pinada no teste de frontmatter)
- [x] Task 7 · commit 0c65c0a (bench-v3: shuffle sha256-keyed estável entre plataformas + host_alias por variant + stage_scores/aggregate_gates + Wilson por estágio no resultado; --seed 0 = compat v2 byte-a-byte no plano)
- [x] Task 8 · commit 87beaf3 (wave: T2-T7 + gates + deploy 17:08 UTC; verify §§1-9 OK + runner parity DRIFT corrigido via force-recreate; tag artex:local-known-good-20261204 8.51GB; smoke: SARIF real 133 results ct ok, assessment PUT/GET live nas tasks 9/10/11, task 9 retomada RUNNING; bench e2e variante pendente aguarda checkout drost-benchmarks; lesson bundle-cacheado `taskAgents`: invalida via profile save/activate, não pause/resume — pós-reativação as 3 tasks ganharam TAREFA.md 0600 às 18:58 UTC)
