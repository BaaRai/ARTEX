# Onda 6 — Estrutura & Resiliência Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task (subagent-driven if dispatched). Steps use checkbox (`- [ ]`) syntax for tracking.
>
> **Ops scripts (onda 6 H4/H6):** gates and ops scripts are now committed - `scripts/gates/` (`full_gate.ps1`, `final_buildvet_ext4.ps1`) and `scripts/ops/` (`checkin9.ps1`, `t9watch.ps1`, `mailhog_watch.ps1`, `ram_watchdog.ps1`, `sandbox_e2e_leg.ps1`, `resume_task9.ps1`, `parsecheck.ps1`). The "recreate if %TEMP% was wiped" policy ends here; `%TEMP%\opencode` holds only state and logs.
>
> **Convenção de tracking:** caixas `[ ]` e ledger fecham JUNTOS por task — marcar a caixa só com o commit da task landing, e o hash entra na linha do ledger na mesma ação.

**Goal:** fechar toda a dívida de engenharia identificada na auditoria de 2026-12-04 (infra RAM/disco, judge frágil, paridade do runner, docs, god-files, scripts voláteis) e deixar o pacote de deploys do encerramento SOTA sob controle.

**Architecture:** onda de higiene/resiliência executada ANTES das ondas de produto (5-fim/3/4) porque os splits de `server.go` tocam os mesmos arquivos que a onda 5 modifica. Código novo é mínimo e cirúrgico (fail-fast de crédito no judge + 1 linha de log); o resto é ops verificado por saída, docs e movimento byte-exato de código.

**Tech Stack:** Go 1.26 (golang:1.26.11-bookworm pinned), pwsh 7 (Windows host + WSL2/Docker Desktop), OpenCode automations, psql via `docker exec artex-postgres-1`.

**Spec:** `docs/superpowers/specs/2026-12-04-artex-onda6-estrutura-resiliencia-design.md` (lê-lo junto; contém as decisões do builder-check).

## Global Constraints

- TDD por task com código (RED observado → impl mínima → GREEN → commit próprio). Tarefas ops verificam por saída explícita, sem RED.
- Prova de build/vet whole-repo SOMENTE pela perna ext4 (`scripts/gates/final_buildvet_ext4.ps1` após T6; até lá `%TEMP%\opencode\final_buildvet_ext4.ps1`); I/O drvfs/9p inteiro-repo é lento demais por design. GOMAXPROCS=4 em todos os containers de teste.
- **Task 9 (e qualquer tarefa em execução) NÃO recebe nenhuma operação de controle** (pause/resume/control/intercept manual fora das regras standing) durante toda a onda. Deploys: janela de baixa atividade (`in_flight==0` via `GET /api/tasks/9`) — se não existir até ~30 min, aceita-se o restart e registra-se no ledger.
- Sem migrations nesta onda. Sem tocar services do compose fora do deploy final.
- Árvore limpa (git status vazio) no momento de cada deploy; commit antes, sempre.
- Mover código (H5) = byte-exacto: o `git diff -M` do commit deve mostrar apenas renome/arquivo novo; nenhuma linha de lógica editada no mesmo commit.

## Review Focus

1. **Erro de judge que NÃO é de crédito** (timeout de rede, provider down) deve continuar no caminho antigo (ask após timeout do ctx) — só a classe crédito/auth encurta para o `fail_action`. Tabela de erros no teste T4.
2. **Watchdog mata build longo num dip momentâneo**: 1 checagem abaixo de 0.5 GB NÃO mata; exige 2 consecutivas (state file). Testado em T5 com dip simulado.
3. **verify-deploy 7b falsifica STALE** quando o arquivo de baseline não existe (reboot apagou o TEMP): ausência de baseline = linha informativa, nunca STALE. T7.
4. **Split H5 rasura lógica no movimento**: cada commit de split passa em `go build ./... && go vet ./server/` (perna ext4 ou pacote-alvo em 9p) E o diff `-M` é puro movimento. T9.
5. **Troca de perfil do judge (H3a) muda qualidade das decisões**: deepseek-flash é menos criterioso que haiku. Mitigação: primeira dúzia de decisões pós-troca fica registrada no ledger (audit via `/api/intercept/decisions`); reversível por API. T3.

---

### Task 1: Fechar o CVSS T1 da onda 5 (commit pendente em voo)

O T1 da onda 5 (calculator + cols + PATCH + exports) já está escrito e o test de server estava em voo no plano desta onda. Ele vira commit PRÓPRIO aqui (decisão do builder-check #2), com os vet fixes já aplicados.

**Files:**
- (já criados/em disco) `cvss/cvss.go`, `cvss/cvss_test.go`, `db/finding_cvss.go`, `db/finding_cvss_test.go`, `db/migrations/0030_findings_cvss.sql`, `scripts/sql/0030_findings_cvss.rollback.sql`, `server/finding_cvss.go`, `server/finding_cvss_test.go`
- (já modificados) `db/findings.go`, `report/findings.go`, `server/dto.go`, `server/server.go`

**Interfaces:**
- Produces: rota `PATCH /api/findings/{id}/cvss` e `PATCH /api/exploration/findings/{id}/cvss` (conforme rota registrada), colunas `findings.cvss_vector/cvss_score/cvss_confirmed` — consumidas pela onda 5 T2 (SARIF lê os campos).

- [x] **Step 1: Test do server verde**
Run: ler resultado do shell em background (leg `srv_cvss_ext4.ps1`). Se ainda não concluiu, aguardar a notificação. Se FAIL: corrigir o menor motivo possível (o fix conhecido `declared and not used: s` já foi aplicado) e relançar a leg.
Expected: `ok github.com/Autumn-27/artex/server` com `--- PASS: TestPatchFindingCVSS`.
- [x] **Step 2: Build+vet whole-repo verde na árvore final**
Run: `pwsh -NoProfile -File %TEMP%\opencode\final_buildvet_ext4.ps1`
Expected: `BUILD_OK` ... `VET_OK` e `FINAL_BUILDVET_EXT4 exit=0`.
- [x] **Step 3: Commit**

```bash
git add cvss/ db/finding_cvss.go db/finding_cvss_test.go db/migrations/0030_findings_cvss.sql \
        scripts/sql/0030_findings_cvss.rollback.sql db/findings.go report/findings.go \
        server/dto.go server/server.go server/finding_cvss.go server/finding_cvss_test.go
git commit -m "feat(cvss): v3.1 base calculator, findings columns, PATCH endpoint, exports (onda 5.1)"
```

- [x] **Step 4: Ledger da onda 5**
Em `docs/superpowers/plans/2026-12-03-artex-onda5-monetizacao-vdp.md`: preencher hash do commit no ledger T1 + marcar as caixas do T1 (convenção caixas+ledger juntos). Commit docs separado: `docs(plan): fill onda 5 T1 ledger with <hash>`.

---

### Task 2 (V1): Observabilidade do stall-escalation

Hoje o pin é silencioso: impossível confirmar disparo em produção. Uma única linha de log no ponto de aplicação + probes no runbook.

**Files:**
- Modify: `server/engine.go:1398-1402` (bloco de aplicação do pin)
- Modify: `docs/ops-notes-20261202.md` (probes de operador — adicionar grep da nova linha)

**Interfaces:**
- Consumes: `(*Engine).stallEscalatedProfile(*Task) int64` (inalterado — já testado em `server/stall_escalation_test.go`).

- [x] **Step 1: Linha de log no pin aplicado**
Em `server/engine.go`, dentro de `if esc := e.stallEscalatedProfile(t); esc != 0 {`:

```go
log.Printf("[stall-escalation] task %s: fact-free streak >= %d, pinning dispatch to profile %d", t.ID, stallEscalateThreshold, esc)
```

Única mudança desta tarefa no código.
- [x] **Step 2: Verificar**
Run (9p pacote-alvo é suficiente): container golang pinned c/ `-run TestStall` e build do pacote:
`docker run --rm -v C:\...\artex:/src -v artex-gocache:/go -w /src -e GOMAXPROCS=4 <golang-pinned> sh -c "cd /src && go build ./server/ && go vet ./server/ && go test ./server/ -run 'TestStall' -count=1"`
Expected: PASS (testes existentes cobrem o contrato do pin; a log line não tem assert dedicada — registrado como decisão ops).
- [x] **Step 3: Probes no runbook**
Adicionar ao fim de "Operator probes" em `docs/ops-notes-20261202.md`:
`docker logs artex-artex-1 --since 1h 2>&1 | grep 'stall-escalation'` — e uma linha explicando que o primeiro disparo real pós-deploy vai para o ledger da onda 6 (critério de fechamento V1: armada por probes + linha embarcada; ver spec §builder-check/1).
- [x] **Step 4: Commit**

```bash
git add server/engine.go docs/ops-notes-20261202.md
git commit -m "feat(obs): log stall-escalation pin application (onda 6 V1)"
```

---

### Task 3 (H3a): Trocar perfil do judge para um provedor com crédito (via API)

Ação ops (sem código, sem restart). A conta Anthropic do `judge-fast` (haiku, id=2) esgotou créditos em 2026-12-04.

**Files:** nenhum (estado em `settings` via `PUT /api/intercept/judge`).

**Interfaces:**
- Consumes: `GET/PUT /api/intercept/judge` (body: `profile_id`, `enabled`, `mode`, `prompt`, `fail_action`, `timeout_seconds`, `ask_timeout_seconds`, `ask_timeout_action`).

- [x] **Step 1: Snapshot do estado atual**
Run: token de `%TEMP%\opencode\artex_token.txt` (re-login em `POST /api/auth/login` se 401); `GET http://localhost:8787/api/intercept/judge`
Expected: registrar saída completa no ledger (baseline p/ reversão).
- [x] **Step 2: Trocar para deepseek-flash (id=6)**
Run: `PUT /api/intercept/judge` com o body do passo 1 alterando APENAS `profile_id: 6` (`fail_action` mantém `allow`).
- [x] **Step 3: Conferir + registrar**
Run: `GET` de novo.
Expected: `profile_id=6`. Anotar no ledger: "revisitar quando o WIF/CVP resolver a conta Anthropic (≤12/13); primeira dúzia de decisões pós-troca fica auditável via `GET /api/intercept/decisions?limit=12` (Review Focus 5)".

---

### Task 4 (H3b): Fail-fast do judge em erro de crédito/auth

Hoje qualquer erro do provider vira `ask judge_failed` (closed_judge.go:149) e a chamada pode esticar até o `TimeoutSeconds` do ctx (intercept.go:627-629) — com conta sem crédito isso significa espera morta por ask. Classe crédito/auth deve cair direto no `FailAction` do config.

**Files:**
- Modify: `intercept/closed_judge.go` (caminho de erro ~:130-155)
- Test: `intercept/closed_judge_test.go`

**Interfaces:**
- Produces: `judgeCredentialError(error) bool` — helper exportado? NÃO: maiúscula-minúscula de pacote privado, visível aos testes do próprio pacote (`package intercept`).
- Consumes: `JudgeConfig.FailAction`, `Decision{Action, Message, ModelFallback}` (existentes).

- [x] **Step 1: Teste falhando (tabela)**
Em `intercept/closed_judge_test.go`, caso `completer` retorne erro para cada entrada:
`"HTTP 401: credit balance too low"` → `allow`; `"403 permission denied on key"` → `allow`; `"insufficient_quota: top up"` → `allow`; `"connection reset by peer"` → caminho antigo (action `ask`, mensagem contém `judge_failed`); `context.DeadlineExceeded` → caminho antigo (`ask`); `nil` → comportamento atual.
Para os 3 casos de crédito: `dec.Action == cfg.FailAction` (config de teste usa `FailAction:"allow"`) e `strings.Contains(dec.Message, "judge_credential")` e `f.calls == 1`; `ModelFallback` true nos dois mundos.
- [x] **Step 2: Confirmar RED**
Run: `go test ./intercept/ -run '<novo teste>' -count=1 -v` (container golang pinned, padrão da sessão).
Expected: FAIL nos casos de crédito (action `ask` em vez de `allow`).
- [x] **Step 3: Implementar**
`judgeCredentialError(err) bool`: case-insensitive match em `401`, `403`, `credit`, `quota`, `auth`, `insufficient`, `unauthorized`, `forbidden`. No caminho de erro de `closed_judge.go` (~:149): se `judgeCredentialError(err)` → retornar `Decision{ProfileID, ModelFallback:true, Action: cfg.FailAction, Message: "judge_credential: " + cfg.FailAction + " " + err.Error()}` SEM esperar timeout extra; senão, caminho atual.
- [x] **Step 4: GREEN + regressão do pacote**
Run: `go test ./intercept/ -count=1`
Expected: PASS completo (os testes existentes de `judge_failed` seguem passando — eles usam erros genéricos, caminho intacto).
- [x] **Step 5: Commit**

```bash
git add intercept/closed_judge.go intercept/closed_judge_test.go
git commit -m "fix(intercept): judge credential-exhausted drops straight to fail_action (onda 6 H3)"
```

---

### Task 5 (H2): Watchdog de RAM silencioso

**Files:**
- Create: `scripts/ops/ram_watchdog.ps1`
- Modify: `docs/OPS.md` (seção "RAM watchdog")
- Automation OpenCode: nova, ação `shell`, a cada 10 min.

**Interfaces:**
- Produces: convenção de state file `%TEMP%\opencode\ram_watch.state` (JSON `{"lowSince": "<iso|null>"}`) e log append-only `%TEMP%\opencode\ram_watch.log`.

Regras (spec §builder-check/4): FreePhysicalMemory < 1.0 GB → log evento `LOW`; < 0.5 GB por **2 execuções consecutivas** → `KILL golang` (contêineres cujas imagens começam com `golang`, via `docker ps --format '{{.ID}} {{.Image}}'`; jamais serviços do compose) e reset do state; entre 0.5–1.0 → mantém estado anterior; > 1.0 → zera. Aceita matar dev container golang manual numa crise (decisão registrada).

- [x] **Step 1: Escrever o script**
`scripts/ops/ram_watchdog.ps1`: param opcional `-ForceFreeMB` (só pra teste, simula leitura); leitura real via `Get-CimInstance Win32_OperatingSystem`; regra de cima; saída = UMA linha (`OK free=5.8GB` / `LOW free=0.9GB` / `KILL free=0.4GB targets=2`); append da mesma linha no log.
- [x] **Step 2: Teste funcional das três vias (manual, com -ForceFreeMB)**
Run (um comando por via):
`pwsh -NoProfile -File scripts\ops\ram_watchdog.ps1 -ForceFreeMB 5000` → `OK`;
`-ForceFreeMB 900` → `LOW` (e **sem** container morto — subir antes `docker run -d --name ramwd-test <golang-pinned> sleep 300`);
`-ForceFreeMB 400` uma vez → `LOW`(ou equivalente, sem kill); segunda `-ForceFreeMB 400` → `KILL` e `docker ps | Select-String ramwd-test` vazio (limpar `ramwd-test` do state depois).
Expected: exatamente esse comportamento; state file refletindo (leitura manual do JSON).
- [x] **Step 3: Automation**
`automation.create` — name `ram-watchdog`, trigger `{type:"every", every:"10 minutes"}`, action `{type:"shell", command: 'pwsh -NoProfile -File C:\Users\Administrator\Desktop\Projetos\artex\scripts\ops\ram_watchdog.ps1'}`. Silenciosa (sem `send`).
- [x] **Step 4: Docs + commit**
OPS.md: seção curta (o quê, thresholds, o que mata, onde o log fica, como pausar). Commit:

```bash
git add scripts/ops/ram_watchdog.ps1 docs/OPS.md
git commit -m "feat(ops): silent RAM watchdog with two-strike golang kill (onda 6 H2)"
```

---

### Task 6 (H4): Higiene de disco + promoção dos scripts pro repo

**Files:**
- Create: `scripts/gates/full_gate.ps1`, `scripts/gates/final_buildvet_ext4.ps1`, `scripts/ops/checkin9.ps1`, `scripts/ops/t9watch.ps1`, `scripts/ops/mailhog_watch.ps1`, `scripts/ops/resume_task9.ps1`, `scripts/ops/sandbox_e2e_leg.ps1`, `scripts/ops/parsecheck.ps1` (conteúdo = versões em `%TEMP%\opencode\` com `tar --exclude=.git` já aplicado nos ext4)
- Delete (raiz do repo): `build_log.txt`, `build_log_w3.txt`, `.worktrees/` (vazio) — conferir antes que nenhum seja trackeado (`git ls-files`).
- Modify: `docs/OPS.md` (retenção de imagens + serviços host-side).

- [x] **Step 1: Copiar scripts p/ repo** (preservando cabeçalhos com lições aprendidas; paths relativos onde der).
- [x] **Step 2: Apontar automations ativas p/ caminhos do repo**
Atualizar o comando da automation `mailhog-watchdog` (`aut_2393bcdeb001Gf646g6plHkIke`) para `pwsh -NoProfile -File C:\Users\Administrator\Desktop\Projetos\artex\scripts\ops\mailhog_watch.ps1`. As pausadas (caixa5-v3, t9-watch) já foram reescritas para o repo quando reativarem (T10/nota de fim).
- [x] **Step 3: Limpeza de disco**
Run: `docker builder prune -f` (esperado ~7 GB); `docker image prune -f`; `docker rmi artex:local-known-good-20261128` (destrutivo leve aprovado no design — manter 3 tags known-good: 20261202, 20261202b→apagar também se exceder 3, 20261203, 20261204; regra final: as 3 mais recentes).
Expected: `docker system df` com reclaimable < 5 GB.
- [x] **Step 4: OPS.md + commit**
Seções: "Retenção de imagens" (regra 3 tags + builder prune > 15 GB) e "Serviços host-side" (mailhog:8025 + watchdogs fora do compose). Commit:

```bash
git add scripts/gates/ scripts/ops/ docs/OPS.md && git rm --cached build_log.txt build_log_w3.txt 2>$null; git add -u
git commit -m "chore(ops): promote gate/ops scripts into repo, disk hygiene, OPS.md (onda 6 H4/H6)"
```

(na prática: deletar os 2 build_logs e `.worktrees/` do disco; entrar no commit apenas o que for trackeado.)

- [x] **Step 5: Convenção de tracking**
No header deste plan e do plan da onda 5: 1 linha "caixas `[ ]` e ledger fecham JUNTOS por task (convenção onda 6)". Commit junto ao anterior.

---

### Task 7 (H1): Runner freshness guard no verify-deploy

O parity step 7 atual compara IMAGEM (roda vs tag) — pega recreate errado, mas não imagem construída de commit velho (exatamente o drift que `0f51729` corrigiu no deploy). Adicionamos freshness: baseline de HEAD gravado no deploy.

**Files:**
- Modify: `scripts/deploy.ps1` (grava baseline antes do build)
- Modify: `scripts/verify-deploy.ps1` (step 7b)

**Interfaces:**
- Produces: arquivo `%TEMP%\opencode\deploy_head.txt` contendo `<sha> <epoch-ms>` (duas colunas, uma linha).

- [x] **Step 1: deploy.ps1 grava baseline**
Logo após `Set-Location $main` (antes de qualquer build):
`Set-Content (Join-Path $env:TEMP 'opencode\deploy_head.txt') ((git rev-parse HEAD) + ' ' + [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds())`
- [x] **Step 2: verify-deploy.ps1 step 7b**
Após o block do step 7: ler `deploy_head.txt`; ausente → `"runner_image_fresh=NO_BASELINE (informational — reboot may have cleared TEMP)"`; presente → comparar `docker image inspect artex-runner:local --format '{{.Created}}'` com o epoch: image mais nova que o baseline → `runner_image_fresh=OK`, senão → `runner_image_fresh=STALE (fix: redeploy or docker compose up -d --no-deps --force-recreate artex-runner)`. Nunca throw.
- [x] **Step 3: Verificação funcional**
Run: `pwsh -NoProfile -File scripts\verify-deploy.ps1` agora mesmo (serviços atuais seguem no ar).
Expected: linha 7b presente — hoje deve dar `NO_BASELINE` (arquivo ainda não existe) ou `OK/STALE` se o deploy do dia já tiver criado tudo em sequência; ambos válidos, o que importa é a linha sair sem erro.
- [x] **Step 4: Commit**

```bash
git add scripts/deploy.ps1 scripts/verify-deploy.ps1
git commit -m "feat(ops): runner freshness baseline in deploy/verify pair (onda 6 H1)"
```

---

### Task 8 (H4b): Atualizar package map da ARCHITECTURE.md

**Files:**
- Modify: `docs/ARCHITECTURE.md` (§2 linhas 25-48; §7 se citado)

**Interfaces:** nenhuma (docs).

- [x] **Step 1: Inventário real**
Run: `Get-ChildItem -Directory | Where-Object { Test-Path (Join-Path $_.FullName '*.go') }` — lista canônica dos pacotes.
- [x] **Step 2: Reescrever §2** com TODOS os pacotes (os 9 faltantes: canary, validators, cvss, quota, enrich, chatbridge, egress-guard, archivestore, hardening) e `report` incluindo formatos reais atuais (md/csv/json + campos CVSS). Nota de rodapé: mains de `cmd/*` são wrappers finos sem testes por convenção (H6/b).
- [x] **Step 3: Commit** `docs(arch): package map + report formats current (onda 6 H4b)`.

---

### Task 9 (H5): Splits dos god-files

**Files:** alvo principal `server/server.go` (4954 linhas). Revisão: `server/server_mgmt.go` (3109), `agent/tools.go` (2985), `traffic/traffic.go` (2889), `db/exploration.go` (2465).

Regras (spec): movimento BYTE-exato; 1 commit por cluster; gate (build+vet+testes do pacote) verde APÓS cada commit; teto-mira ~1500 linhas por arquivo novo; o que não dividir coesivamente fica documentado como exceção em `docs/ARCHITECTURE.md` §2 (nota), não vira dívida aberta.

- [x] **Step 1: Índice de funções**
Run: `Select-String -Path server\server.go -Pattern '^func ' | %{ "$($_.LineNumber) $($_.Line)" }` — agrupar por domínio (findings, tasks, settings/config, intercept-config, reports/exports, auth, utils). Decidir os clusters a mover (mínimo: findings + settings/config, até reduzir server.go a < 2500 linhas).
- [x] **Step 2..N: Um ciclo por cluster**
  (a) criar `server/<cluster>_api.go` com `package server` + imports necessários + as funções MOVIDAS (byte-exatas, `git diff -M` puro);
  (b) remover do `server.go`;
  (c) Run: `go build ./... && go vet ./server/` + `go test ./server/ -count=1 -timeout 8m` (9p ok p/ pacote; se estourar 15 min usar perna ext4);
  (d) commit `refactor(server): move <cluster> handlers to server/<cluster>_api.go (onda 6 H5)`.
- [x] **Step N+1: Revisão dos outros 4 grandes**
Para cada um: índice de funções + decisão mover/exceção. `agent/tools.go` candidato provável (definições de tools agrupáveis por família); os demais, se não houver cluster coeso, nota de exceção em ARCHITECTURE.md (commit docs único no fim: `docs(arch): god-file exceptions register (onda 6 H5)`).

**Landed (2026-12-04):** A `06b862d` · G `969e7ed` · D `3c4c9d9` · E `2cc8893` · F `e30587c` · C `e097067` · B `aded58a` · SMG1 `d8fb81e` · SMG2 `23f11ea` · SMG3 `301e4b1` · AGT1 `b622e83`. Resultado: `server.go` 4954→2167, `server_mgmt.go` 3109→436, `tools.go` 2985→2284; exceções registradas em ARCHITECTURE.md §2.

---

### Task 10: Gate full + wave commit + deploy + verify + ledger

**Landed (2026-12-04):**
- [x] **Step 1: Gate full GREEN**
Run: `pwsh -NoProfile -File scripts\gates\full_gate.ps1` (pernas buildvet ext4-equivalente, alltests, sandboxe2e com volume canônico).
Expected: `FULL_GATE_GREEN`, todas as pernas exit=0.
Done at `f3622d0`: `FULL_GATE_GREEN` (buildvet via perna ext4 — perna 9p estourou o teto de 15min do harness; alltests RC=0 incl. server/traffic 174s; sandboxe2e RC=0 PASSES=24).
- [x] **Step 2: Árvore limpa + wave commit residual**
`git status --short` vazio exceto o plan/ledger; commit: `docs(plan): onda 6 ledger closure (hashes)`.
Árvore limpa em `f3622d0`; residual host-side (mensagem STALE no verify-deploy) em commit próprio `c2425a6`.
- [x] **Step 3: Deploy em janela de baixa atividade**
Conferir `GET /api/tasks/9` (`in_flight==0`?); `pwsh -File scripts\deploy.ps1 -SkipMerge` (grava o baseline do T7 automaticamente) → `pwsh -File scripts\verify-deploy.ps1`.
Expected: `DONE_DEPLOY`; verify: login OK, task9 status estável (SEM controlar a task — só ler), egress probes como esperado, `runner_image_parity=OK`, `runner_image_fresh=OK`, tag `artex:local-known-good-20261204` (ou do dia do deploy).
t9watch pré-deploy `in_flight=0`; tentativa 1 FALHOU na build do worker (flake `gowitness` do bbot) → fix `7a06ae3` (+probe_guard.sh, deps 142/142) → tentativa 2 `DONE_DEPLOY` 11:15 UTC, tag `artex:local-known-good-20261204`. Verify: login OK · task9 paused in_flight=0 (só leitura) · decisions_ledger 200 · egress probes corretos · `runner_image_parity=OK` (após recreate) · `freshness=STALE` = benigno conhecido (BuildKit 100% cache reusa objeto da imagem anterior; camadas content-addressed provam que casa com o HEAD — mensagem do step 7b esclarece isso).
- [x] **Step 4: Smoke pós-deploy (read-only)**
`GET /api/intercept/judge` → `profile_id=6`; log `grep 'stall-escalation'` (zero linhas é OK — evento futuro); `GET /api/intercept/decisions?limit=5` → 200.
`smoke_t10.ps1` 3/3 OK (judge profile_id=6; zero linhas stall-escalation = armed, não disparado; decisions 200 count=5).
- [x] **Step 5: Ledger final + nota de encerramento da onda**
Preencher hashes nos ledgers; anotar: critério V1 (disparo observado fica pro pós-deploy), judge swap revisitável ≤12/13, automations caixa5/t9-watch seguem PAUSADAS até o fim do pacote (reverter então, apontando p/ `scripts/ops/`).
Nota de encerramento abaixo. V1: armado conforme probes (setting=5 na cadeia do task 9) + unit-tested + linhas de log implantadas; primeiro disparo real fica registrado nos watches pós-deploy. Auditoria do reboot noturno: único evento Id 41/6008 = 12/03 21:45 local; `ram_watch.log` 31 runs sem strike (mínimo livre 4.5GB — sem cascata OOM); sidecars do task 9 recriados 04:27Z pelo runner pré-deploy (saudáveis desde então); max_node 3822→3832 while-paused = commits de workers adiantados, sem ação. Automations caixa5-v3/t9-watch-v6 seguem PAUSADAS até o fim do pacote; judge swap revisitável ≤12/13 junto com WIF/CVP.
- [x] **Step 6: Handoff p/ onda 5 T2** (execução contínua do pacote; sem mensagem de parada ao operador a menos que surja decisão dele).
Onda 5 retomada a partir do próximo task pendente do plano `2026-12-03-artex-onda5-monetizacao-vdp.md`.
