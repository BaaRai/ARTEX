# ARTEX rebuild 2026-12-02 — flag-desync, judge evidence, egress enforce, decision ledger, mailhog watchdog

Data: 2026-12-02 · Status: APROVADO PELO USUÁRIO (rebuild "agora") · Executor: sessão principal (inline)

## Contexto / gatilhos observados ao vivo

1. **Flag-desync (pausa fantasma)**: após cada reboot do host (3 quedas de energia hoje: ~04:13, 07:35, 07:48 locais), task 9 fica `status="paused"` com `paused=false`, `in_flight=0` e ninguém re-admite o work. Root cause: `OnUnavailable` (server.go:240) chama `engine.Pause` que só seta `e.paused.Store` em memória; pausas da engine jamais persistem; sem worker ativo ninguém re-consulta o runner → trava até cura manual (pause→resume). Ocurreu 4× hoje (3 pré-segmento + 1 às 10:48Z, curada pelo artex-t9-watch).
2. **Judge evidence>400**: modelos verbosos retornam evidence >400 runes → `parseClosedAnswers` retorna erro → `ask invalid_output: pentest_action evidence exceeds 400 characters` → cai pra humano (fail-open) + ruído. O prompt pede ≤200; evidence é audit data, não input de decisão.
3. **Egress enforcement OFF**: boot warning persistente ("EGRESS ENFORCEMENT IS OFF"). Lista `scope-domains.txt` vazia; overlay `docker-compose.egress.yml` nunca ativo (rede real = 172.21.0.0/16, overlay pede 172.31.250.0/24). Egress de agente já é limitado pelo per-task proxy (runner, `ARTEX_SCOPE_DOMAINS` do DB) — o egress-guard é camadas do painel próprio (LLM, webhooks, etc.).
4. **Auditoria de decisões vazia**: intercepts decididos só ficam em `intercept_pending` (colunas espalhadas, `decide` simples não grava `decided_by`), sem endpoint de decisões; server_logs vazio. Trilha hoje = minhas anotações de sessão.
5. **Mailhog zombie**: container Up mas API morta (timeout/EOF SMTP) — email do finding 111 perdido; curado com `docker restart mailhog`. Sem watchdog.

Topologia confirmada: painel+postgres em `artex_default` (172.21.0.0/16); runner em `artex_runner-net`; proxies egress por task criados pelo runner (`artex-worker-N`, `artex-egress-N`, redes `artex-task-N`) com escopo do DB. Compose ativo = só `docker-compose.yml`, imagem `artex:local` buildada daqui.

## Mudanças

### Task 1: Auto-resume de sandbox (fix do flag-desync)
Arquivos: `server/engine_sandbox_watch.go` (novo), `server/server.go` (wiring), `server/engine.go` (marcadores + uso em Run), testes em `server/engine_sandbox_watch_test.go`.

Design conservador:
- Engine ganha `sandboxAutoPaused map[string]time.Time` (mutex) + `MarkSandboxAutoPaused` / `ClearSandboxAutoPaused` / snapshot.
- Novo método `Engine.PauseSandboxUnavailable(taskID, cause)`: `Pause` + mark + `AppendActivity` (system/error) "sandbox runner unavailable: paused, auto-resume armed".
- Troca os 2 pontos de pausa-sandbox: closure `OnUnavailable` (server.go:240) e o health-fail em `Engine.Run` (engine.go:~945). (O caso client-nil em Run:937 continua sem mark — é misconfiguração, não indisponibilidade transitória.)
- `Server.startSandboxWatch()` iniciado no `New()` quando `sandboxMode==required && client != nil`: goroutine, ticker 20s; por task marcada: se deletando/terminal/`lifecycle.Paused`(persistida)/não-mais-IsPaused → limpar mark (ou pular se user-paused); senão probe `Health` (timeout 5s); se `OK && Docker` → `Resume(t)` + append activity "runner recovered: auto-resumed" + clear mark.
- Anti-churn: rec guarda streak de resumes; ≥3 resumes em <10min → espera o fim da janela (20s/tick resolve o resto).
- Por que cura: pós-resume o próximo Exec roda `ensureTask` (sandbox/docker.go:441) que START/recreate os containers parados (coberto por teste sandbox_test.go:446) → self-healing completo, inclusive pós-reboot do host (primeiro exec falha → marca → watch resume em ≤20s).

Testes: stub SandboxClient (estilo `server/sandbox_test.go`) — tick com health OK unpausa + limpa mark; health bad mantém pausado; user-paused persistido nunca é auto-resumido; streak ≥3 dentro da janela pula o tick.

### Task 2: Evidence do judge: truncar em vez de invalidar
Arquivo: `intercept/closed_judge.go` + `intercept/closed_judge_test.go`.

- `parseClosedAnswers`: onde era erro por `RuneCount > EvidenceRuneLimit` (:255), troncar para `EvidenceRuneLimit` runes + sufixo `[evidence truncated]` (estilo de `PolicyTruncatedMarker`).
- Atualizar comentários do const (:57-62) e doc de `parseClosedAnswers`/`normalizeEvidence`. `closedReviewVersion` fica 5 (formato de input inalterado).
- Teste :92 ("long evidence over the tolerance asks") vira "…truncates": action allow, e `JudgeAnswers` evidencia termina com o marker.

### Task 3: Egress enforcement (conservador, 2 fases)
Arquivos: `egress-guard/lists/scope-domains.txt`, `base-domains.txt`, `scope-cidrs.txt`, `.env`, deploy com overlay.

- `scope-domains.txt`: raízes da frota (suffix cobre admin./api./pix./ws.): apostarealbet.bet, arena4bet.com, auraplay.bet, bateuganhou.online, bet065.bet, betdopovo.bet, brasilarena.bet, chicopix.bet, donn.bet, dragao.bet, estreladasorte.bet, fortunex10.bet, gamepix.bet, imperiovip.bet, imperiumbet.bet, kingpix.bet, kingss.bet, macico.bet, magica.bet, rainha.bet, vorex.bet, vorexbet.com + infra do engagement (magenpay.io, novogateway.com, igamewin.com, imagekit.io, supabase.co, imagensfivers.com, trendytreasures.art).
- `base-domains.txt`: acrescenta `gmproxys.com` (proxy residencial — crítico: sem ele todo tool traffic via HTTP_PROXY morre), `openrouter.ai`, `api.mistral.ai`, `api.groq.com`. (host.docker.internal via gateway bypass conhecido.)
- `scope-cidrs.txt`: `216.128.174.117/32` (VPS/C2).
- `.env`: `EGRESS_MODE=enforce` explícito.
- Deploy: `docker compose -f docker-compose.yml -f docker-compose.egress.yml up -d --build` → egress-guard nasce, default network vira 172.31.250.0/24 (painel+postgres reiniciam; runner/egress-net intactos).
- Verificação pós-deploy: (a) login OK, task 9 corre e grafo avança (LLM ok); (b) `docker exec artex-artex-1 curl api.deepseek.com` 200; (c) curl a host fora do scope falha/times out; (d) logs do egress-guard mostram enforce. Rollback: `EGRESS_MODE=off` + up sem overlay.

### Task 4: decision_ledger (auditoria de decisões)
Arquivos: `db/migrations/0027_decision_ledger.sql` (novo), `db/decision_ledger.go` (novo, read path), `db/decision_ledger_test.go` (novo), `server/intercept.go` (handler), `server/server.go` (rota).

- Migração: tabela `decision_ledger` (id identity, pending_id, task_id, conversation_id, agent_name, tool_name, tool_input jsonb, rule_id, decision_source, decided_by, approver, approver_addr, status CHECK allowed/denied/timeout, effective_action, reason, audit jsonb, created_at, decided_at, logged_at) + índices (decided_at desc; task_id, decided_at desc).
- Função plpgsql `decision_ledger_on_resolve()` + `CREATE TRIGGER trg_decision_ledger AFTER UPDATE ON intercept_pending WHEN (OLD.status='pending' AND NEW.status<>'pending')` → insere o snapshot da linha (approver/approver_addr/effective_action extraídos do audit jsonb, com COALESCE). Um único trigger cobre OS 4 caminhos de resolução (ResolveInterceptBy, target_pins:181 deny-system, target_pins:327 human, DecideInterceptPending/timeout) sem tocar nenhum Go.
- Read path Go: `ListDecisionLedger(taskID string, limit, offset int)` (+ total) — `GET /api/intercept/decisions?task_id=&limit=&offset=` no mesmo estilo das rotas de intercept.
- Teste db (estilo testDSN/SkipPGUnavailable): criar pending → resolver via ResolveInterceptBy → linha no ledger c/ campos certos; re-resolver não duplica (WHEN clause); caminho DecideInterceptPending também loga.
- Nota: schema.sql cobre DB novo via schema + migrações; 0027 idempotente (IF NOT EXISTS / DROP TRIGGER IF EXISTS).

### Task 5: Mailhog watchdog
- Recrear automação `artex-task9-caixa5-checkin-v2` (prompt) com item (9): probe `http://localhost:8025/api/v2/messages` (8s); se falhar → `docker restart mailhog` → re-probe → registrar total de mensagens.
- Nova automação shell `mailhog-watchdog` a cada 15 min (sem modelo): probe API; se falhar → `docker restart mailhog` → re-probe → append em `%TEMP%\opencode\mailhog_watch.log` com timestamp e ação.

## Sequência de execução

1. T1 código + testes → 2. T2 → 3. T4 (migração+go+rota) → 4. T3 (listas + .env) → 5. `go build ./... && go vet ./... && go test ./intercept/... ./server/... ./db/... ./sandbox/...` → 6. Deploy: `docker compose -f docker-compose.yml -f docker-compose.egress.yml up -d --build artex egress-guard` (+ `docker tag artex:local artex:local-known-good-20261202b`) → 7. Verificações pós-deploy (checklist abaixo) → 8. Automações T5 → 9. Verificar task 9 saudável e QRs/pendências.

## Checklist de verificação pós-deploy

- [ ] `docker ps`: artex-artex-1, postgres, runner, **egress-guard**, mailhog, ollama Up (superseded: roster mudou nas ondas seguintes — mailhog/ollama saíram do compose base e o egress-guard vive só no overlay opt-in; stack viva coberta pelos verify-deploy das ondas)
- [x] Logs do artex: migration 0027 aplicada; banner SECURITY POSTURE ausente ou só target-gate; sandbox connected (feito: 0027_decision_ledger.sql no tree; aplicada ao vivo — decisions_ledger HTTP200 count=5 no verify-da-onda-5; warning falso de egress sanado — OPS §10)
- [x] Login ARTEx OK (token novo salvo) (feito: login é perna do verify-deploy §§1–9 — registrado OK no ledger da onda 5)
- [ ] Task 9: `status=running`, `paused=false`, `in_flight>0`, max node do grafo crescendo (superseded: snapshot pontual de 02/12 — task 9 seguiu viva nas ondas 4–13 e hoje está ARCHIVED em task_archives)
- [x] Egress: deepseek 200 dentro do painel; host fora do scope bloqueado (feito: EGRESS_MODE=enforce no .env; verify-deploy mediu LLM ok / fora-do-scope 000 / fleet 200 no deploy #4 — OPS §10)
- [x] `GET /api/intercept/decisions` responde (200, lista — pode estar vazia até 1ª decisão) (feito: handler server/intercept.go; HTTP200 count=5 no verify-da-onda-5)
- [x] Decisão de intercept real (proxima ask pendente) aparece no ledger (feito: decisões reais gravadas — count=5 no verify-da-onda-5; 1º caso no log de execução acima: intercept 17303 system-deny)
- [x] Mailhog watchdog rodou pelo menos 1 tick (log) (feito: tick registrado no log de execução acima — "tick manual OK up1=True total1=6", automação aut_2369881c4001…)
- [ ] Simular desync opcional: `docker restart artex-runner` → task 9 pausa e AUTO-RESUME em ≤~30s sem intervenção (observar activity logs) (superseded: drill opcional nunca executado/registrado — auto-resume no engine desde 31b7a4a com testes; t9-watch curou os desyncs do intervalo)

## Rollback

- Código: imagem antiga `artex:local-known-good-20261202` + `up -d artex`. **ATENÇÃO**: `migrate.go` dá erro duro quando migração registrada não existe no binário ("applied in the database but missing from this binary") — antes de subir a imagem antiga, remover o 0027 do schema:
  ```sql
  DROP TRIGGER IF EXISTS trg_decision_ledger ON intercept_pending;
  DROP TRIGGER IF EXISTS trg_decision_ledger_ins ON intercept_pending;
  DROP FUNCTION IF EXISTS decision_ledger_on_resolve();
  DROP TABLE IF EXISTS decision_ledger;
  DELETE FROM schema_migrations WHERE version = 27;
  ```
  (restante do rebuild é só código — sem schema).
- Egress: `EGRESS_MODE=off` no .env + `up -d` sem o overlay (remove regras no stop do guard).

## Log de execução (sessão)

- 11:44Z — T1 verde: 6/6 testes PASS no container (`t1_tests_container2.txt`): auto-resume, stays-paused, persisted-pause, churn guard, stale mark, PauseSandboxUnavailableMarksAndKills.
- ~11:45Z — T2, T3, T4 código escrito. T3 adicional (além do plan): `scope-cidrs.txt` ganhou `172.24.0.0/16` (runner-net atual) — necessário porque artex→runner cruza FORWARD fora de 172.31.250.0/24 e o enforce REJECTaria a API do runner. Atualizar o CIDR se o compose recriar o bridge com outra faixa.
- T4 adicional (além do plan): trigger `AFTER INSERT WHEN NEW.status<>'pending'` também — captura decisões já nascidas finais (`CreateDecidedIntercept`, allow/deny por regra).
- ~11:50Z — T5 pronto: checkin-v2 recriado (aut_2369881ba001ZCt2Tzng0v5Xhe, item 9 Mailhog incluso) + shell automation `mailhog-watchdog` (aut_2369881c4001mgTPNZrwzHatcP, 15min); tick manual OK (up1=True total1=6 action=none).
- ~11:52Z — commit `8b244f6` no worktree (13 arquivos, 780+/29−, só os caminhos do rebuild; CRLF noise não versionado). main continua em `da4e4be` → ff-only possível.
- Pendente: gate completo (rodando em background) → merge ff → deploy c/ overlay → checklist acima → drill opcional de desync.
- ~12:10Z — gate #1 FALHOU em compile do db.test: `r.Audit.Lookup undefined` (*json.RawMessage). Corrigi p/ `json.Unmarshal` explícito.
- ~12:15Z — db tests revelaram `reason=""`: `ResolveInterceptBy` **não** seta coluna `reason`; o motivo da decisão vai pra `audit->>'decision_reason'`. Migração 0027 corrigida: `COALESCE(NEW.audit ->> 'decision_reason', NEW.reason, '')`. Ambos os testes do ledger PASS.
- Descoberta de infra: pacotes de teste usam **DB com sufixo** (`SuffixTestDatabase("db")` → `artex_db`; `Open()` auto-aplica migrações + seed; `ensureDatabase` cria o DB). Meu probe psql manual estava no DB errado (`artex`). DB de teste `artex_db` foi DROPPED para recriar com a migração corrigida (migração já versionada não re-roda se o arquivo muda).
- ~12:20Z — commit **amendado** p/ `31b7a4a` (13 arquivos, 788+/29−) na branch; main continua `da4e4be` (ff ok). Gate #2 rodando.
- Intercept 17303 (Bash, money-path sem autorização, criado 11:45:50Z) foi **negado por regra system 12:01:25Z** ("work cancelled") — conservador, ok. 4 timeouts (17326/17329/17332/17333, 11:53–12:00Z) = loops de login-probe com `sleep 62` do work#3 que estouraram a janela de aprovação — sem dano.
- ~12:25Z — gate #2: build+vet ✅, intercept ✅, db ✅, sandbox ✅, server ❌ 8 testes. Baseline em main (`da4e4be`, mesmo container): **6 falham idênticas** (isolation×5 + execpriv, "Permission denied" no binário via shim — ambiental docker-WSL2, pré-existente). antipoll+rotation no baseline estavam contaminadas (artex_server já tinha 0027 do gate da branch → "missing from this binary") → re-run limpo no ar (stepAB: drop artex_server → main 2 tests → branch 8 tests).
- Descoberta operacional: `migrate.go:146` erro duro p/ migração registrada sem binário → **rollback p/ imagem antiga exige dropar os objetos do 0027 primeiro** (Rollback atualizado acima).
- Desync #6 auto-curado pelo t9-watch (pause→resume 200/200) — confirma que o desync continua acontecendo no binário antigo; T1 resolve isso no engine.
