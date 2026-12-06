# Plano — onda 9: WS/SSE frame replay & tamper (E5)

Spec: `docs/superpowers/specs/2026-12-05-artex-onda9-ws-replay-design.md`
Baseline: `e5014f1` · Branch main (consent padrão) · Ledger: `.superpowers/sdd/2026-12-05-artex-onda9-ws-replay/progress.md`
Runner: `%TEMP%\opencode\t7_test.ps1 <targets> <filter>` (sinal = linhas ok/FAIL).

## Task 1 — Seleção de frames (`SelectStreamFrames`)

- [x] RED `traffic/stream_select_test.go`: seleção all_c2s ordenada por seq; from_seq/to_seq fatia correta; direction inválida → `ErrBadStreamDirection`; meta-rows invisíveis; exchange sem stream / inexistente → erro claro; caps (limite 200/página hergado).
- [x] GREEN: `SelectStreamFrames` em `traffic/stream.go` reaproveitando `StreamMessagePageByDirection` (:574-634).
- [x] Suite `./traffic/` filtrada → commit.

**Critério**: seleção determinística + erros honestos, zero mexida na gravação.

## Task 2 — Motor WS (`StreamReplay` branch websocket)

- [x] RED `traffic/stream_replay_test.go`: httptest WS server (eco/dedup-por-id): selection→envio ordenado; edit `payload` substitui; `drop` some do wire; `duplicate`×N reenvia mesmo frame (server vê id repetido N+1×); `repeat_all`×N repete a seleção; coleta s2c limitada (frames/bytes/timeout → resultado parcial com contagem, não erro); respostas/binário base64 simétrico; dial passa pelo proxy gravador (Recorded=true quando capture on).
- [x] GREEN: `StreamReplay(ctx, StreamReplayRequest) (StreamReplayResult, error)` + tipos (request: id/selection/edits/repeat_all/timeout; result: sent[]/received[]/totals/recorded) reusando o client trust-CA de `replay.go:322-351` e `wsDialer` pattern; Caps D2 (edits≤50, dup≤5, repeat_all≤10, collected≤200/1MiB, timeout 30s default/120s max) → violação = `ErrReplayInvalid`.
- [x] Suite `./traffic/` → commit.

**Critério**: double-spend provável no papel — mesmo client_order_id no wire N+1× e pares de resposta coletados.

## Task 3 — Motor SSE (branch sse da mesma tool)

- [x] RED: SSE gravado (fixture do stream_test :221 pattern) → reemite GET com headers gravados; override Last-Event-ID via edit; eventos coletados (event/event_id/data) sob caps; conexão fecha/timeout → parcial com contagem.
- [x] GREEN: branch sse no `StreamReplay` (detect por content_type da exchange); Sem mux: SSE = http stream simples (sem lib extra).
- [x] Suite `./traffic/` → commit.

**Critério**: reconnect scenario (Last-Event-ID) jogável pelo agente.

## Task 4 — Superfície (tool + rota)

- [x] RED: schema/description do tool `traffic_stream_replay` (Build em Tools(); pins `intercept/target_extract.go:48` + `target_test.go:194` + descrição test); rota `POST /api/traffic/stream-replay` handler espelhando `replayTraffic` (body ≤16MiB, timeout 60s, JSON in/out) + teste de rota estilo `traffic_api_test`/`traffic_replay_test`.
- [x] GREEN: tool registrado (non-ReadOnly; input schema da D2; output preview 256B/hash) + wire em HostTools existente (nil quando capture off já é automático) + rota.
- [x] Suite `./traffic/ ./server/` filtradas → commit.

**Critério**: agente E operador reacham o MESMO motor; binds/pins de registro atualizados.

## Task 5 — Fechamento da wave

- [x] `skills/crypto-ws/SKILL.md`: referência nomeada + exemplo duplicate×1 (double-spend); `docs/ARCHITECTURE.md`: linha da surface.
- [x] Checkboxes do plano + ledger (hashes reais gate/deploy/verify/smoke/reviewer).
- [x] `scripts/gates/full_gate.ps1` (2h, sem suites concorrentes) → FULL_GATE_GREEN.
- [x] `scripts/deploy.ps1 -SkipMerge` → DONE_DEPLOY (+ tag) → force-recreate se DRIFT → verify limpo.
- [x] Smoke: refusals/stats HTTP200 + `POST /api/traffic/stream-replay` contra exchange WS real gravada (listar streams via API `/api/traffic` filters; se task 9 não deixou WS, fixture via teste da rota já cobre — documentar no ledger) + boot logs limpos.
- [x] Reviewer subagente (range `<pré-onda9>..HEAD` = hash do commit antes da spec) → rulings → fix pass → ledger final + resposta ao usuário.

**Critério**: onda selada no padrão das anteriores.
