# Onda 9 — E5: WS/SSE frame replay & tamper (spec)

Data: 2026-12-05 · Baseline: `e5014f1` (ondas 6→5→3→4→7→8 seladas; deploy cc728b1 + parity OK; tag known-good 20261205)
Audit ref: backlog TOP após E3 zerado — `docs/audit-20261205-completa-estrutura-vs-pesquisas.md`.

## Problema

Os frames WS/SSE são **gravados** com disciplina (`stream_messages`: direction c2s/s2c, kind wsText/wsBinary, payload bruto por frame + spill, limites 1MiB/frame · 10k msgs · 32MiB/stream — `traffic/stream.go`) mas o replay **rejeita Upgrade** (`replay.go:232-234` → HTTP 400; aba Replay disabled na UI) e nenhum tool de agente vai além da LEITURA (`traffic_search/get/blob/messages`, ReadOnly). A skill `crypto-ws` promete exatamente o que falta: "replay the same `id`/`client_order_id` twice", "Nonce replay across sessions/reconnects", "bind every finding to its frame pair (P43)" — hoje tudo em prosa. Cassino/aposta e ordens de broker mutam dinheiro por frame; sem tamper, o engine descreve o double-spend em vez de prová-lo.

## Design (decisões builder-check — minhas, precedent ondas 7/8)

**D1 · Tool de agente nova: `traffic_stream_replay`** (nome cobre WS+SSE — "stream" é o termo do domínio já usado em `startStream`/`getTrafficStream`). Construída no mesmo padrão das leitoras (`actool.Build` dentro de `Traffic.Tools()`, `traffic/traffic.go:2675-2876`), bind default `["worker"]`, host-tool server-side (nil quando capture off via `HostTools()`). **Não é ReadOnly** (manda tráfego de novo); passa pelo intercept gate normal.

**D2 · Vocabulário de tamper mínimo e determinístico** (por frame c2s SELECIONADO):
- `payload` — substitui o conteúdo do frame (string UTF-8 ou base64 p/ binary, espelhando o encoding de leitura `stream.go:621-630`);
- `drop` — não envia o frame;
- `duplicate` ×N (cap 5) — reenvia o MESMO frame (mesmo `id`/`client_order_id`) N vezes logo depois → a prova de double-spend/nonce-replay da crypto-ws;
- seleção: `from_seq`/`to_seq` sobre a página de frames (limite hergado de 200/página — `StreamMessagePageByDirection`), ou `all_c2s`; `direction` default `c2s` (s2c é observado, nunca reenviado);
- `repeat_all` ×N (cap 10) — repete a seleção inteira N vezes (soak/nonce-across-rounds).
Capas duras: edits ≤ 50, frames coletados de resposta ≤ 200 ou ≤ 1MiB acumulados, timeout default 30s (max 120s). Violação → `ErrReplayInvalid` (sentinela existente estendida), nunca trim silencioso.

**D3 · Mecânica WS**: dial NOVO para a URL gravada da exchange (handshake = request head da exchange; CONNECT puro → `ws://host/` como a gravação faz, `stream.go:274-293`), via `gorilla/websocket` (**já no go.mod v1.5.4**, sem dep nova; o padrão de dial-through-proxy + CA one-shot existe em `stream_test.go:42-53` e o client trust-CA de `replay.go:322-351` é reuso no pacote). Envia a seleção ordenada por `seq`; coleta s2c até: fechamento do peer, limite de frames/bytes, ou timeout. Binário via base64 ida-e-volta simétrica.

**D4 · Mecânica SSE**: a mesma tool reconhece `content_type=sse` da exchange → reemite o GET gravado (headers da exchange; `Last-Event-ID` opcional override nos edits → cenario reconnect), coleta eventos (`event`/`event_id`/`data`) sob os mesmos caps, sempre s2c-only por natureza.

**D5 · Evidência P43**: resultado traz por frame enviado `(seq, kind, outcome sent|dropped|duplicated, payload_hash sha256 curto, preview 256B)` e por frame recebido `(seq s2c, kind, ts, hash, preview)` + contagens/totais + `Recorded bool` (a própria re-emissão vira exchange nova no store via proxy ✓ captura/pace automáticos). Finding binda no par de frames como a skill manda.

**D6 · Rota operator também**: `POST /api/traffic/stream-replay` fino sobre o mesmo motor (handler espelha `replayTraffic` `server/traffic_api.go:228-288`: body ≤ 16MiB, timeout 60s) — smoke testável sem task viva e paridade operador×agente. UI (aba Replay habilitada p/ streams) fica PRA LÁ (nota no ledger).

**D7 · Fora de escopo (onda 10+)**: regras de rewrite por frame no hookvm (WS segue trace-only); HAR export de streams; UI tab; edição de handshar headers além do padrão; replay entre exchanges diferentes.

**D8 · Skill/docs**: `skills/crypto-ws/SKILL.md` ganha a referência nomeada da tool + um exemplo de invocação duplicate×1 (o dinheiro story); `docs/ARCHITECTURE.md` linha da surface de tools; nada em scanner-user-agent (identidade via transport/proxy já coberta).

## Tasks (TDD, uma por commit)

1. **T1 seleção de frames** — `SelectStreamFrames(exchangeID, opts)` no pacote traffic (página por direção + ordem seq + validação de limites/direção, reusando `ErrBadStreamDirection`). RED→GREEN unit.
2. **T2 motor WS** — `StreamReplay(ctx, req) (StreamReplayResult, error)` branch websocket: dial via proxy+CA, edits D2, coleta D3, resultado D5. httptest WS server nos testes (eco/soma/id-dedup). RED→GREEN.
3. **T3 motor SSE** — branch sse (GET gravado + Last-Event-ID override + coleta de eventos). RED→GREEN.
4. **T4 superfície** — tool `traffic_stream_replay` (schema/description/build em Tools()) + pins de registro (`target_extract.go:48`, `target_test.go:194`, descrição) + rota `POST /api/traffic/stream-replay`. RED→GREEN (schema test + end-to-end contra gravador real quando o harness permitir; senão e2e via API com fixture).
5. **T5 fechamento** — skill crypto-ws + ARCHITECTURE + checkboxes + ledger; FULL_GATE (2h) → deploy -SkipMerge → verify (parity) → smoke (refusals/stats + rota nova contra uma exchange WS real gravada pelo task 9, se houver; senão fixture) → reviewer final (range `e5014f1..HEAD`) → ledger final.

## Critérios de aceite

- Agente consegue provar double-spend: duplicar um frame de bet/wallet com mesmo `client_order_id` e observar a resposta do alvo por par de frames (evidência P43 no resultado).
- Passthrough honesto: exchanges sem frames / direction errada / caps violados → erro claro, nada mudo.
- Zero dep nova; zero mudança no schema de gravação; hookvm/UI/HAR fora.
- Full gate verde + deploy + parity + reviewer SHIP*.

## Riscos

- Dial WS through MITM proxy com CA pin: padrão já exercitado pelas leitoras/gravação — reuso do path de replay (baixo risco).
- Exchanges velhas com frames truncated/meta-rows: seleção trata `kind='meta'` como invisível ao replay (registro, não frame).
- Sem task viva com identidade p/ smoke com tráfego fresco: smoke usa uma exchange WS antiga gravada pelo task 9 (caso exista) ou fixture de teste na rota.