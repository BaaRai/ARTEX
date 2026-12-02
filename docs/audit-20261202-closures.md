# Auditoria 2026-12-02 — Closure dos itens abertos

Auditoria completa do ARTEx rodada em 2026-12-02 (vereditos: A=WARN(1) corrigido,
B=WARN(3), C=WARN(2) fechados, D=PASS). Este arquivo registra o fechamento dos 4
itens que restaram abertos (todos não-bloqueantes).

## W3 — `/api/intercept/history` ignorava `?limit` — CORRIGIDO

O endpoint (e o irmão task-scoped `/api/intercept/task/{id}`) só reconheciam
`page`/`size`; um caller passando `?limit=N` caía no fast-path limitado a 200.

- Fix: alias `limit` → `size` no topo dos dois handlers
  (`server/intercept.go`, `interceptHistory` e `interceptTaskHistory`).
  `size` explícito continua tendo prioridade sobre `limit`.
- Teste de regressão: `server/intercept_history_limit_test.go`
  (`TestInterceptHistoryLimitAlias`) cobre `limit=1`, prioridade de `size`
  explícito e o endpoint task-scoped com fixture de 3 intercepts próprios.
- Commit `611fec6`. Deploy via `scripts/deploy.ps1` (rebuild + up + tag
  known-good). Verificado ao vivo: `GET /api/intercept/history?limit=2`
  → `page_size=2, items=2, total=14110`.
- Suite completa `./server/` verde (42.7s) e verify-deploy.ps1 EXIT=0.

## W5/CRLF — Normalização de line endings — RESOLVIDO POR VERIFICAÇÃO (+ tidy opcional feito)

- Git blobs já estavam LF (1391 i/lf vs 4 i/crlf); o CRLF visto em worktree era
  checkout Windows com autocrlf, não dívida de repo.
- Os 4 blobs CRLF restantes (`skills/api-recon/*`) foram renormalizados para LF
  com `git add --renormalize .` no mesmo commit `611fec6`.
- `.gitattributes` agora tem `* text=auto` (mantendo `*.bat` crlf e `*.sh` lf)
  para impedir regredir.

## C2 — IPv6 egress sem filtro — FECHADO POR VERIFICAÇÃO

- `docker network inspect` mostra `enable_ipv6=false` em `artex_default`,
  `artex_runner-net` e `egress-net` → não há IPv6 estruturalmente na subnet
  filtrada.
- O WARN do guard "ARTX_SUBNET6 unset; IPv6 egress is NOT filtered" é
  informativo: a premissa (rede IPv4-only) é mantida por configuração das
  redes. Sem mudança de código; monitorar se alguma rede ganhar IPv6 no
  futuro (nesse caso definir ARTEX_SUBNET6).

## W4 — WARNs recorrentes de "capability shadow flag" — FECHADO COMO BY-DESIGN

- `agent/capability.go:175` (`checkIntentCapabilities`): intent com `Gains`
  vazio gera `slog.Warn("[capability] shadow flag on add_intent", reason="intent
  declares no capability gains (shadow capability ledger #613)")` quando o modo
  strict está desligado; em strict rejeita.
- Taxa observada ~2/hora; os intents flagados foram substantive (passagem de
  wordlist, conversão bonus→real, grep de secrets em SPA) — a governança está
  funcionando como projetada. Decisão: manter como monitoramento (frequência do
  warn), sem mudança de código.

## Estado pós-closure (14:55Z)

- HEAD `611fec6`; painel + runner na imagem nova (`artex-runner:local` =
  sha256:7495fb3a9872, parity OK); task 9 running (in_flight 1–3).
- verify-deploy.ps1: login OK, egress enforce OK (deepseek 401 esperado,
  bet065 200, fora de scope 000), ledger HTTP200, runner parity OK.
- Pendências de intercept: zeradas após decisões de rotina (sondas bonus→real
  do #3199 na conta própria uid 2441, aprovadas por padrão de sessão).
