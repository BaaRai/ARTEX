# Auditoria completa ARTEx — pós-onda 10 (2026-12-06)

Base: `5a97c4a` (ondas 6→10 seladas). Lentes: código/repo + operação/runtime +
causa-raiz da sessão (egress do task 12). Convenção: **BUG** = sintoma errado
observável; **RISCO** = pode virar bug; **DRIFT** = docs≠código; **GAP** = falta.

## Bugs

| # | Onde | Sintoma | Status |
|---|---|---|---|
| B1 | `server/sandbox.go:100` + task_scope do 12 | CAIXA-6 nasceu sem escopo manual → query exige `approved_by_operator=true` → `ARTEX_SCOPE_DOMAINS` vazio → **todo CONNECT 403** desde o birth (denies 05:53→12:52Z, planner regera o mesmo probe ~20x, goals #4974/#4975 travadas) | ✅ **FIXED**: UPDATE aprovou as 3 rows (kingss.bet root + admin.kingss.bet); proxy recreate automático no próximo exec (fingerprint hash em `sandbox/docker.go:504`) |
| B2 | 58 arquivos `.go` no HEAD | `gofmt -l` sujo → CI (que tem perna gofmt em `ci.yml:84-87`) fica VERMELHO no próximo push; `full_gate` não tem perna gofmt | pendente (lote F2) |
| B3 | `agent/hypothesis.go:188` | reopen de hypothesis engole erro do `UpdateNodePayload` → ferramenta responde OK com payload NÃO persistido | pendente (F3) |
| B4 | `server/scheduler.go:72,101,112,179,290,330,371-373` | erros de watermark (`Get/SetSchedState`) engolidos → falha transitória de DB reseta watermarks e re-dispara triggers sem log | pendente (F3) |
| B5 | `agent/discovery_gate.go:263`, `capability.go:162`, `gate_constant.go:752,786,792` | writes de grafo (`Link`/`UpdateNodePayload`/Unmarshal) ignorados em paths de negócio → aresta perdida invisível, tool responde ok | pendente (F3) |

## Riscos

- **R1** Pins duplicados à mão entre `Dockerfile` ↔ `Dockerfile.worker`: batem
  hoje nos 14 ARGs (verificado por diff programático), mas o guard só cobre
  `NODE_SHA256_*` + presença node/playwright-cli — os outros 12 driftam em
  silêncio. Fix: guard genérico compara blocos ARG dos dois arquivos.
- **R2** `docker-compose.ghidra.yml:16-18` usa `service_healthy` sem
  healthcheck declarado (depende do embutido na imagem upstream); egress-guard
  sem readiness (artex espera só `service_started`) — dnsmasq pode não estar
  pronto na subida.
- **R3** Runner rebuilda a cada mudança de TESTE: `COPY sandbox/ ./sandbox/`
  puxa `*_test.go` pro context → layer busta (~47s observado no deploy da onda
  10 quando só um teste mudou). Fix: `.dockerignore` exclui testes do context.
- **R4** `opus-main` queimado (crédito): 30 breaker trips / 47 chamadas-24h com
  **0 tokens**; re-disarma a cada rodada do planner (~10min) → 1 chamada
  desperdiçada por rodada. Fix: `pool_exclude` até a recarga.
- **R5** Loop de intents quase idênticos sob egress bloqueado: 73 WARN
  `shadow flag on add_intent` em 8h + mesmo gate-probe regerado ~20x. Fix:
  backoff crescente no estado waiting / dedupe por fingerprint (casa com B1).

## Operação (reclaimáveis ~55GB dentro do Docker)

- **O1** Build cache 39.73GB (15.47GB reclamáveis já; maior entrada 360MB) →
  `docker builder prune --keep-storage 5-8GB`. `docker_data.vhdx` = 90.9GB sem
  compactação nunca (C: com 597GB livres — não urgente).
- **O2** `llm_records` 6.54GB / 63.483 linhas, ~231KB/linha medidos,
  **~1.3GB/dia sem retenção**. Fix: purge de `raw_request/raw_response` > N dias
  (duplicam os bodies) ou job de retenção 14d. É o que dói primeiro.
- **O3** Sidecars órfãos Up: `artex-worker-10/11` (imagem já sem tag),
  `artex-egress-9/10/11` + networks `artex-task-9/10/11`; zumbis node:24
  `mystifying_tu`/`trusting_perlman` + `xenodochial_lamarr`. Fix: rm + network rm.
- **O4** 7 imagens dangling (artex 8.51GB cada, camadas compartilhadas) + tags
  known-good velhas + ~1.5GB de volumes anônimos; nomeados `artex-srccopy`
  3.69GB / `artex-gocache` 1.0GB / `artex-gatesrc` 535MB — avaliar antes
  (aceleram rebuild).
- **O5** `intercept_pending` 20.949 rows / 239MB sem arquivamento (1.196 novas
  /dia; 11% timeout) → purga/arquivo de decididas >30d. Transcripts 420MB sem
  rotação (exp9-planner.jsonl 55MB de task morto). `side_question_sessions`
  206MB — monitorar.
- **O6** Traffic index (proxy principal) parado desde 02/12 03:14Z enquanto
  tasks vivas rodam via sidecars — perguntar: captura ao vivo SHOULD flow? De
  onde vem o tráfego das evidências do task 12 se não daqui? (investigar).
- **O7** Budget task 12: 673.5M/800M restantes; pico ~6M/h → ~4-5 dias.
  Alerta sugerido em 80% consumido.
- **O8** 8 databases `artex_*` extras (13-21MB cada) vs DSN do app usando só
  `artex` (7.3GB = 98%) — revisar resquícios/consolidar.

## Drift de docs

- **D1** God-file register do ARCHITECTURE velho: server.go 2167→**2185**,
  findings_api 608→**629**, settings_api 467→**477**, tools_overview 723→**716**,
  tools.go 2284→**2322**, traffic.go ~2937→**~2908** (o register alimenta
  decisão viva de revisão).
- **D2** README descreve GHCR como pré-release (:71,:388-390,:455) mas `v0.7.1`
  existe e o compose.ghcr defaulta tag fixa.
- **D3** CHANGELOG :824/:909 apontam `docs/llm-retry-design.md` inexistente;
  ondas 7→10 ausentes do [Unreleased] (toolbelt só vive em SANDBOX.md).
- **D4** Harnesses citados por planos (`t7_test.ps1`, `t4o_test.ps1`,
  `smoke_onda4/10.ps1`, `quick_bv.ps1`) vivem em `%TEMP%` — política de
  script-lost pede promote pra `scripts/ops/`.
- **D5** Env knobs sem doc fora do CHANGELOG: `ARTEX_SWEEP_LOOP_N`,
  `ARTEX_GATE_CONSTANT_N`, `ARTEX_FINGERPRINT_PROBES`, `ARTEX_CAPABILITY_STRICT`,
  `ARTEX_LLM_STREAM`, `ARTEX_EGRESS_LOG_PATH`, `ARTEX_BROWSER_EXECUTABLE`.
- **D6** Onda 10 (toolbelt) sem entrada em CHANGELOG/README/ARCHITECTURE.

## Gaps / backlog (candidatos a onda 11+)

- **G1** Exports mortos (zero callers produção): família `db/nkey.go`
  (IPKey/PortKey/ServiceKey/ParameterKey/TechKey), `GetTaskArchiveByTask`,
  `GetTaskCategory`, `TaskSources`, `traffic/ca.GetRootCA/GetCert`,
  `evidence.InstallSnapshots` — remover ou dar teste.
- **G2** Cluster deprecated/quase-morto: `SetFactTraffic` no-op ×4 (caller só
  teste), `KindBegin` DEPRECATED sem referência, `sidequestion.BuildRequest/
  Answer` vivem em teste (produção usa `Respond`).
- **G3** Cobertura fina: cvss 0.42, validators 0.43, quota 0.80 (testLOC/srcLOC);
  cmds artex-archive-check/egress-proxy/runner sem teste (convenção aceita).
- **G4** Itens abertos da auditoria 20261205: #2 validators money/access_control;
  #6 serving-model trust correction (log served-model, permissions dirigidas);
  #7 money-write gate de aprovação + POE out-of-band; #8 F8 "N cheap attempts +
  merge" como 2ª rung pós-stall; #9 WCAG/a11y + evidence não-HTTP
  (psql/mysql/redis read-only); #10 endpoint único "pacote do cliente" + CVSS
  environmental.
- **G5** Limitações disclosed (não são bugs, são fronteiras): fork Norma carimba
  só a request inicial (hops herdam); `-race` indisponível no host (sem gcc);
  wordlists fora do worker (fetch on demand); ruído CRLF no `gofmt -l` Windows.
- **G6** Higiene: `artex-exec-wrap.exe` untracked sem `.gitignore`/`.dockerignore`
  entry; entradas `bench/*` órfãs nos ignores; CI node band `"22"` flutuante vs
  pin 22.23.4 das imagens.

## Plano de correção

- **F1 — agora**: B1 aplicado (scope aprovado; egress destrava no próximo exec).
- **F2 — lote mecânico (próximo turno)**: B2 gofmt sweep integral; D1 recounts;
  D2/D3/D6 docs; D4 promote dos harnesses pra `scripts/ops/`; D5 env knobs no
  OPS.md; G6 gitignore/dockerignore + node pin do CI; R3 `.dockerignore` testes.
- **F3 — código pequeno**: B3/B4/B5 propagação/log de erros; R1 guard genérico
  de pins; R5 backoff/dedupe (com cuidado pra não mascarar stalls reais).
- **F4 — decisões do operador**: prunes O1/O3/O4; retenção O2; play no task 12;
  `pool_exclude` do opus-main (R4); O6 investigar captura; G4 prioriza onda 11.

*Gerado pela dupla de auditores (código + operação) e causa-raiz da sessão;
números medidos, inferências marcadas como tal no corpo.*

---

## Execução (2026-12-06) — fechamento do plano F1–F4

- **F1** ✅ (pré-sessão): escopo do task 12 aprovado pelo operador → egress destravado.
- **F2** ✅: `13e39ea` gofmt sweep integral (B2 — 58 fixes reais + normalização EOL);
  `a6ca9f5` higiene (G6 exe no gitignore; R3 testes fora dos contexts docker; D4 harness
  promovido pra `scripts/ops/`; node do CI pinna `22.23.4`) + recount medido do registro
  god-file (D1: server 2185, findings_api 628, settings_api 476, tools_overview 715,
  traffic ~2908); `a97b2ce` register do tools.go (2322); `0a4d7d5` docs (D2 README GHCR
  reflete `v0.7.1`+`latest` verificados no registry; D3 dangling `llm-retry-design.md`
  removido; D6 entradas das ondas 5→10 em Unreleased + seção Changed; D5 OPS.md documenta
  os 7 env knobs com defaults medidos do código).
- **F3** ✅: `d1c389b` — B3 reopen propaga erro; B4 watermarks logam (`setSchedState` +
  `mustState`); B5 `slog.Warn` nos writes de grafo e round-trip falho mantém a hipótese
  ABERTA em vez de gravar payload vazio; R1 `TestSharedDockerfileArgsStayInSync` guarda
  TODO default declarado entre as imagens (pegou `TARGETOS` bare-vs-linux no primeiro run;
  regra refinada: só defaults nos dois lados); R2 egress-guard ganha marker `.ready` pós-
  setup + healthcheck no overlay + `service_healthy` (verificado healthy no container real).
  Ghidra: o `service_healthy` é coberto pelo healthcheck PRÓPRIO da imagem
  (`curl /v1/health`, digest pinado) — nada a mudar. `08430ce` R5 — intents de summary
  idêntico sobre intent vivo fazem fold (case/whitespace-insensitive); roda DEPOIS das
  validações para não alterar contratos de rejeição; estado terminal reabre o replanejamento.
- **O6** ✅ raiz + fix `18ae21d`: o sidecar de egress diaretava direto, então o traffic do
  worker BYPASSA o proxy MITM desde que os sidecars assumiram (`index.sqlite` parado em
  02/12 03:14Z — confere com `/api/traffic`). Agora o sidecar entra na rede do painel e
  tuneliza tudo via `ARTEX_CAPTURE_UPSTREAM=artex:8788` (fallback direto quando o pai cai;
  fingerprint força recriação). Teste cobre lane encadeada + fallback.
- **R4** decisão: manter a ladder (opus-main segue `pool_exclude=t`; fallback-credit cyber
  absorve; recarregar só se congelar de novo).
- **Backlog declarado (onda 11+)**: G1 exports mortos; G2 deprecated; G3 cobertura
  cvss 0.42 / validators 0.43 / quota 0.80; G4 itens #2/#6–#10 da auditoria antiga;
  G5 limitações disclosed (fork carimba só o request inicial; `-race` sem gcc no host;
  wordlists fora do worker; ruído CRLF no Windows).
- **Gate/deploy/smoke deste lote**: pendente no ledger ao final da sessão.
---

## Auditoria 2 (2026-12-06 tarde) — pós-onda-11, veredito FIX-FIRST → fechado

Dupla de auditores (código + operação) sobre o tree pós-F1–F4. Achados e desfecho:

- **C1** túnel O6 deadlockava no caminho feliz (drain do body do CONNECT + linha em branco sobrando como primeiro byte do protocolo tunelado) → parse manual do head + dreno só dos headers + `ece4cdd`. Teste agora tuneliza DE VERDADE (I4: pai dialava nome não-resolvível e passava pelo fallback).
- **I1** fold de duplicatas usava vocabulário de estado fora do schema → `db.IntentTerminalState` (done/blocked/exhausted/stopped/deleted reabrem; open/running/paused foldam) + teste cobre exhausted/paused.
- **I2** fd do EgressLogger prendia o TempDir no Windows → `defer logger.Close()` no teste.
- **I3** `ARTEX_MAIN_NET` virara dependência hard → `probeNetwork` degrada a chain com log em vez de 404 no provisioning.
- **I4/N2/M4/M5/M7** closed no mesmo commit (túnel real nos testes, half-close via interface, fold logado, comentário/custo documentados, 5 Links engolidos + NewEgressLogger viraram warn).
- **Operação**: I1 backup inaugural OK (`backups/artex-db-20261206T161118Z.sql.gz`, 3.7GB, gzip -t validado) + .env consertado (UA sem aspas quebrava o source do bash); I2 tasks 9/10/11 arquivadas via API (task_archives #1-#3; watcher ArtexWatchCaixa5 é do projeto C2 — não era nosso); I5 prune seletivo (~volumes órfãos, rede rv-restore, postgres:17); C2/C3 deploy em cadeia (worker image re-constrói estágios Ansible após dockerignore novo quebrar cache).
- **M1/M2/M3/N1/N3** docs/higiene no mesmo `ece4cdd` (CHANGELOG onda 11, recount tools.go 2379, knobs MAIN_NET/CAPTURE_UPSTREAM no OPS, compose bench órfão removido, seed normodl no host documentado).
- **Backlog declarado (onda 11+ restante)**: M6 testes do scheduler (watermarks/fired-sets); G1–G5 da auditoria 1; deadline idle na conn do pai (N2 parcial — half-close feito, idle deadline não); poller intercept_pending com índice parcial (I3-operacional).
