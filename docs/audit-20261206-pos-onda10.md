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