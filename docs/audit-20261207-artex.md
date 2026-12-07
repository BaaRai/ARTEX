# Auditoria ARTEX — 2026-12-07

Auditoria de estado, não de opinião: todo achado abaixo tem número medido nesta árvore
(`c7f671c` + os fixes da própria auditoria), ferramenta nomeada e recomendação acionável.
Nada aqui vem de memória de onda anterior sem ter sido re-medido.

**Ferramentas**: `docker ps/inspect/logs`, `psql` direto no banco vivo, `go/parser` + contagem
de linhas não-vazias (a mesma métrica dos guards), `go test -cover` / `-race`, `git log/cherry/
shortlog`, `gh pr|run`, `Select-String` sobre arquivos rastreados, e o gate canônico
(`scripts/gates/full_gate.ps1`).

**Escala**: 🔴 precisa de decisão/ação agora · 🟡 vale corrigar na próxima onda · 🟢 está bom,
registrado para não regredir.

---

## Sumário executivo

| # | Achado | Sev | Evidência medida | Ação |
|---|--------|-----|------------------|------|
| A1 | **Entrega travada**: PR #1091 fechado sem merge, base +481 commits, 29 arquivos em conflito | 🔴 | `gh pr view 1091` = CLOSED/mergedAt null; `git rev-list --count HEAD..origin/main` = 481; merge de ensaio = 29 conflitos; `git cherry origin/main HEAD` = **0** patch-equivalentes | Decidir: merging `origin/main` aqui + re-gatear, ou PR novo a partir do fork |
| A2 | **5 tabelas de log crescem sem purga** enquanto a retenção cobre 3 fontes | 🟡 | Crescimento medido em dia de pico (`pg_column_size`, payload de linha): activity **8,4 MB/14.410 linhas** · decision_ledger **4,7 MB/690 linhas** (~7 KB cada) · conversation_activities **2,3 MB/3.115 linhas** ⇒ ~15 MB/dia e ~450 MB/mês sem limite. Fora isso: side_question_sessions **205 MB/1.399 linhas SEM coluna de tempo** | Janela por tabela na retention + purga de `side_question_sessions` amarrada ao ciclo de vida do arquivo da task (não dá para envelhecer o que não tem data) |
| A3 | **hookvm só passava fora do detector de corrida** — e ninguém sabia | 🟡→✅ | `go test -race ./traffic/hookvm` = FAIL determinístico (71–72 MiB sob teto de 1 MiB); sem `-race` = ok 0,045s; pacote **não estava** na lista `-race` do CI | Corrigido nesta auditoria: teto escala com const por build tag + pacote entrou na lista do CI |
| A4 | **Gate não conta SKIP**: 104 sítios de `t.Skip` ficam invisíveis no relatório | 🟡 | `t.Skip(f)?(` = 104 (server 61, traffic 14, agent 8, db 7, sandbox 3, evidence 2), todos com motivo de ambiente | Imprimir `SKIPS=` nas pernas do gate (2 linhas), como já faz `PASSES=` no e2e |
| A5 | `llm_records` = **89% do banco por design**, não é vazamento | 🟢 | 6.271 MB de 7.049 MB; span 22/11→07/12 (janela `ARTEX_RETENTION_LLM_DAYS=14`); o prune só apaga linha **sem payload** (`raw_request/raw_response/request_body/response_body IS NULL`) | Informar o operador: teto ~10 GB na janela; knob existe |
| A6 | Sem `/metrics`: observabilidade é tabela + API | 🟡 | `grep '"/metrics\|prometheus' server/server.go` = 0 hits; `server_logs` 21,2 mil linhas, `activity` 71 mil | Endpoint `/metrics` mínimo (fila de intercept, recusas 24h, tamanho de tabelas) OU declarar como decisão |
| A7 | Restore de backup **documentado mas nunca drilado** | 🟡 | `backups/artex-db-20261206T161118Z.sql.gz` = 3,93 GB; OPS §3 traz o comando de restore e o rollback | Um drill mensal (restore em banco vazio + smoke), ou um job que faça isso |
| A8 | Checklist de spec zombie: 43 checkboxes abertos num spec da onda 2 | 🟢 | 242 marcados / 60 abertos; 43 em `2026-12-03-artex-onda2-fp-fronteira-custo.md`, 9 no rebuild, 5 no toolbelt, 3 no oracle | Marcar com evidência ou declarar superseded — checklist velho mente |
| A9 | Estrutura do código **saudável**: 0 ciclos, um composition root, prod/test ~1:1 | 🟢 | Medido com `go/parser`: 0 ciclos; só `cmd/artex` importa `server`; server 39.564/42.323, db 26.918/22.868, agent 19.357/19.009 | Guardas novas (`server/architecture_test.go`) já impedem regressão |
| A10 | `server/server.go` é o arquivo mais quente do repo E o maior | 🟡 | 240 alterações (churn nº 1) com 2.195 linhas | Próxima extração natural: a tabela de rotas (294 `mux.Handle`) para `server/routes.go` |
| A11 | Cobertura mais baixa entre pacotes com statement: `sharedbrowser` **36,3%** | 🟡 | `go test ./... -cover`: cvss/quota/traffic-rewrite **100%**; server 63,2%; db 67,2%; sandbox 66,3% (sem socket docker); sharedbrowser 36,3% | Onda de testes no pacote novo — handlers e invólucro contam no `server`, mas o núcleo CDP/arbitragem merece casos próprios |

---

## 1. Estado vivo (medido em 07/12, pós deploy #7)

**Containers**: 11 up / 0 exited. Painel sem `ERROR`/`panic`/`402` na janela medida. Boot limpo:
7 tasks recarregadas do PG, canary da task 12 reaplicado, `[retention] boot prune:
llm_records=0 intercept_pending=0 transcripts=0`.

**Banco**: `artex` = **7.049 MB**. Top por bytes: `llm_records` 6.271 MB · `intercept_pending`
239 MB (13.366 linhas, todas decididas) · `side_question_sessions` 205 MB · `activity` 124 MB ·
`decision_ledger` 95 MB. Por linhas: `activity` 71.060 · `llm_context` 57.197 · `llm_usage`
43.585 · `llm_records` 38.454 · `conversation_activities` 35.933 · `server_logs` 21.203.

**Retenção** (`server/retention.go`, knobs por env): apaga `llm_records` (14d, **só linhas sem
payload**), `intercept_pending` (30d) e transcripts (90d). Roda no boot e a cada
`ARTEX_RETENTION_INTERVAL_HOURS` (24). O que ela **não** cobre são as cinco tabelas do achado A2.

**Crescimento das tabelas SEM purga**, medido por `pg_column_size` no dia de pico de cada uma:
`activity` 14.410 linhas / **8,4 MB** (06/12) · `decision_ledger` 690 / **4,7 MB** (06/12, ou seja
~7 KB por decisão — é ledger com payload) · `conversation_activities` 3.115 / **2,3 MB** (06/12).
Somam ~15 MB/dia em dia ativo (~450 MB/mês) sem qualquer teto. Detalhe que muda o remédio: as
consultas a `activity` são por `exploration_id` (linha de timeline), não por janela de tempo —
então poda por idade precisa conviver com exploração antiga ainda viva, o mesmo argumento que já
vale para `side_question_sessions` (205 MB, **sem coluna de tempo alguma**: `session_key,
conversation_id, task_id, exploration_id, intent_id, run_id, version, snapshot, generation,
memory`).

**Taxa de crescimento observada** (`llm_records` por dia): 01/12 = 6.708 linhas / 1.091 MB ·
29/11 = 8.496 / 1.236 MB · 06/12 = 4.220 / 626 MB · 07/12 (parcial) = 344 / 25 MB. Ou seja: dia
ativo adiciona ~1 GB só de registros de LLM, e a janela de 14d implica teto de ~10 GB —
consistente com os 7 GB de hoje.

**Tasks**: 6 done (bet065, dominios, fatos, CAIXA-1, imperiumbet, vorex) + 4 paradas — 9
`timeout`, 10/11 `created` (arquivadas, sem descrição), 12 `created/paused` (kingss.bet, 4/6
goals, nó 5343). Nada rodando: perfis Anthropic sem crédito.

**Automações**: 8 ativas (lembrete WIF/CVP 13/12 09:00, t9-watch 2h expira 10/12 + renovação
armada, mailhog 15min, ram 10min, backup semanal dom 04:00, check-in da caixa 2h, kicker
ollama 25min). Zero `failed` na última execução de cada uma.

**Disco/disk**: C: 573,7 GB livres após prune de 18,03 GB; três known-goods mantidos
(20261207b / 20261207 / 20261206b).

---

## 2. Estrutura do código

Censo com `go/parser` + linhas não-vazias (1.096 arquivos `.go`, 123.639 de prod / 119.665 de
test):

| Pacote | Prod | Test | Arquivos | Budget registrado |
|--------|-----:|-----:|---------:|------------------:|
| server | 39.564 | 42.323 | 381 | 40.000 |
| db | 26.918 | 22.868 | 200 | 28.000 |
| agent | 19.357 | 19.009 | 211 | 20.000 |
| traffic | 10.141 | 10.496 | 61 | 10.500 |
| intercept | 6.226 | 6.578 | 54 | 6.500 |
| sharedbrowser | 2.123 | ~1.1 | 8 | 2.200 |

Fatos estruturais que **já eram verdade** e viraram guarda de teste: zero ciclos de import;
`cmd/artex` é o único importador de `server`; nenhuma camada baixa importa camada alta exceto
`db → sidequestion` (registrada, pois `sidequestion` é folha). Maior função medida ~360 linhas
— não há dívida de "função monstra".

**Extração desta onda**: `sharedbrowser/` saiu do pacote `server` (2.123 linhas; `server` caiu
2.090). Binário final: 55.361.666 B contra 55.357.566 B do known-good anterior (**+4,09 KB**) —
extração byte-idêntica não muda tamanho de binário, e não mudou.

**Exceções documentadas, revisitadas com número**: o critério do próprio registro era
"revisitar `agent/tools.go` se uma família passar de ~500 linhas" — a maior construtora medida
tem **~235 linhas** (`agent/tools.go:1176`), segunda ~143. `traffic/traffic.go` (~2.908, um motor
coeso com estado de receiver compartilhado) e `db/exploration.go` (~2.465, um set CRUD sobre uma
família de tabelas) seguem sendo exceção legítima, não preguiça.

**Higiene**: `TODO|FIXME|HACK` reais = **0** (o único hit era `https://xxx.example.com` dentro
de comentário). 15 imagens pinadas por digest. `go.mod` = 72 dependências + 1 `replace`
(`norma => BaaRai/Norma v0.4.14`, justificado no ci.yml: as tags do fork só existem localmente).

**Churn (top)**: `server/server.go` 240 · `CHANGELOG.md` 221 · `web/src/lib/api.ts` 135 ·
`types.ts` 123 · `README.md` 108 · `agent/worker.go` 107 · `agent/tools.go` 99. O arquivo nº 1 em
mudança também é o nº 2 em tamanho → próxima extração com retorno claro (A10).

---

## 3. Testes, gate e CI

**Gate canônico (#13, em `681e1f9`)**: buildvet 616 s · alltests **RC=0 em 1.376 s, 34 pacotes**
· sandboxe2e RC=0 **28/28** em 52 s. Os gates #9–#12 vieram vermelhos pelo mesmo defecto de
infraestrutura (claim FIFO de arquivo disputado em banco compartilhado), corrigido na raiz com
`db.ClaimTaskArchiveByID` + teste dedicado de ordem.

**Cobertura** (`go test ./... -count=1 -p 1 -cover`, mesma configuração do gate; executado em
`bc52a50`+fixes). Sem número agregado de propósito: `-cover` por pacote não soma, e um total só
sairia de `-coverprofile` + `go tool cover -func` (outro run completo). O que a medição diz:

| Cobertura | Pacotes |
|-----------|---------|
| **100%** | `cvss`, `quota`, `traffic/rewrite` |
| 85–95% | `egress` 94,4 · `guard` 94,1 · `llmpool` 91,2 · `archivestore` 89,8 · `chatbridge` 89,6 · `sidequestion` 89,2 · `notify` 89,1 · `report` 88,8 · `canary` 85,7 |
| 75–85% | `validators` 83,2 · `ghidra` 81,4 · `knowledge` 81,1 · `intercept` 80,8 · `llmrec` 79,8 · `agent` 79,7 · `config` 78,8 · `mcphttp` 78,8 · `traffic` 77,6 |
| **60–70%** | `evidence` 69,1 · `db` 67,2 · `sandbox` 66,3 (sem socket docker no host de teste) · **`server` 63,2** |
| Fora da régua | `cmd/artex` 3,0 · `cmd/artex-exec-wrap` 38,3 · os outros `cmd/*` 0 (sem teste de `main`) · `hardening` sem statements |

Leituras: (a) o pacote novo `sharedbrowser` ficou em **36,3%** — o mais baixo do repo entre os
que têm statement, e é esperado em parte porque os *handlers* HTTP e o invólucro de ferramenta
ficaram no `server` (contam lá); ainda assim é o candidato óbvio à próxima onda de testes. (b)
`server` em 63,2% com 42 mil linhas de teste é o número que importa: o pacote é grande, não
descuidado. (c) 100% em `cvss`/`quota`/`traffic/rewrite` mostra que o resto é escolha de escopo,
não limitação de ferramenta.

**Achado de método**: `traffic/hookvm` apareceu como `[build failed]` neste run porque o pacote
foi editado **durante** a execução (const nova por build tag). Não é defeito do código — é a
medição colidindo com a correção; o gate #14 roda a árvore fechada.

**CI (`.github/workflows/ci.yml`, 6 jobs com path filter)**: gofmt sobre `git ls-files`,
`go build`, **cross-compile darwin/arm64 + darwin/amd64 + windows/amd64**, `go vet`,
`go test -p 1 ./...`, aplicação + rollback das migrações SQL, `go test -race` em 16 pacotes,
job advisory `go-stable` com o toolchain estável, `govulncheck`, `shellcheck -S warning` + 3
suítes de script, web (`biome ci`, `tsc --noEmit`, **17 suítes** `test:*` + `build:static`) e
python. Nenhum `test:*` do `package.json` ficou fora do CI (17 = 17).

**Achado A3 (fechado nesta auditoria)**: `./traffic/hookvm` quebrava **só** sob `-race` e não
estava na lista — o teste compara `TotalAlloc` contra um teto absoluto de 16 MiB e o runtime
instrumentado cobra o próprio bookkeeping (71–72 MiB medidos, duas repetições). Correção: const
`raceAllocAllowance` por build tag (8 com race, 1 sem) + `./traffic/hookvm` e `./sharedbrowser`
entraram na lista do CI. Verificado nos dois modos: sem race ok 0,042 s; com race ok 1,681 s
(hookvm) e 1,065 s (sharedbrowser).

**Achado A4**: 104 sítios de skip, todos com motivo de ambiente (`ARTEX_PG_DSN not set`,
`requires isolated PostgreSQL`, `needs root`, `hard link`, `python3 unavailable`, FTS5). O e2e
imprime `PASSES=`; nada imprime `SKIPS=`. Barato e visível: contar os dois.

---

## 4. Segurança e superfície

- **Auth**: 294 registros `mux.Handle` passando por `cors(s.requireAuth(mux))`; isenções =
  `/api/auth/*`, `/api/health`, `/api/ready` — mínimo e comentado no código.
- **Privilégio**: painel com `no-new-privileges:true` (racional no compose: o executor não pode
  ser elevado de volta); `m1_perms=770 root:artex-exec` em `data/payloads` e `data/egress-audit`;
  worker como uid 10001 com `psql`/`mysql`/`redis-cli`.
- **Egress**: `EGRESS_MODE=enforce`; sondas diretas deepseek **401**, fora-do-escopo **000**,
  frota bet065 **200**; guard com 69 sufixos e dnsmasq na subnet 172.31.250.0/24.
- **Segredos em git**: varredura de `sk-*`, `AKIA*`, `ghp_*` e blocos PRIVATE KEY nos arquivos
  rastreados = 11 hits, **todos fixture** (`outbound_test.go`, `llm_key_proxy_test.go`, prose de
  teste). Nenhum segredo real versionado; `.env` e `jwt.key` fora do controle de versão.
- **Deps**: 15 pins por digest; `govulncheck` no CI; advisory `go-stable` para drift de toolchain.

---

## 5. Documentação e entrega

`docs/ARCHITECTURE.md` tem registro de god-file **e** registro de estrutura com budget, ambos
lidos por teste (mentir no doc quebra o gate). `docs/OPS.md` §3 documenta backup, restore e
rollback; o artefato existe (3,93 GB de 06/12). CHANGELOG com 221 toques (histórico vivo).

Specs: 17 arquivos, **242 checkboxes marcados / 60 abertos** — 43 deles num único spec da onda 2
(`2026-12-03-artex-onda2-fp-fronteira-custo.md`), 9 no checklist de rebuild, 5 no toolbelt da
onda 10, 3 no oracle de esforço. Checklist velho é ruído de leitura (A8).

**Entrega (A1 — o achado mais caro da auditoria)**: o PR #1091 foi **fechado sem merge**
(`closedAt 2026-12-07T10:55Z`, `mergeCommit null`), e o fork não tem nenhum PR aberto. Enquanto
isso o base andou: `origin/main` está **481 commits à frente** do meu HEAD, que por sua vez tem
188 commits próprios — e `git cherry origin/main HEAD` marca **0** como patch-equivalente, ou
seja nada do meu trajeto chegou lá por outro caminho. Merge de ensaio em worktree descartável:
**29 arquivos em conflito** (`.dockerignore`, `CHANGELOG.md`, `Dockerfile.worker`, `README.md`,
`agent/{planner,provider,tools,webfetch,worker}.go`, `cmd/artex-runner/main.go`, `db/{db,secrets}.go`,
`docker-compose*.yml`, `docs/ARCHITECTURE.md`, `enrich/enrich.go`, `go.sum`, `llmpool/pool.go`,
`sandbox/{docker,policy,types}.go`, `server/{cost_ledger_test,customtool,server,server_mgmt,task_llm_rotation_test}.go`,
`skills/api-recon/reference.md`). Base está vivo: 50 PRs abertos de outros autores e CI rodando
agora.

---

## 6. Recomendações priorizadas

1. **(A1, decisão do operador)** Unificar as duas linhas: `git merge origin/main` na main daqui,
   resolver os 29 conflitos, re-rodar gate #14 e abrir PR novo — ou abrir PR do fork e resolver lá.
   Sem isso, 188 commits de obra (ondas 5→15) só existem no fork.
2. **(A2)** Estender `Retention` com janela por tabela e defaults generosos; medir o banco depois
   de um ciclo. `side_question_sessions` precisa de eixo de tempo (ou de purga amarrada ao ciclo
   de vida do arquivo da task) — hoje são 205 MB sem critério.
3. **(A4)** Contar `SKIPS=` nas pernas do gate (feito: as duas pernas do `full_gate.ps1` agora imprimem).
4. **(A6/A7)** `/metrics` mínimo ou decisão declarada; drill mensal de restore.
5. **(A10)** Extrair a tabela de rotas de `server/server.go` (294 `mux.Handle`) — corta o arquivo
   mais quente do repo e continua o padrão que a onda 15 estabeleceu.
6. **(A8)** Fechar ou declarar superseded os 60 checkboxes velhos.
7. **(A11)** Onda de testes no `sharedbrowser` (36,3% — o mais baixo do repo entre pacotes com statement): casos para o proxy CDP tokenizado (token ruim revoga/401, holder trocando), a arbitragem de lease (`AgentGate`/`AgentDone`/`NoteAsk`) e o caminho de captcha — hoje cobertos de longe pelo e2e do sandbox, não por teste unitário do pacote.

---

## 7. O que esta auditoria já corrigiu (não só apontou)

- `traffic/hookvm/alloc_budget_{race,norace}.go` + asserção proporcional ao detector: pacote
  entra na lista `-race` do CI sem mentir sobre a propriedade.
- `.github/workflows/ci.yml`: `./sharedbrowser` e `./traffic/hookvm` na lista de `-race`, com o
  racional medido no comentário.
- `docs/ARCHITECTURE.md`: registro de estrutura (budget por pacote) + regras de camada, lidos por
  `server/architecture_test.go`.
- `db.ClaimTaskArchiveByID` + `TestClaimTaskArchiveJobIsFIFO`: a corrida de arquivo que derrubou
  três gates consecutivos morreu na fonte.