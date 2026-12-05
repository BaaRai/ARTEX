# Onda 7 — Capacidade de dinheiro (design)

Data: 2026-12-05 · Branch: main · Base: `4d8c6fe` (auditoria completa)
Origem: backlog da auditoria `docs/audit-20261205-completa-estrutura-vs-pesquisas.md`, itens 1, 2, 6 e 7 (opção B aprovada pelo operador na conversa).

## Intent e porquê

A estrutura do ARTEx está no estado da arte (auditoria: 10/12 recomendações, matriz P0–P2 8/8), mas o **eixo dinheiro** tem três furos que importam exatamente onde está a grana dos alvos (bancos, cassinos, corretoras, carteiras):

1. O worker nasce **sem as skills de business logic** — só 3 de 20 skills visíveis por padrão (`db/db.go:412`); `payment-logic`, `role-baseline`, `waf-bypass`, `api-security`, `web-auth` ficam invisíveis até toggle manual.
2. Os validators determinísticos cobrem **só injeção** (sqli/xss/ssti/traversal/ssrf — `validators/classes.go:17-26`); double-spend, BOLA e arredondamento caem no risk-gate LLM — justamente os bugs que valem dinheiro.
3. A telemetria não sabe **qual modelo SERVIDE** respondeu (dados IPI: ataques succeed no fallback model, não no solicitado; grep `response.model` vazio em `agent/`).
4. **Money-write não pede aprovação** — `MoneyWritePattern` (`intercept/money_write_pattern.go`) alimenta só o pacing do egress; nenhuma regra de intercept asks antes de mutar estado financeiro.

## Goals

- **T1 — Set curado visível por padrão**: semear `payment-logic`, `role-baseline`, `waf-bypass`, `api-security`, `web-auth` visíveis para `pentest`+`worker` (mesma mecânica `builtinSkillVisibility`/`seedBuiltinSkillVisibility`, ON CONFLICT DO NOTHING — toggle-off nunca ressuscita). Custo Aceito: ~30 KB (~8k tokens) de prompt quando as 5 ligam juntas; documentar no ARCHITECTURE.md.
- **T2 — Validators `money` + `access_control`**: estender `classPatterns`/`ForClass` com as duas classes; probes determinísticos seguindo o contrato existente (`func(context.Context, Client, Snapshot) ProbeResult` em `validators/types.go`, replay via `validators/replay.go`). `access_control` absorve IDOR/BOLA (labels) — atualizar o teste que pinava `ForClass("idor") == nil`. Integração automática pelo confirmed-gate (`server/finding_validation_run.go:103`).
- **T3 — Serving-model trust log**: gravar o modelo servido (campo de resposta do provider) distinto do solicitado em `llmrec`/`agent/provider.go`; expor no cost-ledger/telemetria existente (mínimo: coluna/campo + log estruturado). Corrigir a confiança do floor: refusals/sucesso atribuídos ao modelo certo.
- **T4 — Money-write ask gate**: regra de intercept `[money] write` (nome follow-the-convention) com action=ask, prioridade < 80 (abaixo dos denies destrutivos 80/90/100, acima das rules genéricas), derivada da MESMA regex de `MoneyWritePattern` — fonte única de verdade do "o que é money".

## Non-goals (onda 8+)

- Mecanismo TargetProfile/bundles por task (a visibilidade continua por-agente global; bundles por classe são camada futura).
- Identidade pinada atravessando bins externos (nuclei/katana/ffuf/sqlmap/browser) + JA3/Camoufox (item 3 da auditoria).
- Toolbelt do worker (node/playwright/hydra/john/hashcat) — item 4.
- WS/SSE frame replay/tamper — item 5.
- Pacote-do-cliente (endpoint único PDF/HTML/SARIF + CVSS environmental) — item 10.
- F8 (N-cheap+merge), F11 defensor, bench com tenant plantado, write-up stall-escalation — itens 8/9/11.

## Anti-goals

- Não mudar o esqueleto do motor (planner single-writer, blackboard, economy ladder) — nada aqui toca `server/engine.go` além de leitura.
- Não fazer probe de validator usar LLM (determinístico ou nada; fora do top-N cai no risk-gate como hoje).
- Não tornar as skills novas invisíveis-opt-in de novo (é o ponto da T1); o toggle manual continua valendo.
- Não reescrever `MoneyWritePattern` nem o egress pacing — só consumir.

## Constraints

- TDD por task (RED observado → impl mínima → GREEN → commit próprio); full gate canônico verde antes do deploy; `-SkipMerge` + verify-deploy + smoke (precedente ondas 3/4).
- Seed policy: insert-if-absent, nunca DELETE-ressurrect (`db/db.go:418-426`).
- Probes seguem o contrato `Client`/`Snapshot`/`ProbeResult` existentes; fail-open do oracle intacto.
- Regra T4 via SQL/mechanism de `intercept_rules` existente (convenção `[hardening]`/priority DESC documentada em `hardening/intercept-rules.sql:1-15`) — decisão do builder sobre seed permanente (Go seed) vs script apply.
- Windows host: gates rodam nos mounts/docker como sempre; gofmt nos arquivos tocados (ruling 8 da onda 4).

## Approaches (contexto da escolha)

- **A) Cirúrgica** (só T1+T2): rápida, mas deixa serving-model mudo e money-write sem gate — o dinheiro fica meio coberto.
- **B) Equilibrada (ESCOLHIDA)**: T1+T2+T3+T4 — fecha o eixo dinheiro inteiro em 4 tasks; os itens pesados (identidade nos bins, toolbelt, WS) ganham wave própria.
- **C) Ambiciosa** (B + pacote-do-cliente): mais valor de entregável, mas mistura monetização com capacidade e infla a wave.

## Decisões do builder (marcadas como minhas na conversa)

- Visibilidade por-agente global preservada (mecanismo alvo-alvo por task fica pra onda 8) — custo de tokens das 5 skills aceito e documentado.
- `access_control` engole IDOR/BOLA/horizontal-vertical privilege no MatchClass (um canonical, não três).
- T4 nasce como seed permanente (Go/db seed) se o builder confirmar que a convenção `[built-in]` existe; senão, linha nova em `hardening/intercept-rules.sql` com nome `[money]`.
- Served-model em `llmrec`: coluna nova + backfill null-safe (registros antigos ficam null = "desconhecido"), sem migração bloqueante.

## Respostas do builder-check (decisões do dono, 2026-12-05)

1. **T2/confirmed-gate**: `RunDeterministicPrecheck` relaxa a restrição "non-GET/HEAD → inconclusive" **somente para a classe `money`** (mutation probe com par mutação→leitura é o cerro da classe; double-spend/arredondamento precisam de replay que muta). As 5 classes de onda-2.4 mantêm a semântica pinada. Documentar no AC da T2.
2. **T3/served-model source**: opção **(b)** — carimbar o served-model no contexto a partir do transport, seguindo o precedente `WithRefusalTerminalFlag` (`llmrec.go:191-194`; a ladder já conhece o served model). Sem patch no Norma/bump de replace nesta wave; `Capture.Attempts()` enriquece quando disponível mas não é fonte obrigatória.
3. **T2/access_control binding único**: aceito como pinado — `pickProofBinding` passa um Snapshot; o probe sintetiza o segundo objeto (troca de dígito/ID na URL/body da evidência). Heurística erra → `inconclusive` → LLM risk-gate (fail-open preservado). Widening pra bindings pareados fica candidate de onda 8.
4. **T3 consumption**: **data-only nesta wave** — coluna/served-model em `llmrec`+`llm_usage` (null-safe, backfill null="desconhecido") + log estruturado; group-by no cost-ledger/UI e análise de floor por served-model caem na onda 8.

## O que fica pro builder/plano

- Forma exata dos probes: `money` (par mutação→leitura de estado nas evidências bound: muda amount/balance e relê?) e `access_control` (replay cross-account/par de requests com objetos trocados?) — decidir espelhando `validators/ssrf.go` e `replay.go`; as fixtures de `fixtures_test.go` mostram o formato de evidência.
- Onde o campo served-model entra na cadeia provider→llmrec (ladder promotion já lê model? verificar `llmpool`).
- Nomes/rankings exatos das rules T4 contra a tabela de prioridades existente.