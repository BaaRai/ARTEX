# Encerramento dos gaps SOTA — Onda 6 (estrutura) + Ondas 5/3/4 (design)

Data: 2026-12-04 · Status: AGUARDANDO APROVAÇÃO · Owner: Drael
Companion: validação SOTA (`docs/validation-vs-sota-20261202.md`), `docs/ops-notes-20261202.md`.

Escopo definido pelo operador em 2026-12-04 (três turnos: A → C → **pacote completo**):
estrutura/engenharia **e** todos os gaps de produto abertos — nada fica pendente deste lado.
Ordem executada: **Onda 6 (estrutura) → Onda 5 (fim, T2–T8) → Onda 3 (3.1+3.2) → Onda 4 (4.1)**.
Racional da ordem: os splits do H5 mexem nos mesmos arquivos que a onda 5 toca (ex.:
switch de export em `server.go`); estrutura primeiro = produto depois em arquivos limpos.
Task 9 segue rodando em todas as ondas (operação, não dev). Pendências que exigem o
operador ficam explicitadas em "Pendências de operador" no fim.

## Intent / por quê

O operador pediu: "foque na melhoria do ARTEx e na estrutura, veja se falta melhorar algo".
Auditoria completa foi executada (subagente sobre specs/plans/repo + conferência manual em
disco/DB/logs). Resultado corrigido da auditoria:

| Item | Estado real (corrigido) |
|---|---|
| P0 stall-triggered model escalation (OR 8.79) | **JÁ IMPLEMENTADA E ARMADA** (`server/stall_escalation.go`, ops-notes P0-B, setting `llm_stall_escalate_profile_id=5`, chain task 9 [6,5] contém 5, streak atual 0). A auditoria inicial a marcou "sem dono" por erro de leitura — corrigido aqui. |
| P1 rotação `llm_rotate` | Já feita (P1-D, task 9). |
| P1 anti-lockout | Parcial (noise profile runtime, P1-E); parte restante = onda 3.2. |
| P2 qwen3b emergency-only / role-baseline | Já feitos (P2-A/P2-B). |
| Onda 3.1 (effort-aware fan-out + oracle goal-met), 3.2 (refusais terminais), Onda 4 (identidade egresso) | **Abertas** (próximas, fora desta onda). |
| Onda 5 (CVSS/SARIF/PDF/F9/crypto-ws/bench) | Em execução (T1 no forno). |

Dívidas estruturais reais encontradas (motivam esta onda):

1. **Host rebootou 2× por pressão de RAM em 24h** (host 16 GB; WSL2 segurando 6.8 GB → padrão
   de vazamento, não de teto). Risco direto de perder trabalho longo.
2. **Judge de intercept sem resiliência a crédito**: perfil `judge-fast` (haiku, conta
   Anthropic) esgotou créditos hoje → cada intercept call esperou timeout inteiro e virou
   auto-allow mudo. Fail-safe, mas sem julgamento LLM e lento.
3. **Runner vivo driftado** (binário anterior ao fix `0f51729`); o fix só vale no próximo
   deploy — não há verificação automática de paridade pós-deploy.
4. **Disciplina de disco**: build cache 22.75 GB (0 ativos), 4 tags known-good × 8.5 GB,
   `build_log*.txt`/`.worktrees/` vazando clutter na raiz (não-trackeados).
5. **Docs**: `ARCHITECTURE.md` omite 9 pacotes com código (canary, validators, cvss, quota,
   enrich, chatbridge, egress-guard, archivestore, hardening) e descreve `report` só md/csv/json.
6. **Tracking bifurcado**: ledgers fecham com hashes mas caixas `[ ]` dos plans ficam penduradas.

## Goals

- **V1** Validar stall-escalation no vivo (probes SQL + evidência em logs) e dar a ela uma
  linha de log observável quando o pin é aplicado (hoje é silencioso). Commit próprio.
- **H2** Watchdog de RAM silencioso (automation, a cada 10 min): FreePhysicalMemory < 1.0 GB →
  registrar evento em log; < 0.5 GB por 2 checagens consecutivas → matar SÓ contêineres
  `golang` de pernas de teste (descartáveis). Nunca tocar serviços do compose. Documentar em
  OPS.md. Sem mudança de `.wslconfig` até haver dado do vazamento (investigação segue no
  check-in de reboot: capturar dmesg/OOM).
- **H3** Judge resiliente: (a) ação imediata via API — trocar perfil do judge para um provedor
  com crédito (deepseek-flash id=6), `fail_action` continua `allow`; (b) código: erro de classe
  crédito/auth (HTTP 401/403 ou mensagem com credit/quota/auth) na chamada do judge → falha
  rápida direto para o `fail_action`, sem esperar timeout inteiro. TDD.
- **H1** Fechar paridade do runner no deploy final desta onda: passo de verificação de paridade
  adicionado a `scripts/verify-deploy.ps1` (hash do binário rodando vs build do HEAD).
- **H4** Varredura docs/higiene: atualizar package map da ARCHITECTURE.md (+formatos de report
  após onda 5); remover `build_log*.txt` e `.worktrees/` vazio da raiz; seção nova em OPS.md —
  retenção de imagens (manter 3 known-good mais recentes; builder prune quando >15 GB) — e
  executar agora: builder prune (~7.4 GB) + remover tag mais antiga
  `artex:local-known-good-20261128` (8.5 GB) [marcado: destrutivo leve — rollback points mais
  velhos ficam sem proteção].
- **H5** **Split sistemático dos god-files** (o item que sobrou da opção A — agora entra por
  inteiro). Alvos, em ordem de risco: (1) `server/server.go` 4954 linhas → mover clusters por
  domínio p/ arquivos próprios (ex.: handlers de findings → `server/findings.go`; config/
  settings → `server/settings.go`; o que o plan confirmar na leitura real); (2) revisar os 4
  seguintes (`server_mgmt.go` 3109, `agent/tools.go` 2985, `traffic/traffic.go` 2889,
  `db/exploration.go` 2465) e splitter só se houver cluster coeso identificável. Regras:
  movimento byte-exato (sem editar lógica no mesmo commit), teto-mira ~1500 linhas por arquivo,
  um commit por cluster movido, gate verde (build+vet+testes do pacote) após cada commit. Se um
  arquivo não houver como dividir sem rasurar lógica, ele fica documentado como exceção —
  não é dívida aberta.
- **H6/H7** Convenções e caudas pequenas: (a) tracking — caixas+ledger atualizados juntos ao
  fechar cada task; (b) mains finos de `cmd/*` sem teste: documentar a decisão de não testá-los
  (wrappers triviais) no próprio plan para virar convenção, não pendência; (c) mailhog
  host-side citado em docs mas fora de qualquer compose → seção "Serviços host-side" no OPS.md
  (mailhog:8025 + watchdog) para o repo se autoexplicar.

## Non-goals / anti-goals

- Fora do pacote: melhorias de produto além da spec de 02/12 já aprovada (ex.: F8 "N cheap
  parallel attempts + merge", Camoufox/Patchright, JA3/TLS stdlib) — virariam nova onda se o
  operador quiser.
- Sem `.wslconfig` até ter dado de vazamento (investigação documentada, mudança adiada).
- Sem mudar service do compose fora dos deploys planejados; sem migration além das reservadas
  (0030/0031 onda 5; judge é config; próximo livre = 0032).

## Constraints

- TDD por task (RED observado → impl mínima → GREEN → commit próprio).
- Gate full (`full_gate.ps1`, perna ext4) GREEN antes de cada commit de onda e do seu deploy.
- **1 deploy por onda** (`deploy.ps1 -SkipMerge`), preferindo janela de baixa atividade da
  task 9 (ver seção de ondas de produto). O deploy da onda 6 carrega o CVSS T1 da onda 5 junto.
- Deploy: `-SkipMerge` → `verify-deploy.ps1` (agora com paridade de runner) → tag
  `artex:local-known-good-<AAAAmmdd>`.

## Ondas de produto (execução em sequência após a Onda 6)

| Onda | Conteúdo (já especificado, não há design novo) | Fonte do escopo | Gate |
|---|---|---|---|
| **5** (fim) | T2 SARIF 2.1.0 + cwe_map · T3 HTML+PDF (gofpdf v1.19.1, única dep nova) · T4 F9 assessment schema (mig 0031) · T5 F9 injeção planner/TAREFA.md · T6 skill crypto-ws · T7 bench v3 (seed/variantes/stage scores) · T8 gates+wave commit+deploy | `plans/2026-12-03-artex-onda5-monetizacao-vdp.md` (touchpoints já verificados; T1 CVSS ~90% feito, commit na abertura do pacote) | full gate + deploy + smoke (SARIF/F9/PDF) |
| **3** | 3.1 effort-aware fan-out + oracle "goal-met" de razão (CAIRN: −76.5% tempo c/ oracle em tasks ≥1M tok) · 3.2 gateway enxuto: categorização de refusais terminais no corpus + sinalização bio/frontier/reasoning-extraction (reusa breaker/ladder do llmpool; sem reconstrução) | spec 02/12 §4 onda 3 | full gate + deploy + harness do oracle em metas sintéticas |
| **4** | 4.1 identidade coerente por sessão (1 UA/headers/ordem por sessão-alvo na lane stdlib; hoje só `ARTEX_TARGET_USER_AGENT` sem UA + pacing de noise) | spec 02/12 §4 onda 4 | full gate + deploy + teste consistência headers entre requests consecutivos |

Plano detalhado task-a-task de cada uma é escrito com o skill writing-plans no momento da
execução (escopo já está ancorado na spec — não há nova decisão de produto aqui, só plano).

**Estratégia de deploys**: 1 deploy por onda (protocolo existente: `-SkipMerge` →
verify-deploy → tag known-good). Momento do deploy: preferir janela com a task 9 em baixa
atividade (via painel); se não houver, aceitar — a engine recupera tasks no boot e o custo dos
re-dispatches vai pro cost ledger. Ao fim do pacote: reativar as automações pausadas
(caixa-5 check-in, t9-watch) e conferir deadline WIF/CVP.

## Pendências de operador (não entram no backlog meu)

- **WIF/CVP Defense Access** (hard deadline 12/15; ações de conta até 12/13): login console
  Anthropic + gov-ID/selfie. Também resolve o crédito do judge/H3 quando voltar à conta
  original.
- **basspago QR** (externo): quando cair → testar conversão webhook 2261 → SAQUE-TESTE R$50 PIX.

## Approaches considerados

- **A+C integrados (ESCOLHIDO, evolução das decisões do operador: A → C → pacote completo)** —
  estrutura/resiliência primeiro, depois 5 → 3 → 4 sem pausas. Para o sangramento de infra agora
  e encerra todos os gaps da spec.
- B — Sequência pura (onda 5 fim → 3 → 4, estrutura por último): descartado — reboots/OOM e
  judge cego podem perder trabalho antes de chegar lá.
- C isolado — só estrutura, produto pausado: descartado pelo operador no turno final ("resolva
  os gaps SOTA também").

## Decisões tomadas pelo builder (auditáveis)

- **Ordem da onda (minha)**: (1) quick-wins ops sem deploy — V1 stall check, H4 disk prune +
  clutter; (2) H3 código (judge fail-fast) + H3a troca de perfil via API; (3) H1 paridade no
  verify-deploy; (4) H4 docs; (5) H5 splits (risco maior vai para o fim); (6) convenções H6/H7;
  (7) gate full → wave commit → deploy único → verify. Racional: se a onda estourar, o que
  fecha primeiro é o que mais sangrava (infra), e o refactoring caro fica protegido por tudo
  que o antecede já estar verde e commitado.
- Nome/número: **Onda 6** (ondas 1–5 já consumidas; 6 = estrutura).
- Deploys: o da onda 6 carrega CVSS T1 + H3; cada onda seguinte, o seu.
- Watchdog: thresholds 1.0 GB / 0.5 GB×2 consecutivas; alvo de kill restrito a contêineres
  `golang`; automação silenciosa (sem prompt-injection ao usuário, só log + kill).
- Judge: erro-classe = 401/403 ou substring credit|quota|auth|insufficient (case-insens);
  comportamento ao detectar = aplicar `fail_action` imediatamente. Perfil temporário:
  deepseek-flash (id=6), revisitar quando o WIF/CVP resolver a conta Anthropic (12/13).
- Retenção de imagens: 3 tags known-good; builder prune > 15 GB.
- Stall-escalation: manter threshold 12 / target profile 5; decidir ajuste só com dados do
  fim da task 9.

## Builder check (2026-12-04) — respostas às 4 perguntas

1. **Fechamento do V1 sem disparo observado**: fecha com "armada por probes + linha de log
   embarcada + teste unitário"; o primeiro disparo real é registrado no ledger pós-deploy
   quando acontecer (sem bloquear o fim da onda em evento estocástico numa task de money-path).
   Sem baixar o threshold de 12 pra forçar disparo.
2. **T1 antes do deploy**: o CVSS T1 vira commit próprio ANTES do gate/deploy final da onda 6
   (independente dela; onda 6 não bloqueia no T1, apenas exige árvore limpa no deploy).
   **Paridade H1**: comparar hash do binário rodando contra um `go build` fresco do runner a
   partir do HEAD no momento do verify-deploy (árvore imutável entre deploy e verify).
   DRIFT imprime linha de status + remediação (sem hard-fail, estilo step-7 do verify-deploy).
3. **Gate script vai pro repo** (folga pro H4): `full_gate.ps1` entra em
   `scripts/gates/full_gate.ps1` (toda verificação da onda depende dele e ele já foi apagado
   uma vez por reboot); junto, os scripts de ops repetidos (checkin9, t9watch, mailhog_watch,
   resume_task9) vão pra `scripts/ops/` — fim da política de "recriar se faltar".
4. **Watchdog mata por imagem**: filtro `docker ps --filter ancestor=golang:1.26.11-bookworm`
   (ou `image` começando `golang:`); matar um dev container manual de golang numa crise de RAM
   é aceitável e intencional. Zero mudança nos scripts de gate.

Chamadas do builder aceitas como estão: watchdog como automation silenciosa com state file
(script no repo); H3a via API primeiro (sem restart); disk cleanup antes do build do deploy
final; ARCHITECTURE.md por último, lendo formatos de report do código.

Itens que ficaram "pelo builder" e como foram resolvidos aqui: localização exata do timeout
do judge = decisão de plan (leitura do pkg `intercept` na escrita do plano); linha de log do
V1 = resposta 1 (uma `log.Printf` no pin aplicado + teste unitário); volume do watchdog =
resposta 4 (só kill por imagem; volume não é alvo).
