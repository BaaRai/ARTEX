# XBOW-style — referência + plano de implementação (ARTEX)

Data: 2026-12-10 · gatilho: operador "como que nos deixa no estilo xbow, como os hackers estão fazendo"
Fonte: pesquisa web (subagente) + gap analysis contra a ARTEX. Tom: direto, anti-hype.

---

## Parte 1 — Síntese XBOW

### O que é
- **XBOW** (xbow.com) = startup de *offensive security autônoma*, fundada **jan/2024 por Oege de Moor**
  (o cara do GitHub Copilot / Advanced Security; ex-fundador da Semmle, vendida ao GitHub).
- **~$272M levantados.** Series B $75M (jun/2025, Altimeter). Series C $155M ($120M mar/2026, DFJ Growth +
  Northzone, valuation >$1B = unicórnio; +$35M mai/2026 de NVIDIA/NVentures, Accenture, Samsung, SentinelOne).
  100+ clientes (Moderna, Seznam). CISO = Nico Waisman (ex-Lyft), com time de hackers humanos pra *treinar* o sistema.
- **Primeiro não-humano no topo do leaderboard do HackerOne** (#1 EUA jun/2025, #1 global Q2 2025; o H1 depois
  separou rankings humano vs máquina). ~1.060 vulnerabilidades submetidas (130 resolvidas, 303 triadas; 54 critical
  / 242 high / 524 medium nos 90 dias). Benchmark: igualou assessão de 40h de um pentester sênior em **28 min**.

### Anti-hype (o que NÃO é o detalhe)
- O "#1" é **parcialmente artefato de volume** (reputação no recorte abr–jun/2025, não all-time nem impact).
- 100% dos reports passaram por revisão humana pré-submissão (política do H1 sobre tools).
- **O que impressiona de verdade = a taxa baixíssima de falso-positivo**, não o ranking.

### A metodologia (o segredo)
1. **Coordenador persistente + swarm de agents curtos de objetivo único.** Um *coordinator* roda o decision
   engine + debrief dos agents + prioriza o próximo passo. Emite **milhares de agents descartáveis** — cada um com
   **um objetivo, contexto limpo, aposentado após a missão** ("pra evitar bias"). Cada agent roda num container
   Linux throwaway (Docker) com ferramentas padrão + custom + headless browser.
2. **Descoberta ≠ validação (o diferencial nº1).** *"Creative AI discovers. Deterministic logic decides what's
   real."* Os agents de IA que ACHAM a vuln nunca são os que a CONFIRMAM. O validador é **código não-AI** que fala
   com o target e decide pass/fail. (Exemplo deles: agent propôs command injection com payload em backticks, mas o
   comando estava entre aspas duplas — rodaria na máquina do atacante, não no target. O validador pegou.)
3. **Taxonomia de validadores:**
   - **Canary-based** (topo): planta uma string aleatória (flag de CTF) num lugar que a conta de teste não deveria
     alcançar (ex.: dashboard admin). Se o agent recupera → confirmado. Torna **business-logic e IDOR triviais de
     validar**. Exige controlar/semeiar o ambiente (open-source, staging). O GUID fica só na config (SHA256); o
     coordinator só recebe localização + hash.
   - **Heurística** (base): headless browser + checagem determinística. XSS → `victim-goto` simula a vítima clicando
     e verifica se o payload executou de verdade. SQLi → *blind time-based* (dois requests com timing
     statisticamente distinto). RCE/SSRF/LFI → sinais observáveis. Dolan-Gavitt (NYU Offsec): *"plausibility is not
     proof"*; rodaram o tester em **17.000 apps do Docker Hub** (174 vulns, 22 CVEs confirmados).
4. **Model-agnostic + "alloys".** Sem modelo fixo — roteiam cada task pro melhor modelo atual. E alternam modelos
   diferentes **dentro do MESMO chat thread** (Sonnet num passo, Gemini no seguinte), cada um achando que as mensagens
   do outro foram suas. **Alloy > cada modelo sozinho; quanto mais diferentes, melhor.**
5. **Seleção de alvo + SAST/DAST merge.** Consom scopes/policies (parse com LLM + curadoria), pontuam alvos (WAF,
   status, auth, nº de endpoints, tech), deduplicam (SimHash + imagehash). E **fundem estático com dinâmico**: leem
   o código-fonte pra *guiar* o payload dinâmico ("read between the lines" → SQLi cego sob medida).
6. **Contínuo + incremental + seguro.** Pentest vira *always-on*; a cada mudança re-testam **só o delta**. Safety
   judge revisa cada ação antes de executar; command checker bloqueia destrutivo; produção-safe; replayable.

### A onda de AI-hackers (2025–2026)
A categoria explodiu: a Hadrian catalogou **70 tools de pentest em mar/2026** (<5 existiam pré-GPT-4). O mapa de
mercado chama de *"Wave 3 — Autonomous Offensive Security"*: XBOW, Hadrian, Terra Security, Novee, Equixly, Aikido,
MindFort, etc. O eixo real é *AI-escreve-o-exploit* vs *biblioteca-fixa*, não a marca "autônomo":

| Player | O que faz | Posição |
|---|---|---|
| **XBOW** | AI escreve exploit + valida com código determinístico; swarm de agents | Líder da categoria |
| **Horizon3 / NodeZero** | $429M levantados, Series E $250M ($2B+). Mas **determinístico**: AI só planeja/prioriza/relata, NÃO executa exploit | Rede/infra/AD, $25k+/ano |
| **Strix** (strix.ai) | Open-source (Apache 2.0), 78k+ stars, agentes que escrevem E rodam o exploit, BYO-LLM, fix PRs em CI/CD | O "XBOW open-source" |
| **Corgea** | AI SAST: acha/valida + escreve patch mergeável | AppSec code-fix |
| **Wiz Red Agent** | 17.000+ findings em ~1.000 ambientes no 1º mês | Cloud-native |

**Tendência de fundo:** a maioria está em **Level 3–4 de autonomia** (planeja/sequencia ataque conhecido, adapta
dentro de scope), não Level 5 total. O thesis que vale: *"a ameaça não é uma IA brilhante com zero-day sofisticado —
é um atacante medíocre que nunca dorme e fareja tudo ao mesmo tempo."* → **Level 3–4 em PARALELO em muitos alvos vale
mais que autonomia perfeita num só.**

---

## Parte 2 — Plano de implementação concreto (R1–R5)

**Posição de partida honesta:** a ARTEX **já tem o pipeline certo** — `tasks→goals→intents→facts→findings` (graph de
conhecimento), judge-gate (LLM aprova tool-calls), traffic bindings (PoC HTTP reais), lineage `fact_ids`, braço
C cheap-parallel, pool de modelos, arsenal de skills (hunt-idor/xss/ssrf, triage, report-writing). Já está do lado
certo do eixo (AI que ataca de verdade, não biblioteca fixa como NodeZero). **O que falta é quase todo em volta do
XBOW-core.** Cinco incrementos, em ordem de payoff/custo:

### Progresso de implementação (10/12) — medido

- **R1 JÁ EXISTIA desde a onda 2.4** (não é greenfield): o pacote `validators/` é literalmente o split XBOW
  (*"pure-code probes over captured MITM evidence that confirm or refute a reported class WITHOUT LLM judgment.
  The LLM stays the risk-gate; these validators are the finding-verifiers."*). Já tem: `RunDeterministicPrecheck`
  (re-executa o traffic binding + assert), `RecordFindingValidation`, `gateFindingConfirmed`, `prove_goal` exigindo
  traffic server-verified, e validators de classe (xss/sqli/ssrf/sst/traversal/money/access_control). O **timing-delta
  já existia no SSRF** (`ssrfLatencyFloor=50ms`, confirma em delta ≥2×).
- **Adicionado HOJE (commit `643d5f77`): blind-timing SQLi** — fase de sleep probes (MySQL `SLEEP(3)` / Postgres
  `pg_sleep(3)` / MSSQL `WAITFOR DELAY '0:0:3'`) que confirma quando a latência salta ≥ `sqliTimingFloor` (1s) sobre
  o baseline estável. **Fecha o gap documentado** no sqli.go (*"blind SQLi can survive as refuted"* — as reactions
  só veem error-signature/status/body-delta; um inject cego não muda nenhum, só atrasa). TDD: 3 testes novos
  (confirm / absent-when-fast / respects-floor) + 2 contos de request atualizados (8→11, teto 6→9). **Suíte
  `validators/` ok + `go vet` limpo + `go build ./...` ok.**
- **R1/R2 e incrementos XBOW — estado (o que já virou código + o que resta):**
  - **Canary (R2, o "topo" do XBOW) — CONSTRUÍDO (`47756aa2`) + WIRED (`a3127abd`):** `validators/canary.go`
    (`CanarySpec` + `ValidateCanary`) — re-executa o binding e vê se o token plantado vazou no response;
    **recuperou = Confirmed** (boundary vazou, IDOR/business-logic leak), **stable+ausente = Refuted** (boundary
    segurou), **sem token/instável = Inconclusive**. TDD: 5 testes verdes (recovery / absence / no-token-0req /
    unstable / near-miss). **Wiring FEITO (`a3127abd`):** o worker declara o token via `canary` no `report_finding`
    → coluna `findings.canary` (migration 0040) → `RunDeterministicPrecheck` roda `ValidateCanary` quando presente
    (supersedes a classe heurística); sem canário, a classe roda como antes. TDD: 3 testes de wiring verdes
    (recovers→Confirmed / stable-absent→Refuted / no-canary→classe). Ouro no on-chain (controla a chain) +
    staging; fraco em web viva de terceiros (cai no heurístico).
  - **Victim-goto (XSS execução real):** o validator de XSS hoje checa reflection no body replays, não execução em
    browser-headless (a vítima clicando de verdade). Falta um headless browser no pipeline.
  - **Paired bindings (access_control) — FEITO (`8daa98a9`):** o `ValidateAccessControl` agora aceita um
    binding-irmão real (`snap.Paired`, role `sibling` no `bind_finding_traffic`) e o replays sob o contexto do
    proof — id não-numérico (GUID/slug) CONFIRMA em vez de ficar inconclusive. Sem sibling → cai no `id±1` como
    antes (fail-open). TDD: 4 testes paired verdes (sibling não-numérico confirma / sem-pair fica inconclusive /
    refute 403 / inconclusive 5xx) + os 4 access_control existentes seguem verdes.

### R1 — Camada de validadores determinísticos  *(maior delta, mais rodável)*
- **Já tem:** traffic bindings (HTTP reais) + judge-gate (LLM) + fact_ids.
- **Falta:** um passo **não-LLM** que, dado o traffic binding + uma *asserção declarada*, re-executa e devolve
  pass/fail. Hoje quem "aprova" é o judge-gate — e o XBOW prova que LLM-judge é fraco: não observa realidade, não
  mede timing, não confirma side-effect.
- **Concreto em Go:**
  ```go
  type Validator interface {
      Validate(tb TrafficBinding, a Assertion) (Verdict, error) // Verdict: Confirmed | Refuted | Inconclusive
  }
  // registry por tipo:
  //   canary-match      → re-executa e procura o GUID semead (IDOR/business-logic binário)
  //   timing-delta      → dois requests, compara latência (SQLi blind)
  //   status-regex      → re-executa, casa status/body contra regex
  //   header-reflection → re-executa, verifica reflection de header
  //   outbound-callback → re-executa, espera callback OOB (SSRF/RCE cego)
  ```
- **Onde plugar:** `server/finding_validator.go` (novo) + hook no caminho de confirmação do finding (onde os
  traffic bindings são anexados). Finding vira `confirmed` só se o validator passa; senão fica `hypothesis` (o
  `fact_ids` já permite marcar isso).
- **Dado:** coluna/tabela `validators` no finding (spec da asserção: tipo + parâmetros). O traffic_binding já guarda
  as chamadas HTTP a replays.
- **Destrava:** mata o falso-positivo — o risco nº1 de qualquer máquina LLM, e exatamente o que faz o XBOW valer dinheiro.

### R2 — Canary tokens pra IDOR / business-logic / OTP oracle  *(casa com o que a ARTEX já caça)*
- **Já caçou no nexo.com:** IDOR, OTP oracle, throttle gap. **Falta:** o modo CTF do XBOW — plantar uma string
  aleatória (GUID) num lugar que a conta de teste *não* deveria alcançar e desafiá-los a recuperar.
- **Concreto:** na Docker dele, semear canários em locais "inacessíveis" (registro de DB, header interno, arquivo) e
  desafiar o solver. **IDOR vira binário:** recuperou o canário da org B usando token da org A = confirmado.
  OTP/throttle já têm sinal determinístico mensurável. Casa com o `hunt-idor` que já existe.
- **Concreto em Go (o plano):** `agent/canary.go` (seed + recover) + tabela `canaries` (location + sha256 + expected-context).
  O validator R1 usa o tipo `canary-match`.
- **→ Construído diferente (`47756aa2` + `a3127abd`):** não há tabela `canaries` própria — o worker declara o token
  inline no `report_finding` (campo `canary`) → coluna `findings.canary`; `validators/canary.go` (`ValidateCanary`)
  faz o recover; `RunDeterministicPrecheck` dispara. A tabela `canaries` (seeding automático no recon) fica pra quando
  o alvo controlar o plantio on-chain/staging — hoje o worker declara à mão.
- **Caveat honesto:** canary exige controlar/semeiar o alvo. Em bug-bounty alheio (live) nem sempre dá → cai no
  validador heurístico do R1. **Mas pra on-chain (Gala/Nexo) e staging é ouro** — ele observa/controla a chain.
- **Destrava:** IDOR/business-logic/OTP viram binário (acabou o "achou mas não prova").

### R3 — Coordenador + agents curtos descartáveis  *(anti-context-rot)*
- **Já tem:** braço C cheap-parallel + intents.
- **Falta:** o padrão onde **cada** task paralela é um worker curto, um objetivo, **contexto limpo**, aposentado — e
  o coordinator decompõe/prioriza/debriefa. Motivo (post "1060 attacks"): um agent de 20 passos que trava no passo 4
  **não derruba a run**; outro agent fresco tenta outro caminho. Resolve o "jagged performance" dos LLMs.
- **Concreto:** em vez de worker longo acumulando contexto (armadilha single-agent ReAct = limitação nº1 apontada pelo
  RiskInsight), o coordinator emite **N intents de objetivo-único** pro C-arm, cada um com o **mínimo de facts
  relevantes** (não a thread toda), e aposenta. O judge-gate continua aprovando tool-calls; o loop de cada agent é
  curto e descartável.
- **Onde plugar:** `engine/coordinator.go` (decompose/prioritize/debrief) + o spawn de worker (context = subset
  mínimo de facts via `fact_ids`, não a thread cheia).
- **Destrava:** escala paralela de verdade sem decaimento de contexto — e o `fact_ids` já dá o "modelo mental"
  compartilhado.

### R4 — Model alloys: alternar deepseek↔opus/sonnet no MESMO loop do solver
- **Já tem:** pool (deepseek/opus/sonnet/judge-fast) e roteia por task.
- **Falta:** o truque dos *alloys* — alternar modelos **dentro do mesmo chat thread**, cada um achando que as
  mensagens do outro foram suas. Alloy > cada modelo sozinho; mais diferentes = melhor.
- **Concreto:** nas chains de maior valor, em vez de 1 modelo/worker, alternar: **deepseek = workhorse** (curl,
  parse, enumerar) e **opus/sonnet = salto criativo** que quebra a chain (o chain de 48 passos, o padding oracle).
  Custo ~igual (mesmo nº de calls), payoff maior — e o deepseek continua default nos passos burros, respeitando o
  design econômico dele.
- **Onde plugar:** `agent/llm_chain.go` (a estratégia de rotação) + a config de perfil LLM da task (sequência
  `[deepseek, deepseek, opus, deepseek, sonnet]` em vez de fixo).
- **Destrava:** chains melhores sem subir custo médio. Barato porque o pool já existe; é só uma estratégia de
  alternância.

### R5 — Diff/incremental: re-testar só o que mudou
- **Já tem:** o "mapa" do alvo materializado nos facts (endpoints, params, auth).
- **Falta:** o pitch central do XBOW — pentest contínuo onde a cada mudança você re-teste **só o delta**.
- **Concreto:** fingerprintar o alvo (set de endpoints/params/auth — já nos facts), diffar contra o run anterior, e
  escopar o próximo C-arm **só no delta**.
- **Onde plugar:** `agent/recon_diff.go` (fingerprint + diff) + o planner (escopo do próximo run = delta).
- **Dado:** `target_fingerprint` (hash do set endpoints/params/auth) persistido por run.
- **Destrava:** vira capacidade contínua de baixo custo (re-hunt barato) e o `fact_ids` diz o que é novo vs repetição.

### R6 (opcional, só on-chain) — SAST+DAST merge
Usar o fonte/ABI do contrato como contexto estático pra guiar as chamadas on-chain dinâmicas. Menos universal, mas
adoption direto pro que já caça na Gala/Nexo (o `bridge_sig_model.py` já é um passo nisso).

### O que é ruído / hype pra ignorar
- Não perseguir "#1 no leaderboard" nem "Level 5 total". O ganho real = **Level 3–4 em paralelo + proof validado**
  nos alvos que a ARTEX já alcança (nexo.com, on-chain). Não precisa de swarm de milhares — precisa do C-arm focado
  + validador determinístico.
- Não copiar o NodeZero (determinístico, $25k+) — a ARTEX já está do lado AI-escreve-exploit; a lição dele é
  *validação*, não deterministicidade do ataque.
- Não tratar o judge-gate (LLM) como validador final — é gate de segurança, não prova de explorar. A prova é R1/R2.

### Ordem sugerida de adoption
1. **R1** (validador determinístico) — maior delta, reusa traffic bindings que já existem.
2. **R2** (canários) — casa com hunt-idor/OTP que já caça; ouro no on-chain.
3. **R4** (alloys) — barato (pool existe), melhora chains.
4. **R3** (coordinator + agents curtos) — reestrutura o braço C (maior refactor).
5. **R5** (diff) — vira contínuo depois que R1/R2 stabizam.

### Sinal a verificar (namesake)
A pesquisa achou um artigo ("18 open-source offensive-AI frameworks…", redsheepsec.com) falando de um **"ARTEX"** com
815 deployments — possivelmente um *namesake* (colisão de nome), não a máquina Go do operador. Confirmar antes de
assumir que é a gente.

---

## Fontes
xbow.com/platform · xbow.com/blog/we-ran-1060-autonomous-attacks · xbow.com/blog/alloy-agents ·
blog.aidanjohn.org/2025/09/27/xbow-agentic-pentesting-with-zero.html · docs.xbow.com/console/how-to/validate-with-canaries ·
xbow.com/blog/why-llms-hallucinate-vulnerabilities · darkreading.com (Dolan-Gavitt/NYU Offsec) ·
xbow.com/news/xbow-raises-120m-to-scale · geekwire.com (XBOW unicorn) · strix.ai/compare/nodezero ·
riskinsight-wavestone.com (landscape agentic pentest) · hadrian.io/blog/the-ai-offensive-security-boom-seventy-tools ·
blog.raw.pm/en/about-the-hype-around-xbow (anti-hype)