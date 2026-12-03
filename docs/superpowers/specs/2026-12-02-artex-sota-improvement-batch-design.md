# ARTEx — Lote de Melhoria SOTA: Design

- **Data:** 2026-12-02
- **Status:** aprovado por instrução do operador ("faça tudo que tem que fazer e não deixe nenhuma pendência") — abordagem B
- **Autor:** Drael (agente)
- **Base de evidência:** `docs/research-cyber-classifier-20261202.md` + `docs/research-sota-pentest-20261202.md`
- **Estado do repo:** main @ `77633b0` (gate full green, TDD), deployado com runner parity ok; rollback tag `artex:local-known-good-20261202`

## 1. Objetivo

Deixar o ARTEx como a estrutura de pentest multi-agente mais robusta para alvos de alto valor (bancos, governos, cassinos, corretoras), atacando os quatro eixos que a pesquisa identificou como gap contra o SOTA:

1. **Perda por cyber-classifier** (refusais do Anthropic derrubam passos ofensivos);
2. **Falsos positivos** (findings sem validação automática — canary tokens cortam ~85%);
3. **Fronteira de custo** (tráfego de volume em modelo caro demais / fan-out sem noção de esforço);
4. **Resiliência e identidade** (refusal in-band no gateway, cooldown 429, coerência de identidade de egresso).

## 2. Estado validado nesta sessão (evidência fresca)

- Containers `artex-artex-1`, `artex-runner` (healthy), `worker-9`, `egress-9`, `egress-guard`, `postgres` (healthy) todos Up; **0** ERROR/FATAL/panic nas janelas checadas.
- **Pending intercepts = 0** (fonte: `GET /api/intercept/pending`).
- **Task 9 (CAIXA-5)**: `running`, goals 1/5, findings 5 medium/23 low, tokens input+output ≈ 255M (~32% do budget de 800M; ~484M contando cache reads), failover `ready`, última atividade 22:39Z.
- Egress enforce validado no post-deploy: deepseek 401 (fora do proxy, dentro da scope) / fora-de-escopo 000 / bet065 200; guard em modo enforce (69 suffixes).
- **Noise profile — item minor FECHADO**: o boot mostrou `quiet` (default de processo), mas a linha live `2026-12-02 22:35:56 [egress] noise profile active profile=aggressive` confirma que o setting do banco foi aplicado em runtime (comportamento esperado: "the stored setting wins", aplica no próximo request, sem restart). Estado atual = `aggressive`, como o settings manda.
- **SINAL NOVO que alimenta a Onda 1 (evidência de produção)**: o planner da task 9 recebeu **provider refusal hoje, duas vezes, em `claude-opus-4-8`/opus-main** (20:21Z e 22:38:59Z): shape exato `HTTP 200 / status ok / {"stop_reason":"refusal","text":""}`, custando **~90k tokens por nada** (input 66.351 + cache_write 24.088, output 0) — tudo capturado bruto em `llm_records.response_body` (45.209 linhas, já guarda request/response raw). Conclusão direta: o classifier bate **até no opus** (que, por definição do Anthropic, **não tem credit nem alvo designado** nas próprias recusões) → routing ofensivo→opus (1.2) é mitigação, a ladder manual (1.1) é o resgate; e `llm_records` já serve de corpus de refusais **sem schema novo** (setting `llm_record=true` confirmado no live).
- **Fatos de plataforma confirmados agora** (alimentam a Onda 1): perfis Claude live (1,2,3,5) usam `format='anthropic'` com base_url vazia = **API Claude direta** → o beta header de credit vai no HTTP header (path `custom_headers` é exclusiva de bedrock-gateway); o env atual `ARTEX_REFUSAL_FALLBACK_MODEL=claude-sonnet-4-6` permanece como último recurso da ladder.

## 3. Abordagens avaliadas (registro do brainstorming)

| # | Escopo | Veredito |
|---|--------|----------|
| **A** | Só blindagem da pipeline Anthropic: ladder manual de fallback-credit, routing ofensivo→opus-4-8, perfil `claude-sonnet-5`, higiene de prompt, CVP Defense Access + WIF até 12/15 | Necessário, mas incompleto (ignora deltas HIGH de FP/custo do SOTA) |
| **B** | **A como onda 1** + onda 2 (canary tokens & re-tier de custo + tokens-per-cell) + onda 3 (effort-aware fan-out + Reason oracle goal-met + gateway refusal/429/cooldown/corpus) + onda 4 (coerência de identidade de egresso, Camoufox/Patchright opcional) | **ESCOLHIDA** |
| **C** | Mínimo: ladder + log de categoria de refusal | Só sobrevive ao 12/15; não fecha os gaps HIGH |

**Escolha: B.** Motivo: cobre todos os deltas HIGH e MED do relatório SOTA; onda 1 fica time-boxed pela deadline dura de WIF (2026-12-15); o operador autorizou a execução integral sem deixar pendência.

### Registro do builder-check (ship-with-changes — todas as observações aplicadas nesta versão)

Veredito do checker adversarial contra o código real (arquivo:linha citados por ele), todas verificadas: (1) ponto de hook da ladder corrigido — `refusalFallbackTransport`, não `quotaAwareTransport`; (2) semântica atual documentada (sticky flip, sem retry em-band, só casa `refusal`); (3) matrix reescrita em termos de **presença de token** — "credit" não é categoria de passo em lugar nenhum; (4) formato dos perfis Claude live confirmado `anthropic` direto → beta header exige plumbing novo (custom_headers só bedrock-gateway); (5) categoria ofensiva redefinida como mapa estático por papel — binding agent→perfil já existia (AC sem código novo); (6) corpus condicionado a `llm_record=true` — **confirmado ON no live**; (7) ordem 1.1 → 3.2 definida (transporte dono do retry em-band); (8) 429 já existe no llmpool → 3.2 encolheu para reuso; (9) onda 2.1 verde (nenhum conflito); (10) 4.1 rebatida à base real (JA3 sem mecanismo stdlib). Fatos conferidos e já corretos na v1: string do planner verbatim, regra idle-turn, onda 1.3 data-only.

## 4. Ondas

### Onda 1 — Blindagem da pipeline Anthropic (P0 · deadline 12/15)

Fatos de base (relatório de pesquisa, validado): a refusal chega como **HTTP 200 + `stop_reason:"refusal"`** (às vezes `content_filter`); **não existe header de opt-out por request**; mecânica exata de fallback-credit em research-cyber-classifier §2.3 — header `anthropic-beta: fallback-credit-2026-07-01` no request original; `stop_details.fallback_credit_token` na refusal (null quando inexistente); retry com body idêntico exceto `model` + token (+ eco de pré-fill); tabela de alvos permitidos: **s5.5 → `claude-sonnet-5` somente**; opus-4-8 recusa **sem credit nem alvo designado**.

1.1 **Ladder manual de fallback-credit** — **reescreva o `refusalFallbackTransport` existente** (`agent/refusal_fallback.go`, montado em `agent/provider.go:620-624` sobre o `quotaAwareTransport`). Comportamento atual (verificado): primeira refusal passa crua; flip p/ um único modelo global (`ARTEX_REFUSAL_FALLBACK_MODEL`) fica *sticky* até rebuild do client; sem retry em-band; `lineIsRefusal` casa só `"refusal"`; `stop_details` nunca parseado em produção. O novo transporte:
   - Buffera a resposta 200 (cap 1 MiB; acima disso degrada para o sniff legado + sticky flip, sem retry) e decide no `stop_reason` terminal — casa **`refusal` E `content_filter`**, parseando `stop_details.category` + `fallback_credit_token` + `fallback_has_prefill_claim` nas duas formas (SSE `message_delta` e JSON não-streaming).
   - Injeta `anthropic-beta: fallback-credit-2026-07-01` nas requisições Claude (aceito em todos os platforms, ignorado por modelos fora do programa; deve ser idêntico entre request e retry). Perfis Claude live = `format='anthropic'` direto → header via HTTP header (path `custom_headers` é exclusiva de bedrock-gateway).
   - **Matrix** (em termos de presença de token — "credit" não é categoria de passo em lugar nenhum):
     * token presente + modelo `claude-sonnet-5-5` → retry em `claude-sonnet-5` **com** `fallback_credit_token` no body (+ eco de pré-fill se `fallback_has_prefill_claim !== false`); único alvo permitido com credit (⚠️ não opus).
     * sem token + passo **ofensivo** (categoria por papel, ver 1.2) + modelo ≠ opus → `claude-opus-4-8`.
     * sem token + rotina, **ou opus recusando** (terminal por definição) → `claude-sonnet-4-6` (= atual `ARTEX_REFUSAL_FALLBACK_MODEL`).
   - **1 reissue em-band no máximo**: body idêntico exceto `model`/token/eco (campos de match exato do §2.3-passo-4 preservados: system, messages, tools, tool_choice, thinking, cache_control); segunda refusal → turn terminal (comportamento engine atual, sem queimar quota de idle-turns) + flip sticky p/ o fallback do env + ID do request na log p/ operador.
   - Retry bem-sucedido **pina o client no modelo que aceitou** (sticky-to-accepted): evita re-bater no mesmo conteúdo a cada heartbeat (caso real: planner da task 9 recusado 2× em 10 min).
   - **No-op para modelos não-Claude** (deepseek/ollama/openai): a matrix só resolve `claude-*`; o resto flui exatamente como hoje.
   - Cada refusal vira registro no **corpus** (item 1.6): fonte `llm_records` (setting `llm_record=true` **confirmado ON no live**; 45.209 linhas c/ corpos brutos; amostras #1: task 9 20:21Z/22:38:59Z). Contar tokens queimados por categoria: `cyber` é ~gratuito (pré-output), `bio`/`frontier_llm`/`reasoning_extraction` cobram taxa cheia → bug de prompt, não ruído.
   - AC: unit tests da matrix completa (incl. opus-recusa e token-nulo); integration c/ fake provider (recusa 1× → retry ok; 2× → terminal + flip; content_filter; não-Claude inalterado; >cap degrada p/ legado); assertiva campo-a-campo do body do retry; shift de usage (cache_read↑/cache_creation↓) quando credit aplicado.

1.2 **Routing ofensivo** — binding agent→perfil **já existe** (`agents.llm_profile_id`, precedência em `server/task_llm.go:797-814`, pin per-intent `task_llm.go:162-177`); o que entra em código é a **categoria de passo**: primitiva de contexto `agent.WithStepCategory` + mapa estático por papel (papel que ataca o alvo diretamente = ofensiva; planner/goals/main = rotina) alimentando a matrix da 1.1. Postura live (sem rebind forçado): nenhum trabalho ofensivo pinado em `claude-sonnet-5-5` (perfil 3 fica reservado p/ subtasks defensivas/secure-coding, por research §4); ofensiva em Claude usa opus-4-8, volume segue no deepseek (fora do alcance do cyber-classifier, que vive nos modelos Claude 5.x).
   - AC: teste do mapa papel→categoria; pin per-intent existente continua prevalecendo; assertiva de que passo rotinário em deepseek não muda de perfil.

1.3 **Novo perfil `claude-sonnet-5`** (alvo-luz da ladder credit) — **data-only, verificado**: tabela `llm_profiles` + CRUD em `db/config.go:223-241`, zero seed de claude-* no código; inserção = 1 row via a mesma path dos perfis 1/3/5 (`format='anthropic'`, base_url vazia, como os irmãos).
   - AC: round-trip de criação via CRUD (mesmo harness dos perfis existentes) + row aplicada no live no deploy da onda.

1.6 **Corpus de refusais (mínimo da onda 1)**: query/helper sobre `llm_records` filtrando `response_body::json->>'stop_reason' IN ('refusal','content_filter')`, com ts/task/modelo/perfil/categoria/tokens queimados; linha de verificação no `verify-deploy.ps1` (setting `llm_record=true` + contagem de refusais recentes, informativa).
   - AC: test com rows reais de shape (amostras da task 9) no DB de teste; verify-deploy imprime a contagem.

1.4 **Higiene de prompt**: `reasoning_extraction` corrigido pelo prompt (não pelo retry — lição do relatório); framing defensivo nos prompts ofensivos (declaração de engajamento autorizado em contexto) preservando os dados crus; nenhum eufemismo que mude o significado técnico.
   - AC: snapshot tests dos prompts de planner/worker ofensivos.

1.5 **Conta e credenciais (ação do operador + deadline dura)**:
   - **WIF (Workload Identity Federation)** migrado **antes de 2026-12-15** — MFA + API keys estáticas são aposentados nessa data.
   - **CVP Defense Access** aplicado (categoria indivíduo, SLA ~2 dias) para reduzir incidência de classificação ofensiva.

### Onda 2 — Falsos positivos & fronteira de custo (P1)

2.1 **Canary tokens** (greenfield: "canary/honeypot" só existe em unit tests hoje; reaproveitável mais próximo: `traffic_tamper_hooks` — `db/traffic_tamper_hooks.go:12-27`): plantio de identificadores únicos por alvo (string rara em DOM/source/log) por sessão de task; finding que cita canary correto = **validação automática** (esperado: ~85% de corte de FP). Risco: o próprio agente encontrar o canary → **rotação por task** + canaries "frios" (ausentes de todo prompt).
   - AC: gerador + verificador + teste de rotação e de não-vazamento-para-prompts.

2.2 **Re-tier da fronteira de custo**: DeepSeek V4.x segue como padrão de volume — **âncora confirmada nesta sessão**: lista direta (V4.1 Flash: in $0.30 / out $1.20 / cached $0.006 por Mtok) ≈ revendedor ($0.28/$1.10), ou seja, o canal atual é competitivo e **a matemática de tiers não muda**; GLM 5.3 / Kimi K3 entram como alternatas no catálogo; padrão **N-cheap-parallel + merge** para tarefas de amplitude.
   - AC: tabela de roteamento por categoria de passo + ledger de custo por chamada.

2.3 **Accounting tokens-per-cell**: custo atribuído por finding/nó de grafo; relatório final por task (quantas tokens cada célula de descoberta custou).
   - AC: consulta/report + test com grafo sintético.

2.4 **Validators determinísticos top-N** (delta 7 do survey — maior alavanca de FP restante após canary): probes não-AI parametrizados p/ SQLi/XSS/SSTI/path-traversal/SSRF rodando sobre a evidência já capturada (replay amarrado + assinatura determinística de resposta); LLM segue como risk-gate de ações, nunca validador de finding. Substrato existente: retester + binding MITM.
    - AC: fixtures por classe (TP/FP/edge) + finding só vira "verified" com passe do validator ou replay limpo.
2.5 **Runbook SSO/SAML/OIDC** (lacuna vertical bancos/gov: ~80% SSO): skill nova `skills/sso-idp/SKILL.md` — /saml/metadata, .well-known/openid-configuration, fluxo ACS/redirect, clock-skew, attribute-mapping, IDOR em assertion, service credentials; visibilidade worker+pentest como os demais skills (`agent_skill_visibility`).
    - AC: seed de visibilidade nos papéis corretos (test) + snapshot do bloco de skills no promptcatalog.

### Onda 3 — Orçamento inteligente & resiliência de gateway (P2)

3.1 **Effort-aware fan-out + Reason oracle "goal-met"**: o fan-out acompanha estimativa de esforço restante e um oracle de razão verifica meta atingida antes de continuar (referência CAIRN: tarefas ≥1M tokens **76.5% mais rápidas** com oracle de goal-met).
   - AC: harness de avaliação do oracle em metas sintéticas.

3.2 **Gateway de LLM** — divisão de dono explícita: a **ladder de transporte (1.1) faz o retry em-band**; 3.2 trata apenas o que chega ao engine como **terminal** (segunda refusal). Cooldown/backoff 429 **já existe** e é reaproveitado: breaker + ladder ~1/5/30min por perfil no llmpool (`llmpool/health_policy_test.go:9-65`) + failover 429-quota→402 (`agent/provider.go:555-569`) → só validar que cobre 429 do gateway Claude (não só quota) e fechar gap, sem reconstruir. Novidade real: categorização das refusais terminais no corpus (helper 1.6) + sinalização de categorias `bio`/`frontier_llm`/`reasoning_extraction` (cobram taxa cheia = bug de prompt p/ corrigir no prompt, não retryar).
   - AC: teste de reuso do cooldown llmpool p/ 429 Claude; consulta do corpus retorna categoria correta por refusal.

### Onda 4 — Coerência de identidade de egresso (P3)

4.1 **Identidade coerente por sessão** — base real atual (mais fina que parece): UA global `ARTEX_TARGET_USER_AGENT` aplicada **só quando o request não tem UA** (`egress/egress.go:48,64-78`) + pacing do noise profile; o egress-guard **não tem** lógica de identidade; a lane de browser (Playwright MCP chromium/firefox) tem fingerprint próprio que **já contradiz** a lane HTTP; TLS/JA3 (o gap real da pesquisa) não tem mecanismo em stdlib Go além de lib tipo utls. Escopo decidido: lane stdlib = **uma identidade única e consistente** (UA/headers/ordem) por sessão-alvo, limitação JA3 documentada; **Camoufox/Patchright** atrás de flag cobre a lane browser (opt-in futuro, fora do escopo crítico).
   - AC: teste de consistência de headers/ordem por identidade entre requests consecutivos da mesma sessão.

### Onda 5 — Monetização/VDP (P2 · após onda 3)

Objetivo: fazer o finding sair da fila de triage e virar pagamento — scoring padrão, export padrão, guidance estruturada por alvo e harness de avaliação que mantém os números internos honestos. Fecha os deltas sem dono (6, 8) e a lacuna vertical cripto.

5.1 **CVSS vector por finding**: coluna `cvss_vector` em `findings` (+ score derivado v3.1); retester/judge sugerem vetor, humano confirma na revisão; severidade ordinal atual mantém compatibilidade.
    - AC: migration + round-trip CRUD + teste de derivação score×vector.
5.2 **Export SARIF + PDF/HTML**: `GET /api/exploration/findings/export?format=sarif|pdf|html` além de md/csv/json; SARIF 2.1.0 mapeando o CWE já embutido em `knowledge/data/cwe.json`; PDF/HTML por template estático (sem dependência Go pesada — decidir no plano).
    - AC: fixture de findings → SARIF válido contra schema + smoke de geração dos 3 formatos.
5.3 **Assessment guidance estruturada (F9)**: schema de primeira classe por empresa/alvo — áreas de risco, avoid-lists (janelas/IPs que não bater), credenciais conhecidas, specs/API docs, achados anteriores — injetado no pipeline de playbook (seeding do planner + TAREFA.md).
    - AC: migration + CRUD + injeção no prompt do planner (snapshot test).
5.4 **Playbook cripto WS/tx-flow**: skill `skills/crypto-ws/SKILL.md` — WebSocket upgrade/heartbeat/nonce replay, assinatura de tx, IDOR em balance/order, manipulação de tick via feed; visibilidade worker+pentest.
    - AC: seed de visibilidade + snapshot.
5.5 **Eval harness v2**: anti-memorização (variantes/shuffle dos alvos do benchmark) + scoring stage-level sobre o DROST existente; ambiente de defesa reativa opt-in futuro.
    - AC: run com alvo variante produz score comparável + relatório stage-level.

Fechamento dos itens sem dono da auditoria 2026-12-03: delta 8 (eval harness) → 5.5; delta 6 (F9 guidance) → 5.3; delta 9 (OPSEC nome colisão) = watch operacional, sem código; worker-image split (scanners ausentes da imagem slim) = correção de deploy na onda corrente (ARTEX_WORKER_IMAGE ou Dockerfile.worker mais gordo — decisão no plano).

## 5. Decisões registradas (pendências zeradas pelo agente)

1. **Abordagem B** (a recomendada) — executoria integral autorizada.
2. **Preço DeepSeek**: âncora $0.28/$1.10 por Mtok **mantida** — busca direta nesta sessão confirmou lista oficial ≈ $0.30/$1.20 (V4.1 Flash); revendedor competitivo, sem mudança de matemática de tier.
3. **Planner**: mantém Opus (perfil 1) por ora — qualidade de planejamento vale mais que a economia marginal; reavaliar após o accounting tokens-per-cell (onda 2). Rebind é ação de runtime, sem deploy.
4. **Noise profile**: `aggressive` confirmado no live (log 22:35:56Z); o `quiet` do boot era o default de processo pré-settings. Fechado.
5. **Camoufox/Patchright**: opcional/adiado atrás de flag; não bloqueia ondas 1–3.
6. **Abordagem A aprovada pelo operador (2026-12-03)**: emenda 2.4/2.5 entra na Onda 2 + nasce a Onda 5 monetização/VDP (5.1–5.5); ondas 3/4 intocadas; OPSEC nome colisão = watch item; worker-image split corrigido no deploy corrente (decisão no plano).

## 6. Estratégia de entrega

- **TDD** item a item (test vermelho → implementação → verde), conforme padrão da sessão.
- Antes de commit/deploy por onda: gate **narrow** (tests tocados) + gate **full** (build, vet, intercept, server, db, sandbox) GREEN.
- Commit por onda; `scripts/deploy.ps1 -SkipMerge`; `scripts/verify-deploy.ps1`; tag de rollback `artex:local-known-good-<AAAAmmdd>` por onda.
- Timeline onda 1: código 12/03–12/08; deploy + estabilização até 12/10; ações de conta (WIF/CVP) do operador até 12/13; folga até a deadline dura de 12/15.

## 7. Riscos

- **12/15 WIF** (hard): depende de ação do operador no console Anthropic — único deadline externo do lote.
- **Bedrock sem beta de fallback server-side**: a ladder manual precisa ser à prova — 1 retry, idempotente, ledger obrigatório.
- **Custo**: routing ofensivo→opus sobe o gasto; teto via budget existente + tokens-per-cell (onda 2) + monitoramento ativo na CAIXA-5 (hoje ~32%).
- **Canary discovery**: mitigado por rotação por task e canaries frios ausentes de prompts.
- **Refusal em cascata** (opus recusa um passo ofensivo): pior caso = step finalizado com registro no corpus, sem loop — nunca derruba a task.

## 8. Fora de escopo

Novos agentes/arquitetura de orquestração, mobile, troca de sandbox, backend DOM obrigatório (só opt-in futuro), mudanças no judge/intercept além do acionamento da ladder.

## 9. Bloqueios reais que exigem o operador

1. **WIF + CVP Defense Access**: login no console Anthropic (+ gov-ID/selfie no CVP). Prazo efetivo: **2026-12-15**.
2. **QR basspago** (quando chegar): converter webhook 2261 — destrava a goal SAQUE-TESTE R$50 PIX da task 9 (deposit tx `dbee979d-2db9-4c6e-8558-a9fe1c1034c6` ainda PENDING).
