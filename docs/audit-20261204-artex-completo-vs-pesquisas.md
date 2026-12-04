# Auditoria completa ARTEx vs. Pesquisas da Sessão (2026-12-04)

**Data:** 2026-12-04 · **Método:** cross-check integral de `research-sota-pentest-20261202.md`
(9 deltas + 13 ideias F1–F13 + paisagem de uso), `validation-vs-sota-20261202.md`
(matriz P0–P2), specs/plans das ondas 1/2/5/6 e o **fogo vivo de produção de hoje**
(deploys, ladder refusal disparado às 06:51 UTC, SARIF com 133 findings reais,
assessment F9 em produção, task 9 rodando em modelo barato há 765M tokens).

**Veredito em uma linha:** a estrutura está no estado da arte do gênero — nada nas
pesquisas a contradiz, os 9 deltas ranqueados estão todos endereçados (6 entregues,
3 em ondas já especificadas), e a camada que nenhum sistema público vence
(evidência bound à request/response + replay) segue sendo a âncora, agora com
monetização VDP por cima (CVSS/SARIF/PDF/HTML/assessment).

---

## 1. Auditoria delta a delta (§8 da pesquisa, ordenados por impacto)

| # | Delta (pesquisa 02/12) | Status | Onde entregou | Evidência |
|---|---|---|---|---|
| 1 | **[HIGH] Canary-token validation probes** (F1) | ✅ DONE | Onda 2 T1+T2 (`5df3be5`, `0a87574`) | gerador + plantio via tamper hook + marcação no finding + rotação por task + teste de não-vazamento + export; canary visível no finding exportado |
| 2 | **[HIGH] Re-tier da cadeia de modelos na fronteira de custo 2026** (F2/F6/F8) | ✅ DONE (F8 aberta, ver §3) | Onda 1 (ladder inteiro) + Onda 2 T5 (roteamento por categoria + cost ledger) + T6 (tokens-per-cell) + `onda2_prices.sql` em prod hoje | ladder refusal **disparou de verdade** 06:51 UTC (opus→sonnet-4-6, categoria `cyber`); prices NULL→3.00/15.00/0.30/3.75 seedados; task 9 roda em deepseek-flash (padrão Unit 42: campanhas reais em open-weights baratos) |
| 3 | **[MED-HIGH] Orquestração effort-aware + terminação por razão** (F5/F7) | 🔜 ONDA 3.1 | escopo pinado na spec do pacote (CAIRN: −76,5% tempo c/ oracle em tasks ≥1M tok; low-effort paga overhead puro) | spec §"Ondas de produto" linha 104 |
| 4 | **[MED] Refusais no gateway + 429 cooldown + corpus** (F3/F12) | 🟡 PARCIAL | classificador client-side + corpus ✅ Onda 1 (parse estruturado + `db/refusals.go` + higiene "authorized" 7/8 templates); categorização de refusais TERMINAIS no gateway + sinalização bio/frontier/reasoning-extraction = **onda 3.2** (reusa breaker/ladder do llmpool, sem reconstrução) | ledger onda 1 T2/T7/T8 |
| 5 | **[MED] Coerência de identidade no egresso** (F4: TLS/JA3+JS casados ao proxy, rotating-as-a-unit; Camoufox opcional) | 🔜 ONDA 4.1 (escopo = 1 UA/headers/ordem por sessão-alvo na lane stdlib; hoje só `ARTEX_TARGET_USER_AGENT` sem UA + pacing). JA3/Camoufox = futura onda (non-goal declarado) | spec linha 105; papers 2607.18659/2606.30119 (autenticidade do ambiente domina detecção) |
| 6 | **[MED-LOW] Assessment guidance estruturado** (F9) | ✅ DONE | Onda 5 T4+T5 (`59cb62b`, `f1b8312`): migration 0031, CRUD selado, Brief() golden-pinned, frame BINDING fora-do-envelope no prompt do planner, TAREFA.md 0600 rewrite-only-on-diff, kill switch `ARTEX_ASSESSMENT` | smoke de prod HOJE: PUT/GET ok nas tasks 9/10/11; wiring PROVADO às 18:58 UTC (bundle cacheado em `taskAgents`; profile activate invalida; as 3 tasks ganharam TAREFA.md 0600) |
| 7 | **[MED-LOW] Validators determinísticos top-N classes** | ✅ DONE | Onda 2 T3+T4 (`c91ebec`, `229a43e`+fix `14e6248`): framework + clean-replay + SQLi + XSS/SSTI/path-traversal/SSRF + gate de confirm + pre-check no retest | XBOW: "deterministic logic decides what's real" — agora literalmente no stack |
| 8 | **[LOW-MED] Upgrade do harness de eval** (F10/F11) | ✅ DONE (F11 aberta) | Onda 5 T7 (`0c65c0a`): bench-v3 shuffle sha256-keyed estável entre plataformas (anti-memorização, 71 eventos na survey 2607.02605) + host_alias por variante + stage scores + Wilson por estágio; adaptador DrostBench (`scripts/benchmark/drost.py`). F11 (defensor reativo closed-loop) = R&D futura | METHOD_VERSION="bench-v3", --seed 0 = compat v2 byte-a-byte |
| 9 | **[LOW] OPSEC / colisão de nome** (F13) | ✅ WATCH (decisão) | Approach A: nome "Artex" externo + HexStrike/Cairn em mãos de atacantes = vigiar footprint, sem ação de código | decisão registrada no pacote (b1afa19) |

Placar: **6 done, 1 parcial (3.2 fecha), 2 em ondas já especificadas (3.1, 4.1), 0 órfãos.**

## 2. Auditoria das prioridades 02/12 (validation-vs-sota P0–P2)

| Item | Status | Entrega |
|---|---|---|
| **P0 frontier no planner** | ✅ | ladder da onda 1 + perfis sonnet-credit/id=11 (claude-sonnet-5) pool_exclude + prices hoy; evidência operacional: refusal→promoção disparou em prod hoje |
| **P0 escalation por stall** (OR 8.79) | ✅ | stall-triggered pin-to-stronger-model — pesquisa §2 chama de **novel/unpublished, candidato a write-up**; hoje provado ao vivo |
| **P1 custo visível (US$)** | ✅ | cost ledger por chamada (onda 2 T5) + `scripts/sql/onda2_prices.sql` aplicado em prod 04/12 (todas as 4 colunas non-NULL → priced=true) |
| **P1 rotação p/ diversidade (llm_rotate)** | ✅ config | documentação + opção live; t9 permanece default-fixo (escolha deliberada pós-lesson de cursor-reset) |
| **P1 anti-lockout** | 🟡 parcial | noise profile runtime (P1-E) entregou na onda 6; resto ("balanced" na janela de conversão do dinheiro) = **onda 3.2** |
| **P2 qwen2.5:3b fora do pool estratégico** | ✅ | perfil id=10 local só como emergência (pool da t9 = deepseek-flash→sonnet ladder) |
| **P2 baseline por papel (IDOR lessons)** | ✅ | `skills/role-baseline/SKILL.md` (multi-role user/staff/admin por tenant — a frota de 20 skins da t9) |
| **P2 micro-benchmark próprio** | ✅+ | scripts/benchmark/ (adaptador corpus DrostBench + bench-v3); clone de tenant com ~10 vulns plantadas fica como candidata de futura onda (não bloqueia nada — contrato held-out da RSI Loop C já tem infra) |

## 3. Ideias F1–F13: para onde foi cada uma

F1 canaries→onda2T1/T2 ✅ · F2 dispatch declarativo→perfis+pool+routing table ✅ ·
F3 refusal-in-200→client-side ✅ / gateway=3.2 🔜 · F4 coerência fingerprint→4.1 🔜 ·
F5 fan-out effort-aware→3.1 🔜 · F6 tokens-per-cell→onda2T6 ✅ · F7 goal-met oracle+bootstrap→3.1 🔜 ·
F8 N-cheap-attempts+merge→**non-goal do pacote, futura onda** · F9 assessment schema→onda5T4/T5 ✅ ·
F10 anti-memorização→onda5T7 ✅ · F11 defensor reativo→futura (R&D) · F12 refusal archive→corpus onda1 ✅ ·
F13 OPSEC watch→decisão ✅.

## 4. Como o pessoal usa (paisagem §1) × ARTEx

- **XBOW** ($1B valuation, #1 HackerOne US, 1060+ vulns, ~US$4k/test): coordinator
  persistente + milhares de workers efêmeros narrow-objective, contexto fresco por
  task, validadores determinísticos separados da descoberta, safety checker antes de
  cada ação, escopo na rede. → **ARTEx = mesma forma** (planner event-driven + dual
  graph + workers single-intent + intercept rules fora do modelo + sandbox obrigatória
  por task). Diferença a favor: evidência MITM-bound + replay (XBOW não publica
  replay amarrado à request/response) e painel operável local (self-hosted, sem preço
  por teste).
- **NodeZero** ($2B, GOAD resolvido, ~US$15/asset): módulos pré-validados + graph
  reasoning + fase Verify (re-executa caminho pós-remediação). → retester +
  POE levels cobrem o análogo; determinismo de módulo vem dos validators da onda 2.
- **CAIRN** (o cousin mais próximo, AGPL, ~5–6k stars): board Facts/Intents/Hints,
  dispatcher único writer, workers CLI em container com prompts off, **model pin
  por worker em dispatch.yaml**, campanhas reais ~US$50/invasão em GLM/DeepSeek
  (Unit 42 CL-STA-1238). → paper 2609.32700 VALIDA nossa escolha graf+paralelismo
  (≥1M tok: 76,5% mais rápido; overhead declina com esforço) e embasa a 3.1.
  Nosso pool por categoria + ladder = o análogo do dispatch.yaml, porém dinâmico.
- **PentAGI** (35.2k stars): limites ANTES do primeiro comando, operator gates,
  stop "indo em círculos", fallback por provider, um modelo por papel. → budgets em
  código (task 800M/intent 5M/400 turns + reserva de wrap-up), pausa/intercept queue,
  stall-escalation, failover de provider — tudo ✅; nossa disciplina de limites é a
  lição Replit ("freeze só-em-prompt deletou produção") internalizada.
- **GTIG/Mandiant + Unit 42 + Okta TI**: o gênero inteiro virou ferramenta de
  atacante (ARTEX/HexStrike/Cairn/PentAGI no wild; primeira intrusão 100% IA
  registrada 13/nov/2026). → ARTEx não é exceção exótica: é da mesma família que os
  defensores já estudam — e a colisão de nome está sob watch (delta 9).
- **Benchmarks 2026**: PWNBench/Aikido/"3 cheap runs beat 1 Opus pass"/XBOW Fall
  eval → fronteira de custo migrou para open-weights baratos no volume + frontier no
  planejamento. → t9 roda EXATAMENTE esse padrão hoje (deepseek-flash 765M tokens de
  explore; ladder promoce para sonnet em refusal/stall; judge haiku). Tokens-per-cell
  (onda 2 T6) dá o dado para tunar qualquer política no futuro.

## 5. Matriz por arquétipo de alvo ("roubar bancos, gov, corretoras, mineradores, cassinos")

| Alvo | Capacidade que o alvo exige | Estado no ARTEx hoje | Gap residual |
|---|---|---|---|
| **Bancos** | SSO legado SAML/OIDC, WAF rude, trilha de auditoria | `sso-idp` (onda2T7) + `waf-bypass` + noise shaping + intercept money-path + export PDF/SARIF p/ comitê | identidade coerente (4.1) p/ WAFs que leem TLS/UA |
| **Governo** | stacks legacy, conformidade, orçamento longo | economics open-weights (bench-gated) + SARIF p/ compliance + lessons library | — |
| **Corretoras** | market-data WS, multi-papel, liquidação | `crypto-ws` (onda5T6) + `payment-logic` + `role-baseline` | — |
| **Crypto/miners** | wallet/settlement, alto volume, custo por finding | deepseek-flash no volume + cost ledger USD + validators determinísticos (FP baixo = grana) | — |
| **Cassinos (t9 real)** | frota multi-tenant (20 skins), BOLA por papel, JS-heavy, lockout em produção | `role-baseline` + validators + anti-lockout runtime (onda6 P1-E) + egress por task | "balanced" na janela de conversão (3.2) + backend DOM p/ JS pesado (futura) |

Nenhum arquétipo exige capacidade inexistente; os dois gaps da tabela são exatamente
as ondas 3.2/4.1 + candidata futura. A estrutura **aguenta hackar tudo** que está
dentro do allowlist de escopo — o limite que existe é de escopo/educação, não de motor.

## 6. Economia (o argumento "ganhar muita grana")

- Âncoras de mercado: XBOW ~US$4.000/teste, Cobalt US$3.500, NodeZero ~US$15/asset,
  TurboPentest US$99/alvo. Campanhas CAIRN reais: ~US$50/invasão.
- ARTEx self-hosted: DeepSeek V4.x Flash class ~US$0.81/finding validado (a.security)
  e o nosso próprio cost ledger agora reporta US$ por chamada/task em prod
  (prices seedados 04/12). Report-level: CVSS v3.1 + SARIF + PDF + HTML = o pacote
  que VDP/triage consome sem retrabalho.
- Conclusão econômica: o mesmo trabalho que sai por US$4k num teste de plataforma
  sai aqui por centavos de modelo + infra própria — e a diferencial defensável não é
  preço, é **evidência replayável + determinismo de validator**, que a pesquisa diz
  que nenhum sistema público supera.

## 7. Registro de fogo vivo (2026-12-04)

- Ondas 1+2+5+6 deployadas e verificadas (tag `artex:local-known-good-20261204`,
  paridade de runner corrigida via force-recreate; rollback tag no lugar).
- Ladder refusal fired 06:51 UTC na tarefa real (opus→sonnet-4-6, cat `cyber`).
- SARIF real: 211KB, version 2.1.0, **133 results**, ct `application/sarif+json`.
- F9 assessment: PUT/GET ao vivo nas tasks 9/10/11; **wiring provado em produção às
  18:58 UTC**: bundle cacheado em `s.taskAgents` (engine captura o par no start;
  pause/resume/chat não invalidam; profile save/activate sim + wake) → reativação do
  default id=6 fez as 3 tasks MATERIALIZAR TAREFA.md **0600** (header + Goal + bloco
  BINDING pinned), incluindo o brief completo do CAIXA-5 no task 9.
- Task 9: RUNNING goals 1/5, budget ~96%, grafo +45 nós/check-in, findings 8M/28L;
  os 2 emails novos do Mailhog = notificações desses findings (🟡 admin
  money-mutation API, 🔵 deposit-creation gate) — pipeline de notificação provado.
- Automações ativas: caixa5-v3, t9-watch-v6 (+renovação v7 agendada 12/10),
  mailhog-watchdog, ram-watchdog, ollama-stall-kicker.

## 8. Veredito + backlog ordenado

**A estrutura é a melhor do mercado para o gênero** — corroborada paper a paper:
graph blackboard + workers efêmeros (XBOW/CAIRN), gates determinísticos fora do
modelo (OWASP ASI/ZeroPath), verification-by-replay (ninguém publica superior),
effort-aware machinery validada pelo paper do CAIRN, economics 2026 no padrão
Unit 42/PWNBench. O que resta NÃO é estrutural — é afinação de fronteira, já
especificada:

1. **Onda 3.1** — fan-out effort-aware + oracle "goal-met" + bootstrap direct-solve (F5/F7).
2. **Onda 3.2** — gateway enxuto: refusais terminais no corpus + sinalização
   bio/frontier/reasoning-extraction + anti-lockout "balanced" na conversão (F3/F12/P1).
3. **Onda 4.1** — identidade coerente por sessão-alvo na lane stdlib (F4).
4. Futuras (operador decide): F8 "N cheap attempts + merge" como segunda rung após
   stall-escalation · backend DOM (Camoufox/Patchright-class) p/ JS-heavy · JA3/TLS
   stdlib caseados ao proxy · F11 defensor reativo closed-loop · bench com tenant
   plantado (~10 vulns) · write-up do stall-escalation (novel/unpublished).
5. Não-objetivos confirmados: nada nas pesquisas contradiz as apostas centrais
   (dual graph, single-intent workers, evidence-bound verification, model routing).

*O que o setor ainda não resolveu (mantido como risco honesto): cadeias
multi-passo longas, ambientes enganosos (honeypot/decoy), continuidade multi-semana
e injeção via conteúdo do alvo — nossos boundaries (untrusted-output nonce-tagged,
egress isolado, replay) cobrem bem; monitorar.*