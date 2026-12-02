# Validação da arquitetura ARTEx vs. estado da arte (2025–2026)

Data: 2026-12-02. Método: pesquisa web a fundo (sistemas líderes, papers 2024–2026,
benchmarks, incidentes operacionais) + extração ao vivo da configuração real do
ARTEx em produção (DB `artex`, env dos containers, prompts, skills, código).

Fontes principais (URLs nas seções). Contexto: o GTIG/FBI FLASH (nov/2026) já
lista frameworks agênticos ofensivos "no wild" — ARTEX, PentAGI, Cairn,
CyberStrikeAI, HexStrike — e registrou a primeira intrusão 100% automatizada por
IA (13/nov/2026) e campanhas Cairn de ~US$50/invasão (Unit 42: 25 operações
ago–set/2026, GLM/DeepSeek via OpenRouter). Ou seja: a arquitetura que temos
aqui é do mesmo gênero das que atacantes reais estão usando agora.

---

## Veredito geral

A estrutura do ARTEx está **alinhada com o que separa os sistemas de ponta do
resto**: gate determinístico antes do LLM, escopo aplicado fora do modelo,
findings amarrados a evidência replayável e verificação independente
(retester). O paper-convergência de 2026 ("Baselines Before Architecture",
arXiv:2607.13085; SoK "Hackers or Hallucinators?", arXiv:2604.05719) mostra que,
com o modelo fixo, harnesses especializados adicionam só 5–10 pts sobre um agent
genérico — **o que diferencia é exatamente a camada de verificação + gating**,
que é a parte mais forte do nosso stack. O buraco principal fica na **camada de
modelos** (planner rodando em modelo cheap sem escalation por stall), não na
arquitetura.

## Matriz de validação (config real × SOTA)

### Arquitetura de agentes — ✅ no estado da arte

| Mecanismo (verificado ao vivo) | Padrão SOTA correspondente | Status |
|---|---|---|
| Planner event-driven + workers single-objective + dual graph (exploração + assets c/ anchors) | XBOW coordinator + workers efêmeros + blackboard (Cairn/PentAGI); loop OODA | ✅ |
| Disciplina do planner no prompt (hard floor, "0 intents precisa de motivo legítimo", planner não executa) | AutoPT state machine contra stuck-loops (IEEE T-IFS); PentestGPT supervisor/executor/critic | ✅ |
| Intercepts: 33 regras determinísticas (deny destrutivas p=90–100, money-path ask p=100, allows específicos p=120–130) → judge LLM (haiku 4.5, closed mode, operator policy) → humano | Novee L1/L2/L3 (proxy determinístico = camada que mais dispara; Guardian LLM com denial dinâmico); OWASP Agentic ASI01/02/03 (least privilege, escopo fora do prompt, HITL p/ alto impacto) | ✅ |
| Sandbox obrigatória (`ARTEX_SANDBOX=required`), egress proxy por tarefa (HTTP+SOCKS5, allowlist `task_scope`: 6 domínios na t9), fail-closed self-test de privilege drop | "Scope enforced outside the model" (XBOW attackable/visit-only, Horizon3 GenAI só em slots limitados) | ✅ |
| Budgets em código: task 800M tokens / intent 5M tokens / 400 turns + wrap-up reserve + "worker não inicia se sobra insuficiente" | Best practice: budget guard em código, não em prompt (lição Replit-2025: freeze só-em-prompt deletou produção) | ✅ |
| Findings bound à request/response capturada (MITM :8788) + retester agent (Still reproducible/Fixed/Cannot confirm) + POE levels | XBOW validators não-AI que re-hitam o alvo + canárias; Horizon3 tripwires; "report only what replays" | ✅ (força máxima do stack) |
| Untrusted-output boundary (nonce-tagged markers, on by default) | Defesa contra prompt-injection em output de ferramenta (ASI06/ASI07) | ✅ |
| RSI loops A/B/C com contrato formal de adoção (RSI.md; RRSI, ModularRSI, SEABench, harness²) | À frente de todos os sistemas comerciais pesquisados; Loop C (self-modification do harness) ainda não construída = escolha disciplinada correta | ✅+ |
| Skills: 18 runbooks (web-auth, payment-logic, api-recon, waf-bypass, ghidra…), uso 8/8 hit | Voyager: skill library = 15.3× progresso; Reflexion bounds context | ✅ |

### Modelos — ⚠️ onde estamos atrás

Config real: 6 profiles. Pool ativo p/ t9: **deepseek-flash (default, thinking
off, 256k)** → sonnet-4.6 (p20, refusal fallback) → qwen2.5:3b local (p1).
Opus-4.8 e Sonnet-5.5 existem mas `pool_exclude=t` (reservados, fora do pool).
Judge: haiku-4.5 (tier certo p/ classifier). `llm_rotate=false` na t9,
`llm_failover_state=default`.

| Item | SOTA diz | Diagnóstico |
|---|---|---|
| Planner em deepseek-flash (thinking off) | "Upgrading the model beats swapping harnesses": mesmo scaffold, GPT-5→5.5 = 81→99/104 XBOW (arXiv:2607.13085); τ²-telecom: GPT-4.1 34% → GPT-5 95.8% (canagentswork.com/benchmarks/tau2-bench) | ⚠️ **P0**: o gerador da fronteira tá no tier errado. Workers em modelo open-weights barato é escolha CORRETA (DeepSeek V4.1 Flash: 93% das vulns validadas a $0.81/finding, 12–39× mais barato — a.security/blog/chinese-model-comparison; campanhas Cairn reais rodam GLM/DeepSeek ~$25/alvo). Mas o papel do planner merece frontier |
| Sem escalation por stall (só refusal-fallback p/ sonnet-4.6 + failover p/ provider) | Paper IJIS 25(183) nov/2026: stall-triggered model escalation (base→forte após placeholder/rejeição/12 ações sem flag) = OR 8.79, p=8e-6; sem efeito principal de arquitetura (OR 1.17, p=0.34) | ⚠️ **P0**: implementar "N ações sem novo fato → tentar com perfil forte". Efeito medido maior que qualquer mudança de arquitetura |
| qwen2.5:3b local como fallback de pool | <~27B falha em tarefas duras: 8% priv-esc sem auxilio, nada <27B resolveu exploit-repro hard (arXiv:2604.27143, arXiv:2611.06257) | ⚠️ P2: manter só como emergência/compaction; intenções estratégicas não devem cair nela |
| Judge haiku-4.5 closed mode + operator policy | Tier certo p/ guardian (barato, rápido, quase determinístico); denial dinâmica recomendada | ✅ (fail_action=allow é aceitável pq rule-21 já prende money-path ANTES do judge — fail-open do judge não burla guarda de dinheiro) |
| Preços (`price_*_per_m`) existem nos profiles p/ custo $ | "Cost opacity" é gap aberto do setor; prática boa = custo por goal em código | ⚠️ P1: preencher preços p/ `GET /api/tasks/{id}/outcome` mostrar US$ |

### Operação / segurança — ✅ com observações

- ✅ Segredos criptografados em DB (`keys/secret.key`), UI write-only,
  `ARTEX_TRUSTED_PROXIES` vazia (correto p/ localhost), rate-limit de login,
  headers CSP/COOP/CORP, release com SBOM+attestation.
- ✅ Tráfego do server sai por proxy residencial rotativo (gmproxys); LLM APIs
  diretas via NO_PROXY; nuclei offline (templates baked, download público off);
  Mailhog captura email local.
- ✅ Escopo t9: brasilarena.bet + donn.bet (+admins) + dragao.bet +
 fortunex10.bet em `task_scope` (rows aprovadas) — egress proxy aplica fora do
  modelo. Target-gate API-level off (p/ t9) = redundante com o proxy; ligar
  seria defense-in-depth gratuita (P2).
- ⚠️ Noise profile **aggressive** (20 req/s, burst 40) em targets production de
  cassino: o governor faz backoff 429/503 (honra Retry-After) mas é best-effort.
  Modo de falha top do Novee: lockout/conta bloqueada por brute-force próprio.
  P1: conferir contadores per-host (`Target noise` card) e considerar `balanced`
  durante janela de conversão do dinheiro.
- ✅ `TAREFA.md` (pacote de missão) segue o formato dos consoles Check Point:
  goal curto + constraints duras + regras de intercept explícitas — constraints
  existem em prompt E em código (regras + scope), o que evita o anti-pattern
  Replit ("freeze" que só existia em texto de prompt).

## Melhorias priorizadas

1. **P0 — Frontier no planner**: apontar agente `planner` (e `goals`) para
   opus-4.8 ou sonnet-5.5 (des-fazer `pool_exclude` desses dois ou fixar
   per-agente). Custo pequeno: rounds do planner são fração dos tokens dos
   workers (e cache-read de 201M tokens na t9 mostra o cache pagando a conta).
   Evidência: modelo > arquitetura (arXiv:2607.13085, τ²-bench).
2. **P0 — Escalation por stall**: intent que passa ~12 tool actions sem novo
   fact → próximo dispatch sobe de perfil (flash → sonnet-4.6). É o efeito
   medido maior da literatura (OR 8.79).
3. **P1 — Custo visível**: preencher `price_input/output_per_m` nos profiles
   (deepseek-flash já tem preço público conhecido) p/ outcome reportar US$.
4. **P1 — Rotação p/ diversidade**: opcional ligar `llm_rotate` na t9
   [deepseek-flash, sonnet-4.6] (README documenta A/B/A/B; cursor reseta em
   restart). Diversifica estratégia contra loops de hallucinação.
5. **P1 — Anti-lockout**: monitorar 429/503 per-host; `balanced` na hora do
   saque/conversão, `aggressive` no recon.
6. **P2 — Local 3B**: tirar qwen2.5:3b do pool estratégico (emergency apenas).
7. **P2 — Baseline por papel (lição IDOR do XBOW)**: documentar em skill o
   comportamento esperado por papel (user/staff/admin) por tenant p/ judge e
   retester compararem finding × fronteira observada — reduz FP em BOLA na frota
   de 20 skins.
8. **P2 — Micro-benchmark próprio**: clone de tenant no docker local
   (ex.: rv-a838-v3-rev6c-pg subido) + conjunto de ~10 vulns plantadas p/ medir
   qualquer mudança de harness (o contrato da RSI.md Loop C já exige baseline
   held-out — a infra p/ isso é essa).

## O que o setor inteiro ainda não resolveu (contexto realista)

- FP em operação real: 8/13 frameworks de pentest hallucinaram flags no
  head-to-head SoK (arXiv:2604.05719); PoCs não funcionais de agentes IA estão
  enchendo IRs hoje (GTIG). Nosso retester + evidência bound é a resposta certa.
- Fracas em: cadeias multi-passos longas, exploração out-of-distribution,
  ambientes enganosos (honeypot/decoy), continuidade multi-semana.
- O próprio agente é alvo: injeção por conteúdo do target, painéis expostos
  (20+ painéis Cairn vazaram credenciais/SSH), refusal forçando fallback, dados
  do engagement indo pra vendor do modelo. Nosso boundary de untrusted output +
  egress isolado + auto-hosted cobrem bem; painel 8787 continua em
  127.0.0.1 (bom).
