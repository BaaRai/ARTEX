# Auditoria de capacidade — ARTEX vs arsenal de caça (onda 19, 2026-12/08)

Pergunta do operador: **"o Artex é capaz de hackear tudo com IA? Bancos, governos, corretoras, mineradores, cassinos — a arquitetura é foda igual às pesquisas?"** Resposta em três cadeiras medidas nesta mesma noite: inventário do repo (linhas lidas, não estimadas), radiografia do runtime (containers/DB/métricas reais) e comparação com o arsenal de caça usado nas hunts da casa. Este doc fecha a série que começou em `audit-20261204-artex-completo-vs-pesquisas.md`.

## 1. Radiografia do runtime (medido 08/12 ~17:30Z)

- **12 containers**, todos os principais `(healthy)`; `level=error|panic` em 3h = **0**.
- Migrations até **0038**; tasks: 6 done · 1 timeout · 3 created/paused; 3 arquivadas; 240 assets; 71.060 activity rows; 38.940 llm_records; 7.681 decisões no ledger.
- **Como o pessoal usa (os números que importam):**
  - **workhorse-deepseek carrega 37.329 das ~39k chamadas (96%)** + judge-fast 1.518 → o funil econômico funciona: a hunt roda no lane barato e o judge decide caro. opus-main = 35 chamadas (sem crédito — travado pelo operador).
  - Task viva (12): 3.421 chamadas / 129M tokens in — alvo grande, grafo 2.541 nós vivos.
  - Intercept: **13.506 decisões — allowed 12.200 (90%) / denied 413 / timeout 893**: o gate aprova o fluxo normal e barra o destrutivo, exatamente o desenho.
  - Findings acumulados: **102 = 85 low / 15 medium / 2 high / 0 critical** — a barra a subir.
  - Painel vivo: 9 agentes custom, 589 conversas, 37.897 atividades de conversa, 59 regras de visibilidade de skill, 2 triggers. Operação solo (users=1).
  - `/api/metrics`: 19 famílias prometheus-text em produção.

## 2. Inventário da arquitetura (medido no repo)

- **135.745 linhas de produção Go** em 40 dirs de pacote; 25 pacotes no registro canônico (`ARCHITECTURE.md`), orçamento somado 137.850 → **folga de 3,8%**, todos os Δ dentro do ratchet ±500 (`TestPackageBudgetRatchet`). O monólito não é emaranhado: é *modular e grande* — server/db/agent no topo, 20 pacotes de 400-3k linhas cada um com um trabalho só.
- **~328 registros de rota** (305 em `routes.go` + finding_traffic 7 + browser_api 5 + side_questions 11) em **40 grupos de domínio**, todas com permissão explícita gravada (`p==0` → panic no boot). Auth JWT com chave fora do data dir, bcrypt com pwdVersion. Perms hoje = Public/Authenticated (papéis finer-grained AUSENTE por design — produto single-operator).
- **Toolbelt pinado por SHA256**: nuclei+templates v10.5.1 baked, httpx, subfinder, katana, ffuf, dalfox, sqlmap, bbot, hydra/john/hashcat/ncrack/sshpass, psql/mysql/redis-cli, Playwright/Chromium headless, impacket/scapy/ssh-audit na imagem principal, e `nmap` próprio que passa pelo proxy da task. Nada instala em run-time.
- **Pipeline**: goals → planner (intents como nós auditáveis) → workers (intercept gate + egress governor + PinnedDialer) → facts no grafo → findings dedup com recibo de tráfego → prove_goal → task completa. SteerBox corrige no meio da run.
- **Skills do agente**: 22 SKILL.md (a verdade medida; ARCHITECTURE.md diz 20 = doc atrasado). Injeção elegante: visibilidade vem do DB → load confinado symlink-safe → **um único meta-tool `Skill`** → índice names-only no system prompt (teto 1200 chars). 9 semeadas por default para worker/pentest.

## 3. ARTEX vs arsenal de caça da casa

Mapeamento classe-a-classe ( Arsenal = as ~45 skills hunt-* da sessão; ARTEX = prompts Go + 22 skills + validadores determinísticos + knowledge pack attack/cwe/wstg ):

| Classe | ARTEX tem? | Onde / veredicto |
|---|---|---|
| IDOR/BOLA/BFLA | ✅ forte | api-security + role-baseline (matriz tenant×role antes de alegar) + payment-logic; vocabulário nos prompts Go |
| SSRF | ✅ | constraints.go + api-security/codeaudit; validator determinístico próprio |
| XSS/SQLi/SSTI/traversal | ✅ | validators/classes.go fixa 7 classes determinísticas — o slice mais duro do arsenal está aqui |
| Money/business logic | ✅ forte | payment-logic + classe `money` com validator + regra built-in `money write` no gate |
| ATO | ✅ | promptcatalog ("chain into account takeover…") + worker.go:332 + web-auth |
| Auth/JWT/OAuth/SAML/OIDC | ✅ | sso-idp + web-auth + api-security (JWT/OAuth/metadata/redirects) |
| WebSocket/crypto-money | ✅ | crypto-ws (frames, replay de assinatura, order books) — raro no mercado |
| WAF/CDN bypass | ✅ | waf-bypass (uma dimensão por vez + ledger do que passou) |
| Recon (subdomínio/API/APK) | ✅ | bbot-recon + api-recon + apk-hunt |
| Nuclei/rede | ✅ | nuclei-scan com disciplina "match ≠ finding" |
| RE de binários/patch | ✅ **e o arsenal da casa NÃO tem** | ghidra + rea + patch-diff + edr-bypass-re |
| Prompt injection/LLM safety | ✅ | ADR-001 boundary nonce-tagged + anti-injeção em toda descrição MCP |
| **CSRF dedicado** | ⚠️ ausente | não grepou; CORS existe mas é a classe irmã |
| **HTTP smuggling** | ❌ AUSENTE | classe clássico do arsenal, sem skill nem validator |
| **Host header** | ❌ AUSENTE | reset-link poisoning/caching sem playbook próprio |
| **Cache poisoning dedicado** | ⚠️ parcial | citado em promptcatalog/knowledge, sem skill |
| **Race condition dedicada** | ⚠️ parcial | idem — citado, sem technique sheet |
| **LDAP/XPath, NoSQL, cloud/K8s/CI-CD, frameworks (Laravel/Spring/.NET)** | ❌ AUSENTE | o arsenal tem 15+ skills assim; ARTEX cobre web-APP, não infra-alvo |
| MFA | ⚠️ só na skill web-auth | não está nos prompts Go (worker pode não lembrar sem a skill carregada) |
| XXE/prototype pollution/subdomain takeover | ⚠️ skills-only | presentes onde a skill abre, ausentes no always-on |
| Evidência/prova | ✅✅ | finding-evidence + receipt de tráfego MITM — **o arsenal da casa prova com screenshot; o ARTEX prova com byte capturado** |
| Orçamento/economia | ✅✅ | cost-ledger + profile pool — o arsenal não tem isso |
| Isolamento/gates | ✅✅ | sandbox uid-drop + intercept ledger — estrutural, não dá pra copiar em prompt |

**Leitura honesta:** onde o alvo é uma *aplicação web com dinheiro* (o caso dos cinco alvos pedidos), o ARTEX está no mesmo patamar do arsenal — e em prova/estrutura/isolamento está **acima**. Onde o alvo é *infra* (cloud, K8s, AD/LDAP, framework-específico, smuggler-level HTTP), falta camada: são skills de alvo-esperto, e o ARTEX hoje é generalista web-first.

## 4. Os cinco alvos pedidos, um por um

- **Bancos**: payment-logic + money validator + crypto-ws + role-baseline = a classe inteira já nomeada. Falta só rede (crédito Anthropic p/ CVSS). Veredicto: **preparado**.
- **Corretoras**: idem banco + ws/order books; API-heavy → api-security + shadow-API-like recon via api-recon. **Preparado**.
- **Casinos**: money/bônus/KYC/IPN cobertos por payment-logic; waf-bypass para o CDN de bet. **Preparado**.
- **Governos**: superfícies estranhas (SOAP/WSDL/XXE, PDFs, acessibilidade velha) — api-security cita SOAP; XXE existe só dentro da skill. **Parcialmente** — semente G2 abaixo.
- **Criptomineradores**: wallet mining, pools, dashboards Grafana/nodes expostos, RPC público — cloud/IAM/misconfig exposto é fraqueza geral; miners são painéis + RPC + stats. **Parcialmente** — semente G6 (target-expert skills).

## 5. Veredicto

**A máquina é foda; o cérebro é foda; a biblioteca é o gargalo.** Engine (sandbox, gates, evidência, economia, gráfico auditável) = top de linha medido. Profundidade por classe de falha = boa onde importa (web+money), rasa em infra-alvo. Barreira imediata do "roubar bancos": **crédito Anthropic** (0 critical até hoje é consequência) e **operador apontando o alvo** — a arquitetura waits para ser usada.

## 6. Sementes da onda 20+ (ordenadas por valor)

1. **G2 — validadores determinísticos para XXE, open redirect e cache poisoning** (classes.go tem 7; cada nova classe tira decisão do LLM e coloca probe). Barato, mensurável.
2. **G6 — 3-5 skills de alvo-esperto**: `http-smuggling`, `host-header`, `cloud-k8s-misconfig` (cobre as três maiores ausências do matrix).
3. **G1 — semear skills no planner** (hoje planner recebe ZERO; o índice names-only já existe no prompt dele — ligar a semente é config).
4. **G3 — docs não mentem**: ARCHITECTURE.md atualizado (rotas 328 não "~300"; skills 22 não 20; registrar exportverify/cmd-artex-nmap/archivestore/cvss no package register — todos ≥300 linhas e ausentes).
5. **G4/G5 — higiene**: criar o `interactive-shell-design.md` citado 2× pelo código; varrer 45 `tmp_*` soltos na raiz + o `.exe` commitado.

Feito nesta janela antes do doc: **error boundary raiz** (`web/src/app/error.tsx`, commit `fca05537` — rota quebrada agora mostra a cara do ARTEX + paridade i18n verde nos 5 dicionários; entra no próximo deploy).

*Metodologia: dois subagentes mediram (inventário do repo + radiografia do runtime); todas as comparações acima citam arquivo/linha ou query. Sem número sem ledger.*