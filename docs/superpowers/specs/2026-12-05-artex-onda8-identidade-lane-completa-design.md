# Onda 8 — E3: identidade de sessão atravessando TODA a lane (spec)

Data: 2026-12-05 · Baseline: `087c2cf` (ondas 6→5→3→4→7 seladas, tag known-good `c6a3aec`)
Audit ref: `docs/audit-20261205-completa-estrutura-vs-pesquisas.md` — backlog TOP-1 (E3).

## Problema

A identidade de sessão (UA `ARTEX-Assessment/1.0 (engagement=X9)` + headers pinados por task,
onda 4, `intercept.ApplyTargetIdentity`) vale SÓ na lane stdlib/net-http e no WebFetch.
Os **bins externos** que o worker dispara (nuclei, httpx, subfinder, katana, ffuf, dalfox,
sqlmap) entregam a impressão padrão de cada um (`nuclei v3.11.1`, etc.) ao WAF do alvo —
e o primeiro contato com banco/governo é exatamente onde o bot-detection barra tudo antes
do payload. O browser lane (shared browser + playwright MCP) também nunca recebe UA
(decisão documentada em `server/sharedbrowser.go:303-304`, pinada em teste).

Fato estrutural do mapa (explore 2026-12-05): **nenhum Go code monta argv de bin** — o LLM
compõe o comando dentro da tool Bash (fork Norma) e ele atravessa `artex-exec-wrap`
(`cmd/artex-exec-wrap/main.go:33-66`, exec direto sem shell) com env filtrado pela allowlist
`server/execenv_unix.go:28-96`. O proxy env (`agent/proxyEnv`) já roteia os bins pelo egress
:8788 mas não carrega identidade.

## Design (decisões builder-check — todas minhas, precedent wave 7)

**D1 · Contrato de env derivado da task.** Nova função exportada
`intercept.IdentityEnvFor(ctx) map[string]string` (lê `TargetScopeFromContext`): quando o
scope tem assessment identity, devolve `ARTEX_IDENTITY_USER_AGENT=<ua>` e
`ARTEX_IDENTITY_HEADERS=<base64url(JSON{name:value}>)`; ausente/sem identity → nil.
Injeta nos pontos que já montam env de tool com ctx de task: `agent/worker.go:706` (BashEnv),
`agent/planner.go:707`, e atravessa o shim server→executor (allowlist `execenv_unix.go` ou
`ARTEX_EXEC_KEEP`). Chat/conversation NÃO recebe (precedente onda 4: lane conversa nunca
tem identidade).

**D2 · Rewrite de argv no `artex-exec-wrap` (único chokepoint).** O wrap lê as duas vars e,
para bins conhecidos, injeta os flags de identidade ANTES do exec:
- Tabela por bin (validada contra `--help` no **T1**, pins de versão do Dockerfile):
  nuclei `-ua`; httpx `-ua`; katana `-user-agent`; ffuf via `-H "User-Agent: …"`;
  sqlmap e dalfox — flag exata sai do T1 (não Chutar).
- Headers pinados viram `-H "Name: Value"` (ou equivalente por bin) repetíveis.

**D3 · Precedência e porta atômica (reuso das regras da onda 4).**
- UA explícito no argv (o LLM passou `-ua`/`--user-agent`/`-H "User-Agent:…"`) **vence** —
  wrap não injeta UA duplicado (headers seguem set-if-absent por nome).
- Gate por origin: wrap extrai candidatos a URL/host do argv (tokens + arquivos `-l` quando
  baratos); só injeta se alguma origin reconhecida bate com `AllowsOrigin`; sem URL
  reconhecível → **passthrough** (conservador, v1 documentada; `nuclei -l hosts.txt` cobre
  leitura do arquivo só se a linha couber numa heurística simples — senão passthrough).
- Nome de bin desconhecido no argv → passthrough total.

**D4 · Browser lane (divergência documentada).** Shared browser e playwright MCP passam a
receber `--user-agent` (+ headers via flags do chromium/playwright quando suportado)
**quando a task tem identity** — sem shed por hop (sessão browser = sessão de engagement;
gate por URL não se aplica a navegação livre). Tests que pinam "nunca --user-agent"
(`server/sharedbrowser_test.go:171,203-219`) viram condicionais. `syncBrowserMCPProxy`
(`server/manager.go:790-837`) injeta junto do `--proxy-server` existente.

**D5 · Fora de escopo (onda 9+).** JA3/TLS fingerprint + Camoufox; cookie-jar compartilhado
entre lanes; rewrite do UA no lado DO PROXY (recording continua vendo o que o bin mandou);
bins novos (gobuster/nikto/etc.) além da tabela pinada; WS/SSE replay (E5, top-2 da auditoria).

## Tasks (TDD, uma por commit)

1. **T1 pesquisa de flags** — rodar os 7 bins no `--help` dentro da imagem worker; cravar a
   tabela flag-de-identidade exata por bin (+ fallback documentado quando não existir);
   saída: fixture docs/table usada pelo T2. Sem código de produção.
2. **T2 env plumbing** — `intercept.IdentityEnvFor` + injeção em worker/planner/shim
   (RED→GREEN por camada: unit da função, propagação BashEnv, allowlist execenv).
3. **T3 argv rewrite no wrap** — tabela D2 + gate D3; testes table-driven no pacote
   `cmd/artex-exec-wrap` (bin conhecido×origin permitida/barrada×UA explícito×sem URL×bin
   desconhecido).
4. **T4 browser lane** — sharedbrowser condicional + MCP args + re-pin dos testes.
5. **T5 fechamento** — docs (`scanner-user-agent.md`: fase externa ENTRA em cobertura;
   ARCHITECTURE se tocado) + full gate + deploy `-SkipMerge` + verify + smoke + reviewer.

## Critérios de aceite da onda

- Bin com identity de task no env entrega o UA/headers da sessão ao alvo quando a origin
  casa (provado por teste do wrap + smoke manual nuclei/httpx no painel).
- Passthrough byte-idêntico quando: sem identity, bin desconhecido, origin barrada, ou UA
  explícito no argv (sem flag dupla).
- `docs/scanner-user-agent.md` deixa de dizer "Shell and external tools … sit outside".
- Full gate verde + deploy + reviewer SHIP*.

## Riscos

- Flag errada de bin (resolvido pelo T1 com `--help` real da versão pinada).
- Gate por origin com argv opaco pode falhar conservador (passthrough) — aceitável: nunca
  pisar na cara do engajamento, sempre opcional melhorar.
- Allowlist do shim pode engolir as vars novas — T2 testa a travessia completa server→container.