# Plano — onda 8: identidade de sessão em TODA a lane (E3)

Spec: `docs/superpowers/specs/2026-12-05-artex-onda8-identidade-lane-completa-design.md` (`19442ae`)
Baseline: `087c2cf` · Branch: main (consent padrão) · Ledger: `.superpowers/sdd/2026-12-05-artex-onda8-identidade-lane-completa/progress.md`
Runner de testes: `%TEMP%\opencode\t7_test.ps1 <targets> <filter>` (docker golang pinned; exit mascarado — sinal = linhas ok/FAIL).

## Task 1 — Pesquisa de flags dos bins (sem produção)

- [x] Rodar no container worker (`artex-artex-worker-1`, já up): `nuclei -h`, `httpx -h`, `katana -h`, `ffuf -h`, `dalfox -h`, `sqlmap --help` extraiendo as flags de UA/headers exatas por bin (versões pinadas do Dockerfile.worker: nuclei 3.11.1, httpx 1.12.0, subfinder 2.17.0, katana 1.8.0, ffuf 2.3.0, dalfox 3.2.4, sqlmap 1.9.9).
- [x] Subfinder: confirmar se tem flag de UA/headers (se não → tabela marca "sem suporte, passthrough de headers").
- [x] Cravar a tabela final em `docs/bin-identity-flags.md` (bin → UA flag → header flag → observações/exemplos reais do help).
- [x] Commit docs.

**Critério**: tabela completa com a flag EXATA de cada bin (grep do help salvo como evidência no ledger); nenhum chute.

## Task 2 — Env plumbing: `intercept.IdentityEnvFor` + travessia do shim

- [x] RED: `intercept/identity_env_test.go` — scope com identity → map com as duas vars (headers em base64url(JSON)); scope sem identity / sem scope → nil; headers nil → só UA var.
- [x] GREEN: `intercept.IdentityEnvFor(ctx)` exportada (lê TargetScopeFromContext; reusa AssessmentIdentity.UserAgent()/Headers()).
- [x] RED→GREEN propagação: `agent/worker.go:706` + `agent/planner.go:707` juntam IdentityEnvFor no env da Bash tool (teste: proxyenv_test.go vizinho ou novo agent/identity_env_test.go com ctx fake pinando BashEnv resultante); chat NÃO muda (pinar ausência).
- [x] RED→GREEN shim: allowlist `server/execenv_unix.go` (ou ARTEX_EXEC_KEEP) deixa as duas vars atravessarem server→executor (teste estilo execenv_unix_test.go).
- [x] Suite: `./intercept/ ./agent/ ./server/` (server filtrado nas funções tocadas se a suite full explode o timeout de 10min).
- [x] Commit.

**Critério**: env de identity chega ao container worker provado por teste em cada camada; conversation lane intocada.

## Task 3 — argv rewrite no `artex-exec-wrap`

- [x] RED: `cmd/artex-exec-wrap/main_test.go` table-driven — matriz: bin conhecido × origin permitida/barrada × UA explícito no argv × sem URL × bin desconhecido × `-l file` com origin dentro. Assert argv resultante (passthrough byte-idêntico quando deve).
- [x] GREEN: implementação no wrap lendo as vars de env (D2 tabela da Task 1 + gate D3: extração de URLs/host de argv tokens; headers set-if-absent por nome canônico; UA explícito vence).
- [x] Casos-edge: valor de header com espaço/aspas; ordem dos flags injetados determinística (append após o último arg do bin? decisão: inserir IMEDIATAMENTE após argv[0] do bin para ser visível no `exec` — documentar).
- [x] Suite `./cmd/...` (ou pacote específico) + rebuild da imagem worker no gate final cobre o caminho real.
- [x] Commit.

**Critério**: rewrite correto e conservador; todos os passthroughs byte-idênticos; testes pinam a matriz inteira.

## Task 4 — Browser lane condicional

- [x] RED: `server/sharedbrowser_test.go` — reverter/ampliar os pins de "nunca --user-agent": com identity no scope → args emitem `--user-agent <ua>`; sem identity → inalterado (passthrough atual).
- [x] GREEN: sharedbrowserArgs condiciona na identity; `server/manager.go` syncBrowserMCPProxy injeta o mesmo UA nos args do playwright MCP (teste em manager_browser_mcp_test.go / db/browser_mcp_test.go conforme o ponto de montagem).
- [x] Docs inline: D4 divergência (sem shed por hop; sessão = engagement).
- [x] Suite `./server/` (filtrada) + commit.

**Critério**: browser entrega a mesma face da sessão quando a task tem identity; comportamento atual 100% preservado sem identity.

> Nota de fechamento (ruling (d) do ledger T4): a injeção de UA no `syncBrowserMCPProxy` (playwright-MCP) ficou pra onda 9 — a row é global e UA por task exige plumagem de args por sessão; o shared browser é o portador da face enquanto isso.

## Task 5 — Fechamento da wave

- [x] `docs/scanner-user-agent.md`: mover "Shell and external tools … sit outside this phase" para cobertura (fase externa com gate de origin + precedência), referenciar `docs/bin-identity-flags.md`.
- [x] Checkboxes deste plano + ledger final (hashes reais: gates, deploy, verify, smoke, reviewer).
- [x] `scripts/gates/full_gate.ps1` (timeout 2h; sem suites concorrentes) → FULL_GATE_GREEN.
- [x] `scripts/deploy.ps1 -SkipMerge` → DONE_DEPLOY + tag known-good do dia → force-recreate se DRIFT → `scripts/verify-deploy.ps1` limpo.
- [x] Smoke: painel logado, refusals/stats HTTP200, task 9 viva, um nuclei/httpx manual no alvo da task 9 via Bash tool saindo com UA da sessão (evidência nos logs do proxy :8788 ou capture).
- [x] Reviewer final subagente (range pré-onda8..HEAD, foco nos D1-D5 + matriz do wrap) → rulings → fix pass se Critical/Important.
- [x] Commit docs finais + resposta ao usuário (rulings/deferreds).

**Critério**: onda selada com o mesmo padrão das anteriores (gate+deploy+verify+smoke+reviewer verdes).
