# ARTEX operations

## 1. Startup

Docker (recommended):

```bash
cp .env.example .env          # set POSTGRES_PASSWORD and ARTEX_RUNNER_TOKEN; optionally an LLM key
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d
docker compose logs artex | grep "Setup token"
```

The `--profile build-only` build is required: `artex-worker` and `artex-egress-proxy` are
build-only services the runner instantiates per task, and a plain `docker compose up -d --build`
skips them (the first task then fails with `No such image: artex-egress-proxy:local`, #900).

Open `http://localhost:8787`. The first visit to `/setup` asks for the one-time setup
token printed at startup (`[auth] no admin password is set. Setup token for the /setup
page: ...` in `server/auth.go`).

From source (no embedded UI):

```bash
go run ./cmd/artex                       # backend only, 127.0.0.1:8787
cd web && npm run dev                    # UI on :5173, /api proxied to the backend
# or: ./dev.sh                           # both, plus the traffic proxy on :8788
```

The process prints one `[config] snapshot {...}` line at startup. It is the authoritative
record of the effective configuration: config path, DSN source and **redacted** DSN,
data/skill/key directories, listen address, proxy, noise profile, untrusted-output
boundary and trusted proxies. No password or token value is ever logged there.

## 2. Configuration precedence

| Setting | Resolution order | Code |
| --- | --- | --- |
| Config file | `ARTEX_CONFIG` → `./config.json` → `config.json` next to the binary | `config.Path` |
| PostgreSQL DSN | `ARTEX_PG_DSN` → `ARTEX_PG_HOST` / `ARTEX_PG_PORT` / `ARTEX_PG_USER` / `ARTEX_PG_PASSWORD` / `ARTEX_PG_DBNAME` / `ARTEX_PG_SSLMODE` → `database.dsn` → assembled `host/port/user/password/dbname` | `config.PostgresDSN` |
| Skill directory | `ARTEX_SKILL_DIR` → `skill_dir` → `<binary dir>/skills` | `config.SkillDir` |
| JWT / secret key directory | `ARTEX_JWT_KEY_DIR` → `<binary dir>` (never the browsable data dir) | `config.KeyDir` |
| Secret encryption key | `ARTEX_SECRET_KEY` → `<key dir>/secret.key` → newly generated key file | `db.InitSecrets` |
| Noise profile | `ARTEX_NOISE_PROFILE` (`off` default; `quiet`, `balanced`, `aggressive`), also settable in UI | `egress.ProfileFromEnv` |
| Untrusted-output boundary | on by default; `ARTEX_UNTRUSTED_BOUNDARY=0\|false\|off\|no` disables it | `agent/untrusted_boundary.go` |
| Trusted proxies for login rate limit | `ARTEX_TRUSTED_PROXIES` (comma-separated IPs/CIDRs; empty trusts none) | `server.ParseTrustedProxies` |
| Target user agent | `ARTEX_TARGET_USER_AGENT` (applied by non-`off` noise profiles) | `egress.ProfileByName` |
| Budgets | `ARTEX_TASK_BUDGET_TOKENS` / `_TURNS`, `ARTEX_INTENT_BUDGET_TOKENS` / `_TURNS` | `agent/budget.go` |
| Live model judge test | `ARTEX_REVIEW_LIVE_CONFIG` (opt-in integration test only) | `server/intercept_review_test.go` |
| Gate-constant threshold | `ARTEX_GATE_CONSTANT_N` (2–100, default 5): N identical probe responses confirm a "constant endpoint" fact | `agent/gate_constant.go` |
| Sweep-loop threshold | `ARTEX_SWEEP_LOOP_N` (≥ gate threshold, ≤200, default threshold+3): consecutive repeats that mark a sweep loop | `agent/gate_constant.go` |
| Fingerprint extra probes | `ARTEX_FINGERPRINT_PROBES` (`on`/`off` override; default auto-enables only for CTF/console-style goals) | `server/target_fingerprint.go` |
| Capability strict mode | `ARTEX_CAPABILITY_STRICT=1` turns proof-of-capability enforcement strict for findings | `agent/capability.go` |
| LLM streaming | `ARTEX_LLM_STREAM` (`false`/`0`/`off` switches providers to non-streaming; streaming is the default) | `agent/provider.go` |
| Egress audit log path | `ARTEX_EGRESS_LOG_PATH` (JSONL audit log for `artex-egress-proxy`; task sidecars set `/audit/egress.jsonl` inside the sandbox) | `cmd/artex-egress-proxy/main.go` |
| Shared-browser binary | `ARTEX_BROWSER_EXECUTABLE` (explicit Chromium executable for the shared browser lane; unset = newest found on the system) | `server/sharedbrowser.go` |
| Sandbox capture chain (panel net) | `ARTEX_MAIN_NET` (network shared with the panel container so sidecars resolve its DNS name; set by both compose presets) | `sandbox/docker.go` |
| Sandbox capture chain (parent proxy) | `ARTEX_CAPTURE_UPSTREAM` (e.g. `artex:8788`: sidecars tunnel every dial through the panel MITM proxy so worker traffic keeps landing in the traffic store; fallback to direct dials when the parent is down) | `cmd/artex-egress-proxy/main.go` |
| Retention: llm_records | `ARTEX_RETENTION_LLM_DAYS` (default 14): age after which metadata-only rows (every payload column NULL) are pruned by the panel's own ticker; 0 disables | `server/retention.go` |
| Retention: intercept_pending | `ARTEX_RETENTION_INTERCEPT_DAYS` (default 30): age after which decided rows are pruned; pending rows never are; 0 disables | `server/retention.go` |
| Retention: transcripts | `ARTEX_RETENTION_TRANSCRIPT_DAYS` (default 90): age of the last write after which `conv-*.jsonl` files are removed; an appended transcript refreshes mtime; 0 disables | `server/retention.go` |
| Retention: activity | `ARTEX_RETENTION_ACTIVITY_DAYS` (default 30): age after which exploration activity rows are pruned; 0 disables | `server/retention.go` |
| Retention: conversation_activities | `ARTEX_RETENTION_CONVERSATION_ACTIVITIES_DAYS` (default 30): same window for conversation activity rows; 0 disables | `server/retention.go` |
| Retention: decision_ledger | `ARTEX_RETENTION_DECISION_LEDGER_DAYS` (default 180): the money-trail, kept long; 0 disables | `server/retention.go` |
| Retention: side_question_sessions | `ARTEX_RETENTION_SIDE_QUESTION_DAYS` (default 45): prunes task-less sessions and sessions of terminal tasks (`done`/`timeout`); sessions of an alive task survive however old, because they are resumable working memory — deliberately INCLUDING `failed` tasks (a failed run revives through a human goal) and archived-while-running stubs (archiving keeps the row in `tasks` until hard-delete; a restore resumes it). `created_at` exists since migration 0037 — pre-existing rows age from the deploy forward, so the first prune of old history bites only after a full window; 0 disables | `server/retention.go` |
| Retention: cadence | `ARTEX_RETENTION_INTERVAL_HOURS` (default 24): ticker period of the prune job; 0 keeps the one-shot boot prune and disables ticking | `server/retention.go` |

Agent profiles, providers, notifications and other runtime settings live in the database
and are edited in **System → LLM / Settings / Notify**, not in `config.json`.

## 3. Backup and restore

```bash
scripts/backup.sh                       # database dump only, 14 rotations
scripts/backup.sh --with-data --keep 30 # also archive the data/ bind mount
```

The dump runs inside the `postgres` compose service, so no host `psql` is needed. Restore into an empty database:

```bash
gunzip -c backups/artex-db-<ts>.sql.gz | docker compose exec -T postgres \
  sh -c 'exec psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"'
```

Back up the key directory as well: without it, JWTs cannot be verified and sealed
secrets cannot be decrypted. Keep it outside the database backup but under the same
access controls.

**Restore drill** (cadência mensal; último em **2026-12-08**): `backups/artex-db-20261206T161118Z.sql.gz` (3,66 GB) → banco scratch vazio via `gunzip -c | psql -v ON_ERROR_STOP=1 -q` — **exit 0 em 4.715 s (~79 min)**. Conferência contra o vivo: `tasks` 10 = 10 ✓, `decision_ledger` 7.380 ≤ 7.644 (o vivo cresceu desde o dump), `llm_records` 65.382 ≥ 38.816 (a retenção podou o vivo depois), `schema_migrations` 32 ≤ 36, 74 tabelas ≤ 78, DB 7,23 GB. O primeiro drill do dia morreu no ~90% do COPY por engano do operador de plantão (sessão ativa confundida com resíduo); o número acima é do rerun completo. Manter a cadência viva até dois drills consecutivos limpos antes de relaxar.

Schema migrations are forward-only (`db/migrations/`, rules in `db/db.go`): there are
no down migrations. An older binary refuses to start against a database that has a
migration it does not ship. To roll back an upgrade, take a dump before upgrading,
then restore that dump into an empty database and start the previous release.

When rehearsing a restore with v0.7.0, keep the ARTEX server stopped if the restored
tasks and integrations must stay idle. This release has no read-only console mode.
During startup the server starts the scheduler, restores eligible tasks,
and starts tool discovery for enabled MCP servers with an empty tool cache.
To verify saved records without starting this work, inspect the restored PostgreSQL
copy in a read-only transaction.

## 4. Key rotation

- **`jwt.key`** — signing key for the 7-day HS256 session tokens. Replacing it
  invalidates every existing session; all users must log in again. Existing key files
  are never overwritten by startup (`loadOrCreateJWTKey`).
- **`secret.key`** (or `ARTEX_SECRET_KEY`) — AES-256-GCM key for API keys, MCP env,
  task credentials and captured auth headers. Startup never overwrites an existing key.
  If it changes, values sealed under the old key cannot be decrypted (the code returns
  an error rather than leaking ciphertext as plaintext). Re-enter those secrets in the
  UI, or keep the previous key available until the migration is complete.

Plan a short maintenance window for either rotation.

## 5. Diagnostics and local verification

- `GET /api/health` — liveness, build version and provider health.
- `GET /api/metrics` — prometheus-text escrito à mão (ADR-004): build info, tamanho das
  tabelas sob retenção, refusals de 24h e fila/custo/engine da task ativa. Consumidor até
  existir scraper: `curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8787/api/metrics`.
- `GET /api/logs`, `GET /api/logs/stream` — live backend log sink; the UI shows it under
  **System → Logs**. The startup snapshot line is here too.
- `scripts/verify.sh` — reproduces the CI checks locally (gofmt, build, vet, tests,
  web type-check and unit tests, shellcheck, python checks). `--full` adds `-race` and
  the web static build; `--go-only` / `--web-only` narrow the run.
- `./scripts/backup.sh --help` — backup options.

When Postgres is not configured, database-dependent tests skip themselves; that is
expected. Set `ARTEX_PG_DSN` to run them. CI uses `go test -p 1 ./...` because test
packages share a Postgres service and use suffixed per-package databases
(`SuffixTestDatabase`).

## Rotating `jwt.key` and `secret.key`

Run `scripts/rotate-secrets.sh` whenever key material may have been exposed (for
example after running unisolated or after an incident):

```bash
# With PostgreSQL (re-encrypts all enc:v1:* rows and bumps auth.password_version atomically):
ARTEX_PG_DSN="$ARTEX_PG_DSN" scripts/rotate-secrets.sh --key-dir ./keys

# Inside Docker Compose:
docker compose exec artex /app/scripts/rotate-secrets.sh --key-dir /app/keys --dsn "$ARTEX_PG_DSN" --artex-bin /app/artex
docker compose restart artex
```

What the script does:
1. Tightens `--key-dir` to `0700` and stages new `jwt.key` and `secret.key` files
   in the same directory with `umask 077` (`0600`).
2. Re-encrypts every sealed column and secret setting in PostgreSQL from the old
   `secret.key` to the new `secret.key` and increments `auth.password_version`
   inside a single database transaction **before** moving `secret.key` into place.
   If the database transaction fails, neither key file changes.
3. Atomically replaces `secret.key` and `jwt.key` via `mv` and `fsync`s the directory.
4. Invalidates all existing JWT sessions (both by replacing `jwt.key` and by
   incrementing `auth.password_version`). Restart ARTEX immediately afterwards so
   the running server loads the new keys.

## 6. RAM watchdog (onda 6)

The Docker Desktop WSL2 VM shares host RAM and cannot page; under parallel test
load the host has OOM-rebooted. A silent host-side automation runs
`scripts/ops/ram_watchdog.ps1` every 10 minutes:

- Free RAM < 1.0 GB → logs `LOW`; < 0.5 GB for two consecutive runs → kills every
  container whose IMAGE name starts with `golang` (anonymous test-leg containers
  only; compose services are never touched).
- State: `%TEMP%\opencode\ram_watch.state` (`{"lowSince":"<iso|null>"}`);
  log: `%TEMP%\opencode\ram_watch.log` (last 200 lines); one status line per run.
- `-ForceFreeMB <n>` simulates a free-RAM reading for drill runs; `-NoKill` logs
  the decision instead of killing.
- Drill: `pwsh -NoProfile -File scripts\ops\ram_watchdog.ps1 -ForceFreeMB 400 -NoKill`
  then a second identical run to cross the 2-consecutive threshold.

## 7. Host-side services and disk retention (onda 6)

- Panel token lives in `%TEMP%\opencode\artex_token.txt` (re-login with the
  operator credentials if it 401s). Ops scripts live in `scripts/ops/` and gate
  legs in `scripts/gates/` — this is now the canonical location for both (the
  `%TEMP%` copies are historical).
- **Known-good image retention:** keep only the 3 most recent
  `artex:local-known-good-*` tags. After each deploy, delete the oldest once the
  tag count exceeds 3 (`docker rmi artex:local-known-good-<oldest>`).
- **Logs de gate/deploy em `%TEMP%\opencode` são descartáveis** (regra da casa desde a onda 17): os números que importam vivem no ledger (`docs/audit-20261206-pos-onda10.md`) e no CHANGELOG; manter só os logs mais recentes e podar o resto sem dó. A pasta já acumulou ~30 arquivos de ondas mortas (gate4…gate16, deploy5…7).
- **Imagens além dos known-goods** (regra mecânica da onda 18): imagem só morre quando (a) não é uma das 3 tags known-good mais novas, (b) nenhum container — vivo ou morto — referencia seu ID, (c) nenhum compose referencia sua tag/digest, e (d) não é ferramenta de projeto declarada (ollama, mailhog, gophish, ghidra, node-dos-MCP-servers). Aplicado em 08/12: python:3.12-alpine, alpine:3.20, alpine:latest, curlimages/curl e a tag velha postgres:16-alpine (o container roda o digest-pin `f2f9872…` da compose) saíram — **~0,56 GB**. O "reclaimable" remanescente (~19,5 GB) **não é lixo**: é a profundidade de rollback (known-goods 20261207 + 20261207b = 16,95 GB, taggeadas e paradas por regra) + cache de build retido pela regra do gate. Cortar known-goods pra menos de 3 é decisão de risco do operador, não do prune.
- **Periodic prune:** when `docker system df` shows reclaimable > ~5 GB, run
  `docker builder prune -f` and `docker image prune -f`. The build cache has
  grown >22 GB before an onda 6 cleanup reclaimed ~7.5 GB.
- Do not delete the currently deployed tag (see `scripts/verify-deploy.ps1` step 7
  parity checks) or any image in use by a running container.

## 8. Norma fork no build hermético (`third_party/normodl`, onda 3/4)

O go.mod aponta `replace github.com/Autumn-27/norma => github.com/BaaRai/Norma vX`.
O host de ops autentica como `royalvittamatriz`, que tem **READ** em `BaaRai/*`
(`gh repo view … --json viewerPermission`) — tags novas podem existir só LOCALMENTE
e o buildkit (que busca do GitHub/proxy, sem acesso ao `artex-gocache`) morre com
`unknown revision v0.4.14`. Remédio: a entrada `@v/` semeada do módulo vive em
`third_party/normodl/` e cada Dockerfile com comandos go faz
`COPY third_party/normodl /go/pkg/mod/cache/download/github.com/!baa!rai/!norma/@v/`
antes do primeiro `go mod download|build` (Dockerfile, .runner, .worker,
.egress-proxy).

**Atualizar o fork:** bumpar o replace → `go mod tidy -e` (o `-e` é obrigatório:
`web/node_modules` estoura o scan do tidy no mount) → re-semear via container:

```
docker run --rm -v <repo>:/art -v artex-gocache:/go golang:<pin> sh -c \
  'mkdir -p /art/third_party/normodl && cd "/go/pkg/mod/cache/download/github.com/!baa!rai/!norma/@v" && cp vNEW.info vNEW.mod vNEW.zip vNEW.ziphash /art/third_party/normodl/'
```

(zip prefixado com `github.com/BaaRai/Norma@vNEW/` — repo-case SEM escape;
`git archive --prefix` no clone local gera exatamente isso.) **Gotchas:** o
alvo do `go mod download` é sempre `github.com/Autumn-27/norma` (o caminho
require — com `replace`, o BaaRai não é "known dependency"); apague as linhas
`BaaRai/Norma` do go.sum antes de re-semear para o go regravar os hashes do
zip novo (`GOPRIVATE='github.com/BaaRai/*' GOPROXY=off GOSUMDB=off`); o
`ziphash` NÃO vai pro repo (o go o recalcula). Confira a tag antes de arquivar:
`git rev-parse vNEW^{commit}` tem que ser o commit do fork — a primeira vez a
tag ficou no commit pai e o seed veio sem os hooks. Quando o operador der
WRITE em `BaaRai/*`, `git push origin main --tags` passa a funcionar e o
semeado continua valendo como offline-fallback.

**Seed no host de dev (Windows):** Docker/CI semeiam via COPY, mas um checkout
novo roda `go build ./...` VERMELHO até o module cache local ter as entradas —
copie uma vez por máquina:

```powershell
$dst = Join-Path (go env GOMODCACHE) 'cache/download/github.com/!baa!rai/!norma/@v'
New-Item -ItemType Directory -Force $dst | Out-Null
Copy-Item third_party/normodl/* $dst
```

(Sem `.ziphash`: o proxy `file://` e o build a partir do zip bastam — verificado
no reviewer da onda 4; o go recalcula o hash.)

## 9. CVP Defense Access — regras de chave/antrópico (até 15/dez/2026)

Grant individual emitido 13/nov (portal.anthropic.com → Cyber Verification Program). Requisitos que afetam a operação:

- **Chaves API estáticas**: até o cutoff (15/dez) vale no máximo UMA chave, em secret store, sem share/código, **rotacionada ≥ a cada 7 dias**; a partir do cutoff chaves estáticas/long-lived param de acessar o modelo (OAuth p/ superfícies app; WIF p/ workloads onde houver). A ANTHROPIC_API_KEY do engine entra nesse regime — anotar a data da última rotação ao trocar.
- **MFA anti-phishing** na conta até 15/dez: passkey/chave FIDO2/smartcard (SMS, código de app e magic-link NÃO valem); login via Google/IdP equivalente.
- Tráfego retento/monitorado (zero-data-retention indisponível p/ individuals) — sem impacto ARTEX.
- Lembrete armado: automação wif-cvp-1213-reminder (13/dez 09:00 BRT).

## 10. Notas operacionais medidas (onda 13)

Fatos que a auditoria de operação mediu no host e que mudam runbook — cada linha tem o número dela.

- **`intercept_pending` mora no banco `artex`**, não em `artex_intercept` (homônimo de schema legado, 0 linhas). Toda query de operação/ledger precisa apontar para o banco certo — as automações que liam o homônimo reportavam "0 pendentes" com 13.248 linhas na frente (11.943 allowed / 893 timeout / 412 denied).
- **Pin da imagem Go**: `scripts/pins/go-image.txt` é a fonte única. Bump = editar esse arquivo; os harnesses leem, e `server/repo_hygiene_test.go` falha se um Dockerfile/compose/ps1 divergir do pin (o digest estava copiado à mão em 8 lugares).
- **`EGRESS_MODE` precisa chegar ao container do painel.** O `.env` diz `enforce` e o guard recebe, mas sem a variável no ambiente do artex o boot imprimia "EGRESS ENFORCEMENT IS OFF" — warning falso. Já corrigido no compose; lembrar ao recriar override local.
- **Backup semanal**: automação `artex-db-backup-semanal` (cron `0 4 * * 0` America/Sao_Paulo) chama `scripts/backup.sh`, que já tem rotação `--keep 14`. Antes dela ninguém chamava o script: existia um único backup inaugural, `backups/artex-db-20261206T161118Z.sql.gz` (~3,75 GB, `gzip -t` validado).
- **`t9-watch-v6` expira ~10/dez** (check-in da task 9/Caixa-5): renovar antes disso ou o cron para de rodar em silêncio.
- **Distro WSL quebrada**: `Ubuntu` falha com `ERROR_PATH_NOT_FOUND` no `ext4.vhdx`; só `docker-desktop` roda. Por isso os legs de gate usam o binário do Docker, e o buildvet tem leg ext4 próprio (bind mount 9p é o gargalo).
- **Espaço**: `docker system df` mostrava 36,27 GB de imagens (5,53 reclaimable), 36,01 GB de build cache (10,15) e 2 dangling de 8,51 GB — ~15,7 GB recuperáveis. Rodar o prune **depois** do gate final: a cache acelera o próximo gate. Feito no fechamento da onda 13: **10,76 GB** de cache + 173,9 MB de dangling recuperados, known-good podado para as 3 tags mais novas, C: com 590,3 GB livres.
- **Parity de imagem não se assume**: depois do deploy #5 o `docker compose up -d` reportou "Container … Running" para os três serviços e o verify mostrou `runner_image_parity=DRIFT` (+ painel/worker rodando imagem antiga). Só o `--force-recreate` alinhou. Rotina: deploy → `verify-deploy.ps1` → se DRIFT, `docker compose -f docker-compose.yml -f docker-compose.egress.yml up -d --no-deps --force-recreate artex artex-runner artex-worker`.
- **`config.json` do host** é estado local (não está no git) e hoje guarda uma entrada `task_user_agents` da task 9 arquivada; todo boot avisa `task ID 9 is unavailable, ignoring its entry`. Aviso benigno — apagar/migrar é decisão do operador.
- **Boot frio do painel pode levar ~5 min após rebuild grande** (onda 12, deploy #4): `PrepareExecPrivilege` → `shareRunDirs` caminha `data/tasks/*` (milhares de entradas) via 9p; com a cache do Docker Desktop fria o `ReadDirent` pendura minutos sem log nenhum — o processo fica dormindo SEM listener e SEM conexão PG, o que parece hang mas não é. Um container NOVO com o mesmo bind lê rápido (a patology é da sessão de mount do container velho). Runbook: esperar ~5 min antes de Recreate/restart; se precisar de diagnóstico, `kill -QUIT <pid>` despeja o stack e o supervisor re-subo sozinho.
- **Automações que morrem com a sessão autorizadora**: `ollama-stall-kicker` (ação `shell`) ficou `paused` com `lastOutcome=failed` e `lastOutput="The session that authorized this command no longer exists"`. Recriar resolve — mas note a assimetria: ação `shell` morre junto com quem a criou, ação `prompt` sobrevive porque só tem um alvo de sessão. Ao recriar, copie o comando verbatim (`automation.list` → `action.command`).
- **Check-in da caixa viva é `artex-caixa-checkin-v4`** (cron `51 */2 * * *` America/Sao_Paulo): lê a task viva da API em vez de fixar um id, consulta o banco `artex` (não o homônimo `artex_intercept`) e roda `scripts/ops/checkin9.ps1` do repo. A v3, que fixava a task 9 arquivada e o banco errado, foi apagada.
- **Publicação no GitHub**: o base `BaaRai/ARTEX` devolve 403 para `royalvittamatriz` (token tem escopo `repo`; falta write no repo). O fork `royalvittamatriz/ARTEX` aceita push — `git push fork main` mantém o trabalho publicado. O PR de sync (#1091, onda 14) foi **fechado sem merge** em 07/12 10:55Z; a unificação das linhas aconteceu na onda 16 por merge direto de `origin/main` na main local (`8c82e43b`). O fork segue como rota de publicação enquanto o base devolver 403.