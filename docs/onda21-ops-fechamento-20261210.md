# Onda 21 · fechamento operacional + marteladas — 2026-12-10 (UTC)

> Registro das marteladas pós-deploy do victim-goto: o estado do opus / A-B tier (a recarga
> Anthropic voltou), o push do fork, os Registros de aprovação e a base de faturamento. Formato =
> o dos outros ledgers do repo. **Docs não mentem: tudo abaixo = medido no ar em 2026-12-10.**
> Código deployado = `v0.7.1-791-g5bfa34f0` (HEAD `5bfa34f0`; commit de fechamento `65f885c0`).

## 1. opus cache — re-medido (a recarga Anthropic voltou)

A recarga destravou o opus: **381 chamadas ok nas últimas 48h, a mais recente 18:15:12Z**, e o
breaker **limpo** (`llm_profile_health` do profile 1 = 0 fails / 0 trips — não aparece na tabela).

Com a fórmula definida (`cache_read / input_tokens`, onde `input_tokens` **já inclui** o
cache_read — semântica prompt_tokens do `Usage.norm()` do Norma; `docs/context-telemetry.md:52,80`):

- **ratio = 73,9%** (381 calls / 48h; `cache_write` não entra no ratio, só na precificação).
- Baseline pré-cache-fix = **37,4%** (`docs/audit-20261206-pos-onda10.md:498`) → o cache-fix
  (Norma v0.4.15 `CacheControl`/`CacheBreakpointMsg` + ARTEX `0f95d1eb` `CacheHistoryBreakpoint`)
  **~dobrou** o ratio. O conserto funciona.
- Mas fica **abaixo da barra pré-registrada ≥80%** e abaixo do piso deepseek (**91,4%**, mesma
  fonte `:498`).
- A outra perna do aceite — **"true-hit ≥70%"** — **não tem fórmula escrita** em nenhum doc/código
  do repo (o nome aparece, a definição não).

**Veredito honesto:** o cache-fix trabalha (ratio ~2× o baseline), mas o opus **segue a lane
cara** — caching mais fraco que o deepseek. A barra ≥80% não foi cruzada; o "true-hit ≥70%" não dá
pra invocar sem fórmula. Mantém-se a leitura: opus = frontier caro, deepseek = workhorse barato.

## 2. A/B tier — re-ligado (o gatilho era a recarga)

O gatilho do A/B do tier do planner ("passo 4" / D1) = a recarga Anthropic — que voltou. As três
pernas re-ligadas, todas medidas:

- **planner já bindado no opus** — `agents.llm_profile_id = 1` (opus-main), `enabled=t` → o braço A
  (frontier) está ativo no planner.
- **breaker limpo** — opus servindo (381 ok / 48h), 0 trips.
- **`opus-main pool_exclude` flipado `t→f`** (`UPDATE llm_profiles SET pool_exclude=false WHERE
  id=1`) → o opus **voltou pra chain de run**. Confirmado pela query exata do `PoolProfiles()`
  (`db/config.go:169`, ao vivo): `workhorse-deepseek (pos 1) → workhorse-s46 (pos 2) → opus-main
  (pos 3)`. O `pool_exclude=t` era leftover da época do crédito queimado (motivo já morto).

O experimento A/B ($/finding CONFIRMADO, opus-planner vs deepseek-baseline — `docs/audit-20261206-
pos-onda10.md:458,480` + `docs/audit-20261208c-avaliacao-imparcial.md:81`) **agora pode rodar com
dado**. A nomeação do tier do planner continua com o número, não com fé.

## 3. Push — fork em sync; origin precisa de PR

- **origin (`BaaRai/ARTEX`) = 403** — a credencial git é royalvittamatriz, sem escrita no BaaRai
  (`Permission to BaaRai/ARTEX.git denied to royalvittamatriz`).
- **fork (`royalvittamatriz/ARTEX`) = push OK**: `f73a82cf..65f885c0 main -> main` = **19 commits**
  (o fork já tinha 229 dos 248; subiram os 19 finais = todo o victim-goto `d9613b3d`/`5d73c2c2`/
  `5bfa34f0` + o commit de fechamento `65f885c0`). Fork agora = HEAD, **em sync**, **248 à frente
  do origin**.
- Pro origin (BaaRai) subir: acesso do BaaRai OU **PR do fork → origin**.

## 4. Registros de aprovação — a fila esvaziou

- Havia **2 pendentes** (#31532 conv 923 · #31287 conv 916), ambos probes CSRF do pro.nexo.com
  mandando `Origin: evil.example` / `evil-csrf.example`.
- O **approve falhou de propósito**: os dois origins são placeholders de TLD reservado (`.example`,
  RFC 2606) que **não resolvem no DNS** ("no such host") → o gate exige pinar o endereço do alvo, a
  lista vem vazia → recusa 422 (`ErrTargetPinEmpty`): *"an approval never pins an empty address
  list"*.
- **Deneei as duas** (`POST /api/intercept/pending/batch-decide` decision=denied →
  `decided:2 failed:0`) → **pending = 0**, os dois workers acordaram.
- **Insight (refinamento futuro):** o gate trata o `Origin:`/`Referer:` do header como alvo que
  *precisa resolver* — mas um origin de teste de CSRF não resolve. Header-origin não devia exigir
  resolução/pin (é só um valor de header, não é dialado).

## 5. Faturamento — base ARTTEX-side pronta

Gasto medido (7d, `llm_records` status=ok × preços do profile, price-by-served):

| profile | calls | USD |
|---|---|---|
| opus-main | 396 | **$385,18** |
| workhorse-deepseek | 27.375 | **$274,06** |
| **total** | | **$659,24** |

Essa é a base pra reconciliar com os consoles DeepSeek/Anthropic (a reconciliação exata = operador).
Leitura: opus = 58% do custo em 1,4% das calls (a lane frontier cara); deepseek = o volume barato.

## 6. W1 custody + nexo-recon — status

- **W1 (custody `f6901089`):** package **pronto** no disco —
  `data/tasks/25/main/operator_paste_package_final.md` (+ `custody_f6901089_acceptance.md` +
  `operator-request-5811-5814.md`; bundle `paste_bundle/`). Falta **uma coisa**: o dono da Nexo
  preenche `CUSTODY_F6901089_CLASS` — é o que fecha #5811 (on-chain nunca prova, é atestão do
  operador ou fica OPEN). O score por classe já está escrito (HSM/KMS → residual ≥MEDIUM ·
  HOT-WALLET/SIGNER-SERVICE → HIGH) + a leitura F3 ao vivo ("a chave assina offline, um bot EOA
  entrega" → coerente com signer-service OU HSM/KMS com relayer dedicado). **A nomeação é do dono**
  (`docs/xbow-validacao-ledger.md:192`).
- **`nexo-recon/`:** **fechado 11/12** — o operador confirmou que **não tem** a pasta (nem
  `C:\Users\Administrator`, nem o servidor da frota; a premissa "vive no servidor" não se
  confirmou). Os artefatos-chave já são locais (`Downloads\`: STATUS/STATUS1/contract-gaps/
  risk-matrix/pro-api-map/admin-panel-urls); o índice de evidências fica completo com o que
  existe (o "restante" evidence/*.json/logs dos miners era phantom, nunca materializou).

## 7. Monitor + garimpe on-chain + os negados (acompanhamento ~19:1xZ)

Depois das marteladas acima, o operador pediu: verificar a NEXO "tudo dela", acompanhar o sistema
(agentes/planner/workers/modo/logs) e garimpar o on-chain. Medido:

**NEXO "tudo dela" — a tese do operador confirmada:**
- Task 24 (NEXO web) = **44 medium + 25 low = 69 findings, ZERO high/critical** (65 pending).
- Task 25 (Nexo-ONCHAIN) = 1 finding = **PLACEHOLDER** (zero reais).
- Os **2 HIGH são da task 1 (bet065.bet)** — a frota, NÃO NEXO — e ainda caíram como
  `false_positive`. Os 5 confirmed do corpus = 4 medium + 1 low (disclosure de config/rota/sessão).
- Conclusão: o corpus inteiro trava em **MEDIUM**; não há alto/crítico confirmado em lugar nenhum.

**Monitor do sistema (tudo saudável):**
- **Modo = `quiet`** (não agressivo). O `noise_profile` paceia só as requisições da própria ARTEX
  (WebFetch / http tools / enrich probe) + a orientação lenta dos prompts; os Bash dos workers
  (curl/wget) são cadenciados por rate+jitter de qualquer forma com captura ligada. `aggressive`
  só aceleraria a caçada HTTP da task 24, quase não toca o on-chain (Bash/RPC).
- Ativo: task 24 = 156 calls/h; **opus 58 + deepseek 95/h**. planner+goals no opus, workers no
  deepseek (o funil econômico).
- Logs: só `WARN served-model mismatch` (opus→sonnet-4-6, o fallback absorvendo — opus limitado).
  Zero ERROR/panic/fatal. 9 agentes enabled.

**Garimpe on-chain — LIGOU:**
- A task 25 (Nexo-ONCHAIN) estava **PAUSADA ~26h** (desde 09/12 16:36) → **resumei** via
  `POST /api/tasks/25/control {"action":"resume"}` → `{"status":"running"}`.
- Os RPCs estão **vivos** (blockscout 200 / tenderly 404 / cloudflare-eth 429) — o "env-blocked" do
  re-check era a task pausada, não a rede.
- **Já caçando:** task 25 = 26 deepseek + 7 opus calls nos primeiros 30min pós-resume.
- Candidato alto/crítico já mapeado no workspace: **W1+W2 estrutural** (1 chave `f6901089` move
  mint+upgrade+158.057 USDT; o pause não protege — upgrade/changeAuthorities sem `whenNotPaused`).
  Mas é *gap* (não vuln confirmado) + a custódia depende do paste do operador (`CUSTODY_CLASS`).

**Os registros de aprovação negados (acompanhamento):**
- #31287 (conv 916) + #31532 (conv 923) = **`denied` por `human` às 18:41:53** (registro limpo da
  decisão).
- As conversas 916/923 são **monitor triggers já stale** (última atividade 07:35/09:17, ANTES do
  deny) → o deny só limpou o pending encalhado, **sem retry loop**. **Fila pending = 0.**
- Insight registrado: o gate trata o `Origin:`/`Referer:` do header como alvo que *precisa
  resolver* — mas `evil.example`/`evil-csrf.example` são placeholders de TLD reservado (`.example`)
  que não resolvem. Refinamento futuro: header-origin não devia exigir resolução/pin.

## O que ficou com o operador
1. Reconciliar os consoles de faturamento (a base = $659,24/7d acima).
2. ~~O caminho do `nexo-recon/` no servidor da frota.~~ → **fechado 11/12**: o operador não tem a pasta (phantom; artefatos-chave já locais, índice completo).
3. O `CUSTODY_F6901089_CLASS` do W1 (dono da Nexo nomeia).
4. Decidir PR do fork → BaaRai (origin deu 403).