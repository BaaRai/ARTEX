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
- **`nexo-recon/`:** confirmado que **não existe em `C:\Users\Administrator`** (busca no
  user-profile inteiro) — vive no **servidor da frota** (`docs/nexo-consolidated.md:53,63`). Os
  artefatos-chave já estão locais (`Downloads\`: STATUS/STATUS1/contract-gaps/risk-matrix/
  pro-api-map/admin-panel-urls). Pendência = o caminho no servidor (operador).

## O que ficou com o operador
1. Reconciliar os consoles de faturamento (a base = $659,24/7d acima).
2. O caminho do `nexo-recon/` no servidor da frota.
3. O `CUSTODY_F6901089_CLASS` do W1 (dono da Nexo nomeia).
4. Decidir PR do fork → BaaRai (origin deu 403).