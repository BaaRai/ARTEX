# NEXO — Consolidação manual ↔ ARTEX (onda 21)

**Data:** 2026-12-09 · **Fontes manuais:** `STATUS1.md` (304 linhas, atualizado 02/12) + `contract-gaps.md` (29/11) + `risk-matrix.md` (02/12 ~23:30Z) + `pro-api-map.md` (28/11) + `admin-panel-urls.md` (28/11) — todas em `Downloads\` · **Máquina ARTEX:** task 24 (HTTP, viva) + task 25 Nexo-ONCHAIN (on-chain, criada 09/12 05:35Z, herdando a 24).

## 1. Por que este documento existe

Fonte única de verdade entre o recon manual do operador (novembro/dezembro, frota nexo-recon no servidor) e a máquina ARTEX. Regra da casa: **consumir antes de re-derivar** — o que a mineração manual já provou não se re-minera; o que o ARTEX já cobriu não se re-caça. Economiza tokens e mata duplicidade.

## 2. Veredatos a consumir (não re-derivar)

**On-chain (frota nexo-recon, ~250M assinaturas varridas):**
- **Zero k-reuse** em XRP (1,26M sigs), EVM (hot wallets + owners de todos os Safes) e VSM (139k txs do bridge) → vetor "chave fraca estatisticamente" **REFUTADO**. Miners: `xrp-reuse-v2`, `kreuse3/4`, `ec78`, `tron-rmining` (frota no servidor — status a confirmar com o operador).
- **W1 CRÍTICA**: GalaBridge opera com authority ÚNICA (N=1; chave `f6901089…`, nonce=0, signer puro) → 1 assinatura controla mint + upgrade + os 158.057,74 USDT do bridgeProxy. **W2**: `changeAuthorities`/`upgrade` sem `whenNotPaused` (pause do owner não cobre autoridade comprometida). **W3**: quorum(0,0)=true keyless (inatingível hoje — roster vazio barrado por `NO_AUTHORITIES`).
- **PoCs de fork PROVADOS**: B1 (pause do GALA não congela USDT), B2 (controle EOA sem saldo reverte), B3 (upgrade UUPS + varredura de 10.027,99 USDT do contrato-token), Playbook B (`upgrade(VSM)` real varreu 158k USDT bridgeProxy→D45E, tx `0xc06cbf51…`).
- **Mapa de papéis (29/11–02/12)**: safe412 4-of-7 = DEFAULT_ADMIN+UPGRADER+BLOCKLISTER do GALA, **sem guard nem timelock**, nonce=24 ativo (A997 = alavanca natural); safe233f 3-of-5 = só blocklister (DoS); GalaBridge = MINTER (admin slot 0x0, congelado); NexoToken owner = **EOA única** `57793E24…` (9.801,72 USDT, sem multisig — contraste: USDT/USDC/DAI em Safe).
- **Ranking contract-gaps**: #1 safe412 (controle total do GALA), #2 safe233f (DoS de blocklist), #3 source da impl Bridge `0x137d4247…` — **FECHADO pelo próprio recon manual em 01/12** (risk-matrix item 7.1): `mintBulk` só via `bridgeIn(VSM)`; `bridgeIn` = external `whenNotPaused` + replay-guard `isBridgeMessageUsed`; quórum 3n≥2N com N=1 → quem tem a key mintia/sacava/reativa authorities. **#4** assimetria `grantRole`(onlyRole+whenNotPaused+notBlocklisted) vs `revokeRole`(sem notBlocklisted).
- **Pause ≠ kill switch** (risk-matrix 7.3, source + bytecode idêntico): `whenNotPaused` cobre transfers/grantRole/revokeRole/blocklist mas **não** `mint`/`mintBulk` nem `_authorizeUpgrade` — token pausado, minter mintando e upgrader trocando impl.
- **Outros multisigs** (risk-matrix §3): master_safe bEIGEN **1-de-2 + timelock 10d** (PROPOSER+EXECUTOR `0x461854d8…` age sozinha pós-delay; ex-god-mode `0x3e5ab7bf…` revogada) controla proxy+token bEIGEN (72% do supply); Stablecoin = 54 signers HSM/offline, quórum **2** em minter/clawback (1.852 sigs EIP-712 varridas, zero reuse).
- **Odds da missão** (`_odds-assessment.md`): on-chain puro 30d ≈ **3-8%**; com input off-chain do usuário 60d ≈ **25-45%**.
- **Ranking executivo do risk-matrix** (5 acionáveis): 1. GalaBridge N=1 (~3,84B GALA de headroom; provar/invalidar: origem da custody f6901089 + ~~source da impl~~ fechado) · 2. safe412 4/7 sem guard (+overlap safe233f) · 3. super-hot 690C3Eeb · 4. Stablecoin quórum 2 · 5. APIs Pro (saque só com sessão — replay/IDOR).
- **Web (rodada ~05:35Z do STATUS1)**: sessão `pcckrl` userId `6b08b4c0…` lvl 2 MFA-email; DEFI = 403 em tudo (conta sem carteira; app-only); Pro aberto via OAuth (conta 22177448, cliente federado do platform, client_id `Ig7cvhIiWnxzpEqSCtgT`); wallet-verifications = Tangany travel-rule; `/docs/actions/wallet/*` mortos (403 CloudFront "only cachable"); infra interna: `wallet.defi.dnexo.net` + `platform.eu.dnexo.net` vivos (401 CF), `api.design.nexocom.dnexo.xyz` VPN-only, `links.dnexo.net` = S3 público, `status.trdnexo-dev.net` BetterStack.

## 3. Mapa de sobreposição manual → ARTEX (dedup)

| Item do recon manual | Estado no ARTEX (09/12) |
|---|---|
| "testar validação de redirect_uri pós-login" (pro-api-map) | intents #5420/#5484 rodando (task 24) |
| travel-rule (Tangany: CASP_ADDRESS/SATOSHI_PROOF/SIGNATURE_PROOF/MANUAL) | reruns #5468/#5501 done; oracle em mineração |
| Zapier `1d1217` managed-consumer-auth-check | coverage ledger ruled_out |
| "WAF CF responde antes" / partners bloqueado sem VPN | ARTEX **burlou** o Cf-Mitigated (findings 160-162: challenge bypass platform, Cf-Mitigated bypass, header-class X-Real-IP) = avanço sobre a baseline manual |
| S3 público `links.dnexo.net` | ARTEX achou bucket NOVO listável: `i18n.nexo.com` (#164, medium) |
| Contrato de login do Prime `{username,password,code}` | **goal 5820** (task 24, semeada 09/12) |
| risk-matrix linha 8 (replay de code OAuth one-shot + IDOR interno `balances/employees/{id}` / `transferBetweenEmployees`) | **goal 5838** (task 24, semeada 09/12) |
| risk-matrix linha 9 (audit off-chain: headers/TLS/WAF/CI-CD) | **ARTEX é exatamente isso**: findings 160-162 (WAF challenge bypass, Cf-Mitigated, header-class) = linha coberta e avançada pela caçada |
| admin-panel-urls (paineis tier 1-3: sales/support/kyb-*/pltf/platform-dev/platform-eu + gateways CF-530) | **goal 5839** (task 24): inventário vs escopo + target-gone |
| contract-gaps #3 "source da impl Bridge (PENDENTE)" | **FECHADO pelo próprio recon manual (01/12)** → goal 5811 (task 25) reescrita p/ origem da custody da f6901089 |
| Carteira DEFI via app mobile | pendência do OPERADOR (app-only) — fora da caçada |
| Credenciais de funcionário (Zapier/Prime/partners-VPN) | itens mortos (sem credencial) |
| Saque BTC 0,0002 aguardando código MFA | manual do operador (decisivo p/ remetente on-chain) |
| On-chain inteiro (W1-W3, papéis, gaps, miners) | **task 25 Nexo-ONCHAIN** (09/12): goals 5811/5812/5813/5818/5819 + scope eth.blockscout.com / gateway.tenderly.co / rpc.mevblocker.io + `source_task_ids=["24"]` (herda findings/facts da 24) |

## 4. Rastreabilidade (wave 22 — commit `402569ad`)

- **Problema medido**: `report_finding` não carregava linhagem → findings com `parent_ids≥2` = **0** em toda a task 24 → a régua do braço C (≥1 finding costurado em HIGH+ com PoC verificado) era **im mensurável**.
- **Fix**: `report_finding` aceita `fact_ids` (nós fact que o finding sintetiza) → bordas `fact --derived_from--> finding` (PK `(exploration_id,src_id,rel,dst_id)` + `ON CONFLICT DO NOTHING` = idempotente; validação espelha a do `intent_id`: id não-fact = erro, txn rollbacka inteira). Schema upgrade idempotente p/ installs antigos (`seedFindingEvidenceSchema` + `fact_ids`). Guidance no prompt do worker (`agent/worker.go`).
- **Medição de costura** (a mesma que a régua C lê):
  `SELECT count(*) FROM exploration_edges WHERE dst_id=<nó do finding> AND rel='derived_from'` ≥ 2.
- **Testes**: `db.TestRecordFindingLineageFactEdges` (bordas/dedup/erro/rollback — PASS 21,5s) + `server.TestReportFindingSchemaAdvertisesFactIDs` (schema em installs antigos — PASS).
- **Braço C**: régua re-testável só DEPOIS do deploy; MEDIUM continua não passando (barra = HIGH+ com PoC verificado).

## 5. Índice de evidências

**Manuais (nesta máquina):** `Downloads\STATUS1.md` · `Downloads\contract-gaps.md` · `Downloads\risk-matrix.md` (taxonomia 9 riscos + ranking executivo + odds) · `Downloads\pro-api-map.md` (mapa completo de rotas do Pro + facade futures + ToS gating) · `Downloads\admin-panel-urls.md` (inventário tier 1-3 de painéis + hosts dnexo.xyz/.net/trdnexo-dev). A pasta `nexo-recon/` completa **não existe** — o operador confirmou (11/12) que **não tem** a pasta (nem nesta máquina, nem no servidor da frota; a premissa de que "vive no servidor" não se confirmou). Os artefatos-chave já são os locais acima e o índice de evidências fica **completo com o que existe** — o "restante" (evidence/*.json/logs dos miners) era phantom, nunca materializou.

**ARTEX (repo):** `docs/triage-onda21-report.md` (`c833a6fe`) · `docs/audit-20261206-pos-onda10.md` (régua do C) · `CHANGELOG.md` (ledger com hashes) · findings 158-166 + facts 143 (task 24) · wave 22 = `402569ad`.

## 6. Escopo on-chain separado — avaliação (fechamento)

- **Viabilidade**: RPCs alcançáveis do host <1s (blockscout/tenderly/mevblocker vivos; 422/400 = parâmetro, não morte); egress do worker passa pelo guard (mesmo caminho da task 24).
- **Custo**: mesmo worker deepseek ($0,011/call) → caçada on-chain ≈ caçada HTTP em preço; sem perfil novo.
- **Desenho**: task SEPARADA (não contamina a cobertura da 24) · **herda** a 24 via `source_task_ids` (knowledge graph compartilhado: findings/facts read-only) · scope = 3 hosts RPC + keyword · goals = pendências do contract-gaps + re-verificação de papéis (5811 reescrita 09/12: impl Bridge já fechada pelo recon manual → agora = origem da custody f6901089) · na task 24: 5820 (prime) + **5838** (replay/IDOR linha 8) + **5839** (inventário painéis) · descrição carrega o mapa (veredatos) → planner consome, não re-deriva; "não re-minerar" está escrito na própria goal 5819.
- **Custo de token da consolidação**: este doc ≈ 1 leitura de planner; o alternativo (re-derivar tudo) ≈ re-mineração de ~250M assinaturas em contexto.
- **Abertos do operador**: ~~caminho da pasta `nexo-recon/` (evidências)~~ → **fechado 11/12**: o operador **não tem** a pasta (phantom; os artefatos-chave já são locais, o índice fica completo com o que existe). Ainda em aberto: status da frota de miners no servidor (xrp-reuse-v2/kreuse3/4/ec78/tron).

## 7. Fallback Anthropic

Recarga adiada (ordem do operador 09/12): **fallback atual mantido** — workhorse-deepseek é o padrão ⭐; opus-main/judge-fast/sonnet seguem `pool_exclude` até a recarga; medição do cache-fix no opus (ratio ≥80% ou true-hit ≥70%) fica no hangar pra quando o crédito voltar.