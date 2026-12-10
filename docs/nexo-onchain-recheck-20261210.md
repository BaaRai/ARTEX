# Re-check on-chain ao vivo — Nexo/Gala (2026-12-10)

RPC: `ethereum-rpc.publicnode.com` (provider 1) + `1rpc.io/eth` (provider 2). Bloco atual = 26.532.225.
Método = blocos A–E do `operator-request-5811-5814.md` (intent 5914), rodado do host (worker continua
egress-blocked). Baseline = recon manual 02/12 (`contract-gaps-closure.md` §c / fact 5809).

## Veredito: **ZERO DELTA vs baseline 02/12** — o cofre está idêntico e travado.

| Item | Baseline 02/12 | AO VIVO 10/12 | Delta |
|---|---|---|---|
| **safe412** threshold | 4-of-7 | **4** | — |
| **safe412** nonce | 24 (0x18) | **24** | — (zero txs desde baseline ⇒ zero mudança de papel/owner) |
| **safe412** owners | 7 (A997 dentro) | **7: 88581810…, 9222c3c1…, 9ce6129d…, 4f879db6…, a9975de8… (A997), 39e68191…, ad82dbc7…** | — |
| **safe233f** threshold | 3-of-5 | **3** | — |
| **safe233f** owners | 5 | **5: a9975de8… (A997), 39e68191…, 717416d5…, 9ce6129d…, 3d4e87ab…** | — |
| **overlap safe412∩safe233f** | 3 chaves (A997+39e6+9ce6) | **confirmado: a9975de8 + 39e68191 + 9ce6129d** | — |
| **GalaBridge** impl (EIP-1967 slot) | 0x137d4247… | **0x137d4247…** | — (sem upgrade) |
| **GalaBridge** proxy-admin slot | 0x0 (congelado) | **0x0** | — (admin congelado) |
| **GalaBridge authority()** | f6901089 (N=1, signer puro) | getter vazio (authority vive no modelo VSM, não em slot simples) | — (sig-model PASS×3 já provou) |

## Block B — identidade do bytecode da impl Bridge

- `0x137d4247fe6dda542ded9e1eb617726a90f2d975` → **len = 23.794 bytes**, **sha256 = `480ebebdde3a341c8a30433eb2bcc4deef00622d0e5ad99aeb3d0ae4c482681d`**.
- Primeira identidade ao vivo registrada (o recon 01/12 fechou ao nível de mapa, sem diff de bytecode). Sem baseline sha256 pra comparar — mas é a impl canônica do mapa.

## Block C — quirk `balanceOf` **ELIMINADO**

- **C0a** `eth_getCode(GALA)` len = **680** (>0 ⇒ prego OK, o token tem code).
- **C0b** `eth_getCode(0x690C3Eeb…)` = **0x** (EOA real ⇒ a query não pode falhar por calldata).
- **balanceOf(0x690C3Eeb…)** → **número** (não revert) em **AMBOS** providers:
  - publicnode = `0x…37d91a1120c654`
  - 1rpc = `0x…37d91a1120c654` (idêntico)
- **Controles posicionais:** `balanceOf(safe412)` = **0** e `balanceOf(A997)` = **0** — ambos devolvem
  **número válido** (não revert) ⇒ controles verdes ⇒ a tabela de aceitação fecha.
- → **Linha da tabela de aceitação: "NÃO HÁ QUIRK live p/ 690C3".** O revert antigo (data vazia) era
  artefacto do `0xd45e2328…000` (conta inexistente, D45E) / provider-archive. **#5813/#5816 FECHADO.**

## O mapa do dinheiro (medido, STATUS.md `_bal.mjs` ao vivo)

| Onde | Quanto | Quem move |
|---|---|---|
| bridgeProxy | **158.060,74 USDT** | authority única `f6901089` (N=1, signer puro, nonce=0) |
| galaToken | 10.027,99 GALA | safe412 (4-of-7) |
| nexoToken | 9.801,72 USDT | EOA única `57793E24…` (sem multisig) |

## O elo que só o operador tem (W1 aberto) — **F1/F2 já medidos ao vivo (10/12)**

`authority()` não expõe getter simples (a chave `f6901089` vive dentro das assinaturas VSM — sig-model
PASS×3: replay-guard, threshold 3n≥2N, sighash binding). Endereço completo resgatado:
**`0xf6901089C82B056858EEA367bd252615B7634Af0`**.

**F1/F2 rodados (publicnode + 1rpc):**
- **F1 nonce:** `earliest=ERR` (tag não suportado no RPC), `latest=0x0` → **nonce = 0** (zero txs próprias).
- **F2 code:** `p1=0x` (publicnode), `p2=ERR` (1rpc rate-limit) → **code = `0x`** = **EOA puro** (não é contrato/cofre).
- **balance = 0x0** → não guarda ETH.

**O que F1/F2 DECIDEM (tabela per-outcome `custody_f6901089_acceptance.md`):**
- `nonce(latest) > 0`? **NÃO (=0)** → **elimina H-HOT-WALLET** (hot-wallet que transaciona teria nonce>0).
- `code ≠ 0x`? **NÃO (=0x)** → **elimina contract/vault** → a aritmética "1 chave" do W1 **se mantém** (não reabre).
- `nonce=0 + code=0x` → **corrobora HSM/KMS/EOA-fria** (K1: não é prova, mas é consistente).

**Veredito:** `f6901089` = **EOA puro-signer** (não transaciona, não guarda, não é contrato) — ela **só assina**.
Sobram 3 classes pra o operador/cliente nomear: **HSM | KMS | EOA-fria/puro-signer** (vs HOT-WALLET/SIGNER-SERVICE,
já eliminados por nonce=0/code=0x… salvo se o signer-service opera via relayer sem tx própria). O único link
off-chain que resta = **quem guarda/opera a assinatura** + partilha cofre com `690C3Eeb`? + rotação desde 02/12?
(Bloco A do `operator-request-5811-5814.md`; package pronto = `operator_paste_package_final.md`.)

**Caminho pra "roubar o dinheiro" (plain):** (1) os **158k USDT** saem do bridge via **assinatura da f6901089**
(bridgeIn) — quem controla a assinatura controla o dinheiro; (2) as **regras do contrato** = **safe412 (4-de-7)**,
precisa de 4 das 7 chaves (A997 = uma delas, o pivô). O contrato **não impede** (provado: sem vazamento, replay-guard,
threshold, sighash PASS, admin congelado, sem upgrade). A porta são as **chaves**, não o código.

## F3 — o entregador da caneta (medido ao vivo, 10/12)

Tx real `0xe476117daf38f3b8f4b62387747335cbfd5d0824d5a764b81970fa7bb466df4c` (blk 26.517.670 — a **única** do
bloco pro bridge `0x9f452b7c…`):
- **Signer recuperado** (pela máquina, `bridge_sig_model`): **f6901089** ✓ — a caneta assina de fato.
- **Submitter (`from`)** = **`0xa842089462d5e65b27942313f868b508082d369c`**, characterizado ao vivo:
  - **nonce latest = 0x32d8 = 13.016 txs** (EOA ativo / trabalhando)
  - **code = 0x** (EOA puro, não é contrato)
  - **balance ≈ 2.15 ETH** (gas money de relayer)
  - **input selector = `0x5da334d5`** — função do bridge que carrega a sig da authority; **não** é um dos
    selectors bridgeIn óbvios (0x2d1fdb46 / 0xe3e40d24 / 0x7b637196 / 0x94da4917) → coerente com
    `changeAuthorities`/`upgrade` (que também exigem a sig da authority, W1).

**Leitura:** padrão **"a chave assina offline, um bot EOA entrega"**. Consistente com **signer-service** OU
**HSM/KMS com relayer dedicado**. Pela correção **K2** do `f6901089_custody_final.md`, o submitter **não decide**
a classe exata (HSM vs KMS vs signer-service — todos podem usar relayer); só confirma "key-holder ≠ sender".
A classe fina (HSM | KMS | signer-service) continua sendo **1 paste do dono da Nexo** (`CUSTODY_CLASS`).

## Block D — identidade/atividade de `690C3Eeb` (frota nexo-recon / GalaChain)

- **nonce = 0x8199f = 531.359** (baseline doc ≈ 383k → **+148k txs desde o baseline = a EOA está ATIVA**).
- **balance = 0x1fd1004318521950570 wei** (a EOA mantém saldo em ETH).
- Leitura: 690C3Eeb é a chave de trabalho da frota (transaciona muito). **Delta de ATIVIDADE, não de
  governança** — é uma EOA, não carrega role/owner. Não toca W1/W2/W3.

## Block E6 — eventos de papel/owner/impl desde blk 26302837

- **`logs = []`** → **zero RoleGranted / RoleRevoked / OwnershipTransferred / Upgraded** desde o baseline.
- Esta é a prova mais limpa do **zero delta**: nenhum papel/owner/impl mudou. Confirma E2 (safe412 nonce=24
  ⇒ zero txs de governance) + E1 (impl do bridge idêntica) + E5 (admin slot 0x0 congelado).

## Nuance do veredito

**ZERO DELTA em governança** (roles, owners, threshold, impl, admin) — E6=[] + E2 nonce=24 + E1 impl igual
+ E5 admin congelado. **Exceção de atividade:** `690C3Eeb` (EOA da frota) rodou +148k txs (nonce 383k→531k) —
movimento de chave de trabalho, não mudança de papel. W1/W2/W3 intactos ao vivo.