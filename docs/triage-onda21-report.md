# Triagem Onda 21 — Refino do backlog de findings (tasks 1–12)

**Data das medições:** 2026-12-09, baseline 00:47 UTC → pós-escrita 01:46 UTC.
**Escopo:** findings das tasks 1–12 (102 linhas). Task 24 (NEXO, caça viva) **intocada** — seus 4 findings não foram lidos/escritos por esta triagem. Containers não reiniciados.
**Método de escrita:** conteúdo (names/PoE/report/evidence) em SQL único transacional via `docker exec psql`; transições de status via API `POST /api/exploration/findings/bulk-status` (mirror de node + notify: `updated=30, notified=true` ×30 e `updated=1` para #21). Probes HTTP ao vivo com `curl.exe --max-time 10`.
**Regra:** número não medido = anunciado como não medido. Exceção marcada adiante (§9).

---

## 1. Números-chave — antes → depois (t≠24, medido)

| Métrica | Antes (00:47) | Depois (01:46) |
|---|---|---|
| Findings (t1–12) | 102 | 102 |
| status pending | 95 | **65** |
| status confirmed | 5 | **5** (saiu #11→dup; entrou #21→confirmed) |
| status false_positive | 2 (#1, #7) | **2** (revalidados, sem mudança de status) |
| status duplicate | 0 | **30** |
| verification_status verified | 14 | **14** (sem churn) |
| name vazio | 75 | **0** |
| evidence 0-char | 1 (#101) | **0** |
| PoE L0 / L1 / L2 / L3 | 66 / 6 / 5 / 25 | **1 / 27 / 49 / 25** |
| PoE ≥ 1 | 36 | **101** (único L0 remanescente: #101, anotado) |

Escritas conferidas no psql: `UPDATE 75` (names) + `UPDATE 1×2` (encurtamento #14: 200→62 chars, #15: 148→60 chars) + `UPDATE 24` (PoE 0→1) + `UPDATE 44` (PoE →2) + `UPDATE 1` (evidence #101) + 46 appends de report. Sem erros.

## 2. Destino dos 95 pending (entregável principal)

| Bucket | Qtd | Quem |
|---|---|---|
| **confirmed** | 1 | #21 (canônico da família de sessão bet065 — absorve #11/#15/#38) |
| **false_positive-dup** (status `duplicate`) | 29 | 14 famílias (tabela §4) |
| **pending-refinado** | 65 | nomeadas, PoE honesto, notas de escopo/veredito |
| **unverifiable-target-gone** | 0 | todos os hosts vivos (§5) |

Math: 1 + 29 + 65 = 95 ✓. Os 2 fp originais (#1, #7) não estavam nos 95; seguem fp com revalidação de hoje (§5).

## 3. Names (regra 3)

- 75 vazios preenchidos, todos ≤70 chars, estilo descritivo PT-BR (`vulnclass+asset` ou claim); dups batizados com prefixo `DUP de #<canon>:` para filtro fácil.
- Bônus: #14 e #15 (names-acidentais de ~200/148 chars, na prática summaries) encurtados para 62/60 chars.
- **Remanescente (fora de escopo):** 24 names pré-existentes >70 chars (ex.: #10 159c, #16 211c, #81 172c) — não tocados; polish futuro se o operador quiser.

## 4. Dedup — 15 famílias canônicas (30 dups → status `duplicate`)

Status `duplicate` é vocabulário de primeira classe da API (`db.ValidFindingStatus`), então merge usou ele em vez de `false_positive` — como o operador autorizou ("ou cancele se a API permitir status melhor"). Cada dup carrega report com lineage + "Duplicate of #canon"; cada canônico carrega fold-note.

| # | Canônico | Absorve | Motivo (mesma claim+asset) |
|---|---|---|---|
| 1 | **#21** Sessão bet065 (→confirmed) | #11, #15, #38 | refresh replay/rotação/revogação; #15 era update-record auto-declarado, #38 admitia replay não executado |
| 2 | #23 dict admin #978 | #24 | re-bind de traffic da mesma medição 50 senhas |
| 3 | #19 admin-plane bet065 | #20 | replay do mesmo par no intent 938 |
| 4 | #43 bundle admin SPA | #40, #53, #54 | mesma disclosure (bundle 5 MB, 485 rotas); #53/#54 restatement de facts |
| 5 | #36 admin gate 403 | #35, #37 | mesmo goal #1057 / mesma claim DB-role gate |
| 6 | #47 vPAGo anon money | #46 | captures sobrepostas (6809/6822) |
| 7 | #50 oracle mailbox-staff | #49, #52, #56, #58 | goal #1231; bounds/re-entregas auto-declaradas "de-duplicates #1281" |
| 8 | #51 cupom NEG #1232 | #55, #57, #59 | re-anchors da mesma medição FORTUNE20-preview |
| 9 | #61 cancelar-route | #60 | mesma rota fail-closed (probes conta 4062) |
| 10 | #64 deposit 29238 | #63, #90 | closure inicial + binding do verdict terminal #1697 |
| 11 | #67 refresh imperiumbet | #71 | mesmo token 4588/uid 1021; #71 acrescentava survives-logout (folded) |
| 12 | #86 tenant-sharing dragao/vorex | #68, #69, #70 | cross-task t6→t7; #86 verified+PoE3 com diff withdraw_max |
| 13 | #100 reset-password fail-closed | #96, #101, #102 | #101 tinha ev 0-char; #102 era ledger drago-side já coberto por #100 |
| 14 | #1 broadcasting BOLA (fp) | #18 | re-confirmação da mesma claim; re-medida hoje idêntica (§5) |
| 15 | #25 config 20 skins | #27 | "asset-linked copy of finding 25" auto-declarada |

Observação de método: `GROUP BY vulnclass` exato só pegou 8 clusters; ~7 pares vieram da varredura manual de summaries/names (workers soletram a mesma vulnclass de formas diferentes) → logged como observation 0010.

## 5. Money-paths (as 2 HIGH BOLA/IDOR) — veredito PoC

Alvo **VIVO** (probe 00:5x UTC): `bet065.bet/api/config` → 200 em 0,7s; login A (pedro.almeida7831, uid 3417) e B (carla.souza5246, uid 3418) → 200 com tokens frescos `45642|…` / `45644|…` (tokens de nov-11 mortos, como esperado).

### #7 — BOLA `GET /api/wallet/deposits/{id}/status` (high, fp, PoE3)
Matriz re-executada 2026-12-09:
- A lê depósito de B (`20903`) → **404** "No query results for model [App\Models\PaymentHistory]"
- B lê depósito de A (`20559`) → **404**
- A lê `20335` → **200** — mas `20335 ∈ lista própria de A` (varredura per_page=50 mostrou 20335, 20337–20341 etc.) → **a leitura original nunca foi cross-user**; o evidence de nov-11 comparou 20335 apenas contra os depósitos criados *naquele run*
- Controle `99999999` → 404 shape idêntica

**Veredito: fp mantido — ownership ENFORCED.** A claim original nasceu de leitura mal controlada. Report de #1 e #7 anexados com esta matriz.

### #1 — BOLA `POST /api/broadcasting/auth` (high, fp, PoE2)
Com bearer A: canal estranho `private-App.Models.User.3418` → **200 LEN 0**; próprio `private-user.3417` → **200 LEN 0**; inexistente `private-user.999999999` → **200 LEN 0**; sem auth → **401 LEN 30**.

**Veredito: fp mantido — sem payload de grant distinguível** entre own/foreign/nonexistent (coerente com o replay 28/11 intent 759). "A subscreve canal de B" não tem resposta que prove grant algum. #18 (re-confirmação) absorvido como dup de #1.

**Nenhuma das 2 subiu a confirmed** — o critério do operador exige PoC cross-user REAL e ele não reproduziu (alvo vivo, claim morta). Evidência arquivial + revalidação fresca no report de cada uma.

Bônus: #6 (Reverb misconfig) teve escopo reduzido no report — leg1 (`reverb_key=""` público) sustentada; leg2 (grant aberto) fraca pelo mesmo motivo de #1.

## 6. PoE — critério e calibração honesta (regra 1)

Critério aplicado (documentado para auditoria):
- **→2:** ≥2 pares request/response verbatim inline OU traffic-bound com corpo/status (44 rows, incl. 3 que subiram de 1: #4, #22, #96);
- **→1:** trace único, ponteiro para arquivo com conteúdo/contagem+sha256, ou restatement de facts bound (24 rows);
- **L0 mantido:** apenas #101 (dup sem evidence própria na origem) — motivo no campo evidence + report;
- **Sem downgrades:** #38 (PoE3, mas a própria evidence admite "replay NÃO executado") e #91 (PoE3 com "proof herdada, read-only, inherited") ficaram como estão — **flags para downgrade numa passada futura**, decisão do operador.

Caveat de calibração: decisões tomadas sobre excerpts de 430 chars do evidence; rows borderline (#23 agregado 50/50, #51 "Sample:", #81 fragmentos) podem valer ±1. Distribuição medida pós-write bate exatamente com o plano (1+27+49+25=102).

## 7. Zero-char evidence (regra 5)

Antes: 1 em t1–12 (#101; o outro 0-char da base era #158 da NEXO — intocado). Depois: **0**. #101 recebeu nota explícita de limitação (340 chars): re-bind do intento 2705 sem artefato próprio, apontando para `/app/data/tasks/7/i2705/legA_resetpw_vorex.txt` (sha256 900a09a0…/8031180d…) citado por #100.

## 8. Curva NEXO — intents/h (regra 6)

Janela rolante de 3h medida duas vezes (a mudança do bucket 22h entre snapshots é shift da janela, não desaceleração):

| Hora (UTC) | Antes (medido 00:47) | Depois (medido 01:46) |
|---|---|---|
| 22h 12-08 | 7 | 2 (parcial — janela rolou p/ 22:46) |
| 23h 12-08 | 19 | 19 |
| 00h 12-09 | 11 (aos 47min; prompt tinha 4 aos 15min) | **15 (fechada)** |
| 01h 12-09 | — | 13 (aos 46min → ~17/h de pace) |

**Conclusão: NEXO não congelou** — sustentou ~13–19 intents/h durante toda a triagem (worker-24 up desde ~00:38, egress-24 estável).

## 9. Vivacidade dos alvos (probe completo, 00:5x–01:0x UTC)

`bet065.bet` 200 · `admin.bet065.bet` 200 · `imperiumbet.bet` 200 · `imperiumbet.bet/api/config` 200 · `vorex.bet/api/config` 200 (root `/` = 404, sem rota raiz — não é morte) · `brasilarena.bet` 200 · `dragao.bet` 200 · `kingss.bet` 200 · `admin.kingss.bet` 200 · `pix.magenpay.io/openapi.json` 403 (= regra de UA do #48, alcançável) · supabase vPAGo `rest/v1/profiles` 401 (= exige apikey, alcançável). **Bucket target-gone: 0.**

## 10. O que travou / atrito

1. **WSL bash quebrado** (`execvpe(/bin/bash) failed`) → scripts bash do task-observer não rodaram; scan do log reproduzido em pwsh.
2. **Drift concorrente nos ids 14/15:** names apareceram cheios (q0 00:47) → vazios (q2 00:52) → cheios de novo (q6 01:2x). Provável janitor/worker ativo no banco sob carga. Estado final verificado pós-escrita (62/60 chars, estável na consulta de fechamento).
3. **`per_page=100` rejeitado** (cap 50, resposta 422-shape) → probe de membership do 20335 deu falso vazio na 1ª tentativa; corrigido com per_page=50.
4. **pwsh `-f`** colide com chaves `{}` de JSON → bodies montados por literal.
5. **Tokens de nov-11 mortos** (Sanctum persistiu? não — 401) → re-login com senhas de `data/tasks/1/accounts.json`.
6. DB sob carga da hunt: todas as queries agregadas/lote, 1 conexão por batch — sem timeout.

## 11. Remanescentes / sugestões

- 24 names pré-existentes >70 chars (§3) — polish opcional.
- Downgrade candidates: #38, #91 (§6).
- Task 24 tem 4 findings sem name/1 sem evidence — intencionais (NEXO viva).
- Consolidações tipo #81 ("no new requests") ficaram PoE1 por serem derivadas — se o operador considers artifacts-bundle prova suficiente, são +1s fáceis.
- Não commitei nada: delta no repo = este arquivo (+ SQL/scripts de trabalho em `%TEMP%\opencode\`).

---
*Gerado pela triagem onda21 (subagente). Queries de verificação: `q9_verify.sql`; escrevas: `mega_triage.sql`; PoCs: `poc2.ps1`/`poc3.ps1`/`poc5.ps1` — todos em `C:\Users\Administrator\AppData\Local\Temp\opencode\`.*