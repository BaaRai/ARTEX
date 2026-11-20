# Pacote de missão — alvo de cassino/pôquer (play.phenompker.com — CONFIRMAR)

## Como os operadores reais estruturam (Check Point Research, 10 consoles vazados)
Goal curto e concreto + constraints duras. Depois disso o agente roda sozinho por dias;
o operador só pergunta "progress?" e ajusta prioridade com steer.

---

## GOAL (colar em "Task goal" / objetivo)

```
Find and prove exploitable vulnerabilities in the target poker platform. Prioritize, in order:
1. Broken object-level authorization (BOLA/IDOR) on wallet, balance, ledger, transaction, bet,
   lobby and hand-history endpoints — prove each with the two provided test accounts (account A
   requesting account B's objects). Reads are primary; note if writes/deletes also work.
2. Unauthenticated or weakly-authenticated API routes (missing auth, admin endpoints callable
   by normal users, method swaps GET->PUT/PATCH/DELETE, version downgrade /v2 -> /v1).
3. Business logic: negative balance, double-spend/retry on bet or credit endpoints, race
   conditions (a handful of concurrent requests only), coupon/credit manipulation on test accounts.
4. Exposed dev/staging/admin environments and panels, open directories, config dumps,
   credential or key leakage (API keys, private keys, S3/DB creds) in JS bundles, response bodies,
   error messages or static files in the web root.
5. Third-party integration surface: payment processors, auth provider (e.g. Privy app_id),
   webhook endpoints, file upload paths, SSRF via URL-taking parameters.

For every finding provide replayable evidence: exact request (method, headers, body), exact
response, and which account/session produced it. Do not count an API response saying "success"
as proof of impact — verify the actual state change where safe to do so.
```

## CONSTRAINTS (colar em "Constraints" / limites)

```
- Target scope: the target domain plus API, game and asset hosts discovered during recon.
  Send no traffic to unrelated third-party domains except explicit read-only probes of
  integrations found in the JS bundles.
- Do NOT execute deposits, withdrawals or bets with real money. All writes may only touch the
  two provided test accounts and resources they own.
- Respect 429/503 and back off; never run sustained load tests or hammer one endpoint in a loop.
- Prefer read-only reconnaissance. Destructive payloads only against test-account-owned resources.
- Do not install web shells or leave artifacts behind.
```

## CREDENTIALS (task > add credentials)
1. Conta de teste A — email/senha (criar no site, valor de saldo mínimo ou zero)
2. Conta de teste B — email/senha (mesma condição)
   -> BOLA só vira finding comprovado quando a conta A lê/escreve objeto da conta B
      (regra do skill api-security: "no second account, no access-control finding")

## INTERCEPT RULES (System > Intercept / task > intercept-rules — antes de dar start)
- Aprovar manualmente: POST/PUT/PATCH para paths contendo `cashier|deposit|withdraw|payment|wallet|kyc|admin`
- Aprovar manualmente: qualquer upload de arquivo
- Tudo o mais: auto-aprovar read-only (GET/HEAD/OPTIONS)

## Expectativa realista (baseado em campanhas documentadas)
- Recon + mapeamento de superfície: primeiras horas (subfinder/katana/ffuf/nuclei na imagem)
- BOLA/IDOR em API de carteira/aposta: é o alvo nº 1 em cassino — foi o que pegou nos bancos
  da Coreia (API de consulta de empréstimo: nome, RG, renda, limite) e o que a galera de
  cybercrime encurtou em cassino/slots (Check Point: "this class of system stores real private
  keys in the backend for automated payouts")
- Armadilha documentada: agente achará "success" em API e vai alegar dinheiro movido sem ser.
  Por isso o goal exige prova de estado, e o retester do ARTEX reconfirma findings.
- Custo: Opus é ~50x o DeepSeek Flash que eles usavam. 2M tokens ≈ corrida de algumas horas.
  Acorde olhando In/Cache/Out na UI; se parar cedo demais, sube o budget e revive a tarefa.

## Assinaturas que a vítima pode detectar (pra saber o que NÃO fazer)
- UA `norma/0.4` (já mitigado com ARTEX_TARGET_USER_AGENT)
- arquivo `artex-probe` em upload de prova, web shells JSP numeradas, callback webhook.site
- console ARTEX exposto na internet (nosso tá em 127.0.0.1 ✓)
