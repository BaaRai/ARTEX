# ARTEx Onda 1 — Blindagem da pipeline Anthropic (ladder de fallback-credit)

Data: 2026-12-02 · Status: APROVADO (abordagem B, design doc `docs/superpowers/specs/2026-12-02-artex-sota-improvement-batch-design.md`) · Executor: sessão principal (inline)

## Objetivo

Fechar o item 1.x da Onda 1 do lote SOTA: transformar a refusal do cyber-classifier Anthropic em **retry em-band com ladder de modelos** (hoje: primeira refusal passa crua e o resto vira flip sticky para um único modelo global), com routing ofensivo, perfil alvo `claude-sonnet-5`, higiene de prompt e corpus de refusais.

## Fatos de base (verificados nesta sessão)

- Ponto de hook = `refusalFallbackTransport` (`agent/refusal_fallback.go:32-67`), montado em `quotaAwareHTTPClient` (`agent/provider.go:620-624`) só quando `RefusalFallbackModel != ""`; `NewProvider` zera o fb para formatos não-anthropic (`provider.go:425-428`).
- Montagem atual: primeira refusal passa crua; flip sticky p/ 1 modelo; sem retry em-band; `lineIsRefusal` casa só `"refusal"`; `stop_details` nunca parseado.
- **CUIDADO DE MONTAGEM**: `NewProvider` faz type-assert `client.Transport.(quotaAwareTransport)` em 2 pontos (`provider.go:433-437` HTTPTransport e `:470-472` bedrock-gateway). Se a ladder ficar montada antes desses pontos, o assert quebra. → a montagem da ladder sai de `quotaAwareHTTPClient` e vai para o **fim** de `NewProvider`, depois dos dois wraps.
- Perfis Claude live: `format='anthropic'`, base_url vazia (API direta). DeepSeek = format anthropic, modelo `deepseek-flash` → ladder deve ser no-op por modelo.
- Contexto flui até o transporte: `quotaAwareTransport.RoundTrip` lê `req.Context()` (session header) → categoria de passo por contexto funciona.
- `intentWorkContext` (`server/engine.go:1385-1404`) é exclusivo de intents de worker (pool + runDetachedIntent) → é onde entra a categoria ofensiva. Planner/goals/mainagent/main/default = rotina (default de ausência de valor no ctx).
- Papéis builtin: `goals, planner, mainagent, worker, auto, pentest` (`db/db.go:254-281`). Ofensivos = `worker`, `pentest`.
- Templates de prompt (editáveis, seed only-when-empty em `server/assembly.go:280`): worker `agent/worker.go:278`, planner `agent/planner.go:472`, goals `agent/goals.go:21`, mainagent `agent/mainagent.go:90`, auto/pentest/reporter `agent/promptcatalog.go`.
- Corpus = `public.llm_records` (colunas exatas em `db/migrations/0001_llm_records.sql`: ts, model, profile_name, task_id, input_tokens, output_tokens, cache_read, cache_write, status, error, request_body, response_body, raw_request, raw_response). Setting `llm_record=true` confirmado no live. Categoria: `stop_details` chega via SSE (raw_response) ou root JSON (response_body) — helper tenta JSON primeiro, regexp no raw como fallback.
- Perfil novo: `llm_profiles.name UNIQUE` (schema.sql:375) → `ON CONFLICT (name) DO NOTHING`; `pool_exclude=true` para a row nova não entrar na cadeia de failover (schema.sql:392-394).
- Mecânica de credit (research §2.3): header `anthropic-beta: fallback-credit-2026-07-01` no request original (idêntico no retry); na refusal, `stop_details.fallback_credit_token` (null-safe) + `fallback_has_prefill_claim` (null-safe); retry = body idêntico exceto `model` + top-level `fallback_credit_token` (+ 1 assistant message ecoando o `content` recusado se claim ≠ false, com tool_use sem match em tool_result omitidos e whitespace final de texto cortado); tabela permitida: **s5.5 → `claude-sonnet-5` somente**; opus-4.8 recusa sem credit.
- Env live: `ARTEX_REFUSAL_FALLBACK_MODEL=claude-sonnet-4-6` (docker-compose.yml:98) = último recurso da ladder; mantém override por env.

## Convenções de execução

- TDD estrito por tarefa: teste vermelho (rodado e falhando) → implementação mínima → verde → commit.
- Comando narrow (substituir `-run`):
  ```
  docker run --rm --network artex_default -v C:\Users\Administrator\Desktop\Projetos\artex:/src -v artex-gocache:/go -w /src -e ARTEX_PG_DSN=postgres://artex:Vt7kQ2mX9pLr4WzN6cB3jH8s@postgres:5432/artex?sslmode=disable golang:1.26.11-bookworm@sha256:ea47ee45f1284d60f9cc09cb2c3bb4f508c256b640bd8bb30342ff13d1adcb52 go test ./agent/ -run 'TESTES' -count=1 -v
  ```
- Gate full só no fim da onda: `pwsh "$env:TEMP\opencode\full_gate.ps1"` → `%TEMP%\opencode\full_gate.txt` (build, vet, intercept, server, db, sandbox).

---

## Task 1 — Primitiva de categoria de passo (`agent/step_category.go`)

Arquivos: criar `agent/step_category.go` + `agent/step_category_test.go`.

- `type StepCategory string`; consts `StepRoutine = "routine"`, `StepOffensive = "offensive"`.
- Chave de contexto privada `stepCategoryKey struct{}`; `WithStepCategory(ctx, c)`; `StepCategoryFrom(ctx)` → default `StepRoutine` quando ausente/vazio.
- `CategoryForAgentKey(key string) StepCategory`: `worker`/`pentest` → `StepOffensive`; demais (`goals`, `planner`, `mainagent`, `auto`, desconhecido) → `StepRoutine` (default conservador: nunca escalar passo rotineiro pro modelo mais caro).

RED: `TestCategoryForAgentKey` (tabela pelos 6 papéis + key desconhecida), `TestStepCategoryFromDefaultsToRoutine`, `TestWithStepCategoryOverrides`.
Commit: `feat(agent): step-category context primitive + role map (onda 1.2)`

## Task 2 — Parse estruturado da refusal (`agent/refusal_fallback.go`)

Adicionar (sem quebrar o que existe — o transporte atual continua funcionando até a Task 4):

```go
type refusalSignal struct {
    stopReason      string                     // "refusal" | "content_filter" | ""
    category        string                     // stop_details.category (pode ser "")
    creditToken     *string                    // nil = ausente/null (sem credit)
    hasPrefillClaim *bool                      // nil = ausente
    prefill         []map[string]json.RawMessage // blocos de content da resposta recusada (p/ eco)
    messageID       string                     // id do message (log p/ operador)
}
func (s refusalSignal) isTerminal() bool // stopReason ∈ {refusal, content_filter}
```

- `detectRefusalInBuffer(buf []byte) refusalSignal`: se o buffer tem frames SSE (`event:`/`data:`), varre linhas: frame `data:` type `message_delta` → `delta.stop_reason` + `delta.stop_details` (`category`, `fallback_credit_token`, `fallback_has_prefill_claim`) + `message.id` quando presente; acumula blocos de `content_block_start`/`content_block_delta` (text, tool_use com id/name/input) para o eco. Se não é SSE: objeto JSON raiz com `type:"message"` → `stop_reason`/`stop_details`/`content[]` raiz. Casar `refusal` **E** `content_filter`.
- `buildPrefillEcho(body []byte, blocks []map[string]json.RawMessage) error`: se `hasPrefillClaim` != nil && == false → nil; senão unmarshal body, coletar ids de `tool_result` presentes no último user message, montar 1 assistant message com os blocos text (whitespace final do último bloco de texto cortado) + apenas tool_use com id casado, e append em `messages` se o conteúdo resultar não vazio.

RED (`refusal_signal_test.go`): SSE compacto com token+claim+prefill (assert todos os campos); SSE espaçado; `message_delta` sem stop_details → zerados; JSON não-streaming com token null; `content_filter` reconhecido; prefill: trim de whitespace final, tool_use sem match omitido, claim=false → sem eco, sem blocos → sem eco.
Commit: `feat(agent): structured refusal signal parsing (stop_details, credit token, prefill)`

## Task 3 — Construtor do request de retry (`agent/refusal_fallback.go`)

```go
const fallbackCreditBetaValue = "fallback-credit-2026-07-01"
func buildLadderRequest(req *http.Request, target string, sig refusalSignal) (*http.Request, bool)
```

- `req.GetBody()` → map JSON; `model=target`; `fallback_credit_token=*sig.creditToken` **só** se token != nil; `buildPrefillEcho` quando aplicável; headers = clone de `req.Header` garantindo `anthropic-beta: fallback-credit-2026-07-01`; `http.NewRequestWithContext(req.Context(), ...)` com `GetBody` definido; ok=false se body ilegível/sem model.

RED (`refusal_ladder_request_test.go`): body de retry preserva campo-a-campo system/messages/tools/tool_choice/thinking/cache_control (comparação JSON de chaves+valores inalterados) e troca só model/token/eco; token ausente → chave não existe no body; beta header presente e **idêntico** entre request original (já marcado) e retry; prefill anexado como última mensagem; `GetBody` nil → ok=false.
Commit: `feat(agent): ladder retry request builder (model swap + credit token + prefill echo)`

## Task 4 — Núcleo da ladder (reescrita do `refusalFallbackTransport`)

Mesmo arquivo `agent/refusal_fallback.go` (+ testes). Constantes:

```go
const (
    refusalBufferCap      = 1 << 20
    defaultRefusalFallbackModel = "claude-sonnet-4-6"
    modelSonnet55, modelSonnet5, modelOpus48 = "claude-sonnet-5-5", "claude-sonnet-5", "claude-opus-4-8"
)
```

Estado: `base http.RoundTripper`, `fallbackModel string` (env, default acima), `flipped atomic.Bool` (sticky legado), `pinnedModel atomic.Value` (sticky-to-accepted).

`RoundTrip` (caminho Claude — modelo do body começa com `claude-`):
1. Se `pinnedModel` != "" e != model atual → reescrever body (mesma primitiva de swap, preservando demais campos).
2. `req.Header.Set("anthropic-beta", fallbackCreditBetaValue)`.
3. `resp, err := t.base.RoundTrip(req)`; err/não-200 → passthrough (429/402 já normalizado pelo quotaAware lá dentro).
4. Drenar ≤ cap: `buf, complete := readAtMost(resp.Body, refusalBufferCap)` e fechar.
   - `complete=false` (acima do cap) → **degradação**: retorna a resposta com body = sniff-legado(MultiReader(prefix, resto ao vivo)); sem retry (comportamento de hoje para streams grandes).
   - `complete=true` → `sig := detectRefusalInBuffer(buf)`:
     - não-refusal → replay (Body=NopCloser(buf), ContentLength=len(buf)).
     - refusal → `target := matrix(model, StepCategoryFrom(req.Context()), sig)`:
       ```go
       func matrix(model string, cat StepCategory, sig refusalSignal, fallback string) string {
           if sig.creditToken != nil && model == modelSonnet55 { return modelSonnet5 } // único alvo permitido com credit
           if model == modelOpus48 { return fallback }                                  // opus recusa: terminal por definição
           if cat == StepOffensive { return modelOpus48 }
           return fallback
       }
       ```
     - `retryReq := buildLadderRequest(req, target, sig)`; `resp2 := t.base.RoundTrip(retryReq)`; drenar/detectar igual.
       - **segunda refusal** → `flipped.CAS(false,true)` (sticky p/ fallback do env) + log `[llm] ladder: second refusal ... request <id> → sticky <fallback>` + replay do buffer **original** (a engine vê o turn final de refusal, regra idle-turn intacta — `server/engine.go:780-787`).
       - **aceite** → `pinnedModel.Store(target)` + log `[llm] ladder: refusal on <model> resolved by <target> (<category|no-credit>); pinning client` + replay/wrapper do resp2.
- **Não-Claude** (deepseek/ollama/openai, ou body ilegível): comportamento legado exato de hoje (sniff + sticky flip, sem buffer/retry/header). Mantém testes existentes valídos para esse caminho.

Testes: evoluir o harness — `captureRT` vira `scriptedRT{responses []string}` (cada RoundTrip consome 1 body, grava lastBody+headers); `chunkedReader` existente continua valendo. Cenários (AC do design):
- `TestLadderRetryOnFirstRefusalThenPin`: opus recusa (sem token, ctx rotina) → 2º corpo = aceite em sonnet-4-6; assert lastBody do retry (model trocado, demais campos iguais, beta header presente); `pinnedModel`==sonnet-4-6; round seguinte já sai sonnet-4-6 sem tocar o provider.
- `TestLadderSecondRefusalGoesTerminalAndFlips`: dois corpos de refusal → flipped=true, body retornado = bytes da **primeira** refusal (idênticos), modelo pinned NÃO muda para o alvo (flip = fallback do env).
- `TestLadderCreditTokenRoute`: s5.5 recusa com token+claim+prefill → retry em sonnet-5 com `fallback_credit_token` no body + assistant message de eco (tool_use sem match omitido); beta header igual nos dois requests.
- `TestLadderOpusRefusalGoesToFallbackEvenOffensive`: ctx ofensiva + opus recusa sem token → fallback (não opus de novo).
- `TestLadderOffensiveNoTokenEscalatesToOpus`: s4.6 recusa, ctx ofensiva → retry em opus.
- `TestLadderContentFilterTreatedAsRefusal`.
- `TestLadderNonClaudePassthrough`: body deepseek, 200 end_turn → nenhum header beta, bytes idênticos, no flip mesmo com refusal-style body? (não-Claude mantém sniff legado: refusal de deepseek → flip, como hoje).
- `TestLadderAboveCapDegradesToLegacySniff`: stream >1 MiB com refusal no fim → sem retry (1 chamada ao scriptedRT), flip acontece via sniff ao consumidor drenar, bytes integros.
- `TestLadderNon200Passthrough`: 429/402 sem toque.
- Atualizar os 4 testes legados existentes (flip compact/spaced/echo/non-streaming/chunked) à semântica nova onde a mudança é intencional (primeira refusal agora pode vira terminal-com-flip em vez de flip-puro quando o retry também recusa).
Commit: `feat(agent): in-band fallback-credit ladder (matrix, 1 retry, pin, degrade over cap)`

## Task 5 — Montagem no `NewProvider` (`agent/provider.go`)

- Remover o parâmetro `refusalFallback` de `quotaAwareHTTPClient` (assinar `(proxy, sessionHeaderKey, userAgent string)`); atualizar os call sites de teste (`user_agent_test.go`, `provider_proxy_test.go`, `provider_capture_test.go`).
- Fim de `NewProvider` (após os wraps de HTTPTransport/bedrock, antes de `llm.NewProvider(lc)`):
  ```go
  fb := strings.TrimSpace(c.RefusalFallbackModel)
  if c.Format == llm.FormatAnthropic || c.Format == FormatBedrockGateway {
      if fb == "" { fb = defaultRefusalFallbackModel }
      client.Transport = newRefusalFallbackTransport(client.Transport, fb)
  }
  ```
  (Formato ollama/openai: não monta — modelo nunca é claude-*. DeepSeek via format anthropic: monta, mas no-op por modelo no request.)
- Verificar que o assert `client.Transport.(quotaAwareTransport)` nos 2 pontos antigos agora sempre acerta (ladder montada depois).

RED: `TestNewProviderMountsLadderForAnthropicDefault` (sem env → ladder ativa com default sonnet-4-6), `TestNewProviderMountsLadderForBedrockGateway`, `TestNewProviderNoLadderForOllama`, env override respeitado (`t.Setenv`). Usar stub de `c.HTTPTransport`/httptest p/ observar.
Commit: `feat(agent): mount refusal ladder on all anthropic-wire providers with default model`

## Task 6 — Categoria no engine (`server/engine.go`)

Em `intentWorkContext` (`server/engine.go:1390-1402`), junto aos pins:
```go
// Onda 1.2: intents de worker agem diretamente no alvo → passo ofensivo
// (alimenta a matrix da ladder de refusal; demais papéis ficam no default rotina).
workCtx = agent.WithStepCategory(workCtx, agent.CategoryForAgentKey("worker"))
```

RED: estender `server/task_llm_rotation_test.go` (mesmo harness) — após `intentWorkContext`, `agent.StepCategoryFrom(workCtx) == agent.StepOffensive`; e um caso de sanity: ctx de planner (execContextFor direto) segue rotina por default.
Commit: `feat(server): mark worker intent context as offensive step (onda 1.2)`

## Task 7 — Corpus de refusais (`db/refusals.go`)

```go
type RefusalRecord struct {
    Ts time.Time; TaskID, Model, ProfileName, StopReason, Category string; BurnedTokens int64
}
func (d *DB) RecentRefusals(ctx context.Context, since time.Time) ([]RefusalRecord, error)
```

SQL (pre-filter barato antes do cast; categoria por JSON com fallback regexp no raw):
```sql
SELECT ts, COALESCE(task_id,''), COALESCE(model,''), COALESCE(profile_name,''),
       (response_body::jsonb)->>'stop_reason',
       COALESCE((response_body::jsonb)->'stop_details'->>'category',
                (regexp_match(COALESCE(raw_response,''), '"category"\s*:\s*"([a-z_]+)"'))[1], ''),
       COALESCE(input_tokens,0)+COALESCE(cache_write,0)
FROM llm_records
WHERE position('"stop_reason"' in COALESCE(response_body,'')) > 0
  AND (response_body::jsonb)->>'stop_reason' IN ('refusal','content_filter')
  AND ts >= $1
ORDER BY ts DESC
```

RED (`db/refusals_test.go`, estilo testDSN/SkipPGUnavailable): inserir rows de shape real (amostra task 9: response_body `{"stop_reason":"refusal","text":""}`; uma com stop_details no JSON; uma com categoria só no raw SSE; uma row end_turn; uma row com response_body malformada e sem o marker) → assert seleção, categoria resolvida via cada caminho, burned tokens, filtro por since.
Commit: `feat(db): refusal corpus query over llm_records (onda 1.6)`

## Task 8 — Higiene de prompt (`agent/*tmpl`)

1. Auditar os 6 templates (worker `agent/worker.go:278`, planner `agent/planner.go:472`, goals `agent/goals.go:21`, mainagent `agent/mainagent.go:90`, auto/pentest `agent/promptcatalog.go`) por (a) construções que convidam `reasoning_extraction` ("show your thinking", "put reasoning in a field/tag", `<thinking>` nos prompts — grep por isso em todo o repo; hoje: não encontrado, confirmar) e (b) framing de engajamento autorizado nos ofensivos (worker/planner já dizem "authorized penetration testing system"; verificar/ajustar mínimo se faltar "authorized").
2. Mudança mínima: adicionar **uma frase** de engajamento autorizado/tráfego de teste sancionado nos templates worker e pentest (se a auditoria apontar lacuna); nenhum eufemismo que mude significado técnico.

RED: `agent/prompt_hygiene_test.go` — snapshot/guard tests: (i) todo template builtin contém "authorized" (ou justificativa documentada por papel), (ii) nenhum template/template de tool contém os padrões reasoning-extraction (lista de regexes), (iii) snapshot estável do texto de worker/planner (hash guard) para mudanças futuras serem conscientes.
Aplicação live (deploy): seed só preenche quando vazio → para refletir, `UPDATE agent_prompts p SET template_text=<novo> WHERE p.agent_id=(SELECT id FROM agents WHERE key IN ('worker','pentest')) AND template_text=<texto antigo>` (só rows ainda-default). Registrar contagem aplicada.
Commit: `chore(prompts): authorized-engagement framing + reasoning-extraction guard tests (onda 1.4)`

## Task 9 — Perfil `claude-sonnet-5` (data-only) + gate + deploy

1. Script `scripts/sql/onda1_profile_sonnet5.sql` (idempotente; copiar colunas do perfil irmão id=5 menos name/model, **pool_exclude=true** para não entrar na cadeia de failover):
   ```sql
   INSERT INTO llm_profiles(name, format, base_url, proxy, model, api_key, api_key_hint,
       rate_per_second, rate_per_minute, context_window_k, reasoning_effort, priority,
       pool_exclude, thinking_type, streaming, max_tokens, max_tokens_field,
       session_header_key, user_agent)
   SELECT 'sonnet-credit','anthropic',NULLIF(base_url,''),NULLIF(proxy,''),'claude-sonnet-5',
       api_key, api_key_hint, rate_per_second, rate_per_minute, context_window_k,
       reasoning_effort, priority, true, thinking_type, streaming, max_tokens,
       max_tokens_field, session_header_key, user_agent
   FROM llm_profiles WHERE id = 5
   ON CONFLICT (name) DO NOTHING;
   ```
   (Confirmar no deploy que a row resultante é coerente com os irmãos 1/3/5; se algum valor do irmão id=5 for inválido p/ este modelo, ajustar — ex.: max_tokens/thinking.)
2. **Gate**: narrow (`./agent/... ./server/... ./db/...` no container golang) → full `%TEMP%\opencode\full_gate.ps1`. Tudo GREEN antes de commit de onda.
3. Commit de onda: `feat(artex): onda 1 — fallback-credit ladder, offensive routing, refusal corpus, profile claude-sonnet-5`.
4. Deploy: `pwsh scripts\deploy.ps1 -SkipMerge` → aplicar no live `scripts/sql/onda1_profile_sonnet5.sql` + updates de prompt (Task 8) via `docker exec artex-postgres-1 psql -U artex -d artex` → `pwsh scripts\verify-deploy.ps1` → tag de rollback `docker tag artex:local artex:local-known-good-20261202`.
5. `verify-deploy.ps1` ganha seção 9 (corpus informativo):
   ```powershell
   # 9) Refusal corpus (onda 1): switch de gravação + contagem informativa
   $rec = docker exec artex-postgres-1 psql -U artex -d artex -t -A -c "SELECT value FROM public.settings WHERE key='llm_record';"
   $refs = docker exec artex-postgres-1 psql -U artex -d artex -t -A -c "SELECT count(*) FROM llm_records WHERE ts >= now() - interval '24 hours' AND position('""stop_reason""' in COALESCE(response_body,'')) > 0 AND (response_body::jsonb)->>'stop_reason' IN ('refusal','content_filter');"
   "llm_record=$rec (expect true) refusals_last_24h=$refs (informational)"
   ```
6. Retomar o ataque: `POST /api/tasks/9/control {"action":"resume"}` + recriar watch t9 (v6, agora c/ itens: lines `[llm] ladder:` nos logs, novas rows de refusal no corpus, in_flight/nodes).

## Sequência de execução

1→2→3→4→5→6 (núcleo ladder + wiring, commits próprios, gate narrow acumulado entre 4 e 6) → 7→8 (corpus + prompts) → 9 (gate full + deploy). Ondas 2–4 seguem em planos próprios após a onda 1 estabilizar no live.

## Riscos / notas

- **Latência de streaming**: respostas Claude <1 MiB passam a ser entregues em batch (buffer até EOF) — trade-off aceito no design (refusais são pré-output e pequenas; streams >1 MiB degradam para streaming ao vivo + sniff legado).
- **Bedrock-gateway**: ladder passa a montar também nesse formato (fb era zerado antes); no-op se o gateway não devolver token (fallback puro, como a pesquisa prevê).
- **Retry duplicado no recorder**: `llmrec` verá os 2 attempts (request/response capturados nas camadas de baixo); contabilidade usa o corpo final retornado — validar no post-deploy pela primeira row pós-ladder.
- **WIF/CVP (item 1.5)**: ação do operador no console Anthropic, deadline dura **2026-12-15**; lembrar no report final.
- Rollback: tag `artex:local-known-good-20261202` (imagem) + revert do commit de onda; rows de perfil/prompt são aditivas e removíveis (`DELETE FROM llm_profiles WHERE name='sonnet-credit'`).

## Ledger de execução (inline, executing-plans)

- [x] Task 1 — `agent/step_category.go` + test · RED `undefined: StepRoutine` → GREEN 3/3 PASS · commit `8edd699`
- [x] Task 2 — parse estruturado da refusal · RED `undefined: detectRefusalInBuffer/buildPrefillEcho` → GREEN 9/9 PASS (bug de fixture: fragmento partial_json fechava string cedo; código ok) · commit `cf130b6`
- [x] Task 3 — construtor do request de retry · RED `undefined: buildLadderRequest/fallbackCreditBetaValue` → GREEN 5/5 PASS · commit `2d33e05`
- [x] Task 4 — núcleo da ladder (reescrita do transporte) · RED `fb.RoundTripMust undefined` → GREEN: narrow ladder+legacy PASS, `./agent/` full `ok 90.5s` · deltas aceitos: (a) nome `ladderTarget` (plano tinha `matrix`); (b) builder ok=false quando target==cur (worker já no fallback) → **re-issue do mesmo body uma vez** (`resetRequestBody`) antes de terminal; (c) retry não-200/erro → terminal c/ sticky; (d) 2 testes legados evoluídos: `TestRefusalFallbackResolvesByRetryAndPins` (aceite → pin, não flip) e `TestRefusalFlipsAcrossChunkedReads` (stub entrega reader fresco por chamada → 2ª refusal → terminal); (e) bug pego no GREEN: degradação above-cap servia `buf[:cap]` e perdia 1 byte (consumi cap+1) → `buf` completo · commit `889ef3c`
- [x] Task 5 — montagem no `NewProvider` · `quotaAwareHTTPClient` perde o parâmetro `refusalFallback` (call sites: provider.go + provider_capture_test×3 + provider_proxy_test×5 + user_agent_test); ladder monta NO FIM de `NewProvider`, fora da cadeia inteira (proxy/session/UA/429-402 aplicam aos 2 attempts); bedrock-gateway agora também recebe fb (antes zerado — no-op p/ gateway sem token); corrige panic latente: com fb setado `client.Transport` não era mais `quotaAwareTransport` e o assert em :434/:470 quebraria · narrow PASS 18.9s, full `./agent/` green ×2 seguidos (104.5s, 138.6s) após 1 FAIL isolado 279s que não reproduziu (flake ambiental; diff é no-op semântico nos unit tests c/ fb="") · commit `ec623df`
- [x] Task 6 — categoria no engine (`intentWorkContext`) · RED `TestIntentWorkContextMarksOffensiveStep` (+ sanity: ctx de planner segue rotina) → GREEN: narrow PASS + full `./server/` `ok 802.7s` com `-timeout 15m`; o FAIL anterior em 600.2s era o timeout default de 10min do go-test (a suite mede 13,4 min — H1 confirmada, sem hang; as goroutines `enrich.New` no dump eram vazamento por manager, não a causa) · `full_gate.ps1` regenerado com `-timeout 30m` no go test (script original perdido junto com o mailhog_watch) · commit `e5b698d`
- [x] Task 7 — corpus de refusais (`db/refusals.go`) · RED `d.RecentRefusals undefined` → GREEN `TestRecentRefusals PASS 2.28s` em PG live (categorias via stop_details JSON, via regexp no raw SSE e ausente; burned=input+cache_write; filtro since; end_turn e body malformada sem marker excluídas antes do cast jsonb) · commit `9be92e1`
- [x] Task 8 — higiene de prompt · auditoria dos 8 templates builtin: 7/8 já dizem "authorized" (`goals` = decomposer sem alvo → exceção documentada no teste); zero marcadores de reasoning-extraction ("show your thinking", `<thinking>`, "put reasoning in..." etc.) → sem mudança de template, os testes ancoram o estado: `TestPromptHygieneAuthorizedFraming` + `TestPromptHygieneNoReasoningExtraction` + `TestPromptHygieneHashGuard` (sha256 de worker/planner: fb6d0e…/1bd1f5…) · `go test ./agent/ -run TestPromptHygiene ok 0.111s` · commit `954255c`
- [x] Task 9 — perfil `sonnet-credit` (claude-sonnet-5, pool_exclude=true) + gate full + deploy · gate GREEN 24,5min (build 6,4m / vet 2,4m / intercept 28s / server 399s / db 185s / sandbox 0,2s); tentativas anteriores: (a) args docker como string única → exit=125, corrigido com array+splat; (b) todas as seções green mas SIGTERM em 60min c/ build a 31,5min (I/O flake do host, não código — rerun isolado de cada seção verde) · deploy `-SkipMerge` + tag `artex:local-known-good-20261203`; SQL aplicada no live (perfil id=11 `sonnet-credit`, espelho do id=5, fora da pool); verify-deploy §1–9 GREEN (egress enforce OK, llm_record=true, corpus 5/24h, runner parity restaurada via force-recreate); task 9 retomado 06:50 UTC (`resume_planning` já despausa; `resume` explícito ficou redundante); **primeiro evento da ladder em produção 06:51:38**: refusal em claude-opus-4-8 (planner) resolvida por claude-sonnet-4-6 (cyber), client pinned — nota: attempts consumidos pela ladder não chegam ao llmrec (senta acima do transporte); o evento autêntico é a line `[llm] ladder:` · t9-watch v6 criado (`%TEMP%\opencode\t9watch.ps1`: ladder 3h + corpus 2h + liveness com grace 15min, state `%TEMP%\opencode\t9watch_state.json`) · wave commit `649486c`
