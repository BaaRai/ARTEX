# ARTEX Neutral LLM Engineering Benchmark (Phase 4)

Harness neutro para medir **exclusivamente** métricas de engenharia de serving e loop LLM no ARTEX.

## Escopo (estritamente neutro)

Mede apenas:
1. **Tokens e custo por execução** — integrado diretamente ao schema e cálculo de `db/llm_usage.go` (`llm_usage` + `db.UsageCostMicros`).
2. **Latência (p50 / p95 / p99) e TTFT (Time-to-First-Token)** — medidos via streaming SSE no modo `probe` ou lidos do ledger `llm_usage`.
3. **Taxa de erro de parsing de tool-call** — reutiliza diretamente os hooks da Fase 3 (`llmrec.DetectToolCallFormatFromBody` e `agent.InspectOpenAIToolCallBody` sobre `agent/openai_toolcall_compat.go`) cobrindo `openai_structured`, `qwen3_xml` (vLLM) e `jinja_json_xml` (llama-server).
4. **Eventos de context-overflow e pressão de janela** — contagem neutra de erros de limite de contexto e chamadas acima do limiar da janela configurada (default: `>= 85%` de `128000` tokens).
5. **Comparação Baseline vs Atual e Veredito** — gera relatório comparável em JSON + Markdown. Quando nada foi efetivamente medido (`total_calls == 0` ou sem amostras de latência), o veredito é obrigatoriamente `INSUFFICIENT` (código de saída `3`), nunca um falso `PASS`.

## Como rodar

### 1. Self-check offline (sem GPU, sem rede, sem Postgres)
```bash
go run ./cmd/artex-llm-bench --self-check \
  --out-json bench-results/self-check.json \
  --out-md bench-results/self-check.md
```

### 2. Probe ao vivo contra endpoint OpenAI-compatível (vLLM / llama-server / Colab)
```bash
go run ./cmd/artex-llm-bench \
  --mode probe \
  --base-url https://SEU-TUNEL.trycloudflare.com/v1 \
  --api-key "$LLM_API_KEY" \
  --model qwen3.8-27b-heretic \
  --runs 5 \
  --context-window 128000 \
  --out-json bench-results/current.json \
  --out-md bench-results/current.md
```

### 3. Leitura do Postgres do ARTEX (`llm_usage` + `llm_records`) com comparação de baseline
```bash
go run ./cmd/artex-llm-bench \
  --mode db \
  --dsn "postgres://artex:SENHA@localhost:5432/artex?sslmode=disable" \
  --since 24h \
  --context-window 128000 \
  --baseline bench-results/baseline.json \
  --out-json bench-results/current.json \
  --out-md bench-results/current.md
```

### 4. Via Docker Compose standalone (`docker-compose.llm-bench.yml`)
```bash
docker compose -f docker-compose.llm-bench.yml run --rm bench-runner \
  --self-check --out-json /results/self-check.json --out-md /results/self-check.md
```

## Códigos de saída

- `0`: `PASS` — telemetria real medida e dentro dos limiares de engenharia.
- `1`: erro de execução/CLI.
- `2`: `REGRESSION` — violação de limiar absoluto (ex.: parse error rate > 2%, overflow > 0) ou regressão frente ao baseline.
- `3`: `INSUFFICIENT` — nenhuma chamada ou latência medida.
