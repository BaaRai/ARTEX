# Token Intelligence / Local RAG

This feature adds a local retrieval, cache, measurement and learning loop to ARTEX. It is a local-first extension of the existing `llm_usage` ledger and does not change provider billing or send prompt content to a new service.

## Brief feature descriptions

- **Local RAG** (`rag/`): ingests local text into normalized chunks with content hashes, BM25 lexical ranking, a deterministic local embedding provider, and hybrid search. It supports an optional external embedding sidecar through `ARTEX_RAG_EMBED_URL` / `ARTEX_RAG_EMBED_MODEL`.
- **Prompt cache** (`intelcache/`, `db/prompt_cache_entries`): builds stable cache keys from model, profile, task, prompt version and the stable prefix. Provider cache-read/cache-write token counts are recorded with hit/miss and saved-token counters.
- **Semantic cache** (`intelcache/`, `db/semantic_cache_entries`): stores query/answer pairs by namespace and finds close matches with a similarity threshold. Exact normalized queries always win; similar queries only hit above the threshold.
- **Token metrics** (`tokenintel/`, `db/token_metrics`): records one local-vs-online token row per LLM call, with input/output deltas, delta percentage, saving percentage, cache tokens, RAG tokens, compaction savings and prompt version.
- **Quality events** (`db/token_quality_events`): records quantitative/qualitative labels such as success, partial, failure, cache hit, RAG hit, tool error and human approved, with a numeric quality score.
- **Local learning** (`learning/`, `db/learning_samples`, `db/learning_insights`): derives deterministic insights from token deltas, cache hits and quality regressions. Insights stay in `shadow`; promotion is explicit and gated by confidence.
- **Dashboard panel**: shows token diff, RAG counts, cache counters and learning insights on the dashboard.

## Formulas

- `delta_in = actual_in - local_in`
- `delta_out = actual_out - local_out`
- `delta_pct = (actual_total - local_total) / local_total * 100`, or `0` when local total is `0`
- `saving_pct = (baseline_total - actual_total) / baseline_total * 100`, or `0` when baseline is `0`
- `hit_rate = hits / (hits + misses)`, or `0` when no calls were recorded

The local token estimator is deterministic: `ceil(runes / 4) + ceil(words / 10)` over the joined system prompt, serialized messages and serialized tools. It is a planning estimator, not a tokenizer replacement.

## Endpoints

- `GET /api/tokens/diff`: diff summary, recent metrics and quality summary.
- `GET|POST /api/tokens/quality`: read or record a quality event.
- `GET /api/rag/stats`: document, chunk, query, cache-hit and embedded-chunk counts.
- `GET /api/rag/documents`: list documents, or pass `?document_id=<id>` to list chunks.
- `POST /api/rag/ingest`: ingest `{doc_key,title,source,tags,text,max_tokens,overlap}`.
- `POST /api/rag/search`: search `{query,limit,mode,namespace,task_id,use_cache}` with mode `hybrid`, `bm25` or `vector`.
- `GET /api/cache/stats`: prompt and semantic cache stats plus recent entries.
- `GET /api/cache/semantic?namespace=<ns>&query=<q>`: semantic cache lookup.
- `POST /api/cache/semantic`: store `{namespace,query,answer,tokens}`.
- `POST /api/cache/prompt`: record provider prompt-cache usage.
- `GET|POST /api/learning/samples`: list or record learning samples.
- `POST /api/learning/evaluate`: derive and upsert insights from stored samples.
- `GET /api/learning/insights`: list insights.
- `POST /api/learning/promote`: promote `{ids,min_confidence}` after the gate passes.
- `POST /api/learning/reject`: reject `{id}`.

## Host tools

- `token_diff_summary`: read token diff totals.
- `rag_search`: search the local RAG index.
- `learning_insights`: list local learning insights.

## Storage

Migration `0024_token_intelligence.sql` creates `token_metrics`, `token_quality_events`, `rag_documents`, `rag_chunks`, `rag_query_stats`, `prompt_cache_entries`, `semantic_cache_entries`, `learning_samples` and `learning_insights`. The same DDL is mirrored in `db/schema.sql`.

## Configuration

- `ARTEX_RAG_EMBED_URL`: optional HTTP endpoint that accepts `{"text":"...","model":"..."}` and returns `{"embedding":[...]}`.
- `ARTEX_RAG_EMBED_MODEL`: model name sent to the sidecar.
- Without the sidecar, ARTEX uses a deterministic local hash embedding and stores vectors as JSONB. No PostgreSQL extension is required. If the `vector` extension is already installed, migration 0027 adds an optional `embedding_vector vector(128)` column plus an HNSW cosine index, and vector search uses it automatically.

## Guardrails

- No prompt or response bodies are added to `token_metrics`; only sizes, counters and version labels.
- Learning never modifies prompts, agents or model behavior automatically. Promotion is manual and validated by `learning.CanPromote`.
- Semantic cache hits are recorded and returned as cached results; they do not execute tools or mutate task state.
- The existing provider prompt cache remains provider-owned. ARTEX only records its token impact and stable key.
