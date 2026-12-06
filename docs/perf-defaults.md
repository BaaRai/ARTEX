# Token and speed defaults

ARTEX ships with defaults that cut tokens per task and wall-clock time. Each one
has an environment variable to turn it off or tune it. Measure any change with
`scripts/benchmark/token_report.py` (see [perf-baseline.md](perf-baseline.md)).

| Setting | Default | What it does | Turn off |
| --- | --- | --- | --- |
| Default Anthropic model | `claude-sonnet-5-5` | Used when an Anthropic profile names no model. Pin a stronger model per role in System → Agents where it pays off (usually the planner). | Set the model on the profile |
| `ARTEX_TOOL_RAG` | workers | Each worker call carries full schemas only for the core tools and the 12 tools most relevant to the intent (`ARTEX_TOOL_RAG_TOPK`). The rest are listed by name and can be loaded on demand. The planner keeps its full, stable tool list so its prompt stays cached across rounds; `ARTEX_TOOL_RAG=1` applies it to every agent. | `ARTEX_TOOL_RAG=0` |
| `ARTEX_CACHE_PREFIX` | on | Splits the worker system prompt so workers can share its cached static part (Anthropic). | `ARTEX_CACHE_PREFIX=0` |
| `ARTEX_WORKER_DEFAULT_MAX_TURNS` | 40 | Turn cap for workers whose agent config has no limit. The run ends with a wrap-up turn. | `0` = unlimited |
| `ARTEX_WORKER_STALL_LIMIT` | 25 | After this many action tool calls in a row without a write-back, action tools are refused until the worker records what it learned. Graph reads and polling a background job don't count. | `0` = off |
| `ARTEX_PLANNER_SKIP_UNCHANGED` | off | Opt-in. Skips an edge-triggered planner round when no event is pending and the graph is unchanged since the last clean round. Some operator actions (asset scope, a user-added credential, a timeout extension) then wait for the next heartbeat before the planner reacts. | set to `1` to enable |

## Which provider benefits from what

- **Local models (Ollama) and free API tiers** gain the most from Tool RAG, the turn cap and the stall guard: every token they don't process makes a call faster, and smaller prompts fit in a local model's context.
- **Anthropic API with prompt caching:** tool schemas render before the system prompt in the cache, so a tool list that changes per intent stops sibling workers from sharing one cached prefix on their first turn. Caching within one worker run still works. If you run only on the Anthropic API, compare a task with `ARTEX_TOOL_RAG=0` against the default and keep the cheaper one.

## Ollama: raise the context size

Ollama's default context window is much smaller than an ARTEX prompt, and Ollama
drops the start of a prompt that doesn't fit without returning an error. Local
runs then look far worse than the model is. Before using Ollama with ARTEX, start
it with a larger context, for example:

```bash
OLLAMA_CONTEXT_LENGTH=32768 ollama serve
```

Run one worker at a time on a local model (System → Settings) so the larger
context fits in memory.
