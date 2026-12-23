# LLM data retention

ARTEX writes model-call records to its own PostgreSQL database. A hosted model
provider's retention policy applies to the data it handles. ARTEX's recording
settings apply to this deployment's copy.

## Model-call records

| PostgreSQL table | Default | What ARTEX stores |
| --- | --- | --- |
| `llm_records` | Off. The **Recording** toggle on the **LLM recording** page controls `llm_record`. | System prompts, message history (which can include tool results), tool names and request options, reply text, model reasoning when returned, and error details. The row also includes the model and profile, task and session IDs, worker, timestamp, latency, status, and token counts. When the provider transport captures raw HTTP bodies, the row can also include the outgoing request body, streamed response, and retry error bodies. |
| `llm_usage` | The recorder meters usage regardless of the recording toggle. | Timestamp, task and exploration IDs, worker, model and profile, call status and latency, and input, output, and cache token counts. This ledger contains no prompt or reply text. |
| `llm_context` | On. Set `ARTEX_CONTEXT_TELEMETRY=0` and restart ARTEX to stop these writes. | Timestamp, task ID, worker, model and profile, status, token usage, message and tool counts, and byte sizes for prompts, messages, and tool results. This telemetry contains no message or tool content. |

The recording toggle applies when each call starts. Turning it off leaves
existing rows in place, and calls already in flight can still finish recording.
For context telemetry details, see [LLM context size telemetry](context-telemetry.md).

## Transcripts, diagnostics, and trace exports

ARTEX keeps task and chat transcripts under `<data-dir>/transcripts`. These can
contain user messages, assistant replies, and tool activity. Session transcripts
are written independently of the LLM recording toggle.

Backend diagnostics in PostgreSQL (`server_logs`) can also include LLM retry or
failure messages. Provider errors can contain text from an error response.
These diagnostics are independent of the **Recording** toggle.

OpenTelemetry export is disabled by default. When enabled, LLM call spans include
metadata such as model, conversation and task IDs, and token usage. Reply text
requires opting in to content capture. Exporting model reasoning also requires
`ARTEX_OTEL_CAPTURE_REASONING=true`. The LLM call spans omit prompt text. See the
[OpenTelemetry settings](OPS.md#2-configuration-precedence).

## Deleting and retaining records

The model-call tables have no built-in age-based expiry. Delete request and
response records for a selected task from the **LLM recording** page, or select
**LLM request/response records** when deleting the task. Task deletion retains
the usage ledger for historical accounting. Context telemetry rows can be
pruned separately by the database operator.

Task archives can include task transcripts, LLM request and response records,
and usage rows. Previously created archives, database backups, data-directory
backups, and exported traces can keep their own copies after deletion from the
live database. See [task archive storage](task-archive-storage.md) and
[backup and restore](OPS.md#3-backup-and-restore).
