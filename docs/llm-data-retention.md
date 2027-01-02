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

### Recording privacy mode

Set `ARTEX_LLM_RECORD_PRIVACY=1` in the ARTEX server environment and restart
that server. Use a server build that includes recording privacy mode before
enabling recording. The GHCR Compose file may default to an older release
that does not support this option. Set `ARTEX_IMAGE_TAG` to a release that
includes it and pull the image using the deployment's Compose file arguments,
or build the server image from updated source. For a supplied Compose
deployment, set the option in `.env` and
run `docker compose up -d artex` with the same Compose file arguments used for
the deployment. Compose recreates the service when its configuration changes.
`docker compose restart` retains the previous container environment. A shell
variable can override `.env`, so unset or update any exported
`ARTEX_LLM_RECORD_PRIVACY` value first. After recreation, verify that
`docker compose exec -T artex printenv ARTEX_LLM_RECORD_PRIVACY` prints `1`
(use the same Compose file arguments here as well). This verifies the
environment setting; confirm separately that the running image includes the
feature before turning on recording.
The mode applies to newly started calls when **Recording** is on;
the existing recording toggle remains off by default.

- The normalized request and response retain message and tool identities,
  non-secret content, status and usage. Recognized structured credential fields
  (such as passwords, API keys, and bearer tokens) are masked. JSON-encoded
  objects and arrays are scanned within text values, including within surrounding
  prose or matching tool-output frames. Known credentials from the same record
  are also masked in textual echoes, including JSON numeric values and text
  spanning embedded JSON boundaries. An entire intersected fragment may be
  withheld if the credential covers only part of its structure. Numeric
  literals are matched by exact numeric value, including equivalent decimal
  or exponent spellings. Short textual values are matched only when an
  entire string or numeric value equals the credential.
  Recognized header aliases, header name/value pairs, textual echoes using the
  standard Go JSON/string-quoted spellings, and generic payload keys are
  covered. Other arbitrary escape spellings in free text may remain. Structured
  authorization decisions with a recognized status and review ID retain those
  fields when credential discovery completes successfully. If credential
  discovery encounters ambiguous credential content or cannot complete within
  its bounds, potentially sensitive content is withheld
  with an explicit marker while the known message/tool identities and usage
  are retained.
- Raw provider request/response bodies and provider error details are omitted
  in this mode. Fragmented streaming content and opaque error bodies cannot be
  reliably scrubbed. The response retains captured HTTP attempt status codes,
  byte counts, truncation and attempt-limit markers, and both normalized bodies identify the
  `structured-credentials` privacy mode. These records are not raw wire copies.
- This is a structured-field protection, not a guarantee of de-identification
  of arbitrary free text. Unknown secrets in free text or malformed structured content, and earlier records,
  are outside its coverage. Activity, transcripts, diagnostic logs and OpenTelemetry are
  separate stores, unaffected by this setting.

When the environment setting is off or unset, enabled LLM recording retains
its existing full-debug behavior. No provider request, reply, or live tool
execution is changed by the recording privacy mode.


## Transcripts, activity, diagnostics, and trace exports

- Task and chat transcripts live under `<data-dir>/transcripts`. They can
  contain user messages, assistant replies, and tool activity.
- Task activity in PostgreSQL (`activity`) and chat activity
  (`conversation_activities`) can include replies, model reasoning, and tool
  calls and results. Chat activity also stores user messages.
- The `/btw` side-question feature stores the latest parent context snapshot
  and any replay summaries in `side_question_sessions`. It stores question and
  answer text in `side_question_requests`.
- With experimental noa compression enabled, ARTEX keeps originals under
  `<data-dir>/noa/<session>`. For a standalone chat, the directory is
  `<data-dir>/noa/chat-<session-key>`, where `<session-key>` is the chat's
  `conversations.session_key` value (or `conv-<id>` for legacy rows created
  before session keys were added).
- Backend diagnostics in PostgreSQL (`server_logs`) can include LLM retry or
  failure messages. Provider errors can contain text from an error response.

These stores are independent of the **Recording** toggle.

OpenTelemetry export is disabled by default. When enabled, LLM call spans include
metadata such as model, conversation and task IDs, and token usage. Reply text
requires opting in to content capture. Exporting model reasoning also requires
`ARTEX_OTEL_CAPTURE_REASONING=true`. The LLM call spans omit prompt text. See the
[OpenTelemetry settings](OPS.md#2-configuration-precedence).

## Optional side-question expiry

By default, ARTEX keeps side-question sessions indefinitely. Read
`side_question_retention_days` with `GET /api/settings`. To expire inactive
sessions after 30 days, send `{"side_question_retention_days":30}` to
`PUT /api/settings`. The API accepts whole numbers from 0 to 36500.
Set it to 0 to stop expiry. Missing, unreadable or invalid settings also
disable expiry.

The server checks at startup and hourly, in batches of up to 50 sessions
and at most 40 batches per sweep. Each batch reads the current setting.
A session expires only when its last activity and every request are **older**
than the window (24 hours per day). The server skips sessions with running
requests or checkpoints waiting to be saved in that server process. If a
checkpoint arrives before the final check, the server rolls back the batch
and retries within the same 40-batch limit. Once a session passes that check,
a new checkpoint for it waits for the transaction to finish. After a successful
deletion, the new checkpoint starts a fresh session without the old history.
New parent checkpoints, replay summaries, request updates and
clearing history count as activity. Opening the panel, paging through history,
submitting a question or connecting to its event stream also refreshes the
session. The server records access at most once every five minutes. To give
even an unrecorded access the full retention window, cleanup allows five
extra minutes after the recorded session timestamp. Background history
preloads and polling do not refresh it. Legacy rows without timestamps get
a full window from their first inspection by an enabled sweep.

Expiry deletes the session, including its context snapshot and replay
summaries, and cascades to all its question and answer rows. The parent
chat or task remains. Run the main agent again to create a new checkpoint
before asking another side question. Expiry leaves model-call records,
usage, transcripts, backups and existing task archives intact. Save any
request IDs needed to locate model-call records before enabling expiry.
Restoring a task archive starts a fresh window for its side questions.
A database backup can restore old timestamps and the saved setting, so
check both before restarting the server after a database restore.

## Deleting and retaining records

The model-call tables have no built-in age-based expiry. Stop the relevant task
or chat and wait for active calls to finish before manually removing its
records or files.

- **Task request and response records.** Delete records for the selected task
  from the **LLM recording** page, or select **LLM request/response records**
  when deleting the task. This removes rows from `llm_records`. Transcript
  files and activity rows have separate cleanup paths.
- **Chat request and response records.** Standalone chat rows have the chat's
  `<session-key>` as `session_id` and an empty task ID. Before deleting a
  standalone chat, look up its effective session key in PostgreSQL:
  `SELECT COALESCE(NULLIF(session_key, ''), 'conv-' || id) AS session_key FROM conversations WHERE id = <chat-id>;`
  (newly created chats use a random `conv-<32hex>` key; legacy rows without one
  fall back to `conv-<id>`). Filter records by that session on the
  **LLM recording** page. They survive chat deletion and task-scoped record
  deletion. A database operator can remove the `llm_records` rows by exact
  `session_id`. If the chat was already deleted, a database backup from before
  the deletion may still contain the `id` to `session_key` mapping.
- **Activity and transcripts.** Deleting a task removes its task activity rows.
  Select **Task files** during task deletion to also remove task transcripts.
  Deleting a standalone chat removes its activity rows and attempts to remove
  command-output spills. Its transcript remains on disk. For manual cleanup,
  look up `<session-key>` before deleting the chat, then remove
  `<data-dir>/transcripts/<session-key>.jsonl` and any matching sidechain
  directory if present. For a task whose files were kept, remove its
  transcript files and directories with the `exp<exploration-id>-` prefix.
- **Chat workspace.** Deleting a standalone chat keeps its workspace at
  `<data-dir>/sessions/<session-key>/`, including attachments in `uploads/`.
  After active calls finish, remove individual files or delete that chat's
  workspace to remove all its files.
- **Side questions.** Deleting the parent task or standalone chat removes its
  side-question session and request rows. **Clear history** in the side-question
  panel removes the question and answer rows and resets the replay summaries.
  The latest parent context snapshot stays in the session row. The panel
  sends the last question ID it displayed as `latest`. If history changed
  to a different last question, the server returns 409 and leaves the new
  history and any active answer alone. Older clients that omit `latest`
  still clear the entire history.
- **Side-question model-call records.** When recording is enabled, task side
  questions are included in the task's `llm_records` rows. For standalone chats,
  the side-question calls use `exp0-btw-<request-id>` as the `session_id` and
  `0` as the task ID. Before clearing side-question history or deleting the
  chat, identify its request IDs by joining `side_question_requests` to
  `side_question_sessions` on `session_key` and filtering by the chat's
  `conversation_id`. A database operator can then remove `llm_records` rows
  for those exact session IDs. The `exp0-btw-` prefix is shared by chats.
  If history was already cleared, a database backup from before the deletion
  may still contain the request-ID mapping. Without that mapping, the live
  tables cannot reliably link the remaining records to a specific chat.
- **Noa originals.** Task and chat deletion leave the compression archive on
  disk. Remove the matching session directories under `<data-dir>/noa` (for
  standalone chats, `<data-dir>/noa/chat-<session-key>`) to remove those
  copies.
- **Usage, context telemetry, and diagnostics.** Task deletion retains the
  usage ledger for historical accounting. A database operator can prune
  context telemetry and diagnostics separately. The logs page's **Clear**
  button clears the current view. ARTEX has no built-in expiry or removal
  action for `server_logs` and reloads up to 100 of the most recent persisted
  log rows at startup.

Task archives can include task transcripts, LLM request and response records,
usage rows, and both side-question tables. Previously created archives,
database backups, data-directory backups, and exported traces can keep their
own copies after deletion from the live database. See
[task archive storage](task-archive-storage.md) and
[backup and restore](OPS.md#3-backup-and-restore).
