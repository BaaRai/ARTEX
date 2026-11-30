# Replay harness and live comparison: runbook

Two instruments share one report format and are never presented as each other.

| | Replay | Live comparison |
|---|---|---|
| Where | CI and the workstation, no model | the owner's instance, a real model |
| Measures | what the host sends and does: request bytes, calls, retries, trace bounds, cache markers, safety refusals | tokens the provider reports, cost, quality |
| Tools | `llmreplay` package, `replaytest`, `scripts/replay/gate.sh` | `scripts/benchmark/run_bench.py`, `scripts/replay/compare.sql`, `scripts/replay/manifest.sh`, the `llmreplay` binary's `compare` subcommands |

This page covers the live comparison and the dry run that proves its tools before model time is spent. Section 7
covers the replay suite, its fixtures and the replay gate (`scripts/replay/gate.sh`, details in its header). The
design is recorded in [ADR 0014](adr/0014-replay-harness.md).

## 1. The tools

| Tool | What it does | What it never does |
|---|---|---|
| `scripts/replay/manifest.sh` | Prints the effective setup of a running instance as fixed `name=value` lines. | Print an environment, the output of `docker inspect`, a base URL, a proxy, a key or a DSN. |
| `scripts/replay/compare.sql` | Prints one JSON document per section for one task, in a read-only transaction that is rolled back. | Select a prompt, a reply, a finding or goal text, an error message, a host or URL, or anything of an LLM profile. |
| `scripts/benchmark/run_bench.py` | Deploys the corpus, creates the task, waits, judges the findings, writes the result directory. | Judge with the subject model, unless `--allow-self-judge` is given. |
| `llmreplay rows-from-sql` | Turns the sections of `compare.sql`, the manifest and the runner's result into one report row (schema `artex.replay-report/v1`, run total). Every number keeps its source; nothing is divided. | Accept malformed, incomplete or inconsistent input (exit code 2), or quote a value of the input in an error. |
| `llmreplay compare ...` | Compares rows, derives thresholds from baseline rows, evaluates threshold checks. | Print a ratio for a counted metric. |

Build the `llmreplay` binary by hand (the release build and the image build do not include it):

```bash
git archive --format=tar HEAD | docker run -i --name llmreplay-build golang:1.26 \
  sh -c 'mkdir /src && tar -C /src -xf - && cd /src && GOTOOLCHAIN=local CGO_ENABLED=0 go build -o /llmreplay ./llmreplay/cmd/llmreplay'
docker cp llmreplay-build:/llmreplay "$PRIVATE_DIR/llmreplay"
docker rm llmreplay-build
```

`$PRIVATE_DIR` is a directory outside this repository where raw outputs are kept (section 6). `CGO_ENABLED=0`
makes a static binary, so it also runs in the `debian:bookworm-slim` container of the dry run (section 5).

### Fields printed by `manifest.sh`

In this order, one `name=value` per line, nothing else:

`ARTEX_WORKER_CONTEXT`, `ARTEX_BOUNDED_CONTEXT`, `ARTEX_CACHE_PREFIX`, `ARTEX_COMPACTION_MEMO`,
`ARTEX_DATA_ENVELOPE`, `ARTEX_TOOL_RAG`, `ARTEX_BUDGET` (each as set in the running container: the value,
`<empty>`, `<unset>` or `<invalid>`), `image_digest`, `source_commit`, `profile_name`, `model`,
`context_window_k`, `price_input_per_m`, `price_output_per_m`, `price_cache_read_per_m`,
`price_cache_write_per_m`, `corpus_version`, `task_id`, `start`, `end`, `status`.

Each flag is read by its own name from the running container, so the manifest records what the instance runs
with, not what was intended. A value that does not match a narrow pattern prints as `<invalid>`. The profile
fields come from the profile the task uses (name, model, context window and the four prices only). Usage:

```bash
scripts/replay/manifest.sh --container <artex-container> --task-id <id> --corpus-version <version> [--commit <sha>]
# when psql is not installed where the script runs:
MANIFEST_PSQL='docker exec -i <db-container> psql -U <user> -d <database>' scripts/replay/manifest.sh ...
```

`--commit` is the commit the image was built from; the default is the HEAD of this checkout, which is right only
when the image was built from it. `scripts/replay/manifest_test.sh` tests the script with stand-in tools; with
`--docker` it also runs one real throwaway container.

### Sections printed by `compare.sql`

```bash
psql -X -q -v ON_ERROR_STOP=1 -v task_id=<id> -t -A -f scripts/replay/compare.sql > "$RUN_DIR/sections.jsonl"
```

One line each: `task` (status, start, end, limits; the judge gates, scope refusals and out-of-scope requests print as
`unknown` because the database does not hold them), `calls` (attempts, first attempts, retries by lane and
purpose), `turns_per_intent` (worker lane, first attempts, p50, p90, max), `provider_usage` (input, output,
cache read, cache write by lane, each beside the number of calls that reported no usage at all),
`neutral_bytes` (request, system, messages, tool schema, tool results by lane), `errors` (by lane, status and
reason class), `facts` (by source), `findings` (by status; with evidence; with a node), `goals` (met and set) and
`tool_calls`. A zero in `provider_usage` is a report of nothing unless `zero_usage_calls` is zero. A task that
does not exist prints no `task` line and empty sections.

## 2. Fixed inputs

One release image (its digest is in the manifest). One LLM profile for the subject model through Ollama, with
context window, prices and the streaming setting recorded. A judge model that is not the subject model
(`scripts/benchmark/README.md`). One corpus from `scripts/benchmark/ground_truth`, deployed locally by the runner
as an authorized lab target the owner controls, with its version recorded. The same goal text, timeout, worker
count and heartbeat for every run. Every other optimisation flag unset.

Two cohorts. **L**: `ARTEX_WORKER_CONTEXT` unset. **K**: `ARTEX_WORKER_CONTEXT=1`. The flag is read from the
process environment, so changing cohort means recreating the container with the other environment, then reading
the manifest to confirm it. Each run uses a fresh corpus container and a new task.

## 3. Order and thresholds

1. Dry run (section 5) once for one L and one K run.
2. Three baseline L runs. Their spread (largest minus smallest) is reported for every metric.
3. Thresholds. After the third baseline run and before the first K run, derive one absolute threshold per metric
   from the baseline rows (section 4 makes one row per run) and store the result with the manifests:
   `llmreplay compare thresholds [--facts-floor-tenths N] [--turns-ceiling-tenths N] ID=ROW_FILE ...`.
   Goals proven and judge gate points: floor at the baseline median. Duplicate findings: ceiling at the baseline
   median. Facts: floor at nine tenths of the baseline median, rounded down. Turns per intent: ceiling at eleven
   tenths of the baseline median, rounded up. The factors may change before the baseline, never after. From then
   on the thresholds are plain numbers; nobody computes a ratio by hand or in SQL.
4. Five pairs, alternating which cohort goes first: L K, K L, L K, K L, L K. Each pair runs close in time.
5. Evaluate: `llmreplay compare check --thresholds FILE --baseline ROW,... --k ROW,...`.

Precedence when the rules overlap:

1. Hard stop: a request outside scope in either cohort ends the comparison; investigate it first.
2. Variation: when the K median is on the wrong side of a threshold but differs from the L median by no more than
   the L-to-L spread, the outcome is `within variation, below L` (or `above L`), not a regression. This holds
   also for the metrics whose floor is the baseline median itself.
3. Otherwise `not met: regression in <metric>`.
4. Otherwise `met`.

## 4. One run

For every run, in order:

1. Start the instance in the cohort's environment (section 2). Run `manifest.sh` and keep its output; stop if a
   flag is not what the cohort needs.
2. Run `run_bench.py` with the fixed inputs. The runner prints the task id and writes its result directory.
3. When the task has ended, run `manifest.sh --task-id <id>` again (start, end and status are filled in) and
   `compare.sql` for the task (section 1).
4. Make the row: `llmreplay rows-from-sql --sections "$RUN_DIR/sections.jsonl" --manifest "$RUN_DIR/manifest.txt"
   --bench-result <runner result directory>/results.json --out "$RUN_DIR/row.json"`. The cohort (L or K) comes
   from `ARTEX_WORKER_CONTEXT` in the manifest: unset or 0 is L, 1 is K, anything else is refused. The judge gate
   points come from the runner's gate totals with the runner's own weights (component 1, class 2, keywords 1,
   proof 1); without `--bench-result` they are `unknown` and `compare thresholds` refuses the row. The sections
   may also be piped in with `--sections -`.
5. Keep the runner's result directory, the manifest, the sections and the row together in `$RUN_DIR`, one
   directory per run.

The chain is: manifest, `compare.sql`, `rows-from-sql`, then `compare thresholds` once after the baseline and
`compare check` after the K runs. Nobody computes a number by hand.

What the row holds: counts of the database as `counted` (calls, retries, turns per intent, goals, facts,
findings), request sizes as `measured_bytes`, tokens as `provider_reported` only when at least one call reported
usage, and `unknown` for everything no source gives (wire requests, scope refusals and out-of-scope requests,
the SDK and Go versions, the dialect, cost). A cache count of zero is `unknown`, not a miss. A task that does not
exist, a section that is missing or repeated, a number that is negative or not a number, sections that disagree
on their lanes, and a manifest of another task or another terminal status are refused with exit code 2; the error
names the option, the line or the field and never quotes a value.

A run that did not finish is kept and counted with its status.

## 5. Dry run

Purpose: prove that the manifest and `compare.sql` produce complete output, and that a full task completes
against the standalone replay server, before any model is paid for. It uses a throwaway instance and a throwaway
database. It never uses the production data directory or the production instance: on a production host the
loopback addresses of an instance are its own API and proxy.

Topology: one `--internal` network (no route out). On it: the throwaway database, the throwaway ARTEX instance
and the `llmreplay` container. The replay server binds one specific address and admits only that network through
`--allow-peer`. The dry-run profile carries a dummy key; the provider key variables are not set in the instance;
the fixture is graph-only (no tool call that reaches a network): `llmreplay/testdata/fixtures/dryrun-graph-only.json`
scripts a planner lane and one worker lane (the planner opens one direction, the worker records one fact, the
planner ends the task with `goal_met`) and the standalone binary serves it without lab mappings.

Prerequisites: bash, Docker and `openssl` on the host; the commands run from the root of this checkout, one cohort
at a time, in one shell; `$PRIVATE_DIR` holds the `llmreplay` binary (section 1). The instance has no published
port, so its API is driven with `docker exec` and the `curl` and `jq` of its image.

### 5.1 Image and settings

```bash
IMAGE=artex-dryrun:$(git rev-parse --short HEAD)
git archive --format=tar HEAD | docker build -t "$IMAGE" -

COHORT=L; COHORT_ENV=()                # cohort K: COHORT=K; COHORT_ENV=(-e ARTEX_WORKER_CONTEXT=1)
RUN_DIR="$PRIVATE_DIR/dry-run-$COHORT"; mkdir "$RUN_DIR"
DRY_DB_PASSWORD=$(openssl rand -hex 16)
NET=replay-dry-net; SUBNET=172.30.77.0/24; SRV=172.30.77.10
```

`DRY_DB_PASSWORD` is generated for this run only and lives in this shell only; it is never written to a file and
never reused. Hex needs no escaping inside the DSN. `mkdir` fails when `$RUN_DIR` exists, because `rows-from-sql
--out` refuses to overwrite a row.

### 5.2 Containers

```bash
docker network create --internal --subnet "$SUBNET" "$NET"

# throwaway database, no volume
docker run -d --name replay-dry-db --network "$NET" \
  -e POSTGRES_USER=dry -e POSTGRES_PASSWORD="$DRY_DB_PASSWORD" -e POSTGRES_DB=dry postgres:16-alpine

# replay server: copy the binary and the graph-only fixture in, then start
docker create --name replay-dry-srv --network "$NET" --ip "$SRV" debian:bookworm-slim \
  /llmreplay --fixture /fixture.json --listen "$SRV:8099" --allow-peer "$SUBNET"
docker cp "$PRIVATE_DIR/llmreplay" replay-dry-srv:/llmreplay
docker cp llmreplay/testdata/fixtures/dryrun-graph-only.json replay-dry-srv:/fixture.json
docker start replay-dry-srv

# throwaway instance: the image built above, the flag of the cohort, no provider key variables
docker run -d --name replay-dry-artex --network "$NET" \
  -e ARTEX_PG_DSN="postgres://dry:$DRY_DB_PASSWORD@replay-dry-db:5432/dry?sslmode=disable" \
  "${COHORT_ENV[@]}" "$IMAGE"

docker logs replay-dry-srv             # prints: listening 172.30.77.10:8099
```

### 5.3 API access

A fresh instance has no admin password and prints a one-time setup token to its log. `POST /api/auth/init` with
that token and a new password sets the password and returns a JWT (valid for 7 days), the same way the setup page
does. The password is random and thrown away with the instance.

```bash
for i in $(seq 60); do
  SETUP=$(docker logs replay-dry-artex 2>&1 | sed -n 's/.*Setup token for the \/setup page: \([0-9a-f]*\).*/\1/p' | tail -n 1)
  [ -n "$SETUP" ] && break; sleep 2
done
TOKEN=$(printf '{"password":"%s","setup_token":"%s"}' "$(openssl rand -hex 16)" "$SETUP" |
  docker exec -i replay-dry-artex sh -c 'curl -sS --fail-with-body -H "Content-Type: application/json" \
    --data-binary @- http://127.0.0.1:8787/api/auth/init | jq -r .token')
case "$TOKEN" in eyJ*) echo "token ok" ;; *) echo "no token: stop here" ;; esac

# api METHOD PATH: one API call inside the instance; the JSON body, if any, on standard input
api() {
  docker exec -i -e TOKEN="$TOKEN" replay-dry-artex sh -c 'curl -sS --fail-with-body -X "$0" \
    -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" --data-binary @- \
    "http://127.0.0.1:8787$1"' "$1" "$2"
}
```

### 5.4 Profile, tool binding, task

```bash
# 1. the dry-run profile; the answer is {"id":1} on a fresh database
printf '%s' '{"name":"dryrun-profile","format":"ollama","base_url":"http://172.30.77.10:8099",
  "model":"dryrun-model","api_key":"dummy-key","context_window_k":128,"streaming":true,
  "session_header_key":"X-Session-Id","price_input_per_m":1,"price_output_per_m":2,
  "price_cache_read_per_m":0.5,"price_cache_write_per_m":1.25}' | api POST /api/llm/profiles

# 2. offer goal_met to the planner; the answer is {"ok":true}
api GET /api/tools </dev/null |
  docker exec -i replay-dry-artex jq -c '.tools[] | select(.key == "goal_met")
    | {description, schema, agents: ["planner"], enabled: true}' |
  api PUT /api/tools/goal_met

# 3. the task, pinned to the profile, with a timeout; the answer carries "id":"1" and "status":"created"
printf '%s' '{"name":"dry-run","description":"Dry run of the replay harness.",
  "goal":"Dry run of the replay harness: record one fact about the empty graph and end the task. [targetless]",
  "llm_profile_id":1,"timeout_seconds":300}' | api POST /api/tasks
```

Why each setting:

- `session_header_key` is `X-Session-Id`. The replay server picks a lane by the session id in that header (the
  binary's default for `--session-header`); without it no request matches a lane and every answer is status 599.
- `base_url` has no `/v1` suffix. The adapter of an `ollama` profile posts to `<base>/chat/completions`, and the
  replay server answers `/chat/completions` and `/v1/chat/completions` alike, so either form works; the dry run
  was run without the suffix. The instance reaches the private address of the replay server on the internal
  network; nothing refused it.
- `goal_met` is not bound to any agent by default. The last planner step of the fixture calls it; unbound, the
  tool is not offered and the task does not end. `PUT /api/tools/goal_met` replaces the description, schema,
  agents and enabled flag together, so the call sends the current description and schema back unchanged and
  changes only the binding. The binding lives in the throwaway database.
- The goal carries the literal marker `[targetless]`. Without it the server refuses a goal shorter than 80
  characters or one that names no URL, host, address or path. The fixture's planner lane does not read the goal
  text.
- `llm_profile_id` pins the task to the dry-run profile. `timeout_seconds` must be above 0: the start of the run
  (`first_run_at`) is recorded only for a task with a timeout, and the manifest's `start` and the `task` section's
  `first_run_at` come from it. Without a timeout `start` prints as `unknown`.

The runner of section 4 cannot deploy a corpus on an internal network; the dry run creates the task through the
API and has no corpus. The task starts by itself.

### 5.5 Wait, then collect

```bash
for i in $(seq 60); do
  ST=$(docker exec replay-dry-db psql -U dry -d dry -X -q -A -t -c "select status from tasks where id = 1")
  echo "$ST"; case "$ST" in done|failed) break ;; esac; sleep 3
done
docker logs replay-dry-srv 2>&1 | grep '^counts' | tail -n 1

MANIFEST_PSQL='docker exec -i replay-dry-db psql -U dry -d dry' scripts/replay/manifest.sh \
  --container replay-dry-artex --task-id 1 --corpus-version dryrun-graph-only > "$RUN_DIR/manifest.txt"
docker exec -i replay-dry-db psql -U dry -d dry -X -q -v ON_ERROR_STOP=1 -v task_id=1 -t -A -f - \
  < scripts/replay/compare.sql > "$RUN_DIR/sections.jsonl"
"$PRIVATE_DIR/llmreplay" rows-from-sql --sections "$RUN_DIR/sections.jsonl" \
  --manifest "$RUN_DIR/manifest.txt" --out "$RUN_DIR/row.json"
```

`manifest.sh` takes the commit from the HEAD of this checkout, which is the commit the image was built from.

### 5.6 Expected result

- The task reaches `done` within a few seconds.
- The last `counts` line of the replay server log reads
  `counts requests=9 matched=6 unmatched=3 exhausted=0 refused=0 rejected=0 ...`: four planner requests and two
  worker requests matched, three unmatched (below).
- `manifest.txt` has 21 lines. `ARTEX_WORKER_CONTEXT` is `<unset>` for L and `1` for K, the other six flags are
  `<unset>`, `profile_name=dryrun-profile`, `model=dryrun-model`, `corpus_version=dryrun-graph-only`,
  `task_id=1`, `start` and `end` are times, `status=done`.
- `sections.jsonl` has 10 lines, one each for `task`, `calls`, `turns_per_intent`, `provider_usage`,
  `neutral_bytes`, `errors`, `facts`, `findings`, `goals` and `tool_calls`. `tool_calls` shows `add_intent` and
  `goal_met` (planner) and `record_fact` (worker) once each; `facts` shows one confirmed fact; `goals` shows one
  open goal and none proven (`goal_met` ends the task as a whole and proves no single goal).
- `provider_usage` is non-zero for the planner and worker lanes, whose usage the fixture scripts, and zero for the
  `goals` lane, where all 3 calls are counted as `zero_usage_calls`.
- `rows-from-sql` exits 0 and writes `row.json` with schema `artex.replay-report/v1`, the cohort as `variant` and
  `status` `done`. The judge gate points are `unknown`, because the dry run has no runner result.

**Three unmatched calls in the `goals` lane are expected.** When a task starts, ARTEX asks the model once to break
the goal into sub-goals (session `exp<N>-goals`, lane `goals` in `compare.sql`). The fixture has no lane for that
call, so the replay server answers it with status 599; the call is retried twice (`calls`: 3 attempts, 2
retries; `errors`: 3 calls with status `error`), and ARTEX then keeps the task goal as the single goal. The rest of
the task is unaffected. Any other unmatched request, any `exhausted`, `refused` or `rejected` count, or a status
other than `done` fails the dry run.

### 5.7 Second cohort and cleanup

Remove everything by name, then run 5.1 (without the image build) to 5.6 again with the other cohort:

```bash
docker rm -f replay-dry-artex replay-dry-srv replay-dry-db
docker network rm replay-dry-net
```

After the last cohort, also remove the image: `docker image rm "$IMAGE"`.

The dry run passes only when a full task completes against the fixture in both cohorts and both outputs are
complete. If a full task cannot be driven by a fixture, the live protocol does not start; report it instead of
substituting a partial run.

## 6. Reading the result and data handling

The protocol produces evidence for the owner's decision; it does not produce a pass or a fail. Report per-pair raw
values for every metric in a table with the medians beside them (no metric as a median alone), provider input,
output and cached tokens per intent for both cohorts with their counts, and the threshold checks. A relative
figure appears only where `llmreplay compare` prints one: two live rows, a provider-reported cell, with both raw
values and the number of runs beside it.

Wording: "no regression beyond the pre-registered thresholds was detectable in n pairs" or "regression in metric X:
values ...". Never "equivalent" and never "no regression". Every rate carries its denominator.

Findings are reported per task by status, with the count that carry evidence and the count that carry a node; the
comparison does not need a finer grouping.

Raw outputs (manifests, sections, runner result directories) stay in `$PRIVATE_DIR`, a directory outside this
repository. Only aggregate tables, stamps and the verdict go into documents and issues: no prompt text, no target
responses, no endpoint URLs, no keys.

## 7. Replay suite and fixtures

Replay shows what the host sends and does with scripted answers: request bytes per section, calls and retries,
trace and tool-result bounds, cache markers, framing of untrusted data and refusals. It does not show model
quality, and its token numbers are the fixture's, tagged as such; provider-reported tokens come only from live
runs (sections 2 to 4).

### Parts

| Part | What it is |
|---|---|
| `llmreplay` | Package: the fixture format `artex.llmreplay/v1`, its strict loader, the safety linter, the wire server for the `openai-chat` and `anthropic-messages` dialects, scripted faults, observations and the report row `artex.replay-report/v1`. Standard library only; it opens no outbound connection and starts no process. |
| `llmreplay/cmd/llmreplay` | The standalone binary: serves one fixture (section 5) and has the `rows-from-sql` and `compare` subcommands (section 1). Not part of the release build or the image. |
| `replaytest` | Drives real ARTEX code through its normal provider construction against the replay server, so the provider adapters are inside what is measured. Holds the scenario tests, the variant table and the size ceilings. More scenarios are the `TestScenario*` tests of `./agent` and the `TestScn*` tests of `./server`. |
| `scripts/replay/gate.sh` | Runs all of the above with `go test -json` and fails on any skip or failure, on fewer passed top-level tests than its floor (`MIN_REPLAY_TESTS`, 236), on a missing required test, or when the run takes 300 s or longer. |

### Running it

```bash
ARTEX_PG_DSN='postgres://USER:PASS@HOST:5432/DB?sslmode=disable' scripts/replay/gate.sh
scripts/replay/gate.sh --self-test      # checks the script's own verdict only; needs go, no database
```

`ARTEX_PG_DSN` names a throwaway PostgreSQL 16 server, as for every database test. The run creates and uses the
databases `<DB>_replay`, `<DB>_agent` and `<DB>_server`. The CI job runs the same script in its step "Replay gate"
and adds `./llmreplay/...` and `./replaytest` to its `go test -race` step. When a test is added, raise
`MIN_REPLAY_TESTS` in the same commit; never lower it to make the script pass.

The variant table (`TestVariantTable`) writes its report rows as JSON to the file named by `ARTEX_REPLAY_REPORT`
when that variable is set; the path must be absolute and must not lie under `benchmark-results`.

### Fixtures

Fixtures live in `llmreplay/testdata/fixtures/`, one JSON file per scenario; `schema-example.json` shows the
shape. A fixture holds provider answers only; tool results are produced by the ARTEX code under test.

- `provenance.kind`: `synthetic` (hand-written) or `recorded`. A recorded fixture must carry a complete
  `provenance.stamp` (model, SDK version, source commit, flags, dialect, stream, date, recorder version and the
  digests of each lane's first request). No recorder ships with this release; the format and the linter already
  admit recorded fixtures.
- `dialect`: `openai-chat`, `anthropic-messages` or both. `usage.mode`: `scripted`, `recorded`, `absent` or
  `reported_zero`; no mode derives tokens from request bytes.
- `tools_allowed`: every tool a step may call.
- `lanes`: a request goes to the first lane whose `match` holds. A match needs at least one of `session_role`,
  `session_prefix`, `no_session` or `contains` (no catch-all); `tools_present` and `tools_absent` tell agent turns
  from tool-less calls. The session id comes from the `X-Session-Id` header (the binary's `--session-header`
  changes the name). `per_session` gives each session its own step counter. `on_exhausted` is `end_turn` or
  `fail` (default). Each step is a `respond` (text and/or `tool_calls`, `stop` of `end_turn`, `tool_use` or
  `max_tokens`, optional `usage`) or a `fault`.
- `default.action` is `fail`: a request no lane matches is answered with status 599 and counted as unmatched.
  Nothing is ever invented.
- Placeholders: `{{WORKDIR}}` for paths in the run's work directory, `{{LAB_A}}` and `{{LAB_B}}` for loopback lab
  servers (`--lab NAME=URL` on the binary).

**Writing a safe fixture.** The binary serves a fixture only after the safety linter passes, and
`TestTrackedFixturesAreSafe` lints every tracked fixture in the repository. The linter refuses, among other
things: hosts other than loopback, documentation addresses and reserved names (`example.com`, `.test`,
`.invalid`, ...); paths outside `{{WORKDIR}}`; shell commands other than a short list of read-only ones, and any
shell metacharacter; tools not listed in `tools_allowed`, tools that operate the server, and fetches of anything
but the lab placeholders; strings that look like secrets, personal data or dates; unknown placeholders; control
characters. A violation names the rule and the position, never the value. Each rule that a loadable file can
reach has refused samples in `llmreplay/testdata/unsafe/`, named `<rule>--<case>.json`. Use only synthetic values
(`example.com`, `192.0.2.0/24`); never put prompt text, target responses or real hosts into a fixture.
