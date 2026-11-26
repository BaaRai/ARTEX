# Replay harness and live comparison: runbook

Two instruments share one report format and are never presented as each other.

| | Replay | Live comparison |
|---|---|---|
| Where | CI and the workstation, no model | the owner's instance, a real model |
| Measures | what the host sends and does: request bytes, calls, retries, trace bounds, cache markers, safety gates | tokens the provider reports, cost, quality |
| Tools | `llmreplay` package, `replaytest`, `scripts/replay/gate.sh` | `scripts/benchmark/run_bench.py`, `scripts/replay/compare.sql`, `scripts/replay/manifest.sh`, the `llmreplay` binary's `compare` subcommands |

This page covers the live comparison and the dry run that proves its tools before model time is spent. The replay
gate is described in the header of `scripts/replay/gate.sh`.

## 1. The tools

| Tool | What it does | What it never does |
|---|---|---|
| `scripts/replay/manifest.sh` | Prints the effective setup of a running instance as fixed `name=value` lines. | Print an environment, the output of `docker inspect`, a base URL, a proxy, a key or a DSN. |
| `scripts/replay/compare.sql` | Prints one JSON document per section for one task, in a read-only transaction that is rolled back. | Select a prompt, a reply, a finding or goal text, an error message, a host or URL, or anything of an LLM profile. |
| `scripts/benchmark/run_bench.py` | Deploys the corpus, creates the task, waits, judges the findings, writes the result directory. | Run without an independent judge model. |
| `llmreplay rows-from-sql` | Turns the sections of `compare.sql`, the manifest and the runner's result into one report row (schema `artex.replay-report/v1`, run total). Every number keeps its source; nothing is divided. | Accept malformed, incomplete or inconsistent input (exit code 2), or quote a value of the input in an error. |
| `llmreplay compare ...` | Compares rows, derives thresholds from baseline rows, evaluates threshold checks. | Print a ratio for a counted metric. |

Build the `llmreplay` binary by hand (the release build and the image build do not include it):

```bash
git archive --format=tar HEAD | docker run -i --name llmreplay-build golang:1.26 \
  sh -c 'mkdir /src && tar -C /src -xf - && cd /src && go build -o /llmreplay ./llmreplay/cmd/llmreplay'
docker cp llmreplay-build:/llmreplay "$PRIVATE_DIR/llmreplay"
docker rm llmreplay-build
```

`$PRIVATE_DIR` is a directory outside this repository where raw outputs are kept (section 6).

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
completes one small task (the planner opens one direction, the worker records one fact, the planner ends the task)
and the standalone binary serves it without lab mappings.

```bash
NET=replay-dry-net; SUBNET=172.30.77.0/24; SRV=172.30.77.10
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

# throwaway instance: image built from this checkout, the flags of the cohort, no provider key variables
docker run -d --name replay-dry-artex --network "$NET" \
  -e ARTEX_PG_DSN="postgres://dry:$DRY_DB_PASSWORD@replay-dry-db:5432/dry?sslmode=disable" \
  [-e ARTEX_WORKER_CONTEXT=1] <image>
```

Then, from inside the network (the instance has no published port, so drive its API with `docker exec`):

1. Create a profile of format `ollama`, base URL `http://172.30.77.10:8099`, any model name, a dummy key
   (`POST /api/llm/profiles`, or the web UI through `docker exec`). Use the connection test of the profile to
   check that the replay server answers.
2. Create a task (any goal text: the fixture's planner lane does not read it) and run it to its end. The runner of section 4
   cannot deploy a corpus on an internal network; for the dry run create the task through the API and skip the
   corpus.
3. Run `manifest.sh --container replay-dry-artex --task-id <id>` with
   `MANIFEST_PSQL='docker exec -i replay-dry-db psql -U dry -d dry'`, and `compare.sql` the same way. Check that
   the manifest has all 21 lines, that the flags are the ones set above, that every section of `compare.sql`
   printed a line, that `provider_usage` is non-zero only where the fixture scripts usage, and that
   `rows-from-sql` accepts the pair and writes a row.
4. Repeat once with the other cohort.
5. Remove everything by name:

```bash
docker rm -f replay-dry-artex replay-dry-srv replay-dry-db
docker network rm replay-dry-net
```

The dry run passes only when a full task completes against the fixture and both outputs are complete. If a full
task cannot be driven by a fixture, the live protocol does not start; report it instead of substituting a partial
run.

## 6. Reading the result and data handling

The protocol produces evidence for the owner's decision; it does not produce a pass or a fail. Report per-pair raw
values for every metric in a table with the medians beside them (no metric as a median alone), provider input,
output and cached tokens per intent for both cohorts with their counts, and the threshold checks. A relative
figure appears only where `llmreplay compare` prints one: two live rows, a provider-reported cell, with both raw
values and the number of runs beside it.

Wording: "no regression beyond the pre-registered thresholds was detectable in n pairs" or "regression in metric X:
values ...". Never "equivalent" and never "no regression". Every rate carries its denominator.

Notes for the dry run, to be settled by it: the profile's base URL may need a `/v1` suffix, and the instance's
egress policy may refuse a private address for an LLM endpoint. Also check that the instance offers the tool
`goal_met` to the planner (it is unbound by default); if it does not, bind it for the dry-run task or change the
last planner step of the fixture. Findings are reported per task by status, with the count that carry evidence and
the count that carry a node; the comparison does not need a finer grouping.

Raw outputs (manifests, sections, runner result directories) stay in `$PRIVATE_DIR`, a directory outside this
repository. Only aggregate tables, stamps and the verdict go into documents and issues: no prompt text, no target
responses, no endpoint URLs, no keys.
