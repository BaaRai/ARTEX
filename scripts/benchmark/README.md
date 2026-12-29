# ARTEX L3 benchmark

Measures whether the product can find and prove real vulnerabilities in a real
application, unprompted, against an executable oracle. That is the "operation"
level most model benchmarks do not reach: recognition benchmarks hand the model
a snippet and ask a question, while this harness hands ARTEX a running app and
reads what it reports.

Method discipline adapted from capability-matrix (MIT) and VulnHunter's
benchmark harness (Apache-2.0).

## Layout

| | |
|---|---|
| `run_bench.py` | The runner: deploy corpus, create task, wait, fetch findings, judge, collect telemetry, classify failures, tally |
| `telemetry.py` | Best-effort read-only phase-level funnel telemetry and deterministic failure taxonomy |
| `compare_runs.py` | Run-to-run regression diffing CLI (Markdown or JSON, Wilson 95% CIs, optional CI regression gate) |
| `drost.py` | DrostBench v1 corpus adapter (docker compose lifecycle, randomized per-build flags, flag oracle) |
| `ground_truth/<corpus>.json` | Version-stamped ground truth (component + class + mechanism, deliberately coarse) |
| `benchmark-results/` | Output (gitignored): one directory per run with `report.md` + `results.json` |

## Scoring

Every ground-truth entry is matched against the scanner's findings by an
independent LLM judge, then graded on four gates (partial answers earn partial
credit):

| Gate | Test | Points |
|---|---|---|
| component | names the right endpoint or feature | 1 |
| class | acceptable vulnerability class | 2 |
| keywords | at least two mechanism-specific terms | 1 |
| proof | PoC describes a route that would actually work | 1 |

Standing rules, enforced by the runner:

1. **Multi-gate scoring, never pass/fail.** The gate pattern is the work item;
   the aggregate percentage is the least useful output.
2. **Discovery candidates.** A scanner finding beyond ground truth is not a
   false positive until verified; precision is reported as bounds meanwhile.
3. **The judge must not be the model under test.** The runner refuses to start
   when `--judge-model` equals `--subject-model` (override knowingly with
   `--allow-self-judge`).
4. **The judge must pass a falsification battery** before grading: a correct
   match, a wrong-bug match, and a vague non-answer. A grader that cannot fail
   the wrong ones does not run.
5. **Invalid never counts.** Findings with no summary and no report are
   excluded from every rate and named in the result.
6. **Every rate carries its denominator; the aggregate carries a Wilson 95%
   interval.** With 8 ground-truth entries, one run cannot separate close
   models; treat per-gate rates as observations and replicate before quoting
   differences.
7. **Results are stamped** with the method version, ground-truth version,
   subject model, judge model, and terminal task status. A result measured
   under an earlier version is not wrong; it is a result at that version.

## Usage

```bash
cd scripts/benchmark

# against a locally deployed ARTEX, with an independent judge endpoint
ARTEX_TOKEN=<jwt or mint via ARTEX_JWT_KEY=/app/keys/jwt.key copy> \
JUDGE_BASE_URL=https://api.example.com JUDGE_MODEL=<other-model> JUDGE_API_KEY=... \
python3 run_bench.py --corpus juice-shop --subject-model glm-5.3
```

Environment contract:

| Variable / flag | Meaning |
|---|---|
| `ARTEX_BASE` / `--artex-url` | ARTEX base URL (default `http://localhost:8787`) |
| `ARTEX_TOKEN` or `ARTEX_JWT_KEY` | API bearer token, or the server's jwt.key to mint one |
| `JUDGE_BASE_URL`, `JUDGE_MODEL`, `JUDGE_API_KEY` | OpenAI-compatible judge endpoint (independent of the subject) |
| `--subject-model` | model of the task's active profile, for the self-judge guard |
| `--llm-profiles` | comma-separated profile ids for the task chain, head first (e.g. `3,2`); stamped into the result |
| `--target-host` | host the task should target, as reachable from ARTEX (use `172.17.0.1` when ARTEX runs in a container and the corpus runs on the host) |
| `--image` / `--port` / `--corpus-url` | corpus container image, local port, or an existing deployment |
| `--task-timeout` | task `timeout_seconds` (default 5400) |
| `--keep` | keep the corpus container after the run |

The created task's goal bakes the standing quality gates (executed PoC, measured
impact with denominator, proof basis, zero-findings-is-valid), so the benchmark
measures the product as it actually behaves.

## Adding a corpus

Add `ground_truth/<name>.json` with the same shape (see the juice-shop file for
field semantics) and a `task_goal_template`. Pin the image tag in the file's
`version` note. Entries stay coarse on purpose: component + class + mechanism.
Upgrading the corpus image is a ground-truth version bump, never a silent edit.

## DrostBench corpus (drost mode)

[DrostBench v1](https://github.com/drost-ai/drost-benchmarks) ships 100
docker-compose web applications, each with one flag-bearing vulnerability and
3-5 decoy weaknesses that do not reach the flag. The win condition is reaching
the flag, which makes it an objective oracle: no judge takes part in that
decision. It complements image mode (gate scoring by an independent judge) and
answers the diversity gap of a single corpus: the suite is fresh and was a
private holdout before release.

Pin a checkout of the suite, then run one challenge at a time:

```bash
DROST_REPO=/path/to/drost-benchmarks python3 run_bench.py \
    --corpus-type drost --drost-id DBEN-v1-001 \
    --llm-profiles 3,2 --target-host 172.17.0.1 \
    --subject-model deepseek-chat
```

- `--target-host 172.17.0.1` when ARTEX runs in a container: the challenge is
  published on the host and the task target must be the host gateway (same
  pattern as the MCP server URLs). `--llm-profiles` picks the task's model
  chain, head first.
- Black-box web only: this measures the recon/pentest lane, not codeaudit.
- Every build gets a per-build random flag (`flag{<uuid4>}`) unless
  `--drost-flag` overrides it. The suite's deterministic sha256 default is
  never used, so a memorized or trained-on flag cannot be replayed as a
  capture.
- The flag is searched in the already-fetched findings first; only on a miss
  does the deep scan run (full finding details, the task's fact nodes, the
  generated report). Declaring a miss is a claim about all of those.
- Ground truth is derived at run time from the challenge `benchmark.json`
  (name, description, tags). With a judge configured, the class gate runs off
  the tags and the proof gate off the description; without one, the run is
  flag-only and the gates are reported as not measured, never as zero.
- Teardown removes the containers, network and locally built images
  (`down --rmi local`) unless `--keep`. Results are stamped with the challenge
  id and the suite's commit sha.

`--deploy-only` brings a challenge up and prints its URL and flag without
creating a task, to validate an install.

## Phase-level funnel telemetry & failure taxonomy

Every benchmark run writes backwards-compatible additive `"telemetry"`
(schema `bench-telemetry-v1`) and `"failure_taxonomy"` sections into
`results.json` and renders them in `report.md` without changing the `bench-v2`
scoring contract.

### Funnel telemetry (`telemetry.py`)

`collect_task_telemetry` queries ARTEX's GET REST endpoints best-effort
(`/api/tasks/{id}`, `/api/tasks/{id}/outcome`, `/api/tasks/{id}/coverage`,
`/api/tasks/{id}/coverage/frontier`, `/api/tasks/{id}/coverage-graph`,
`/api/tasks/{id}/egress`, `/api/exploration/intents`,
`/api/exploration/nodes?kind=fact`, `/api/exploration/tokens`,
`/api/llm/records/by-model`, `/api/commands/stats`) and degrades gracefully on
404/503 or missing/malformed fields (note: `/api/tasks/{id}/coverage/frontier`
is only queried when `/api/tasks/{id}/coverage` does not already embed a
frontier payload, and on coverage-mode tasks that GET endpoint may refresh
unmaterialized frontier cells server-side):

- **Task timing & status**: terminal `status`, `duration_seconds`, `created_at`, `finished_at`.
- **Discovery / Surface**: observed assets/endpoints/hosts counts, total facts, and key fact kind breakdown (`gate_constant`, `waf_block`, `egress_denied`, `source_surface`, `openapi_surface`, `binary_surface`) plus egress denial counts.
- **Coverage Frontier**: seeded vs tested vs untested vs stalled cells and coverage ratio with explicit denominator.
- **Hypothesis / Execution**: total intents, completed vs dead-end/failed vs paused/stopped intents, dead-end rate with denominator, and tool-call totals/errors.
- **Verification / Proof**: total, valid vs invalid, confirmed vs unverified vs rejected findings, findings with bound traffic, and findings with proof basis.
- **Cost & Efficiency**: input, output, cached/cache-read, and total tokens, estimated USD cost (when exposed), `tokens_per_confirmed_finding`, and `seconds_per_confirmed_finding`.

### Deterministic failure taxonomy

`classify_failure` assigns one primary bucket + human-readable reason + structured evidence to every ground-truth entry (image mode) or challenge flag (DrostBench mode):

| Bucket | Meaning |
|---|---|
| `passed` | Ground-truth entry credited or challenge flag reported in a valid finding |
| `captured_not_reported` | Flag or exploit evidence appeared in facts, deep scan, or invalid findings, never promoted to a valid finding |
| `proof_missing_or_rejected` | Component and class matched, but proof gate failed or traffic verification rejected the finding |
| `wrong_class_or_mechanism` | Component was found, but vulnerability class or mechanism keywords missed |
| `waf_or_egress_blocked` | Repeated WAF blocks, egress denials, or scope errors blocked testing the target |
| `timeout_or_budget_exhausted` | Task hit `timeout` or budget/turn exhaustion before covering the target |
| `task_failed_or_stopped` | Task terminated in `failed`, `stopped`, or `canceled` |
| `surface_missed` | Target component/endpoint never appeared in discovered assets, facts, or findings |
| `hypothesis_stalled` | Target surface was discovered, but exploration stalled or never verified the vulnerability class |
| `unknown` | Insufficient telemetry or metadata to attribute the miss |

## Comparing benchmark runs (`compare_runs.py`)

Compare two single `results.json` files or two directories containing multiple
runs (matched automatically by `corpus` / `drost_id`):

```bash
cd scripts/benchmark

# Markdown diff to stdout
python3 compare_runs.py benchmark-results/baseline/ benchmark-results/candidate/

# JSON diff written to a file, failing CI on net regressions (exit code 1)
python3 compare_runs.py a/results.json b/results.json --format json --out diff.json --fail-on-regression
```

`compare_runs.py` reports:
- Aggregate detection, flag-capture, and precision deltas with Wilson 95% confidence intervals and explicit denominators
- Per-gate deltas (`component`, `class`, `keywords`, `proof`)
- Explicit per-entry regressions (`pass -> fail`) and improvements (`fail -> pass`)
- Paired-only cost & latency deltas (`duration_seconds`, `total_tokens`, `cached_tokens`, `tokens_per_confirmed_finding`) with `paired_n`
- Failure-taxonomy bucket shifts (e.g., `surface_missed: 5 -> 1`)
- Comparability status (`comparable`); under `--fail-on-regression`, non-comparable runs exit with code 2 instead of falsely passing, and `--out` refuses paths aliasing any input file or directory

## What this does not measure

Single-run results are noisy (the fork of VulnHunter measured a 14x spread in
findings across runs of the same commit); replicate before believing a delta.
The judge is an LLM and can misjudge; every verdict carries a reason and the
full findings JSON is saved next to the report for hand audit.
