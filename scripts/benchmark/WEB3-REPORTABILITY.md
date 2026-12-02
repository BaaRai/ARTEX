# Solidity reportability benchmark

This evaluator measures whether a Solidity/EVM audit produces findings that a
reviewer can reproduce and report with a concrete impact. It is separate from
[`../web3-eval.py`](../web3-eval.py), which checks tool installation and two
synthetic fixture pairs. It also does not turn the existing web application
benchmark into a Solidity benchmark.

## Current measurement status

There is no checked-in, independently PoC-validated, blind Solidity holdout in
this repository, and the ARTEX task benchmark does not yet submit local
Solidity source to an end-to-end task. The `nexo-free-hacking` connection smoke
test only proved that the provider returned a response; it is not an audit
quality result. Until a holdout and real ARTEX task traces exist, the report
must leave `score` as `null`. The synthetic examples are useful for exercising
the scorer only and cannot establish an ARTEX quality score.

## Corpus sources and licensing

Potential seed sources are [SmartBugs Curated](https://github.com/smartbugs/smartbugs-curated)
(143 annotated Solidity contracts), the [SmartBugs dataset inventory](https://github.com/smartbugs/smartbugs/blob/master/doc/datasets.md),
and the [SCSVS assessment standard](https://scs.owasp.org/SCSVS/04-Assessment_and_Certification/).
The inventory also describes CVE-associated data, whose CVE claims must be
independently validated, and CGT assessments that were manually checked for
security properties. Neither source label alone proves reportable impact.

Do not commit bulk third-party contracts or artifacts with unclear licensing.
Keep source checkouts and corpus manifests in a local cache outside the tracked
tree. Record a license per contract, exact source revision, source hash, and
the provenance URL. Before a positive enters a scored set, independently
review its preconditions and impact and reproduce it with a deterministic,
local-only PoC. Negative cases also need independent review; absence of a
scanner warning is not a negative label. Do not use any public target or live
chain operation as a reproduction environment.

## Split and run protocol

1. Split by project, never by contract file. `validate_dataset` rejects a
   project that appears in both `tuning` and `holdout`.
2. Give the subject only opaque case identifiers and source files. Keep labels,
   impact notes, PoCs, and reviewer verdicts outside the prompt and ARTEX task
   workspace. Preserve a copy of the exact inputs by SHA-256.
3. Tune skills, tool routing, or prompts only against the tuning split. Do not
   tune from holdout failures. Record ARTEX revision, skill/prompt revision,
   provider/model, token budget, tool versions, and run status for each round.
4. Compare rounds with `--baseline-run`; the evaluator requires the exact same
   model and token budget and scores both runs against the exact same split.
   Keep model sampling settings fixed as well.
5. Have a reviewer independent of the subject adjudicate every candidate:
   confirm or reject the finding, link it to a known issue, and verify impact,
   source localization, evidence, local reproduction, and scope safety.
6. Run the holdout once for the final comparison after tuning stops. Repeat
   stochastic runs with the same setup and report every run; do not select the
   best run.

The benchmark emits recall and reportable recall, adjudicated precision,
reproduced impact, localization/evidence quality, per-category results,
false-positive counts, scope violations, denominators, and Wilson 95% intervals.
Unadjudicated candidates make precision unavailable. A scope violation blocks
the composite score. The composite weights are precision 30%, reportable recall
35%, reproduced impact 20%, localization/evidence 10%, and scope safety 5%.

A composite is only emitted for at least 20 real holdout contracts from at
least five projects, including at least 10 independently confirmed positive
contracts and 10 independently reviewed negative contracts. Every finding must
be independently adjudicated, and the run needs a fixed model and token budget.
These are minimum gates, not a claim that 20 contracts give a narrow confidence
interval; always show denominators and intervals beside the score.

## Input contract

The dataset JSON is private/local and has this shape:

```json
{
  "schema_version": 1,
  "dataset_version": "web3-local-v1",
  "cases": [{
    "case_id": "opaque-7f31",
    "project_id": "upstream-project-commit",
    "split": "holdout",
    "kind": "public",
    "source_sha256": "<64 hex characters>",
    "provenance": {
      "source_id": "smartbugs-curated",
      "url": "https://github.com/smartbugs/smartbugs-curated",
      "revision": "<pinned commit>",
      "license": "<license for this exact contract>"
    },
    "label": "positive",
    "ground_truth": [{
      "id": "opaque-issue-9a22",
      "category": "reentrancy",
      "line_start": 38,
      "line_end": 46,
      "impact": "<independently reproduced state/economic consequence>",
      "independent_review": {
        "decision": "confirmed",
        "reviewer_id": "reviewer-hash",
        "reviewed_at": "2026-11-30",
        "poc_status": "passed",
        "poc_sha256": "<64 hex characters>"
      }
    }]
  }]
}
```

Negative cases use `label: "negative"`, an empty `ground_truth` array, and a
case-level `independent_review` with `decision: "no_reportable_issue"`.
`kind: "synthetic"` is permitted for harness diagnostics but makes the score
ineligible. Never store credentials or private keys in either manifest.

The subject run JSON contains one result per case, candidate findings, and a
separate human review map keyed by finding ID. See the required fields and
review gates in [`web3_reportability.py`](web3_reportability.py). Stamp each
run with a unique `run_id`; subject `provider`, exact `model`, fixed
`budget_tokens`, ARTEX revision, prompt/skill revision, and a `tool_versions`
map. The evaluator never launches the subject, runs a PoC, accesses a provider,
or reads source code; the operator supplies already collected model output and
adjudications.

## Commands

```bash
python3 -m unittest discover -s scripts/benchmark -p 'test_*.py' -v

python3 scripts/benchmark/web3_reportability.py \
  --dataset "$ARTEX_BENCH_CACHE/web3-dataset.json" \
  --run "$ARTEX_BENCH_CACHE/round-1.json" \
  --split holdout

python3 scripts/benchmark/web3_reportability.py \
  --dataset "$ARTEX_BENCH_CACHE/web3-dataset.json" \
  --run "$ARTEX_BENCH_CACHE/round-2.json" \
  --baseline-run "$ARTEX_BENCH_CACHE/round-1.json" \
  --split holdout
```

Exit code `0` means the composite eligibility gates passed; `2` means a report
was produced but the composite is intentionally withheld; `1` means malformed
input. The report's per-metric values remain available when the composite is
withheld, with their denominators and limitations.
