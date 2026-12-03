# ARTEX local Solidity runner

`web3_artex_runner.py` attaches one local `.sol` file to a new ARTEX
conversation, sends a source-only audit prompt, polls the conversation activity
API, and writes the model response plus trace to a private JSON artifact. It
does not deploy contracts, run PoCs, contact targets, use RPC endpoints, or
adjudicate findings.

## Safety and limits

- The API base must be plain HTTP on literal `127.0.0.1` or `[::1]`; paths,
  credentials, redirects, DNS hostnames (including `localhost`), and remote addresses
  are rejected. The protected ARTEX API requires an authenticated JWT bearer
  token. It is read only from `ARTEX_TOKEN` and is never written to the result;
  the runner does not mint tokens, inspect key files, or bypass authentication.
- The source directory contains files named `<case_id>.sol`. Case IDs are
  constrained, symlinks are refused, each source is at most 2 MiB, and its
  SHA-256 must equal the dataset manifest. Files for the selected split are
  validated before the first API write.
- Execution requires an ARTEX LLM profile whose name contains `free` and whose
  reported per-token prices are zero. Zero prices may mean “unset”; this check
  does not prove the provider cannot bill. Verify the configured provider's
  billing terms before passing `--execute`. Source code is sent to that
  configured provider through ARTEX.
- ARTEX's conversation API does not accept or report sampling controls or a
  per-run token budget. The result stamps `sampling.verified=false` and
  `budget_verified=false`; the reportability scorer must therefore withhold a
  composite score and reject round comparisons. A requested budget is metadata
  only and does not override the profile's runtime token cap.
- Tool versions are empty unless the API/runtime trace proves them; the runner
  does not infer installed tools. Chat agent output may include model failover;
  inspect activity metadata before claiming one exact model handled the run.
- Output JSON contains provider-generated text and conversation traces. It is
  created with owner-only permissions (0600); store it outside the repository
  and treat it as sensitive. Source contents are not copied into the artifact.
- Conversations are retained in ARTEX for review. The runner does not delete
  sessions or attachments automatically.

## Dry run and execution

Dry-run is the default and makes no API request or model call:

```bash
python3 scripts/benchmark/web3_artex_runner.py \
  --dataset "$ARTEX_BENCH_CACHE/web3-dataset.json" \
  --source-dir "$ARTEX_BENCH_CACHE/contracts" \
  --split tuning \
  --agent-key auto \
  --profile-id 7 \
  --budget-tokens 4096 \
  --artex-revision "$(git rev-parse HEAD)" \
  --output "$ARTEX_BENCH_CACHE/round-1.json"
```

After verifying the profile's billing policy, run explicitly with
`--execute` and a local API token:

```bash
ARTEX_TOKEN="..." python3 scripts/benchmark/web3_artex_runner.py \
  --dataset "$ARTEX_BENCH_CACHE/web3-dataset.json" \
  --source-dir "$ARTEX_BENCH_CACHE/contracts" \
  --split tuning \
  --agent-key auto \
  --profile-id 7 \
  --budget-tokens 4096 \
  --artex-revision "$(git rev-parse HEAD)" \
  --output "$ARTEX_BENCH_CACHE/round-1.json" \
  --execute
```

This run file is suitable for inspecting actual ARTEX outputs, not for a final
reportability score. The scorer requires independently reviewed ground truth,
impact/PoC adjudication, verified sampling and budget controls, tool/model
provenance, and the minimum holdout size described in
[`WEB3-REPORTABILITY.md`](WEB3-REPORTABILITY.md).

The end-to-end API contract is covered by a local fake server. It makes no
provider call:

```bash
python3 -m unittest discover -s scripts/benchmark -p 'test_web3_artex_runner.py' -v
```

The real ARTEX health endpoint was reachable during implementation, but the
protected profile/conversation API could not be exercised because no valid
`ARTEX_TOKEN` was available in the runner environment; the profile endpoint
returned HTTP 401 without a valid authenticated session. No end-to-end model
trace was captured, and this repository has no independently PoC-validated
Solidity holdout dataset; therefore there is no real reportability score or
evidence that ARTEX exceeds 85/100.
