# ADR 0014: Replay harness at the HTTP wire, and a separate live comparison protocol

- **Status:** Accepted, built. Not built yet: the recorder for fixtures recorded from a real model (the format and
  the linter already admit recorded fixtures), and runs of variant A (the commit before the ported changes).
- **Date:** 2026-11-30
- **Reference:** [../replay-harness.md](../replay-harness.md)

## Context

ARTEX's token optimisations are opt-in flags (`ARTEX_WORKER_CONTEXT`, `ARTEX_BOUNDED_CONTEXT`,
`ARTEX_CACHE_PREFIX`, `ARTEX_COMPACTION_MEMO`). Deciding whether one of them can become the default needs two
kinds of evidence: what the host sends and does with each flag (deterministic, cheap, in CI), and what a real model
does with it (tokens the provider reports, findings, quality).

Before this change:

- The tests used many in-process fakes of the provider interface, each tied to the Go types of the SDK.
  They could not observe what the provider adapters actually put on the wire (cache markers, request bytes,
  retries), and an SDK upgrade could change their meaning silently.
- Token reports must not mix provider-reported tokens with local estimates and must not quote a percentage
  without its source and denominator; nothing enforced that.
- The live benchmark runner (`scripts/benchmark/run_bench.py`) measured quality, but there was no fixed protocol to
  compare two configurations on it, and no way to read a run's setup and database counts without exposing
  prompts, keys or endpoint URLs.

Constraints: fixtures are committed to a repository whose subject is security testing, and under `go test` the tool
isolation of the product is off, so a scripted tool call runs for real on the test host.

## Decision

1. **Replay at the HTTP wire, in a package with no project imports.** One scripted HTTP server (`llmreplay`)
   speaks two dialects, OpenAI Chat Completions and Anthropic Messages, including streaming. ARTEX reaches it
   through its normal provider construction, so the SDK adapters are inside what is measured. The package uses the
   standard library only and opens no outbound connection; architecture tests check both, and a test checks that
   the shipped binaries do not contain it. A request no lane matches is answered with status 599; nothing is
   invented. The same observations serve in-process tests (`replaytest`, `./agent`, `./server`) and the standalone
   binary against a whole instance.
2. **One fixture format and one safety linter for hand-written and recorded fixtures.** Fixtures
   (`artex.llmreplay/v1`) hold provider answers only, in lanes selected by session role, session prefix or content,
   never by arrival order. The linter refuses real hosts, paths outside the work directory, any shell command
   outside a short read-only list and any shell metacharacter, tools that operate the server, secrets, personal
   data and dates; it names the rule and position, never the value. Every tracked fixture is linted by a test, and
   every reachable rule has refused samples. A recorded fixture must carry a complete stamp (model, SDK version,
   commit, flags, dialect, stream, date, digests per lane). All fixtures shipped today are synthetic.
3. **Token sources are separate types, and comparison checks stamps first.** Every number in a report row
   (`artex.replay-report/v1`) carries its source (`counted`, `measured_bytes`, `provider_reported`,
   `fixture_scripted`, `unknown`, and others); numbers of different sources are never combined, and no other
   package can add, subtract or divide counts. Two rows whose stamps differ are not comparable. Replay rows are compared
   by absolute differences only; a relative change is printed only for two live rows of provider-reported tokens.
4. **Variants B and C are flags on one commit; variant A is a different commit, measured from outside.** B is the
   commit under test with the four optimisation flags unset; C1 to C4 set one flag each, C-all sets all four. Each C
   variant has one positive assertion on a fixture that exercises its flag, which fails when the flag changes
   nothing. Turning the switchable ports off on B is not variant A and is never reported as A.
5. **The live comparison is a protocol on the existing benchmark runner, not part of replay.** Cohorts L
   (`ARTEX_WORKER_CONTEXT` unset) and K (`=1`), three baseline L runs, thresholds derived once from the baseline as
   absolute numbers, five alternating pairs, and a dry run against the replay server first. `manifest.sh` and
   `compare.sql` read a run's setup and database counts without prompts, replies, hosts, URLs or keys;
   `llmreplay rows-from-sql` turns them into one report row; `llmreplay compare thresholds` and `compare check`
   evaluate the rows. The result is evidence for the owner's decision, not a pass or a fail.
6. **CI runs the replay suite through `scripts/replay/gate.sh`**, which fails on any skipped or failed test, on
   fewer passed tests than its floor (236), on a missing required test, or when the run takes 300 s or longer.

## Alternatives rejected

- **One shared in-process provider fake.** Tied to the SDK's Go types; cannot see what the adapter sends; cannot be
  pointed at another commit.
- **Recording live traffic and replaying it by request hash.** Variants send different requests on purpose, so no
  hash matches; recorded answers would contain target data.
- **Committing scrubbed recordings of real tasks.** A scrubber that misses one item publishes it permanently.
- **Synthetic fixtures only, forever.** They show no real model behaviour; they stay for faults, ordering and
  framing, and recorded fixtures can be added under the same linter.
- **Prose rules in the docs instead of source types.** Nothing would stop a report from mixing sources.
- **Approximating variant A by switching ports off on B.** The untrusted-data boundary, fact provenance, migrations
  and the SDK version cannot be switched off, so the result would describe neither A nor B.
- **A live model in CI, or replay as a proxy for quality.** CI has no model, a live run is not deterministic and
  costs money per run, and scripted answers say nothing about quality.
- **Extending the Python benchmark runner for replay.** The wire server must be importable by Go tests in-process;
  two implementations would drift.
- **A database table for replay results.** Reports are run artifacts; a table would need a migration for no
  benefit.

## Consequences

- The provider adapters are measured as shipped; the price is that streaming framing must be reproduced faithfully
  in both dialects.
- Some report cells read `unknown` or `not comparable` by design. A cache count of zero is `unknown`, not a miss.
- Recorded fixtures will go stale with the model and need a person with model access to renew them; until a
  recorder exists, all fixtures are hand-written.
- Variant A needs its own black-box run and has no data until someone runs it.
- Whether `ARTEX_WORKER_CONTEXT` becomes the default depends on owner-run live pairs; the harness makes the
  comparison possible but does not make the decision.
- Adding a replay test means raising the floor in `scripts/replay/gate.sh` in the same commit.
- A scenario fixture that does not script ARTEX's goal decomposition call leaves that call unmatched (status 599,
  retried, then the task goal is kept as the single goal); the dry run shows three such calls and documents them
  as expected.
