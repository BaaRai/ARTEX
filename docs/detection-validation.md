# Detection validation backend

Issue 90, part of the detection engineering epic (issue 87). This is the server side of `run_detection_query`: it
takes a Sigma or KQL rule from the detection engine, checks it against lab telemetry in one Azure Log Analytics
workspace and returns hit counts. The code is the package `detectvalidate`. The engine (issue 94) calls only the
`detectvalidate.Validator` interface. The feature is off by default and ships no Python.

## What the code decides, and what the model cannot

| Concern | Rule |
| --- | --- |
| Workspace | One, from configuration. `QueryClient.Query` takes no workspace argument. |
| Time windows | Computed from the capture times of the finding's bound traffic. The engine passes times it read from the stored snapshot, never a timestamp from a model. The window is sent as the API `timespan` parameter; the query text is not edited to add time predicates. |
| Hosts | `login.microsoftonline.com` and `api.loganalytics.io`, fixed in code. Redirects are not followed. The process proxy variables are not used (they may name the recording proxy); `ARTEX_DETECT_PROXY` is the only proxy. |
| Credentials | Read once at startup, from `ARTEX_DETECT_CREDENTIALS_FILE` (a regular JSON file, mode 0400, preferred) or from the four `ARTEX_DETECT_*` variables; every `ARTEX_DETECT_*` variable is then removed from the environment (`server.ScrubSecretEnv`). Tenant, client and workspace ids must be GUIDs. Never logged or returned (`Credentials` prints as hidden). The token is cached in memory only. |
| Limits | 60 s per query including sign-in; 4 MiB response; 100 rows read; 256 characters per cell, 20 columns, 5 rows per sample; 32 KiB query. |

### Window computation

`traffic_evidence_snapshots.captured_at` is **Unix seconds**: `evidence/store.go` copies `exchanges.ts`, which
`traffic/traffic.go` and `traffic/external.go` set with `time.Now().Unix()`. Attack window =
`[first - 15m, last + 15m]` over the bound traffic. `baseline_1d` and `baseline_7d` are the same span shifted back
1 and 7 days. A span over 6 hours (padding included) is refused: the shift would be arbitrary and the result
meaningless. Traffic bound with the role `baseline` is ignored here (it is a comparison, not part of the attack), and the
same holds for the other-traffic list below: `Request.Traffic` carries `{CapturedAt, Role}` and the code drops the role.

### Ingestion delay

Log Analytics commonly lags by minutes, so a validation started right after a finding would record a false
`telemetry_gap`. Therefore:

1. No query until the last bound traffic is at least `ARTEX_DETECT_INGEST_DELAY` old (default 10 minutes, to be replaced
   by the lab's measured value). Before that the result is `inconclusive` with `deferred: true` and `not_before`;
   the engine retries after that time.
2. An empty attack window shortly after (under twice the delay) is also deferred, not judged, and no baseline or liveness query is made for it.
3. `validation_detail` records `query_ran_at` and `ingestion.age_seconds` (how long after the last bound traffic
   the query ran) so a reader can see the timing.

`telemetry_gap` is only returned when a **liveness query** for the rule's data source (`ARTEX_DETECT_LIVENESS`)
shows the source holds no rows at all in the attack window. Without one, an empty window is `no_hit`: the code does
not guess which table a rule meant.

### Baseline contamination

The baseline may contain ARTEX's own earlier traffic to the same target. The engine passes the bound traffic of the
task's other findings (`Request.OtherTraffic`). Both baselines (1 and 7 days) are counted, only for a rule that hit in
the attack window, and the 7 day window is skipped when the 1 day one already made the rule noisy. Per baseline the
detail has `hits`, `in_known_attack_windows`, `clean` and `contaminated` (some known window overlaps it). Only the
clean count can make a rule `noisy`. Each overlapping known window costs one extra count query (at most 3 per
baseline; windows beyond that count as clean).

This differs from the plan's section 8.7, which would not count a contaminated baseline at all and would report
`inconclusive` when no baseline is clean. Here hits outside the known windows still count, so a contaminated baseline
remains informative. The owner may prefer the plan's stricter rule.

### No bound traffic

`Validate` returns `unvalidated` with the reason "the finding has no bound traffic ..." and makes no query.

### Server-side reject list

`ValidateKQL` runs on every query, after Sigma compilation and again inside the client, on tokens (strings and
comments skipped, bracketed names `['workspace']` unwrapped), so spacing, case and comments do not bypass it. It
refuses:

- cross-resource functions followed by `(`: `workspace()`, `app()`, `resource()`, `cluster()`, `database()`,
  `adx()`, `arg()`;
- `externaldata`, `evaluate` (all plugins, including `sql_request`, `http_request`), `alias`;
- whole-workspace scans: `search`, `find`, and `union` with a wildcard;
- `set` statements, and any statement starting with `.` (management commands).

This is the second bound. The first is owner-side: the service principal must hold only Log Analytics Reader on that
one workspace. The `timespan` parameter is the third; a query that names other times in its own text cannot be
stopped in general. A refused query comes back as `syntax_error` with the construct named, never the query text.

### Query accounting

One `Validate` call makes at most about ten queries (attack, liveness, sample, two baselines with up to three known
windows each). The engine sees all of them: `Request.BeforeQuery(kind)` is called before every query (kinds `attack`,
`baseline_1d`, `baseline_7d`, `liveness`, the names of `detection_query_results.window_kind`), so the engine charges
`db.IncrementDetectionQueries` there and a non-nil error stops the validation without sending that query
(`Result.Err`). `Result.Queries` lists every query with kind, purpose, state (`ok`, `error`, `rejected`) and hits for
`detection_query_results`; it never holds query text. `Result.Detail()` is capped at 56 KiB (below the 64 KiB check of
both tables): samples are dropped first, then the compiled query is truncated or dropped, and the detail says so.

### What is stored

Counts only, by default (the owner's decision of 2026-11-20). `validation_detail` holds windows, timing, counts,
the compiled query and labels. With `ARTEX_DETECT_SAMPLES=on`, up to that many rows (hard cap 5) are
kept after redaction (bearer tokens, JWTs, `password=`-style pairs, cookies, cloud keys, private-key headers,
emails, long hex and base64 runs; whole columns named like password, token, secret, cookie, authorization, api key
are replaced). Rows then travel wherever `validation_detail` does: the database, finding exports, task reports and
task archives. Redaction is best effort; leave samples off unless the lab data is known to be disposable.

## Sigma compilation

ARTEX does not install Python or pySigma. `SigmaCompiler` is an interface; the binary can run an operator-provided
executable (`ARTEX_DETECT_SIGMA_COMPILER`, fixed arguments in `ARTEX_DETECT_SIGMA_ARGS`) with this contract: the rule
on stdin, KQL on stdout, exit 0 on success, exit 2 when the rule is invalid (reason on stderr), any other exit for a
tool failure. The process runs with an empty environment, a 20 s limit, 64 KiB in and out, and no shell. It cannot be
stopped from using the network by this code: run it where the host or image forbids that. Compiler messages are
scrubbed of paths and environment assignments before they are shown (`syntax_error`).

Without a compiler, Sigma rules stay `unvalidated` ("Sigma compilation is not available on this server") and KQL
rules still validate.

### Required pinned tooling (not yet in the image)

The owner's rule is exact versions, no `latest`. The image or host that provides the compiler needs, pinned in a
requirements file with hashes and listed in the SBOM:

- `pysigma` (exact version),
- the Kusto backend for pySigma (`pysigma-backend-kusto`, exact version),
- a pipeline package for the tables in use, or the local pipeline file below,
- a small wrapper that implements the stdin/stdout/exit-code contract above with `yaml.safe_load` semantics.

Pick the versions in the lab and record them in the image change that adds them; this change deliberately adds none.

### Field and table mapping (configuration, not code)

A compiled query only matches when the Sigma `logsource` maps to the workspace's real tables and columns. Ship one
pipeline file per data source and pass it through `ARTEX_DETECT_SIGMA_ARGS`. An example shape for the lab:

| Data source (`detection_rules.data_source`) | Typical table | Notes |
| --- | --- | --- |
| `http_access` | `W3CIISLog`, or `AzureDiagnostics` (App Gateway, Front Door) | map `cs-uri-stem`, `cs-uri-query`, `sc-status`, `c-ip` |
| `waf` | `AzureDiagnostics` (`Category == "ApplicationGatewayFirewallLog"`), `CommonSecurityLog` | |
| `windows_security` | `SecurityEvent` | map `EventID` |
| `linux_audit` | `Syslog` | |
| `network` | `CommonSecurityLog`, custom tables | |

Whether the lab's tables and the mapping match decides whether acceptance criterion 13 can pass at all.

## Configuration

| Variable | Meaning |
| --- | --- |
| `ARTEX_DETECT_VALIDATION` | `1` switches validation on (also needs the four values below). Default off. |
| `ARTEX_DETECT_CREDENTIALS_FILE` | JSON file (`tenant_id`, `client_id`, `client_secret`, `workspace_id`), regular file, no group or other permission bits. Wins over the variables below. |
| `ARTEX_DETECT_LA_WORKSPACE_ID`, `ARTEX_DETECT_TENANT_ID`, `ARTEX_DETECT_CLIENT_ID`, `ARTEX_DETECT_CLIENT_SECRET` | The workspace and the service principal. |
| `ARTEX_DETECT_INGEST_DELAY` | Ingestion delay (Go duration, default `10m`). |
| `ARTEX_DETECT_SAMPLES` | `on` keeps up to 5 redacted sample rows per rule; default off. |
| `ARTEX_DETECT_PROXY` | Optional proxy URL for the two fixed hosts; refused when it is the recording proxy. |
| `ARTEX_DETECT_SIGMA_COMPILER`, `ARTEX_DETECT_SIGMA_ARGS` | Optional compiler and fixed arguments. |
| `ARTEX_DETECT_LIVENESS` | JSON object, data source to a KQL query selecting any row of its table. |

Every `ARTEX_DETECT_*` variable is removed from the environment after the single startup read.

## The engine's interface

```go
type Validator interface {
    Enabled() bool
    Validate(ctx context.Context, req Request) Result
}
```

`server.WithDetectionValidator` hands the built validator to the server; `(*Server).DetectionValidator()` returns it
(nil when off). `Result.Validation` is one of the `detection_rules.validation` values; `Result.Detail()` is the
`validation_detail` JSON; `Result.PositiveHits` maps to `positive_hits` and `Result.BaselineHits` (the larger of the baselines) to `baseline_hits`.

## Native rule variants (issue 96)

A Sigma rule can carry native variants for the technology of the finding: `waf_imperva`, `waf_f5`, `suricata`,
`yara`. They are not validated and say so everywhere they are shown.

- **Stored as children.** A variant is a `detection_rules` row with `parent_id` set to a Sigma rule of the same run
  (the composite key of migration 5003 keeps it in the run). It inherits the parent's stage, data source and
  technology, and is always `unvalidated` with no hit counts: no compiler and no workspace query exists for it. The
  Sigma parent keeps its own state, and the run's outcome, stage report and the finding's rule counts are those of the
  Sigma rules only.
- **Which formats.** Only the formats the technology routing lists for the finding's assets and the parent's route
  (`detect.Routing.VariantFormats`); the database checks this again against the run's frozen snapshot. No model-written
  KQL exists (epic decision): `kql` is a routed format, but a KQL variant would be compiled by the server from the Sigma
  text, never written by the model, and neither path writes one today. `yara` is in no route of the specification's
  table, so a `yara` variant is refused until a route lists it.
- **Per format checks** (`detect.CheckVariantBody`, shared by the engine, the agent tool and the database): size cap
  (Suricata 1024 bytes, others 4096), valid UTF-8 without control characters, and a cheap shape check: Suricata is one
  `alert` line with the header, options in parentheses, `msg` and `sid`; YARA has `rule name {`, `condition:` and ends in
  `}`; the WAF formats must not be empty. A variant that fails is refused (agent) or dropped and counted (engine).
- **Engine.** After the validation step, one bounded model step (one call and one re-ask, no tools; logged as
  `synthesise` attempt 3 and 4, because the run log's step names are fixed by migration 5003). Its input is the accepted
  Sigma rules (not the rejected ones) and the parsed reconstruction, each framed as data, and nothing of the finding,
  traffic or trace. Parents are named by labels code assigns. Its two calls are reserved separately from the repair
  budget and only when some route lists a native format; a run without one makes no extra call and logs the step as
  skipped (`no_native_format`). A failure of the step leaves the Sigma rules recorded, without variants.
- **Agent.** `record_detection_rule` takes optional `format` and `parent_rule_id`; the six-tool profile is unchanged. The
  context tool lists `variant_formats` per route. The default prompt of the agent row is seeded once
  (`finding_detector_seed_v1`) and is not changed by an upgrade: the tool descriptions and the context carry the rule.
- **Views, report and exports.** The Detections panel nests variants under their Sigma rule and labels them as not
  validated. Rule text stays untrusted: it is rendered as text, and the report and export code of issue 93 must fence it
  in Markdown and make it formula-safe in CSV when it lands.

## Tested offline, and what needs the owner's lab

Tested with a fake Azure (httptest) and fake compilers: window computation, the reject list, the client (token
caching, timespan, workspace in the path, errors without secrets, timeout, row cap), compiler contract, baseline
labelling, deferral, `telemetry_gap` logic, redaction and caps, and the environment scrub.

Not tested, and not claimed: any real Azure call, a real pySigma compile, the real table mapping, the lab's ingestion
delay, and acceptance criterion 13 (one web finding gives a Sigma rule with a KQL variant, at least one hit in the
attack window and none in the baseline). The owner's run must record the measured ingestion delay and set
`ARTEX_DETECT_INGEST_DELAY` to it.

## Differences from the plan (docs/detector-plan.md section 8), for the owner to decide

1. **Credentials in the environment.** The plan wants no `ARTEX_DETECT_*` variable to hold a secret (file only). Issue
   90 and the task asked for environment variables that are scrubbed like the other startup secrets. Both are
   supported; the file is preferred. The scrub protects against a worker shell reading the environment, not against a
   steered worker reading server secrets by other means (plan 8.2: the platform hardening is a separate item and a
   dependency for relying on this).
2. **Reject list, not a grammar.** The plan (8.3) accepts only `<Table> | where <predicate>` after parsing. This change
   implements the reject list the issue asks for. A deny list is weaker against a compiler output nobody trusts; the
   strict grammar is the recommended follow-up, and the plan's field and table allow-lists need the lab's mapping.
3. **The server does not write the query tail itself in a grammar sense.** It appends `| count` or `| take n` after a
   newline to a query that passed the reject list.
4. **Compiler contract.** Plain text on stdout, a 64 KiB input cap and 20 s timeout, no uid or rlimit sandboxing and
   no process group kill; the plan (8.4) specifies JSON output, 4 KiB input, 10 s and an unprivileged uid with
   rlimits. Those belong with the image change that adds the tooling.
5. **Delay is measured from the last bound traffic**, not from the padded window end.
6. **Baseline handling** as described above.
7. **Names:** `ARTEX_DETECT_INGEST_DELAY`, `ARTEX_DETECT_SAMPLES`, `ARTEX_DETECT_PROXY` follow the plan; the Sigma
   compiler and liveness variables are new.
8. **Not done here:** the `run_detection_query` tool registration, the `detect` engine wiring (it belongs to issue 94
   and the agent issue), the status route (`configured: true|false`), the dialer-level host pinning (hosts are fixed
   in code and redirects are refused; the transport is not otherwise restricted).
