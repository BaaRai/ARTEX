# Access audit (implementation PR 2 of 4)

An operator investigating an unexpected URL can use **Traffic → Access audit**
or authenticated `GET /api/access-audit`. Select a local time interval and search
a full URL, literal path substring, exact hostname, task ID or source. API times
are RFC3339 with an explicit timezone; intervals are `[from, to)`. The default is
24 hours, the maximum interval 31 days, and pages contain at most 200 events.
`before` is the last event ID returned as `next`; keep the other filters and time
bounds fixed when paging. New observations do not shift older pages.

This is the first implementation in the four-PR plan (#553, #554, #555). It is
an observational feature, not destination enforcement or a complete network
ledger. The original plan predates main's Docker task sandbox. That sandbox already
owns task egress enforcement; this feature does not replace or bypass it.
Readiness requires tests and a review of the actual investigation workflow,
including the induced-access investigation gap documented below.

## Evidence and coverage

| Source | What it establishes | Attribution / limitations |
| --- | --- | --- |
| `native_http` | Native HTTP custom tools and enrichment: transport attempt, returned response headers/status, or transport error. Each redirect/retry is separate. | Trusted task/conversation/run context where available. Placed inside the governor: cache hits are not new network observations. A proxy or synthetic transport response is not proof of origin receipt. |
| `webfetch_trace` | WebFetch invocation, successful request write, first response byte, or write error using Go HTTP trace callbacks. | Task/conversation/run context. No status/body parsing. With explicit proxy and direct fallback enabled, only `tool_attempt` is recorded: Norma can restart the original URL without a request callback, so exact-URL network attribution would be ambiguous. |
| `execution_proxy` | HTTP request received by the local proxy (`proxy_request`), response headers/status, or transport error. curl, Python urllib/requests and other proxy-aware Bash subprocesses are observed even with full capture off. | Opaque per-execution credential issued from trusted task/worker context; stripped before forwarding. Local execution only (`ARTEX_SANDBOX=off`); Docker workers use the separate `docker_egress` source. HTTP CONNECT itself is not a resource visit. Exact Bash tool-call ID is unknown. |
| `docker_egress` | HTTP and decrypted HTTPS request, response headers/status, or transport error at the task proxy, independent of full capture. Redirects have separate correlated request/response pairs. | Runner-authenticated task identity from the private spool directory. Worker/run/tool-call identity remains unknown. CONNECT alone is not a URL visit. SOCKS/raw TCP retain only existing connection logs. |
| `recording_proxy` | HTTP response headers/status observed by the recording proxy, including streamed responses, or a request error. | No inferred task/call identity. No attribution from user-supplied headers. Opaque CONNECT/passthrough is uncovered. Full-body capture remains opt-in; metadata collection is independent. |
| `extension_ingest`, `har_import` | An authenticated operator supplied an external exchange. | `reported_exchange`, never a local network observation. Observation time is server ingestion time, not the external event's claimed time. Imports cannot supply task/source attribution. |

A request can generate several events. `request_id` groups native transport or
WebFetch trace events when available, not cross-producer requests. Unknown
attribution remains empty. Run IDs reuse the interceptor's per-prompt trace;
tool call IDs are retained only when the existing interceptor correlation is
exact. No guess based on host, URL or nearest timestamp is made.

Shell clients that bypass/override the proxy, NO_PROXY exclusions, MCP traffic outside the proxy, raw TCP/UDP, opaque tunnels, remote SSRF/RCE second
hops, requests rejected before the observed transport, and historical traffic
before installation are outside this PR's coverage. Existing full captures are
not backfilled or relabeled. A URL mentioned in a returned page is not recorded
as an access. **No match means no matching retained observation, not no access.**
The response always advertises `coverage: partial`.

## Docker task collection and TLS

In default `ARTEX_SANDBOX=required` mode the existing per-task egress proxy now
inspects HTTP/HTTPS. Every upstream request still uses scope checks and a pinned
DNS result. No panel proxy credentials, panel-local CA path, or direct fallback
is injected into workers. HTTP redirects are checked on each new destination.
Upstream TLS certificates are verified against the proxy's system roots; worker
`curl -k` cannot disable that verification. Install any authorized private origin
CA in the proxy image's system trust store. The local-proxy-only
`ARTEX_PROXY_INSECURE_TLS` setting does not disable Docker proxy verification.

The proxy generates a separate persistent CA for each task. Its private key and
redacted spool remain in the proxy-only `/audit` mount. The worker receives only
`access-ca-bundle.pem`, mounted read-only at `/etc/artex-egress/ca-bundle.pem`.
SSL_CERT_FILE, CURL_CA_BUNDLE, REQUESTS_CA_BUNDLE, GIT_SSL_CAINFO and
NODE_EXTRA_CA_CERTS point to that bundle. It includes system roots and that task's
public CA. Certificate-pinned clients and mutual-TLS clients generally cannot
use this interception path. Clients with their own trust/proxy configuration may
also need changes. The inspection leg negotiates HTTP/1.1; HTTP/2-only clients
are not supported. There is no silent opaque HTTPS fallback. SOCKS5 remains a
scope-enforcing TCP proxy with connection metadata only, so this is partial URL
coverage, not prevention of every possible allowed-channel callback.

Rebuild and deploy **runner and egress-proxy images together**. Runner waits for
the newly started proxy's audit initialization proof before starting a worker;
a stale CA file or old proxy image cannot pass this check. Existing pre-audit
workers are recreated at their next execution to install the trust mount, while
preserving their workspace. Per-task lifecycle operations are serialized. Task
deletion removes the worker container before removing its network (also covered
by the runner cleanup PR #764, now merged into main); a failed removal retains
retryable state. Exec timeout and unproven completion also inherit main's worker
removal behavior, including termination of sibling execs in the same task.

Each proxy asynchronously writes two rotating 4 MiB redacted JSONL segments.
The runner exposes bounded pages behind its existing bearer authentication,
confines reads with `os.Root`, and supplies task identity from the directory
being read. Workers cannot access that directory or claim another task through
request headers. Each task also has a persistent random proxy credential,
required for both HTTP and SOCKS5 and stripped before upstream forwarding. Even
a broad approved CIDR cannot authorize a task to impersonate another task at
that other proxy. Credentials remain outside the workspace and audit index.
The panel collector commits events, idempotency keys and the
read cursor in one SQLite transaction. Pre-upgrade connection-only logs are not
backfilled or presented as URL observations. Restarts resume from the persisted cursor;
observation timestamps remain the proxy's timestamps. It does not read raw
`egress.jsonl` as URL evidence. No network receipt is invented from CONNECT.

The API reports `shell_coverage: docker_proxy`, collector state/last sync, and a
durable import-gap count. The UI exposes unavailable collection and detected
rotation/producer gaps. A stopped collector does not pause task execution;
rotation, queue pressure and process crashes can lose events. Missing results
are never proof of no access. Older runners without the collection endpoints
report unavailable collection, not complete coverage.

## Local execution collection and TLS

With `ARTEX_SANDBOX=off`, the existing local HTTP proxy must be configured (`-proxy`; the usual loopback
listener). Each worker/planner/execution-chat run receives an opaque proxy URL
and the public proxy CA through its Bash environment. HTTP(S)_PROXY (both cases),
ALL_PROXY, CURL_CA_BUNDLE, SSL_CERT_FILE and REQUESTS_CA_BUNDLE cover normal curl,
Python urllib and requests usage. No command-text matching is used. The global
egress proxy remains the local proxy's upstream. Browser MCP, native HTTP and
WebFetch keep their existing routing choices and their existing observations.

A capability resolves only to server-registered execution identity and is revoked
when the run ends. Task headers and invented credentials cannot create attribution.
It is not tamper-proof isolation: processes that can read another execution's
environment can copy its capability; detached children after revocation lose
attribution. Individual Bash call IDs are not guessed. `request_id` joins the
proxy's request/response/error observations; a proxy receipt is not proof that
the destination received the request.

HTTPS inspection requires trusting the public local CA and adds proxy overhead.
Managed proxies verify upstream TLS by default. Self-signed/untrusted targets
fail verification unless the operator deliberately sets
`ARTEX_PROXY_INSECURE_TLS=1` (applies to this proxy, including full capture).
A client's `curl -k` cannot disable verification on the proxy's upstream leg.
Certificate-pinned clients, explicit proxies, `--noproxy`, custom transports and
NO_PROXY exclusions can bypass or fail inspection; no hard network enforcement
is claimed. Main's Docker sandbox constrains local egress. It cannot observe or contain a
remote server's SSRF/RCE second hop. Induced-access
investigation needs indexed trigger evidence and independently sourced receipts;
action authorization remains a separate control. Disabling the proxy listener removes
this execution coverage; existing native-client audit remains available.

With capture off, requests and responses stream through without saving bodies,
headers, blobs or stream messages. A request begun with capture off stays
uncaptured if recording is enabled while it runs. Turning recording off drains
current persistence operations; an off/on cycle cannot resume storing an old
stream's messages. Existing captures are retained under their original policy. Explicit manual
Replay still saves its exchange and applies requested rewrite rules; imports
remain explicit operator writes. These are not automatic worker capture.

## Storage and failure behavior

No PostgreSQL migration is added: in particular, main's `0024_task_scope_egress`
migration is untouched. The SQLite table and indexes are initialized with
`CREATE TABLE/INDEX IF NOT EXISTS` when opening the separate audit file.

Audit is independent of the full traffic capture toggle, in
`traffic/_index/access.sqlite`, with mode 0600, within the existing protected
workspace prefix. It records no request/response bodies, headers, userinfo,
query keys/values, URL fragments or raw error messages. Search of a pasted URL
uses the same redaction; query-specific visits cannot be distinguished. Paths
can still contain secrets; this is operator-only data, not a safe public export.
The UI renders URLs as text, never HTML, Markdown, or automatically opened links.
The API uses the existing authenticated handler and returns `Cache-Control:
no-store`. It is a global operator view, explicitly across companies, because
attributing unknown proxy traffic by domain ownership would be misleading.

Retention is 30 days and at most 500,000 events; pruning runs at startup and on
each committed batch. SQLite reuses freed pages; this is a record-count bound, not a fixed
byte budget. No background copy of removed rows is kept. An idle database can
retain expired rows until its next startup/write. Audit data follows its own
retention: deleting full captures, a task, or archiving a task does not delete
these global records. They are not embedded in task archives or restored from
them. Task IDs may therefore reference deleted/archived tasks. Back up this file
separately if the investigation needs longer retention; do not assume a task
archive includes it. Stop ARTEX before copying or removing the database and its
SQLite sidecars. Filesystem backups may retain older data independently.

A bounded queue (1,024 events) drains through one background writer, with up to
64 events in each durable SQLite transaction and a two-second batch deadline.
Network callbacks do not wait on disk I/O. Queue overflow and failed batches
are counted; queries wait for earlier queued events before reading, and normal
shutdown drains the queue. Failures do not change authorization decisions. `write_failures_since_start` and
`process_started_at` expose loss for the current process. They are not a durable
historical health ledger, and crashes/restarts may leave unreported gaps, including uncommitted queued
events. The
API fails explicitly if the store cannot be queried. Startup fails if the audit
store cannot open, rather than silently claiming it is active. The later strict
gateway must define its own fail-closed contract; this PR does not implement it.

## Manual acceptance on an isolated instance

1. Keep full capture **off**. For local proxy collection, explicitly use an
   isolated `ARTEX_SANDBOX=off` instance. Run a worker task using Bash curl and Python
   urllib/requests over HTTP and HTTPS, plus WebFetch/native HTTP, against
   an owned test server with `/start` redirecting to `/k5613?token=fixture`.
   Search `k5613` within the selected time window. Expect `execution_proxy`, WebFetch trace events
   and native HTTP observations with trusted task/run identity, without `token`
   or response bodies. Full capture should remain empty.
2. Request an unavailable test port. Expect attempts/errors, never a fabricated
   successful response. A denied pre-transport call may have no audit event;
   consult existing intercept records for its decision.
3. Enable full capture and use an external client through its proxy. Expect
   `recording_proxy` with unknown task identity. Import a HAR/extension exchange;
   expect `reported_exchange`, not a claim ARTEX visited it.
4. Put another URL and prompt-like instructions in a returned page. They must
   not create access events by mere mention. This tests audit provenance, not
   model immunity to prompt injection; retain existing untrusted-content rules.
5. Verify local-time/day boundaries, exact host vs similarly named hosts,
   task/source filters, literal `%`/`_` searches and cursor pages. Pasting a full
   credential/query-bearing URL must find its redacted path without exposing
   those credentials. Unknown URLs and proxy-bypassing shell calls must not
   be presented as proof of absence.
6. Restart the isolated instance and repeat the query. Delete its full captures
   and archive a test task; retained audit records should still be searchable,
   while the UI continues to advertise partial coverage and separate retention.
7. Compare target-server receipts with proxy observations, including redirects,
   errors, large bodies, SSE, capability revocation and capture off/on races.
8. In default Docker mode, run `TestDockerTaskURLAuditE2E` with the live-Docker
   flag and worker/proxy images. It builds a temporary proxy trust layer for an
   owned HTTPS fixture, exercises HTTP → HTTPS redirect, curl and Python urllib,
   and verifies authenticated import, cross-task isolation, private CA exclusion,
   read-only public CA and redaction with full capture absent. Also run
   `TestDockerSandboxE2EContainment` for direct-egress/scope denial and kill/delete.
9. Inspect this feature with the actual business workflow and report gaps before
   authorizing readiness. Do not deploy to or replace the existing running
   service merely to exercise these checks.

Rollback: restore matching panel, runner and proxy image versions together; recreate task workers to restore their matching proxy/trust environment. The audit database is separate
from existing PostgreSQL/traffic schemas; it is ignored by earlier builds. Keep
or remove it deliberately according to the investigation's retention needs.

## Business investigation requirement: induced remote access

An operator may receive only an unexpected destination URL/hostname and a time
window. They need to determine whether an ARTEX task caused that request through
SSRF or RCE, and open the exact triggering action without asking an agent to scan
the workspace. Successful collection of the worker's direct requests does not
meet this requirement by itself.

### Earlier local-mode acceptance (before the Docker rebase)

The following is the earlier branch's acceptance report, not validation of
Docker execution on the current main. A real local worker ran one Bash invocation against owned loopback fixtures with full
capture disabled. Independent target receipts were reconciled against every
audit page and request ID:

| Case | Target receipts | Proxy request events | Response events |
| --- | ---: | ---: | ---: |
| Bash for-loop / curl | 100 | 100 | 100 |
| Python for-loop / urllib | 100 | 100 | 100 |
| Python for-loop / requests.Session | 100 | 100 | 100 |
| Same path, ten different query strings | 10 | 10 | 10 |
| Fixed mock application / first hop | 5 | 5 | 5 |
| Application-side second hop | 5 | 0 | 0 |

The worker's 315 requests produced 630 events with 315 distinct correlated
request IDs, no missing/duplicate events in this run, and zero new write failures.
All first-hop responses were HTTP 200. Full recordings stayed at 10. The test task
was paused and the temporary fixtures stopped; existing task pause flags were
preserved. This is a sequential HTTP loop and connection-reuse test, not a
throughput, crash-durability, HTTPS-batch or remote-RCE qualification.

The mock application used a separate direct client, restricted to the fixed
secondary fixture, to model a server-side request outside the worker proxy. Its
five target receipts prove the second-hop observation gap; they are not evidence
that local gateway or bubblewrap changes could observe a remote server's egress.

Audit preserves the first-hop scheme, host, port and path but removes **all query
keys and values**, including the nested secondary target. The ten query-only
variations remain separate events but cannot be distinguished by query content.
The existing tool-input keyword search found the secondary origin, while a search
for the fully assembled secondary URL returned no matches. The address was built
from variables in the script, so literal command search is only a fallback.

### Open acceptance gap in implementation PR 2

This requirement belongs to searchable evidence/provenance in PR 2 (#596), not a
promise that the later sandbox will observe remote side effects. Keep PR #596
Draft; the controlled first-hop acceptance does not complete the investigation
workflow. Implementation of the following items is still pending:

- Index candidate destination references as actions occur. Reuse trusted
  task/run/tool-call/activity IDs. Distinguish a command/script reference from a
  destination actually submitted in an outbound request. Include tool inputs and
  references to the exact executed script/artifact version; extract destinations
  from observable query, forms/JSON and other supported request-body formats
  before general redaction. Full traffic recording must remain optional.
- Preserve useful parameter structure with explicit redaction. Normalize
  destination scheme/host/IP/port/path, redact credentials, and apply bounded,
  versioned decoding/extraction with truncation and unsupported-format markers.
  Do not default to retaining arbitrary raw queries/bodies or treating every
  parameter as safe. Retain an authorized evidence reference and artifact digest
  for investigation instead of requiring a fresh disk scan.
- Keep evidence classes separate: `command_reference`, `submitted_target`,
  `network_observation`, and independently sourced `correlated_receipt` are
  different claims. A mention in a downloaded page is not an action, and an
  extracted payload URL is not proof of a remote connection. Do not execute or
  fetch extracted content to enrich the index. Extraction has no policy authority.
- Accept independently obtained callback/OAST or target-side receipts with source
  and correlation identifiers. Without such evidence the remote hop remains
  unconfirmed. Domain/time proximity alone must not manufacture a causal edge;
  raw/opaque remote code can remain unresolved even with the index.
- Search one URL/hostname/time window across observed destinations and indexed
  trigger references. Return task, worker, exact action, first-hop target,
  candidate secondary destination, evidence class, corroboration and coverage.
  Unknown attribution and missing evidence stay explicit. Respect existing
  operator/company authorization, retention, deletion and archival semantics.

### Required follow-up acceptance fixtures

1. SSRF target in a query and in a JSON/form body: searching only the secondary
   hostname/path finds the submitted target and its first-hop action while full
   capture is off, without retaining the synthetic secret parameter.
2. A fixed, harmless remote-command fixture with a destination assembled from
   script variables: link the submitted command/artifact and any extracted
   destination; mark opaque/dynamic cases unresolved instead of reporting no
   access. This loop test did not execute an RCE exploit.
3. A callback/target receipt confirms only its correlated hop. Without a receipt,
   show a trigger reference, not confirmed access. Multiple concurrent tasks
   referencing the same destination must not borrow each other's evidence.
4. A returned document that merely quotes the same URL must not become a tool
   attempt or confirmed access. Encoded payloads, extraction limits, query-only
   variations, missing artifacts and archived tasks expose their limits clearly.
5. Starting from only the business-reported destination and time window, reach
   the triggering task and evidence in the ordinary UI/API without agent-mode
   disk scanning. Historical backfill, if offered, is a separately labeled,
   bounded import of existing retained evidence, never invented network history.

This amendment does not expand the four-PR plan or claim these pending controls
are implemented. Scope enforcement and local execution containment belong to the existing
Docker sandbox and any separately reviewed gateway/backend changes.
