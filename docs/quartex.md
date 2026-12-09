# QUARTEX — Quantum AI in ARTEX

QUARTEX is ARTEX's vendor-neutral Quantum AI layer. It lets an authorized red team use quantum
and quantum-inspired backends without adding a different client for every vendor: one provider
profile selects a vendor, credential, endpoint and target; the engine submits normalized jobs,
polls them, normalizes the result and records everything in PostgreSQL.

Quantum backends are **capabilities**, not a replacement for the main LLM. They are useful for
QUBO/annealing experiments, circuit sampling, quantum feature-map/kernel inference, hardware
randomness, and for assessing whether a target's cryptography survives Shor/Grover.

> ARTEX still owns target selection, scope and approvals. QUARTEX does not scan targets itself:
> it submits programs to endpoints the operator configured, through the same tool guard and
> interception layer as every other host tool.

## Architecture

| Layer | Package / file | Responsibility |
| --- | --- | --- |
| Vendor catalogue | `qai/vendors.go` | Stable ids, families, auth schemes, capabilities and default endpoints |
| Configuration | `qai/config.go` | Provider config, validation, env resolution, redacted hints |
| HTTP client | `qai/client.go` | Bearer/API-key/OAuth2/Azure/AWS SigV4 auth, proxy, timeouts, `status <code>:` errors |
| Vendor adapters | `qai/adapters.go` | Vendor-specific wire payloads + REST paths + normalized submit/poll/cancel/random envelopes |
| Local simulator | `qai/simulator.go` | In-process OpenQASM 3 statevector simulator, SA QUBO solver, and local QRNG (`local://in-process`) |
| SDK & test lab | `qai/sdk.go` | Allowlisted SDK installer in `~/.artex/qai-venv` + 6 automated PQC/quantum test presets |
| TLS PQC probe | `qai/tls_probe.go` | Active TLS 1.3 `X25519MLKEM768` handshake check for authorized targets |
| Engine | `qai/engine.go` | Provider selection, capability checks, job lifecycle, in-memory/store ledger |
| LLM backend | `qai/provider.go` | `FormatQuantum` / `format=quantum` implements the `llm.Provider` contract |
| PQC analysis | `qai/pqc.go` | 14 detectors + NIST migration checklist |
| Agent tools | `qai/tools.go` | `qai_vendors`, `qai_pqc_assess`, `qai_optimize`, `qai_circuit`, `qai_qrng`, `qai_infer` |
| Persistence | `db/quartex.go` | Sealed credentials, provider profiles, job history |
| HTTP API | `server/quartex.go` | `/api/qai/*` handlers |
| UI | `web/src/app/(main)/system/qai/page.tsx` | System → QUARTEX |

## Built-in vendors

| Id | Family | Auth | Notes |
| --- | --- | --- | --- |
| `ibm-quantum` | gate | bearer | Qiskit Runtime primitives |
| `azure-quantum` | hybrid | azure-token | Workspace/target via `project` and options |
| `aws-braket` | hybrid | aws-sigv4 | `access_key_id`, `secret_access_key`, region, device ARN |
| `google-quantum` | gate | oauth2 | Project + service-account token |
| `dwave` | annealing | bearer | Leap token; QPU or hybrid solver |
| `ionq` | gate | bearer | Trapped ion; also reachable via Azure/Braket |
| `rigetti` | gate | bearer | Quil / QCS |
| `quantinuum` | gate | oauth2 | H-Series and emulator |
| `xanadu` | photonic | api-key | PennyLane / Strawberry Fields |
| `quera` | neutral-atom | aws-sigv4 | Normally via Braket |
| `pasqal` | neutral-atom | oauth2 | Cloud/emulator |
| `aqt` | gate | api-key | Trapped ion |
| `quantum-inspire` | gate | bearer | QuTech cqasm backends |
| `fujitsu` | annealing | api-key | Digital Annealer |
| `toshiba` | annealing | api-key | SQBM+ |
| `oneqbit` | hybrid | api-key | Quantum-inspired optimization |
| `nvidia-quantum` | simulator | none | Runs in-process (`local://in-process`) or against a cuQuantum/CUDA-Q HTTP gateway |
| `qiskit-aer` | simulator | none | Runs in-process (`local://in-process`) or against a Qiskit Aer HTTP gateway |
| `quantum-machines` | control | api-key | OPX pulse-level gateway |
| `qblox` | control | api-key | Control-stack gateway |
| `qai-gateway` | gateway | bearer | OpenAI-compatible quantum/hybrid inference gateway |
| `custom` | hybrid | bearer | Bring your own REST endpoint using the QUARTEX envelope |

Capabilities: `circuit`, `annealing`, `sampling`, `inference`, `qrng`, `mitigation`, `simulator`.
The engine refuses a job when the selected provider does not advertise the required capability.

## Configuration

### UI (recommended)

Open **System → QUARTEX**. Add a provider with name, vendor, base URL, credential, optional
region/project/backend/model and a JSON object of vendor-specific options. Use **Test** for a
lightweight reachability check and **Activate** to choose the default provider. Credentials are
write-only after save (only a masked hint is displayed) and encrypted with the same envelope as
LLM keys. Changing the endpoint does not leak the old credential to the new host: re-enter it.

Local simulators (`qiskit-aer`, `nvidia-quantum`) default to `local://in-process` so they work immediately without running an external HTTP gateway. You can also auto-configure them and run the 6 automated PQC/quantum test presets (PQC, ML-KEM, ML-DSA, Hybrid, X25519MLKEM768, Harvest now decrypt later) from **System → QUARTEX → SDKs & Test Lab**.

### Environment

Single provider:

```bash
ARTEX_QAI_VENDOR=ibm-quantum
ARTEX_QAI_NAME="IBM production"
ARTEX_QAI_API_KEY=...
ARTEX_QAI_BACKEND=ibm_torino
ARTEX_QAI_OPTIONS='{"api_key_header":"Authorization"}'
```

Multiple providers:

```bash
ARTEX_QAI_PROVIDERS='[
  {"name":"Local Aer","vendor":"qiskit-aer","base_url":"http://127.0.0.1:9000"},
  {"name":"Braket","vendor":"aws-braket","base_url":"https://braket.us-east-1.amazonaws.com",
   "region":"us-east-1","options":{"access_key_id":"...","secret_access_key":"..."}}
]'
```

Aliases are accepted: `ibm`, `qiskit`, `azure`, `aws`, `braket`, `google`, `cirq`, `leap`,
`ocean`, `pennylane`, `h-series`, `aquila`, `digital-annealer`, `cudaq`.

### QAI as an LLM profile

Set `ARTEX_LLM_PROVIDER=quantum` and the `ARTEX_QAI_*` variables (or configure a profile in
System → LLM). `format=quantum` uses the normalized QAI job envelope instead of the
Anthropic/OpenAI message format. Streaming returns one final text delta because quantum jobs are
batch operations; use `qai_infer` for interactive experiments.

## HTTP API

All routes require the normal ARTEX bearer token.

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/qai/vendors` | Vendor catalogue and tool metadata |
| GET | `/api/qai/providers` | Configured providers (credentials redacted) |
| POST | `/api/qai/providers` | Create/update a provider |
| DELETE | `/api/qai/providers/{id}` | Delete a provider and its job history |
| POST | `/api/qai/providers/active` | Set the active provider |
| POST | `/api/qai/providers/{id}/test` | Reachability probe |
| GET | `/api/qai/status` | Enabled/configured/active/job counts |
| POST | `/api/qai/run` | Submit a circuit/QUBO/inference/sample job or fetch QRNG bytes |
| GET | `/api/qai/sdks` | List allowlisted SDKs and local installation status |
| POST | `/api/qai/sdks/install` | Install an allowlisted SDK and optionally auto-configure its local provider |
| POST | `/api/qai/sdks/autoconfigure` | Auto-configure and activate the in-process local simulator |
| GET | `/api/qai/presets` | List built-in PQC and quantum test presets |
| POST | `/api/qai/presets/run` | Run an automated PQC preset scan and local simulator check |
| POST | `/api/qai/tls-probe` | Active TLS 1.3 `X25519MLKEM768` hybrid key-exchange probe |
| GET | `/api/qai/jobs` | Recent jobs |
| GET | `/api/qai/jobs/{id}` | One job |
| POST | `/api/qai/jobs/{id}/cancel` | Cancel a job (if the vendor exposes a cancel endpoint) |
| POST | `/api/qai/pqc` | Analyze text for quantum-vulnerable cryptography |
| GET | `/api/qai/pqc/rules` | PQC migration checklist |

Example circuit job:

```bash
curl -s -X POST http://127.0.0.1:8787/api/qai/run \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"kind":"circuit","program":"OPENQASM 3; qubit[2] q; h q[0]; cx q[0], q[1];","shots":100}'
```

Example PQC scan:

```bash
curl -s -X POST http://127.0.0.1:8787/api/qai/pqc \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"text":"TLS_RSA_WITH_AES_128_CBC_SHA and ECDSA p-256","checklist":true}'
```

## Agent tools

| Tool | Read-only | Purpose |
| --- | --- | --- |
| `qai_vendors` | yes | List vendors, capabilities and configured providers |
| `qai_pqc_assess` | yes | Offline PQC analysis of a finding/config snippet |
| `qai_optimize` | no | Submit a QUBO/Ising model to an annealer |
| `qai_circuit` | no | Submit an OpenQASM/Quil/Q#/Cirq/vendor-native program |
| `qai_qrng` | no | Fetch quantum random bytes (network call) |
| `qai_infer` | no | Run a prompt through a quantum/hybrid ML backend |

Tools go through the normal agent binding and interception guards. Bind them per agent like any
other tool; no additional approval bypass exists.

## Wire protocol

`qai.Request` is normalized to:

```json
{
  "kind": "circuit",
  "backend": "...",
  "model": "...",
  "shots": 100,
  "program": "...",
  "params": {},
  "prompt": "...",
  "system": "...",
  "tools": []
}
```

Each vendor adapter maps this to its REST path and payload. Responses are normalized to
`Result{state, text, counts, values, raw}`: common status fields, terminal flags, OpenAI-style
`choices[].message.content`, histogram/counts maps and sample arrays are recognized. Unknown
fields remain in `raw`, so new vendor response shapes can be handled without losing data.

Jobs submit synchronously and poll at 500 ms until terminal or `max_wait_ms` (default 30 s,
maximum 5 min). A synchronous vendor response is stored as a completed job with external id
`sync`.

## Security notes

- Credentials use `db/secrets.go` AES-256-GCM sealing with AAD `qai_providers.api_key`.
- The API never returns `api_key`; only `api_key_hint`.
- Config-only options (`auth`, `proxy`, `access_key_id`, `secret_access_key`, OAuth/API-key
  settings, subscription/workspace) are stripped from the program payload.
- Provider profiles, endpoints and job payloads are stored in `qai_providers` / `qai_jobs`
  (migration `0024_quartex.sql`) and survive restarts.
- Vendor API shapes are approximate defaults. Before using a new vendor in production, verify the
  adapter path against that vendor's current API docs and point it at your own gateway if needed.

## Limitations

- No native SDKs are embedded: integration is REST/JSON plus SigV4/OAuth2/Azure token handling.
- Native circuit languages are passed through as program text; QUARTEX does not parse or compile
  QASM/Q#/Quil locally.
- No in-process simulators; simulator vendors require an operator-hosted gateway.
- `qai_infer` is batch-oriented. It is not a low-latency replacement for the main LLM profile.
- AWS SigV4 is implemented for JSON POST requests; S3-style services and streaming APIs need a
  dedicated adapter.

## QUARTEX-QRT: live crypto dependency twin

QUARTEX-QRT (`qaiqrt/`, migration `0025_quartex_qrt.sql`) turns captured cryptographic evidence into
a scoped dependency graph and prioritizes harvest-now, decrypt-later migration paths.

### Evidence model

An observation carries a `kind` (`certificate`, `tls`, `jwt`, `signature`, `config`), raw `text`,
target/source labels, asset IDs, traffic IDs, finding IDs and exploration node IDs. `qaiqrt_build`
uses structured parsers (`crypto/x509` for PEM/DER certificates and chains, base64url JWT header
decoding, and nginx/Apache/HAProxy TLS directive parsing that ignores `#` comments and negated
exclusions like `!3DES`/`!MD5`) alongside PQC rules to detect RSA/ECDH/ECDSA, legacy TLS suites,
JWT `alg` values, SHA-1/MD5, AES-128/3DES and X.509 chains. Each detected primitive becomes an
algorithm node scored from PQC severity, quantum impact, exposure and retention; evidence
references stay attached to every node and edge.

When `mirror=true`, the graph is also written into the task exploration graph as confirmed fact
nodes with `qrt_*` payload markers and `qrt_*` edges, so the existing attack graph shows the same
lineage and planner can use it as fact/finding ancestry.

### Optimization

`qaiqrt_optimize` builds one binary decision per migration candidate:

- QUBO mode (default): `Q[i,i] = cost - benefit`, with an overlap penalty for candidates sharing
  scoped assets. Submitted through `qai_optimize` to an annealing-capable provider.
- QAOA mode: generates a small illustrative OpenQASM 3 ansatz and submits it through the circuit
  path; sampled bitstrings select candidates.
- `sa` mode: runs a deterministic multi-start Simulated Annealing QUBO solver locally in Go
  (`local-sa-qubo` / `local-sa-dynamic`), improving over greedy selection when candidates share
  assets or precedence constraints without requiring an external QPU.
- If no provider is configured or the backend returns no usable sample, a deterministic greedy QUBO
  fallback runs locally. The run records `solver`, `vendor`, `backend` and a warning, so local
  results are never presented as hardware results.

### Planner loop and reports

`qaiqrt_report` renders a NIST-aligned Markdown report with the exposure table, selected migration
plan, FIPS/SP mappings, evidence ledger and proposed planner intents. `qaiqrt_next_intent` creates a
real planner intent only with `confirm=true`; parent IDs must be fact/finding nodes and asset IDs
still pass `CheckAssetsIntercept`. Host-tool calls also traverse the normal guard/intercept target
gate. The task detail page exposes the whole flow under the **QRT crypto graph** tab. The same
graph can be exported as a CycloneDX-shaped CBOM following arXiv:2503.19531; see
[the implementation note](papers/2503.19531.md).

### HTTP API

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/qrt/graphs?task=` | list saved graphs for a task |
| GET | `/api/qrt/graphs/{id}/cbom?task=&run=&qdt=` | export a CycloneDX-shaped CBOM |
| POST | `/api/qrt/build` | build/persist a graph from observations |
| POST | `/api/qrt/optimize` | run QUBO/QAOA prioritization |
| GET | `/api/qrt/runs?task=` | list optimization runs |
| GET | `/api/qrt/runs/{id}` | load a run and its candidates |
| GET | `/api/qrt/runs/{id}/report?task=` | download the NIST migration report |
| GET | `/api/qrt/halflife?task=` | list crypto decryption twin runs |
| POST | `/api/qrt/halflife` | compute half-life, deadlines and retention-aware risk |
| GET | `/api/qrt/halflife/{id}` | load a QDT run and its entries |
| GET | `/api/qrt/halflife/{id}/report?task=` | download the QDT timeline report |
| POST | `/api/qrt/intent` | create an approved follow-up planner intent |
| GET | `/api/qrt/dynamic?task=` | list saved dynamic migration plans |
| POST | `/api/qrt/dynamic` | compute a time-indexed dynamic migration plan |
| GET | `/api/qrt/dynamic/{id}` | load a dynamic plan |
| GET | `/api/qrt/dynamic/{id}/report?task=` | download the dynamic plan report |

### Limitations

- `qaiqrt/parse.go` runs real `crypto/x509`, JWT header, and TLS directive parsing on captured evidence, while `POST /api/qai/tls-probe` (`ProbeTLSPQC`) tests live endpoints for TLS 1.3 `X25519MLKEM768` negotiation.
- `qaiqrt.BuildQAOAFromQUBO` encodes linear (`rz`) and quadratic (`cx; rz; cx`) Ising terms directly from the QUBO matrix with fixed p=1 angles (`gamma = pi/4`, `beta = pi/8`). Prefer `mode: "sa"` (default in the QRT Task UI) for real QUBO and Dynamic Waves decision quality.
- Local Simulated Annealing and in-process simulation are classical solvers, not quantum hardware results.
- SDK installs from the UI target `~/.artex/qai-venv` (override with `ARTEX_QAI_VENV`) to avoid system PEP 668 errors.
- Wire fixtures are validated in tests for `ibm-quantum`, `aws-braket`, and `dwave`; other cloud vendors should use a local/cloud gateway until tested against live tenant credentials.

## QUARTEX-QDT: crypto decryption twin

QUARTEX-QDT (`qaiqrt/qdt.go`, migration `0026_quartex_qdt.sql`) turns the QRT graph into a temporal
migration model. Instead of asking only "is this primitive weak?", it asks "when does captured data
become decryptable, and is there still a migration window before that?". The evidence register,
ownership and migration-wave layer follows arXiv:2605.16549; see
[the implementation note](papers/2605.16549.md).

### Model

- CRQC horizon: configurable weighted scenarios (`optimistic`, `base`, `conservative`, default years
  2030/2035/2045). The weighted mean drives the expected decrypt year; scenarios remain visible in
  each result.
- Crypto half-life: expected decrypt year shifted by quantum impact (Shor/Grover/protocol), key size
  and historical exposure. Harvested RSA-2048 with a public capture gets a shorter half-life than
  AES-256 or a private config snippet.
- Migration window: `deadline = decrypt_year - lead_time`. Lead time comes from the QRT candidate
  migration cost or an explicit `budget_months` override. Statuses are `open`, `urgent`, `closed` or
  `outlived` (retention ends before decryptability).
- Risk: logistic probability of decryption at `now` and at `now + retention`, multiplied by PQC
  severity, quantum impact and exposure. Results stay in `[0,1]` and keep the evidence ledger.

`qaiqrt_halflife` and `POST /api/qrt/halflife` persist each run with all QDT entries, horizon details
and NIST mappings. The task UI computes the timeline from a saved graph and optional QRT run, then
renders the Markdown report with a prioritized timeline and evidence ledger.

### Dynamic migration waves

The QRT planner also supports a time-indexed QUBO inspired by arXiv:2007.00017; see
[the implementation note](papers/2007.00017.md). `qaiqrt_dynamic` and `POST /api/qrt/dynamic`
schedule candidates across rolling periods with a per-period cost budget, risk growth for delayed
migrations, optional discounting and precedence constraints. QDT migration waves are used as soft
hints. Runs are persisted with their objective, schedule, budget usage and Markdown report.

### Limitations

- Horizon years are planning scenarios, not forecasts; operators should replace them with their own
  threat-intelligence estimates.
- Half-life is a transparent heuristic over captured evidence, not a cryptanalytic complexity proof.
- QDT does not automatically read retention policies; supply `default_retention_years` or per-rule /
  per-asset `retention` values from your data inventory.

## Upstream PR split guide (`BaaRai/ARTEX`)

To respect the upstream ~2,500-line / 15-file review guideline from PR #731 and resolve migration conflicts with `upstream/main`:

1. **PR 3A — Core QAI & Local Simulator (`qai/` + unit tests)**: `vendors.go`, `config.go`, `client.go`, `adapters.go`, `simulator.go`, `pqc.go`, `tls_probe.go`, `sdk.go`, `engine.go`.
2. **PR 3B — Crypto Graph, CBOM, QDT & Solvers (`qaiqrt/` + unit tests)**: `parse.go`, `build.go`, `cbom.go`, `optimize.go`, `qdt.go`, `dynamic.go`, `report.go`.
3. **PR 3C — Persistence, HTTP API & Web UI**: renumbered migrations above `upstream/main` `HEAD`, `db/quartex*.go`, `server/quartex*.go`, `server/server.go`, and `web/src/...`.
