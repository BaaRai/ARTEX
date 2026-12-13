# Structured finding assertions (A1)

`finding_assertions` are machine-checked proof requirements attached to a finding.
They are the **machine verdict** input and are deliberately separate from:

- `poe_level` / `evidence_quotes` — agent narrative, kept for compatibility;
- `findings.status` — the operator's human disposition;
- `findings.verification_note` — the last machine verdict explanation.

## Verification rule

When a finding has assertions, `server.assessFindingVerification` ignores the
agent's POE claim for promotion and requires:

1. at least one passing `baseline` assertion (negative control),
2. at least one passing `proof` assertion (positive observation),
3. at least one passing `verification` assertion (independent reproduction).

`supporting` assertions are evaluated and persisted but do not gate the verdict.
A missing role, a failing assertion, or an unreadable snapshot keeps the finding
`unverified`; an evaluator error (unknown kind, malformed spec, unreadable
evidence) makes it `not_assessed`. A passing three-role set derives POE L3, or L4
when a proof/verification assertion is data-bearing (`json_path`,
`diff_identity_assert`, `cors_headers`, `dnslog_hit`).

## REST contract

```text
GET  /api/exploration/findings/{id}/assertions
POST /api/exploration/findings/{id}/assertions
     {"assertions":[{"role":"baseline","kind":"not_match",
                     "traffic_id":"ctrl","spec":{...}}]}
```

`POST` replaces the whole spec, resets every result to `pending`, then recomputes
verification in the same request. Access uses the same finding-traffic checks as
`bind_finding_traffic`; approval tokens and scope are never accepted through
this route.

Recomputation also happens when traffic is bound or edited, when a retest
finishes, and before an export is built. A retest verdict by itself **never**
promotes a finding: `db.FinishFindingRetest` only moves the human status for a
`fixed` verdict, and the server then recomputes the machine verdict from
assertions.

## Assertion kinds

| Kind | `spec` fields | Notes |
|---|---|---|
| `http_status` | `expected` (int or array) | reads the bound snapshot status |
| `header_match` | `name`, `value` or `regex` | response headers from the stored head |
| `body_regex` | `pattern` | runs against whitespace-normalized text |
| `body_quote` | `quote` (or legacy `text`) | verbatim after whitespace normalization |
| `not_match` | `kind`, `spec`, optional `traffic_id` | inverts an inner assertion; the negative-control gate |
| `diff_identity_assert` | `baseline_traffic_id`, `comparison_traffic_id`, `expect_credentials`, `expect_status`, `expect_body_equal` | compares principals via hashed auth headers, never echoing raw tokens |
| `json_path` | `path`, `expected` | supports `$.a.b[0]` over a JSON body |
| `cors_headers` | — | reuses `db.ValidateCORSProofHeads` |
| `dnslog_hit` | `correlation_id`, `unique_id` | checks a receipt persisted by `dnslog poll`; no provider call during verification |

DNSLog receipts are stored when the `dnslog` tool polls, keyed by the owning
task or conversation. A hit from another owner cannot verify this finding.

## A2 gate

An assertion-backed finding also requires an independent validator verdict
before it can be `verified`. See `docs/BLIND_VALIDATOR.md` for the blind-context
boundary and the verdict contract.
