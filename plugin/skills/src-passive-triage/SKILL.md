---
name: src-passive-triage
description: "Invoke at the start of an SRC session to triage a target passively: check scope, sync assets from recorded traffic, review endpoints and JavaScript, and hand suspicious leads to a human for verification. Passive only - never sends requests to the target."
---

# SRC passive triage

> **Mandatory prerequisite**: Read and obey `src-safety-rules` first. Never perform automated target interaction, scanning, browser auto-testing, account login, data modification, or any depth extension beyond the minimum signal. Every step with any target risk must pause for explicit human review and manual execution.

Turn recorded browser traffic into a prioritized, scope-checked lead list. You never interact with the
target: the human browses, you analyse what was captured.

## Setup

1. `project_manage` (`action=current` or `create`) - one project per vendor.
2. `scope_manage`: `allow_domain` / `allow_url` for the program's assets, `deny_domain` /
   `deny_path` for forbidden ones, `ignored_vendor` for systems the SRC does not accept.
3. `scope_check` on every host before you analyse it further.

## Passive pass

1. **Inventory**
   - `traffic_hosts` → which hosts the human actually touched.
   - `traffic_search` with `status=4xx|5xx` → error surfaces, debug endpoints, stack traces.
   - `traffic_search` with `content_type=json` → API responses worth reading.
2. **Sync the asset ledger**: `asset_sync_from_traffic` → domains + endpoint templates in scope.
   Then `asset_coverage` (`action=list`) to see what was already reviewed.
3. **Endpoint review** for each interesting template:
   - Object references (`id=`, `/user/123`, `order_id`) → IDOR/BOLA candidates: compare the same
     endpoint across roles/accounts captured in traffic.
   - Auth flows: login, reset, OTP, invite → token in URL, weak expiry, missing old-password check.
   - Mass assignment hints: response contains more fields than the form sends.
   - Sensitive data in responses: PII, internal ids, keys, debug fields.
4. **JavaScript review**: fetch JS bundles via `traffic_get` / `traffic_blob`, grep for
   `api/`, `/v1/`, `fetch(`, `axios`, `graphql`, hidden params, feature flags, hardcoded keys.
   Source maps (`*.map`) sometimes restore full source.
5. **Mark coverage**: `asset_coverage` (`action=set`, `status=reviewing|tested`) so nothing is
   silently dropped or re-reviewed.

## Output: lead list for the human

For every suspicious lead:

| Field | Content |
| --- | --- |
| Lead | one line: what looks wrong |
| Endpoint | method + URL template |
| Evidence | exchange id(s) from `traffic_search` |
| Why | the exact observation (field, header, behavior) |
| Verify by hand | what the human should try next, with which account/role |
| Risk if true | IDOR / permission-check gap / data leak / ... |

Rank by potential impact and likelihood. Do not claim a vulnerability from passive signals alone - a lead is a
hypothesis with evidence, not a finding. When a human confirms one, switch to the
`finding-evidence` skill (`finding_manage` → `finding_bind_traffic` → `report_export_src`).

## SRC compliance reminders

- No autonomous scanning, credential guessing, or high-rate requests - none of that is exposed as a tool.
- Do not copy or forward real user data: one record is enough.
- Check the program's rules for rate limits, forbidden paths, and data-handling before suggesting a manual test.
