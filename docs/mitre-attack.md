# MITRE ATT&CK in ARTEX

ARTEX embeds the official MITRE ATT&CK STIX bundles for **Enterprise, Mobile and ICS** in the
binary (`mitreattack/data/`), so catalog browsing works without a network call. The Enterprise
bundle is complete: 26,699 STIX objects, including 867 techniques, 15 tactics, 268 mitigations,
193 groups, 845 software objects, 57 campaigns, 147 data objects, 1,773 analytics and 708
detection strategies.

The `mitreattack` package indexes every object and non-revoked relationship, plus subtechnique
parents and detection-strategy-to-analytic links. Revoked and deprecated objects remain in the
catalog with their flags set, so historical evidence can still be resolved.

## What it adds

- `mitre_attack_catalog`, `mitre_attack_matrix`, `mitre_attack_search`, `mitre_attack_technique`,
  `mitre_attack_coverage`, `mitre_attack_navigator`, `mitre_attack_capabilities`,
  `mitre_attack_map` and `mitre_attack_unmap` host tools.
- `GET /api/attack/catalog`, `/matrix`, `/search`, `/objects/{id}`, `/capabilities`, `/coverage`,
  `/navigator` and `/mappings`, plus `POST/DELETE /api/attack/mappings`.
- A task-detail **MITRE ATT&CK** tab for catalog search, object relationships, coverage,
  Navigator-layer download, capability registry and manual evidence mapping, plus a dedicated
  **MITRE ATT&CK ICS** tab for the ordered ICS matrix and asset browsing; see
  [MITRE ATT&CK ICS](attack-ics.md).
- `mitre_attack_mappings` (migration `0029_mitre_attack.sql`) persists local mappings of
  findings, facts, goals, intents, assets, traffic, tasks and QRT evidence to ATT&CK techniques.

## Enterprise object kinds

Search accepts `technique`, `tactic`, `mitigation`, `group`, `software`, `campaign`,
`data-source`, `data-component`, `analytic`, `detection-strategy`, `asset` and `other`. Analytics
carry log-source references and mutable elements; detection strategies carry analytic references
that are exposed as `uses-analytic` relationships. ICS techniques are indexed under the
`mitre-ics-attack` kill-chain namespace, and `GET /api/attack/matrix?domain=ics` returns the
official 12-tactic order.

## Scope and guardrails

This integration is a planning and evidence-mapping layer, not a library of turnkey offensive
modules. Capability descriptors are `catalogued/manual` with `evidence-mapping` mode and the
guardrails `authorized-scope-only`, `intercept-approval-required` and
`evidence-or-confirmation-required`. Every write requires explicit confirmation, and mappings
keep their evidence, source, confidence and status for audit.

Navigator layers are generated from local mappings only; scores reflect mapping counts and are
not a claim of adversary capability or detection coverage.
