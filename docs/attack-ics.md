# MITRE ATT&CK for ICS in ARTEX

ARTEX embeds the official MITRE ATT&CK for ICS STIX bundle so the full industrial-control-system
matrix is available offline: 12 tactics, 127 techniques/subtechniques, 53 mitigations, 18 assets,
16 groups, 32 software objects, 11 campaigns, 17 data sources, 40 data components, 302 analytics
and 106 detection strategies.

Source: https://attack.mitre.org/matrices/ics/
Data: MITRE CTI / attack-stix-data `ics-attack.json`, ATT&CK v20.1, embedded at
`mitreattack/data/ics-attack.json` with SHA-256
`3f6448369f9135ade84ff6437479441530d0b262f910dca991879a7146b524ff`.

## What it adds

- `mitre_attack_matrix` returns the matrix in official tactic order, with techniques and
  subtechniques nested under each tactic. It defaults to ICS and also accepts `enterprise` or
  `mobile`.
- `mitre_attack_search` understands `kind=asset` for `x-mitre-asset` objects, and ICS kill-chain
  phases use the `mitre-ics-attack` namespace, so `tactic=` filtering works for ICS.
- `GET /api/attack/matrix?domain=ics` serves the same ordered matrix to the UI.
- The task-detail **MITRE ATT&CK ICS** tab shows tactics, technique/subtechnique counts, official
  links, ICS asset search and the task's mapped-evidence count.
- Evidence mappings, coverage reports and Navigator layers reuse the existing guarded ATT&CK
  persistence layer; every write requires explicit confirmation.

## Embedded bundle

The collection is `x-mitre-collection--90c00720-636b-4485-b342-8751d232bf09` (`ICS ATT&CK`,
`x_mitre_version 20.1`, `x_mitre_attack_spec_version 3.3.0`, modified
`2026-11-05T05:00:37.128Z`). The matrix is
`x-mitre-matrix--575f48f4-8897-4468-897b-48bb364af6c7` (`ATT&CK for ICS`, external ID
`ics-attack`).

The bundle contains 2,570 objects: 1,832 relationships, 302 analytics, 127 attack patterns,
106 detection strategies, 53 mitigations, 40 data components, 32 software objects, 18 assets,
17 data sources, 16 groups, 12 tactics, 11 campaigns, and one each of collection, matrix,
identity and marking definition. 2,455 objects declare ATT&CK spec version 3.3.0 and 114 declare
3.2.0.

## Tactics

The matrix uses the official 12-tactic order:

1. Inhibit Response Function
2. Privilege Escalation
3. Lateral Movement
4. Discovery
5. Initial Access
6. Impact
7. Persistence
8. Execution
9. Command and Control
10. Collection
11. Evasion
12. Impair Process Control

## Scope and guardrails

This integration is a planning and evidence-mapping layer, not a library of turnkey offensive
modules. Capability descriptors remain `catalogued/manual` with `evidence-mapping` mode and the
guardrails `authorized-scope-only`, `intercept-approval-required` and
`evidence-or-confirmation-required`. Navigator layers are generated from local mappings only;
scores reflect mapping counts and are not a claim of adversary capability or detection coverage.
