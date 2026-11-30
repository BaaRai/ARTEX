# MITRE EMB3D in ARTEX

ARTEX embeds the official MITRE EMB3D STIX bundle (`emb3d/data/emb3d-stix-2.0.1.json`) in the
binary, so the catalog works without network access. The `emb3d` package indexes device
properties, threats, mitigations and their STIX (`mitigates`, `relates-to`, `subproperty-of`)
relationships.

## What it adds

- `mitre_emb3d_catalog`, `mitre_emb3d_search`, `mitre_emb3d_object`, `mitre_emb3d_threats`, `mitre_emb3d_mitigations`,
  `mitre_emb3d_assess`, `mitre_emb3d_capabilities`, `mitre_emb3d_profile_save`, `mitre_emb3d_profiles`,
  `mitre_emb3d_profile_delete`, `mitre_emb3d_map` and `mitre_emb3d_unmap` host tools.
- `GET /api/emb3d/catalog`, `/search`, `/objects/{id}`, `/threats`, `/mitigations`,
  `/assess`, `/capabilities`, `/infer`, `/profiles`, `/mappings` and `/coverage`, plus
  `POST/DELETE` for profiles and mappings.
- A task-detail **MITRE EMB3D** tab for catalog search, asset-based property inference, saved
  device profiles, threat/mitigation assessment, coverage, capability registry and manual mapping.
- `emb3d_profiles` and `emb3d_mappings` (migration `0021_emb3d.sql`) persist device property
  profiles and local mappings of findings, facts, goals, intents, assets, tasks, traffic and QRT
  evidence to EMB3D properties, threats and mitigations.

## Inference and profiles

Property inference is deterministic and local: explicit `emb3d_properties` / `emb3d_property_ids`
asset metadata is preferred, then asset type, URL, technologies, services, authentication and
firmware/debug/OS/container hints. Every inferred PID carries a confidence score and a short
evidence string. Inference never writes by itself; a device profile and any mapping require an
explicit `confirm=true` from the agent or UI.

Property IDs are expanded through `subproperty-of` before threats are resolved, so selecting a
parent PID also covers its child properties. Assessments include the matched threats, their
properties and mitigation tiers, plus summary counts by threat category and maturity.

## Scope and guardrails

This integration is an evidence-mapping and defensive-planning layer, not a library of turnkey
exploitation modules. Capability descriptors are `catalogued/manual` with `evidence-mapping` mode
and the guardrails `authorized-scope-only`, `intercept-approval-required` and
`evidence-or-confirmation-required`. Every write is confirmed and keeps its source, confidence,
evidence and status for audit.
