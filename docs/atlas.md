# MITRE ATLAS in ARTEX

MITRE ATLAS is a public knowledge base of adversary tactics and techniques against AI systems.
ARTEX embeds the official ATLAS `2026.10` STIX 2.1 bundle from
`https://github.com/mitre-atlas/atlas-data/releases/download/v2026.10/stix-atlas.json` so catalog
browsing, mapping and coverage work without network access.

The embedded bundle contains 1,871 STIX objects and 1,429 relationships. It covers 221 technique
and sub-technique objects, 16 tactics, 44 mitigations, 77 case studies, 45 entity objects, 37
software objects, a matrix and a collection. ATLAS IDs use the `AML.T####`, `AML.TA####`,
`AML.M####`, `AML.CS####`, `AML.E####` and `AML.S####` forms; MITRE ATT&CK cross-references are
indexed separately.

## Catalog

The catalog exposes techniques and sub-techniques, tactics, mitigations, case studies, entities,
software, matrix and collection objects. Search accepts text, object kind, tactic, ATLAS ID and
ATT&CK ID. Relationship traversal supports `uses`, `mitigates`, `subtechnique-of` and
`attributed-to`, and helper queries list techniques for case studies and mitigations for
techniques.

The **MITRE ATLAS** tab on a task browses the catalog, opens object relationships, saves object
profiles, reports local technique/tactic coverage, generates a Navigator layer and records
confirmed evidence mappings.

## Host tools

The agent receives the same catalog through these tools:

- `mitre_atlas_catalog`, `mitre_atlas_search`, `mitre_atlas_object`, `mitre_atlas_tactics`, `mitre_atlas_techniques`
- `mitre_atlas_mitigations`, `mitre_atlas_case_studies`, `mitre_atlas_coverage`, `mitre_atlas_navigator`, `mitre_atlas_capabilities`
- `mitre_atlas_profile_save`, `mitre_atlas_profiles`, `mitre_atlas_profile_delete`
- `mitre_atlas_map`, `mitre_atlas_unmap`

Read tools are read-only. Every write tool requires `confirm=true` and is scoped to the task from
the agent run context.

## REST endpoints

All endpoints require authentication and use the `task` query parameter where persistence is
involved.

- `GET /api/atlas/catalog`
- `GET /api/atlas/search`
- `GET /api/atlas/objects/{id}`
- `GET /api/atlas/tactics`
- `GET /api/atlas/techniques`
- `GET /api/atlas/mitigations`
- `GET /api/atlas/case-studies`
- `GET /api/atlas/capabilities`
- `GET|POST /api/atlas/profiles`, `DELETE /api/atlas/profiles/{id}`
- `GET|POST /api/atlas/mappings`, `DELETE /api/atlas/mappings/{id}`
- `GET /api/atlas/coverage`
- `GET /api/atlas/navigator`

## Persistence

Migration `0023_atlas.sql` adds `atlas_profiles` and `atlas_mappings`. Profiles store ordered ATLAS
object IDs per task, asset and name. Mappings attach an ATLAS technique to a finding, fact, goal,
intent, asset, task, traffic or QRT entity with source, confidence, evidence and status. Coverage
and Navigator layers are computed from saved mappings.

## Guardrails

Mapping and Navigator generation are evidence-planning features only. Capabilities are
descriptor-only with status `manual` and mode `catalogued`. No turnkey offensive or AI-abuse
module is enabled by default, and all profile or mapping writes require explicit confirmation.
