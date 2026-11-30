# MITRE FiGHT in ARTEX

MITRE FiGHT (5G Hierarchy of Threats) is a public knowledge base of adversary tactics and
techniques for 5G systems. ARTEX embeds the official FiGHT `3.1.0` catalog from
`https://github.com/mitre/FiGHT` so browsing, mapping and coverage work without network access.
The embedded YAML file is `fight/data/fight.yaml` and has SHA-256
`59a9addbd75d8680091797d66d5b237d9d026512990c61a6f51692ca94d2a7a8`.

The embedded catalog contains 15 tactics, 183 techniques and sub-techniques, 92 mitigations,
169 data sources, 16 software objects, 10 groups, 2 campaigns and a matrix. Techniques are labelled
`Theoretical`, `Proof Of Concept` or `Observed`, and may include 5G addendums for MITRE ATT&CK
objects.

## Catalog

The catalog exposes techniques and sub-techniques, tactics, mitigations, data sources, software,
groups, campaigns, case studies and matrix objects. Search accepts text, object kind, tactic, FiGHT
ID and ATT&CK ID. Relationship traversal supports `at-tactic`, `subtechnique-of`,
`mitigated-by`, `detected-by`, `used-by`, `component-of` and `associated-with`. Helper queries list
tactics, techniques, mitigations, data sources, groups and campaigns.

FiGHT techniques are derived from the catalog `typecode` values, so `FGT####` maps to ATT&CK `T####`
and `FGT####.###` maps to `T####.###` where a cross-reference exists. Object detail pages include
BLUF text, status, architecture segment, critical assets, detections, preconditions,
postconditions, procedure examples and references when present in the source data.

The **MITRE FiGHT** tab on a task browses the catalog, opens object relationships, saves object
profiles, reports local technique/tactic coverage, generates a Navigator-style layer and records
confirmed evidence mappings.

## Host tools

The agent receives the same catalog through these tools:

- `mitre_fight_catalog`, `mitre_fight_search`, `mitre_fight_object`, `mitre_fight_tactics`, `mitre_fight_techniques`
- `mitre_fight_mitigations`, `mitre_fight_data_sources`, `mitre_fight_groups`, `mitre_fight_campaigns`
- `mitre_fight_coverage`, `mitre_fight_navigator`, `mitre_fight_capabilities`
- `mitre_fight_profile_save`, `mitre_fight_profiles`, `mitre_fight_profile_delete`
- `mitre_fight_map`, `mitre_fight_unmap`

Read tools are read-only. Every write tool requires `confirm=true` and is scoped to the task from
the agent run context.

## REST endpoints

All endpoints require authentication and use the `task` query parameter where persistence is
involved.

- `GET /api/fight/catalog`
- `GET /api/fight/search`
- `GET /api/fight/objects/{id}`
- `GET /api/fight/tactics`
- `GET /api/fight/techniques`
- `GET /api/fight/mitigations`
- `GET /api/fight/data-sources`
- `GET /api/fight/groups`
- `GET /api/fight/campaigns`
- `GET /api/fight/case-studies`
- `GET /api/fight/capabilities`
- `GET|POST /api/fight/profiles`, `DELETE /api/fight/profiles/{id}`
- `GET|POST /api/fight/mappings`, `DELETE /api/fight/mappings/{id}`
- `GET /api/fight/coverage`
- `GET /api/fight/navigator`

## Persistence

Migration `0024_fight.sql` adds `fight_profiles` and `fight_mappings`. Profiles store ordered FiGHT
object IDs per task, asset and name. Mappings attach a FiGHT technique to a finding, fact, goal,
intent, asset, task, traffic or QRT entity with source, confidence, evidence and status. Coverage
and Navigator layers are computed from saved mappings.

## Guardrails

Mapping and Navigator generation are evidence-planning features only. Capabilities are
descriptor-only with status `manual` and mode `catalogued`. No turnkey 5G adversarial execution
module is enabled by default, and all profile or mapping writes require explicit confirmation.

Source: https://fight.mitre.org/
