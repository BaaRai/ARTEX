# MITRE Engage in ARTEX

MITRE Engage is a public framework for planning and discussing cyber denial, deception and
adversary engagement operations. ARTEX embeds the official MITRE Engage `v1.0` raw data from
`https://github.com/mitre/engage` so the framework can be browsed and used without network access.

## Provenance

- Requested source: https://www.mitre.org/news-insights/impact-story/mitre-engage-framework-and-community-cyber-deception
- Framework homepage: https://engage.mitre.org/
- Repository: https://github.com/mitre/engage
- GitHub tree SHA: `5ae09f6f7511ebb6d35d70a9107490900380d3d8`
- Version: `1.0`
- Last updated: `2024-03-28`
- Embedded files: `engage/data/json/*.json`, plus `engage/data/LICENSE.md` and `engage/data/README.md`.

The raw data includes:

- `activities.json`, `activity_details.json`
- `approaches.json`, `approach_details.json`, `approach_matrix.json`
- `approach_activity_mappings.json`, `goal_approach_mappings.json`
- `goals.json`, `goal_details.json`
- `references.json`
- `attack_mapping.json`, `attack_tactics_techniques.json`

Catalog statistics exposed by `GET /api/engage/catalog`:

- `5` goals, `9` approaches, `31` activities, `29` adversary vulnerabilities.
- `188` ATT&CK techniques and `14` ATT&CK tactics used by the mapping bridge.
- `793` Engage-to-ATT&CK activity mappings.
- `9` goal/approach mappings and `51` approach/activity mappings.
- `60` unique references derived from `67` reference rows.
- Matrix data grouped across strategic and engagement actions in Prepare, Expose, Affect, Elicit
  and Understand.

## Catalog features

The `engage` Go package loads embedded JSON at startup and exposes:

- objects with IDs, kind, name, descriptions, goals, approaches, activities, vulnerabilities,
  ATT&CK techniques/tactics and references.
- relationships between goals, approaches, activities, vulnerabilities, ATT&CK objects and
  references.
- text/kind/goal/approach/ATT&CK/EAV search.
- goal-to-approach-to-activity matrix generation.
- coverage reports and layer generation from locally stored mappings.
- capability descriptors for all `31` activities.

## Agent host tools

ARTEX registers 18 tools for worker, main agent and planner roles:

- `mitre_engage_catalog`, `mitre_engage_search`, `mitre_engage_object`
- `mitre_engage_goals`, `mitre_engage_approaches`, `mitre_engage_activities`
- `mitre_engage_vulnerabilities`, `mitre_engage_attack_mappings`, `mitre_engage_references`
- `mitre_engage_matrix`, `mitre_engage_coverage`, `mitre_engage_layer`, `mitre_engage_capabilities`
- `mitre_engage_profile_save`, `mitre_engage_profiles`, `mitre_engage_profile_delete`
- `mitre_engage_map`, `mitre_engage_unmap`

Read-only tools cover browsing and reporting. Profile and mapping writes require `confirm=true`.

## REST endpoints

Authenticated endpoints under `/api/engage`:

- `GET /catalog`, `GET /search`, `GET /objects/{id}`
- `GET /goals`, `GET /approaches`, `GET /activities`, `GET /vulnerabilities`, `GET /references`
- `GET /attack-mappings`, `GET /matrix`, `GET /capabilities`
- `GET /profiles`, `POST /profiles`, `DELETE /profiles/{id}`
- `GET /mappings`, `POST /mappings`, `DELETE /mappings/{id}`
- `GET /coverage`, `GET /layer`

All endpoints require the normal ARTEX bearer session. Profile and mapping writes require
`confirm=true`; unknown object IDs are rejected before persistence.

## Persistence

Schema changes are available in `db/migrations/0025_engage.sql` and `db/schema.sql`:

- `engage_profiles(task_id, asset_id, name, objects)` with a unique task/asset/name key.
- `engage_mappings(task_id, entity_type, entity_id, activity_id, activity_name, goal_ids,
  approach_ids, source, confidence, evidence, status)` with a unique
  task/entity/activity/source key.
- Indexes for task, entity and activity lookups.

`db/engage.go` implements profile and mapping CRUD. Task scoping is enforced on reads, updates
and deletes.

## Task UI

The task detail page includes a `MITRE Engage` tab with:

- embedded catalog stats, search and object details.
- framework matrix preview.
- saved Engage object profiles.
- capability registry and generated coverage layer.
- ATT&CK bridge lookup by ATT&CK ID, EAV ID or activity ID.
- evidence-to-activity mapping, coverage badges and saved mappings.

Translations are included in `tr.json` and `zh-CN.json`.

## Guardrails

- All activity capability descriptors are `status=manual` and `mode=planning`.
- Mappings are defensive planning evidence, not adversary-contact automation.
- No offensive action is enabled by default.
- Every profile or mapping write requires explicit confirmation.
- Data remains embedded locally unless an operator deliberately downloads upstream material again.
